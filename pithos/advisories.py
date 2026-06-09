# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Deterministic dependency advisory discovery for repo-mode runs."""

from __future__ import annotations

import json
import re
import time
import tomllib
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import yaml

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_BATCH_SIZE = 100
MANIFEST_NAMES = {
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "requirements.txt",
    "pyproject.toml",
    "go.mod",
    "Cargo.lock",
}
SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", ".venv", "venv"}
_RANGE_CHARS = set("^~<>=*|")


@dataclass(frozen=True)
class Dependency:
    ecosystem: str
    name: str
    version: str
    source_file: str
    source_type: str

    def query(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "package": {"name": self.name, "ecosystem": self.ecosystem},
        }

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SkippedDependency:
    source_file: str
    reason: str
    ecosystem: str | None = None
    name: str | None = None
    specifier: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v is not None}


@dataclass(frozen=True)
class Advisory:
    package: str
    ecosystem: str
    version: str
    source_file: str
    advisory_id: str
    aliases: list[str]
    severity: str
    summary: str
    details_url: str | None
    fixed_versions: list[str]
    reachability: str = "unknown"

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v is not None}


@dataclass(frozen=True)
class AdvisoryReport:
    status: str
    dependencies: list[Dependency]
    advisories: list[Advisory]
    skipped: list[SkippedDependency]
    errors: list[str]
    elapsed_s: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "counts": {
                "dependencies": len(self.dependencies),
                "advisories": len(self.advisories),
                "skipped": len(self.skipped),
                "errors": len(self.errors),
            },
            "dependencies": [d.to_dict() for d in self.dependencies],
            "advisories": [a.to_dict() for a in self.advisories],
            "skipped": [s.to_dict() for s in self.skipped],
            "errors": self.errors,
            "elapsed_s": self.elapsed_s,
        }


def collect_dependency_advisories(
    repo: Path,
    *,
    enabled: bool = True,
    timeout_s: float = 30.0,
) -> AdvisoryReport:
    start = time.time()
    if not enabled:
        return AdvisoryReport("disabled", [], [], [], [], 0.0)

    dependencies, skipped, errors = discover_dependencies(repo)
    advisories: list[Advisory] = []
    if dependencies:
        try:
            advisories = query_osv(dependencies, timeout_s=timeout_s)
        except Exception as e:
            errors.append(f"OSV lookup failed: {type(e).__name__}: {e}")

    status = "completed_with_errors" if errors else "completed"
    return AdvisoryReport(status, dependencies, advisories, skipped, errors, time.time() - start)


def discover_dependencies(
    repo: Path,
) -> tuple[list[Dependency], list[SkippedDependency], list[str]]:
    repo = repo.resolve()
    dependencies: list[Dependency] = []
    skipped: list[SkippedDependency] = []
    errors: list[str] = []

    for path in _manifest_paths(repo):
        rel = _rel(path, repo)
        try:
            found, missed = _parse_manifest(path, rel)
        except Exception as e:
            errors.append(f"{rel}: {type(e).__name__}: {e}")
            continue
        dependencies.extend(found)
        skipped.extend(missed)

    return _dedupe_dependencies(dependencies), skipped, errors


def query_osv(dependencies: list[Dependency], *, timeout_s: float = 30.0) -> list[Advisory]:
    advisories: list[Advisory] = []
    for offset in range(0, len(dependencies), OSV_BATCH_SIZE):
        chunk = dependencies[offset : offset + OSV_BATCH_SIZE]
        response = _query_osv_batch(chunk, timeout_s=timeout_s)
        results = response.get("results", [])
        if not isinstance(results, list):
            continue
        for dep, result in zip(chunk, results, strict=False):
            vulns = result.get("vulns", []) if isinstance(result, dict) else []
            if not isinstance(vulns, list):
                continue
            advisories.extend(
                _normalize_advisory(dep, vuln) for vuln in vulns if isinstance(vuln, dict)
            )
    return sorted(advisories, key=lambda a: (a.ecosystem, a.package, a.advisory_id))


def advisory_prompt_summary(report: AdvisoryReport, *, limit: int = 20) -> str:
    payload = {
        "status": report.status,
        "counts": report.to_dict()["counts"],
        "guidance": (
            "Only elevate dependency advisories into findings when source inspection shows "
            "repo-specific reachability/usage evidence, or when the dependency is clearly a "
            "deployed/runtime component with a severe advisory. Otherwise keep reachability unknown."
        ),
        "top_advisories": [a.to_dict() for a in report.advisories[:limit]],
        "errors": report.errors,
    }
    return json.dumps(payload, indent=2)


def advisory_markdown(report: AdvisoryReport) -> str:
    counts = report.to_dict()["counts"]
    lines = [
        "# Dependency Advisories",
        "",
        f"- Status: `{report.status}`",
        f"- Dependencies checked: {counts['dependencies']}",
        f"- Advisories found: {counts['advisories']}",
        f"- Skipped entries: {counts['skipped']}",
        f"- Errors: {counts['errors']}",
        f"- Elapsed: {report.elapsed_s:.1f}s",
        "",
    ]
    if report.advisories:
        lines += ["## Advisories", ""]
        for advisory in report.advisories:
            aliases = ", ".join(advisory.aliases) if advisory.aliases else "none"
            fixed = ", ".join(advisory.fixed_versions) if advisory.fixed_versions else "unknown"
            url = f" ({advisory.details_url})" if advisory.details_url else ""
            lines.append(
                f"- `{advisory.ecosystem}:{advisory.package}@{advisory.version}` "
                f"`{advisory.advisory_id}` severity `{advisory.severity}`{url}"
            )
            lines.append(f"  - Summary: {advisory.summary or 'n/a'}")
            lines.append(f"  - Aliases: {aliases}")
            lines.append(f"  - Fixed versions: {fixed}")
            lines.append(f"  - Source: `{advisory.source_file}`")
    else:
        lines += ["No advisories found for exact dependency versions PITHOS could identify.", ""]

    if report.skipped:
        lines += ["", "## Skipped", ""]
        for item in report.skipped[:50]:
            subject = item.name or item.source_file
            specifier = f" `{item.specifier}`" if item.specifier else ""
            lines.append(f"- `{subject}`{specifier}: {item.reason}")
        if len(report.skipped) > 50:
            lines.append(f"- ... {len(report.skipped) - 50} more skipped entries")

    if report.errors:
        lines += ["", "## Errors", ""]
        lines.extend(f"- {err}" for err in report.errors)

    return "\n".join(lines).rstrip() + "\n"


def _manifest_paths(repo: Path) -> list[Path]:
    paths: list[Path] = []
    for path in repo.rglob("*"):
        if path.name not in MANIFEST_NAMES or not path.is_file():
            continue
        rel_parts = path.relative_to(repo).parts
        if any(part in SKIP_DIRS for part in rel_parts[:-1]):
            continue
        paths.append(path)
        if len(paths) >= 200:
            break
    return sorted(paths)


def _parse_manifest(path: Path, rel: str) -> tuple[list[Dependency], list[SkippedDependency]]:
    name = path.name
    if name == "package.json":
        return _parse_package_json(path, rel)
    if name == "package-lock.json":
        return _parse_package_lock(path, rel)
    if name == "pnpm-lock.yaml":
        return _parse_pnpm_lock(path, rel)
    if name == "yarn.lock":
        return _parse_yarn_lock(path, rel)
    if name == "bun.lock":
        return _parse_bun_lock(path, rel)
    if name == "bun.lockb":
        return [], [SkippedDependency(rel, "binary bun lockfile is not statically parsed")]
    if name == "requirements.txt":
        return _parse_requirements(path, rel)
    if name == "pyproject.toml":
        return _parse_pyproject(path, rel)
    if name == "go.mod":
        return _parse_go_mod(path, rel)
    if name == "Cargo.lock":
        return _parse_cargo_lock(path, rel)
    return [], []


def _parse_package_json(path: Path, rel: str) -> tuple[list[Dependency], list[SkippedDependency]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    dependencies: list[Dependency] = []
    skipped: list[SkippedDependency] = []
    for field in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        entries = data.get(field, {})
        if not isinstance(entries, dict):
            continue
        for name, specifier in entries.items():
            version = _exact_version(str(specifier))
            if version:
                dependencies.append(
                    Dependency("npm", str(name), version, rel, f"package.json:{field}")
                )
            else:
                skipped.append(
                    SkippedDependency(
                        rel, "non-exact npm specifier", "npm", str(name), str(specifier)
                    )
                )
    return dependencies, skipped


def _parse_package_lock(path: Path, rel: str) -> tuple[list[Dependency], list[SkippedDependency]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    dependencies: list[Dependency] = []
    packages = data.get("packages")
    if isinstance(packages, dict):
        for package_path, meta in packages.items():
            if not package_path or not isinstance(meta, dict):
                continue
            version = _exact_version(str(meta.get("version", "")))
            name = _name_from_node_modules_path(str(package_path))
            if name and version:
                dependencies.append(Dependency("npm", name, version, rel, "package-lock"))
        return dependencies, []

    def walk(items: dict[str, Any]) -> None:
        for name, meta in items.items():
            if not isinstance(meta, dict):
                continue
            version = _exact_version(str(meta.get("version", "")))
            if version:
                dependencies.append(Dependency("npm", str(name), version, rel, "package-lock"))
            nested = meta.get("dependencies")
            if isinstance(nested, dict):
                walk(nested)

    deps = data.get("dependencies")
    if isinstance(deps, dict):
        walk(deps)
    return dependencies, []


def _parse_pnpm_lock(path: Path, rel: str) -> tuple[list[Dependency], list[SkippedDependency]]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    dependencies: list[Dependency] = []
    skipped: list[SkippedDependency] = []
    packages = data.get("packages", {}) if isinstance(data, dict) else {}
    if not isinstance(packages, dict):
        return [], [SkippedDependency(rel, "unsupported pnpm lockfile shape")]
    for key in packages:
        parsed = _parse_pnpm_package_key(str(key))
        if parsed:
            package, version = parsed
            dependencies.append(Dependency("npm", package, version, rel, "pnpm-lock"))
        else:
            skipped.append(
                SkippedDependency(rel, "unsupported pnpm package key", "npm", specifier=str(key))
            )
    return dependencies, skipped


def _parse_yarn_lock(path: Path, rel: str) -> tuple[list[Dependency], list[SkippedDependency]]:
    dependencies: list[Dependency] = []
    skipped: list[SkippedDependency] = []
    current_selectors: list[str] = []
    current_version: str | None = None

    def flush() -> None:
        if not current_selectors or not current_version:
            return
        selector = current_selectors[0]
        package = _package_from_selector(selector)
        if package and _exact_version(current_version):
            dependencies.append(Dependency("npm", package, current_version, rel, "yarn-lock"))
        else:
            skipped.append(
                SkippedDependency(rel, "unsupported yarn selector", "npm", specifier=selector)
            )

    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.rstrip()
        if not line.strip():
            flush()
            current_selectors = []
            current_version = None
            continue
        if not line.startswith((" ", "\t")) and line.endswith(":"):
            flush()
            header = line[:-1].strip().strip('"')
            current_selectors = [part.strip().strip('"') for part in header.split(",")]
            current_version = None
            continue
        match = re.match(r"\s+version\s+\"?([^\"\s]+)\"?", line)
        if match:
            current_version = _exact_version(match.group(1))
    flush()
    return dependencies, skipped


def _parse_bun_lock(path: Path, rel: str) -> tuple[list[Dependency], list[SkippedDependency]]:
    text = path.read_text(encoding="utf-8", errors="replace").strip()
    if not text.startswith("{"):
        return [], [SkippedDependency(rel, "unsupported bun.lock text format")]
    data = json.loads(text)
    dependencies: list[Dependency] = []
    packages = data.get("packages", {})
    if isinstance(packages, dict):
        for name, meta in packages.items():
            version: str | None = None
            if isinstance(meta, str):
                version = _exact_version(meta)
            elif isinstance(meta, list) and meta:
                version = _exact_version(str(meta[0]))
            elif isinstance(meta, dict):
                version = _exact_version(str(meta.get("version", "")))
            if version:
                dependencies.append(Dependency("npm", str(name), version, rel, "bun-lock"))
    return dependencies, []


def _parse_requirements(path: Path, rel: str) -> tuple[list[Dependency], list[SkippedDependency]]:
    dependencies: list[Dependency] = []
    skipped: list[SkippedDependency] = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http://", "https://")):
            continue
        match = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9_.!+-]+)", line)
        if match:
            dependencies.append(
                Dependency("PyPI", match.group(1), match.group(2), rel, "requirements")
            )
        else:
            name = re.split(r"[<>=~!;\s]", line, maxsplit=1)[0]
            skipped.append(
                SkippedDependency(rel, "non-exact Python requirement", "PyPI", name, line)
            )
    return dependencies, skipped


def _parse_pyproject(path: Path, rel: str) -> tuple[list[Dependency], list[SkippedDependency]]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    dependencies: list[Dependency] = []
    skipped: list[SkippedDependency] = []

    def consume(specifier: str) -> None:
        match = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9_.!+-]+)", specifier)
        if match:
            dependencies.append(
                Dependency("PyPI", match.group(1), match.group(2), rel, "pyproject")
            )
        else:
            name = re.split(r"[<>=~!;\s]", specifier, maxsplit=1)[0]
            skipped.append(
                SkippedDependency(rel, "non-exact pyproject dependency", "PyPI", name, specifier)
            )

    project = data.get("project", {})
    if isinstance(project, dict):
        for specifier in project.get("dependencies", []) or []:
            consume(str(specifier))
        optional = project.get("optional-dependencies", {})
        if isinstance(optional, dict):
            for group in optional.values():
                if isinstance(group, list):
                    for specifier in group:
                        consume(str(specifier))

    poetry = data.get("tool", {}).get("poetry", {}) if isinstance(data.get("tool"), dict) else {}
    poetry_deps = poetry.get("dependencies", {}) if isinstance(poetry, dict) else {}
    if isinstance(poetry_deps, dict):
        for name, specifier in poetry_deps.items():
            if str(name).lower() == "python":
                continue
            version = _exact_version(str(specifier)) if isinstance(specifier, str) else None
            if version:
                dependencies.append(Dependency("PyPI", str(name), version, rel, "poetry"))
            else:
                skipped.append(
                    SkippedDependency(
                        rel, "non-exact poetry dependency", "PyPI", str(name), str(specifier)
                    )
                )
    return dependencies, skipped


def _parse_go_mod(path: Path, rel: str) -> tuple[list[Dependency], list[SkippedDependency]]:
    dependencies: list[Dependency] = []
    in_block = False
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if line == "require (":
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if line.startswith("require "):
            line = line[len("require ") :].strip()
        if in_block or raw.strip().startswith("require "):
            parts = line.split()
            if len(parts) >= 2:
                dependencies.append(Dependency("Go", parts[0], parts[1], rel, "go-mod"))
    return dependencies, []


def _parse_cargo_lock(path: Path, rel: str) -> tuple[list[Dependency], list[SkippedDependency]]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    dependencies: list[Dependency] = []
    for package in data.get("package", []) if isinstance(data, dict) else []:
        if not isinstance(package, dict):
            continue
        name = package.get("name")
        version = package.get("version")
        if name and version:
            dependencies.append(Dependency("crates.io", str(name), str(version), rel, "cargo-lock"))
    return dependencies, []


def _query_osv_batch(dependencies: list[Dependency], *, timeout_s: float) -> dict[str, Any]:
    payload = json.dumps({"queries": [d.query() for d in dependencies]}).encode("utf-8")
    request = urllib.request.Request(
        OSV_BATCH_URL,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "pithos/0.1"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout_s) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")[:500]
        raise RuntimeError(f"OSV HTTP {e.code}: {body}") from e


def _normalize_advisory(dep: Dependency, vuln: dict[str, Any]) -> Advisory:
    advisory_id = str(vuln.get("id") or "unknown")
    aliases = [str(a) for a in vuln.get("aliases", []) if a]
    return Advisory(
        package=dep.name,
        ecosystem=dep.ecosystem,
        version=dep.version,
        source_file=dep.source_file,
        advisory_id=advisory_id,
        aliases=aliases,
        severity=_severity(vuln),
        summary=str(vuln.get("summary") or ""),
        details_url=_details_url(vuln, advisory_id),
        fixed_versions=_fixed_versions(dep, vuln),
    )


def _severity(vuln: dict[str, Any]) -> str:
    database_specific = vuln.get("database_specific", {})
    if isinstance(database_specific, dict) and database_specific.get("severity"):
        return str(database_specific["severity"]).lower()
    severities = vuln.get("severity", [])
    if isinstance(severities, list) and severities:
        first = severities[0]
        if isinstance(first, dict):
            score = first.get("score")
            kind = first.get("type")
            if score and kind:
                return f"{kind}:{score}"
    return "unknown"


def _details_url(vuln: dict[str, Any], advisory_id: str) -> str | None:
    references = vuln.get("references", [])
    if isinstance(references, list):
        for ref in references:
            if isinstance(ref, dict) and ref.get("url"):
                return str(ref["url"])
    return f"https://osv.dev/vulnerability/{advisory_id}" if advisory_id != "unknown" else None


def _fixed_versions(dep: Dependency, vuln: dict[str, Any]) -> list[str]:
    fixed: set[str] = set()
    affected = vuln.get("affected", [])
    if not isinstance(affected, list):
        return []
    for item in affected:
        if not isinstance(item, dict):
            continue
        package = item.get("package", {})
        if isinstance(package, dict):
            if package.get("name") and package.get("name") != dep.name:
                continue
            if package.get("ecosystem") and package.get("ecosystem") != dep.ecosystem:
                continue
        for range_item in item.get("ranges", []) or []:
            if not isinstance(range_item, dict):
                continue
            for event in range_item.get("events", []) or []:
                if isinstance(event, dict) and event.get("fixed"):
                    fixed.add(str(event["fixed"]))
    return sorted(fixed)


def _dedupe_dependencies(dependencies: list[Dependency]) -> list[Dependency]:
    by_key: dict[tuple[str, str, str], Dependency] = {}
    for dep in dependencies:
        by_key.setdefault((dep.ecosystem, dep.name, dep.version), dep)
    return sorted(by_key.values(), key=lambda d: (d.ecosystem, d.name, d.version, d.source_file))


def _rel(path: Path, repo: Path) -> str:
    try:
        return str(path.relative_to(repo))
    except ValueError:
        return str(path)


def _exact_version(specifier: str) -> str | None:
    specifier = specifier.strip().strip('"').strip("'")
    if not specifier:
        return None
    if specifier.startswith("v") and len(specifier) > 1 and specifier[1].isdigit():
        specifier = specifier[1:]
    if specifier.startswith("="):
        specifier = specifier[1:].strip()
    if any(ch in specifier for ch in _RANGE_CHARS):
        return None
    if specifier.startswith(("workspace:", "file:", "link:", "git+", "http:", "https:", "npm:")):
        return None
    if re.match(r"^\d+(?:\.\d+){0,3}(?:[-+][A-Za-z0-9_.-]+)?$", specifier):
        return specifier
    return None


def _name_from_node_modules_path(package_path: str) -> str | None:
    parts = package_path.split("/")
    name: str | None = None
    for idx, part in enumerate(parts):
        if part != "node_modules" or idx + 1 >= len(parts):
            continue
        candidate = parts[idx + 1]
        if candidate.startswith("@") and idx + 2 < len(parts):
            candidate = f"{candidate}/{parts[idx + 2]}"
        name = candidate
    return name


def _parse_pnpm_package_key(key: str) -> tuple[str, str] | None:
    key = key.strip().lstrip("/").split("(", 1)[0]
    if not key or "@" not in key:
        return None
    at = key.rfind("@")
    package, version = key[:at], key[at + 1 :]
    if not package or not _exact_version(version):
        return None
    return package, version


def _package_from_selector(selector: str) -> str | None:
    selector = (
        selector.strip().strip('"').split(":", 1)[0] if selector.startswith("@") else selector
    )
    if selector.startswith("@"):
        at = selector.rfind("@")
        return selector[:at] if at > 0 else None
    if "@" not in selector:
        return None
    return selector.rsplit("@", 1)[0]
