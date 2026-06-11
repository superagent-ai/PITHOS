# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Deterministic environment-variable discovery for runtime verification."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable

import yaml

from .advisories import SKIP_DIRS

ENV_EXAMPLE_NAMES = (".env.example", ".env.sample", "env.example")
SOURCE_EXTENSIONS = {
    ".cjs",
    ".go",
    ".java",
    ".js",
    ".jsx",
    ".kt",
    ".mjs",
    ".php",
    ".py",
    ".rb",
    ".rs",
    ".ts",
    ".tsx",
}
MAX_SOURCE_FILES = 500
MAX_FILE_BYTES = 512 * 1024
AGENT_RUNTIME_SOURCE = "agent_runtime"
REQUIRED_ENV_SOURCES = {"env_example", "github_actions", AGENT_RUNTIME_SOURCE}

_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_ENV_ASSIGN_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=")
_CI_REF_RE = re.compile(r"\$\{\{\s*(?:secrets|vars)\.([A-Za-z_][A-Za-z0-9_]*)\s*}}")
_SOURCE_PATTERNS = (
    re.compile(r"\bprocess\.env\.([A-Za-z_][A-Za-z0-9_]*)"),
    re.compile(r"\bprocess\.env\[\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]\s*]"),
    re.compile(r"\bimport\.meta\.env\.([A-Za-z_][A-Za-z0-9_]*)"),
    re.compile(r"\bDeno\.env\.get\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]"),
    re.compile(r"\bos\.environ\[\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]\s*]"),
    re.compile(r"\bos\.getenv\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]"),
    re.compile(r"\bstd::env::var\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]"),
    re.compile(r"\bSystem\.getenv\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]"),
    re.compile(r"\bgetenv\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]"),
)

_NOISE_NAMES = {
    "CI",
    "COLORTERM",
    "HOME",
    "HOSTNAME",
    "LANG",
    "LC_ALL",
    "LOGNAME",
    "NODE_ENV",
    "OLDPWD",
    "PATH",
    "PWD",
    "SHELL",
    "TERM",
    "TMPDIR",
    "USER",
}
_GITHUB_BUILTINS = {
    "GITHUB_ACTION",
    "GITHUB_ACTION_PATH",
    "GITHUB_ACTION_REPOSITORY",
    "GITHUB_ACTIONS",
    "GITHUB_ACTOR",
    "GITHUB_ACTOR_ID",
    "GITHUB_API_URL",
    "GITHUB_BASE_REF",
    "GITHUB_ENV",
    "GITHUB_EVENT_NAME",
    "GITHUB_EVENT_PATH",
    "GITHUB_GRAPHQL_URL",
    "GITHUB_HEAD_REF",
    "GITHUB_JOB",
    "GITHUB_OUTPUT",
    "GITHUB_PATH",
    "GITHUB_REF",
    "GITHUB_REF_NAME",
    "GITHUB_REF_PROTECTED",
    "GITHUB_REF_TYPE",
    "GITHUB_REPOSITORY",
    "GITHUB_REPOSITORY_ID",
    "GITHUB_REPOSITORY_OWNER",
    "GITHUB_REPOSITORY_OWNER_ID",
    "GITHUB_RETENTION_DAYS",
    "GITHUB_RUN_ATTEMPT",
    "GITHUB_RUN_ID",
    "GITHUB_RUN_NUMBER",
    "GITHUB_SERVER_URL",
    "GITHUB_SHA",
    "GITHUB_STEP_SUMMARY",
    "GITHUB_TOKEN",
    "GITHUB_TRIGGERING_ACTOR",
    "GITHUB_WORKFLOW",
    "GITHUB_WORKFLOW_REF",
    "GITHUB_WORKFLOW_SHA",
    "GITHUB_WORKSPACE",
    "RUNNER_ARCH",
    "RUNNER_DEBUG",
    "RUNNER_ENVIRONMENT",
    "RUNNER_NAME",
    "RUNNER_OS",
    "RUNNER_TEMP",
    "RUNNER_TOOL_CACHE",
}


@dataclass(frozen=True)
class EnvHint:
    name: str
    source: str
    path: str
    confidence: str = "medium"
    evidence: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v is not None}


@dataclass(frozen=True)
class EnvHintReport:
    hints: list[EnvHint] = field(default_factory=list)
    scanned_files: int = 0
    skipped_files: int = 0
    errors: list[str] = field(default_factory=list)

    def required_names(self) -> list[str]:
        """Return env vars that should block runtime startup if missing.

        Source-code references alone are too broad: optional integrations,
        tests, deploy hooks, and feature-specific routes often read env vars
        that are not needed to boot the app. Treat source matches as evidence
        for review/provenance, and require only contract-like sources.
        """
        return sorted({hint.name for hint in self.hints if hint.source in REQUIRED_ENV_SOURCES})

    def observed_names(self) -> list[str]:
        return sorted({hint.name for hint in self.hints})

    def sources_by_name(self) -> dict[str, list[dict[str, str]]]:
        sources: dict[str, list[dict[str, str]]] = {}
        for hint in self.hints:
            entry = {"source": hint.source, "path": hint.path, "confidence": hint.confidence}
            if hint.evidence:
                entry["evidence"] = hint.evidence
            sources.setdefault(hint.name, [])
            if entry not in sources[hint.name]:
                sources[hint.name].append(entry)
        return {name: sources[name] for name in sorted(sources)}

    def to_dict(self) -> dict[str, Any]:
        return {
            "required_env": self.required_names(),
            "observed_env": self.observed_names(),
            "sources": self.sources_by_name(),
            "hints": [hint.to_dict() for hint in self.hints],
            "scanned_files": self.scanned_files,
            "skipped_files": self.skipped_files,
            "errors": self.errors,
        }


def collect_env_hints(repo: Path) -> EnvHintReport:
    """Collect env var names from examples, GitHub Actions configs, and source code."""
    repo = repo.resolve()
    hints: list[EnvHint] = []
    errors: list[str] = []
    scanned_files = 0
    skipped_files = 0

    hints.extend(_env_example_hints(repo, errors))
    hints.extend(_github_workflow_hints(repo, errors))
    source_hints, scanned_files, skipped_files = _source_hints(repo, errors)
    hints.extend(source_hints)
    return EnvHintReport(
        hints=_dedupe_hints(hints),
        scanned_files=scanned_files,
        skipped_files=skipped_files,
        errors=errors,
    )


def env_hint_report_from_agent_audit(audit: dict[str, Any]) -> EnvHintReport:
    """Normalize agent-classified runtime env audit output into env hints."""
    hints: list[EnvHint] = []
    for item in _audit_required_items(audit):
        name = _audit_item_name(item)
        if not name or not is_env_name(name):
            continue
        hints.append(
            EnvHint(
                name=name,
                source=AGENT_RUNTIME_SOURCE,
                path=_audit_item_path(item),
                confidence=_audit_item_confidence(item),
                evidence=_audit_item_evidence(item),
            )
        )
    return EnvHintReport(hints=_dedupe_hints(hints))


def env_names_from_examples(repo: Path) -> list[str]:
    """Return env var names declared in example env files."""
    return sorted({hint.name for hint in _env_example_hints(repo.resolve(), [])})


def is_env_name(name: str) -> bool:
    return bool(_ENV_NAME_RE.match(name)) and not _is_noise_name(name)


def _env_example_hints(repo: Path, errors: list[str]) -> list[EnvHint]:
    hints: list[EnvHint] = []
    for name in ENV_EXAMPLE_NAMES:
        path = repo / name
        if _has_symlink_part(path, repo) or not path.exists():
            continue
        rel = _rel(path, repo)
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError as e:
            errors.append(f"{rel}: {type(e).__name__}: {e}")
            continue
        for line in lines:
            match = _ENV_ASSIGN_RE.match(line)
            if match:
                hints.extend(
                    _hint(match.group(1), "env_example", rel, "high", "declared in env example")
                )
    return hints


def _github_workflow_hints(repo: Path, errors: list[str]) -> list[EnvHint]:
    workflows = repo / ".github" / "workflows"
    if _has_symlink_part(workflows, repo) or not workflows.is_dir():
        return []
    hints: list[EnvHint] = []
    for path in sorted([*workflows.glob("*.yml"), *workflows.glob("*.yaml")]):
        if _has_symlink_part(path, repo):
            continue
        rel = _rel(path, repo)
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            errors.append(f"{rel}: {type(e).__name__}: {e}")
            continue
        try:
            data = yaml.safe_load(text) or {}
        except yaml.YAMLError as e:
            errors.append(f"{rel}: {type(e).__name__}: {e}")
            data = {}
        hints.extend(_ci_env_key_hints(data, rel))
        for name in _CI_REF_RE.findall(text):
            hints.extend(
                _hint(name, "github_actions", rel, "high", "referenced as GitHub secret/var")
            )
    return hints


def _ci_env_key_hints(value: Any, path: str) -> list[EnvHint]:
    hints: list[EnvHint] = []
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "env" and isinstance(item, dict):
                for name in item:
                    hints.extend(
                        _hint(str(name), "github_actions", path, "high", "declared in env block")
                    )
            hints.extend(_ci_env_key_hints(item, path))
    elif isinstance(value, list):
        for item in value:
            hints.extend(_ci_env_key_hints(item, path))
    return hints


def _source_hints(repo: Path, errors: list[str]) -> tuple[list[EnvHint], int, int]:
    hints: list[EnvHint] = []
    scanned = 0
    skipped = 0
    for path in _source_paths(repo):
        if scanned >= MAX_SOURCE_FILES:
            skipped += 1
            continue
        rel = _rel(path, repo)
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                skipped += 1
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            errors.append(f"{rel}: {type(e).__name__}: {e}")
            skipped += 1
            continue
        scanned += 1
        for pattern in _SOURCE_PATTERNS:
            for match in pattern.finditer(text):
                evidence = _safe_source_evidence(match.group(0))
                hints.extend(_hint(match.group(1), "source", rel, "medium", evidence))
    return hints, scanned, skipped


def _source_paths(repo: Path) -> Iterable[Path]:
    for path in repo.rglob("*"):
        rel_parts = path.relative_to(repo).parts
        if any(part in SKIP_DIRS or part.startswith(".git") for part in rel_parts):
            continue
        if _has_symlink_part(path, repo):
            continue
        if not path.is_file() or path.suffix not in SOURCE_EXTENSIONS:
            continue
        yield path


def _audit_required_items(audit: dict[str, Any]) -> Iterable[Any]:
    for key in ("required_env", "required", "env"):
        value = audit.get(key)
        if isinstance(value, list):
            return value
    return []


def _audit_item_name(item: Any) -> str | None:
    if isinstance(item, str):
        return item
    if isinstance(item, dict):
        value = item.get("name") or item.get("variable") or item.get("env")
        return str(value) if value else None
    return None


def _audit_item_path(item: Any) -> str:
    if not isinstance(item, dict):
        return "ENV-AUDIT.json"
    sources = item.get("sources") or item.get("source_files") or item.get("files")
    if isinstance(sources, list) and sources:
        return str(sources[0])
    value = item.get("path") or item.get("source") or "ENV-AUDIT.json"
    return str(value)


def _audit_item_confidence(item: Any) -> str:
    if not isinstance(item, dict):
        return "medium"
    value = str(item.get("confidence") or "medium").lower()
    return value if value in {"high", "medium", "low"} else "medium"


def _audit_item_evidence(item: Any) -> str | None:
    if not isinstance(item, dict):
        return None
    value = item.get("reason") or item.get("evidence") or item.get("why")
    return str(value)[:240] if value else None


def _safe_source_evidence(match: str) -> str:
    return match[:120]


def _hint(
    name: str,
    source: str,
    path: str,
    confidence: str,
    evidence: str,
) -> list[EnvHint]:
    return [EnvHint(name, source, path, confidence, evidence)] if is_env_name(name) else []


def _is_noise_name(name: str) -> bool:
    return name in _NOISE_NAMES or name in _GITHUB_BUILTINS


def _dedupe_hints(hints: list[EnvHint]) -> list[EnvHint]:
    seen: set[tuple[str, str, str, str | None]] = set()
    out: list[EnvHint] = []
    for hint in sorted(hints, key=lambda h: (h.name, h.source, h.path, h.evidence or "")):
        key = (hint.name, hint.source, hint.path, hint.evidence)
        if key in seen:
            continue
        seen.add(key)
        out.append(hint)
    return out


def _has_symlink_part(path: Path, repo: Path) -> bool:
    try:
        rel_parts = path.relative_to(repo).parts
    except ValueError:
        return True
    current = repo
    for part in rel_parts:
        current = current / part
        if current.is_symlink():
            return True
    return False


def _rel(path: Path, repo: Path) -> str:
    try:
        return path.relative_to(repo).as_posix()
    except ValueError:
        return path.as_posix()
