# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Runtime profile loading and inference for repo verification.

The runtime verifier is general only when a project supplies a small contract:
how to build/start/seed it, which personas exist, and which services or mocks
are safe to use. This module loads that contract from
``.pithos/runtime.yaml`` and provides conservative inference for common
repos so verification can still report useful ``blocked`` results.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any

import yaml

from .env_discovery import collect_env_hints

PROFILE_REL_PATH = ".pithos/runtime.yaml"
CURSOR_ENV_REL_PATH = ".cursor/environment.json"
_ENV_REF_RE = re.compile(r"^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$")


class RuntimeProfileError(ValueError):
    """Raised when an explicit runtime profile is missing or invalid."""


@dataclass(frozen=True)
class AppRuntimeProfile:
    repo_path: Path
    profile_path: Path | None = None
    inferred: bool = False
    stack: list[str] = field(default_factory=list)
    install_command: str | None = None
    build_command: str | None = None
    start_command: str | None = None
    healthcheck_url: str | None = None
    seed_command: str | None = None
    env: dict[str, str] = field(default_factory=dict)
    env_files: list[str] = field(default_factory=list)
    required_env: list[str] = field(default_factory=list)
    environment: dict[str, Any] = field(default_factory=dict)
    terminals: list[str] = field(default_factory=list)
    database: dict[str, Any] = field(default_factory=dict)
    services: dict[str, Any] = field(default_factory=dict)
    personas: dict[str, Any] = field(default_factory=dict)
    mocks: dict[str, Any] = field(default_factory=dict)
    verification: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["repo_path"] = str(self.repo_path)
        d["profile_path"] = str(self.profile_path) if self.profile_path else None
        return d

    @classmethod
    def from_dict(
        cls,
        repo_path: Path,
        data: dict[str, Any],
        *,
        profile_path: Path | None = None,
        inferred: bool = False,
    ) -> "AppRuntimeProfile":
        if not isinstance(data, dict):
            raise RuntimeProfileError("runtime profile must be a mapping")
        env = data.get("env") or {}
        if not isinstance(env, dict):
            raise RuntimeProfileError("runtime profile field `env` must be a mapping")
        environment = dict(data.get("environment") or {})
        install = _optional_str(data.get("install") or environment.get("install"))
        build_raw = data.get("build")
        build_command = _optional_str(build_raw) if not isinstance(build_raw, dict) else None
        build_command = build_command or _optional_str(environment.get("build_command"))
        terminals = _terminal_commands(environment.get("terminals"))
        return cls(
            repo_path=repo_path.resolve(),
            profile_path=profile_path,
            inferred=inferred,
            stack=_as_str_list(data.get("stack")),
            install_command=install,
            build_command=build_command,
            start_command=_optional_str(data.get("start") or environment.get("start")),
            healthcheck_url=_optional_str(
                data.get("healthcheck") or environment.get("healthcheck")
            ),
            seed_command=_optional_str(data.get("seed")),
            env={str(k): str(v) for k, v in env.items()},
            env_files=_as_str_list(data.get("env_files")),
            required_env=sorted(set(_as_str_list(data.get("required_env")))),
            environment=environment,
            terminals=terminals,
            database=dict(data.get("database") or {}),
            services=dict(data.get("services") or {}),
            personas=dict(data.get("personas") or {}),
            mocks=dict(data.get("mocks") or {}),
            verification=dict(data.get("verification") or {}),
        )


def load_runtime_profile(
    repo_path: str | Path,
    profile_path: str | Path | None = None,
    *,
    infer: bool = True,
) -> AppRuntimeProfile:
    repo = Path(repo_path).expanduser().resolve()
    if not repo.is_dir():
        raise RuntimeProfileError(f"repo path is not a directory: {repo}")

    explicit = Path(profile_path).expanduser().resolve() if profile_path else None
    candidate = explicit or repo / PROFILE_REL_PATH
    if candidate.exists():
        data = yaml.safe_load(candidate.read_text(encoding="utf-8")) or {}
        data = _merge_cursor_environment(repo, data)
        return AppRuntimeProfile.from_dict(repo, data, profile_path=candidate, inferred=False)
    if explicit:
        raise RuntimeProfileError(f"runtime profile does not exist: {explicit}")
    if not infer:
        raise RuntimeProfileError(f"no runtime profile found at {candidate}")
    return infer_runtime_profile(repo)


def infer_runtime_profile(repo: Path) -> AppRuntimeProfile:
    files = {p.name for p in repo.iterdir()} if repo.exists() else set()
    dirs = {p.name for p in repo.iterdir() if p.is_dir()} if repo.exists() else set()
    stack: list[str] = []
    database: dict[str, Any] = {}
    mocks: dict[str, Any] = {}

    package_manager = None
    if "package.json" in files:
        stack.append("node")
        if "pnpm-lock.yaml" in files:
            package_manager = "pnpm"
        elif "yarn.lock" in files:
            package_manager = "yarn"
        else:
            package_manager = "npm"
    if "next.config.mjs" in files or "next.config.js" in files or "app" in dirs:
        stack.append("nextjs")
    if "supabase" in dirs and (repo / "supabase" / "migrations").is_dir():
        stack.append("supabase")
        database = {
            "type": "supabase",
            "migrations": "supabase/migrations",
            "ephemeral": True,
        }
    for name in ("stripe", "github", "dropbox", "openrouter"):
        if _repo_mentions(repo, name):
            mocks[name] = True

    build = None
    start = None
    health = None
    install = None
    if package_manager:
        runner = {"pnpm": "pnpm", "yarn": "yarn", "npm": "npm"}.get(package_manager, "npm")
        install = f"{runner} install"
        build = f"{runner} build"
        start = f"{runner} dev --hostname 0.0.0.0"
        health = "http://127.0.0.1:3000/"

    cursor_env = _load_cursor_environment(repo)
    environment = cursor_env if cursor_env else {}
    if install is None and isinstance(environment.get("install"), str):
        install = environment["install"]
    env_report = collect_env_hints(repo)

    return AppRuntimeProfile(
        repo_path=repo.resolve(),
        profile_path=None,
        inferred=True,
        stack=stack,
        install_command=install,
        build_command=build,
        start_command=_optional_str(environment.get("start")) or start,
        healthcheck_url=_optional_str(environment.get("healthcheck")) or health,
        environment=environment,
        terminals=_terminal_commands(environment.get("terminals")),
        database=database,
        mocks=mocks,
        required_env=env_report.required_names(),
    )


def required_env_names(profile: AppRuntimeProfile) -> list[str]:
    """Return env var names the live verifier should require before execution."""
    names: set[str] = set(profile.required_env)
    for value in profile.env.values():
        if ref := _env_ref(value):
            names.add(ref)
    _collect_env_refs(profile.personas, names)
    _collect_env_refs(profile.services, names)
    _collect_env_refs(profile.mocks, names)
    _collect_env_refs(profile.verification, names)
    return sorted(names)


def _as_str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(v) for v in value]
    raise RuntimeProfileError("expected a string or list of strings")


def _optional_str(value: Any) -> str | None:
    if value is None:
        return None
    return str(value)


def _terminal_commands(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        out: list[str] = []
        for item in value:
            if isinstance(item, str):
                out.append(item)
            elif isinstance(item, dict) and item.get("command"):
                out.append(str(item["command"]))
        return out
    if isinstance(value, dict) and value.get("command"):
        return [str(value["command"])]
    raise RuntimeProfileError("runtime profile field `environment.terminals` is invalid")


def _load_cursor_environment(repo: Path) -> dict[str, Any]:
    path = repo / CURSOR_ENV_REL_PATH
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise RuntimeProfileError(f"invalid {CURSOR_ENV_REL_PATH}: {e}") from e
    if not isinstance(data, dict):
        raise RuntimeProfileError(f"{CURSOR_ENV_REL_PATH} must contain a JSON object")
    return data


def _merge_cursor_environment(repo: Path, data: dict[str, Any]) -> dict[str, Any]:
    cursor_env = _load_cursor_environment(repo)
    if not cursor_env:
        return data
    merged = dict(data)
    environment = {**cursor_env, **dict(data.get("environment") or {})}
    merged["environment"] = environment
    return merged


def _env_ref(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    if value.startswith("env:") and len(value) > 4:
        return value[4:]
    match = _ENV_REF_RE.match(value)
    return match.group(1) if match else None


def _collect_env_refs(value: Any, names: set[str]) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).endswith("_env") and isinstance(item, str):
                names.add(item)
            elif ref := _env_ref(item):
                names.add(ref)
            else:
                _collect_env_refs(item, names)
    elif isinstance(value, list):
        for item in value:
            _collect_env_refs(item, names)


def _repo_mentions(repo: Path, needle: str) -> bool:
    for path in ("package.json", ".env.example", "README.md"):
        p = repo / path
        if p.exists() and needle.lower() in p.read_text(encoding="utf-8", errors="replace").lower():
            return True
    return False
