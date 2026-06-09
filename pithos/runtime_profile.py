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

from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any

import yaml

PROFILE_REL_PATH = ".pithos/runtime.yaml"


class RuntimeProfileError(ValueError):
    """Raised when an explicit runtime profile is missing or invalid."""


@dataclass(frozen=True)
class AppRuntimeProfile:
    repo_path: Path
    profile_path: Path | None = None
    inferred: bool = False
    stack: list[str] = field(default_factory=list)
    build_command: str | None = None
    start_command: str | None = None
    healthcheck_url: str | None = None
    seed_command: str | None = None
    env: dict[str, str] = field(default_factory=dict)
    env_files: list[str] = field(default_factory=list)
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
        return cls(
            repo_path=repo_path.resolve(),
            profile_path=profile_path,
            inferred=inferred,
            stack=_as_str_list(data.get("stack")),
            build_command=_optional_str(data.get("build")),
            start_command=_optional_str(data.get("start")),
            healthcheck_url=_optional_str(data.get("healthcheck")),
            seed_command=_optional_str(data.get("seed")),
            env={str(k): str(v) for k, v in env.items()},
            env_files=_as_str_list(data.get("env_files")),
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
    if package_manager:
        runner = {"pnpm": "pnpm", "yarn": "yarn", "npm": "npm"}.get(package_manager, "npm")
        build = f"{runner} install && {runner} build"
        start = f"{runner} dev --hostname 0.0.0.0"
        health = "http://127.0.0.1:3000/"

    return AppRuntimeProfile(
        repo_path=repo.resolve(),
        profile_path=None,
        inferred=True,
        stack=stack,
        build_command=build,
        start_command=start,
        healthcheck_url=health,
        database=database,
        mocks=mocks,
    )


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


def _repo_mentions(repo: Path, needle: str) -> bool:
    for path in ("package.json", ".env.example", "README.md"):
        p = repo / path
        if p.exists() and needle.lower() in p.read_text(encoding="utf-8", errors="replace").lower():
            return True
    return False
