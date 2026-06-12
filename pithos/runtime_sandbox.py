# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Ephemeral application sandbox for runtime verification."""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import tempfile
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import agent_image, docker_ops, sandbox as agent_sandbox
from .runtime_profile import AppRuntimeProfile, required_env_names

RUNTIME_SANDBOX_BACKENDS = ("docker", "local", "daytona")
LEGACY_RUNTIME_SANDBOX_BACKENDS = {"subprocess": "local"}
RUNTIME_SANDBOX_ENV = "PITHOS_RUNTIME_SANDBOX_BACKEND"


@dataclass(frozen=True)
class CommandResult:
    command: str
    returncode: int
    stdout: str
    stderr: str
    elapsed_s: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "command": self.command,
            "returncode": self.returncode,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "elapsed_s": self.elapsed_s,
        }


class EphemeralAppSandbox:
    """Copy a repo into a disposable workdir and run profile commands there."""

    def __init__(self, profile: AppRuntimeProfile, out_dir: Path):
        self.profile = profile
        self.out_dir = Path(out_dir)
        self._tmp: tempfile.TemporaryDirectory[str] | None = None
        self.root: Path | None = None
        self.repo_copy: Path | None = None
        self._processes: list[subprocess.Popen] = []
        self.docker_image: str | None = None
        self._container: str | None = None

    def __enter__(self) -> "EphemeralAppSandbox":
        self._tmp = tempfile.TemporaryDirectory(prefix="vp-runtime-")
        self.root = Path(self._tmp.name)
        self.repo_copy = self.root / "repo"
        shutil.copytree(
            self.profile.repo_path,
            self.repo_copy,
            ignore=shutil.ignore_patterns(
                ".git",
                ".next",
                "node_modules",
                "results",
                ".venv",
                "__pycache__",
                ".pytest_cache",
            ),
        )
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        for proc in reversed(self._processes):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
        if self._container:
            docker_ops.rm(self._container)
        if self._tmp:
            self._tmp.cleanup()

    def env(self) -> dict[str, str]:
        e = os.environ.copy()
        for key, value in self.profile.env.items():
            e[key] = _resolve_env_value(value)
        e.setdefault("NODE_ENV", "test")
        return e

    def verification_env(self) -> dict[str, str]:
        """Return only profile-declared env vars for containerized live agents."""
        e: dict[str, str] = {}
        for name in required_env_names(self.profile):
            if value := os.environ.get(name):
                e[name] = value
        for key, value in self.profile.env.items():
            e[key] = _resolve_env_value(value)
        e.setdefault("NODE_ENV", "test")
        return e

    def run(
        self,
        command: str,
        *,
        timeout: int = 300,
        extra_env: dict[str, str] | None = None,
    ) -> CommandResult:
        if not self.repo_copy:
            raise RuntimeError("sandbox has not been entered")
        env = self.env()
        env.update(extra_env or {})
        start = time.time()
        if self.backend == "docker":
            r = self._docker_exec(command, timeout=timeout, extra_env=extra_env)
            stdout = r[1]
            stderr = r[2]
            returncode = r[0]
        else:
            p = subprocess.run(
                command,
                cwd=self.repo_copy,
                shell=True,
                env=env,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=timeout,
            )
            stdout = p.stdout
            stderr = p.stderr
            returncode = p.returncode
        result = CommandResult(
            command=command,
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            elapsed_s=time.time() - start,
        )
        self._write_command_log(result)
        return result

    def start(self, command: str | None = None, *, name: str | None = None) -> subprocess.Popen:
        if not self.repo_copy:
            raise RuntimeError("sandbox has not been entered")
        cmd = command or self.profile.start_command
        if not cmd:
            raise RuntimeError("runtime profile has no start command")
        suffix = _safe_log_name(name) if name else str(len(self._processes))
        log_path = self.out_dir / "sandbox" / f"process-{suffix}.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        if self.backend == "docker":
            self._docker_start(cmd, log_path)
            return _DockerProcess()
        log = open(log_path, "w", encoding="utf-8")
        proc = subprocess.Popen(
            cmd,
            cwd=self.repo_copy,
            shell=True,
            env=self.env(),
            stdout=log,
            stderr=subprocess.STDOUT,
            text=True,
        )
        self._processes.append(proc)
        return proc

    def wait_healthcheck(self, url: str | None = None, *, timeout: int = 60) -> bool:
        target = url or self.profile.healthcheck_url
        if not target:
            return False
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.backend == "docker":
                try:
                    rc, stdout, _stderr = self._docker_exec(
                        "curl --max-time 3 -k -s -o /dev/null "
                        f"-w '%{{http_code}}' {shlex.quote(target)}",
                        timeout=10,
                    )
                except subprocess.TimeoutExpired:
                    rc, stdout = 1, ""
                if rc == 0:
                    try:
                        status = int(stdout.strip()[-3:])
                    except ValueError:
                        status = 0
                    if 200 <= status < 500:
                        return True
                time.sleep(1)
                continue
            try:
                with urllib.request.urlopen(target, timeout=3) as resp:
                    if 200 <= resp.status < 500:
                        return True
            except Exception:
                time.sleep(1)
        return False

    def prepare(self, *, build: bool = False, seed: bool = False) -> list[CommandResult]:
        results: list[CommandResult] = []
        if _docker_build_config(self.profile):
            results.append(self.docker_build())
        if self.profile.install_command:
            results.append(self.run(self.profile.install_command, timeout=1800))
        if build and self.profile.build_command:
            results.append(self.run(self.profile.build_command, timeout=1800))
        if seed and self.profile.seed_command:
            results.append(self.run(self.profile.seed_command, timeout=600))
        return results

    def docker_build(self) -> CommandResult:
        if not self.repo_copy:
            raise RuntimeError("sandbox has not been entered")
        config = _docker_build_config(self.profile)
        if not config:
            raise RuntimeError("runtime profile has no Dockerfile build config")
        cursor_dir = self.repo_copy / ".cursor"
        dockerfile = (cursor_dir / str(config.get("dockerfile") or "Dockerfile")).resolve()
        context = (cursor_dir / str(config.get("context") or ".")).resolve()
        if not dockerfile.is_file():
            raise RuntimeError(f"Dockerfile not found: {dockerfile}")
        tag = f"pithos-runtime-{int(time.time())}"
        command = (
            f"docker build -t {shlex.quote(tag)} "
            f"-f {shlex.quote(str(dockerfile))} {shlex.quote(str(context))}"
        )
        start = time.time()
        r = subprocess.run(
            ["docker", "build", "-t", tag, "-f", str(dockerfile), str(context)],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=int(self.profile.environment.get("docker_build_timeout_s") or 1800),
        )
        result = CommandResult(
            command=command,
            returncode=r.returncode,
            stdout=r.stdout,
            stderr=r.stderr,
            elapsed_s=time.time() - start,
        )
        self._write_command_log(result)
        if r.returncode == 0:
            self.docker_image = tag
        return result

    def start_services(self) -> list[str]:
        started: list[str] = []
        for name, command in _service_commands(self.profile.services):
            self.start(command, name=f"service-{name}")
            started.append(name)
        return started

    def start_terminals(self) -> list[str]:
        started: list[str] = []
        for idx, command in enumerate(self.profile.terminals):
            self.start(command, name=f"terminal-{idx}")
            started.append(command)
        return started

    def _write_command_log(self, result: CommandResult) -> None:
        log_dir = self.out_dir / "sandbox"
        log_dir.mkdir(parents=True, exist_ok=True)
        idx = len(list(log_dir.glob("command-*.log")))
        path = log_dir / f"command-{idx}.log"
        path.write_text(
            f"$ {result.command}\n"
            f"exit={result.returncode} elapsed={result.elapsed_s:.3f}s\n\n"
            f"--- stdout ---\n{_redact(result.stdout, self.env())}\n\n"
            f"--- stderr ---\n{_redact(result.stderr, self.env())}\n",
            encoding="utf-8",
        )

    @property
    def backend(self) -> str:
        return normalize_runtime_sandbox_backend(runtime_sandbox_backend_value(self.profile))

    def _ensure_container(self) -> str:
        if self._container:
            return self._container
        if not self.repo_copy:
            raise RuntimeError("sandbox has not been entered")
        image = agent_image.ensure_base()
        name = f"pithos-runtime-{int(time.time())}-{os.getpid()}"
        network = self.profile.environment.get("network")
        if not isinstance(network, str):
            network = agent_sandbox.network()
        self._container = docker_ops.run(
            image,
            name=name,
            runtime=agent_sandbox.runtime(),
            network=network,
            memory=str(self.profile.environment.get("memory") or "4g"),
            env={**agent_sandbox.container_env({}), **self.verification_env()},
            mounts=[
                (str(self.repo_copy), "/work/repo", "rw"),
                (str(self.out_dir), "/work/artifacts", "rw"),
            ],
        )
        docker_ops.exec_sh(self._container, "corepack enable >/dev/null 2>&1 || true", timeout=60)
        return self._container

    def _docker_exec(
        self,
        command: str,
        *,
        timeout: int,
        extra_env: dict[str, str] | None = None,
    ) -> tuple[int, str, str]:
        container = self._ensure_container()
        exec_cmd = ["docker", "exec"]
        for key, value in (extra_env or {}).items():
            exec_cmd += ["-e", f"{key}={value}"]
        exec_cmd += [container, "sh", "-c", f"cd /work/repo && {command}"]
        r = subprocess.run(
            exec_cmd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
        )
        return r.returncode, r.stdout, r.stderr

    def _docker_start(self, command: str, log_path: Path) -> None:
        container = self._ensure_container()
        container_log = f"/work/artifacts/sandbox/{log_path.name}"
        subprocess.run(
            [
                "docker",
                "exec",
                container,
                "sh",
                "-c",
                f"mkdir -p /work/artifacts/sandbox && cd /work/repo && "
                f"({command}) > {shlex.quote(container_log)} 2>&1 &",
            ],
            check=True,
            capture_output=True,
            text=True,
        )


class _DockerProcess:
    def poll(self) -> int | None:
        return None

    def terminate(self) -> None:
        return None

    def wait(self, timeout: int | None = None) -> int:
        return 0

    def kill(self) -> None:
        return None


def _resolve_env_value(value: str) -> str:
    if value.startswith("env:"):
        return os.environ.get(value[4:], "")
    match = re.match(r"^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$", value)
    if match:
        return os.environ.get(match.group(1), "")
    return value


def runtime_sandbox_backend_value(
    profile: AppRuntimeProfile, *, default: str | None = None
) -> object:
    return (
        profile.environment.get("sandbox")
        or profile.environment.get("backend")
        or os.environ.get(RUNTIME_SANDBOX_ENV)
        or default
        or "docker"
    )


def normalize_runtime_sandbox_backend(raw: object) -> str:
    backend = str(raw).strip().lower()
    backend = LEGACY_RUNTIME_SANDBOX_BACKENDS.get(backend, backend)
    if backend not in RUNTIME_SANDBOX_BACKENDS:
        allowed = ", ".join(RUNTIME_SANDBOX_BACKENDS)
        raise RuntimeError(f"unsupported runtime sandbox backend: {raw}; choose {allowed}")
    return backend


def legacy_runtime_sandbox_warning(raw: object) -> str | None:
    backend = str(raw).strip().lower()
    if backend in LEGACY_RUNTIME_SANDBOX_BACKENDS:
        replacement = LEGACY_RUNTIME_SANDBOX_BACKENDS[backend]
        return (
            f"{backend} runtime sandbox backend is deprecated; use {replacement}. "
            f"{replacement} runs app commands and live agents in the current environment "
            "and is not isolated."
        )
    return None


def _service_commands(services: dict[str, Any]) -> list[tuple[str, str]]:
    commands: list[tuple[str, str]] = []
    for name, value in services.items():
        if isinstance(value, str):
            commands.append((str(name), value))
        elif isinstance(value, dict):
            command = value.get("start") or value.get("command")
            if command:
                commands.append((str(name), str(command)))
    return commands


def _docker_build_config(profile: AppRuntimeProfile) -> dict[str, Any] | None:
    build = profile.environment.get("build")
    return build if isinstance(build, dict) and build.get("dockerfile") else None


def _safe_log_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", value).strip("-") or "process"


def _redact(text: str, env: dict[str, str]) -> str:
    redacted = text
    for key, value in env.items():
        if len(value) >= 8 and any(
            token in key.upper() for token in ("KEY", "TOKEN", "SECRET", "PASS")
        ):
            redacted = redacted.replace(value, "<redacted>")
    return redacted


def create_app_sandbox(profile: AppRuntimeProfile, out_dir: Path):
    """Create the configured live-verification application sandbox."""
    backend = normalize_runtime_sandbox_backend(runtime_sandbox_backend_value(profile))
    if backend == "daytona":
        from .runtime_daytona import DaytonaAppSandbox

        return DaytonaAppSandbox(profile, out_dir)
    return EphemeralAppSandbox(profile, out_dir)
