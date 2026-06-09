# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Ephemeral application sandbox for runtime verification."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .runtime_profile import AppRuntimeProfile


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
        if self._tmp:
            self._tmp.cleanup()

    def env(self) -> dict[str, str]:
        e = os.environ.copy()
        e.update(self.profile.env)
        e.setdefault("NODE_ENV", "test")
        return e

    def run(self, command: str, *, timeout: int = 300) -> CommandResult:
        if not self.repo_copy:
            raise RuntimeError("sandbox has not been entered")
        start = time.time()
        r = subprocess.run(
            command,
            cwd=self.repo_copy,
            shell=True,
            env=self.env(),
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
        )
        result = CommandResult(
            command=command,
            returncode=r.returncode,
            stdout=r.stdout,
            stderr=r.stderr,
            elapsed_s=time.time() - start,
        )
        self._write_command_log(result)
        return result

    def start(self, command: str | None = None) -> subprocess.Popen:
        if not self.repo_copy:
            raise RuntimeError("sandbox has not been entered")
        cmd = command or self.profile.start_command
        if not cmd:
            raise RuntimeError("runtime profile has no start command")
        log_path = self.out_dir / "sandbox" / f"process-{len(self._processes)}.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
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
            try:
                with urllib.request.urlopen(target, timeout=3) as resp:
                    if 200 <= resp.status < 500:
                        return True
            except Exception:
                time.sleep(1)
        return False

    def prepare(self, *, build: bool = False, seed: bool = False) -> list[CommandResult]:
        results: list[CommandResult] = []
        if build and self.profile.build_command:
            results.append(self.run(self.profile.build_command, timeout=1800))
        if seed and self.profile.seed_command:
            results.append(self.run(self.profile.seed_command, timeout=600))
        return results

    def _write_command_log(self, result: CommandResult) -> None:
        log_dir = self.out_dir / "sandbox"
        log_dir.mkdir(parents=True, exist_ok=True)
        idx = len(list(log_dir.glob("command-*.log")))
        path = log_dir / f"command-{idx}.log"
        path.write_text(
            f"$ {result.command}\n"
            f"exit={result.returncode} elapsed={result.elapsed_s:.3f}s\n\n"
            f"--- stdout ---\n{result.stdout}\n\n"
            f"--- stderr ---\n{result.stderr}\n",
            encoding="utf-8",
        )
