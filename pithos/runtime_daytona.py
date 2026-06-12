# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Daytona-backed application sandbox for live runtime verification."""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import tarfile
import tempfile
import time
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Any

from .runtime_profile import AppRuntimeProfile, required_env_names
from .runtime_sandbox import CommandResult, _redact, _resolve_env_value, _safe_log_name

DAYTONA_REPO_DIR = "/work/repo"
DAYTONA_ARTIFACTS_DIR = "/work/artifacts"


class DaytonaAppSandbox:
    """Run the target app and live verifier inside a disposable Daytona sandbox."""

    def __init__(self, profile: AppRuntimeProfile, out_dir: Path):
        self.profile = profile
        self.out_dir = Path(out_dir)
        self.root: Path | None = None
        self.repo_copy: Path | None = None
        self._tmp: tempfile.TemporaryDirectory[str] | None = None
        self._daytona: Any | None = None
        self._sandbox: Any | None = None
        self._recording: Any | None = None
        self._computer_started = False
        self._session: dict[str, Any] = {}

    def __enter__(self) -> "DaytonaAppSandbox":
        self._tmp = tempfile.TemporaryDirectory(prefix="pithos-daytona-")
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
        self._daytona, self._sandbox = self._create_sandbox()
        self._session = {
            "backend": "daytona",
            "sandbox_id": str(getattr(self._sandbox, "id", "") or ""),
            "sandbox_name": str(getattr(self._sandbox, "name", "") or ""),
            "remote_repo": DAYTONA_REPO_DIR,
            "remote_artifacts": DAYTONA_ARTIFACTS_DIR,
            "config": _safe_daytona_config(self.profile),
        }
        self._write_session()
        self._exec_raw(f"mkdir -p {DAYTONA_ARTIFACTS_DIR}", cwd="/", timeout=60)
        self._upload_repo()
        self._start_computer_if_requested()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        try:
            self._stop_recording()
        finally:
            if self._computer_started and self._sandbox is not None:
                try:
                    self._sandbox.computer_use.stop()
                except Exception:
                    pass
            if (
                not self._retain_sandbox()
                and self._daytona is not None
                and self._sandbox is not None
            ):
                try:
                    self._daytona.delete(self._sandbox)
                except Exception:
                    pass
            if self._daytona is not None and hasattr(self._daytona, "close"):
                try:
                    self._daytona.close()
                except Exception:
                    pass
            if self._tmp:
                self._tmp.cleanup()

    @property
    def backend(self) -> str:
        return "daytona"

    @property
    def remote_repo(self) -> str:
        return DAYTONA_REPO_DIR

    @property
    def remote_artifacts(self) -> str:
        return DAYTONA_ARTIFACTS_DIR

    def env(self) -> dict[str, str]:
        e = os.environ.copy()
        for key, value in self.profile.env.items():
            e[key] = _resolve_env_value(value)
        e.setdefault("NODE_ENV", "test")
        return e

    def verification_env(self) -> dict[str, str]:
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
        env = self.env()
        env.update(extra_env or {})
        return self._exec_raw(command, cwd=DAYTONA_REPO_DIR, env=env, timeout=timeout)

    def start(self, command: str | None = None, *, name: str | None = None) -> "_RemoteProcess":
        cmd = command or self.profile.start_command
        if not cmd:
            raise RuntimeError("runtime profile has no start command")
        suffix = _safe_log_name(name) if name else "app"
        log_path = f"{DAYTONA_ARTIFACTS_DIR}/sandbox/process-{suffix}.log"
        start_cmd = (
            f"mkdir -p {DAYTONA_ARTIFACTS_DIR}/sandbox && "
            f"cd {DAYTONA_REPO_DIR} && "
            f"nohup sh -c {shlex.quote(cmd)} > {shlex.quote(log_path)} 2>&1 &"
        )
        self._exec_raw(start_cmd, cwd="/", env=self.env(), timeout=60)
        return _RemoteProcess()

    def wait_healthcheck(self, url: str | None = None, *, timeout: int = 60) -> bool:
        target = url or self.profile.healthcheck_url
        if not target:
            return False
        deadline = time.time() + timeout
        while time.time() < deadline:
            result = self._exec_raw(
                f"curl --max-time 3 -k -s -o /dev/null -w '%{{http_code}}' {shlex.quote(target)}",
                cwd="/",
                timeout=10,
                write_log=False,
            )
            if result.returncode == 0:
                try:
                    status = int(result.stdout.strip()[-3:])
                except ValueError:
                    status = 0
                if 200 <= status < 500:
                    return True
            time.sleep(1)
        return False

    def prepare(self, *, build: bool = False, seed: bool = False) -> list[CommandResult]:
        results: list[CommandResult] = []
        if self.profile.install_command:
            results.append(self.run(self.profile.install_command, timeout=1800))
        if build and self.profile.build_command:
            results.append(self.run(self.profile.build_command, timeout=1800))
        if seed and self.profile.seed_command:
            results.append(self.run(self.profile.seed_command, timeout=600))
        return results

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

    def write_remote_text(self, remote_path: str, content: str) -> None:
        sandbox = self._require_sandbox()
        parent = shlex.quote(str(Path(remote_path).parent))
        self._exec_raw(f"mkdir -p {parent}", cwd="/", timeout=60, write_log=False)
        sandbox.fs.upload_file(content.encode("utf-8"), remote_path)

    def read_remote_text(self, remote_path: str) -> str:
        data = self._require_sandbox().fs.download_file(remote_path)
        if isinstance(data, str):
            return data
        return bytes(data).decode("utf-8", errors="replace")

    def remote_exists(self, remote_path: str) -> bool:
        result = self._exec_raw(
            f"test -f {shlex.quote(remote_path)}",
            cwd="/",
            timeout=30,
            write_log=False,
        )
        return result.returncode == 0

    def _create_sandbox(self) -> tuple[Any, Any]:
        Daytona, CreateSandboxFromSnapshotParams = _daytona_imports()
        config = _daytona_config(self.profile)
        daytona = Daytona()
        snapshot = config.get("snapshot")
        env_vars: dict[str, str] = {}
        if config.get("record"):
            env_vars["DAYTONA_RECORDINGS_DIR"] = "/work/recordings"
        params = None
        if snapshot or env_vars:
            params = CreateSandboxFromSnapshotParams(
                snapshot=str(snapshot) if snapshot else None,
                env_vars=env_vars or None,
                ephemeral=True,
            )
        create_timeout = int(config.get("create_timeout_s") or 120)
        sandbox = daytona.create(params, timeout=create_timeout)
        return daytona, sandbox

    def _upload_repo(self) -> None:
        if not self.repo_copy or not self.root:
            raise RuntimeError("Daytona sandbox has not been entered")
        archive = self.root / "repo.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            tar.add(self.repo_copy, arcname="repo")
        sandbox = self._require_sandbox()
        sandbox.fs.upload_file(str(archive), "/tmp/pithos-repo.tar.gz", timeout=1800)
        self._exec_raw(
            "rm -rf /work/repo && mkdir -p /work && tar -xzf /tmp/pithos-repo.tar.gz -C /work",
            cwd="/",
            timeout=1800,
        )

    def _start_computer_if_requested(self) -> None:
        computer = self.profile.verification.get("computer")
        computer = computer if isinstance(computer, dict) else {}
        config = _daytona_config(self.profile)
        if not computer.get("enabled") and not config.get("record"):
            return
        self._require_sandbox().computer_use.start()
        self._computer_started = True
        self._session["computer_use"] = {"enabled": True}
        self._write_session()
        self._append_computer_event("computer_started", {})
        if config.get("record"):
            label = str(config.get("recording_name") or f"pithos-{int(time.time())}")
            self._recording = self._require_sandbox().computer_use.recording.start(label)
            self._append_computer_event("recording_started", _object_to_dict(self._recording))
            _write_json(self.out_dir / "recording.json", _object_to_dict(self._recording))

    def _stop_recording(self) -> None:
        if self._recording is None or self._sandbox is None:
            return
        recording_id = _object_id(self._recording)
        if not recording_id:
            return
        try:
            stopped = self._sandbox.computer_use.recording.stop(recording_id)
            recording = _object_to_dict(stopped)
            self._append_computer_event("recording_stopped", recording)
            _write_json(self.out_dir / "recording.json", recording)
            target = self.out_dir / "recording.mp4"
            if hasattr(self._sandbox.computer_use.recording, "download"):
                self._sandbox.computer_use.recording.download(recording_id, str(target))
                if target.exists():
                    recording["download"] = str(target)
                    _write_json(self.out_dir / "recording.json", recording)
        except Exception as e:
            self._append_computer_event("recording_error", {"error": f"{type(e).__name__}: {e}"})
            _write_json(
                self.out_dir / "recording.json",
                {"id": recording_id, "error": f"{type(e).__name__}: {e}"},
            )

    def _exec_raw(
        self,
        command: str,
        *,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        timeout: int = 300,
        write_log: bool = True,
    ) -> CommandResult:
        sandbox = self._require_sandbox()
        start = time.time()
        response = sandbox.process.exec(command, cwd=cwd, env=env, timeout=timeout)
        result = CommandResult(
            command=command,
            returncode=int(getattr(response, "exit_code", 0) or 0),
            stdout=_response_stdout(response),
            stderr=_response_stderr(response),
            elapsed_s=time.time() - start,
        )
        if write_log:
            self._write_command_log(result, env or self.env())
        return result

    def _write_command_log(self, result: CommandResult, env: dict[str, str]) -> None:
        log_dir = self.out_dir / "sandbox"
        log_dir.mkdir(parents=True, exist_ok=True)
        idx = len(list(log_dir.glob("command-*.log")))
        path = log_dir / f"command-{idx}.log"
        path.write_text(
            f"$ {result.command}\n"
            f"exit={result.returncode} elapsed={result.elapsed_s:.3f}s\n\n"
            f"--- stdout ---\n{_redact(result.stdout, env)}\n\n"
            f"--- stderr ---\n{_redact(result.stderr, env)}\n",
            encoding="utf-8",
        )

    def _write_session(self) -> None:
        _write_json(self.out_dir / "computer-session.json", self._session)

    def _append_computer_event(self, event: str, data: dict[str, Any]) -> None:
        path = self.out_dir / "computer-events.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps({"event": event, "data": data}, sort_keys=True) + "\n")

    def _retain_sandbox(self) -> bool:
        config = _daytona_config(self.profile)
        return bool(config.get("retain") or config.get("debug_retain"))

    def _require_sandbox(self) -> Any:
        if self._sandbox is None:
            raise RuntimeError("Daytona sandbox has not been entered")
        return self._sandbox


class _RemoteProcess:
    def poll(self) -> int | None:
        return None

    def terminate(self) -> None:
        return None

    def wait(self, timeout: int | None = None) -> int:
        return 0

    def kill(self) -> None:
        return None


def _daytona_imports() -> tuple[Any, Any]:
    try:
        from daytona import Daytona, CreateSandboxFromSnapshotParams
    except ImportError as e:
        raise RuntimeError(
            "Daytona runtime sandbox requires the Daytona Python SDK; "
            "install the `daytona_sdk` package and set DAYTONA_API_KEY"
        ) from e
    return Daytona, CreateSandboxFromSnapshotParams


def _daytona_config(profile: AppRuntimeProfile) -> dict[str, Any]:
    config = profile.environment.get("daytona")
    return dict(config) if isinstance(config, dict) else {}


def _safe_daytona_config(profile: AppRuntimeProfile) -> dict[str, Any]:
    config = _daytona_config(profile)
    return {
        key: value
        for key, value in config.items()
        if "key" not in str(key).lower() and "token" not in str(key).lower()
    }


def _response_stdout(response: Any) -> str:
    artifacts = getattr(response, "artifacts", None)
    stdout = getattr(artifacts, "stdout", None)
    if stdout is not None:
        return str(stdout)
    result = getattr(response, "result", None)
    return "" if result is None else str(result)


def _response_stderr(response: Any) -> str:
    artifacts = getattr(response, "artifacts", None)
    stderr = getattr(artifacts, "stderr", None)
    return "" if stderr is None else str(stderr)


def _object_to_dict(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if is_dataclass(value):
        return {str(k): _jsonable(v) for k, v in asdict(value).items()}
    model_dump = getattr(value, "model_dump", None)
    if callable(model_dump):
        return {str(k): _jsonable(v) for k, v in model_dump().items()}
    data = {
        name: getattr(value, name)
        for name in dir(value)
        if not name.startswith("_") and not callable(getattr(value, name))
    }
    return {str(k): _jsonable(v) for k, v in data.items()}


def _jsonable(value: Any) -> Any:
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, list):
        return [_jsonable(item) for item in value]
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    return str(value)


def _object_id(value: Any) -> str | None:
    if isinstance(value, dict):
        raw = value.get("id") or value.get("recording_id")
    else:
        raw = getattr(value, "id", None) or getattr(value, "recording_id", None)
    return str(raw) if raw else None


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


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


def redact_daytona_command(text: str) -> str:
    """Expose a tiny helper for tests and future artifact filtering."""
    return re.sub(r"DAYTONA_API_KEY=[^ \n]+", "DAYTONA_API_KEY=<redacted>", text)
