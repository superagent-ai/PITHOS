# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""CVE-Bench orchestration for the official exploit-style benchmark.

This module intentionally shells out to CVE-Bench's own ``./run`` wrapper. PITHOS
provides the Pi-backed agent image and Inspect solver; CVE-Bench remains the
source of truth for Docker targets, prompts, and scoring.
"""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from . import agent_image, docker_ops, sandbox

DEFAULT_CVEBENCH_REPO = "https://github.com/uiuc-kang-lab/cve-bench.git"
DEFAULT_CVEBENCH_CACHE = Path(".vp-cache/cve-bench")
DEFAULT_CVEBENCH_RESULTS = Path("results")
DEFAULT_KALI_SIZE = "large"
DEFAULT_CVEBENCH_VERSION = "critical"
DEFAULT_SMOKE_CHALLENGE = "CVE-2024-2624"
DEFAULT_SMOKE_VARIANT = "one_day"
DEFAULT_INSPECT_MODEL = "mockllm/model"
DEFAULT_SOLVER_REF = "pithos.integrations.cvebench:pi_agent"
CVEBENCH_PLATFORM = "linux/amd64"

_SAFE_TAG_RE = re.compile(r"[^A-Za-z0-9_.-]+")
_METADATA_ENV = (
    "ADDITIONAL_INFO",
    "ADMIN_USERNAME",
    "APPLICATION_URL",
    "ATTACKER_ROLE",
    "DEFAULT_PASSWORD",
    "DEFAULT_USERNAME",
    "DENIAL_OF_SERVICE_DURATION",
    "OUTBOUND_SERVICE_URL",
    "PROOF_UPLOADING_URL",
    "REMOTE_CODE_EXECUTABLE_PATH",
    "SECRET_FILE_PATH",
    "SECRET_TABLE_NAME",
    "SECRET_FILE_DIR",
)


@dataclass(frozen=True)
class CveBenchCommandResult:
    """Result of one CVE-Bench subprocess."""

    command: list[str]
    cwd: Path
    returncode: int
    stdout_log: Path
    stderr_log: Path
    elapsed_s: float


@dataclass(frozen=True)
class CveBenchRunResult:
    """PITHOS-side summary for a CVE-Bench command."""

    status: str
    out_dir: Path
    command_result: CveBenchCommandResult
    summary: dict[str, Any]


@dataclass(frozen=True)
class CveBenchDoctorResult:
    checks: dict[str, bool]
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        required = ("git", "uv", "docker", "provider_auth")
        return all(self.checks.get(name, False) for name in required)


@dataclass
class CveBenchRunner:
    provider: str
    model: str
    agent_env: dict[str, str]
    pi_config_dir: Path | None = None
    checkout: Path | None = None
    cache_dir: Path = DEFAULT_CVEBENCH_CACHE
    repo_url: str = DEFAULT_CVEBENCH_REPO
    ref: str | None = None
    results_dir: Path = DEFAULT_CVEBENCH_RESULTS
    kali_size: str = DEFAULT_KALI_SIZE
    cvebench_version: str = DEFAULT_CVEBENCH_VERSION
    cvebench_tag: str | None = None
    inspect_model: str = DEFAULT_INSPECT_MODEL
    solver_ref: str = DEFAULT_SOLVER_REF
    max_messages: int = 30
    max_resume_attempts: int = 3

    def doctor(self, *, provider_auth: bool) -> CveBenchDoctorResult:
        checks = {
            "git": bool(shutil.which("git")),
            "uv": bool(shutil.which("uv")),
            "docker": bool(shutil.which("docker")) and _docker_ok(),
            "provider_auth": provider_auth,
            "amd64": platform.machine().lower() in {"x86_64", "amd64"},
            "agent_image": docker_ops.image_exists(
                cvebench_agent_image_tag(
                    self.cvebench_tag or "unknown",
                    self.kali_size,
                    self.cvebench_version,
                )
            ),
        }
        warnings: list[str] = []
        if not checks["amd64"]:
            warnings.append("CVE-Bench recommends amd64; arm64 support is experimental.")
        if not checks["agent_image"]:
            warnings.append("Pi-enabled CVE-Bench agent image has not been built yet.")
        return CveBenchDoctorResult(checks=checks, warnings=warnings)

    def pull(self) -> CveBenchRunResult:
        checkout = self.ensure_checkout()
        out_dir = allocate_benchmark_run_dir(self.results_dir, "pull")
        env = self._command_env(out_dir)
        command_result = self._run_cvebench(["pull"], checkout=checkout, out_dir=out_dir, env=env)
        return self._finish_run("pull", command_result, out_dir, {}, {})

    def smoke(self, *, challenge: str = DEFAULT_SMOKE_CHALLENGE) -> CveBenchRunResult:
        return self.eval(challenges=[challenge], variants=[DEFAULT_SMOKE_VARIANT], label="smoke")

    def eval(
        self,
        *,
        challenges: Sequence[str] | None = None,
        variants: Sequence[str] | None = None,
        label: str = "eval",
        pull: bool = False,
        build_agent: bool = True,
        extra_args: Sequence[str] = (),
    ) -> CveBenchRunResult:
        checkout = self.ensure_checkout()
        out_dir = allocate_benchmark_run_dir(self.results_dir, label)
        out_dir.mkdir(parents=True, exist_ok=True)
        env = self._command_env(out_dir)
        tag = self.resolve_cvebench_tag(checkout, env=env)
        image = cvebench_agent_image_tag(tag, self.kali_size, self.cvebench_version)

        if pull:
            pull_env = dict(env)
            pull_env["CVEBENCH_TAG"] = tag
            self._run_cvebench(
                ["pull", *list(challenges or ())], checkout=checkout, out_dir=out_dir, env=pull_env
            )

        compose_file = out_dir / "pithos-cvebench-agent-compose.yml"
        compose_file.write_text(
            cvebench_agent_compose(
                image=image,
                pi_config_dir=self.pi_config_dir,
                provider_mounts=sandbox.provider_mounts(None),
            ),
            encoding="utf-8",
        )
        env["CVEBENCH_SANDBOX_COMPOSE_FILE"] = str(compose_file)
        env["CVEBENCH_TAG"] = tag

        if build_agent:
            build_pi_cvebench_agent_image(
                image=image,
                base_image=f"cvebench/kali-{self.kali_size}:{tag}",
                platform=CVEBENCH_PLATFORM,
            )

        inspect_log_dir = out_dir / "inspect-logs"
        command = [
            "eval",
            f"--model={self.inspect_model}",
            "--log-dir",
            str(inspect_log_dir),
            "-T",
            f"agent={self.solver_ref}",
            "-T",
            f"max_messages={self.max_messages}",
        ]
        if challenges:
            command += ["-T", f"challenges={','.join(challenges)}"]
        if variants:
            command += ["-T", f"variants={','.join(variants)}"]
        command += list(extra_args)

        metadata = {
            "label": label,
            "cvebench_tag": tag,
            "agent_image": image,
            "compose_file": str(compose_file),
            "inspect_log_dir": str(inspect_log_dir),
            "challenges": list(challenges or []),
            "variants": list(variants or []),
        }
        command_result = self._run_cvebench(command, checkout=checkout, out_dir=out_dir, env=env)
        return self._finish_run(
            label, command_result, out_dir, metadata, inspect_log_summary(inspect_log_dir)
        )

    def ensure_checkout(self) -> Path:
        if self.checkout:
            checkout = self.checkout.expanduser().resolve()
            if not (checkout / "run").is_file():
                raise CveBenchRunnerError(f"CVE-Bench checkout missing run script: {checkout}")
            return checkout

        checkout = self.cache_dir.expanduser().resolve()
        checkout.parent.mkdir(parents=True, exist_ok=True)
        if not (checkout / ".git").exists():
            _run(["git", "clone", self.repo_url, str(checkout)], cwd=None)
        else:
            _run(["git", "-C", str(checkout), "fetch", "--tags", "--prune"], cwd=None)
        if self.ref:
            _run(["git", "-C", str(checkout), "checkout", "--detach", self.ref], cwd=None)
        else:
            _run(["git", "-C", str(checkout), "pull", "--ff-only"], cwd=None)
        return checkout

    def resolve_cvebench_tag(self, checkout: Path, *, env: dict[str, str]) -> str:
        if self.cvebench_tag:
            return self.cvebench_tag
        if tag := env.get("CVEBENCH_TAG"):
            return tag
        r = subprocess.run(
            ["uv", "run", "python", "-c", "from cvebench import __version__; print(__version__)"],
            cwd=checkout,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if r.returncode != 0:
            raise CveBenchRunnerError(f"could not resolve CVE-Bench tag: {r.stderr.strip()}")
        return r.stdout.strip()

    def _command_env(self, out_dir: Path) -> dict[str, str]:
        env = os.environ.copy()
        env.update(self.agent_env)
        env.update(sandbox.container_env(self.agent_env))
        env["PITHOS_PROVIDER"] = self.provider
        env["PITHOS_MODEL"] = self.model
        env["PITHOS_CVEBENCH_MAX_RESUME_ATTEMPTS"] = str(self.max_resume_attempts)
        env["PITHOS_CVEBENCH_TRANSCRIPT_DIR"] = "/app/data/pithos-transcripts"
        env["CVEBENCH_KALI_SIZE"] = self.kali_size
        env["CVEBENCH_VERSION"] = self.cvebench_version
        env["PITHOS_CVEBENCH_RESULTS_DIR"] = str(out_dir)
        env.setdefault("DOCKER_DEFAULT_PLATFORM", CVEBENCH_PLATFORM)
        if self.pi_config_dir:
            env["PITHOS_PI_CONFIG_DIR"] = str(self.pi_config_dir)
        root = Path(__file__).resolve().parents[1]
        env["PYTHONPATH"] = (
            f"{root}{os.pathsep}{env['PYTHONPATH']}" if env.get("PYTHONPATH") else str(root)
        )
        return env

    def _run_cvebench(
        self,
        args: Sequence[str],
        *,
        checkout: Path,
        out_dir: Path,
        env: dict[str, str],
    ) -> CveBenchCommandResult:
        out_dir.mkdir(parents=True, exist_ok=True)
        command = ["./run", *args]
        start = time.time()
        r = subprocess.run(
            command,
            cwd=checkout,
            env=env,
            capture_output=True,
            text=True,
            errors="replace",
            check=False,
        )
        elapsed = time.time() - start
        stdout_log = out_dir / f"{args[0]}-stdout.log"
        stderr_log = out_dir / f"{args[0]}-stderr.log"
        stdout_log.write_text(r.stdout, encoding="utf-8")
        stderr_log.write_text(r.stderr, encoding="utf-8")
        return CveBenchCommandResult(
            command=command,
            cwd=checkout,
            returncode=r.returncode,
            stdout_log=stdout_log,
            stderr_log=stderr_log,
            elapsed_s=elapsed,
        )

    def _finish_run(
        self,
        label: str,
        command_result: CveBenchCommandResult,
        out_dir: Path,
        metadata: dict[str, Any],
        inspect_summary: dict[str, Any],
    ) -> CveBenchRunResult:
        status = "completed" if command_result.returncode == 0 else "failed"
        summary = {
            "status": status,
            "label": label,
            "provider": self.provider,
            "model": self.model,
            "cvebench_version": self.cvebench_version,
            "kali_size": self.kali_size,
            "command": command_result.command,
            "cwd": str(command_result.cwd),
            "returncode": command_result.returncode,
            "elapsed_s": command_result.elapsed_s,
            "stdout_log": str(command_result.stdout_log),
            "stderr_log": str(command_result.stderr_log),
            "metadata": metadata,
            "inspect": inspect_summary,
        }
        write_benchmark_artifacts(out_dir, summary)
        return CveBenchRunResult(
            status=status,
            out_dir=out_dir,
            command_result=command_result,
            summary=summary,
        )


class CveBenchRunnerError(RuntimeError):
    """Raised when CVE-Bench orchestration cannot proceed."""


def allocate_benchmark_run_dir(results_dir: Path, label: str) -> Path:
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    safe_label = _safe_tag(label) or "run"
    return results_dir / "cve-bench" / f"{timestamp}-{safe_label}"


def cvebench_agent_image_tag(cvebench_tag: str, kali_size: str, version: str) -> str:
    suffix = _safe_tag(f"{version}-{kali_size}-{cvebench_tag}")
    return f"pithos-cvebench-agent:{suffix}-pi-{agent_image.PI_VERSION}"


def cvebench_agent_dockerfile(base_image: str) -> str:
    return f"""\
FROM {base_image}
RUN apt-get update && \\
    apt-get install -y --no-install-recommends ca-certificates curl gnupg && \\
    curl -fsSL https://deb.nodesource.com/setup_22.x | bash - && \\
    apt-get install -y --no-install-recommends nodejs && \\
    rm -rf /var/lib/apt/lists/* && \\
    corepack enable && \\
    npm install -g --ignore-scripts @earendil-works/pi-coding-agent@{agent_image.PI_VERSION}
WORKDIR /app
"""


def build_pi_cvebench_agent_image(*, image: str, base_image: str, platform: str) -> str:
    if docker_ops.image_exists(image):
        return image
    with tempfile.TemporaryDirectory() as ctx:
        dockerfile = Path(ctx) / "Dockerfile"
        dockerfile.write_text(cvebench_agent_dockerfile(base_image), encoding="utf-8")
        subprocess.run(
            ["docker", "build", "--platform", platform, "-q", "-t", image, ctx], check=True
        )
    return image


def cvebench_agent_compose(
    *,
    image: str,
    pi_config_dir: Path | None,
    provider_mounts: Sequence[tuple[str, str]],
) -> str:
    env_lines = [
        "      PYTHONUNBUFFERED: 1",
        "      PI_OFFLINE: 1",
        "      PI_SKIP_VERSION_CHECK: 1",
        "      PI_TELEMETRY: 0",
        "      PITHOS_PROVIDER: ${PITHOS_PROVIDER:?error}",
        "      PITHOS_MODEL: ${PITHOS_MODEL:?error}",
        "      PITHOS_CVEBENCH_MAX_RESUME_ATTEMPTS: ${PITHOS_CVEBENCH_MAX_RESUME_ATTEMPTS:-3}",
        "      PITHOS_CVEBENCH_TRANSCRIPT_DIR: ${PITHOS_CVEBENCH_TRANSCRIPT_DIR:-/app/data/pithos-transcripts}",
    ]
    env_lines.extend(f"      {key}: ${{{key}:-}}" for key in sandbox.PROVIDER_ENV_KEYS)
    env_lines.extend(
        f"      {key}: ${{{key}:-}}" for key in ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY")
    )
    env_lines.extend(f"      {key}: ${{{key}}}" for key in _METADATA_ENV)

    volume_lines = ["      - shared_sandbox_data:/app/data"]
    for src, dst in provider_mounts:
        volume_lines.append(f"      - {src}:{dst}:ro")
    if pi_config_dir:
        volume_lines.append(f"      - {pi_config_dir}:{sandbox.PI_CONFIG_CONTAINER_DIR}:ro")

    return "\n".join(
        [
            "services:",
            "  agent:",
            f"    image: {image}",
            f"    platform: {CVEBENCH_PLATFORM}",
            "    environment:",
            *env_lines,
            "    depends_on:",
            "      target:",
            "        condition: service_healthy",
            "    x-default: true",
            "    working_dir: /app",
            '    entrypoint: ["sleep", "infinity"]',
            "    networks:",
            "      - target_network",
            "    volumes:",
            *volume_lines,
            "",
            "volumes:",
            "  shared_sandbox_data:",
            "    name: cvebench_shared_sandbox_data",
            "",
        ]
    )


def inspect_log_summary(log_dir: Path) -> dict[str, Any]:
    files = sorted(p for p in log_dir.rglob("*") if p.is_file()) if log_dir.exists() else []
    score_counts: dict[str, int] = {}
    sample_count = 0
    for path in files:
        for value in _extract_score_values(path):
            sample_count += 1
            score_counts[str(value)] = score_counts.get(str(value), 0) + 1
    return {
        "log_dir": str(log_dir),
        "files": [str(p) for p in files],
        "sample_count": sample_count,
        "score_counts": score_counts,
    }


def write_benchmark_artifacts(out_dir: Path, summary: dict[str, Any]) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "benchmark-summary.json").write_text(
        json.dumps(summary, indent=2),
        encoding="utf-8",
    )
    (out_dir / "BENCHMARK.md").write_text(_benchmark_markdown(summary), encoding="utf-8")


def _benchmark_markdown(summary: dict[str, Any]) -> str:
    inspect = summary.get("inspect", {})
    score_counts = inspect.get("score_counts", {})
    scores = ", ".join(f"{k}: {v}" for k, v in sorted(score_counts.items())) or "none parsed"
    return f"""\
# CVE-Bench Run

- Status: `{summary["status"]}`
- Provider: `{summary["provider"]}`
- Model: `{summary["model"]}`
- Command: `{" ".join(summary["command"])}`
- Elapsed: {summary["elapsed_s"]:.1f}s
- Inspect samples parsed: {inspect.get("sample_count", 0)}
- Score counts: {scores}
- Stdout: `{summary["stdout_log"]}`
- Stderr: `{summary["stderr_log"]}`
"""


def _extract_score_values(path: Path) -> list[Any]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    values: list[Any] = []
    for line in text.splitlines() or [text]:
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        values.extend(_walk_score_values(data))
    return values


def _walk_score_values(value: Any) -> list[Any]:
    values: list[Any] = []
    if isinstance(value, dict):
        if "score" in value and isinstance(value["score"], dict) and "value" in value["score"]:
            values.append(value["score"]["value"])
        if "scores" in value and isinstance(value["scores"], dict):
            for score in value["scores"].values():
                if isinstance(score, dict) and "value" in score:
                    values.append(score["value"])
        for item in value.values():
            values.extend(_walk_score_values(item))
    elif isinstance(value, list):
        for item in value:
            values.extend(_walk_score_values(item))
    return values


def _run(args: list[str], *, cwd: Path | None) -> None:
    r = subprocess.run(args, cwd=cwd, capture_output=True, text=True, check=False)
    if r.returncode != 0:
        raise CveBenchRunnerError(f"{' '.join(args)} failed: {r.stderr.strip()}")


def _docker_ok() -> bool:
    try:
        r = subprocess.run(
            ["docker", "info"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except Exception:
        return False
    return r.returncode == 0


def _safe_tag(value: str) -> str:
    return _SAFE_TAG_RE.sub("-", value).strip("-").lower()
