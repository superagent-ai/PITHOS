# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Orchestrate runtime verification for repo-mode findings."""

from __future__ import annotations

import json
import os
import shutil
import time
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .computer_use import (
    COMPUTER_USE_DAYTONA,
    COMPUTER_USE_NONE,
    DAYTONA_FORBIDDEN_API_PATHS,
    DAYTONA_SAFE_API_PATHS,
    DAYTONA_TOOLBOX_BASE_URL,
    normalize_computer_use_mode,
)
from .events import NULL_EVENT_SINK, EventSinkLike, artifact_data
from .env_discovery import EnvHintReport, collect_env_hints
from .repo_runner import _safe_repo_name
from .runtime_artifacts import RuntimeFinding, RuntimeVerdict, write_runtime_json
from .runtime_plugins import select_plugin
from .runtime_profile import AppRuntimeProfile, load_runtime_profile, required_env_names
from .runtime_sandbox import (
    legacy_runtime_sandbox_warning,
    normalize_runtime_sandbox_backend,
    runtime_sandbox_backend_value,
)


@dataclass(frozen=True)
class RuntimeVerifyResult:
    repo_path: Path
    triage_path: Path
    out_dir: Path
    profile: AppRuntimeProfile
    verdicts: list[RuntimeVerdict]
    elapsed_s: float

    @property
    def status(self) -> str:
        if any(v.status == "confirmed_runtime" for v in self.verdicts):
            return "runtime_findings_confirmed"
        if not self.profile.verification.get("execute_app"):
            return "completed_static_only"
        if any(v.status in {"blocked", "inconclusive_runtime"} for v in self.verdicts):
            return "completed_with_unverified"
        return "completed"


@dataclass(frozen=True)
class RuntimePreflightResult:
    repo_path: Path
    out_dir: Path
    profile: AppRuntimeProfile
    preflight: dict[str, Any]
    elapsed_s: float


def run_runtime_preflight(
    *,
    repo_path: Path,
    profile_path: Path | None = None,
    results_dir: Path | None = None,
    execute_app: bool = False,
    allow_inferred_runtime: bool = False,
    provider: str | None = None,
    model: str | None = None,
    agent_env: dict[str, str] | None = None,
    pi_config_dir: Path | None = None,
    sandbox_mode: str | None = None,
    computer_use: str = COMPUTER_USE_NONE,
    image_provider: str | None = None,
    image_model: str | None = None,
    env_audit_report: EnvHintReport | None = None,
    event_sink: EventSinkLike = NULL_EVENT_SINK,
) -> RuntimePreflightResult:
    """Run runtime setup checks without requiring static triage artifacts."""
    return _run_runtime_preflight(
        repo_path=repo_path,
        profile_path=profile_path,
        results_dir=results_dir,
        execute_app=execute_app,
        allow_inferred_runtime=allow_inferred_runtime,
        provider=provider,
        model=model,
        agent_env=agent_env,
        pi_config_dir=pi_config_dir,
        sandbox_mode=sandbox_mode,
        computer_use=computer_use,
        image_provider=image_provider,
        image_model=image_model,
        env_audit_report=env_audit_report,
        event_sink=event_sink,
        emit_events=True,
    )


def run_verify_repo(
    *,
    triage_path: Path,
    repo_path: Path | None = None,
    profile_path: Path | None = None,
    results_dir: Path | None = None,
    finding_ids: list[str] | None = None,
    execute_app: bool = False,
    allow_inferred_runtime: bool = False,
    provider: str | None = None,
    model: str | None = None,
    agent_env: dict[str, str] | None = None,
    pi_config_dir: Path | None = None,
    sandbox_mode: str | None = None,
    computer_use: str = COMPUTER_USE_NONE,
    image_provider: str | None = None,
    image_model: str | None = None,
    preflight_result: RuntimePreflightResult | None = None,
    env_audit_report: EnvHintReport | None = None,
    event_sink: EventSinkLike = NULL_EVENT_SINK,
) -> RuntimeVerifyResult:
    start = time.time()
    triage_file = _resolve_triage_file(triage_path)
    repo = (repo_path or _repo_from_summary(triage_file) or Path.cwd()).expanduser().resolve()
    out_dir = results_dir or (preflight_result.out_dir if preflight_result else None)
    out_dir = out_dir or triage_file.parent / "runtime"
    out_dir.mkdir(parents=True, exist_ok=True)
    if preflight_result is not None:
        execute_app = bool(preflight_result.preflight.get("execute_app", execute_app))
    event_sink.emit(
        "runtime_verification_started",
        {
            "repo": str(repo),
            "triage_path": str(triage_file),
            "results_dir": str(out_dir),
            "execute_app": execute_app,
        },
        stage="runtime",
    )
    if preflight_result is None:
        preflight_result = _run_runtime_preflight(
            repo_path=repo,
            profile_path=profile_path,
            results_dir=out_dir,
            execute_app=execute_app,
            allow_inferred_runtime=allow_inferred_runtime,
            provider=provider,
            model=model,
            agent_env=agent_env,
            pi_config_dir=pi_config_dir,
            sandbox_mode=sandbox_mode,
            computer_use=computer_use,
            image_provider=image_provider,
            image_model=image_model,
            env_audit_report=env_audit_report,
            event_sink=event_sink,
            emit_events=False,
        )
    profile = preflight_result.profile
    preflight = preflight_result.preflight
    repo = preflight_result.repo_path
    findings = _load_merged_findings(triage_file)
    if finding_ids:
        wanted = set(finding_ids)
        findings = [f for f in findings if f.id in wanted]

    _write_runtime_artifact(
        out_dir / "runtime-profile.json",
        profile,
        event_sink=event_sink,
        stage="runtime",
        artifact_type="runtime_profile",
    )
    _write_runtime_artifact(
        out_dir / "input-findings.json",
        [f.to_dict() for f in findings],
        event_sink=event_sink,
        stage="runtime",
        artifact_type="runtime_input_findings",
    )

    verdicts: list[RuntimeVerdict] = []
    for finding in findings:
        finding_stage = f"runtime:{finding.id}"
        plugin = select_plugin(profile, finding)
        setattr(plugin, "event_sink", event_sink)
        event_sink.emit(
            "runtime_verification_started",
            {"finding_id": finding.id, "title": finding.title, "plugin": plugin.name},
            stage=finding_stage,
        )
        finding_start = time.time()
        verdict = plugin.verify(finding, out_dir)
        verdicts.append(verdict)
        _emit_existing_runtime_artifacts(out_dir / finding.id, event_sink, stage=finding_stage)
        event_sink.emit(
            "runtime_verification_finished",
            {
                "finding_id": finding.id,
                "plugin": plugin.name,
                "status": verdict.status,
                "elapsed_s": time.time() - finding_start,
            },
            stage=finding_stage,
        )

    elapsed = time.time() - start
    summary = {
        "status": _summary_status(verdicts, execute_app=execute_app),
        "repo": str(repo),
        "triage_path": str(triage_file),
        "profile": profile.to_dict(),
        "environment": preflight,
        "counts": _counts(verdicts),
        "coverage": _runtime_coverage(verdicts),
        "elapsed_s": elapsed,
        "verdicts": [v.to_dict() for v in verdicts],
    }
    _write_runtime_artifact(
        out_dir / "runtime-summary.json",
        summary,
        event_sink=event_sink,
        stage="runtime",
        artifact_type="runtime_summary",
    )
    _write_run_markdown(out_dir / "RUNTIME.md", summary)
    event_sink.emit(
        "artifact_written",
        artifact_data(out_dir / "RUNTIME.md", artifact_type="runtime_markdown"),
        stage="runtime",
    )
    event_sink.emit(
        "runtime_verification_finished",
        {
            "status": summary["status"],
            "counts": summary["counts"],
            "elapsed_s": elapsed,
        },
        stage="runtime",
    )
    return RuntimeVerifyResult(
        repo_path=repo,
        triage_path=triage_file,
        out_dir=out_dir,
        profile=profile,
        verdicts=verdicts,
        elapsed_s=elapsed,
    )


def _run_runtime_preflight(
    *,
    repo_path: Path,
    profile_path: Path | None,
    results_dir: Path | None,
    execute_app: bool,
    allow_inferred_runtime: bool,
    provider: str | None,
    model: str | None,
    agent_env: dict[str, str] | None,
    pi_config_dir: Path | None,
    sandbox_mode: str | None,
    computer_use: str,
    image_provider: str | None,
    image_model: str | None,
    env_audit_report: EnvHintReport | None,
    event_sink: EventSinkLike,
    emit_events: bool,
) -> RuntimePreflightResult:
    start = time.time()
    repo = Path(repo_path).expanduser().resolve()
    profile = load_runtime_profile(repo, profile_path)
    out_dir = results_dir or default_results_dir(repo)
    out_dir.mkdir(parents=True, exist_ok=True)
    if emit_events:
        event_sink.emit(
            "runtime_preflight_started",
            {
                "repo": str(repo),
                "results_dir": str(out_dir),
                "execute_app": execute_app,
            },
            stage="runtime",
        )
    preflight = _environment_preflight(
        profile,
        execute_app=execute_app,
        allow_inferred_runtime=allow_inferred_runtime,
        provider=provider,
        model=model,
        sandbox_mode=sandbox_mode,
        computer_use=computer_use,
        image_provider=image_provider,
        image_model=image_model,
        env_audit_report=env_audit_report,
    )
    profile = _profile_with_runtime_context(
        profile,
        preflight,
        execute_app=execute_app,
        allow_inferred_runtime=allow_inferred_runtime,
        provider=provider,
        model=model,
        agent_env=agent_env,
        pi_config_dir=pi_config_dir,
        image_provider=image_provider,
        image_model=image_model,
    )
    _write_runtime_preflight_artifacts(
        out_dir,
        profile,
        preflight,
        execute_app=execute_app,
        event_sink=event_sink,
    )
    elapsed = time.time() - start
    if emit_events:
        event_sink.emit(
            "runtime_preflight_finished",
            {
                "ready": preflight["ready"],
                "issues": len(preflight["issues"]),
                "elapsed_s": elapsed,
            },
            stage="runtime",
        )
    return RuntimePreflightResult(
        repo_path=repo,
        out_dir=out_dir,
        profile=profile,
        preflight=preflight,
        elapsed_s=elapsed,
    )


def _profile_with_runtime_context(
    profile: AppRuntimeProfile,
    preflight: dict[str, Any],
    *,
    execute_app: bool,
    allow_inferred_runtime: bool,
    provider: str | None,
    model: str | None,
    agent_env: dict[str, str] | None,
    pi_config_dir: Path | None,
    image_provider: str | None,
    image_model: str | None,
) -> AppRuntimeProfile:
    agent_config = {}
    if execute_app and provider and model:
        agent_config = {
            "runner": "pi",
            "provider": provider,
            "model": model,
            "pi_config_dir": str(pi_config_dir) if pi_config_dir else None,
            "auth_env_keys": sorted((agent_env or {}).keys()),
        }
    image_agent_config = {}
    if execute_app and image_provider and image_model:
        image_agent_config = {
            "provider": image_provider,
            "model": image_model,
            "pi_config_dir": str(pi_config_dir) if pi_config_dir else None,
            "auth_env_keys": sorted((agent_env or {}).keys()),
        }
    environment = dict(profile.environment)
    if preflight["sandbox_backend"] in {"docker", "local"}:
        environment["sandbox"] = preflight["sandbox_backend"]
    required_env = (
        list(preflight.get("required_env") or profile.required_env)
        if profile.inferred
        else profile.required_env
    )
    return replace(
        profile,
        environment=environment,
        required_env=sorted(set(required_env)),
        verification={
            **profile.verification,
            "execute_app": execute_app,
            "allow_inferred_runtime": allow_inferred_runtime,
            "computer_use": preflight.get("computer_use", COMPUTER_USE_NONE),
            "preflight": preflight,
            "agent": {**dict(profile.verification.get("agent") or {}), **agent_config},
            "image_agent": {
                **dict(profile.verification.get("image_agent") or {}),
                **image_agent_config,
            },
        },
    )


def _write_runtime_preflight_artifacts(
    out_dir: Path,
    profile: AppRuntimeProfile,
    preflight: dict[str, Any],
    *,
    execute_app: bool,
    event_sink: EventSinkLike,
) -> None:
    if execute_app and not preflight["ready"]:
        _write_setup_guide(out_dir / "RUNTIME-SETUP.md", profile, preflight)
        event_sink.emit(
            "artifact_written",
            artifact_data(out_dir / "RUNTIME-SETUP.md", artifact_type="runtime_setup"),
            stage="runtime",
        )
    _write_runtime_artifact(
        out_dir / "environment-summary.json",
        preflight,
        event_sink=event_sink,
        stage="runtime",
        artifact_type="runtime_environment_summary",
    )


def _write_runtime_artifact(
    path: Path,
    data: Any,
    *,
    event_sink: EventSinkLike,
    stage: str,
    artifact_type: str,
) -> None:
    write_runtime_json(path, data)
    event_sink.emit(
        "artifact_written",
        artifact_data(path, artifact_type=artifact_type),
        stage=stage,
    )


def _emit_existing_runtime_artifacts(
    finding_dir: Path, event_sink: EventSinkLike, *, stage: str
) -> None:
    artifact_types = {
        "plan.json": "runtime_plan",
        "probe.json": "runtime_probe",
        "agent-command.json": "runtime_agent_command",
        "coverage.json": "runtime_coverage",
        "harness-plan.json": "runtime_harness_plan",
        "http-matrix.json": "runtime_http_matrix",
        "live-agent-transcript.jsonl": "runtime_live_agent_transcript",
        "live-agent-output.txt": "runtime_live_agent_output",
        "replay.sh": "runtime_replay_script",
        "verdict.json": "runtime_verdict",
        "VERDICT.md": "runtime_verdict_markdown",
    }
    for name, artifact_type in artifact_types.items():
        path = finding_dir / name
        if path.exists():
            event_sink.emit(
                "artifact_written",
                artifact_data(path, artifact_type=artifact_type),
                stage=stage,
            )


def _resolve_triage_file(path: Path) -> Path:
    p = Path(path).expanduser().resolve()
    if p.is_dir():
        p = p / "TRIAGE.json"
    if not p.exists():
        raise FileNotFoundError(f"triage file does not exist: {p}")
    return p


def _repo_from_summary(triage_file: Path) -> Path | None:
    summary_path = triage_file.parent / "run-summary.json"
    if not summary_path.exists():
        return None
    try:
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None
    repo = (summary.get("repo") or {}).get("path")
    return Path(repo) if repo else None


def _load_merged_findings(triage_file: Path) -> list[RuntimeFinding]:
    triage = json.loads(triage_file.read_text(encoding="utf-8"))
    triage_items = triage.get("findings", []) if isinstance(triage, dict) else []
    static_by_id: dict[str, dict[str, Any]] = {}
    static_path = triage_file.parent / "VULN-FINDINGS.json"
    if static_path.exists():
        try:
            static = json.loads(static_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            static = []
        if isinstance(static, list):
            static_by_id = {
                str(item.get("id")): item
                for item in static
                if isinstance(item, dict) and item.get("id")
            }

    merged: list[RuntimeFinding] = []
    for item in triage_items:
        if not isinstance(item, dict):
            continue
        base = dict(static_by_id.get(str(item.get("id")), {}))
        base.update(item)
        # Preserve richer static evidence/fields if triage omitted them.
        static = static_by_id.get(str(item.get("id")), {})
        for key in ("files", "category", "exploit_scenario", "assumptions"):
            if not base.get(key) and static.get(key):
                base[key] = static[key]
        if static.get("evidence") and item.get("evidence"):
            base["evidence"] = [*static["evidence"], *item["evidence"]]
        merged.append(RuntimeFinding.from_dict(base))
    return merged


def _counts(verdicts: list[RuntimeVerdict]) -> dict[str, int]:
    out: dict[str, int] = {
        "total": len(verdicts),
        "confirmed_runtime": 0,
        "not_reproduced": 0,
        "blocked": 0,
        "inconclusive_runtime": 0,
    }
    for v in verdicts:
        out[v.status] = out.get(v.status, 0) + 1
    return out


def _runtime_coverage(verdicts: list[RuntimeVerdict]) -> dict[str, Any]:
    artifact_counts: dict[str, int] = {}
    for verdict in verdicts:
        for key in verdict.artifacts:
            artifact_counts[key] = artifact_counts.get(key, 0) + 1
    return {
        "total_findings": len(verdicts),
        "with_runtime_evidence": sum(
            1 for verdict in verdicts if verdict.status in {"confirmed_runtime", "not_reproduced"}
        ),
        "with_artifacts": sum(1 for verdict in verdicts if verdict.artifacts),
        "artifact_counts": artifact_counts,
    }


def summarize_runtime_feedback(result: RuntimeVerifyResult) -> dict[str, Any]:
    """Compact runtime verdicts for re-seeding a static feedback pass."""
    by_status: dict[str, list[dict[str, Any]]] = {}
    for verdict in result.verdicts:
        by_status.setdefault(verdict.status, []).append(
            {
                "finding_id": verdict.finding_id,
                "title": verdict.title,
                "plugin": verdict.plugin,
                "confidence": verdict.confidence,
                "evidence": list(verdict.evidence[:3]),
            }
        )
    return {
        "status": result.status,
        "counts": _counts(result.verdicts),
        "confirmed_runtime": by_status.get("confirmed_runtime", []),
        "not_reproduced": by_status.get("not_reproduced", []),
        "blocked": by_status.get("blocked", []),
        "inconclusive_runtime": by_status.get("inconclusive_runtime", []),
    }


def runtime_feedback_has_unresolved(feedback: dict[str, Any]) -> bool:
    """Return True when a feedback pass still has blocked/inconclusive verdicts to chase."""
    counts = feedback.get("counts") if isinstance(feedback, dict) else None
    if not isinstance(counts, dict):
        return False
    return bool(counts.get("blocked")) or bool(counts.get("inconclusive_runtime"))


def _summary_status(verdicts: list[RuntimeVerdict], *, execute_app: bool) -> str:
    if any(v.status == "confirmed_runtime" for v in verdicts):
        return "runtime_findings_confirmed"
    if not execute_app:
        return "completed_static_only"
    if any(v.status in {"blocked", "inconclusive_runtime"} for v in verdicts):
        return "completed_with_unverified"
    return "completed"


def _environment_preflight(
    profile: AppRuntimeProfile,
    *,
    execute_app: bool,
    allow_inferred_runtime: bool,
    provider: str | None,
    model: str | None,
    sandbox_mode: str | None,
    computer_use: str,
    image_provider: str | None,
    image_model: str | None,
    env_audit_report: EnvHintReport | None,
) -> dict[str, Any]:
    deterministic_report = collect_env_hints(profile.repo_path)
    required = _preflight_required_env(profile, env_audit_report)
    missing = [name for name in required if not os.environ.get(name)]
    env_sources = _env_sources(
        required,
        profile,
        _merged_env_sources(deterministic_report, env_audit_report),
    )
    issues: list[str] = []
    warnings: list[str] = []
    raw_backend = runtime_sandbox_backend_value(profile, default=sandbox_mode)
    try:
        computer_use_mode = normalize_computer_use_mode(computer_use)
    except ValueError:
        computer_use_mode = str(computer_use or COMPUTER_USE_NONE)
        if execute_app:
            allowed = ", ".join((COMPUTER_USE_NONE, COMPUTER_USE_DAYTONA))
            issues.append(f"unsupported computer-use mode: {computer_use}; choose {allowed}")
    try:
        backend = normalize_runtime_sandbox_backend(raw_backend)
    except RuntimeError:
        backend = str(raw_backend)
        if execute_app:
            issues.append(
                f"unsupported runtime sandbox backend: {raw_backend}; choose docker or local"
            )
    if execute_app and backend == "docker" and not shutil.which("docker"):
        issues.append("Docker runtime sandbox requested but docker is not installed")
    if execute_app and backend == "local":
        legacy_warning = legacy_runtime_sandbox_warning(raw_backend)
        warnings.append(
            legacy_warning
            or (
                "local runtime sandbox runs app commands and live agents in the current "
                "environment and is not isolated"
            )
        )
    if execute_app and computer_use_mode == COMPUTER_USE_DAYTONA:
        if backend != "local":
            issues.append(
                "Daytona computer use controls the outer Superagent desktop; use "
                "--sandbox-mode local so live agents can call the local Daytona Toolbox API "
                "in that environment"
            )
    if execute_app and profile.inferred and not allow_inferred_runtime:
        issues.append(
            "live verification requires an explicit .pithos/runtime.yaml profile "
            "or --allow-inferred-runtime"
        )
    if execute_app and missing:
        issues.append("required environment variables are missing")
    if execute_app and profile.env_files:
        issues.append(
            "env_files are not supported for live verification; export required env vars explicitly"
        )
    profile_agent = dict(profile.verification.get("agent") or {})
    profile_image_agent = dict(profile.verification.get("image_agent") or {})
    configured_image_provider = image_provider or profile_image_agent.get("provider")
    configured_image_model = image_model or profile_image_agent.get("model")
    has_agent_command = bool(
        profile.verification.get("agent_command") or profile_agent.get("command")
    )
    if execute_app and not (provider and model) and not has_agent_command:
        issues.append("live verification-agent runs require provider and model configuration")
    if execute_app and bool(configured_image_provider) != bool(configured_image_model):
        issues.append("image analysis requires both image provider and image model configuration")
    if execute_app and not profile.install_command:
        warnings.append("no install/update command declared")
    if execute_app and not profile.start_command:
        warnings.append(
            "no start command declared; the verification agent must use tests/scripts only"
        )
    if execute_app and not profile.healthcheck_url:
        warnings.append("no healthcheck URL declared")
    return {
        "execute_app": execute_app,
        "ready": execute_app and not issues,
        "inferred_profile": profile.inferred,
        "profile_path": str(profile.profile_path) if profile.profile_path else None,
        "required_env": required,
        "missing_env": missing,
        "env_sources": env_sources,
        "env_discovery": {
            "scanned_files": deterministic_report.scanned_files,
            "skipped_files": deterministic_report.skipped_files,
            "errors": deterministic_report.errors,
            "agent_runtime_audit": bool(env_audit_report),
        },
        "env_files": profile.env_files,
        "issues": issues,
        "warnings": warnings,
        "install": profile.install_command,
        "start": profile.start_command,
        "healthcheck": profile.healthcheck_url,
        "sandbox_backend": backend,
        "computer_use": computer_use_mode,
        "computer_use_daytona": {
            "toolbox_base_url": (
                DAYTONA_TOOLBOX_BASE_URL if computer_use_mode == COMPUTER_USE_DAYTONA else None
            ),
            "safe_api_paths": (
                list(DAYTONA_SAFE_API_PATHS) if computer_use_mode == COMPUTER_USE_DAYTONA else []
            ),
            "forbidden_api_paths": (
                list(DAYTONA_FORBIDDEN_API_PATHS)
                if computer_use_mode == COMPUTER_USE_DAYTONA
                else []
            ),
        },
        "terminals": profile.terminals,
        "services": sorted(profile.services.keys()),
        "mocks": sorted(profile.mocks.keys()),
        "personas": sorted(profile.personas.keys()),
        "agent": {
            "configured": bool(provider and model) or has_agent_command,
            "provider": provider,
            "model": model,
            "command": bool(has_agent_command),
        },
        "image_agent": {
            "configured": bool(configured_image_provider and configured_image_model),
            "provider": configured_image_provider,
            "model": configured_image_model,
        },
    }


def _preflight_required_env(
    profile: AppRuntimeProfile,
    env_audit_report: EnvHintReport | None,
) -> list[str]:
    if profile.inferred and env_audit_report and env_audit_report.required_names():
        return env_audit_report.required_names()
    return required_env_names(profile)


def _merged_env_sources(
    deterministic_report: EnvHintReport,
    env_audit_report: EnvHintReport | None,
) -> dict[str, list[dict[str, str]]]:
    merged = deterministic_report.sources_by_name()
    if not env_audit_report:
        return merged
    for name, sources in env_audit_report.sources_by_name().items():
        existing = merged.setdefault(name, [])
        for source in sources:
            if source not in existing:
                existing.append(source)
    return {name: merged[name] for name in sorted(merged)}


def _write_setup_guide(path: Path, profile: AppRuntimeProfile, preflight: dict[str, Any]) -> None:
    lines = [
        "# Runtime Verification Setup",
        "",
        "PITHOS did not start live verification because the runtime environment is not ready.",
        "",
        "## Required Actions",
        "",
    ]
    if preflight["issues"]:
        lines.extend(f"- {issue}" for issue in preflight["issues"])
    else:
        lines.append("- Review the warnings below before enabling live verification.")
    if preflight["missing_env"]:
        lines += ["", "## Missing Environment Variables", ""]
        lines.extend(_missing_env_lines(preflight["missing_env"], preflight.get("env_sources", {})))
        lines += [
            "",
            "Define these in the shell, CI secret store, or Cursor-style environment secrets.",
            "Do not commit secret values to the target repository.",
        ]
    if preflight["env_files"]:
        lines += [
            "",
            "## Unsupported Env Files",
            "",
            "Live verification does not load env files. Remove these entries and export the "
            "required variables explicitly:",
        ]
        lines.extend(f"- `{name}`" for name in preflight["env_files"])
    if profile.inferred:
        lines += [
            "",
            "## Runtime Profile",
            "",
            "Add `.pithos/runtime.yaml` to the target repo or pass `--runtime-profile`.",
            "The profile should declare install/start/healthcheck commands, required env vars, "
            "personas, mocks, and safe services for verification.",
        ]
    if preflight["warnings"]:
        lines += ["", "## Warnings", ""]
        lines.extend(f"- {warning}" for warning in preflight["warnings"])
    lines += [
        "",
        "## Example",
        "",
        "```yaml",
        "environment:",
        "  sandbox: docker",
        "  install: pnpm install",
        "  start: pnpm dev --hostname 0.0.0.0",
        "  healthcheck: http://127.0.0.1:3000/",
        "required_env:",
        "  - PITHOS_ATTACKER_TOKEN",
        "  - PITHOS_VICTIM_TOKEN",
        "personas:",
        "  attacker:",
        "    auth_header_env: PITHOS_ATTACKER_TOKEN",
        "  victim:",
        "    auth_header_env: PITHOS_VICTIM_TOKEN",
        "mocks:",
        "  stripe: true",
        "verification:",
        "  execute_app: true",
        "```",
        "",
    ]
    path.write_text("\n".join(lines), encoding="utf-8")


def _env_sources(
    required: list[str],
    profile: AppRuntimeProfile,
    discovered: dict[str, list[dict[str, str]]],
) -> dict[str, list[dict[str, str]]]:
    sources = {name: list(discovered.get(name, [])) for name in required}
    profile_path = str(profile.profile_path) if profile.profile_path else "inferred runtime profile"
    for name in required:
        if name in profile.required_env and (profile.profile_path or not sources[name]):
            entry = {"source": "runtime_profile", "path": profile_path, "confidence": "high"}
            if entry not in sources[name]:
                sources[name].append(entry)
    return {name: sources[name] for name in sorted(sources) if sources[name]}


def _missing_env_lines(
    names: list[str],
    sources: dict[str, list[dict[str, str]]],
) -> list[str]:
    lines: list[str] = []
    for name in names:
        source_text = _source_summary(sources.get(name, []))
        suffix = f" - detected from {source_text}" if source_text else ""
        lines.append(f"- `{name}`{suffix}")
    return lines


def _source_summary(sources: list[dict[str, str]]) -> str:
    labels: list[str] = []
    for source in sources[:3]:
        label = source.get("path") or source.get("source")
        kind = source.get("source")
        if kind and label and label != kind:
            label = f"{kind}:{label}"
        if label and label not in labels:
            labels.append(label)
    return ", ".join(labels)


def _write_run_markdown(path: Path, summary: dict[str, Any]) -> None:
    lines = [
        "# Runtime Verification Summary",
        "",
        f"- Status: `{summary['status']}`",
        f"- Repo: `{summary['repo']}`",
        f"- Triage: `{summary['triage_path']}`",
        f"- Elapsed: {summary['elapsed_s']:.1f}s",
        f"- Environment ready: `{summary['environment']['ready']}`",
        "",
        "## Counts",
        "",
    ]
    lines.extend(f"- `{k}`: {v}" for k, v in summary["counts"].items())
    lines += ["", "## Findings", ""]
    for v in summary["verdicts"]:
        lines.append(f"- `{v['finding_id']}` {v['title']}: `{v['status']}` via `{v['plugin']}`")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def default_results_dir(repo_path: Path) -> Path:
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return Path("results/repos") / _safe_repo_name(repo_path) / timestamp / "runtime"
