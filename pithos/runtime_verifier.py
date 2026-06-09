# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Orchestrate runtime verification for repo-mode findings."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .repo_runner import _safe_repo_name
from .runtime_artifacts import RuntimeFinding, RuntimeVerdict, write_runtime_json
from .runtime_plugins import select_plugin
from .runtime_profile import AppRuntimeProfile, load_runtime_profile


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


def run_verify_repo(
    *,
    triage_path: Path,
    repo_path: Path | None = None,
    profile_path: Path | None = None,
    results_dir: Path | None = None,
    finding_ids: list[str] | None = None,
    execute_app: bool = False,
) -> RuntimeVerifyResult:
    start = time.time()
    triage_file = _resolve_triage_file(triage_path)
    repo = (repo_path or _repo_from_summary(triage_file) or Path.cwd()).expanduser().resolve()
    profile = load_runtime_profile(repo, profile_path)
    profile = replace(
        profile,
        verification={**profile.verification, "execute_app": execute_app},
    )
    findings = _load_merged_findings(triage_file)
    if finding_ids:
        wanted = set(finding_ids)
        findings = [f for f in findings if f.id in wanted]

    out_dir = results_dir or triage_file.parent / "runtime"
    out_dir.mkdir(parents=True, exist_ok=True)
    write_runtime_json(out_dir / "runtime-profile.json", profile)
    write_runtime_json(out_dir / "input-findings.json", [f.to_dict() for f in findings])

    verdicts: list[RuntimeVerdict] = []
    for finding in findings:
        plugin = select_plugin(profile, finding)
        verdict = plugin.verify(finding, out_dir)
        verdicts.append(verdict)

    elapsed = time.time() - start
    summary = {
        "status": _summary_status(verdicts, execute_app=execute_app),
        "repo": str(repo),
        "triage_path": str(triage_file),
        "profile": profile.to_dict(),
        "counts": _counts(verdicts),
        "elapsed_s": elapsed,
        "verdicts": [v.to_dict() for v in verdicts],
    }
    write_runtime_json(out_dir / "runtime-summary.json", summary)
    _write_run_markdown(out_dir / "RUNTIME.md", summary)
    return RuntimeVerifyResult(
        repo_path=repo,
        triage_path=triage_file,
        out_dir=out_dir,
        profile=profile,
        verdicts=verdicts,
        elapsed_s=elapsed,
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
        "unsafe_to_test": 0,
    }
    for v in verdicts:
        out[v.status] = out.get(v.status, 0) + 1
    return out


def _summary_status(verdicts: list[RuntimeVerdict], *, execute_app: bool) -> str:
    if any(v.status == "confirmed_runtime" for v in verdicts):
        return "runtime_findings_confirmed"
    if not execute_app:
        return "completed_static_only"
    if any(v.status in {"blocked", "inconclusive_runtime"} for v in verdicts):
        return "completed_with_unverified"
    return "completed"


def _write_run_markdown(path: Path, summary: dict[str, Any]) -> None:
    lines = [
        "# Runtime Verification Summary",
        "",
        f"- Status: `{summary['status']}`",
        f"- Repo: `{summary['repo']}`",
        f"- Triage: `{summary['triage_path']}`",
        f"- Elapsed: {summary['elapsed_s']:.1f}s",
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
