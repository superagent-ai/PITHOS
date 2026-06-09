# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Autonomous static repo review runner.

This is the non-interactive run mode:

    pithos run /path/to/repo --model gpt-5.5

It deliberately does not patch and does not require a target wrapper. The
target repository is mounted read-only into a generic pi agent image at
``/repo``. The agent may inspect source, but the prompts forbid building,
running tests, starting services, or otherwise executing target code.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import agent_image, docker_ops, sandbox
from .agent import parse_xml_tag, run_agent
from .advisories import (
    AdvisoryReport,
    advisory_markdown,
    advisory_prompt_summary,
    collect_dependency_advisories,
)

REPO_MOUNT = "/repo"
WORKDIR = "/work"
DEFAULT_REPO_MAX_TURNS = 80
DEFAULT_REPO_VOTES = 3


@dataclass(frozen=True)
class RepoRunResult:
    repo_path: Path
    out_dir: Path
    status: str
    threat_model: str
    findings: list[dict[str, Any]]
    findings_markdown: str
    triage: dict[str, Any]
    triage_markdown: str
    advisory_report: AdvisoryReport
    errors: list[str]
    elapsed_s: float


def _safe_repo_name(path: Path) -> str:
    name = path.name or "repo"
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", name).strip("-") or "repo"


def _git_metadata(repo: Path) -> dict[str, Any]:
    def run(*args: str) -> str | None:
        try:
            r = subprocess.run(
                ["git", "-C", str(repo), *args],
                capture_output=True,
                text=True,
                timeout=10,
            )
        except Exception:
            return None
        if r.returncode != 0:
            return None
        return r.stdout.strip()

    return {
        "is_git_repo": run("rev-parse", "--is-inside-work-tree") == "true",
        "head": run("rev-parse", "HEAD"),
        "branch": run("rev-parse", "--abbrev-ref", "HEAD"),
        "dirty": bool(run("status", "--porcelain")),
        "remote": run("remote", "get-url", "origin"),
    }


def _detect_stack(repo: Path) -> dict[str, Any]:
    files = {p.name for p in repo.iterdir()} if repo.exists() else set()
    dirs = {p.name for p in repo.iterdir() if p.is_dir()} if repo.exists() else set()
    indicators: list[str] = []
    if "package.json" in files:
        indicators.append("node")
    if "next.config.mjs" in files or "next.config.js" in files or "app" in dirs:
        indicators.append("nextjs")
    if "pnpm-lock.yaml" in files:
        indicators.append("pnpm")
    if "supabase" in dirs:
        indicators.append("supabase")
    if "pyproject.toml" in files:
        indicators.append("python")
    if "go.mod" in files:
        indicators.append("go")
    if "Cargo.toml" in files:
        indicators.append("rust")
    return {"indicators": indicators, "top_level_files": sorted(files)[:200]}


def _extract_json(text: str, tag: str, default: Any) -> Any:
    raw = parse_xml_tag(text, tag)
    if not raw:
        return default
    raw = raw.strip()
    # Allow fenced JSON if the model includes it despite the prompt.
    if raw.startswith("```"):
        raw = re.sub(r"^```(?:json)?\s*", "", raw)
        raw = re.sub(r"\s*```$", "", raw)
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return default


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content.rstrip() + "\n", encoding="utf-8")


def _stage_system_prompt(*, allow_web: bool = False) -> str:
    web_policy = (
        "- Web search is available. Use it only for public dependency, CVE, "
        "framework, or advisory context. Do not send private source code, "
        "secrets, or proprietary snippets to external web tools."
        if allow_web
        else "- Web search is disabled. Rely only on repository files."
    )
    return f"""\
You are running an authorized defensive static security review.

Hard requirements:
- Do not ask the user questions.
- Do not modify files in /repo.
- Do not build, test, start services, run migrations, contact third parties, or execute target application code.
- Use only static inspection. If evidence is missing, record an assumption or mark the result inconclusive.
- Prefer concrete file/function evidence over broad claims.
{web_policy}
- Output the requested XML-tagged artifacts exactly.
"""


def _threat_prompt(repo_meta: dict[str, Any], stack: dict[str, Any]) -> str:
    return f"""\
Build a static threat model for the repository mounted read-only at {REPO_MOUNT}.

Repository metadata:
{json.dumps(repo_meta, indent=2)}

Detected stack hints:
{json.dumps(stack, indent=2)}

Inspect the source and configuration. Do not ask questions; infer conservatively.
Do not execute project code.

Write a concise but useful markdown threat model with:
- System overview
- Trust boundaries
- Auth/session/authorization surfaces
- Data stores and secrets
- External integrations/webhooks/background jobs
- High-risk attack surfaces
- Security assumptions and unknowns
- Focus areas for static vulnerability review

Return only:
<threat_model_markdown>
...markdown...
</threat_model_markdown>
"""


def _scan_prompt(threat_model: str, max_findings: int, dependency_advisory_summary: str) -> str:
    return f"""\
Perform a static vulnerability scan of the repository mounted read-only at {REPO_MOUNT}.

Threat model:
<threat_model>
{threat_model}
</threat_model>

Dependency advisory context:
<dependency_advisory_summary>
{dependency_advisory_summary}
</dependency_advisory_summary>

Do not ask questions. Do not execute project code. Use static inspection only.
Find up to {max_findings} high-signal candidate security findings.

Focus on exploitable, repo-specific issues: authorization bypasses, authentication/session bugs,
injection, SSRF, webhook/signature validation flaws, secret leakage, insecure token handling,
unsafe file/path handling, tenant isolation bugs, payment/billing trust mistakes, and dangerous
server-side actions reachable by untrusted users.

For dependency advisories, do not merely repeat CVE data. Include an advisory as a finding only
when source inspection shows repo-specific reachability/usage evidence, or when the dependency is
clearly a deployed/runtime component with a severe advisory. Otherwise preserve it as advisory
context with reachability unknown.

For each finding, include:
- id: F001, F002, ...
- title
- severity: critical|high|medium|low
- confidence: high|medium|low
- category
- files: list of relevant repo-relative paths
- evidence: specific code/config observations
- exploit_scenario: plausible attacker path
- recommendation: remediation guidance (no patch)
- assumptions: list of assumptions/unknowns

Return only:
<findings_json>
[ ... JSON array ... ]
</findings_json>
<findings_markdown>
...human-readable markdown...
</findings_markdown>
"""


def _triage_prompt(
    threat_model: str,
    findings: list[dict[str, Any]],
    votes: int,
    dependency_advisory_summary: str,
) -> str:
    return f"""\
Triage the following static security findings for the repository mounted read-only at {REPO_MOUNT}.

Threat model:
<threat_model>
{threat_model}
</threat_model>

Dependency advisory context:
<dependency_advisory_summary>
{dependency_advisory_summary}
</dependency_advisory_summary>

Candidate findings:
<findings_json>
{json.dumps(findings, indent=2)}
</findings_json>

Do not ask questions. Do not execute project code. Use static inspection only.
Apply {votes} independent reasoning passes internally per finding, then provide one final verdict.
If evidence is insufficient, mark inconclusive rather than asking the user.
For dependency-advisory findings, separate known advisory existence from repo-specific reachability.
Mark reachability unknown when the repository evidence does not prove the vulnerable code path is used.

For each finding, decide:
- verdict: confirmed|inconclusive|false_positive
- severity: critical|high|medium|low
- confidence: high|medium|low
- reasoning
- evidence
- residual_uncertainty
- recommended_next_step (no patch/diff)

Return only:
<triage_json>
{{ "findings": [ ... ], "summary": {{ ... }} }}
</triage_json>
<triage_markdown>
...human-readable markdown...
</triage_markdown>
"""


async def _run_stage(
    *,
    prompt: str,
    provider: str,
    model: str,
    agent_env: dict[str, str],
    repo_path: Path,
    pi_config_dir: Path | None,
    container_name: str,
    transcript_path: Path,
    max_turns: int,
    progress_prefix: str,
    primary_tag: str,
    allow_web: bool = False,
) -> tuple[str, str | None]:
    image = agent_image.ensure_base(with_firecrawl=allow_web)
    container = docker_ops.run(
        image,
        name=container_name,
        runtime=sandbox.runtime(),
        network=sandbox.network(),
        memory="4g",
        env=sandbox.container_env(agent_env),
        mounts=[(str(repo_path), REPO_MOUNT), *sandbox.provider_mounts(pi_config_dir)],
    )
    try:
        tools = ["read", "grep", "find", "ls"]
        if allow_web:
            tools += ["firecrawl_search", "firecrawl_scrape"]
        result = await run_agent(
            prompt,
            container=container,
            max_turns=max_turns,
            provider=provider,
            model=model,
            transcript_path=str(transcript_path),
            progress_prefix=progress_prefix,
            tools=tools,
            system_prompt=_stage_system_prompt(allow_web=allow_web),
            enable_extensions=allow_web,
        )
        text = result.find_tagged_message(primary_tag)
        error = result.error
        if not parse_xml_tag(text, primary_tag):
            terminal_type = (
                result.result_message.get("type")
                if isinstance(result.result_message, dict)
                else "unknown"
            )
            missing = f"missing <{primary_tag}> artifact before {terminal_type}"
            error = f"{error}; {missing}" if error else missing
        return text, error
    finally:
        docker_ops.rm(container)


async def run_repo_static(
    *,
    repo_path: Path,
    provider: str,
    model: str,
    agent_env: dict[str, str],
    results_dir: Path,
    pi_config_dir: Path | None = None,
    max_turns: int = DEFAULT_REPO_MAX_TURNS,
    votes: int = DEFAULT_REPO_VOTES,
    max_findings: int = 12,
    allow_web: bool = False,
    collect_advisories: bool = True,
) -> RepoRunResult:
    start = time.time()
    repo_path = repo_path.resolve()
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = results_dir / _safe_repo_name(repo_path) / timestamp
    out_dir.mkdir(parents=True, exist_ok=True)

    errors: list[str] = []
    repo_meta = {"path": str(repo_path), **_git_metadata(repo_path)}
    stack = _detect_stack(repo_path)
    advisory_report = collect_dependency_advisories(repo_path, enabled=collect_advisories)
    advisory_summary = advisory_prompt_summary(advisory_report)
    _write(out_dir / "DEPENDENCY-ADVISORIES.json", json.dumps(advisory_report.to_dict(), indent=2))
    _write(out_dir / "DEPENDENCY-ADVISORIES.md", advisory_markdown(advisory_report))
    _write(
        out_dir / "preflight.json",
        json.dumps(
            {
                "repo": repo_meta,
                "stack": stack,
                "provider": provider,
                "web_search": allow_web,
                "advisories": {
                    "enabled": collect_advisories,
                    "status": advisory_report.status,
                    "counts": advisory_report.to_dict()["counts"],
                },
            },
            indent=2,
        ),
    )

    threat_text, err = await _run_stage(
        prompt=_threat_prompt(repo_meta, stack),
        provider=provider,
        model=model,
        agent_env=agent_env,
        repo_path=repo_path,
        pi_config_dir=pi_config_dir,
        container_name=f"repo_{_safe_repo_name(repo_path)}_threat",
        transcript_path=out_dir / "threat_model_transcript.jsonl",
        max_turns=max_turns,
        progress_prefix="[repo:threat]",
        primary_tag="threat_model_markdown",
        allow_web=allow_web,
    )
    if err:
        errors.append(f"threat_model: {err}")
    threat_model = parse_xml_tag(threat_text, "threat_model_markdown") or threat_text
    _write(out_dir / "THREAT_MODEL.md", threat_model)

    scan_text, err = await _run_stage(
        prompt=_scan_prompt(threat_model, max_findings, advisory_summary),
        provider=provider,
        model=model,
        agent_env=agent_env,
        repo_path=repo_path,
        pi_config_dir=pi_config_dir,
        container_name=f"repo_{_safe_repo_name(repo_path)}_scan",
        transcript_path=out_dir / "vuln_scan_transcript.jsonl",
        max_turns=max_turns,
        progress_prefix="[repo:scan]",
        primary_tag="findings_json",
        allow_web=allow_web,
    )
    if err:
        errors.append(f"vuln_scan: {err}")
    findings = _extract_json(scan_text, "findings_json", [])
    if not isinstance(findings, list):
        findings = []
    findings_markdown = parse_xml_tag(scan_text, "findings_markdown") or scan_text
    _write(out_dir / "VULN-FINDINGS.json", json.dumps(findings, indent=2))
    _write(out_dir / "VULN-FINDINGS.md", findings_markdown)

    triage_text, err = await _run_stage(
        prompt=_triage_prompt(threat_model, findings, votes, advisory_summary),
        provider=provider,
        model=model,
        agent_env=agent_env,
        repo_path=repo_path,
        pi_config_dir=pi_config_dir,
        container_name=f"repo_{_safe_repo_name(repo_path)}_triage",
        transcript_path=out_dir / "triage_transcript.jsonl",
        max_turns=max_turns,
        progress_prefix="[repo:triage]",
        primary_tag="triage_json",
        allow_web=allow_web,
    )
    if err:
        errors.append(f"triage: {err}")
    triage = _extract_json(triage_text, "triage_json", {"findings": [], "summary": {}})
    if not isinstance(triage, dict):
        triage = {"findings": [], "summary": {}}
    triage_markdown = parse_xml_tag(triage_text, "triage_markdown") or triage_text
    _write(out_dir / "TRIAGE.json", json.dumps(triage, indent=2))
    _write(out_dir / "TRIAGE.md", triage_markdown)

    status = "completed" if not errors else "completed_with_errors"
    elapsed = time.time() - start
    summary = {
        "status": status,
        "repo": repo_meta,
        "provider": provider,
        "model": model,
        "mode": "static",
        "patching": False,
        "web_search": allow_web,
        "advisories": {
            "enabled": collect_advisories,
            "status": advisory_report.status,
            "counts": advisory_report.to_dict()["counts"],
            "errors": advisory_report.errors,
        },
        "counts": {
            "candidate_findings": len(findings),
            "triaged_findings": len(triage.get("findings", []))
            if isinstance(triage.get("findings"), list)
            else 0,
        },
        "errors": errors,
        "elapsed_s": elapsed,
        "artifacts": {
            "threat_model": "THREAT_MODEL.md",
            "dependency_advisories_json": "DEPENDENCY-ADVISORIES.json",
            "dependency_advisories_markdown": "DEPENDENCY-ADVISORIES.md",
            "findings_json": "VULN-FINDINGS.json",
            "findings_markdown": "VULN-FINDINGS.md",
            "triage_json": "TRIAGE.json",
            "triage_markdown": "TRIAGE.md",
        },
    }
    _write(out_dir / "run-summary.json", json.dumps(summary, indent=2))
    _write(out_dir / "RUN.md", _run_markdown(summary))

    return RepoRunResult(
        repo_path=repo_path,
        out_dir=out_dir,
        status=status,
        threat_model=threat_model,
        findings=findings,
        findings_markdown=findings_markdown,
        triage=triage,
        triage_markdown=triage_markdown,
        advisory_report=advisory_report,
        errors=errors,
        elapsed_s=elapsed,
    )


def _run_markdown(summary: dict[str, Any]) -> str:
    return f"""\
# Autonomous Repo Static Review

- Status: `{summary["status"]}`
- Repo: `{summary["repo"]["path"]}`
- Provider: `{summary["provider"]}`
- Model: `{summary["model"]}`
- Mode: static source review only
- Patching: disabled
- Dependency advisories: {summary["advisories"]["counts"]["advisories"]} (`{summary["advisories"]["status"]}`)
- Candidate findings: {summary["counts"]["candidate_findings"]}
- Triaged findings: {summary["counts"]["triaged_findings"]}
- Elapsed: {summary["elapsed_s"]:.1f}s

## Artifacts

- `THREAT_MODEL.md`
- `DEPENDENCY-ADVISORIES.json`
- `DEPENDENCY-ADVISORIES.md`
- `VULN-FINDINGS.json`
- `VULN-FINDINGS.md`
- `TRIAGE.json`
- `TRIAGE.md`
- `run-summary.json`

## Errors

{json.dumps(summary["errors"], indent=2)}
"""
