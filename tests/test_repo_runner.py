# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Unit coverage for the autonomous no-patch repo runner."""

import asyncio
from io import StringIO
import json

from pithos import repo_runner
from pithos.events import EventSink


def _github_advisory_finding(
    *, finding_id: str = "F001", title: str = "Missing auth", severity: str = "high"
) -> dict:
    return {
        "id": finding_id,
        "title": title,
        "severity": severity,
        "confidence": "high",
        "category": "authorization bypass",
        "files": ["app.ts"],
        "evidence": ["app.ts exposes an admin action without an auth check"],
        "exploit_scenario": "An unauthenticated attacker calls the admin action directly.",
        "recommendation": "Require authentication before the admin action runs.",
        "assumptions": [],
        "github_advisory": {
            "summary": title,
            "description": (
                "### Impact\nUnauthenticated users can reach an administrative action.\n\n"
                "### Evidence\napp.ts lacks an auth check.\n\n"
                "### Attack Scenario\nAn attacker calls the action directly.\n\n"
                "### Remediation\nRequire authentication.\n\n"
                "### Assumptions\nNone."
            ),
            "severity": severity,
            "cvss_vector_string": None,
            "cve_id": None,
            "cwe_ids": ["CWE-306"],
            "vulnerabilities": [
                {
                    "package": {"ecosystem": "npm", "name": "app"},
                    "vulnerable_version_range": None,
                    "patched_versions": None,
                    "vulnerable_functions": ["admin_action"],
                }
            ],
            "credits": [],
        },
    }


def _findings_json(**kwargs) -> str:
    return json.dumps([_github_advisory_finding(**kwargs)])


def _research_stage_response(
    prefix: str,
    *,
    primitives: list[dict] | None = None,
    daisy_chains: list[dict] | None = None,
    invariant_attempts: list[dict] | None = None,
    research_findings: list[dict] | None = None,
) -> str | None:
    empty_tags = {
        "[repo:research:hypotheses]": "research_hypotheses_json",
        "[repo:research:attempts]": "research_attempts_json",
    }
    if prefix in empty_tags:
        tag = empty_tags[prefix]
        return f"<{tag}>[]</{tag}>"
    if prefix == "[repo:research:brief]":
        return (
            "<research_brief_markdown>\n"
            "# Research Brief\n\nPrior art tenant bypass.\n"
            "</research_brief_markdown>\n"
            "<research_seeds_json>"
            '{"architecture_edges":[{"source":"app.ts","target":"admin_action",'
            '"trust_boundary":"user -> admin","security_invariant":"auth required",'
            '"evidence_files":["app.ts"]}],'
            '"trust_boundaries":[],"security_invariants":[],'
            '"prior_art":[{"topic":"Prior art tenant bypass","source_or_cve":"writeup",'
            '"relevance":"tenant flows","research_angle":"route mismatch",'
            '"affected_components":["app.ts"]}],'
            '"seed_hypotheses":[{"objective":"Tenant bypass","candidate_files":["app.ts"],'
            '"priority":"high"}],'
            '"research_targets":[{"path_or_symbol":"admin_action","reason":"admin surface",'
            '"linked_seed_ids":["H001"]}],'
            '"negative_space":[]}'
            "</research_seeds_json>"
        )
    if prefix == "[repo:research:invariants]":
        return (
            "<invariants_json>"
            '[{"id":"I001","statement":"admin actions require auth",'
            '"invariant_type":"authorization","assets_protected":["admin action"],'
            '"trust_boundaries":["user -> admin"],"enforcement_points":["app.ts"],'
            '"dependent_modules":["admin_action"],"state_variables":["session"],'
            '"break_conditions":["missing session check"],"prior_art_refs":["writeup"],'
            '"evidence_files":["app.ts"],"depth_target":3,"confidence":"high",'
            '"priority":"high"}]'
            "</invariants_json>"
        )
    if prefix == "[repo:research:invariant-attempts]":
        return (
            "<invariant_attempts_json>"
            f"{json.dumps(invariant_attempts or [{'id': 'IA001', 'invariant_id': 'I001', 'execution_path_id': 'E001', 'status': 'supported', 'depth_reached': 2, 'inspected_files': ['app.ts'], 'state_transitions_checked': ['app.ts -> admin_action'], 'candidate_breakpoints': ['app.ts'], 'observed_controls': [], 'exploit_primitives': ['missing auth'], 'chaining_opportunities': [], 'blockers': [], 'evidence': ['admin_action lacks auth'], 'residual_uncertainty': []}])}"
            "</invariant_attempts_json>"
        )
    if prefix == "[repo:research:primitives]":
        return f"<exploit_primitives_json>{json.dumps(primitives or [])}</exploit_primitives_json>"
    if prefix == "[repo:research:daisy]":
        return f"<daisy_chains_json>{json.dumps(daisy_chains or [])}</daisy_chains_json>"
    if prefix == "[repo:research:chains]":
        findings_payload = json.dumps(research_findings or [])
        return (
            '<exploit_chains_json>[{"id":"C001","title":"Chained exploit"}]'
            "</exploit_chains_json>"
            f"<research_findings_json>{findings_payload}</research_findings_json>"
        )
    return None


def test_extract_json_accepts_fenced_payload():
    payload = _findings_json(title="Missing auth")
    text = """\
<findings_json>
```json
{payload}
```
</findings_json>
""".format(payload=payload)
    assert repo_runner._extract_json(text, "findings_json", []) == [
        _github_advisory_finding(title="Missing auth")
    ]


def test_extract_json_rejects_findings_without_github_advisory():
    text = '<findings_json>[{"id": "F001", "title": "x"}]</findings_json>'

    assert repo_runner._extract_json(text, "findings_json", []) == []


def test_extract_json_recovers_missing_tag_payloads():
    payload = _findings_json(title="Missing auth")
    findings_text = """\
## VULNERABILITY REPORT

```json
{payload}
```
""".format(payload=payload)
    triage_text = """\
Triage result:
{"findings":[{"id":"F001","verdict":"confirmed"}],"summary":{"confirmed":1}}
"""

    assert repo_runner._extract_json(findings_text, "findings_json", []) == [
        _github_advisory_finding(title="Missing auth")
    ]
    assert repo_runner._extract_json(triage_text, "triage_json", {}) == {
        "findings": [{"id": "F001", "verdict": "confirmed"}],
        "summary": {"confirmed": 1},
    }


def test_autoresearch_prompts_bound_large_json_payloads():
    huge_text = "x" * 20000
    primitives = [
        {
            "id": f"P{i:03d}",
            "capability_gained": huge_text,
            "evidence": [huge_text, huge_text],
        }
        for i in range(40)
    ]
    daisy_chains = [
        {
            "id": f"D{i:03d}",
            "ordered_steps": [{"evidence": huge_text} for _ in range(20)],
            "resulting_impact": huge_text,
        }
        for i in range(40)
    ]

    prompt = repo_runner._exploit_chains_prompt(
        "Threat model\n" + huge_text,
        [_github_advisory_finding()],
        primitives,
        daisy_chains,
    )
    repair_prompt = repo_runner._repair_prompt(
        "exploit_chains_json",
        huge_text,
        {"primitives": primitives, "daisy_chains": daisy_chains},
    )

    assert len(prompt) < 60000
    assert len(repair_prompt) < 60000
    assert "truncated" in prompt
    assert "truncated" in repair_prompt


def test_exploit_chain_prompt_requests_structured_harness_plan():
    prompt = repo_runner._exploit_chains_prompt(
        "# Threat Model",
        [_github_advisory_finding()],
        [],
        [],
    )

    assert "recommended_verification: structured object" in prompt
    assert "expected_vulnerable_signal" in prompt
    assert "artifacts_to_capture" in prompt
    assert "copy the relevant structured" in prompt


def test_autoresearch_coverage_accounts_for_targets_and_harnesses():
    coverage = repo_runner._autoresearch_coverage(
        {
            "research_targets": [
                {"path_or_symbol": "admin_action", "reason": "admin surface"},
                {"path_or_symbol": "billing_webhook", "reason": "payment surface"},
            ],
            "architecture_edges": [
                {"source": "app.ts", "target": "admin_action", "evidence_files": ["app.ts"]}
            ],
            "negative_space": [{"objective": "worker queue not inspected"}],
        },
        {
            "execution_paths": [{"id": "E001", "steps": [{"module": "app.ts"}]}],
            "invariant_attempts": [
                {
                    "status": "supported",
                    "execution_path_id": "E001",
                    "inspected_files": ["app.ts"],
                }
            ],
            "attempts": [],
            "exploit_chains": [
                {
                    "id": "C001",
                    "recommended_verification": {"entrypoint": "/api/admin"},
                }
            ],
        },
        [_github_advisory_finding()],
    )

    assert coverage["research_targets"]["covered"] == 1
    assert coverage["research_targets"]["uncovered"] == 1
    assert coverage["architecture_edges"]["covered"] == 1
    assert coverage["harness_plans"]["total"] == 1
    assert coverage["invariant_attempt_statuses"]["supported"] == 1


def test_scan_prompt_targets_broad_candidate_coverage():
    prompt = repo_runner._scan_prompt("# Threat Model", 12, "No advisories.")

    assert "up to `12` total" in prompt
    assert "target at least `8` distinct" in prompt
    assert "Do not stop after a top-3 shortlist" in prompt


def test_scan_prompt_includes_runtime_feedback_section():
    prompt = repo_runner._scan_prompt(
        "# Threat Model",
        8,
        "No advisories.",
        runtime_feedback={
            "counts": {"blocked": 1},
            "blocked": [{"finding_id": "F9", "title": "blocked thing"}],
        },
    )

    assert "Prior Runtime Verification Feedback" in prompt
    assert "runtime_feedback_json" in prompt
    assert "F9" in prompt


def test_scan_prompt_omits_runtime_feedback_when_absent():
    prompt = repo_runner._scan_prompt("# Threat Model", 8, "No advisories.")

    assert "Prior Runtime Verification Feedback" not in prompt


def test_run_repo_static_threads_runtime_feedback(tmp_path, monkeypatch):
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "package.json").write_text("{}\n")
    seen: dict[str, str] = {}

    async def fake_stage(**kwargs):
        prefix = kwargs["progress_prefix"]
        if prefix == "[repo:scan]":
            seen["scan_prompt"] = kwargs["prompt"]
        research_response = _research_stage_response(prefix)
        if research_response is not None:
            return (research_response, None)
        if prefix == "[repo:threat]":
            return ("<threat_model_markdown>\n# Threat\n</threat_model_markdown>", None)
        if prefix == "[repo:scan]":
            return (
                "<findings_json>[]</findings_json><findings_markdown>none</findings_markdown>",
                None,
            )
        if prefix == "[repo:triage]":
            return (
                '<triage_json>{"findings":[],"summary":{}}</triage_json>'
                "<triage_markdown>none</triage_markdown>",
                None,
            )
        raise AssertionError(prefix)

    monkeypatch.setattr(repo_runner, "_run_stage", fake_stage)

    result = asyncio.run(
        repo_runner.run_repo_static(
            repo_path=repo,
            provider="openai",
            model="gpt-5.5",
            agent_env={},
            results_dir=tmp_path / "results",
            votes=1,
            max_findings=4,
            collect_advisories=False,
            runtime_feedback={
                "counts": {"blocked": 1},
                "blocked": [{"finding_id": "F9", "title": "blocked thing"}],
            },
        )
    )

    assert "Prior Runtime Verification Feedback" in seen["scan_prompt"]
    assert "F9" in seen["scan_prompt"]
    summary = json.loads((result.out_dir / "run-summary.json").read_text())
    assert summary["feedback"]["applied"] is True


def test_chain_candidates_reuse_primitive_capabilities():
    candidates, metadata = repo_runner._chain_candidates_from_primitives(
        [
            {
                "id": "P001",
                "confidence": "high",
                "capability_gained": "tenant token",
                "evidence_files": ["auth.ts"],
            },
            {
                "id": "P002",
                "confidence": "medium",
                "preconditions": ["tenant token"],
                "capability_gained": "admin session",
                "evidence_files": ["admin.ts"],
            },
            {
                "id": "P003",
                "confidence": "medium",
                "preconditions": ["admin session"],
                "capability_gained": "tenant data export",
                "evidence_files": ["export.ts"],
            },
        ]
    )

    assert metadata["candidate_edges"] == 2
    assert candidates[0]["ordered_primitive_ids"] == ["P001", "P002", "P003"]
    assert candidates[0]["confidence"] == "medium"
    assert candidates[0]["evidence_files"] == ["auth.ts", "admin.ts", "export.ts"]


def test_execution_paths_expand_invariant_architecture_edges():
    paths, metadata = repo_runner._execution_paths_from_invariants(
        [
            {
                "id": "I001",
                "statement": "tenant token must authorize admin session",
                "confidence": "high",
                "priority": "high",
                "enforcement_points": ["auth.ts"],
                "dependent_modules": ["admin.ts"],
                "break_conditions": ["token reused across tenant boundary"],
            }
        ],
        {
            "architecture_edges": [
                {
                    "source": "auth.ts",
                    "target": "admin.ts",
                    "trust_boundary": "tenant token -> admin session",
                    "security_invariant": "tenant token must authorize admin session",
                    "evidence_files": ["auth.ts", "admin.ts"],
                },
                {
                    "source": "admin.ts",
                    "target": "export.ts",
                    "trust_boundary": "admin session -> tenant export",
                    "security_invariant": "tenant export stays tenant scoped",
                    "evidence_files": ["export.ts"],
                },
            ]
        },
    )

    assert metadata["input_invariants"] == 1
    assert paths[0]["invariant_id"] == "I001"
    assert paths[0]["depth"] == 2
    assert paths[0]["steps"][0]["module"] == "auth.ts"
    assert paths[0]["steps"][1]["target"] == "export.ts"


def test_run_stage_returns_assistant_text_when_tag_missing(tmp_path):
    stream = StringIO()
    sink = EventSink(stream, run_id="run-1")

    class FakeBackend:
        async def run_stage(self, **kwargs):
            assert kwargs["provider"] == "openai"
            assert kwargs["event_sink"] is sink
            return '[{"id":"F001","title":"x"}]', None

    text, error = asyncio.run(
        repo_runner._run_stage(
            prompt="p",
            provider="openai",
            model="gpt-5.5",
            agent_env={},
            repo_path=tmp_path,
            pi_config_dir=None,
            container_name="repo_test_scan",
            transcript_path=tmp_path / "t.jsonl",
            progress_prefix="[repo:scan]",
            primary_tag="findings_json",
            backend=FakeBackend(),
            event_sink=sink,
        )
    )

    assert text == '[{"id":"F001","title":"x"}]'
    assert error is None
    events = [json.loads(line) for line in stream.getvalue().splitlines()]
    assert [event["type"] for event in events] == ["stage_started", "stage_finished"]
    assert events[0]["stage"] == "repo:scan"


def test_research_stage_skips_repair_on_resource_exhaustion(tmp_path):
    calls = []

    class FakeBackend:
        async def run_stage(self, **kwargs):
            calls.append(kwargs)
            assert kwargs["max_resume_attempts"] == 0
            assert kwargs["progress_prefix"] == "[repo:research:daisy]"
            return (
                "partial assistant text",
                "RuntimeError after 1 attempt(s): [Errno 28] No space left on device",
            )

    value, text, errors = asyncio.run(
        repo_runner._run_research_json_stage(
            tag="daisy_chains_json",
            prompt="compose",
            provider="openai",
            model="gpt-5.5",
            agent_env={},
            repo_path=tmp_path,
            pi_config_dir=None,
            container_name="repo_test_daisy",
            transcript_path=tmp_path / "daisy.jsonl",
            progress_prefix="[repo:research:daisy]",
            allow_web=False,
            backend=FakeBackend(),
            event_sink=repo_runner.NULL_EVENT_SINK,
            repair_context={"primitives": []},
        )
    )

    assert value == []
    assert text == "partial assistant text"
    assert errors == [
        "daisy_chains_json: RuntimeError after 1 attempt(s): [Errno 28] No space left on device"
    ]
    assert len(calls) == 1


def test_autoresearch_records_missing_chain_findings_artifact(tmp_path, monkeypatch):
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "package.json").write_text("{}\n")

    async def fake_stage(**kwargs):
        prefix = kwargs["progress_prefix"]
        if prefix == "[repo:research:chains]":
            return (
                '<exploit_chains_json>[{"id":"C001","title":"Chained exploit"}]'
                "</exploit_chains_json>",
                None,
            )
        research_response = _research_stage_response(prefix)
        if research_response is not None:
            return (research_response, None)
        raise AssertionError(prefix)

    monkeypatch.setattr(repo_runner, "_run_stage", fake_stage)

    research = asyncio.run(
        repo_runner._run_autoresearch(
            threat_model="# Threat Model",
            research_brief="# Research Brief",
            research_seeds=repo_runner._empty_research_seeds(),
            findings=[],
            dependency_advisory_summary="No dependency advisories.",
            provider="openai",
            model="gpt-5.5",
            agent_env={},
            repo_path=repo,
            pi_config_dir=None,
            safe_repo_name="app",
            out_dir=tmp_path / "results",
            allow_web=False,
            backend=repo_runner.create_execution_backend("docker"),
            event_sink=repo_runner.NULL_EVENT_SINK,
        )
    )

    assert research["research_findings"] == []
    assert "research_findings_json: missing or invalid artifact" in research["errors"]
    assert json.loads((tmp_path / "results" / "RESEARCH-FINDINGS.json").read_text()) == []


def test_stage_system_prompt_includes_hexstrike_instructions():
    prompt = repo_runner._stage_system_prompt()

    assert "## HexStrike MCP" in prompt
    assert "runner starts HexStrike before PITHOS" in prompt
    assert "actively use the `hexstrike-ai` MCP server" in prompt
    assert "Do not treat HexStrike as optional background context" in prompt
    assert "HexStrike was unavailable" in prompt
    assert "http://127.0.0.1:8888/health" in prompt
    assert "Do not start, reinstall, or reconfigure HexStrike" in prompt
    assert "additional" in prompt
    assert "Daytona/HexStrike sandboxes" in prompt


def test_run_repo_env_audit_writes_artifacts(tmp_path, monkeypatch):
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "package.json").write_text('{"scripts":{"dev":"next dev"}}\n')

    async def fake_stage(**kwargs):
        assert kwargs["progress_prefix"] == "[repo:env]"
        return (
            "<env_audit_json>"
            '{"required_env":[{"name":"PITHOS_TEST_BOOT_URL","confidence":"high",'
            '"reason":"required for app startup","sources":["app/layout.tsx"]}],'
            '"optional_env":[],"summary":{"required":1}}'
            "</env_audit_json>\n"
            "<env_audit_markdown>\n# Runtime Env\n</env_audit_markdown>",
            None,
        )

    monkeypatch.setattr(repo_runner, "_run_stage", fake_stage)

    audit = asyncio.run(
        repo_runner.run_repo_env_audit(
            repo_path=repo,
            provider="openai",
            model="gpt-5.5",
            agent_env={},
            results_dir=tmp_path / "results",
            out_dir=tmp_path / "results" / "app" / "run",
        )
    )

    out_dir = tmp_path / "results" / "app" / "run"
    assert audit["required_env"][0]["name"] == "PITHOS_TEST_BOOT_URL"
    assert json.loads((out_dir / "ENV-AUDIT.json").read_text()) == audit
    assert (out_dir / "ENV-AUDIT.md").read_text().startswith("# Runtime Env")


def test_run_repo_static_writes_artifacts_without_touching_repo(tmp_path, monkeypatch):
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "package.json").write_text('{"scripts":{"test":"echo test"}}\n')
    (repo / "app.ts").write_text("export const ok = true;\n")
    primitives = [
        {
            "id": f"P{i:03d}",
            "confidence": "high" if i % 2 == 0 else "low",
            "capability_gained": (
                "tenant token credential"
                if i == 10
                else "admin session"
                if i == 12
                else f"capability {i}"
            ),
            "preconditions": (
                ["tenant token credential"] if i == 12 else ["admin session"] if i == 14 else []
            ),
            "evidence": [f"evidence {i}"],
            "evidence_files": [f"app-{i}.ts"],
        }
        for i in range(24)
    ]
    daisy_chains = [
        {
            "id": f"D{i:03d}",
            "title": f"Chain {i}",
            "ordered_steps": [{"primitive_id": f"P{step:03d}"} for step in range(8)],
        }
        for i in range(8)
    ]

    async def fake_stage(**kwargs):
        assert kwargs["provider"] == "openai"
        assert kwargs["pi_config_dir"] is None
        prefix = kwargs["progress_prefix"]
        if prefix == "[repo:research:daisy]":
            assert kwargs["tools"] == []
            assert kwargs["max_resume_attempts"] == 0
            assert "Do not inspect the repository." in kwargs["prompt"]
            assert "Do not enumerate all primitive combinations." in kwargs["prompt"]
            assert "Do not create chains that are not present" in kwargs["prompt"]
            assert f"Return at most {repo_runner.MAX_DAISY_CHAINS} chains." in kwargs["prompt"]
            assert "P010" in kwargs["prompt"]
            assert "P001" not in kwargs["prompt"]
            assert "<chain_candidates_json>" in kwargs["prompt"]
            assert "CC001" in kwargs["prompt"]
        if prefix == "[repo:scan]":
            assert "<research_brief_markdown>" in kwargs["prompt"]
            assert "Prior art tenant bypass" in kwargs["prompt"]
            assert "<research_seeds_json>" in kwargs["prompt"]
            assert "Build a broad candidate set" in kwargs["prompt"]
            assert "target at least `4` distinct" in kwargs["prompt"]
            assert "Do not stop after a top-3 shortlist" in kwargs["prompt"]
        if prefix == "[repo:research:hypotheses]":
            assert "Use `research_seeds_json.seed_hypotheses`" in kwargs["prompt"]
            assert "Prior art tenant bypass" in kwargs["prompt"]
            assert "<invariants_json>" in kwargs["prompt"]
            assert "<execution_paths_json>" in kwargs["prompt"]
            assert "<invariant_attempts_json>" in kwargs["prompt"]
        if prefix == "[repo:research:invariant-attempts]":
            assert "<invariants_json>" in kwargs["prompt"]
            assert "<execution_paths_json>" in kwargs["prompt"]
            assert "Trace state transitions at depth" in kwargs["prompt"]
        if prefix == "[repo:research:primitives]":
            assert "<invariant_attempts_json>" in kwargs["prompt"]
            assert "Treat supported invariant attempts as high-priority" in kwargs["prompt"]
        research_response = _research_stage_response(
            prefix,
            primitives=primitives,
            daisy_chains=daisy_chains,
            research_findings=[
                _github_advisory_finding(
                    finding_id="F001", title="Chained tenant pivot", severity="critical"
                )
            ],
        )
        if research_response is not None:
            return (research_response, None)
        if prefix == "[repo:threat]":
            return (
                "<threat_model_markdown>\n# Threat Model\n\nAuth surface.\n</threat_model_markdown>",
                None,
            )
        if prefix == "[repo:research:brief]":
            return (
                "<research_brief_markdown>\n"
                "# Research Brief\n\nPrior art tenant bypass.\n"
                "</research_brief_markdown>\n"
                "<research_seeds_json>"
                '{"architecture_edges":[{"source":"app.ts","target":"admin_action",'
                '"trust_boundary":"user -> admin","security_invariant":"auth required",'
                '"evidence_files":["app.ts"]}],'
                '"trust_boundaries":[],"security_invariants":[],'
                '"prior_art":[{"topic":"Prior art tenant bypass","source_or_cve":"writeup",'
                '"relevance":"tenant flows","research_angle":"route mismatch",'
                '"affected_components":["app.ts"]}],'
                '"seed_hypotheses":[{"objective":"Tenant bypass","candidate_files":["app.ts"],'
                '"priority":"high"}],'
                '"research_targets":[{"path_or_symbol":"admin_action","reason":"admin surface",'
                '"linked_seed_ids":["H001"]}],'
                '"negative_space":[]}'
                "</research_seeds_json>",
                None,
            )
        if prefix == "[repo:scan]":
            return (
                "<findings_json>" + _findings_json(title="Missing auth") + "</findings_json>\n"
                "<findings_markdown>\n# Findings\n\nF001\n</findings_markdown>",
                None,
            )
        if prefix == "[repo:triage]":
            return (
                "<triage_json>"
                '{"findings":[{"id":"F001","verdict":"confirmed"},'
                '{"id":"F002","verdict":"confirmed"}],"summary":{"confirmed":2}}'
                "</triage_json>\n"
                "<triage_markdown>\n# Triage\n\nConfirmed.\n</triage_markdown>",
                None,
            )
        raise AssertionError(prefix)

    monkeypatch.setattr(repo_runner, "_run_stage", fake_stage)
    stream = StringIO()
    sink = EventSink(stream, run_id="run-1")

    result = asyncio.run(
        repo_runner.run_repo_static(
            repo_path=repo,
            provider="openai",
            model="gpt-5.5",
            agent_env={
                "AZURE_OPENAI_API_KEY": "k",
                "AZURE_OPENAI_BASE_URL": "https://r.openai.azure.com",
            },
            results_dir=tmp_path / "results",
            votes=2,
            max_findings=4,
            event_sink=sink,
        )
    )

    assert result.status == "completed"
    assert result.findings[0]["id"] == "F001"
    assert result.findings[1]["id"] == "F002"
    assert result.findings[1]["title"] == "Chained tenant pivot"
    assert result.advisory_report.status == "completed"
    assert (result.out_dir / "THREAT_MODEL.md").read_text().startswith("# Threat Model")
    assert (result.out_dir / "DEPENDENCY-ADVISORIES.json").exists()
    assert (result.out_dir / "DEPENDENCY-ADVISORIES.md").exists()
    assert (result.out_dir / "RESEARCH-BRIEF.md").exists()
    assert (result.out_dir / "RESEARCH-SEEDS.json").exists()
    assert (result.out_dir / "INVARIANTS.json").exists()
    assert (result.out_dir / "EXECUTION-PATHS.json").exists()
    assert (result.out_dir / "INVARIANT-ATTEMPTS.json").exists()
    assert (result.out_dir / "RESEARCH-HYPOTHESES.json").exists()
    assert (result.out_dir / "RESEARCH-ATTEMPTS.json").exists()
    assert (result.out_dir / "EXPLOIT-PRIMITIVES.json").exists()
    assert (result.out_dir / "DAISY-PRIMITIVES.json").exists()
    assert (result.out_dir / "CHAIN-CANDIDATES.json").exists()
    assert (result.out_dir / "DAISY-CHAINS.json").exists()
    assert (result.out_dir / "EXPLOIT-CHAINS.json").exists()
    assert (result.out_dir / "RESEARCH-FINDINGS.json").exists()
    assert len(json.loads((result.out_dir / "EXPLOIT-PRIMITIVES.json").read_text())) == 24
    daisy_primitives = json.loads((result.out_dir / "DAISY-PRIMITIVES.json").read_text())
    assert len(daisy_primitives) == repo_runner.MAX_DAISY_CHAIN_PRIMITIVES
    assert daisy_primitives[0]["id"] == "P010"
    chain_candidates = json.loads((result.out_dir / "CHAIN-CANDIDATES.json").read_text())
    assert chain_candidates[0]["ordered_primitive_ids"] == ["P010", "P012", "P014"]
    assert chain_candidates[0]["confidence"] == "high"
    execution_paths = json.loads((result.out_dir / "EXECUTION-PATHS.json").read_text())
    assert execution_paths[0]["invariant_id"] == "I001"
    assert execution_paths[0]["depth"] >= 1
    written_daisy_chains = json.loads((result.out_dir / "DAISY-CHAINS.json").read_text())
    assert len(written_daisy_chains) == repo_runner.MAX_DAISY_CHAINS
    assert len(written_daisy_chains[0]["ordered_steps"]) == repo_runner.MAX_DAISY_CHAIN_STEPS
    assert written_daisy_chains[0]["truncated_steps"] == 4
    written_finding = json.loads((result.out_dir / "VULN-FINDINGS.json").read_text())[0]
    assert written_finding["severity"] == "high"
    assert written_finding["summary"] == "Missing auth"
    assert written_finding["github_advisory"]["summary"] == "Missing auth"
    written_findings = json.loads((result.out_dir / "VULN-FINDINGS.json").read_text())
    assert [item["id"] for item in written_findings] == ["F001", "F002"]
    written_triage = json.loads((result.out_dir / "TRIAGE.json").read_text())
    assert written_triage["summary"]["confirmed"] == 2
    assert written_triage["findings"][0]["github_advisory"]["summary"] == "Missing auth"
    assert written_triage["findings"][0]["files"] == ["app.ts"]
    assert written_triage["findings"][1]["github_advisory"]["summary"] == "Chained tenant pivot"
    summary = json.loads((result.out_dir / "run-summary.json").read_text())
    assert summary["mode"] == "static"
    assert summary["scan_budget"] == {"max_findings": 4, "breadth_target": 4}
    assert summary["advisories"]["enabled"] is True
    assert summary["artifacts"]["dependency_advisories_json"] == "DEPENDENCY-ADVISORIES.json"
    assert summary["artifacts"]["research_brief_markdown"] == "RESEARCH-BRIEF.md"
    assert summary["artifacts"]["research_seeds_json"] == "RESEARCH-SEEDS.json"
    assert summary["artifacts"]["invariants_json"] == "INVARIANTS.json"
    assert summary["artifacts"]["execution_paths_json"] == "EXECUTION-PATHS.json"
    assert summary["artifacts"]["invariant_attempts_json"] == "INVARIANT-ATTEMPTS.json"
    assert summary["artifacts"]["daisy_primitives_json"] == "DAISY-PRIMITIVES.json"
    assert summary["artifacts"]["chain_candidates_json"] == "CHAIN-CANDIDATES.json"
    assert summary["artifacts"]["daisy_chains_json"] == "DAISY-CHAINS.json"
    assert summary["autoresearch"]["enabled"] is True
    assert summary["autoresearch"]["counts"]["architecture_edges"] == 1
    assert summary["autoresearch"]["counts"]["prior_art"] == 1
    assert summary["autoresearch"]["counts"]["seed_hypotheses"] == 1
    assert summary["autoresearch"]["counts"]["invariants"] == 1
    assert summary["autoresearch"]["counts"]["execution_paths"] >= 1
    assert summary["autoresearch"]["counts"]["invariant_attempts"] == 1
    assert (
        summary["autoresearch"]["counts"]["daisy_selected_primitives"]
        == repo_runner.MAX_DAISY_CHAIN_PRIMITIVES
    )
    assert summary["autoresearch"]["counts"]["chain_candidates"] >= 1
    assert summary["autoresearch"]["counts"]["research_findings"] == 1
    assert summary["autoresearch"]["coverage"]["research_targets"]["total"] == 1
    assert summary["autoresearch"]["coverage"]["research_targets"]["covered"] == 1
    assert "coverage" in summary["autoresearch"]
    assert summary["errors"] == []
    events = [json.loads(line) for line in stream.getvalue().splitlines()]
    artifacts = [event for event in events if event["type"] == "artifact_written"]
    assert any(event["data"]["name"] == "VULN-FINDINGS.json" for event in artifacts)
    assert any(event["data"]["artifact_type"] == "run_summary" for event in artifacts)
    assert not (repo / "THREAT_MODEL.md").exists()
    assert not (repo / "TRIAGE.json").exists()


def test_run_repo_static_recovers_json_without_xml_tags(tmp_path, monkeypatch):
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "package.json").write_text("{}\n")

    async def fake_stage(**kwargs):
        prefix = kwargs["progress_prefix"]
        research_response = _research_stage_response(prefix)
        if research_response is not None:
            return (research_response, None)
        if prefix == "[repo:threat]":
            return ("# Threat Model\n\nAuth surface.", None)
        if prefix == "[repo:scan]":
            return (
                "## VULNERABILITY REPORT\n\n"
                f"```json\n{_findings_json(title='Missing auth')}\n```\n",
                None,
            )
        if prefix == "[repo:triage]":
            return (
                "Triage result:\n"
                '{"findings":[{"id":"F001","verdict":"confirmed"}],"summary":{"confirmed":1}}',
                None,
            )
        raise AssertionError(prefix)

    monkeypatch.setattr(repo_runner, "_run_stage", fake_stage)

    result = asyncio.run(
        repo_runner.run_repo_static(
            repo_path=repo,
            provider="openai",
            model="gpt-5.5",
            agent_env={},
            results_dir=tmp_path / "results",
            votes=1,
            max_findings=1,
            collect_advisories=False,
        )
    )

    assert result.status == "completed"
    assert result.errors == []
    assert result.findings[0]["id"] == "F001"
    assert result.triage["findings"][0]["verdict"] == "confirmed"


def test_run_repo_static_repairs_prose_only_scan_and_triage(tmp_path, monkeypatch):
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "package.json").write_text("{}\n")

    async def fake_stage(**kwargs):
        prefix = kwargs["progress_prefix"]
        research_response = _research_stage_response(prefix)
        if research_response is not None:
            return (research_response, None)
        if prefix == "[repo:threat]":
            return ("# Threat Model\n\nAuth surface.", None)
        if prefix == "[repo:scan]":
            return ("## VULNERABILITY REPORT\n\nF001: Missing auth on admin route.", None)
        if prefix == "[repo:scan:repair]":
            assert kwargs["tools"] == []
            return (
                "<findings_json>" + _findings_json(title="Missing auth") + "</findings_json>"
                "<findings_markdown>F001 repaired.</findings_markdown>",
                None,
            )
        if prefix == "[repo:triage]":
            return ("The candidate finding is confirmed based on the stated evidence.", None)
        if prefix == "[repo:triage:repair]":
            assert kwargs["tools"] == []
            return (
                "<triage_json>"
                '{"findings":[{"id":"F001","verdict":"confirmed"}],"summary":{"confirmed":1}}'
                "</triage_json>"
                "<triage_markdown>F001 confirmed.</triage_markdown>",
                None,
            )
        raise AssertionError(prefix)

    monkeypatch.setattr(repo_runner, "_run_stage", fake_stage)

    result = asyncio.run(
        repo_runner.run_repo_static(
            repo_path=repo,
            provider="openai",
            model="gpt-5.5",
            agent_env={},
            results_dir=tmp_path / "results",
            votes=1,
            max_findings=1,
            collect_advisories=False,
        )
    )

    assert result.status == "completed"
    assert result.errors == []
    assert result.findings[0]["title"] == "Missing auth"
    assert result.triage["findings"][0]["verdict"] == "confirmed"
