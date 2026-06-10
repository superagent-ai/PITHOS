# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Unit coverage for the autonomous no-patch repo runner."""

import asyncio
import json

from pithos import repo_runner


def test_extract_json_accepts_fenced_payload():
    text = """\
<findings_json>
```json
[{"id": "F001", "title": "x"}]
```
</findings_json>
"""
    assert repo_runner._extract_json(text, "findings_json", []) == [{"id": "F001", "title": "x"}]


def test_extract_json_recovers_missing_tag_payloads():
    findings_text = """\
## VULNERABILITY REPORT

```json
[{"id": "F001", "title": "Missing auth", "severity": "high"}]
```
"""
    triage_text = """\
Triage result:
{"findings":[{"id":"F001","verdict":"confirmed"}],"summary":{"confirmed":1}}
"""

    assert repo_runner._extract_json(findings_text, "findings_json", []) == [
        {"id": "F001", "title": "Missing auth", "severity": "high"}
    ]
    assert repo_runner._extract_json(triage_text, "triage_json", {}) == {
        "findings": [{"id": "F001", "verdict": "confirmed"}],
        "summary": {"confirmed": 1},
    }


def test_run_stage_returns_assistant_text_when_tag_missing(tmp_path, monkeypatch):
    class FakeResult:
        error = None
        result_message = {"type": "max_turns", "turns": 1}
        assistant_text = '[{"id":"F001","title":"x"}]'

        def find_tagged_message(self, tag):
            return ""

    async def fake_run_agent(*args, **kwargs):
        assert kwargs["provider"] == "openai"
        return FakeResult()

    monkeypatch.setattr(repo_runner.agent_image, "ensure_base", lambda **kwargs: "base:tag")
    monkeypatch.setattr(repo_runner.docker_ops, "run", lambda *args, **kwargs: "container")
    monkeypatch.setattr(repo_runner.docker_ops, "rm", lambda container: None)
    monkeypatch.setattr(repo_runner.sandbox, "runtime", lambda: None)
    monkeypatch.setattr(repo_runner.sandbox, "network", lambda: "bridge")
    monkeypatch.setattr(repo_runner.sandbox, "container_env", lambda env: env)
    monkeypatch.setattr(repo_runner, "run_agent", fake_run_agent)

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
            max_turns=1,
            progress_prefix="[repo:scan]",
            primary_tag="findings_json",
        )
    )

    assert text == '[{"id":"F001","title":"x"}]'
    assert error is None


def test_run_repo_static_writes_artifacts_without_touching_repo(tmp_path, monkeypatch):
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "package.json").write_text('{"scripts":{"test":"echo test"}}\n')
    (repo / "app.ts").write_text("export const ok = true;\n")

    async def fake_stage(**kwargs):
        assert kwargs["provider"] == "openai"
        assert kwargs["pi_config_dir"] is None
        prefix = kwargs["progress_prefix"]
        if prefix == "[repo:threat]":
            return (
                "<threat_model_markdown>\n# Threat Model\n\nAuth surface.\n</threat_model_markdown>",
                None,
            )
        if prefix == "[repo:scan]":
            return (
                "<findings_json>"
                '[{"id":"F001","title":"Missing auth","severity":"high"}]'
                "</findings_json>\n"
                "<findings_markdown>\n# Findings\n\nF001\n</findings_markdown>",
                None,
            )
        if prefix == "[repo:triage]":
            return (
                "<triage_json>"
                '{"findings":[{"id":"F001","verdict":"confirmed"}],"summary":{"confirmed":1}}'
                "</triage_json>\n"
                "<triage_markdown>\n# Triage\n\nConfirmed.\n</triage_markdown>",
                None,
            )
        raise AssertionError(prefix)

    monkeypatch.setattr(repo_runner, "_run_stage", fake_stage)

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
            max_turns=3,
            votes=2,
            max_findings=4,
        )
    )

    assert result.status == "completed"
    assert result.findings[0]["id"] == "F001"
    assert result.advisory_report.status == "completed"
    assert (result.out_dir / "THREAT_MODEL.md").read_text().startswith("# Threat Model")
    assert (result.out_dir / "DEPENDENCY-ADVISORIES.json").exists()
    assert (result.out_dir / "DEPENDENCY-ADVISORIES.md").exists()
    assert json.loads((result.out_dir / "VULN-FINDINGS.json").read_text())[0]["severity"] == "high"
    assert json.loads((result.out_dir / "TRIAGE.json").read_text())["summary"]["confirmed"] == 1
    summary = json.loads((result.out_dir / "run-summary.json").read_text())
    assert summary["advisories"]["enabled"] is True
    assert summary["artifacts"]["dependency_advisories_json"] == "DEPENDENCY-ADVISORIES.json"
    assert not (repo / "THREAT_MODEL.md").exists()
    assert not (repo / "TRIAGE.json").exists()


def test_run_repo_static_recovers_json_without_xml_tags(tmp_path, monkeypatch):
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "package.json").write_text("{}\n")

    async def fake_stage(**kwargs):
        prefix = kwargs["progress_prefix"]
        if prefix == "[repo:threat]":
            return ("# Threat Model\n\nAuth surface.", None)
        if prefix == "[repo:scan]":
            return (
                "## VULNERABILITY REPORT\n\n"
                '```json\n[{"id":"F001","title":"Missing auth","severity":"high"}]\n```\n',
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
            max_turns=3,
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
        if prefix == "[repo:threat]":
            return ("# Threat Model\n\nAuth surface.", None)
        if prefix == "[repo:scan]":
            return ("## VULNERABILITY REPORT\n\nF001: Missing auth on admin route.", None)
        if prefix == "[repo:scan:repair]":
            assert kwargs["tools"] == []
            return (
                "<findings_json>"
                '[{"id":"F001","title":"Missing auth","severity":"high"}]'
                "</findings_json>"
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
            max_turns=3,
            votes=1,
            max_findings=1,
            collect_advisories=False,
        )
    )

    assert result.status == "completed"
    assert result.errors == []
    assert result.findings[0]["title"] == "Missing auth"
    assert result.triage["findings"][0]["verdict"] == "confirmed"
