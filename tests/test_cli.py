# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""CLI coverage for the public PITHOS surface."""

import json
from types import SimpleNamespace

import pytest
import yaml

from pithos import cli
from pithos.runtime_artifacts import RuntimeVerdict


def test_run_requires_model(monkeypatch, capsys):
    monkeypatch.delenv("PITHOS_MODEL", raising=False)

    rc = cli.main(["run", "."])

    assert rc == 1
    assert "--model required" in capsys.readouterr().err


def test_web_flag_requires_firecrawl_key(monkeypatch, capsys):
    monkeypatch.delenv("FIRECRAWL_API_KEY", raising=False)
    args = type("Args", (), {"web": True, "no_web": False})()

    assert cli._resolve_web_flag(args) is False
    assert "FIRECRAWL_API_KEY" in capsys.readouterr().err


def test_run_orchestrates_scan_then_verify(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    triage_dir = tmp_path / "results" / "repo" / "ts"
    triage_dir.mkdir(parents=True)
    (triage_dir / "TRIAGE.json").write_text('{"findings":[]}\n')
    call_order = []

    class Source:
        original = str(repo)
        path = repo
        cloned = False
        auth_used = False
        ref = None

    class ScanResult:
        status = "completed"
        findings = []
        triage = {"findings": []}
        out_dir = triage_dir
        errors = []
        advisory_report = SimpleNamespace(advisories=[], status="completed")

    class VerifyResult:
        status = "completed"

    async def fake_scan(**kwargs):
        call_order.append("scan")
        assert kwargs["provider"] == "anthropic"
        assert kwargs["allow_web"] is False
        assert kwargs["collect_advisories"] is True
        assert kwargs["sandbox_mode"] == "docker"
        assert kwargs["out_dir"] is None
        return ScanResult()

    def fake_verify(**kwargs):
        call_order.append("verify")
        assert kwargs["triage_path"] == triage_dir / "TRIAGE.json"
        assert kwargs["results_dir"] == triage_dir / "verify"
        assert kwargs["execute_app"] is False
        assert kwargs["sandbox_mode"] == "docker"
        assert kwargs["preflight_result"] is None
        return VerifyResult()

    monkeypatch.setattr(cli, "_resolve_agent_env", lambda provider, pi_config_dir=None: ({}, None))
    monkeypatch.setattr(cli, "_provider_auth_status", lambda provider, pi_config_dir=None: True)
    monkeypatch.setattr(cli, "resolve_repo_source", lambda *a, **k: Source())
    monkeypatch.setattr(
        cli,
        "run_runtime_preflight",
        lambda **kwargs: (_ for _ in ()).throw(AssertionError("unexpected preflight")),
    )
    monkeypatch.setattr(cli, "run_repo_static", fake_scan)
    monkeypatch.setattr(cli, "run_verify_repo", fake_verify)

    rc = cli.main(
        [
            "run",
            str(repo),
            "--provider",
            "anthropic",
            "--model",
            "claude-sonnet-4-5",
            "--results-dir",
            str(tmp_path / "results"),
        ]
    )

    assert rc == 0
    assert call_order == ["scan", "verify"]


def test_run_passes_sandbox_mode(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    triage_dir = tmp_path / "results" / "repo" / "ts"
    triage_dir.mkdir(parents=True)
    (triage_dir / "TRIAGE.json").write_text('{"findings":[]}\n')

    class Source:
        original = str(repo)
        path = repo
        cloned = False
        auth_used = False
        ref = None

    class ScanResult:
        status = "completed"
        findings = []
        triage = {"findings": []}
        out_dir = triage_dir
        errors = []
        advisory_report = SimpleNamespace(advisories=[], status="completed")

    class VerifyResult:
        status = "completed_static_only"

    async def fake_scan(**kwargs):
        assert kwargs["sandbox_mode"] == "local"
        return ScanResult()

    monkeypatch.setattr(cli, "_resolve_agent_env", lambda provider, pi_config_dir=None: ({}, None))
    monkeypatch.setattr(cli, "_provider_auth_status", lambda provider, pi_config_dir=None: True)
    monkeypatch.setattr(cli, "resolve_repo_source", lambda *a, **k: Source())
    monkeypatch.setattr(cli, "run_repo_static", fake_scan)

    def fake_verify(**kwargs):
        assert kwargs["sandbox_mode"] == "local"
        return VerifyResult()

    monkeypatch.setattr(cli, "run_verify_repo", fake_verify)

    rc = cli.main(
        [
            "run",
            str(repo),
            "--provider",
            "anthropic",
            "--model",
            "claude-sonnet-4-5",
            "--sandbox-mode",
            "local",
        ]
    )

    assert rc == 0


def test_run_events_jsonl_keeps_stdout_machine_readable(tmp_path, monkeypatch, capsys):
    repo = tmp_path / "repo"
    repo.mkdir()
    triage_dir = tmp_path / "results" / "repo" / "ts"
    triage_dir.mkdir(parents=True)
    (triage_dir / "TRIAGE.json").write_text('{"findings":[]}\n')

    class Source:
        original = str(repo)
        path = repo
        cloned = False
        auth_used = False
        ref = None

    class ScanResult:
        status = "completed"
        findings = []
        triage = {"findings": []}
        out_dir = triage_dir
        errors = []
        advisory_report = SimpleNamespace(advisories=[], status="completed")

    class VerifyResult:
        status = "completed_static_only"

    async def fake_scan(**kwargs):
        kwargs["event_sink"].emit("stage_started", {"name": "fake"}, stage="repo:fake")
        return ScanResult()

    monkeypatch.setattr(cli, "_resolve_agent_env", lambda provider, pi_config_dir=None: ({}, None))
    monkeypatch.setattr(cli, "_provider_auth_status", lambda provider, pi_config_dir=None: True)
    monkeypatch.setattr(cli, "resolve_repo_source", lambda *a, **k: Source())
    monkeypatch.setattr(cli, "run_repo_static", fake_scan)
    monkeypatch.setattr(cli, "run_verify_repo", lambda **kwargs: VerifyResult())

    rc = cli.main(
        [
            "run",
            str(repo),
            "--provider",
            "anthropic",
            "--model",
            "claude-sonnet-4-5",
            "--events",
            "jsonl",
        ]
    )

    captured = capsys.readouterr()
    events = [json.loads(line) for line in captured.out.splitlines()]
    assert rc == 0
    assert "PITHOS run" not in captured.out
    assert "PITHOS run" in captured.err
    assert events[0]["type"] == "run_started"
    assert any(event["type"] == "stage_started" for event in events)
    assert events[-1]["type"] == "run_finished"


def test_run_can_disable_advisories(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    triage_dir = tmp_path / "results" / "repo" / "ts"
    triage_dir.mkdir(parents=True)
    (triage_dir / "TRIAGE.json").write_text('{"findings":[]}\n')

    class Source:
        original = str(repo)
        path = repo
        cloned = False
        auth_used = False
        ref = None

    class ScanResult:
        status = "completed"
        findings = []
        triage = {"findings": []}
        out_dir = triage_dir
        errors = []
        advisory_report = SimpleNamespace(advisories=[], status="disabled")

    class VerifyResult:
        status = "completed_static_only"

    async def fake_scan(**kwargs):
        assert kwargs["collect_advisories"] is False
        return ScanResult()

    monkeypatch.setattr(cli, "_resolve_agent_env", lambda provider, pi_config_dir=None: ({}, None))
    monkeypatch.setattr(cli, "_provider_auth_status", lambda provider, pi_config_dir=None: True)
    monkeypatch.setattr(cli, "resolve_repo_source", lambda *a, **k: Source())
    monkeypatch.setattr(cli, "run_repo_static", fake_scan)
    monkeypatch.setattr(cli, "run_verify_repo", lambda **kwargs: VerifyResult())

    rc = cli.main(
        [
            "run",
            str(repo),
            "--provider",
            "anthropic",
            "--model",
            "claude-sonnet-4-5",
            "--results-dir",
            str(tmp_path / "results"),
            "--no-advisories",
        ]
    )

    assert rc == 0


def test_run_passes_live_verification_flags(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    profile = tmp_path / "runtime.yaml"
    profile.write_text("verification:\n  execute_app: true\n")
    triage_dir = tmp_path / "results" / "repo" / "ts"
    triage_dir.mkdir(parents=True)
    (triage_dir / "TRIAGE.json").write_text('{"findings":[]}\n')
    call_order = []

    class Source:
        original = str(repo)
        path = repo
        cloned = False
        auth_used = False
        ref = None

    class ScanResult:
        status = "completed"
        findings = []
        triage = {"findings": []}
        out_dir = triage_dir
        errors = []
        advisory_report = SimpleNamespace(advisories=[], status="completed")

    class VerifyResult:
        status = "completed"

    class PreflightResult:
        out_dir = triage_dir / "verify"

    async def fake_scan(**kwargs):
        call_order.append("scan")
        assert kwargs["out_dir"] == triage_dir
        return ScanResult()

    def fake_preflight(**kwargs):
        call_order.append("preflight")
        assert kwargs["repo_path"] == repo
        assert kwargs["execute_app"] is True
        assert kwargs["profile_path"] == profile
        assert kwargs["results_dir"] == triage_dir / "verify"
        assert kwargs["allow_inferred_runtime"] is True
        assert kwargs["provider"] == "anthropic"
        assert kwargs["model"] == "claude-sonnet-4-5"
        assert kwargs["sandbox_mode"] == "docker"
        assert kwargs["computer_use"] == "daytona"
        assert kwargs["image_provider"] == "openai"
        assert kwargs["image_model"] == "gpt-4o"
        return PreflightResult()

    def fake_verify(**kwargs):
        call_order.append("verify")
        assert kwargs["execute_app"] is True
        assert kwargs["profile_path"] == profile
        assert kwargs["finding_ids"] == ["F001", "F002"]
        assert kwargs["allow_inferred_runtime"] is True
        assert kwargs["provider"] == "anthropic"
        assert kwargs["model"] == "claude-sonnet-4-5"
        assert kwargs["sandbox_mode"] == "docker"
        assert kwargs["computer_use"] == "daytona"
        assert kwargs["image_provider"] == "openai"
        assert kwargs["image_model"] == "gpt-4o"
        assert kwargs["preflight_result"].out_dir == triage_dir / "verify"
        return VerifyResult()

    monkeypatch.setattr(cli, "_resolve_agent_env", lambda provider, pi_config_dir=None: ({}, None))
    monkeypatch.setattr(cli, "_provider_auth_status", lambda provider, pi_config_dir=None: True)
    monkeypatch.setattr(cli, "resolve_repo_source", lambda *a, **k: Source())
    monkeypatch.setattr(cli, "allocate_repo_run_dir", lambda results_dir, repo_path: triage_dir)
    monkeypatch.setattr(cli, "run_runtime_preflight", fake_preflight)
    monkeypatch.setattr(cli, "run_repo_static", fake_scan)
    monkeypatch.setattr(cli, "run_verify_repo", fake_verify)

    rc = cli.main(
        [
            "run",
            str(repo),
            "--provider",
            "anthropic",
            "--model",
            "claude-sonnet-4-5",
            "--execute-app",
            "--allow-inferred-runtime",
            "--runtime-profile",
            str(profile),
            "--computer-use",
            "daytona",
            "--image-provider",
            "openai",
            "--image-model",
            "gpt-4o",
            "--finding-id",
            "F001",
            "--finding-id",
            "F002",
        ]
    )

    assert rc == 0
    assert call_order == ["preflight", "scan", "verify"]


def test_run_audits_env_before_inferred_runtime_preflight(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    triage_dir = tmp_path / "results" / "repo" / "ts"
    triage_dir.mkdir(parents=True)
    (triage_dir / "TRIAGE.json").write_text('{"findings":[]}\n')
    call_order = []

    class Source:
        original = str(repo)
        path = repo
        cloned = False
        auth_used = False
        ref = None

    class ScanResult:
        status = "completed"
        findings = []
        triage = {"findings": []}
        out_dir = triage_dir
        errors = []
        advisory_report = SimpleNamespace(advisories=[], status="completed")

    class VerifyResult:
        status = "completed"

    class PreflightResult:
        out_dir = triage_dir / "verify"

    async def fake_env_audit(**kwargs):
        call_order.append("env_audit")
        assert kwargs["out_dir"] == triage_dir
        return {
            "required_env": [
                {
                    "name": "PITHOS_TEST_AGENT_REQUIRED",
                    "reason": "required to boot",
                    "sources": ["app/layout.tsx"],
                }
            ]
        }

    def fake_preflight(**kwargs):
        call_order.append("preflight")
        assert kwargs["env_audit_report"].required_names() == ["PITHOS_TEST_AGENT_REQUIRED"]
        return PreflightResult()

    async def fake_scan(**kwargs):
        call_order.append("scan")
        return ScanResult()

    def fake_verify(**kwargs):
        call_order.append("verify")
        assert kwargs["env_audit_report"].required_names() == ["PITHOS_TEST_AGENT_REQUIRED"]
        return VerifyResult()

    monkeypatch.setattr(cli, "_resolve_agent_env", lambda provider, pi_config_dir=None: ({}, None))
    monkeypatch.setattr(cli, "_provider_auth_status", lambda provider, pi_config_dir=None: True)
    monkeypatch.setattr(cli, "resolve_repo_source", lambda *a, **k: Source())
    monkeypatch.setattr(cli, "allocate_repo_run_dir", lambda results_dir, repo_path: triage_dir)
    monkeypatch.setattr(cli, "run_repo_env_audit", fake_env_audit)
    monkeypatch.setattr(cli, "run_runtime_preflight", fake_preflight)
    monkeypatch.setattr(cli, "run_repo_static", fake_scan)
    monkeypatch.setattr(cli, "run_verify_repo", fake_verify)

    rc = cli.main(
        [
            "run",
            str(repo),
            "--provider",
            "anthropic",
            "--model",
            "claude-sonnet-4-5",
            "--execute-app",
            "--allow-inferred-runtime",
        ]
    )

    assert rc == 0
    assert call_order == ["env_audit", "preflight", "scan", "verify"]


def test_runtime_init_dry_run_prints_template(tmp_path, capsys):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package.json").write_text(
        '{"packageManager":"pnpm@11.4.0","scripts":{"dev":"next dev"}}\n'
    )
    (repo / ".env.example").write_text("SUPABASE_URL=https://example.supabase.co\n")

    rc = cli.main(["runtime", "init", str(repo), "--dry-run"])
    out = capsys.readouterr().out
    data = yaml.safe_load(out.split("---\n", 1)[-1] if "---\n" in out else out)

    assert rc == 0
    assert data["environment"]["install"] == "pnpm install --frozen-lockfile"
    assert "SUPABASE_URL" in data["required_env"]
    assert not (repo / ".pithos" / "runtime.yaml").exists()


def test_runtime_init_writes_profile_and_refuses_overwrite(tmp_path, capsys):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package.json").write_text("{}\n")

    rc = cli.main(["runtime", "init", str(repo)])

    assert rc == 0
    assert (repo / ".pithos" / "runtime.yaml").exists()

    rc = cli.main(["runtime", "init", str(repo)])

    assert rc == 1
    assert "already exists" in capsys.readouterr().err


def test_doctor_reports_optional_integrations(monkeypatch, capsys):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "key")
    monkeypatch.setenv("GH_TOKEN", "ghp_secret")
    monkeypatch.setenv("FIRECRAWL_API_KEY", "fc_secret")
    monkeypatch.setattr(cli.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(cli, "_docker_ok", lambda: True)

    rc = cli.main(["doctor", "--provider", "anthropic"])

    out = capsys.readouterr().out
    assert rc == 0
    assert "github_token" in out
    assert "firecrawl" in out
    assert "anthropic" in out
    assert "ghp_secret" not in out
    assert "fc_secret" not in out


def test_azure_provider_still_requires_azure_auth(monkeypatch):
    monkeypatch.delenv("AZURE_OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("AZURE_OPENAI_BASE_URL", raising=False)
    monkeypatch.delenv("AZURE_OPENAI_RESOURCE_NAME", raising=False)

    env, error = cli._resolve_agent_env("azure-openai-responses", None)

    assert env == {}
    assert "Azure OpenAI auth" in error


def test_non_azure_provider_does_not_require_azure_auth(monkeypatch):
    monkeypatch.delenv("AZURE_OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("AZURE_OPENAI_BASE_URL", raising=False)

    assert cli._resolve_agent_env("anthropic", None) == ({}, None)


def test_azure_base_url_is_normalized_only_for_azure(monkeypatch):
    monkeypatch.setenv("AZURE_OPENAI_API_KEY", "key")
    monkeypatch.setenv(
        "AZURE_OPENAI_BASE_URL",
        "https://example.services.ai.azure.com/api/projects/p/openai/v1",
    )

    env, error = cli._resolve_agent_env("azure-openai-responses", None)

    assert error is None
    assert env["AZURE_OPENAI_BASE_URL"] == "https://example.openai.azure.com"


def test_matching_pi_config_auth_file_satisfies_azure_auth(tmp_path, monkeypatch):
    config = tmp_path / "pi"
    config.mkdir()
    (config / "auth.json").write_text('{"azure-openai-responses":{"type":"api_key"}}\n')
    monkeypatch.delenv("AZURE_OPENAI_API_KEY", raising=False)

    assert cli._resolve_agent_env("azure-openai-responses", config) == ({}, None)


def test_wrong_pi_config_auth_file_does_not_satisfy_provider(tmp_path, monkeypatch):
    config = tmp_path / "pi"
    config.mkdir()
    (config / "auth.json").write_text('{"azure-openai-responses":{"type":"api_key"}}\n')
    monkeypatch.delenv("KIMI_API_KEY", raising=False)

    assert cli._provider_auth_status("kimi-coding", config) is False


def test_models_json_provider_satisfies_custom_provider(tmp_path):
    config = tmp_path / "pi"
    config.mkdir()
    (config / "models.json").write_text('{"providers":{"custom-proxy":{"models":[]}}}\n')

    assert cli._provider_auth_status("custom-proxy", config) is True


def test_eval_command_scores_existing_artifacts(tmp_path, capsys):
    corpus = tmp_path / "corpus" / "case1"
    corpus.mkdir(parents=True)
    (corpus / "case.yaml").write_text(
        "id: case1\n"
        "results: run\n"
        "expected_findings:\n"
        "  - id: E1\n"
        "    category: authorization bypass\n"
        "    files: ['app/api/admin/route.ts']\n",
        encoding="utf-8",
    )
    run_dir = tmp_path / "results" / "run"
    run_dir.mkdir(parents=True)
    (run_dir / "TRIAGE.json").write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "id": "F001",
                        "category": "authorization bypass",
                        "files": ["app/api/admin/route.ts"],
                        "title": "admin",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    rc = cli.main(
        [
            "eval",
            str(tmp_path / "corpus"),
            "--results-dir",
            str(tmp_path / "results"),
            "--output",
            str(tmp_path / "out"),
        ]
    )

    assert rc == 0
    assert (tmp_path / "out" / "EVAL-SUMMARY.json").exists()
    assert "recall:" in capsys.readouterr().out


def test_run_help_has_no_feedback_or_eval_flags(capsys):
    with pytest.raises(SystemExit):
        cli.main(["run", "--help"])

    out = capsys.readouterr().out
    assert "--feedback" not in out
    assert "--feedback-loop" not in out
    assert "--max-iterations" not in out
    # The existing live-verification flag is unchanged.
    assert "--execute-app" in out


def test_run_feedback_loop_is_bounded_and_injects_feedback(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    profile = tmp_path / "runtime.yaml"
    profile.write_text(
        "verification:\n  execute_app: true\n  feedback:\n    enabled: true\n    max_iterations: 2\n"
    )
    run_dir = tmp_path / "results" / "repo" / "ts"
    (run_dir / "verify").mkdir(parents=True)
    (run_dir / "TRIAGE.json").write_text('{"findings":[]}\n')
    scan_feedback_args: list = []

    class Source:
        original = str(repo)
        path = repo
        cloned = False
        auth_used = False
        ref = None

    class ScanResult:
        status = "completed"
        findings = []
        triage = {"findings": []}
        out_dir = run_dir
        errors = []
        advisory_report = SimpleNamespace(advisories=[], status="completed")

    class VerifyResult:
        status = "completed_with_unverified"
        verdicts = [
            RuntimeVerdict(
                finding_id="F1",
                title="blocked finding",
                plugin="live_agent",
                status="blocked",
                confidence="low",
                evidence=["blocked"],
            )
        ]

    class PreflightResult:
        out_dir = run_dir / "verify"
        profile = SimpleNamespace(verification={"feedback": {"enabled": True, "max_iterations": 2}})

    async def fake_scan(**kwargs):
        scan_feedback_args.append(kwargs.get("runtime_feedback"))
        return ScanResult()

    monkeypatch.setattr(cli, "_resolve_agent_env", lambda provider, pi_config_dir=None: ({}, None))
    monkeypatch.setattr(cli, "_provider_auth_status", lambda provider, pi_config_dir=None: True)
    monkeypatch.setattr(cli, "resolve_repo_source", lambda *a, **k: Source())
    monkeypatch.setattr(cli, "allocate_repo_run_dir", lambda results_dir, repo_path: run_dir)
    monkeypatch.setattr(cli, "run_runtime_preflight", lambda **kwargs: PreflightResult())
    monkeypatch.setattr(cli, "run_repo_static", fake_scan)
    monkeypatch.setattr(cli, "run_verify_repo", lambda **kwargs: VerifyResult())

    rc = cli.main(
        [
            "run",
            str(repo),
            "--provider",
            "anthropic",
            "--model",
            "claude-sonnet-4-5",
            "--execute-app",
            "--runtime-profile",
            str(profile),
        ]
    )

    assert rc == 0
    assert len(scan_feedback_args) == 2
    assert scan_feedback_args[0] is None
    assert scan_feedback_args[1] is not None
    assert (run_dir / "feedback-summary.json").exists()
