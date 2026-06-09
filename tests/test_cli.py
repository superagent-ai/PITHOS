# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""CLI coverage for the public PITHOS surface."""

from types import SimpleNamespace

from pithos import cli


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
        assert kwargs["provider"] == "anthropic"
        assert kwargs["allow_web"] is False
        assert kwargs["collect_advisories"] is True
        return ScanResult()

    def fake_verify(**kwargs):
        assert kwargs["triage_path"] == triage_dir / "TRIAGE.json"
        assert kwargs["results_dir"] == triage_dir / "verify"
        return VerifyResult()

    monkeypatch.setattr(cli, "_resolve_agent_env", lambda provider, pi_config_dir=None: ({}, None))
    monkeypatch.setattr(cli, "_provider_auth_status", lambda provider, pi_config_dir=None: True)
    monkeypatch.setattr(cli, "resolve_repo_source", lambda *a, **k: Source())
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
