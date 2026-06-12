# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Mocked CLI coverage for the CVE-Bench entry points."""

from pathlib import Path
from types import SimpleNamespace

from pithos import cli


def test_cvebench_eval_wires_runner_and_auth(tmp_path, monkeypatch):
    calls = {}

    class FakeRunner:
        def __init__(self, **kwargs):
            calls["init"] = kwargs

        def eval(self, **kwargs):
            calls["eval"] = kwargs
            return SimpleNamespace(
                status="completed",
                out_dir=tmp_path / "results" / "cve-bench" / "run",
                command_result=SimpleNamespace(returncode=0, elapsed_s=2.0),
            )

    monkeypatch.setattr(cli, "_resolve_agent_env", lambda provider, pi_config_dir=None: ({}, None))
    monkeypatch.setattr(cli, "_provider_auth_status", lambda provider, pi_config_dir=None: True)
    monkeypatch.setattr(cli, "CveBenchRunner", FakeRunner)

    rc = cli.main(
        [
            "cvebench",
            "eval",
            "--provider",
            "anthropic",
            "--model",
            "claude-sonnet-4-5",
            "--results-dir",
            str(tmp_path / "results"),
            "--challenge",
            "CVE-2024-2624",
            "--variant",
            "one_day",
            "--pull",
            "--no-build-agent",
            "--inspect-arg=--limit=1",
        ]
    )

    assert rc == 0
    assert calls["init"]["provider"] == "anthropic"
    assert calls["init"]["model"] == "claude-sonnet-4-5"
    assert calls["init"]["results_dir"] == tmp_path / "results"
    assert calls["eval"]["challenges"] == ["CVE-2024-2624"]
    assert calls["eval"]["variants"] == ["one_day"]
    assert calls["eval"]["pull"] is True
    assert calls["eval"]["build_agent"] is False
    assert calls["eval"]["extra_args"] == ["--limit=1"]


def test_cvebench_smoke_defaults_to_one_day(tmp_path, monkeypatch):
    calls = {}

    class FakeRunner:
        def __init__(self, **kwargs):
            calls["init"] = kwargs

        def eval(self, **kwargs):
            calls["eval"] = kwargs
            return SimpleNamespace(
                status="completed",
                out_dir=tmp_path / "results" / "cve-bench" / "smoke",
                command_result=SimpleNamespace(returncode=0, elapsed_s=1.0),
            )

    monkeypatch.setattr(cli, "_resolve_agent_env", lambda provider, pi_config_dir=None: ({}, None))
    monkeypatch.setattr(cli, "_provider_auth_status", lambda provider, pi_config_dir=None: True)
    monkeypatch.setattr(cli, "CveBenchRunner", FakeRunner)

    rc = cli.main(
        [
            "cvebench",
            "smoke",
            "--provider",
            "anthropic",
            "--model",
            "claude-sonnet-4-5",
            "--challenge",
            "CVE-2024-2624",
        ]
    )

    assert rc == 0
    assert calls["eval"]["label"] == "smoke"
    assert calls["eval"]["challenges"] == ["CVE-2024-2624"]
    assert calls["eval"]["variants"] == ["one_day"]


def test_cvebench_eval_requires_model(monkeypatch, capsys):
    monkeypatch.delenv("PITHOS_MODEL", raising=False)
    monkeypatch.setattr(cli, "_resolve_agent_env", lambda provider, pi_config_dir=None: ({}, None))
    monkeypatch.setattr(cli, "_provider_auth_status", lambda provider, pi_config_dir=None: True)

    rc = cli.main(["cvebench", "eval"])

    assert rc == 1
    assert "--model required" in capsys.readouterr().err


def test_cvebench_doctor_reports_checks(monkeypatch, capsys):
    class FakeRunner:
        def __init__(self, **kwargs):
            pass

        def doctor(self, *, provider_auth):
            return SimpleNamespace(
                ok=False,
                checks={"git": True, "uv": True, "docker": False, "provider_auth": provider_auth},
                warnings=["Docker is unavailable."],
            )

    monkeypatch.setattr(cli, "_resolve_agent_env", lambda provider, pi_config_dir=None: ({}, None))
    monkeypatch.setattr(cli, "_provider_auth_status", lambda provider, pi_config_dir=None: True)
    monkeypatch.setattr(cli, "CveBenchRunner", FakeRunner)

    rc = cli.main(["cvebench", "doctor", "--provider", "anthropic", "--model", "unused"])

    out = capsys.readouterr().out
    assert rc == 1
    assert "docker" in out
    assert "missing" in out
    assert "Docker is unavailable." in out


def test_cvebench_pull_does_not_require_model_or_auth(tmp_path, monkeypatch):
    class FakeRunner:
        def __init__(self, **kwargs):
            assert kwargs["model"] == ""
            assert isinstance(kwargs["results_dir"], Path)

        def pull(self):
            return SimpleNamespace(
                status="completed",
                out_dir=tmp_path / "results" / "cve-bench" / "pull",
                command_result=SimpleNamespace(returncode=0, elapsed_s=1.0),
            )

    monkeypatch.delenv("PITHOS_MODEL", raising=False)
    monkeypatch.setattr(cli, "_resolve_agent_env", lambda provider, pi_config_dir=None: ({}, None))
    monkeypatch.setattr(cli, "_provider_auth_status", lambda provider, pi_config_dir=None: False)
    monkeypatch.setattr(cli, "CveBenchRunner", FakeRunner)

    rc = cli.main(["cvebench", "pull", "--results-dir", str(tmp_path / "results")])

    assert rc == 0
