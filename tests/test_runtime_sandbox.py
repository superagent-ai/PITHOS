# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Unit coverage for disposable runtime sandbox helpers."""

from pithos.runtime_profile import AppRuntimeProfile
from pithos.runtime_sandbox import EphemeralAppSandbox


def test_sandbox_uses_explicit_env_and_runs_install(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".env.test").write_text("FROM_FILE=file-value\nSECRET_TOKEN=secret-value\n")
    monkeypatch.setenv("FROM_FILE", "explicit-value")
    marker = "marker.txt"
    profile = AppRuntimeProfile(
        repo_path=repo,
        install_command=f"python -c \"import os; open('{marker}', 'w').write(os.environ['FROM_FILE'])\"",
        environment={"sandbox": "subprocess"},
        env_files=[".env.test"],
        env={"INLINE_VALUE": "inline", "FROM_FILE": "${FROM_FILE}"},
        required_env=["REQUIRED_TOKEN"],
    )

    with EphemeralAppSandbox(profile, tmp_path / "out") as app:
        results = app.prepare()

        assert results[0].returncode == 0
        assert app.repo_copy is not None
        assert (app.repo_copy / marker).read_text() == "explicit-value"
        assert app.env()["INLINE_VALUE"] == "inline"


def test_sandbox_verification_env_only_includes_declared_names(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setenv("REQUIRED_TOKEN", "secret")
    monkeypatch.setenv("UNDECLARED_TOKEN", "nope")
    profile = AppRuntimeProfile(
        repo_path=repo,
        environment={"sandbox": "subprocess"},
        env={"COPIED": "${REQUIRED_TOKEN}"},
        required_env=["REQUIRED_TOKEN"],
    )

    with EphemeralAppSandbox(profile, tmp_path / "out") as app:
        env = app.verification_env()

    assert env["REQUIRED_TOKEN"] == "secret"
    assert env["COPIED"] == "secret"
    assert "UNDECLARED_TOKEN" not in env
