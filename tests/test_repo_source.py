# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Repository source resolution for local paths and GitHub URLs."""

from pithos import repo_source


def test_parse_github_urls():
    assert repo_source.parse_github_url("https://github.com/acme/widget") == ("acme", "widget")
    assert repo_source.parse_github_url("https://github.com/acme/widget.git") == ("acme", "widget")
    assert repo_source.parse_github_url("git@github.com:acme/widget.git") == ("acme", "widget")
    assert repo_source.parse_github_url("github.com/acme/widget") == ("acme", "widget")
    assert repo_source.parse_github_url("https://gitlab.com/acme/widget") is None


def test_resolve_local_path_does_not_clone(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()

    source = repo_source.resolve_repo_source(repo)

    assert source.path == repo.resolve()
    assert source.cloned is False
    assert source.remote_url is None


def test_resolve_github_url_clones_to_cache(tmp_path, monkeypatch):
    calls = []

    def fake_run_git(args, *, token=None):
        calls.append((args, token))
        if args[0] == "clone":
            dest = tmp_path / "cache" / "acme-widget"
            (dest / ".git").mkdir(parents=True)

    monkeypatch.setattr(repo_source, "_run_git", fake_run_git)

    source = repo_source.resolve_repo_source(
        "https://github.com/acme/widget",
        cache_dir=tmp_path / "cache",
        ref="main",
    )

    assert source.cloned is True
    assert source.remote_url == "https://github.com/acme/widget.git"
    assert source.path == (tmp_path / "cache" / "acme-widget").resolve()
    assert calls == [
        (
            [
                "clone",
                "--branch",
                "main",
                "https://github.com/acme/widget.git",
                str(source.path),
            ],
            None,
        ),
        (["-C", str(source.path), "checkout", "--detach", "main"], None),
    ]


def test_https_private_repo_uses_token_without_persisting_it(tmp_path, monkeypatch):
    calls = []

    def fake_run_git(args, *, token=None):
        calls.append((args, token))
        if args[0] == "clone":
            dest = tmp_path / "cache" / "acme-private"
            (dest / ".git").mkdir(parents=True)

    monkeypatch.setenv("GH_TOKEN", "ghp_secret")
    monkeypatch.setattr(repo_source, "_run_git", fake_run_git)

    source = repo_source.resolve_repo_source(
        "https://github.com/acme/private",
        cache_dir=tmp_path / "cache",
    )

    assert source.auth_used is True
    assert source.remote_url == "https://github.com/acme/private.git"
    assert "ghp_secret" not in source.remote_url
    assert calls[0][1] == "ghp_secret"
    assert "ghp_secret" not in " ".join(calls[0][0])


def test_ssh_repo_bypasses_token(tmp_path, monkeypatch):
    calls = []

    def fake_run_git(args, *, token=None):
        calls.append((args, token))
        if args[0] == "clone":
            dest = tmp_path / "cache" / "acme-private"
            (dest / ".git").mkdir(parents=True)

    monkeypatch.setenv("GH_TOKEN", "ghp_secret")
    monkeypatch.setattr(repo_source, "_run_git", fake_run_git)

    source = repo_source.resolve_repo_source(
        "git@github.com:acme/private.git",
        cache_dir=tmp_path / "cache",
    )

    assert source.auth_used is False
    assert source.remote_url == "git@github.com:acme/private.git"
    assert calls[0] == (
        ["clone", "git@github.com:acme/private.git", str(source.path)],
        None,
    )


def test_existing_cache_is_unshallowed(tmp_path, monkeypatch):
    calls = []
    repo = tmp_path / "cache" / "acme-widget"
    (repo / ".git").mkdir(parents=True)
    (repo / ".git" / "shallow").write_text("abc123\n")

    def fake_run_git(args, *, token=None):
        calls.append((args, token))

    monkeypatch.setattr(repo_source, "_run_git", fake_run_git)

    source = repo_source.resolve_repo_source(
        "https://github.com/acme/widget",
        cache_dir=tmp_path / "cache",
    )

    assert source.path == repo.resolve()
    assert calls == [
        (["-C", str(repo.resolve()), "fetch", "--unshallow", "--tags", "--prune"], None),
        (["-C", str(repo.resolve()), "pull", "--ff-only"], None),
    ]


def test_existing_full_cache_fetches_without_depth(tmp_path, monkeypatch):
    calls = []
    repo = tmp_path / "cache" / "acme-widget"
    (repo / ".git").mkdir(parents=True)

    def fake_run_git(args, *, token=None):
        calls.append((args, token))

    monkeypatch.setattr(repo_source, "_run_git", fake_run_git)

    repo_source.resolve_repo_source("https://github.com/acme/widget", cache_dir=tmp_path / "cache")

    assert calls == [
        (["-C", str(repo.resolve()), "fetch", "--tags", "--prune"], None),
        (["-C", str(repo.resolve()), "pull", "--ff-only"], None),
    ]
    assert all("--depth" not in args for args, _ in calls)


def test_redact_secrets(monkeypatch):
    monkeypatch.setenv("GH_TOKEN", "ghp_secret")
    assert repo_source.redact_secrets("failed ghp_secret") == "failed [redacted]"
