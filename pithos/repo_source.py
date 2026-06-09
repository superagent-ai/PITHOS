# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Resolve local repository paths and GitHub URLs to local checkouts."""

from __future__ import annotations

import re
import os
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from . import sandbox


DEFAULT_REPO_CACHE = Path(".vp-cache/repos")


class RepoSourceError(ValueError):
    """Raised when a repository source cannot be resolved safely."""


@dataclass(frozen=True)
class RepoSource:
    original: str
    path: Path
    cloned: bool
    remote_url: str | None = None
    ref: str | None = None
    auth_used: bool = False


def resolve_repo_source(
    source: str | Path,
    *,
    cache_dir: Path = DEFAULT_REPO_CACHE,
    ref: str | None = None,
) -> RepoSource:
    """Return a local checkout for ``source``.

    ``source`` may be a local path or a GitHub HTTPS/SSH URL. URL sources are
    cloned into ``cache_dir`` and updated with non-destructive git operations.
    """
    raw = str(source)
    gh = parse_github_url(raw)
    if gh is None:
        path = Path(raw).expanduser().resolve()
        return RepoSource(original=raw, path=path, cloned=False, ref=ref)

    owner, repo = gh
    dest = (cache_dir / f"{owner}-{repo}").expanduser().resolve()
    dest.parent.mkdir(parents=True, exist_ok=True)
    url = clone_url_for_source(raw, owner, repo)
    token = github_token() if is_https_github_source(raw) else None

    if not (dest / ".git").exists():
        clone_args = ["clone"]
        if ref:
            clone_args += ["--branch", ref]
        clone_args += [url, str(dest)]
        _run_git(clone_args, token=token)
    elif is_shallow_checkout(dest):
        _run_git(["-C", str(dest), "fetch", "--unshallow", "--tags", "--prune"], token=token)
    else:
        _run_git(["-C", str(dest), "fetch", "--tags", "--prune"], token=token)

    if ref:
        _run_git(["-C", str(dest), "checkout", "--detach", ref])
    elif (dest / ".git").exists():
        _run_git(["-C", str(dest), "pull", "--ff-only"], token=token)

    return RepoSource(
        original=raw,
        path=dest,
        cloned=True,
        remote_url=sanitized_remote_url(raw, owner, repo),
        ref=ref,
        auth_used=bool(token),
    )


def parse_github_url(value: str) -> tuple[str, str] | None:
    value = value.strip()
    ssh = re.fullmatch(r"git@github\.com:([^/\s]+)/([^/\s]+?)(?:\.git)?", value)
    if ssh:
        return _clean(ssh.group(1), ssh.group(2))

    if "://" not in value and value.startswith("github.com/"):
        value = f"https://{value}"

    try:
        parsed = urlparse(value)
    except ValueError:
        return None
    if parsed.scheme not in {"http", "https", "ssh", "git"}:
        return None
    if parsed.hostname != "github.com":
        return None
    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) < 2:
        return None
    return _clean(parts[0], parts[1])


def canonical_https_url(owner: str, repo: str) -> str:
    return f"https://github.com/{owner}/{repo}.git"


def canonical_ssh_url(owner: str, repo: str) -> str:
    return f"git@github.com:{owner}/{repo}.git"


def is_https_github_source(value: str) -> bool:
    value = value.strip()
    if "://" not in value and value.startswith("github.com/"):
        return True
    try:
        parsed = urlparse(value)
    except ValueError:
        return False
    return parsed.scheme in {"http", "https"} and parsed.hostname == "github.com"


def clone_url_for_source(value: str, owner: str, repo: str) -> str:
    value = value.strip()
    if value.startswith("git@github.com:"):
        return canonical_ssh_url(owner, repo)
    try:
        parsed = urlparse(value if "://" in value else "")
    except ValueError:
        parsed = None
    if parsed and parsed.scheme in {"ssh", "git"} and parsed.hostname == "github.com":
        return canonical_ssh_url(owner, repo)
    return canonical_https_url(owner, repo)


def sanitized_remote_url(value: str, owner: str, repo: str) -> str:
    if clone_url_for_source(value, owner, repo).startswith("git@github.com:"):
        return canonical_ssh_url(owner, repo)
    return canonical_https_url(owner, repo)


def github_token() -> str | None:
    return os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or None


def is_shallow_checkout(repo: Path) -> bool:
    return (repo / ".git" / "shallow").exists()


def _clean(owner: str, repo: str) -> tuple[str, str]:
    repo = repo.removesuffix(".git")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", owner):
        raise RepoSourceError(f"unsupported GitHub owner: {owner!r}")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", repo):
        raise RepoSourceError(f"unsupported GitHub repo: {repo!r}")
    return owner, repo


def _run_git(args: list[str], *, token: str | None = None) -> None:
    env = os.environ.copy()
    askpass: tempfile.NamedTemporaryFile[str] | None = None
    if token:
        env["GIT_TERMINAL_PROMPT"] = "0"
        env["PITHOS_GITHUB_TOKEN"] = token
        askpass = tempfile.NamedTemporaryFile("w", delete=False)
        askpass.write(
            "#!/bin/sh\n"
            'case "$1" in\n'
            "  *Username*) printf '%s\\n' 'x-access-token' ;;\n"
            "  *Password*) printf '%s\\n' \"$PITHOS_GITHUB_TOKEN\" ;;\n"
            "  *) printf '\\n' ;;\n"
            "esac\n"
        )
        askpass.close()
        Path(askpass.name).chmod(0o700)
        env["GIT_ASKPASS"] = askpass.name
    try:
        r = subprocess.run(
            ["git", *args],
            capture_output=True,
            text=True,
            errors="replace",
            check=False,
            env=env,
        )
    finally:
        if askpass:
            Path(askpass.name).unlink(missing_ok=True)
    if r.returncode != 0:
        stderr = redact_secrets(r.stderr.strip())
        raise RepoSourceError(
            f"git {' '.join(redact_secrets(a) for a in args)} failed with exit "
            f"{r.returncode}: {stderr}"
        )


def redact_secrets(value: str) -> str:
    for secret in (
        os.environ.get("GH_TOKEN"),
        os.environ.get("GITHUB_TOKEN"),
        *(os.environ.get(key) for key in (*sandbox.PROVIDER_ENV_KEYS, *sandbox.FIRECRAWL_ENV_KEYS)),
    ):
        if secret:
            value = value.replace(secret, "[redacted]")
    return value
