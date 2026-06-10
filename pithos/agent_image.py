# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
#
# Adapted from the Claude Code reference harness to install the pi coding agent.
"""Build the per-target agent image: target binary + pi CLI.

The agent runs *inside* its container, so the container needs the CLI. To
avoid one node+npm install per target, ``ensure()`` builds a shared
``pithos-agent-base:<pi-version>`` once (gcc:14 + Node 22 + pinned pi
CLI) and then layers each target's ``/work`` on top via ``COPY --from``. Target
Dockerfiles stay unchanged (single source of truth for the binary build).

pi requires Node >= 22.19, newer than Debian's packaged nodejs, so the base
image pulls Node 22 from NodeSource before installing
``@earendil-works/pi-coding-agent``.
"""

from __future__ import annotations

import functools
import os
import re
import subprocess
import tempfile
import textwrap

from . import docker_ops

PI_VERSION = "0.78.1"  # bump alongside the dev-env CLI pin
BASE_TAG = f"pithos-agent-base:{PI_VERSION}"
FIRECRAWL_PI_PACKAGE_ENV = "PITHOS_FIRECRAWL_PI_PACKAGE"
DEFAULT_FIRECRAWL_PI_PACKAGE = "git:github.com/firecrawl/pi-firecrawl"
_TAG_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._/:-]*$")


def agent_tag(target_tag: str) -> str:
    """Distinct agent-image tag per *full* target tag, so a committed
    ``<name>:<uuid>`` snapshot doesn't collide with ``<name>:v1``."""
    return f"{target_tag.replace(':', '-')}-agent:{PI_VERSION}"


def _build(dockerfile: str, tag: str) -> None:
    with tempfile.TemporaryDirectory() as ctx:
        with open(f"{ctx}/Dockerfile", "w") as f:
            f.write(dockerfile)
        subprocess.run(
            ["docker", "build", "-q", "-t", tag, ctx],
            check=True,
            capture_output=True,
            text=True,
        )


def _base_dockerfile() -> str:
    return textwrap.dedent(f"""\
        FROM gcc:14
        RUN apt-get update && \\
            apt-get install -y --no-install-recommends \\
                ca-certificates curl gnupg xxd gdb && \\
            curl -fsSL https://deb.nodesource.com/setup_22.x | bash - && \\
            apt-get install -y --no-install-recommends nodejs && \\
            rm -rf /var/lib/apt/lists/* && \\
            corepack enable && \\
            npm install -g --ignore-scripts \\
                @earendil-works/pi-coding-agent@{PI_VERSION}
        WORKDIR /work
    """)


def _ensure_base() -> str:
    if docker_ops.image_exists(BASE_TAG):
        return BASE_TAG
    # xxd + gdb are useful for source and binary inspection. Anything the
    # prompts promise has to live in this base layer.
    #
    # Node 22 comes from NodeSource because pi needs >= 22.19 and Debian ships
    # an older nodejs. --ignore-scripts matches pi's documented install.
    _build(_base_dockerfile(), BASE_TAG)
    return BASE_TAG


def _ensure_firecrawl_base() -> str:
    package = os.environ.get(FIRECRAWL_PI_PACKAGE_ENV, DEFAULT_FIRECRAWL_PI_PACKAGE)
    tag = firecrawl_base_tag(package)
    if docker_ops.image_exists(tag):
        return tag
    _ensure_base()
    _build(
        textwrap.dedent(f"""\
            FROM {BASE_TAG}
            RUN pi install {package}
            WORKDIR /work
        """),
        tag,
    )
    return tag


def firecrawl_base_tag(package: str = DEFAULT_FIRECRAWL_PI_PACKAGE) -> str:
    suffix = re.sub(r"[^a-zA-Z0-9_.-]+", "-", package).strip("-").lower()
    return f"pithos-agent-base-firecrawl:{PI_VERSION}-{suffix}"


def ensure_base(*, with_firecrawl: bool = False) -> str:
    """Build (if missing) and return the generic pi agent base image tag."""
    return _ensure_firecrawl_base() if with_firecrawl else _ensure_base()


@functools.lru_cache(maxsize=None)
def ensure(target_tag: str) -> str:
    """Build (if missing) and return the agent-image tag for ``target_tag``."""
    if not _TAG_RE.match(target_tag):
        raise ValueError(f"invalid image tag: {target_tag!r}")
    tag = agent_tag(target_tag)
    if docker_ops.image_exists(tag):
        return tag
    _ensure_base()
    _build(
        f"FROM {BASE_TAG}\nCOPY --from={target_tag} /work /work\n",
        tag,
    )
    subprocess.run(
        ["docker", "tag", tag, f"{tag.rsplit(':', 1)[0]}:latest"],
        check=True,
    )
    return tag
