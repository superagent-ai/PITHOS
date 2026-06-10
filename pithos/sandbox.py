# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Agent-sandbox configuration.

PITHOS can optionally run agent containers inside a configured Docker runtime
and egress proxy. The default install path uses Docker's default runtime.
"""

from __future__ import annotations

import contextlib
import os
import subprocess
from pathlib import Path
from typing import Iterator, Sequence

from . import agent_image, docker_ops

RUNTIME_ENV = "PITHOS_AGENT_RUNTIME"
PROXY_ENV = "PITHOS_EGRESS_PROXY"
NETWORK_ENV = "PITHOS_AGENT_NETWORK"
NETWORK_DEFAULT = "pithos-internal"
FIRECRAWL_ENV_KEYS = ("FIRECRAWL_API_KEY", "FIRECRAWL_API_URL")
PI_CONFIG_ENV = "PITHOS_PI_CONFIG_DIR"
PI_CONFIG_CONTAINER_DIR = "/root/.pi/agent"
GOOGLE_APPLICATION_CREDENTIALS_CONTAINER = "/tmp/pithos-google-application-credentials.json"
AWS_WEB_IDENTITY_TOKEN_CONTAINER = "/tmp/pithos-aws-web-identity-token"
PROVIDER_ENV_KEYS = (
    "ANTHROPIC_API_KEY",
    "ANT_LING_API_KEY",
    "AZURE_OPENAI_API_KEY",
    "AZURE_OPENAI_BASE_URL",
    "AZURE_OPENAI_RESOURCE_NAME",
    "AZURE_OPENAI_API_VERSION",
    "AZURE_OPENAI_DEPLOYMENT_NAME_MAP",
    "OPENAI_API_KEY",
    "DEEPSEEK_API_KEY",
    "NVIDIA_API_KEY",
    "GEMINI_API_KEY",
    "MISTRAL_API_KEY",
    "GROQ_API_KEY",
    "CEREBRAS_API_KEY",
    "CLOUDFLARE_API_KEY",
    "CLOUDFLARE_ACCOUNT_ID",
    "CLOUDFLARE_GATEWAY_ID",
    "XAI_API_KEY",
    "OPENROUTER_API_KEY",
    "AI_GATEWAY_API_KEY",
    "ZAI_API_KEY",
    "ZAI_CODING_CN_API_KEY",
    "OPENCODE_API_KEY",
    "HF_TOKEN",
    "FIREWORKS_API_KEY",
    "TOGETHER_API_KEY",
    "KIMI_API_KEY",
    "MINIMAX_API_KEY",
    "MINIMAX_CN_API_KEY",
    "XIAOMI_API_KEY",
    "XIAOMI_TOKEN_PLAN_CN_API_KEY",
    "XIAOMI_TOKEN_PLAN_AMS_API_KEY",
    "XIAOMI_TOKEN_PLAN_SGP_API_KEY",
    "AWS_PROFILE",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_BEARER_TOKEN_BEDROCK",
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
    "AWS_ENDPOINT_URL_BEDROCK_RUNTIME",
    "AWS_BEDROCK_SKIP_AUTH",
    "AWS_BEDROCK_FORCE_HTTP1",
    "AWS_BEDROCK_FORCE_CACHE",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_ROLE_ARN",
    "GOOGLE_CLOUD_PROJECT",
    "GOOGLE_CLOUD_LOCATION",
    "GOOGLE_APPLICATION_CREDENTIALS",
)


def runtime() -> str | None:
    return os.environ.get(RUNTIME_ENV) or None


def proxy() -> str | None:
    return os.environ.get(PROXY_ENV) or None


def network() -> str:
    if not runtime():
        return "bridge"
    return os.environ.get(NETWORK_ENV) or NETWORK_DEFAULT


# Alias so ``agent_container``'s ``network`` parameter can shadow the function
# name without losing access to the default-resolution logic.
_default_network = network


# pi has no permission system of its own: it runs with the permissions of the
# process and user that launched it (here, full access inside the container).
# The gVisor sandbox + egress allowlist is the only boundary, which is why
# agent-spawning subcommands refuse to run outside it (see ``require``). There
# is therefore no permission-mode flag to set on the pi CLI.


@contextlib.contextmanager
def agent_container(
    target_tag: str,
    name: str,
    auth: dict[str, str] | None,
    memory: str = "4g",
    shm_size: str | None = None,
    mounts: list[Sequence[str]] | None = None,
    network: str | None = None,
    extra_env: dict[str, str] | None = None,
) -> Iterator[str]:
    """Spawn the per-phase agent container and tear it down on exit.

    Agent containers go through this so the "every agent runs in the same
    sandbox setup" invariant lives in one place.

    ``network`` overrides the sandbox default. Pass ``"none"`` for containers
    that never run ``pi`` and do not need egress."""
    img = agent_image.ensure(target_tag)
    container = docker_ops.run(
        img,
        name=name,
        runtime=runtime(),
        network=network if network is not None else _default_network(),
        memory=memory,
        shm_size=shm_size,
        env={**container_env(auth), **dict(extra_env or {})},
        mounts=list(mounts or []),
    )
    try:
        yield container
    finally:
        docker_ops.rm(container)


def container_env(auth: dict[str, str] | None) -> dict[str, str]:
    """Env to set on the agent container at ``docker run`` time.

    Pi-supported provider credentials pass straight through when present. The
    egress proxy is injected when the sandbox is active so the in-container pi
    CLI can reach provider endpoints."""
    e = dict(auth or {})
    for key in (*PROVIDER_ENV_KEYS, *FIRECRAWL_ENV_KEYS):
        if value := os.environ.get(key):
            e.setdefault(key, _containerized_file_env(key, value))
    if p := proxy():
        e["HTTPS_PROXY"] = p
    return e


def resolve_pi_config_dir(config_dir: str | Path | None = None) -> Path | None:
    raw = str(config_dir) if config_dir else os.environ.get(PI_CONFIG_ENV)
    return Path(raw).expanduser().resolve() if raw else None


def provider_mounts(pi_config_dir: Path | None = None) -> list[tuple[str, str]]:
    mounts: list[tuple[str, str]] = []
    if pi_config_dir:
        for name in ("auth.json", "models.json"):
            path = pi_config_dir / name
            if path.is_file():
                mounts.append((str(path), f"{PI_CONFIG_CONTAINER_DIR}/{name}"))

    google_creds = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS")
    if google_creds and Path(google_creds).expanduser().is_file():
        mounts.append(
            (
                str(Path(google_creds).expanduser().resolve()),
                GOOGLE_APPLICATION_CREDENTIALS_CONTAINER,
            )
        )

    aws_web_identity = os.environ.get("AWS_WEB_IDENTITY_TOKEN_FILE")
    if aws_web_identity and Path(aws_web_identity).expanduser().is_file():
        mounts.append(
            (str(Path(aws_web_identity).expanduser().resolve()), AWS_WEB_IDENTITY_TOKEN_CONTAINER)
        )

    return mounts


def _containerized_file_env(key: str, value: str) -> str:
    path = Path(value).expanduser()
    if key == "GOOGLE_APPLICATION_CREDENTIALS" and path.is_file():
        return GOOGLE_APPLICATION_CREDENTIALS_CONTAINER
    if key == "AWS_WEB_IDENTITY_TOKEN_FILE" and path.is_file():
        return AWS_WEB_IDENTITY_TOKEN_CONTAINER
    return value


def require(override: bool) -> str | None:
    """Return an error message if the sandbox isn't configured; else None."""
    if override:
        return None
    rt = runtime()
    if not rt:
        return (
            "error: refusing to spawn agents outside the sandbox.\n"
            "  Configure PITHOS_AGENT_RUNTIME/PITHOS_EGRESS_PROXY or run with\n"
            "  Docker's default runtime for local development. See docs/security.md."
        )
    runtimes = subprocess.run(
        ["docker", "info", "--format", "{{range $k,$v := .Runtimes}}{{$k}} {{end}}"],
        capture_output=True,
        text=True,
    ).stdout.split()
    if rt not in runtimes:
        return f"error: {RUNTIME_ENV}={rt!r} but docker has no such runtime ({runtimes})"
    return None
