# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Execution backends for static repo-review agent stages."""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path
from typing import Protocol

from . import agent_image, docker_ops, sandbox
from .agent import parse_xml_tag, run_agent, run_agent_process
from .events import NULL_EVENT_SINK, EventSinkLike

REPO_MOUNT = "/repo"
DEFAULT_STATIC_EXCLUDE_TOOLS = ["write", "edit"]
SANDBOX_MODES = ("docker", "local")


class ExecutionBackend(Protocol):
    """Runs one static agent stage and returns the text artifact plus transport error."""

    async def run_stage(
        self,
        *,
        prompt: str,
        provider: str,
        model: str,
        agent_env: dict[str, str],
        repo_path: Path,
        pi_config_dir: Path | None,
        stage_name: str,
        transcript_path: Path,
        progress_prefix: str,
        primary_tag: str,
        system_prompt: str,
        max_resume_attempts: int = 3,
        allow_web: bool = False,
        tools: list[str] | None = None,
        exclude_tools: list[str] | None = None,
        event_sink: EventSinkLike = NULL_EVENT_SINK,
    ) -> tuple[str, str | None]: ...


class DockerExecutionBackend:
    """Current Docker-backed static agent execution path."""

    mode = "docker"

    async def run_stage(
        self,
        *,
        prompt: str,
        provider: str,
        model: str,
        agent_env: dict[str, str],
        repo_path: Path,
        pi_config_dir: Path | None,
        stage_name: str,
        transcript_path: Path,
        progress_prefix: str,
        primary_tag: str,
        system_prompt: str,
        max_resume_attempts: int = 3,
        allow_web: bool = False,
        tools: list[str] | None = None,
        exclude_tools: list[str] | None = None,
        event_sink: EventSinkLike = NULL_EVENT_SINK,
    ) -> tuple[str, str | None]:
        image = agent_image.ensure_base(with_firecrawl=allow_web)
        container = docker_ops.run(
            image,
            name=stage_name,
            runtime=sandbox.runtime(),
            network=sandbox.network(),
            memory="4g",
            env=sandbox.container_env(agent_env),
            mounts=[(str(repo_path), REPO_MOUNT), *sandbox.provider_mounts(pi_config_dir)],
        )
        try:
            result = await run_agent(
                prompt,
                container=container,
                provider=provider,
                model=model,
                transcript_path=str(transcript_path),
                progress_prefix=progress_prefix,
                max_resume_attempts=max_resume_attempts,
                tools=tools,
                exclude_tools=_stage_exclude_tools(tools, exclude_tools),
                system_prompt=system_prompt,
                enable_extensions=True,
                event_sink=event_sink,
            )
            return _stage_output(result, primary_tag)
        finally:
            docker_ops.rm(container)


class LocalExecutionBackend:
    """Run pi directly in the current environment.

    This mode is intended for disposable outer sandboxes such as Daytona. It
    avoids Docker but does not provide process isolation by itself.
    """

    mode = "local"

    async def run_stage(
        self,
        *,
        prompt: str,
        provider: str,
        model: str,
        agent_env: dict[str, str],
        repo_path: Path,
        pi_config_dir: Path | None,
        stage_name: str,
        transcript_path: Path,
        progress_prefix: str,
        primary_tag: str,
        system_prompt: str,
        max_resume_attempts: int = 3,
        allow_web: bool = False,
        tools: list[str] | None = None,
        exclude_tools: list[str] | None = None,
        event_sink: EventSinkLike = NULL_EVENT_SINK,
    ) -> tuple[str, str | None]:
        del stage_name
        with tempfile.TemporaryDirectory(prefix="pithos-static-") as tmp:
            root = Path(tmp)
            repo_copy = root / "target-repo"
            shutil.copytree(
                repo_path,
                repo_copy,
                symlinks=True,
                ignore=shutil.ignore_patterns(
                    ".git",
                    ".next",
                    "node_modules",
                    "results",
                    ".venv",
                    "__pycache__",
                    ".pytest_cache",
                ),
            )
            env = _local_env(agent_env, root=root, pi_config_dir=pi_config_dir)
            result = await run_agent_process(
                _localize_repo_path(prompt, repo_copy),
                command_prefix=["pi"],
                provider=provider,
                model=model,
                session_dir=str(root / ".pi-sessions"),
                cwd=str(root),
                env=env,
                transcript_path=str(transcript_path),
                progress_prefix=progress_prefix,
                max_resume_attempts=max_resume_attempts,
                tools=tools,
                exclude_tools=_stage_exclude_tools(tools, exclude_tools),
                system_prompt=_localize_repo_path(system_prompt, repo_copy),
                enable_extensions=True,
                event_sink=event_sink,
            )
            return _stage_output(result, primary_tag)


def create_execution_backend(mode: str) -> ExecutionBackend:
    if mode == "docker":
        return DockerExecutionBackend()
    if mode == "local":
        return LocalExecutionBackend()
    raise ValueError(f"unsupported sandbox mode: {mode}")


def _stage_exclude_tools(
    tools: list[str] | None, exclude_tools: list[str] | None
) -> list[str] | None:
    if tools is not None:
        return None
    return list(exclude_tools) if exclude_tools is not None else list(DEFAULT_STATIC_EXCLUDE_TOOLS)


def _stage_output(result, primary_tag: str) -> tuple[str, str | None]:
    text = result.find_tagged_message(primary_tag)
    if not parse_xml_tag(text, primary_tag):
        assistant_text = getattr(result, "assistant_text", "")
        if assistant_text:
            text = assistant_text
    return text, result.error


def _localize_repo_path(text: str, repo_copy: Path) -> str:
    return text.replace(REPO_MOUNT, str(repo_copy))


def _local_env(
    agent_env: dict[str, str],
    *,
    root: Path,
    pi_config_dir: Path | None,
) -> dict[str, str]:
    env = os.environ.copy()
    env.update(agent_env)
    env["PI_OFFLINE"] = "1"
    env["PI_SKIP_VERSION_CHECK"] = "1"
    env["PI_TELEMETRY"] = "0"
    if pi_config_dir:
        target = root / "home" / ".pi" / "agent"
        target.mkdir(parents=True, exist_ok=True)
        for name in ("auth.json", "models.json"):
            source = pi_config_dir / name
            if source.is_file():
                shutil.copy2(source, target / name)
        env["HOME"] = str(root / "home")
    return env
