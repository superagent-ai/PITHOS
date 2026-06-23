# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Coverage for static execution backends."""

import asyncio
from io import StringIO
from pathlib import Path

from pithos import exec_backend
from pithos.events import EventSink


class FakeResult:
    error = None

    def __init__(self, text: str):
        self.text = text
        self.assistant_text = text

    def find_tagged_message(self, tag: str) -> str:
        return self.text


def test_docker_backend_preserves_container_mount_and_tools(tmp_path, monkeypatch):
    calls = {}

    async def fake_run_agent(prompt, **kwargs):
        calls["prompt"] = prompt
        calls["agent_kwargs"] = kwargs
        return FakeResult("<artifact>ok</artifact>")

    def fake_docker_run(image, **kwargs):
        calls["image"] = image
        calls["docker_kwargs"] = kwargs
        return "container"

    monkeypatch.setattr(exec_backend.agent_image, "ensure_base", lambda **kwargs: "base:tag")
    monkeypatch.setattr(exec_backend.docker_ops, "run", fake_docker_run)
    monkeypatch.setattr(
        exec_backend.docker_ops, "rm", lambda container: calls.setdefault("rm", container)
    )
    monkeypatch.setattr(exec_backend.sandbox, "runtime", lambda: "runsc")
    monkeypatch.setattr(exec_backend.sandbox, "network", lambda: "pithos-internal")
    monkeypatch.setattr(exec_backend.sandbox, "container_env", lambda env: {"TOKEN": env["TOKEN"]})
    monkeypatch.setattr(
        exec_backend.sandbox,
        "provider_mounts",
        lambda pi_config_dir: [("/host/auth.json", "/root/.pi/agent/auth.json")],
    )
    monkeypatch.setattr(exec_backend, "run_agent", fake_run_agent)
    sink = EventSink(StringIO(), run_id="run-1")

    text, error = asyncio.run(
        exec_backend.DockerExecutionBackend().run_stage(
            prompt="Inspect /repo",
            provider="openai",
            model="gpt-5.5",
            agent_env={"TOKEN": "secret"},
            repo_path=tmp_path,
            pi_config_dir=tmp_path / "pi",
            stage_name="repo_test_scan",
            transcript_path=tmp_path / "transcript.jsonl",
            progress_prefix="[repo:scan]",
            primary_tag="artifact",
            system_prompt="System",
            allow_web=True,
            event_sink=sink,
        )
    )

    assert text == "<artifact>ok</artifact>"
    assert error is None
    assert calls["image"] == "base:tag"
    assert calls["docker_kwargs"]["runtime"] == "runsc"
    assert calls["docker_kwargs"]["network"] == "pithos-internal"
    assert calls["docker_kwargs"]["env"] == {"TOKEN": "secret"}
    assert calls["docker_kwargs"]["mounts"] == [
        (str(tmp_path), "/repo"),
        ("/host/auth.json", "/root/.pi/agent/auth.json"),
    ]
    assert calls["agent_kwargs"]["container"] == "container"
    assert calls["agent_kwargs"]["tools"] is None
    assert calls["agent_kwargs"]["exclude_tools"] == ["write", "edit"]
    assert calls["agent_kwargs"]["enable_extensions"] is True
    assert calls["agent_kwargs"]["event_sink"] is sink
    assert calls["rm"] == "container"


def test_local_backend_invokes_pi_without_docker(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("print('ok')\n")
    calls = {}

    async def fake_run_agent_process(prompt, **kwargs):
        calls["prompt"] = prompt
        calls["kwargs"] = kwargs
        return FakeResult("<artifact>local</artifact>")

    monkeypatch.setattr(exec_backend, "run_agent_process", fake_run_agent_process)
    sink = EventSink(StringIO(), run_id="run-1")

    text, error = asyncio.run(
        exec_backend.LocalExecutionBackend().run_stage(
            prompt="Inspect /repo",
            provider="openai",
            model="gpt-5.5",
            agent_env={"OPENAI_API_KEY": "key"},
            repo_path=repo,
            pi_config_dir=None,
            stage_name="repo_test_scan",
            transcript_path=tmp_path / "transcript.jsonl",
            progress_prefix="[repo:scan]",
            primary_tag="artifact",
            system_prompt="Do not modify /repo",
            tools=["read"],
            event_sink=sink,
        )
    )

    assert text == "<artifact>local</artifact>"
    assert error is None
    assert calls["prompt"] != "Inspect /repo"
    assert calls["prompt"].startswith("Inspect ")
    assert calls["kwargs"]["command_prefix"] == ["pi"]
    assert calls["kwargs"]["provider"] == "openai"
    assert calls["kwargs"]["model"] == "gpt-5.5"
    assert calls["kwargs"]["tools"] == ["read"]
    assert calls["kwargs"]["exclude_tools"] is None
    assert calls["kwargs"]["enable_extensions"] is True
    assert calls["kwargs"]["env"]["OPENAI_API_KEY"] == "key"
    assert calls["kwargs"]["env"]["PI_OFFLINE"] == "1"
    assert calls["kwargs"]["event_sink"] is sink
    assert Path(calls["kwargs"]["cwd"]).name.startswith("pithos-static-")
    assert calls["kwargs"]["session_dir"].endswith(".pi-sessions")


def test_local_backend_enables_extensions_with_pi_config_dir(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("print('ok')\n")
    pi_config = tmp_path / "pi"
    pi_config.mkdir()
    calls = {}

    async def fake_run_agent_process(prompt, **kwargs):
        calls["kwargs"] = kwargs
        return FakeResult("<artifact>local</artifact>")

    monkeypatch.setattr(exec_backend, "run_agent_process", fake_run_agent_process)

    asyncio.run(
        exec_backend.LocalExecutionBackend().run_stage(
            prompt="Inspect /repo",
            provider="openai",
            model="gpt-5.5",
            agent_env={},
            repo_path=repo,
            pi_config_dir=pi_config,
            stage_name="repo_test_scan",
            transcript_path=tmp_path / "transcript.jsonl",
            progress_prefix="[repo:scan]",
            primary_tag="artifact",
            system_prompt="Do not modify /repo",
            tools=["read"],
        )
    )

    assert calls["kwargs"]["enable_extensions"] is True
