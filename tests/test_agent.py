# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Coverage for the Pi agent JSON event bridge."""

import asyncio
from io import StringIO
import json

from pithos import agent
from pithos.events import EventSink


class FakeStdout:
    def __init__(self, events):
        self._lines = [json.dumps(event).encode() + b"\n" for event in events]

    def __aiter__(self):
        return self

    async def __anext__(self):
        if not self._lines:
            raise StopAsyncIteration
        return self._lines.pop(0)


class FakeStderr:
    async def read(self):
        return b""


class FakeProcess:
    def __init__(self, events):
        self.stdout = FakeStdout(events)
        self.stderr = FakeStderr()
        self.returncode = None

    def terminate(self):
        self.returncode = 0

    async def wait(self):
        self.returncode = 0
        return 0


def test_run_agent_process_emits_pi_and_tool_events(tmp_path, monkeypatch):
    events = [
        {"type": "session", "id": "session-1"},
        {
            "type": "message_end",
            "message": {
                "role": "assistant",
                "content": [
                    {
                        "type": "toolCall",
                        "id": "tool-1",
                        "name": "read",
                        "arguments": {"path": "/repo/app.py"},
                    }
                ],
            },
        },
        {
            "type": "message_end",
            "message": {
                "role": "toolResult",
                "content": [{"type": "text", "text": "result"}],
            },
        },
        {"type": "agent_end", "status": "ok"},
    ]

    captured = {}

    async def fake_create_subprocess_exec(*args, **kwargs):
        captured["args"] = args
        return FakeProcess(events)

    monkeypatch.setattr(agent.asyncio, "create_subprocess_exec", fake_create_subprocess_exec)
    stream = StringIO()
    sink = EventSink(stream, run_id="run-1")

    result = asyncio.run(
        agent.run_agent_process(
            "inspect",
            command_prefix=["pi"],
            provider="openai",
            model="gpt-5.5",
            transcript_path=str(tmp_path / "transcript.jsonl"),
            progress_prefix="[repo:scan]",
            event_sink=sink,
        )
    )

    emitted = [json.loads(line) for line in stream.getvalue().splitlines()]
    assert result.session_id == "session-1"
    assert result.result_message == {"type": "agent_end", "status": "ok"}
    assert [event["type"] for event in emitted].count("pi_event") == 4
    assert any(event["type"] == "pi_session" for event in emitted)
    assert any(event["type"] == "agent_message" for event in emitted)
    assert any(event["type"] == "agent_tool_call" for event in emitted)
    assert any(event["type"] == "agent_tool_result" for event in emitted)
    assert all(event["stage"] == "repo:scan" for event in emitted)
    args = list(captured["args"])
    assert "--no-extensions" not in args
    assert "--no-skills" in args


def test_run_agent_process_message_guard_blocks_session(tmp_path, monkeypatch):
    events = [
        {"type": "session", "id": "session-1"},
        {
            "type": "message_end",
            "message": {
                "role": "assistant",
                "content": [
                    {
                        "type": "toolCall",
                        "id": "tool-1",
                        "name": "bash",
                        "arguments": {"command": "kill -9 $(pgrep daytona)"},
                    }
                ],
            },
        },
        {"type": "agent_end", "status": "ok"},
    ]

    async def fake_create_subprocess_exec(*args, **kwargs):
        return FakeProcess(events)

    def guard(msg):
        if msg["role"] == "assistant":
            return "blocked dangerous command"
        return None

    monkeypatch.setattr(agent.asyncio, "create_subprocess_exec", fake_create_subprocess_exec)
    stream = StringIO()
    sink = EventSink(stream, run_id="run-1")

    result = asyncio.run(
        agent.run_agent_process(
            "inspect",
            command_prefix=["pi"],
            provider="openai",
            model="gpt-5.5",
            transcript_path=str(tmp_path / "transcript.jsonl"),
            progress_prefix="[verify:F001]",
            message_guard=guard,
            event_sink=sink,
        )
    )

    emitted = [json.loads(line) for line in stream.getvalue().splitlines()]
    assert result.error == "blocked dangerous command"
    assert result.result_message is None
    assert any(
        event.get("type") == "agent_error"
        and event.get("data", event).get("error_type") == "MessageGuard"
        for event in emitted
    )


def test_run_agent_process_can_exclude_tools_without_tool_allowlist(tmp_path, monkeypatch):
    events = [
        {"type": "session", "id": "session-1"},
        {"type": "agent_end", "status": "ok"},
    ]
    captured = {}

    async def fake_create_subprocess_exec(*args, **kwargs):
        captured["args"] = args
        return FakeProcess(events)

    monkeypatch.setattr(agent.asyncio, "create_subprocess_exec", fake_create_subprocess_exec)

    asyncio.run(
        agent.run_agent_process(
            "inspect",
            command_prefix=["pi"],
            provider="openai",
            model="gpt-5.5",
            transcript_path=str(tmp_path / "transcript.jsonl"),
            exclude_tools=["write", "edit"],
        )
    )

    args = list(captured["args"])
    assert "--tools" not in args
    assert "--exclude-tools" in args
    assert args[args.index("--exclude-tools") + 1] == "write,edit"


def test_run_agent_process_loads_explicit_skills_with_discovery_disabled(tmp_path, monkeypatch):
    events = [
        {"type": "session", "id": "session-1"},
        {"type": "agent_end", "status": "ok"},
    ]
    captured = {}

    async def fake_create_subprocess_exec(*args, **kwargs):
        captured["args"] = args
        return FakeProcess(events)

    monkeypatch.setattr(agent.asyncio, "create_subprocess_exec", fake_create_subprocess_exec)

    asyncio.run(
        agent.run_agent_process(
            "inspect",
            command_prefix=["pi"],
            provider="openai",
            model="gpt-5.5",
            transcript_path=str(tmp_path / "transcript.jsonl"),
            skill_paths=["/opt/pithos/skills/daytona-computer-use"],
        )
    )

    args = list(captured["args"])
    assert "--no-skills" in args
    skill_idx = args.index("--skill")
    assert args[skill_idx + 1] == "/opt/pithos/skills/daytona-computer-use"
