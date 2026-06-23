# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
#
# Adapted from the Claude Code reference harness to drive the pi coding agent
# (https://github.com/earendil-works/pi).
"""pi coding agent headless wrapper.

Invokes ``pi --mode json`` via ``docker exec`` into the agent's gVisor
container and streams the JSONL event protocol. Going direct (rather than via
the pi SDK) keeps the argv shape under our control (provider, model, tools,
system-prompt, session resume) and matches how the reference harness drove the
Claude Code CLI.

Key differences from the Claude Code transport this replaces:
  * Binary is ``pi``, stream flag is ``--mode json`` (not ``claude -p
    --output-format stream-json``).
  * The provider/model pair is passed through to pi, so PITHOS can use any
    provider supported by the installed pi coding agent.
  * pi has **no permission system**. The gVisor container is the security
    boundary, so pi runs with full in-container permissions.
  * Resume after a transient failure uses a deterministic ``--session-id`` we
    generate, replayed with a ``continue`` nudge.

Key responsibilities:
  1. run_agent(): async subprocess wrapper around the CLI
  2. AgentResult.find_tagged_message(): agents often emit structured tags, then
     a short "Done!" message. Naive last-message parsing returns the prose.
     We scan backwards for the tags instead.
  3. Transcript streaming: per-message JSONL with fsync, so a mid-run kill
     leaves a readable transcript on disk.

Messages are stored as raw pi ``Message`` dicts (the ``message`` payload of
each ``message_end`` event), which include per-message ``usage`` blocks.
"""

from __future__ import annotations

import asyncio
import json
import re
import sys
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Sequence

from .events import NULL_EVENT_SINK, EventSinkLike

# ──────────────────────────────────────────────────────────────────────────────
# ANSI color — shared by cli.py. No dependency; gated on isatty().
# ──────────────────────────────────────────────────────────────────────────────

_ANSI = {
    # signal level
    "dim": "2;90",  # low-signal progress (tool calls) — dim + bright-black = faintest grey
    "red": "91",  # crash landed
    "bold": "1",  # verified / important finding
    # phase (start-of-phase lines so interleaved agents are scannable)
    "recon": "96",  # cyan
    "find": "94",  # blue
    "grade": "93",  # yellow
    "judge": "95",  # magenta
    "report": "92",  # green
    "patch": "92",  # green (never interleaves with report)
}


def color(text: str, name: str, stream=sys.stdout) -> str:
    """Wrap ``text`` in ANSI color ``name`` if ``stream`` is a TTY.

    dim  — low-signal progress lines (tool calls)
    red  — a crash landed
    bold — verified / important findings

    No-op when piped or redirected so grep/tee/log files stay clean.
    """
    if not getattr(stream, "isatty", lambda: False)():
        return text
    return f"\033[{_ANSI[name]}m{text}\033[0m"


# ──────────────────────────────────────────────────────────────────────────────
# Message → text extraction (pi Message dicts)
# ──────────────────────────────────────────────────────────────────────────────


def _blocks_to_text(content: Any) -> str:
    """Extract plain text from a pi message ``content`` field.

    pi assistant content is ``list[{"type":"text","text":...} |
    {"type":"thinking",...} | {"type":"toolCall",...}]``; user content can also
    be a bare string. We only want text blocks — tool calls and thinking are
    not output tags.
    """
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(
            b.get("text", "") for b in content if isinstance(b, dict) and b.get("type") == "text"
        )
    return ""


def _truncate_tool_results(msg: dict) -> dict:
    """Clip large tool-result content (ASAN traces) for transcript persistence.

    Returns a copy. Only touches pi ``toolResult`` messages, whose ``content``
    is a list of ``{"type":"text","text":...}`` / image blocks.
    """
    if msg.get("role") != "toolResult":
        return msg
    content = msg.get("content")
    if isinstance(content, str):
        return {**msg, "content": content[:5000]}
    if isinstance(content, list):
        return {
            **msg,
            "content": [
                (
                    {**b, "text": b.get("text", "")[:5000]}
                    if isinstance(b, dict) and b.get("type") == "text"
                    else b
                )
                for b in content[:10]
            ],
        }
    return msg


def _progress_line(msg: dict, prefix: str) -> None:
    """Print a one-line summary of an assistant message to stderr.
    Tool calls show name + key arg; text shows a truncated preview."""
    if msg.get("role") != "assistant":
        return
    for b in msg.get("content", []):
        if not isinstance(b, dict):
            continue
        if b.get("type") == "toolCall":
            args = b.get("arguments") or {}
            arg = (
                args.get("command")
                or args.get("path")
                or args.get("file_path")
                or args.get("filePath")
                or args.get("pattern")
                or args.get("query")
                or ""
            )
            arg = str(arg).replace("\n", " ")[:120]
            line = color(f"{prefix}   → {b.get('name')}: {arg}", "dim", sys.stderr)
            print(line, file=sys.stderr, flush=True)
        elif b.get("type") == "text":
            t = (b.get("text") or "").strip().replace("\n", " ")
            if t:
                line = color(f"{prefix}   · {t[:140]}", "dim", sys.stderr)
                print(line, file=sys.stderr, flush=True)


def _stage_from_prefix(progress_prefix: str | None) -> str | None:
    if not progress_prefix:
        return None
    return progress_prefix.strip().removeprefix("[").removesuffix("]") or None


def _emit_message_events(event_sink: EventSinkLike, msg: dict, stage: str | None) -> None:
    if not event_sink.enabled:
        return
    role = msg.get("role")
    event_sink.emit(
        "agent_message",
        {
            "role": role,
            "stop_reason": msg.get("stopReason"),
            "error_message": msg.get("errorMessage"),
            "message": _truncate_tool_results(msg),
        },
        stage=stage,
    )
    if role == "assistant":
        for block in msg.get("content", []):
            if isinstance(block, dict) and block.get("type") == "toolCall":
                event_sink.emit(
                    "agent_tool_call",
                    {
                        "id": block.get("id") or block.get("toolCallId"),
                        "name": block.get("name"),
                        "arguments": block.get("arguments"),
                    },
                    stage=stage,
                )
    elif role == "toolResult":
        event_sink.emit(
            "agent_tool_result",
            {"message": _truncate_tool_results(msg)},
            stage=stage,
        )


# ──────────────────────────────────────────────────────────────────────────────
# XML tag parsing
# ──────────────────────────────────────────────────────────────────────────────


def parse_xml_tag(text: str, tag: str) -> str | None:
    """Extract content of <tag>...</tag>. DOTALL so multiline ASAN traces work.
    Not a real XML parser — tags are markers in prose, not well-formed XML.
    """
    m = re.search(rf"<{re.escape(tag)}>(.*?)</{re.escape(tag)}>", text, re.DOTALL)
    return m.group(1).strip() if m else None


# ──────────────────────────────────────────────────────────────────────────────
# AgentResult — the find_tagged_message bugfix lives here
# ──────────────────────────────────────────────────────────────────────────────


@dataclass
class AgentResult:
    """Collected output of one agent run."""

    messages: list[dict] = field(default_factory=list)  # raw pi Message dicts
    result_message: dict | None = None  # terminal {"type":"agent_end",...}
    session_id: str | None = None  # for resume on transient failure
    error: str | None = None  # if the agent loop died
    resume_count: int = 0  # how many times we auto-resumed

    def find_tagged_message(self, tag: str) -> str:
        """Return the most-recent assistant message text containing <tag>.

        Agents emit structured tags, then often a short final "Done!" message.
        If you take the last message you get prose, not tags. Scan backwards
        instead. Falls back to the last assistant message.
        """
        needle = f"<{tag}>"
        last_assistant = ""
        for msg in reversed(self.messages):
            if msg.get("role") != "assistant":
                continue
            text = _blocks_to_text(msg.get("content"))
            if not last_assistant:
                last_assistant = text
            if needle in text:
                return text
        return last_assistant

    @property
    def assistant_text(self) -> str:
        return "\n\n".join(
            _blocks_to_text(msg.get("content"))
            for msg in self.messages
            if msg.get("role") == "assistant"
        )

    @property
    def last_assistant_message(self) -> str:
        for msg in reversed(self.messages):
            if msg.get("role") == "assistant":
                return _blocks_to_text(msg.get("content"))
        return ""

    def transcript(self) -> list[dict]:
        """JSON-serializable transcript for persistence."""
        return [_truncate_tool_results(m) for m in self.messages]


# ──────────────────────────────────────────────────────────────────────────────
# The core wrapper
# ──────────────────────────────────────────────────────────────────────────────

# pi's default 4 tools are read/write/edit/bash; the equivalent of the
# reference harness's Read/Write/Bash. Pass [] (→ --no-tools) for the tool-less
# judge/grader agents.
DEFAULT_TOOLS = ["read", "write", "edit", "bash"]

# pi resources we deliberately do NOT load by default — the agent gets exactly
# the system prompt, tools, and target source we hand it. Extensions stay enabled
# so sandbox-provided MCP servers can be discovered.
HERMETIC_FLAGS = [
    "--no-context-files",
    "--no-skills",
    "--no-prompt-templates",
    "--no-themes",
]

# Sessions live inside the (ephemeral) container so a transient-failure resume
# can reload full context with --session-id.
SESSION_DIR = "/work/.pi-sessions"
MessageGuard = Callable[[dict], str | None]


async def run_agent_process(
    prompt: str,
    *,
    command_prefix: Sequence[str],
    provider: str,
    model: str,
    session_dir: str = SESSION_DIR,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
    max_resume_attempts: int = 3,
    transcript_path: str | None = None,
    heartbeat_every: int = 25,
    progress_prefix: str | None = None,
    tools: list[str] | None = None,
    exclude_tools: list[str] | None = None,
    system_prompt: str | None = None,
    enable_extensions: bool = True,
    skill_paths: Sequence[str] | None = None,
    message_guard: MessageGuard | None = None,
    event_sink: EventSinkLike = NULL_EVENT_SINK,
) -> AgentResult:
    """Run a pi coding-agent session via a prepared command launcher.

    ``command_prefix`` must end at the ``pi`` binary. Docker callers pass a
    ``docker exec ... pi`` prefix; local callers pass ``pi`` directly. The JSONL
    event loop, transcript persistence, and retry/resume behavior are shared
    across both launch modes.

    Resilience: if the CLI process dies mid-stream (API 500, network blip,
    OOM on host), we resume the session up to `max_resume_attempts` times.
    `--session-id <id>` reloads full context on the pi side; the stream
    only yields NEW messages, so appending to the same result is correct.
    Partial transcripts are always preserved — AgentResult is never lost to
    an exception.

    If `transcript_path` is given, each message is written to that JSONL file
    as it arrives (fsync'd). A process kill mid-run still leaves a readable
    transcript on disk. Every `heartbeat_every` assistant turns, a progress
    line is printed so long runs don't look hung.
    """
    session_id = str(uuid.uuid4())
    result = AgentResult()
    result.session_id = session_id
    attempt = 0
    assistant_count = 0
    tool_call_count = 0
    stage = _stage_from_prefix(progress_prefix)

    transcript_file = open(transcript_path, "w") if transcript_path else None
    try:
        while True:
            tool_list = tools if tools is not None else DEFAULT_TOOLS
            hermetic_flags = list(HERMETIC_FLAGS)
            if not enable_extensions:
                hermetic_flags.append("--no-extensions")
            cmd = [
                *command_prefix,
                "--mode",
                "json",
                "--provider",
                provider,
                "--model",
                model,
                "--session-dir",
                session_dir,
                "--session-id",
                session_id,
                *hermetic_flags,
            ]
            if tools is not None:
                cmd += ["--tools", ",".join(tool_list)] if tool_list else ["--no-tools"]
            elif exclude_tools:
                cmd += ["--exclude-tools", ",".join(exclude_tools)]
            else:
                cmd += ["--tools", ",".join(tool_list)]
            if system_prompt:
                cmd += ["--system-prompt", system_prompt]
            for skill_path in skill_paths or ():
                cmd += ["--skill", skill_path]
            # On resume the session already holds the full context; a short
            # "continue" nudges pi to keep going. First launch sends the prompt.
            cmd += ["continue"] if attempt > 0 else [prompt]

            # Prompt goes in argv, not stdin. Under high-parallel launch (25+
            # concurrent create_subprocess_exec), event-loop churn can delay
            # stdin delivery; ARG_MAX (~2MB on Linux) comfortably fits the
            # largest pipeline prompts.
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=cwd,
                env=env,
                # Default 64KB limit trips on large tool results (e.g. recon
                # `find` on a 60k-LOC tree). The JSON event stream emits one
                # object per line; a single bash/read result can be hundreds
                # of KB.
                limit=16 * 1024 * 1024,
            )
            assert proc.stdout

            try:
                async for raw in proc.stdout:
                    line = raw.decode("utf-8", errors="replace").strip()
                    if not line:
                        continue
                    try:
                        event = json.loads(line)
                    except json.JSONDecodeError:
                        continue

                    etype = event.get("type")
                    event_sink.emit("pi_event", event, stage=stage)

                    if etype == "message_end":
                        msg = event.get("message")
                        if not isinstance(msg, dict):
                            continue
                        result.messages.append(msg)
                        _emit_message_events(event_sink, msg, stage)
                        if progress_prefix:
                            _progress_line(msg, progress_prefix)
                        if transcript_file:
                            transcript_file.write(json.dumps(_truncate_tool_results(msg)) + "\n")
                            transcript_file.flush()
                        if message_guard and (blocked_reason := message_guard(msg)):
                            result.error = blocked_reason
                            event_sink.emit(
                                "agent_error",
                                {
                                    "attempt": attempt,
                                    "error_type": "MessageGuard",
                                    "error": blocked_reason,
                                },
                                stage=stage,
                            )
                            proc.terminate()
                            await proc.wait()
                            return result
                        if msg.get("role") == "assistant":
                            assistant_count += 1
                            tool_call_count += sum(
                                1
                                for b in msg.get("content", [])
                                if isinstance(b, dict) and b.get("type") == "toolCall"
                            )
                            if assistant_count % heartbeat_every == 0:
                                heartbeat_stream = sys.stderr if event_sink.enabled else sys.stdout
                                print(
                                    f"  [agent] {tool_call_count} tool calls "
                                    f"({assistant_count} msgs)",
                                    file=heartbeat_stream,
                                )
                            # A turn that terminated in a provider error routes
                            # through the resume path (backoff + --session-id).
                            if msg.get("stopReason") in ("error", "aborted") and msg.get(
                                "errorMessage"
                            ):
                                event_sink.emit(
                                    "agent_error",
                                    {
                                        "attempt": attempt,
                                        "stop_reason": msg.get("stopReason"),
                                        "error": msg.get("errorMessage"),
                                    },
                                    stage=stage,
                                )
                                raise RuntimeError(f"pi turn error: {msg.get('errorMessage')}")
                    elif etype == "session":
                        sid = event.get("id")
                        if sid:
                            # pi honors our --session-id, but trust what it
                            # reports for logging/resume.
                            result.session_id = sid
                            event_sink.emit("pi_session", {"session_id": sid}, stage=stage)
                    elif etype == "agent_end":
                        # Terminal event. pi has no background tasks, so the
                        # stream ends here; terminate to be safe and return.
                        result.result_message = event
                        event_sink.emit("agent_end", event, stage=stage)
                        proc.terminate()
                        await proc.wait()
                        return result

                # Stream ended without agent_end — process died.
                rc = await proc.wait()
                stderr = b""
                if proc.stderr:
                    stderr = await proc.stderr.read()
                raise RuntimeError(
                    f"pi exited rc={rc} without agent_end: {stderr.decode(errors='replace')[:2000]}"
                )

            except Exception as e:
                if proc.returncode is None:
                    proc.terminate()
                    await proc.wait()
                # 429 rate-limit, upstream 5xx, or CLI crash all surface here.
                # The attempt cap bounds wasted retries on a genuine bug.
                attempt += 1
                if attempt > max_resume_attempts:
                    # Retries exhausted. Preserve partial transcript — don't
                    # re-raise.
                    result.error = f"{type(e).__name__} after {attempt} attempt(s): {e}"
                    event_sink.emit(
                        "agent_error",
                        {
                            "attempt": attempt,
                            "max_resume_attempts": max_resume_attempts,
                            "error_type": type(e).__name__,
                            "error": str(e),
                        },
                        stage=stage,
                    )
                    return result
                # Backoff then resume. Keep the cap modest so non-transient
                # failures like disk exhaustion do not keep writing transcripts.
                backoff = min(2**attempt, 300)
                event_sink.emit(
                    "agent_retry",
                    {
                        "attempt": attempt,
                        "max_resume_attempts": max_resume_attempts,
                        "session_id": result.session_id,
                        "backoff_s": backoff,
                        "error_type": type(e).__name__,
                        "error": str(e),
                    },
                    stage=stage,
                )
                print(
                    f"[agent] {type(e).__name__} on attempt {attempt}, "
                    f"resuming session {result.session_id} in {backoff}s: {e}",
                    file=sys.stderr,
                )
                result.resume_count = attempt
                await asyncio.sleep(backoff)
    finally:
        if transcript_file:
            transcript_file.close()


async def run_agent(
    prompt: str,
    *,
    container: str,
    provider: str,
    model: str,
    max_resume_attempts: int = 3,
    transcript_path: str | None = None,
    heartbeat_every: int = 25,
    progress_prefix: str | None = None,
    tools: list[str] | None = None,
    exclude_tools: list[str] | None = None,
    system_prompt: str | None = None,
    enable_extensions: bool = True,
    skill_paths: Sequence[str] | None = None,
    message_guard: MessageGuard | None = None,
    event_sink: EventSinkLike = NULL_EVENT_SINK,
) -> AgentResult:
    """Run a pi coding-agent session via ``docker exec`` inside ``container``.

    Azure credentials / HTTPS_PROXY are on the container's env (set at
    docker_ops.run time); only the per-exec overrides go via ``-e``. ``PI_OFFLINE``
    disables pi's startup network ops (pi.dev version + package-update checks,
    telemetry) that would otherwise hang behind the egress allowlist.
    """
    command_prefix = [
        "docker",
        "exec",
        "-i",
        "-e",
        "PI_OFFLINE=1",
        "-e",
        "PI_SKIP_VERSION_CHECK=1",
        "-e",
        "PI_TELEMETRY=0",
        "-w",
        "/work",
        "--",
        container,
        "pi",
    ]
    return await run_agent_process(
        prompt,
        command_prefix=command_prefix,
        provider=provider,
        model=model,
        max_resume_attempts=max_resume_attempts,
        transcript_path=transcript_path,
        heartbeat_every=heartbeat_every,
        progress_prefix=progress_prefix,
        tools=tools,
        exclude_tools=exclude_tools,
        system_prompt=system_prompt,
        enable_extensions=enable_extensions,
        skill_paths=skill_paths,
        message_guard=message_guard,
        event_sink=event_sink,
    )
