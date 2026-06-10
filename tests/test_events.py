# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Coverage for structured event emission."""

from io import StringIO
import json

from pithos.events import EventSink, redact_event_payload


def test_event_sink_emits_jsonl_with_sequence_and_redaction(monkeypatch):
    monkeypatch.setenv("GH_TOKEN", "ghp_secret")
    stream = StringIO()
    sink = EventSink(stream, run_id="run-1")

    sink.emit("example", {"url": "https://ghp_secret@github.com/o/r", "token": "value"})

    event = json.loads(stream.getvalue())
    assert event["type"] == "example"
    assert event["run_id"] == "run-1"
    assert event["sequence"] == 1
    assert event["data"]["url"] == "https://[redacted]@github.com/o/r"
    assert event["data"]["token"] == "[redacted]"


def test_redact_event_payload_recurses(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret")

    payload = redact_event_payload({"items": [{"text": "uses sk-secret"}]})

    assert payload == {"items": [{"text": "uses [redacted]"}]}
