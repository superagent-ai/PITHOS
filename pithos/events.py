# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Structured event emission for sandbox/UI integrations."""

from __future__ import annotations

import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TextIO

from . import sandbox

SENSITIVE_FIELD_NAMES = {
    "api_key",
    "apikey",
    "authorization",
    "bearer",
    "client_secret",
    "cookie",
    "password",
    "secret",
    "token",
}


class EventSink:
    """Write newline-delimited JSON events to a stream."""

    enabled = True

    def __init__(self, stream: TextIO | None = None, *, run_id: str | None = None):
        self.stream = stream or sys.stdout
        self.run_id = run_id or str(uuid.uuid4())
        self._sequence = 0

    def emit(
        self,
        event_type: str,
        data: Any | None = None,
        *,
        stage: str | None = None,
    ) -> None:
        self._sequence += 1
        event = {
            "type": event_type,
            "ts": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "run_id": self.run_id,
            "sequence": self._sequence,
            "stage": stage,
            "data": redact_event_payload(data or {}),
        }
        print(json.dumps(event, ensure_ascii=False, default=str), file=self.stream, flush=True)


class NullEventSink:
    """No-op sink used when event streaming is disabled."""

    enabled = False
    run_id: str | None = None

    def emit(
        self,
        event_type: str,
        data: Any | None = None,
        *,
        stage: str | None = None,
    ) -> None:
        del event_type, data, stage


EventSinkLike = EventSink | NullEventSink
NULL_EVENT_SINK = NullEventSink()


def make_event_sink(mode: str | None, *, stream: TextIO | None = None) -> EventSinkLike:
    if mode in {None, "", "none"}:
        return NULL_EVENT_SINK
    if mode == "jsonl":
        return EventSink(stream)
    raise ValueError(f"unsupported event mode: {mode}")


def event_mode_from_env(default: str = "none") -> str:
    return os.environ.get("PITHOS_EVENTS", default)


def artifact_data(path: Path, *, artifact_type: str | None = None) -> dict[str, str]:
    data = {"path": str(path), "name": path.name}
    if artifact_type:
        data["artifact_type"] = artifact_type
    return data


def redact_event_payload(value: Any) -> Any:
    """Return a JSON-safe copy with known secrets removed."""

    if isinstance(value, dict):
        redacted: dict[str, Any] = {}
        for key, item in value.items():
            key_str = str(key)
            if _is_sensitive_key(key_str) and item not in (None, "", [], {}):
                redacted[key_str] = "[redacted]"
            else:
                redacted[key_str] = redact_event_payload(item)
        return redacted
    if isinstance(value, list):
        return [redact_event_payload(item) for item in value]
    if isinstance(value, tuple):
        return [redact_event_payload(item) for item in value]
    if isinstance(value, str):
        return _redact_string(value)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return _redact_string(str(value))


def _redact_string(value: str) -> str:
    for secret in _known_secret_values():
        value = value.replace(secret, "[redacted]")
    return value


def _known_secret_values() -> list[str]:
    values = [
        os.environ.get("GH_TOKEN"),
        os.environ.get("GITHUB_TOKEN"),
        *(os.environ.get(key) for key in (*sandbox.PROVIDER_ENV_KEYS, *sandbox.FIRECRAWL_ENV_KEYS)),
    ]
    return [value for value in values if value]


def _is_sensitive_key(key: str) -> bool:
    normalized = key.lower().replace("-", "_")
    return any(name in normalized for name in SENSITIVE_FIELD_NAMES)
