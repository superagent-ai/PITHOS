# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Computer-use mode helpers for live verification agents."""

from __future__ import annotations

COMPUTER_USE_ENV = "PITHOS_COMPUTER_USE"
COMPUTER_USE_NONE = "none"
COMPUTER_USE_DAYTONA = "daytona"
COMPUTER_USE_MODES = (COMPUTER_USE_NONE, COMPUTER_USE_DAYTONA)

VERIFIER_PROVIDER_ENV = "PITHOS_VERIFIER_PROVIDER"
VERIFIER_MODEL_ENV = "PITHOS_VERIFIER_MODEL"

DAYTONA_COMMANDS = (
    "cu-info",
    "cu-status",
    "cu-process-status",
    "cu-process-logs",
    "cu-process-errors",
    "cu-display",
    "cu-windows",
    "cu-position",
    "cu-screenshot",
    "cu-screenshot-region",
    "cu-screenshot-compressed",
    "cu-screenshot-region-compressed",
    "cu-click",
    "cu-right-click",
    "cu-double-click",
    "cu-move",
    "cu-type",
    "cu-key",
    "cu-hotkey",
    "cu-scroll",
    "cu-drag",
    "cu-a11y-tree",
    "cu-a11y-find",
    "cu-a11y-focus",
    "cu-a11y-invoke",
    "cu-a11y-value",
    "cu-recording-start",
    "cu-recording-stop",
    "cu-recording-list",
    "cu-recording-get",
    "cu-recording-delete",
    "cu-api",
)


def normalize_computer_use_mode(value: str | None) -> str:
    mode = (value or COMPUTER_USE_NONE).strip().lower()
    if mode not in COMPUTER_USE_MODES:
        allowed = ", ".join(COMPUTER_USE_MODES)
        raise ValueError(f"invalid computer-use mode {value!r}; choose {allowed}")
    return mode
