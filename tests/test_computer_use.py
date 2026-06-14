# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Coverage for Daytona Computer Use configuration helpers."""

from pithos.computer_use import (
    COMPUTER_USE_DAYTONA,
    COMPUTER_USE_NONE,
    COMPUTER_USE_MODES,
    DAYTONA_COMMANDS,
    normalize_computer_use_mode,
)


def test_normalize_computer_use_mode_defaults_to_none():
    assert normalize_computer_use_mode(None) == COMPUTER_USE_NONE
    assert normalize_computer_use_mode("") == COMPUTER_USE_NONE


def test_normalize_computer_use_mode_accepts_daytona_case_insensitive():
    assert normalize_computer_use_mode(" Daytona ") == COMPUTER_USE_DAYTONA


def test_normalize_computer_use_mode_rejects_unknown_mode():
    try:
        normalize_computer_use_mode("vnc")
    except ValueError as exc:
        assert "invalid computer-use mode" in str(exc)
        assert ", ".join(COMPUTER_USE_MODES) in str(exc)
    else:
        raise AssertionError("expected ValueError")


def test_daytona_command_contract_includes_superagent_primitives():
    assert set(DAYTONA_COMMANDS) >= {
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
    }
    assert not {
        "info",
        "status",
        "process-status",
        "process-logs",
        "process-errors",
        "display",
        "windows",
        "position",
        "screenshot",
        "screenshot-region",
        "screenshot-compressed",
        "screenshot-region-compressed",
        "click",
        "right-click",
        "double-click",
        "move",
        "type",
        "key",
        "hotkey",
        "scroll",
        "drag",
        "a11y-tree",
        "a11y-find",
        "a11y-focus",
        "a11y-invoke",
        "a11y-value",
        "recording-start",
        "recording-stop",
        "recording-list",
        "recording-get",
        "recording-delete",
        "api",
    } & set(DAYTONA_COMMANDS)
