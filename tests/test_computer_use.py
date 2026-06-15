# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Coverage for Daytona Computer Use configuration helpers."""

from pithos.computer_use import (
    COMPUTER_USE_DAYTONA,
    COMPUTER_USE_NONE,
    COMPUTER_USE_MODES,
    DAYTONA_FORBIDDEN_API_PATHS,
    DAYTONA_SAFE_API_PATHS,
    DAYTONA_TOOLBOX_BASE_URL,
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


def test_daytona_api_contract_documents_safe_and_forbidden_paths():
    assert DAYTONA_TOOLBOX_BASE_URL == "http://127.0.0.1:2280"
    assert set(DAYTONA_SAFE_API_PATHS) >= {
        "/computeruse/status",
        "/computeruse/process-status",
        "/computeruse/display/info",
        "/computeruse/display/windows",
        "/computeruse/screenshot",
        "/computeruse/a11y/tree",
        "/computeruse/a11y/find",
        "/computeruse/mouse/click",
        "/computeruse/keyboard/type",
        "/computeruse/recordings",
    }
    assert set(DAYTONA_FORBIDDEN_API_PATHS) >= {
        "/computeruse/start",
        "/computeruse/stop",
        "/computeruse/process/{processName}/restart",
    }
    assert not set(DAYTONA_SAFE_API_PATHS) & set(DAYTONA_FORBIDDEN_API_PATHS)
