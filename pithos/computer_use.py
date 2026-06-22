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
IMAGE_PROVIDER_ENV = "PITHOS_IMAGE_PROVIDER"
IMAGE_MODEL_ENV = "PITHOS_IMAGE_MODEL"
DAYTONA_TOOLBOX_BASE_URL = "http://127.0.0.1:2280"

DAYTONA_SAFE_API_PATHS = (
    "/computeruse/status",
    "/computeruse/process-status",
    "/computeruse/process/{processName}/status",
    "/computeruse/process/{processName}/logs",
    "/computeruse/process/{processName}/errors",
    "/computeruse/display/info",
    "/computeruse/display/windows",
    "/computeruse/screenshot",
    "/computeruse/screenshot/compressed",
    "/computeruse/screenshot/region",
    "/computeruse/screenshot/region/compressed",
    "/computeruse/a11y/tree",
    "/computeruse/a11y/find",
    "/computeruse/a11y/node/focus",
    "/computeruse/a11y/node/invoke",
    "/computeruse/a11y/node/value",
    "/computeruse/mouse/position",
    "/computeruse/mouse/click",
    "/computeruse/mouse/move",
    "/computeruse/mouse/drag",
    "/computeruse/mouse/scroll",
    "/computeruse/keyboard/type",
    "/computeruse/keyboard/key",
    "/computeruse/keyboard/hotkey",
    "/computeruse/recordings",
    "/computeruse/recordings/{id}",
    "/computeruse/recordings/{id}/download",
)

DAYTONA_FORBIDDEN_API_PATHS = (
    "/computeruse/start",
    "/computeruse/stop",
    "/computeruse/process/{processName}/restart",
)


def normalize_computer_use_mode(value: str | None) -> str:
    mode = (value or COMPUTER_USE_NONE).strip().lower()
    if mode not in COMPUTER_USE_MODES:
        allowed = ", ".join(COMPUTER_USE_MODES)
        raise ValueError(f"invalid computer-use mode {value!r}; choose {allowed}")
    return mode
