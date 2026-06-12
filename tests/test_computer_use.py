# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Coverage for Daytona Computer Use command shim generation."""

import subprocess

from pithos.computer_use import (
    COMPUTER_USE_ENV,
    DAYTONA_COMMANDS,
    computer_use_agent_env,
    install_computer_use_commands,
)


def test_daytona_agent_env_does_not_forward_creation_credentials(monkeypatch):
    monkeypatch.setenv("DAYTONA_API_KEY", "secret")
    monkeypatch.setenv("DAYTONA_JWT_TOKEN", "secret")
    monkeypatch.setenv("PITHOS_DAYTONA_TOOLBOX_TOKEN", "secret")

    env = computer_use_agent_env("daytona")

    assert env == {COMPUTER_USE_ENV: "daytona"}


def test_daytona_command_shims_include_expanded_surface(tmp_path):
    bin_dir = install_computer_use_commands("daytona", tmp_path / "bin")

    assert bin_dir is not None
    for command in DAYTONA_COMMANDS:
        assert (bin_dir / command).is_file()


def test_daytona_driver_parses_expanded_subcommands(tmp_path):
    bin_dir = install_computer_use_commands("daytona", tmp_path / "bin")
    assert bin_dir is not None
    driver = bin_dir / "cu-daytona"

    for command in (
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
    ):
        result = subprocess.run(
            [str(driver), command, "--help"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert result.returncode == 0
