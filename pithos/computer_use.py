# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Computer-use mode helpers for live verification agents."""

from __future__ import annotations

import os
import shlex
from pathlib import Path

COMPUTER_USE_ENV = "PITHOS_COMPUTER_USE"
COMPUTER_USE_NONE = "none"
COMPUTER_USE_DAYTONA = "daytona"
COMPUTER_USE_MODES = (COMPUTER_USE_NONE, COMPUTER_USE_DAYTONA)

DAYTONA_TOOLBOX_URL_ENV = "PITHOS_DAYTONA_TOOLBOX_URL"
DAYTONA_TOOLBOX_TOKEN_ENV = "PITHOS_DAYTONA_TOOLBOX_TOKEN"
_DAYTONA_TOKEN_FALLBACKS = ("DAYTONA_API_KEY", "DAYTONA_JWT_TOKEN")

DAYTONA_COMMANDS = (
    "cu-info",
    "cu-screenshot",
    "cu-click",
    "cu-type",
    "cu-key",
    "cu-scroll",
    "cu-drag",
)

_DAYTONA_COMMAND_MAP = {
    "cu-info": "info",
    "cu-screenshot": "screenshot",
    "cu-click": "click",
    "cu-type": "type",
    "cu-key": "key",
    "cu-scroll": "scroll",
    "cu-drag": "drag",
}

_DAYTONA_DRIVER = r"""#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

URL_ENV = "PITHOS_DAYTONA_TOOLBOX_URL"
TOKEN_ENV = "PITHOS_DAYTONA_TOOLBOX_TOKEN"


def _base_url() -> str:
    url = os.environ.get(URL_ENV, "").strip().rstrip("/")
    if not url:
        raise RuntimeError(f"{URL_ENV} is required")
    if url.endswith("/computeruse"):
        url = url.removesuffix("/computeruse")
    return url


def _token() -> str:
    token = os.environ.get(TOKEN_ENV, "").strip()
    if not token:
        raise RuntimeError(f"{TOKEN_ENV} is required")
    return token


def _request(method: str, path: str, payload: dict | None = None, query: dict | None = None):
    url = f"{_base_url()}{path}"
    if query:
        clean = {k: v for k, v in query.items() if v is not None}
        if clean:
            url = f"{url}?{urllib.parse.urlencode(clean)}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {
        "Accept": "application/json",
        "Authorization": f"Bearer {_token()}",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Daytona Computer Use API returned HTTP {e.code}: {body}") from e
    return json.loads(body) if body else {}


def _print_json(data) -> None:
    print(json.dumps(data, indent=2, sort_keys=True))


def _int(value: str) -> int:
    try:
        return int(value)
    except ValueError as e:
        raise argparse.ArgumentTypeError(f"expected integer, got {value!r}") from e


def _decode_screenshot(value: str) -> bytes:
    if "," in value and value.startswith("data:"):
        value = value.split(",", 1)[1]
    return base64.b64decode(value)


def cmd_info(_args) -> None:
    info = _request("GET", "/computeruse/display/info")
    try:
        windows = _request("GET", "/computeruse/display/windows")
    except RuntimeError as e:
        windows = {"error": str(e)}
    _print_json({"display": info, "windows": windows})


def cmd_screenshot(args) -> None:
    payload = _request(
        "GET",
        "/computeruse/screenshot",
        query={"showCursor": "true" if args.show_cursor else None},
    )
    screenshot = payload.get("screenshot")
    if not isinstance(screenshot, str) or not screenshot:
        raise RuntimeError("Daytona screenshot response did not include a screenshot payload")
    output = args.output or f"cu-screenshot-{int(time.time())}.png"
    with open(output, "wb") as f:
        f.write(_decode_screenshot(screenshot))
    payload["path"] = output
    payload.pop("screenshot", None)
    _print_json(payload)


def cmd_click(args) -> None:
    _print_json(
        _request(
            "POST",
            "/computeruse/mouse/click",
            {"x": args.x, "y": args.y, "button": args.button, "double": args.double},
        )
    )


def cmd_type(args) -> None:
    payload = {"text": args.text}
    if args.delay is not None:
        payload["delay"] = args.delay
    _print_json(_request("POST", "/computeruse/keyboard/type", payload))


def cmd_key(args) -> None:
    if "+" in args.key and not args.modifiers:
        _print_json(_request("POST", "/computeruse/keyboard/hotkey", {"keys": args.key}))
        return
    _print_json(
        _request(
            "POST",
            "/computeruse/keyboard/key",
            {"key": args.key, "modifiers": args.modifiers},
        )
    )


def cmd_scroll(args) -> None:
    _print_json(
        _request(
            "POST",
            "/computeruse/mouse/scroll",
            {"x": args.x, "y": args.y, "direction": args.direction, "amount": args.amount},
        )
    )


def cmd_drag(args) -> None:
    _print_json(
        _request(
            "POST",
            "/computeruse/mouse/drag",
            {
                "startX": args.start_x,
                "startY": args.start_y,
                "endX": args.end_x,
                "endY": args.end_y,
                "button": args.button,
            },
        )
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cu-daytona")
    sub = parser.add_subparsers(dest="command", required=True)

    p_info = sub.add_parser("info", help="Print display and window information")
    p_info.set_defaults(func=cmd_info)

    p_screenshot = sub.add_parser("screenshot", help="Capture a screenshot to a PNG file")
    p_screenshot.add_argument("output", nargs="?")
    p_screenshot.add_argument("--show-cursor", action="store_true")
    p_screenshot.set_defaults(func=cmd_screenshot)

    p_click = sub.add_parser("click", help="Click at screenshot coordinates")
    p_click.add_argument("x", type=_int)
    p_click.add_argument("y", type=_int)
    p_click.add_argument("button", nargs="?", default="left", choices=("left", "right", "middle"))
    p_click.add_argument("--double", action="store_true")
    p_click.set_defaults(func=cmd_click)

    p_type = sub.add_parser("type", help="Type text")
    p_type.add_argument("text")
    p_type.add_argument("--delay", type=_int, default=None)
    p_type.set_defaults(func=cmd_type)

    p_key = sub.add_parser("key", help="Press a key or hotkey")
    p_key.add_argument("key")
    p_key.add_argument("modifiers", nargs="*")
    p_key.set_defaults(func=cmd_key)

    p_scroll = sub.add_parser("scroll", help="Scroll at screenshot coordinates")
    p_scroll.add_argument("x", type=_int)
    p_scroll.add_argument("y", type=_int)
    p_scroll.add_argument("direction", choices=("up", "down"))
    p_scroll.add_argument("amount", nargs="?", type=_int, default=1)
    p_scroll.set_defaults(func=cmd_scroll)

    p_drag = sub.add_parser("drag", help="Drag from one coordinate to another")
    p_drag.add_argument("start_x", type=_int)
    p_drag.add_argument("start_y", type=_int)
    p_drag.add_argument("end_x", type=_int)
    p_drag.add_argument("end_y", type=_int)
    p_drag.add_argument("button", nargs="?", default="left", choices=("left", "right", "middle"))
    p_drag.set_defaults(func=cmd_drag)

    args = parser.parse_args(argv)
    try:
        args.func(args)
        return 0
    except Exception as e:
        print(f"cu-daytona: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
"""


def normalize_computer_use_mode(value: str | None) -> str:
    mode = (value or COMPUTER_USE_NONE).strip().lower()
    if mode not in COMPUTER_USE_MODES:
        allowed = ", ".join(COMPUTER_USE_MODES)
        raise ValueError(f"invalid computer-use mode {value!r}; choose {allowed}")
    return mode


def daytona_toolbox_url_configured() -> bool:
    return bool(os.environ.get(DAYTONA_TOOLBOX_URL_ENV))


def daytona_toolbox_token() -> str | None:
    for name in (DAYTONA_TOOLBOX_TOKEN_ENV, *_DAYTONA_TOKEN_FALLBACKS):
        if value := os.environ.get(name):
            return value
    return None


def daytona_toolbox_token_configured() -> bool:
    return bool(daytona_toolbox_token())


def computer_use_agent_env(mode: str) -> dict[str, str]:
    if normalize_computer_use_mode(mode) != COMPUTER_USE_DAYTONA:
        return {}
    env = {COMPUTER_USE_ENV: COMPUTER_USE_DAYTONA}
    if url := os.environ.get(DAYTONA_TOOLBOX_URL_ENV):
        env[DAYTONA_TOOLBOX_URL_ENV] = url
    if token := daytona_toolbox_token():
        env[DAYTONA_TOOLBOX_TOKEN_ENV] = token
    return env


def install_computer_use_commands(mode: str, bin_dir: Path) -> Path | None:
    if normalize_computer_use_mode(mode) != COMPUTER_USE_DAYTONA:
        return None
    bin_dir.mkdir(parents=True, exist_ok=True)
    driver = bin_dir / "cu-daytona"
    driver.write_text(_DAYTONA_DRIVER, encoding="utf-8")
    driver.chmod(0o700)
    quoted_driver = shlex.quote(str(driver))
    for name, command in _DAYTONA_COMMAND_MAP.items():
        wrapper = bin_dir / name
        wrapper.write_text(
            f'#!/bin/sh\nexec {quoted_driver} {shlex.quote(command)} "$@"\n',
            encoding="utf-8",
        )
        wrapper.chmod(0o700)
    return bin_dir
