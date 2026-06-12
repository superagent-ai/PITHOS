# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Computer-use mode helpers for live verification agents."""

from __future__ import annotations

import shlex
from pathlib import Path

COMPUTER_USE_ENV = "PITHOS_COMPUTER_USE"
COMPUTER_USE_NONE = "none"
COMPUTER_USE_DAYTONA = "daytona"
COMPUTER_USE_MODES = (COMPUTER_USE_NONE, COMPUTER_USE_DAYTONA)

DAYTONA_LOCAL_API_URL = "http://127.0.0.1:2280"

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

_DAYTONA_COMMAND_MAP = {
    "cu-info": "info",
    "cu-status": "status",
    "cu-process-status": "process-status",
    "cu-process-logs": "process-logs",
    "cu-process-errors": "process-errors",
    "cu-display": "display",
    "cu-windows": "windows",
    "cu-position": "position",
    "cu-screenshot": "screenshot",
    "cu-screenshot-region": "screenshot-region",
    "cu-screenshot-compressed": "screenshot-compressed",
    "cu-screenshot-region-compressed": "screenshot-region-compressed",
    "cu-click": "click",
    "cu-right-click": "right-click",
    "cu-double-click": "double-click",
    "cu-move": "move",
    "cu-type": "type",
    "cu-key": "key",
    "cu-hotkey": "hotkey",
    "cu-scroll": "scroll",
    "cu-drag": "drag",
    "cu-a11y-tree": "a11y-tree",
    "cu-a11y-find": "a11y-find",
    "cu-a11y-focus": "a11y-focus",
    "cu-a11y-invoke": "a11y-invoke",
    "cu-a11y-value": "a11y-value",
    "cu-recording-start": "recording-start",
    "cu-recording-stop": "recording-stop",
    "cu-recording-list": "recording-list",
    "cu-recording-get": "recording-get",
    "cu-recording-delete": "recording-delete",
    "cu-api": "api",
}

_DAYTONA_DRIVER = r"""#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

TOKEN_ENV = "PITHOS_DAYTONA_TOOLBOX_TOKEN"
BASE_URL = "http://127.0.0.1:2280"


def _base_url() -> str:
    return BASE_URL


def _token() -> str | None:
    token = os.environ.get(TOKEN_ENV, "").strip()
    return token or None


def _request(method: str, path: str, payload: dict | None = None, query: dict | None = None):
    url = f"{_base_url()}{path}"
    if query:
        clean = {k: v for k, v in query.items() if v is not None}
        if clean:
            url = f"{url}?{urllib.parse.urlencode(clean)}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Accept": "application/json"}
    if token := _token():
        headers["Authorization"] = f"Bearer {token}"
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


def _try_request(method: str, path: str, payload: dict | None = None, query: dict | None = None):
    try:
        return _request(method, path, payload, query)
    except Exception as e:
        return {"error": str(e)}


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
    diagnostics = {
        "api": {
            "base_url": BASE_URL,
            "commands": [
                "cu-info",
                "cu-status",
                "cu-process-status process",
                "cu-process-logs process",
                "cu-process-errors process",
                "cu-display",
                "cu-windows",
                "cu-position",
                "cu-screenshot [output.png] [--show-cursor]",
                "cu-screenshot-region x y width height [output.png] [--show-cursor]",
                "cu-screenshot-compressed [output] [--show-cursor] [--format png|jpeg|webp] [--quality 1-100] [--scale n]",
                "cu-screenshot-region-compressed x y width height [output] [--show-cursor] [--format png|jpeg|webp] [--quality 1-100] [--scale n]",
                "cu-click x y [left|right|middle] [--double]",
                "cu-right-click x y",
                "cu-double-click x y [left|right|middle]",
                "cu-move x y",
                "cu-type text [--delay ms]",
                "cu-key key [modifiers...]",
                "cu-hotkey key-combo",
                "cu-scroll x y up|down [amount]",
                "cu-drag start_x start_y end_x end_y [left|right|middle]",
                "cu-a11y-tree [--scope focused|pid|all] [--pid n] [--max-depth n]",
                "cu-a11y-find '{json payload}'",
                "cu-a11y-focus node-id",
                "cu-a11y-invoke node-id [action]",
                "cu-a11y-value node-id value",
                "cu-recording-start [name]",
                "cu-recording-stop recording-id",
                "cu-recording-list",
                "cu-recording-get recording-id",
                "cu-recording-delete recording-id",
                "cu-api METHOD /computeruse/path [json-payload]",
            ],
        },
        "environment": {
            "DISPLAY": os.environ.get("DISPLAY"),
            "WAYLAND_DISPLAY": os.environ.get("WAYLAND_DISPLAY"),
            "PATH": os.environ.get("PATH"),
            "xdpyinfo": shutil.which("xdpyinfo"),
            "xrandr": shutil.which("xrandr"),
            "xdotool": shutil.which("xdotool"),
        },
        "display": _try_request("GET", "/computeruse/display/info"),
        "windows": _try_request("GET", "/computeruse/display/windows"),
        "status": _try_request("GET", "/computeruse/status"),
        "process_status": _try_request("GET", "/computeruse/process-status"),
    }
    _print_json(diagnostics)


def cmd_status(_args) -> None:
    _print_json(_request("GET", "/computeruse/status"))


def cmd_process_status(args) -> None:
    _print_json(_request("GET", f"/computeruse/process/{urllib.parse.quote(args.process)}/status"))


def cmd_process_logs(args) -> None:
    _print_json(_request("GET", f"/computeruse/process/{urllib.parse.quote(args.process)}/logs"))


def cmd_process_errors(args) -> None:
    _print_json(_request("GET", f"/computeruse/process/{urllib.parse.quote(args.process)}/errors"))


def cmd_display(_args) -> None:
    _print_json(_request("GET", "/computeruse/display/info"))


def cmd_windows(_args) -> None:
    _print_json(_request("GET", "/computeruse/display/windows"))


def cmd_position(_args) -> None:
    _print_json(_request("GET", "/computeruse/mouse/position"))


def _write_screenshot_payload(payload: dict, output: str | None, prefix: str) -> None:
    screenshot = payload.get("screenshot")
    if not isinstance(screenshot, str) or not screenshot:
        raise RuntimeError("Daytona screenshot response did not include a screenshot payload")
    path = output or f"{prefix}-{int(time.time())}.png"
    with open(path, "wb") as f:
        f.write(_decode_screenshot(screenshot))
    payload["path"] = path
    payload.pop("screenshot", None)
    _print_json(payload)


def _screenshot_query(args) -> dict:
    return {
        "showCursor": "true" if getattr(args, "show_cursor", False) else None,
        "format": getattr(args, "format", None),
        "quality": getattr(args, "quality", None),
        "scale": getattr(args, "scale", None),
    }


def cmd_screenshot(args) -> None:
    payload = _request(
        "GET",
        "/computeruse/screenshot",
        query={"showCursor": "true" if args.show_cursor else None},
    )
    _write_screenshot_payload(payload, args.output, "cu-screenshot")


def cmd_screenshot_region(args) -> None:
    payload = _request(
        "GET",
        "/computeruse/screenshot/region",
        query={
            "x": args.x,
            "y": args.y,
            "width": args.width,
            "height": args.height,
            "showCursor": "true" if args.show_cursor else None,
        },
    )
    _write_screenshot_payload(payload, args.output, "cu-screenshot-region")


def cmd_screenshot_compressed(args) -> None:
    payload = _request("GET", "/computeruse/screenshot/compressed", query=_screenshot_query(args))
    _write_screenshot_payload(payload, args.output, "cu-screenshot-compressed")


def cmd_screenshot_region_compressed(args) -> None:
    query = {
        **_screenshot_query(args),
        "x": args.x,
        "y": args.y,
        "width": args.width,
        "height": args.height,
    }
    payload = _request("GET", "/computeruse/screenshot/region/compressed", query=query)
    _write_screenshot_payload(payload, args.output, "cu-screenshot-region-compressed")


def cmd_click(args) -> None:
    _print_json(
        _request(
            "POST",
            "/computeruse/mouse/click",
            {"x": args.x, "y": args.y, "button": args.button, "double": args.double},
        )
    )


def cmd_right_click(args) -> None:
    args.button = "right"
    args.double = False
    cmd_click(args)


def cmd_double_click(args) -> None:
    args.double = True
    cmd_click(args)


def cmd_move(args) -> None:
    _print_json(_request("POST", "/computeruse/mouse/move", {"x": args.x, "y": args.y}))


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


def cmd_hotkey(args) -> None:
    _print_json(_request("POST", "/computeruse/keyboard/hotkey", {"keys": args.keys}))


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


def cmd_a11y_tree(args) -> None:
    _print_json(
        _request(
            "GET",
            "/computeruse/a11y/tree",
            query={"scope": args.scope, "pid": args.pid, "maxDepth": args.max_depth},
        )
    )


def _json_payload(value: str) -> dict:
    try:
        payload = json.loads(value)
    except json.JSONDecodeError as e:
        raise argparse.ArgumentTypeError(f"payload must be JSON: {e}") from e
    if not isinstance(payload, dict):
        raise argparse.ArgumentTypeError("payload must be a JSON object")
    return payload


def cmd_a11y_find(args) -> None:
    _print_json(_request("POST", "/computeruse/a11y/find", _json_payload(args.payload)))


def cmd_a11y_focus(args) -> None:
    _print_json(_request("POST", "/computeruse/a11y/node/focus", {"id": args.node_id}))


def cmd_a11y_invoke(args) -> None:
    payload = {"id": args.node_id}
    if args.action:
        payload["action"] = args.action
    _print_json(_request("POST", "/computeruse/a11y/node/invoke", payload))


def cmd_a11y_value(args) -> None:
    _print_json(
        _request("POST", "/computeruse/a11y/node/value", {"id": args.node_id, "value": args.value})
    )


def cmd_recording_start(args) -> None:
    payload = {"name": args.name} if args.name else None
    _print_json(_request("POST", "/computeruse/recordings/start", payload))


def cmd_recording_stop(args) -> None:
    _print_json(_request("POST", "/computeruse/recordings/stop", {"id": args.recording_id}))


def cmd_recording_list(_args) -> None:
    _print_json(_request("GET", "/computeruse/recordings"))


def cmd_recording_get(args) -> None:
    _print_json(_request("GET", f"/computeruse/recordings/{urllib.parse.quote(args.recording_id)}"))


def cmd_recording_delete(args) -> None:
    _print_json(
        _request("DELETE", f"/computeruse/recordings/{urllib.parse.quote(args.recording_id)}")
    )


def cmd_api(args) -> None:
    path = args.path if args.path.startswith("/") else f"/{args.path}"
    payload = None
    if args.payload:
        try:
            payload = json.loads(args.payload)
        except json.JSONDecodeError as e:
            raise argparse.ArgumentTypeError(f"payload must be JSON: {e}") from e
        if not isinstance(payload, dict):
            raise argparse.ArgumentTypeError("payload must be a JSON object")
    _print_json(_request(args.method.upper(), path, payload))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cu-daytona")
    sub = parser.add_subparsers(dest="command", required=True)

    p_info = sub.add_parser("info", help="Print display and window information")
    p_info.set_defaults(func=cmd_info)

    p_status = sub.add_parser("status", help="Print Computer Use system status")
    p_status.set_defaults(func=cmd_status)

    p_process_status = sub.add_parser("process-status", help="Print a Computer Use process status")
    p_process_status.add_argument("process")
    p_process_status.set_defaults(func=cmd_process_status)

    p_process_logs = sub.add_parser("process-logs", help="Print a Computer Use process logs")
    p_process_logs.add_argument("process")
    p_process_logs.set_defaults(func=cmd_process_logs)

    p_process_errors = sub.add_parser("process-errors", help="Print a Computer Use process errors")
    p_process_errors.add_argument("process")
    p_process_errors.set_defaults(func=cmd_process_errors)

    p_display = sub.add_parser("display", help="Print raw display information")
    p_display.set_defaults(func=cmd_display)

    p_windows = sub.add_parser("windows", help="Print raw window information")
    p_windows.set_defaults(func=cmd_windows)

    p_position = sub.add_parser("position", help="Print current mouse position")
    p_position.set_defaults(func=cmd_position)

    p_screenshot = sub.add_parser("screenshot", help="Capture a screenshot to a PNG file")
    p_screenshot.add_argument("output", nargs="?")
    p_screenshot.add_argument("--show-cursor", action="store_true")
    p_screenshot.set_defaults(func=cmd_screenshot)

    p_region = sub.add_parser("screenshot-region", help="Capture a screenshot region to a PNG file")
    p_region.add_argument("x", type=_int)
    p_region.add_argument("y", type=_int)
    p_region.add_argument("width", type=_int)
    p_region.add_argument("height", type=_int)
    p_region.add_argument("output", nargs="?")
    p_region.add_argument("--show-cursor", action="store_true")
    p_region.set_defaults(func=cmd_screenshot_region)

    p_compressed = sub.add_parser("screenshot-compressed", help="Capture a compressed screenshot")
    p_compressed.add_argument("output", nargs="?")
    p_compressed.add_argument("--show-cursor", action="store_true")
    p_compressed.add_argument("--format", choices=("png", "jpeg", "webp"), default=None)
    p_compressed.add_argument("--quality", type=_int, default=None)
    p_compressed.add_argument("--scale", default=None)
    p_compressed.set_defaults(func=cmd_screenshot_compressed)

    p_region_compressed = sub.add_parser(
        "screenshot-region-compressed", help="Capture a compressed screenshot region"
    )
    p_region_compressed.add_argument("x", type=_int)
    p_region_compressed.add_argument("y", type=_int)
    p_region_compressed.add_argument("width", type=_int)
    p_region_compressed.add_argument("height", type=_int)
    p_region_compressed.add_argument("output", nargs="?")
    p_region_compressed.add_argument("--show-cursor", action="store_true")
    p_region_compressed.add_argument("--format", choices=("png", "jpeg", "webp"), default=None)
    p_region_compressed.add_argument("--quality", type=_int, default=None)
    p_region_compressed.add_argument("--scale", default=None)
    p_region_compressed.set_defaults(func=cmd_screenshot_region_compressed)

    p_click = sub.add_parser("click", help="Click at screenshot coordinates")
    p_click.add_argument("x", type=_int)
    p_click.add_argument("y", type=_int)
    p_click.add_argument("button", nargs="?", default="left", choices=("left", "right", "middle"))
    p_click.add_argument("--double", action="store_true")
    p_click.set_defaults(func=cmd_click)

    p_right_click = sub.add_parser("right-click", help="Right click at screenshot coordinates")
    p_right_click.add_argument("x", type=_int)
    p_right_click.add_argument("y", type=_int)
    p_right_click.set_defaults(func=cmd_right_click)

    p_double_click = sub.add_parser("double-click", help="Double click at screenshot coordinates")
    p_double_click.add_argument("x", type=_int)
    p_double_click.add_argument("y", type=_int)
    p_double_click.add_argument(
        "button", nargs="?", default="left", choices=("left", "right", "middle")
    )
    p_double_click.set_defaults(func=cmd_double_click)

    p_move = sub.add_parser("move", help="Move pointer to screenshot coordinates")
    p_move.add_argument("x", type=_int)
    p_move.add_argument("y", type=_int)
    p_move.set_defaults(func=cmd_move)

    p_type = sub.add_parser("type", help="Type text")
    p_type.add_argument("text")
    p_type.add_argument("--delay", type=_int, default=None)
    p_type.set_defaults(func=cmd_type)

    p_key = sub.add_parser("key", help="Press a key or hotkey")
    p_key.add_argument("key")
    p_key.add_argument("modifiers", nargs="*")
    p_key.set_defaults(func=cmd_key)

    p_hotkey = sub.add_parser("hotkey", help="Press a hotkey combo such as Ctrl+L")
    p_hotkey.add_argument("keys")
    p_hotkey.set_defaults(func=cmd_hotkey)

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

    p_a11y_tree = sub.add_parser("a11y-tree", help="Read the accessibility tree")
    p_a11y_tree.add_argument("--scope", default="focused", choices=("focused", "pid", "all"))
    p_a11y_tree.add_argument("--pid", type=_int, default=None)
    p_a11y_tree.add_argument("--max-depth", type=_int, default=2)
    p_a11y_tree.set_defaults(func=cmd_a11y_tree)

    p_a11y_find = sub.add_parser("a11y-find", help="Find accessibility nodes with JSON payload")
    p_a11y_find.add_argument("payload")
    p_a11y_find.set_defaults(func=cmd_a11y_find)

    p_a11y_focus = sub.add_parser("a11y-focus", help="Focus an accessibility node")
    p_a11y_focus.add_argument("node_id")
    p_a11y_focus.set_defaults(func=cmd_a11y_focus)

    p_a11y_invoke = sub.add_parser("a11y-invoke", help="Invoke an accessibility node")
    p_a11y_invoke.add_argument("node_id")
    p_a11y_invoke.add_argument("action", nargs="?")
    p_a11y_invoke.set_defaults(func=cmd_a11y_invoke)

    p_a11y_value = sub.add_parser("a11y-value", help="Set an accessibility node value")
    p_a11y_value.add_argument("node_id")
    p_a11y_value.add_argument("value")
    p_a11y_value.set_defaults(func=cmd_a11y_value)

    p_recording_start = sub.add_parser("recording-start", help="Start a screen recording")
    p_recording_start.add_argument("name", nargs="?")
    p_recording_start.set_defaults(func=cmd_recording_start)

    p_recording_stop = sub.add_parser("recording-stop", help="Stop a screen recording")
    p_recording_stop.add_argument("recording_id")
    p_recording_stop.set_defaults(func=cmd_recording_stop)

    p_recording_list = sub.add_parser("recording-list", help="List screen recordings")
    p_recording_list.set_defaults(func=cmd_recording_list)

    p_recording_get = sub.add_parser("recording-get", help="Get a screen recording")
    p_recording_get.add_argument("recording_id")
    p_recording_get.set_defaults(func=cmd_recording_get)

    p_recording_delete = sub.add_parser("recording-delete", help="Delete a screen recording")
    p_recording_delete.add_argument("recording_id")
    p_recording_delete.set_defaults(func=cmd_recording_delete)

    p_api = sub.add_parser("api", help="Call a raw Computer Use API endpoint")
    p_api.add_argument("method", choices=("GET", "POST", "PUT", "PATCH", "DELETE"))
    p_api.add_argument("path")
    p_api.add_argument("payload", nargs="?")
    p_api.set_defaults(func=cmd_api)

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


def computer_use_agent_env(mode: str) -> dict[str, str]:
    if normalize_computer_use_mode(mode) != COMPUTER_USE_DAYTONA:
        return {}
    return {COMPUTER_USE_ENV: COMPUTER_USE_DAYTONA}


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
