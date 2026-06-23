---
name: daytona-computer-use
description: Use Daytona Toolbox Computer Use API for live PITHOS runtime verification. Use when PITHOS enables Daytona computer use, desktop verification, browser UI verification, screenshots, accessibility tree inspection, or screen recordings inside a Superagent-started Daytona sandbox.
---

# Daytona Computer Use

## Scope

Superagent has already started Daytona Computer Use and enabled recordings for this sandbox.
Use the local Daytona Toolbox Computer Use API directly from bash. Do not rely on `cu-*` helper
commands.

Base URL:

```bash
BASE="http://127.0.0.1:2280"
```

## Hard Rules

- Do not start, stop, restart, kill, replace, or repair Daytona, Xvfb, x11vnc, noVNC, xfce,
  or Computer Use processes.
- Do not call `POST /computeruse/start`, `POST /computeruse/stop`, or
  `POST /computeruse/process/{processName}/restart`.
- Do not run `/usr/local/bin/daytona` or `/usr/local/lib/daytona-computer-use`.
- Do not use raw VNC/X11/window-manager tools such as `vncdo`, `vncdotool`, `xdotool`,
  `xwininfo`, `xprop`, `wmctrl`, `xdpyinfo`, `x11vnc`, `Xvfb`, or noVNC commands.
- If the API returns `connection is shut down`, stop Computer Use attempts and emit a blocked
  runtime verdict for Daytona Computer Use infrastructure failure.

## Verification Workflow

1. Create an artifact directory:

```bash
mkdir -p /work/artifacts/daytona-computer-use
```

2. Capture initial state before UI actions:

```bash
BASE="http://127.0.0.1:2280"
curl -fsS "$BASE/computeruse/status" > /work/artifacts/daytona-computer-use/status.json
curl -fsS "$BASE/computeruse/display/info" > /work/artifacts/daytona-computer-use/display.json
curl -fsS "$BASE/computeruse/display/windows" > /work/artifacts/daytona-computer-use/windows.json
curl -fsS "$BASE/computeruse/a11y/tree?scope=focused&maxDepth=2" \
  > /work/artifacts/daytona-computer-use/a11y-before.json
```

3. Capture screenshots before and after important UI actions. Decode the `screenshot` field:

```bash
python3 - <<'PY'
import base64, json, urllib.request
from pathlib import Path

base = "http://127.0.0.1:2280"
out = Path("/work/artifacts/daytona-computer-use")
payload = json.load(urllib.request.urlopen(f"{base}/computeruse/screenshot?showCursor=true"))
(out / "screenshot-before.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
raw = payload["screenshot"].split(",", 1)[-1]
(out / "screenshot-before.png").write_bytes(base64.b64decode(raw))
PY
```

4. Prefer accessibility operations for robust UI targeting:

```bash
curl -fsS "$BASE/computeruse/a11y/find" \
  -H 'Content-Type: application/json' \
  -d '{"name":"Sign in","nameMatch":"substring","limit":10}' \
  > /work/artifacts/daytona-computer-use/sign-in-nodes.json
```

Then focus/invoke/set values with:

- `POST /computeruse/a11y/node/focus`
- `POST /computeruse/a11y/node/invoke`
- `POST /computeruse/a11y/node/value`

5. Use mouse and keyboard APIs only when accessibility operations are insufficient:

- `POST /computeruse/mouse/click`
- `POST /computeruse/mouse/move`
- `POST /computeruse/mouse/drag`
- `POST /computeruse/mouse/scroll`
- `POST /computeruse/keyboard/type`
- `POST /computeruse/keyboard/key`
- `POST /computeruse/keyboard/hotkey`

6. Record evidence in the final verdict:

- API endpoints called.
- Screenshot artifact paths.
- Accessibility/window/display observations.
- Any recording IDs or recording metadata used.
- Why the live UI evidence confirms, disproves, or blocks the finding.

If `PITHOS_IMAGE_PROVIDER` and `PITHOS_IMAGE_MODEL` are set, PITHOS has written
`/work/artifacts/pithos-image-analyze.py`. After capturing screenshot PNG/JPEG/WebP artifacts, run:

```bash
python3 /work/artifacts/pithos-image-analyze.py
```

The helper sends actual screenshot bytes through Pi RPC image payloads to the configured image model
and writes `/work/artifacts/daytona-computer-use/image-analysis.jsonl` plus `image-analysis.md`.
Cite those artifact paths and use the textual observations in the final verdict. Do not send
screenshots to a separate image model unless those variables are explicitly configured.

## References

For endpoint details and request bodies, read [toolbox-computer-use.md](toolbox-computer-use.md).
