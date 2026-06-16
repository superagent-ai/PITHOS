# Daytona Toolbox Computer Use API

Use `http://127.0.0.1:2280` from inside the Superagent-started Daytona sandbox.
All examples should write evidence under `/work/artifacts`.

## Safe Readiness Checks

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/computeruse/status` | Overall Computer Use status. |
| `GET` | `/computeruse/process-status` | Status of all Computer Use processes. |
| `GET` | `/computeruse/process/{processName}/status` | Status for one process. |
| `GET` | `/computeruse/process/{processName}/logs` | Logs for one process. |
| `GET` | `/computeruse/process/{processName}/errors` | Errors for one process. |
| `GET` | `/computeruse/display/info` | Display geometry and scaling data. |
| `GET` | `/computeruse/display/windows` | Open windows and window metadata. |

Common process names include `xvfb`, `xfce`, `x11vnc`, and `novnc`.

## Screenshots

| Method | Path | Query |
| --- | --- | --- |
| `GET` | `/computeruse/screenshot` | `showCursor=true` optional. |
| `GET` | `/computeruse/screenshot/compressed` | `showCursor`, `format=png|jpeg`, `quality`, `scale`. |
| `GET` | `/computeruse/screenshot/region` | `x`, `y`, `width`, `height`, `showCursor`. |
| `GET` | `/computeruse/screenshot/region/compressed` | `x`, `y`, `width`, `height`, `showCursor`, `format`, `quality`, `scale`. |

Screenshot responses include a base64 `screenshot` value. Save both the raw JSON and the decoded
image. The value may be a data URL; split on the first comma before decoding.

## Accessibility

| Method | Path | Body or Query |
| --- | --- | --- |
| `GET` | `/computeruse/a11y/tree` | Query: `scope=focused|pid|all`, optional `pid`, optional `maxDepth`. |
| `POST` | `/computeruse/a11y/find` | JSON: `name`, `nameMatch=exact|substring|regex`, `role`, `states`, `scope`, `pid`, `limit`. |
| `POST` | `/computeruse/a11y/node/focus` | JSON: `{"id":"node-id"}`. |
| `POST` | `/computeruse/a11y/node/invoke` | JSON: `{"id":"node-id","action":"optional"}`. |
| `POST` | `/computeruse/a11y/node/value` | JSON: `{"id":"node-id","value":"text"}`. |

Prefer accessibility APIs over coordinate-only mouse actions when possible.

## Mouse

| Method | Path | Body |
| --- | --- | --- |
| `GET` | `/computeruse/mouse/position` | None. |
| `POST` | `/computeruse/mouse/click` | `x`, `y`, optional `button=left|right|middle`, optional `double`. |
| `POST` | `/computeruse/mouse/move` | `x`, `y`. |
| `POST` | `/computeruse/mouse/drag` | `startX`, `startY`, `endX`, `endY`, optional `button`. |
| `POST` | `/computeruse/mouse/scroll` | `x`, `y`, `direction=up|down`, optional `amount`. |

Coordinates are screenshot/API-space coordinates. Check display info if scaling is unclear.

## Keyboard

| Method | Path | Body |
| --- | --- | --- |
| `POST` | `/computeruse/keyboard/type` | `text`, optional `delay` in milliseconds. |
| `POST` | `/computeruse/keyboard/key` | `key`, optional `modifiers` array. |
| `POST` | `/computeruse/keyboard/hotkey` | `keys`, such as `ctrl+l` or `ctrl+c`. |

## Recordings

Superagent enables recordings. Use these endpoints only to inspect or stop evidence recordings when
needed for verification artifacts.

| Method | Path | Body |
| --- | --- | --- |
| `GET` | `/computeruse/recordings` | List recordings. |
| `POST` | `/computeruse/recordings/start` | Optional `label`. |
| `POST` | `/computeruse/recordings/stop` | `id`. |
| `GET` | `/computeruse/recordings/{id}` | Recording metadata. |
| `GET` | `/computeruse/recordings/{id}/download` | Download recording content. |

## Forbidden Lifecycle Endpoints

Do not call these from the live verification agent:

- `POST /computeruse/start`
- `POST /computeruse/stop`
- `POST /computeruse/process/{processName}/restart`

If Computer Use is unavailable, emit a blocked verdict instead of attempting lifecycle recovery.
