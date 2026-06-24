# Configuration

## Providers

PITHOS passes `--provider` and `--model` through to Pi. The default provider is
`azure-openai-responses`, but any provider supported by the installed Pi coding
agent can be used.

Examples:

```bash
pithos run /path/to/repo --provider anthropic --model claude-sonnet-4-5
pithos run /path/to/repo --provider openai --model gpt-5.1
pithos run /path/to/repo --provider deepseek --model deepseek-chat
pithos run /path/to/repo --provider kimi-coding --model kimi-k2.6
pithos run /path/to/repo --provider amazon-bedrock --model us.anthropic.claude-sonnet-4-20250514-v1:0
```

You can set defaults:

```bash
export PITHOS_PROVIDER=openai
export PITHOS_MODEL=gpt-5.1
pithos doctor --provider openai
```

Common provider environment variables are forwarded into the Pi agent container
when set, including `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`,
`KIMI_API_KEY`, `OPENROUTER_API_KEY`, AWS Bedrock variables, Google Vertex
variables, and the other API key variables documented by Pi.

## Azure OpenAI

For the default Azure provider:

```bash
export AZURE_OPENAI_API_KEY=...
export AZURE_OPENAI_BASE_URL=https://<resource>.openai.azure.com
```

You can also set `AZURE_OPENAI_RESOURCE_NAME` instead of `AZURE_OPENAI_BASE_URL`.

Optional:

```bash
export AZURE_OPENAI_API_VERSION=...
export AZURE_OPENAI_DEPLOYMENT_NAME_MAP='gpt-5.5=<deployment-name>'
export PITHOS_MODEL=gpt-5.5
```

## Pi Auth And Custom Models

For Pi subscription auth, `auth.json`, or custom `models.json` providers, mount
your Pi config directory read-only:

```bash
pithos run /path/to/repo \
  --provider anthropic \
  --model claude-sonnet-4-5 \
  --pi-config-dir ~/.pi/agent

pithos run /path/to/repo \
  --provider custom-proxy \
  --model my-model \
  --pi-config-dir ~/.pi/agent
```

You can also set:

```bash
export PITHOS_PI_CONFIG_DIR=~/.pi/agent
```

PITHOS mounts only `auth.json` and `models.json`; it does not print their
contents. `pithos doctor --provider <name>` checks for the selected provider
specifically, so an `auth.json` entry for a different provider does not count.

## Private GitHub Repositories

SSH URLs use your normal Git/SSH agent:

```bash
pithos run git@github.com:owner/private-repo.git --model gpt-5.5
```

HTTPS URLs can use `GH_TOKEN` or `GITHUB_TOKEN`:

```bash
GH_TOKEN=... pithos run https://github.com/owner/private-repo --model gpt-5.5
```

Tokens are passed through Git askpass and are not embedded in remote URLs.
GitHub URL sources are full clones. If an existing PITHOS cache checkout was
created as a shallow clone, PITHOS converts it with `git fetch --unshallow`.

## Dependency Advisories

Dependency advisory lookup is enabled by default:

```bash
pithos run /path/to/repo --model gpt-5.5
```

PITHOS parses exact dependency versions from supported manifests and lockfiles,
queries OSV, writes `DEPENDENCY-ADVISORIES.json` and
`DEPENDENCY-ADVISORIES.md`, and gives Pi a compact advisory summary for
reachability-aware static review.

To skip this deterministic lookup:

```bash
pithos run /path/to/repo --model gpt-5.5 --no-advisories
```

The advisory stage does not require Firecrawl. Entries with ranges, workspace
references, local paths, git URLs, or unsupported lockfile shapes are recorded as
skipped instead of guessed.

## Firecrawl

Firecrawl web search is optional.

```bash
export FIRECRAWL_API_KEY=...
export FIRECRAWL_API_URL=https://firecrawl.example.com # optional self-hosted API
pithos run /path/to/repo --model gpt-5.5 --web
```

When web search is enabled, prompts restrict it to public dependency, CVE,
framework, and advisory context. PITHOS should not send private source snippets
or secrets to web-search tools. The Firecrawl Pi package is installed only for
`--web` runs; normal static runs and deterministic advisory lookup do not depend
on it.

By default PITHOS installs the official Firecrawl Pi package from GitHub:

```bash
git:github.com/firecrawl/pi-firecrawl
```

To test or pin another package source, set:

```bash
export PITHOS_FIRECRAWL_PI_PACKAGE=git:github.com/firecrawl/pi-firecrawl
```

## Daytona Computer Use

`--computer-use daytona` is for Superagent runs where the outer Daytona sandbox
has already started Computer Use and enabled recordings. PITHOS loads a bundled
Pi skill that teaches the live agent to use the local Daytona Toolbox Computer
Use API at `http://127.0.0.1:2280`. PITHOS does not create a nested Daytona
sandbox, create wrappers, run `/usr/local/bin/daytona`, kill Daytona processes,
or start/restart Xvfb, XFCE, x11vnc, noVNC, Daytona services, or Computer Use.

Run live verification in the outer disposable sandbox:

```bash
pithos run /path/to/repo \
  --execute-app \
  --sandbox-mode local \
  --computer-use daytona
```

The bundled skill documents safe Computer Use API endpoints for status,
display/window inspection, screenshots, mouse movement/button control, keyboard
input/hotkeys, scrolling, dragging, accessibility-tree inspection, and
recordings. The live-agent prompt tells Pi to use normal investigation tools as
needed, but always verify through Toolbox API evidence before accepting a
runtime verdict. Normal repo/app commands are still allowed, but desktop,
display, VNC, X11, window, mouse, keyboard, screenshot, and accessibility
operations must use the Toolbox API. Multimodal Pi models such as GPT-5.5 can
inspect saved screenshot artifacts directly; when image inspection is
unavailable or ambiguous, agents should corroborate with textual UI evidence
such as `/computeruse/a11y/tree`, DOM output, terminal logs, and app responses.
PITHOS strips Daytona/Superagent sandbox-creation credentials from the
live-agent environment so the agent can use only the existing local API. The
bundled skill tells live agents to avoid killing Daytona processes, running
Daytona binaries, using raw VNC/X11 tools, calling Computer Use
stop/start/restart endpoints, or continuing after the Toolbox API reports
`connection is shut down`.

## Offensive Runtime Verification

Live offensive verification uses the existing `--execute-app` runtime path. It
does not add separate CLI flags. PITHOS can consume structured
`recommended_verification` objects produced by static autoresearch findings and
chains. A plan can describe:

- persona or role to use,
- setup and seed prerequisites,
- endpoint, route, command, webhook, browser path, or worker trigger,
- payload ideas,
- expected vulnerable and safe signals,
- artifacts to capture,
- blockers such as missing env vars, mocks, services, or personas.

When a finding has a route or endpoint, PITHOS can run a persona-aware HTTP
matrix probe against the configured runtime. It tries anonymous access and every
profile-declared persona, records `verify/<finding-id>/http-matrix.json`, and
uses conservative oracles for obvious missing-auth and protected-route results.

When a finding includes a structured replay plan, PITHOS routes it through the
live-agent or profile `verification.agent_command` flow and writes additive
artifacts under `verify/<finding-id>/`:

- `harness-plan.json`
- `coverage.json`
- `replay.sh`
- live-agent transcript or `agent-command.json`, depending on the verifier path

Generated profiles include optional guidance fields:

```yaml
seed: pnpm run seed
verification:
  execute_app: true
  coverage:
    record_unverified_surfaces: true
    capture_request_response_artifacts: true
  harness:
    write_replay_artifacts: true
    prefer_persona_matrix: true
```

These fields are advisory profile data, not new command-line options. Secrets
still come from the process environment, CI secret store, or Cursor-style
environment secrets; do not put secret values in `.pithos/runtime.yaml`.

Deterministic source oracles generalize to arbitrary repositories. When a
repo-specific oracle's required files are absent, PITHOS routes the finding to a
general signature oracle that inspects only the files the finding cites, so
confirmation is not limited to one hardcoded project layout.

### Runtime Feedback Loop

The static-to-runtime feedback loop is opt-in and configured in the runtime
profile, not via new CLI flags:

```yaml
verification:
  execute_app: true
  feedback:
    enabled: true
    max_iterations: 2
```

It only activates with `--execute-app`. After verification, while there are
blocked or inconclusive findings and passes remain, PITHOS re-runs static
research with the prior runtime verdicts injected as context. `max_iterations`
defaults to `1` (no extra pass), so behavior is unchanged unless a profile opts
in. Each pass is recorded in `feedback-summary.json`.

## Eval

`pithos eval <corpus>` scores run artifacts against a labeled corpus.

```bash
# Score existing artifacts (provider-free):
pithos eval eval/corpus

# Run static scans for each case first, then score:
pithos eval eval/corpus --run --provider openai --model gpt-5.5
```

Flags:

- `--results-dir`: where run artifacts live (default `results`).
- `--output`: where to write `EVAL-SUMMARY.json`/`.md` (default `--results-dir`).
- `--run` / `--no-run`: run static scans before scoring, or score existing
  artifacts only (default `--no-run`).
- `--provider`, `--model`, `--pi-config-dir`, `--sandbox-mode`, `--votes`,
  `--max-findings`: used only with `--run`.

See `eval/README.md` for the corpus schema.
