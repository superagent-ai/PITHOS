# AGENTS.md

This guide is for coding agents working in this repository. Keep changes small, preserve
PITHOS' security posture, and run the local checks before handing work back.

## What PITHOS Does

PITHOS is a Python/uv port of Anthropic's Mythos reference harness for Pi. It runs a
static security scan through the `pi` coding agent, triages candidate findings, and then
performs source-oracle or opt-in live verification. The intended flow is:

```text
dependency advisories -> threat model -> static scan -> triage -> verification
```

The CLI entry point is `pithos = "pithos.cli:main"`.

## Repository Map

- `pithos/cli.py` defines the public CLI, auth checks, provider selection, and run/doctor commands.
- `pithos/repo_runner.py` orchestrates static scans, agent votes, triage, and artifact writing.
- `pithos/exec_backend.py` selects Docker or local static agent execution.
- `pithos/agent.py` wraps `pi --mode json` and persists transcripts.
- `pithos/sandbox.py`, `pithos/docker_ops.py`, and `pithos/agent_image.py` manage Docker/gVisor execution.
- `pithos/repo_source.py` resolves local paths and GitHub URLs, including optional private repo tokens.
- `pithos/advisories.py` performs deterministic OSV dependency advisory lookup.
- `pithos/runtime_profile.py` loads `.pithos/runtime.yaml` contracts from target repos.
- `pithos/runtime_verifier.py` and `pithos/runtime_sandbox.py` handle verification artifacts.
- `tests/` contains pytest coverage for the public behavior and orchestration paths.

## Development Commands

Use `uv` for all Python environment and package operations.

```bash
uv sync --dev
uv run ruff check .
uv run ruff format --check .
uv run pytest
uv run python -m compileall pithos tests
uv build
```

Pre-commit is configured for lint, format check, and build:

```bash
uv run pre-commit run --all-files
```

Install hooks locally with:

```bash
uv run pre-commit install
```

## Coding Notes

- Target Python 3.11 and keep Ruff's 100-character line length.
- Prefer standard-library code unless a dependency is already justified in `pyproject.toml`.
- Do not log secrets. Use existing redaction helpers when surfacing errors involving URLs or tokens.
- Keep target repositories read-only. The target repo is evidence, not a workspace to mutate.
- Preserve static sandbox-mode semantics: Docker mode mounts the target read-only; local mode trusts
  an outer disposable environment and runs against a copied workspace.
- For `--computer-use daytona`, assume Superagent already started Daytona Computer Use and enabled
  recordings in the outer sandbox. PITHOS should load the bundled Pi skill that documents direct
  local Toolbox API usage; do not create local wrappers, start Xvfb, XFCE, x11vnc, noVNC, or a
  nested Daytona sandbox.
- Treat `--computer-use daytona` as an enforced runtime-verification contract, not just an
  optional prompt hint. See "Daytona Computer Use Enforcement" below before changing runtime
  verifier routing, preflight, prompts, or verdict handling.
- Preserve the distinction between required auth and optional integrations: GitHub tokens and Firecrawl are optional.
- When changing CLI behavior, update or add focused tests in `tests/test_cli.py`.
- When changing artifact structure, update tests around runner/verifier behavior and keep filenames stable unless the change is intentional.

## Using PITHOS

First check prerequisites:

```bash
pithos doctor
pithos doctor --provider anthropic
```

Run against a local repository:

```bash
pithos run /path/to/repo --model gpt-5.5
```

Run against a GitHub repository or ref:

```bash
pithos run https://github.com/owner/repo.git --ref main --model gpt-5.5
GH_TOKEN=... pithos run https://github.com/owner/private-repo --model gpt-5.5
```

The default provider is `azure-openai-responses`. You can also set provider/model through env:

```bash
export PITHOS_PROVIDER=openai
export PITHOS_MODEL=gpt-5.1
export PITHOS_SANDBOX_MODE=local # optional; docker is the default
export PITHOS_COMPUTER_USE=daytona # optional; requires Superagent-started Daytona Computer Use
pithos run /path/to/repo
```

Provider auth can come from environment variables or Pi config files:

- Azure default: `AZURE_OPENAI_API_KEY` plus `AZURE_OPENAI_BASE_URL` or `AZURE_OPENAI_RESOURCE_NAME`
- OpenAI: `OPENAI_API_KEY`
- Anthropic: `ANTHROPIC_API_KEY`
- Custom Pi providers: pass `--pi-config-dir` pointing at a directory with matching `auth.json` or `models.json`

Useful flags:

- `--no-advisories` skips OSV dependency advisory lookup.
- `--web` allows Firecrawl web search when `FIRECRAWL_API_KEY` is set.
- `--sandbox-mode docker|local` selects static agent isolation. Use `local` only in a disposable
  outer sandbox such as Daytona, ephemeral CI, or a throwaway VM.
- `--execute-app` enables opt-in live verification in a disposable runtime workspace.
- `--computer-use daytona` requires Superagent-started Daytona Computer Use and recordings for live
  Pi agents. PITHOS loads `pithos/skills/daytona-computer-use`, which documents the local Toolbox
  API for display/window inspection, screenshots, mouse movement/button control, keyboard
  input/hotkeys, scrolling, dragging, accessibility-tree inspection, and recordings. PITHOS does not
  require a client-provided Daytona Toolbox URL.
- `--runtime-profile <path>` points at an explicit `.pithos/runtime.yaml` profile.
- `--finding-id <id>` limits verification to one or more findings.
- `--results-dir <dir>` changes artifact output location.
- `--votes` and `--max-findings` tune scan breadth.

## Daytona Computer Use Enforcement

Use `--computer-use daytona` only for live runtime verification inside a Superagent-provided Daytona
outer sandbox where Superagent has already started Computer Use and enabled recordings. PITHOS must
load the bundled `daytona-computer-use` Pi skill and must not create shims, require
`PITHOS_DAYTONA_TOOLBOX_URL`, require a client-provided Toolbox URL, run `/usr/local/bin/daytona`,
kill Daytona processes, start Xvfb, start XFCE, start x11vnc, start noVNC, restart Daytona services,
restart Computer Use, or create a nested Daytona sandbox.

When Daytona computer use is requested, enforce all of the following behavior:

- Require live verification: `--execute-app` must be active for `--computer-use daytona` to matter.
- Require local runtime execution: `--sandbox-mode local` or `environment.sandbox: local` must be used
  so live agents run in the outer Superagent sandbox with access to the local Toolbox API. Treat
  Docker runtime execution as a preflight issue for Daytona computer use, not as a soft warning.
- Strip Daytona and Superagent sandbox-creation credentials from the live-agent environment
  (`DAYTONA_*`, `PITHOS_DAYTONA_*`, and `SUPERAGENT*`). The agent should receive access to the
  existing local API, never credentials that can create more sandboxes.
- Do not add a PITHOS-owned Daytona Computer Use healthcheck. The live agent should capture initial
  Toolbox API evidence (`/computeruse/status`, `/computeruse/display/info`,
  `/computeruse/display/windows`, `/computeruse/a11y/tree`, and `/computeruse/screenshot`) before
  relying on Daytona Computer Use. If the API is unavailable, the agent should emit a blocked verdict
  instead of PITHOS silently falling back to non-UI verification.
- Allow ordinary repo/app setup and reproduction commands, but enforce that desktop, display, VNC,
  X11, window, mouse, keyboard, screenshot, accessibility, Daytona, and Computer Use infrastructure
  operations go through the local Toolbox API only.
- If a Toolbox API call reports `connection is shut down`, the live agent must stop computer-use
  attempts and emit a blocked verdict for Daytona computer-use infrastructure failure. Do not let it
  try to recover by killing `/usr/local/lib/daytona-computer-use`, killing `/usr/local/bin/daytona`,
  killing PID 1, running `/usr/local/bin/daytona`, or restarting Xvfb, x11vnc, noVNC, xfce, Daytona
  services, or Computer Use. Keep this as live-agent skill and prompt guidance; do not reintroduce a
  PITHOS message guard for Daytona command output.
- Route findings that need browser, desktop, terminal UI, OAuth/device flow, or visual interaction
  through the live-agent path when Daytona computer use is requested. Deterministic source-oracle
  plugins may still run for purely static/source-verifiable findings, but they must not be presented as
  evidence that Daytona computer use was exercised.
- The live-agent prompt may allow normal `read`/`bash` investigation, but it must require Toolbox API
  status/display/window/a11y checks and screenshots before UI actions, another screenshot after UI
  actions, and computer-use API evidence before accepting a verdict. Multimodal Pi models such as
  GPT-5.5 can inspect screenshot artifacts directly; otherwise require textual UI evidence such as
  `/computeruse/a11y/tree`, DOM output, terminal logs, or app responses.
- If a Daytona-enabled live-agent verdict does not include transcript or artifact evidence of at least
  one safe `/computeruse/...` API call, treat that verdict as blocked or inconclusive rather than
  confirmed or not-reproduced.

When changing this flow, add or update focused tests in `tests/test_runtime_verifier.py` that prove
Daytona mode reaches the live agent, loads the bundled Pi skill, instructs it to use the direct
Toolbox API, rejects non-local runtime execution, and fails closed when no computer-use evidence is
produced.

Generate a runtime profile template for a target repo:

```bash
pithos runtime init /path/to/repo
pithos runtime init /path/to/repo --dry-run
```

Artifacts are written under `results/<repo>/<timestamp>/` by default. Important outputs include
`THREAT_MODEL.md`, `DEPENDENCY-ADVISORIES.json`, `DEPENDENCY-ADVISORIES.md`,
`VULN-FINDINGS.json`, `TRIAGE.json`, `verify/runtime-summary.json`, and `run-summary.json`.

## Runtime Profiles

Target repositories may provide `.pithos/runtime.yaml` to describe safe runtime verification:

```yaml
stack:
  - node
environment:
  sandbox: docker
  install: pnpm install
  start: pnpm dev --hostname 0.0.0.0
  healthcheck: http://127.0.0.1:3000/
env:
  EXAMPLE_API_KEY: env:EXAMPLE_API_KEY
required_env:
  - EXAMPLE_API_KEY
  - PITHOS_ATTACKER_TOKEN
personas:
  attacker:
    auth_header_env: PITHOS_ATTACKER_TOKEN
mocks:
  stripe: true
verification:
  notes: Use mocked external services only.
```

If no profile exists, PITHOS infers a conservative profile for common Node/Next/Supabase repos and may
report runtime verification as blocked or static-only.

Live verification mirrors Cursor Cloud Agent setup: the profile declares an idempotent install/update
command, optional Dockerfile build metadata, start and healthcheck commands, env variable names,
personas, services, and mocks. Secret values must come from the shell, CI secret store, or Cursor-style
environment secrets; do not commit them. If `--execute-app` is passed and required setup is missing,
PITHOS writes `verify/RUNTIME-SETUP.md` instead of starting the target app.
Live runtime setup defaults to `environment.sandbox: docker`; use `environment.sandbox: local`
only in a disposable outer sandbox, ephemeral CI runner, or explicit local smoke check.
Live verification does not load `.env.local` or other env files; users must explicitly export every
required variable before running PITHOS.
Use `pithos runtime init` to create a starter `.pithos/runtime.yaml`; it inspects `.env.example` for
variable names but intentionally ignores `.env.local` values.
