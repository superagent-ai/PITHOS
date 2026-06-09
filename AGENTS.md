# AGENTS.md

This guide is for coding agents working in this repository. Keep changes small, preserve
PITHOS' security posture, and run the local checks before handing work back.

## What PITHOS Does

PITHOS is a Python/uv port of Anthropic's Mythos reference harness for Pi. It runs a
static security scan through the `pi` coding agent, triages candidate findings, and then
performs source-oracle verification. The intended flow is:

```text
dependency advisories -> threat model -> static scan -> triage -> source-oracle verification
```

The CLI entry point is `pithos = "pithos.cli:main"`.

## Repository Map

- `pithos/cli.py` defines the public CLI, auth checks, provider selection, and run/doctor commands.
- `pithos/repo_runner.py` orchestrates static scans, agent votes, triage, and artifact writing.
- `pithos/agent.py` wraps `pi --mode json` inside the sandbox and persists transcripts.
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
- `--results-dir <dir>` changes artifact output location.
- `--max-turns`, `--votes`, and `--max-findings` tune scan breadth.

Artifacts are written under `results/<repo>/<timestamp>/` by default. Important outputs include
`THREAT_MODEL.md`, `DEPENDENCY-ADVISORIES.json`, `DEPENDENCY-ADVISORIES.md`,
`VULN-FINDINGS.json`, `TRIAGE.json`, `verify/runtime-summary.json`, and `run-summary.json`.

## Runtime Profiles

Target repositories may provide `.pithos/runtime.yaml` to describe safe runtime verification:

```yaml
stack:
  - node
build: pnpm install && pnpm build
start: pnpm dev --hostname 0.0.0.0
healthcheck: http://127.0.0.1:3000/
env:
  EXAMPLE_API_KEY: placeholder
env_files:
  - .env.example
mocks:
  stripe: true
verification:
  notes: Use mocked external services only.
```

If no profile exists, PITHOS infers a conservative profile for common Node/Next/Supabase repos and may
report runtime verification as blocked or static-only.
