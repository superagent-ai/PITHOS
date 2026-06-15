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
live-agent environment so the agent can use only the existing local API. PITHOS
also hard-blocks live-agent bash attempts to kill Daytona processes, run Daytona
binaries, use raw VNC/X11 tools, call Computer Use stop/start/restart endpoints,
or continue after the Toolbox API reports `connection is shut down`; those runs
are marked blocked because the Daytona computer-use infrastructure is
unavailable.
