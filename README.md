# PITHOS

A port of Anthropic's Mythos reference harness for Pi.

```text
dependency advisories -> threat model -> static scan -> triage -> verification
```

## Install

```bash
uv tool install git+ssh://git@github.com/superagent-ai/PITHOS.git
```

## Configure

```bash
# default provider is azure-openai-responses
export AZURE_OPENAI_API_KEY=...
export AZURE_OPENAI_BASE_URL=https://<resource>.openai.azure.com
```

Optional:

```bash
export GH_TOKEN=...              # private HTTPS GitHub repos
export FIRECRAWL_API_KEY=...     # optional web search
export PITHOS_PROVIDER=openai    # any Pi provider
export PITHOS_MODEL=gpt-5.1
export PITHOS_SANDBOX_MODE=docker # docker (default) or local
export PITHOS_COMPUTER_USE=none   # none (default) or daytona
```

## Run

```bash
pithos doctor
pithos doctor --provider openai
pithos run /path/to/repo --model gpt-5.5
pithos run git@github.com:owner/repo.git --model gpt-5.5
pithos run /path/to/repo --provider anthropic --model claude-sonnet-4-5
pithos run /path/to/repo --provider openai --model gpt-5.1
pithos run /path/to/repo --provider amazon-bedrock --model us.anthropic.claude-sonnet-4-20250514-v1:0
pithos run /path/to/repo --provider custom-proxy --model my-model --pi-config-dir ~/.pi/agent
GH_TOKEN=... pithos run https://github.com/owner/private-repo --model gpt-5.5
pithos run /path/to/repo --model gpt-5.5 --no-advisories
FIRECRAWL_API_KEY=... pithos run git@github.com:owner/repo.git --model gpt-5.5 --web
pithos run /path/to/repo --model gpt-5.5 --sandbox-mode local
```

Static scan agents use `--sandbox-mode docker` by default. Use `--sandbox-mode
local` only inside a disposable outer environment such as Daytona, an ephemeral
CI worker, or a throwaway VM; local mode runs `pi` directly and does not provide
PITHOS-managed process isolation.

## Live Verification

Live verification is opt-in. PITHOS first needs a runtime profile that describes
how to install/start the target app and which env vars, personas, services, and
mocks are safe to use. Local live verification defaults to `environment.sandbox:
docker`, so install/start/healthcheck and profile-declared verifier commands run
inside a Docker container, not on the host checkout.

Generate a starter profile:

```bash
pithos runtime init /path/to/repo
pithos runtime init /path/to/repo --dry-run
```

The initializer inspects package scripts, lockfiles, `.cursor/environment.json`,
`.env.example`, Supabase migrations, Dockerfile hints, and common integrations.
It writes variable names only. It intentionally ignores `.env.local`.

Review `.pithos/runtime.yaml`, then export every required variable explicitly:

```bash
export NEXT_PUBLIC_SUPABASE_URL=...
export NEXT_PUBLIC_SUPABASE_ANON_KEY=...
export SUPABASE_SERVICE_ROLE_KEY=...
export PITHOS_ATTACKER_TOKEN=...
export PITHOS_VICTIM_TOKEN=...
```

Run with live verification enabled:

```bash
pithos run /path/to/repo \
  --provider google \
  --model gemini-2.5-pro \
  --execute-app \
  --runtime-profile /path/to/repo/.pithos/runtime.yaml
```

When Superagent has already started Daytona Computer Use and enabled recordings for
the outer sandbox, PITHOS can require the live Pi verification agent to use the
local Daytona Toolbox Computer Use API through a bundled Pi skill:

```bash
pithos run /path/to/repo \
  --execute-app \
  --sandbox-mode local \
  --computer-use daytona
```

PITHOS loads `pithos/skills/daytona-computer-use` for the live Pi agent. The
skill documents `http://127.0.0.1:2280/computeruse/...` endpoints for status,
display/window inspection, screenshots, mouse/keyboard control, accessibility,
and recordings. PITHOS does not start Daytona, Xvfb, XFCE, x11vnc, or noVNC,
and it does not create wrappers, run `/usr/local/bin/daytona`, kill Daytona
processes, or restart desktop/computer-use services. It hard-blocks live-agent
bash attempts to kill Daytona processes, run Daytona binaries, use raw VNC/X11
tools, call stop/start/restart Computer Use endpoints, or continue after the
Toolbox API reports `connection is shut down`. Normal repo/app commands are
still allowed, but desktop evidence must come from the Toolbox API. Multimodal
Pi models such as GPT-5.5 can inspect saved screenshot artifacts directly;
agents should fall back to textual UI evidence such as `/computeruse/a11y/tree`,
DOM output, terminal logs, and app responses when image inspection is
unavailable or ambiguous.

If setup is incomplete, PITHOS writes `verify/RUNTIME-SETUP.md` with the missing
env vars, personas, mocks, or profile fields. Live verification does not load
`.env.local` or other env files; secrets must come from the process environment
or your secret manager.

## Output

Artifacts are written under `results/<repo>/<timestamp>/`:

- `THREAT_MODEL.md`
- `DEPENDENCY-ADVISORIES.json`
- `DEPENDENCY-ADVISORIES.md`
- `VULN-FINDINGS.json`
- `TRIAGE.json`
- `verify/environment-summary.json`
- `verify/RUNTIME-SETUP.md` when live setup is incomplete
- `verify/runtime-summary.json`
- `run-summary.json`

Each `VULN-FINDINGS.json` finding includes a `github_advisory` object shaped as
a GitHub repository security advisory draft, with `summary`, `description`,
`severity`, `cwe_ids`, `vulnerabilities`, and optional CVE/CVSS/credit fields.

## Notes

- Target repositories are mounted read-only in Docker mode. Local sandbox mode
  uses a disposable copied workspace and relies on outer isolation.
- GitHub URL sources use full clones, not shallow clones.
- PITHOS passes `--provider` and `--model` through to Pi.
- Private GitHub tokens are not written into remotes or summaries.
- Dependency advisories are checked by default through OSV for exact versions PITHOS can identify; use `--no-advisories` to skip this stage.
- Firecrawl is installed only for `--web` runs and is optional model web context. Advisory lookup does not depend on Firecrawl.
- Static-only runs report verification as `completed_static_only` when runtime probes are intentionally disabled.
- Live verification runs target code only in a disposable copied workspace, never in the original checkout.

