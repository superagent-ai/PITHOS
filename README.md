# PITHOS

A port of Anthropic's Mythos reference harness for Pi.

PITHOS runs a static security review against a local or GitHub repository:

```text
dependency advisories -> threat model -> static scan -> triage -> source-oracle verification
```

It does not patch code. It does not start the target app.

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
```

## Output

Artifacts are written under `results/<repo>/<timestamp>/`:

- `THREAT_MODEL.md`
- `DEPENDENCY-ADVISORIES.json`
- `DEPENDENCY-ADVISORIES.md`
- `VULN-FINDINGS.json`
- `TRIAGE.json`
- `verify/runtime-summary.json`
- `run-summary.json`

## Notes

- Target repositories are mounted read-only.
- GitHub URL sources use full clones, not shallow clones.
- PITHOS passes `--provider` and `--model` through to Pi.
- Private GitHub tokens are not written into remotes or summaries.
- Dependency advisories are checked by default through OSV for exact versions PITHOS can identify; use `--no-advisories` to skip this stage.
- Firecrawl is installed only for `--web` runs and is optional model web context. Advisory lookup does not depend on Firecrawl.
- Static-only runs report verification as `completed_static_only` when runtime probes are intentionally disabled.
