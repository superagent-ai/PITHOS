# Output

Each `pithos run` writes artifacts under:

```text
results/<repo>/<timestamp>/
```

## Static Review

- `DEPENDENCY-ADVISORIES.json`: deterministic dependency advisory report for exact
  dependency versions PITHOS could identify.
- `DEPENDENCY-ADVISORIES.md`: readable companion report for dependency advisories,
  skipped entries, and advisory lookup errors.
- `THREAT_MODEL.md`: static threat model inferred from source and configuration.
- `VULN-FINDINGS.json`: candidate findings from the static scan stage.
- `VULN-FINDINGS.md`: readable companion report for candidates.
- `TRIAGE.json`: final static triage verdicts.
- `TRIAGE.md`: readable companion report for triage.
- `run-summary.json`: machine-readable run summary.

Dependency advisory lookup runs before the Pi static scan. It uses exact versions
from supported manifests and lockfiles, queries OSV, and passes a compact summary
to the scan and triage prompts. Advisory lookup failures are non-fatal and are
recorded in the advisory artifacts and run summary.

## Runtime Verification

- `verify/environment-summary.json`: runtime profile and environment preflight summary.
- `verify/RUNTIME-SETUP.md`: setup guide written when live verification is requested but
  required profile, env vars, personas, mocks, or agent configuration are missing.
- `verify/runtime-summary.json`: deterministic source-oracle and live verification summary.
- `verify/runtime-profile.json`: loaded or inferred runtime profile, with secret values omitted.
- `verify/input-findings.json`: merged findings passed to verification.
- `verify/<finding-id>/plan.json`: selected verification plan.
- `verify/<finding-id>/probe.json`: source-oracle or live-agent probe description.
- `verify/<finding-id>/verdict.json`: verification verdict.
- `verify/<finding-id>/VERDICT.md`: readable verdict.
- `verify/<finding-id>/live-agent-transcript.jsonl`: live verification-agent transcript when
  the Pi agent path is used.
- `verify/<finding-id>/agent-command.json`: command/setup log when a profile-declared
  `verification.agent_command` is used.
- `verify/<finding-id>/computer-session.json`: Daytona sandbox/computer-use session metadata
  when `--computer-use daytona` is used.
- `verify/<finding-id>/computer-events.jsonl`: Daytona computer-use lifecycle events.
- `verify/<finding-id>/recording.json`: Daytona recording metadata when recording is enabled.
- `verify/<finding-id>/recording.mp4`: downloaded Daytona screen recording when available.

By default, PITHOS does not execute the target application. Source-oracle and SQL
checks can still confirm or disprove findings using deterministic inspection.

When app execution is disabled, PITHOS reports verification status as
`completed_static_only`. Individual runtime probe verdicts may still be
`blocked`, which means PITHOS intentionally did not execute the target app to
reproduce the finding.

Live verification is opt-in with `--execute-app`. PITHOS then expects an explicit
`.pithos/runtime.yaml` profile unless `--allow-inferred-runtime` is passed. The
profile can declare Cursor Cloud Agent-style setup:

```yaml
environment:
  sandbox: docker
  install: pnpm install
  start: pnpm dev --hostname 0.0.0.0
  healthcheck: http://127.0.0.1:3000/
  build:
    dockerfile: Dockerfile
    context: ..
required_env:
  - PITHOS_ATTACKER_TOKEN
  - PITHOS_VICTIM_TOKEN
personas:
  attacker:
    auth_header_env: PITHOS_ATTACKER_TOKEN
  victim:
    auth_header_env: PITHOS_VICTIM_TOKEN
mocks:
  stripe: true
verification:
  execute_app: true
```

`--sandbox-mode` accepts `docker` or `local`. Docker is isolated and remains the
default; local runs setup commands and live verification agents directly in the
current environment, so use it only inside a disposable outer sandbox.
`--computer-use daytona` keeps static review source-only, then uses a hosted
Daytona sandbox for live verification when `--execute-app` is set. Profiles may
also set `environment.sandbox: daytona` for checked-in runtime configuration.
Passing `--computer-use daytona` overrides the profile sandbox backend for that
run. It also permits the inferred runtime profile path without requiring
`--allow-inferred-runtime`; pass `--runtime-profile` when the inferred setup is
not specific enough.

Daytona requires `DAYTONA_API_KEY` and can enable computer-use recording:

```yaml
environment:
  sandbox: daytona
  daytona:
    snapshot: daytonaio/sandbox:0.6.0
    record: true
verification:
  computer:
    enabled: true
```

Secret values should come from the shell, CI secret store, or Cursor-style
environment secrets. The profile should name variables, not contain secret
values.

Live verification does not load `.env.local` or other env files. Every runtime
secret or persona token must be explicitly present in the process environment
and listed through `required_env`, `env`, `personas`, `services`, or `mocks`.

Users can generate a starter profile with:

```bash
pithos runtime init /path/to/repo
```

The initializer inspects package scripts, lockfiles, `.cursor/environment.json`,
`.env.example`, Supabase migrations, Dockerfiles, and common integrations. It
writes variable names only and intentionally ignores `.env.local`. Use
`--dry-run` to preview or `--force` to overwrite an existing profile.
