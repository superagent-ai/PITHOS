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
- `RESEARCH-BRIEF.md`: first-pass map of entry points, trust boundaries, prior art,
  and research targets.
- `RESEARCH-SEEDS.json`: machine-readable architecture edges, invariants, prior art,
  seed hypotheses, research targets, and negative space.
- `INVARIANTS.json`: security invariants selected for deeper static research.
- `EXECUTION-PATHS.json`: bounded source-level paths used to reason about invariant
  breakpoints.
- `INVARIANT-ATTEMPTS.json`: static evidence for supported, falsified, blocked, or
  inconclusive invariant attempts.
- `RESEARCH-HYPOTHESES.json`: exploit-research hypotheses derived from the threat
  model, seeds, findings, and invariant attempts.
- `RESEARCH-ATTEMPTS.json`: static follow-up attempts for those hypotheses.
- `EXPLOIT-PRIMITIVES.json`: concrete attacker capabilities supported by source
  evidence.
- `DAISY-PRIMITIVES.json`: bounded primitive shortlist used for chain construction.
- `CHAIN-CANDIDATES.json`: deterministic primitive-chain candidates.
- `DAISY-CHAINS.json`: selected daisy-chain attack paths.
- `EXPLOIT-CHAINS.json`: final exploit-chain records, including optional structured
  `recommended_verification` harness plans.
- `RESEARCH-FINDINGS.json`: additional chain-derived findings merged into the final
  finding set.
- `VULN-FINDINGS.json`: candidate findings from the static scan stage.
- `VULN-FINDINGS.md`: readable companion report for candidates.
- `TRIAGE.json`: final static triage verdicts.
- `TRIAGE.md`: readable companion report for triage.
- `run-summary.json`: machine-readable run summary.
- `RUN.md`: readable run summary.
- `feedback-summary.json`: per-pass runtime feedback when the opt-in feedback loop runs.

Dependency advisory lookup runs before the Pi static scan. It uses exact versions
from supported manifests and lockfiles, queries OSV, and passes a compact summary
to the scan and triage prompts. Advisory lookup failures are non-fatal and are
recorded in the advisory artifacts and run summary.

`run-summary.json` includes additive `autoresearch.coverage` metadata for covered
and uncovered research targets, architecture edges, negative space, blocked
attempts, execution-path attempts, and structured harness plans. It also includes
a `feedback` block recording whether prior runtime feedback was applied to the run.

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
- `verify/<finding-id>/http-matrix.json`: anonymous and persona-aware HTTP/API
  probe results when a route-shaped finding can be exercised safely.
- `verify/<finding-id>/harness-plan.json`: structured static replay plan copied
  from `recommended_verification` when available.
- `verify/<finding-id>/coverage.json`: runtime replay coverage hints for the
  finding.
- `verify/<finding-id>/replay.sh`: generated local replay helper for structured
  harness plans.
- `verify/<finding-id>/live-agent-transcript.jsonl`: live verification-agent transcript when
  the Pi agent path is used.
- `verify/<finding-id>/agent-command.json`: command/setup log when a profile-declared
  `verification.agent_command` is used.

`verify/runtime-summary.json` includes additive runtime coverage metadata for
findings with runtime evidence and artifact counts.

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
seed: pnpm run seed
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
  coverage:
    record_unverified_surfaces: true
    capture_request_response_artifacts: true
  harness:
    write_replay_artifacts: true
    prefer_persona_matrix: true
  feedback:
    enabled: true
    max_iterations: 2
```

`verification.feedback` is opt-in and bounded. When `--execute-app` is enabled and
a profile turns it on, PITHOS re-runs static research with the prior runtime
verdicts as context for up to `max_iterations` passes (default `1` = no extra
pass), recording each pass in `feedback-summary.json`.

`environment.sandbox` accepts `docker` or `local`. Docker is isolated and remains
the default; local runs setup commands and live verification agents directly in
the current environment, so use it only inside a disposable outer sandbox.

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
