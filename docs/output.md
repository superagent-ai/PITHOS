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

## Source-Oracle Verification

- `verify/runtime-summary.json`: deterministic source-oracle verification summary.
- `verify/<finding-id>/plan.json`: selected verification plan.
- `verify/<finding-id>/probe.json`: source-oracle probe evidence.
- `verify/<finding-id>/verdict.json`: verification verdict.
- `verify/<finding-id>/VERDICT.md`: readable verdict.

The verifier does not execute the target application in the first production
milestone.

When app execution is disabled, PITHOS reports verification status as
`completed_static_only`. Individual runtime probe verdicts may still be
`blocked`, which means PITHOS intentionally did not execute the target app to
reproduce the finding.
