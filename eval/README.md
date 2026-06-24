# PITHOS Eval Harness

The eval harness measures PITHOS finding quality against a labeled corpus so
prompt, oracle, and orchestration changes can be judged on recall/precision
instead of vibes.

## Corpus Layout

```text
eval/corpus/<case>/case.yaml
```

Each `case.yaml` labels the findings PITHOS should produce for one target repo.
See [corpus/example/case.yaml](corpus/example/case.yaml) for the full schema.

Key fields:

- `repo`: local path or GitHub URL for the target.
- `results`: optional explicit run directory; otherwise the latest
  `results/<repo>/<timestamp>/` is scored.
- `expected_findings`: matchers (`category`, `files` globs, `title_keywords`,
  `severity`), optional `require_confirmed`, and optional `expected_runtime`.
- `known_false_positives`: findings the run should not confirm.

## Scoring

Score artifacts produced by an earlier `pithos run` (provider-free):

```bash
pithos eval eval/corpus
```

Run static scans first, then score:

```bash
pithos eval eval/corpus --run --provider openai --model gpt-5.5
```

The harness writes `EVAL-SUMMARY.json` and `EVAL-SUMMARY.md` to `--output`
(default `--results-dir`).

## Metrics

- `recall`: matched expected findings over total expected. Exact.
- `precision_proxy`: true positives over true positives plus confirmed known
  false positives. This is a proxy because PITHOS findings are open-world and
  the corpus does not label every produced finding.
- `f1_proxy`: harmonic mean of the two.
- `runtime_accuracy`: share of `expected_runtime` labels matched by the live
  verification verdict.

Runtime accuracy is only populated when the scored run directory contains
`verify/runtime-summary.json` (produced by `pithos run --execute-app`).
