# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Evaluation harness for measuring PITHOS finding quality.

The scorer compares PITHOS run artifacts (``TRIAGE.json`` and
``verify/runtime-summary.json``) against a labeled corpus so prompt, oracle, and
orchestration changes can be judged on precision/recall instead of vibes.

The scorer is deterministic and provider-free: it reads already-produced
artifacts. The CLI may optionally run the pipeline first and then score.

Precision here is a documented proxy: PITHOS findings are open-world, so we do
not label every produced finding. Recall is exact against the expected set;
precision is penalized only by ``known_false_positives`` the run confirmed.
"""

from __future__ import annotations

import fnmatch
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

CASE_FILE = "case.yaml"
CONFIRMED_VERDICTS = {"confirmed", "confirmed_runtime"}


class EvalError(ValueError):
    """Raised when a corpus or case definition is invalid."""


@dataclass(frozen=True)
class ExpectedFinding:
    id: str
    category: str = ""
    files: list[str] = field(default_factory=list)
    title_keywords: list[str] = field(default_factory=list)
    severity: str = ""
    expected_runtime: str = ""
    require_confirmed: bool = False


@dataclass(frozen=True)
class EvalCase:
    id: str
    path: Path
    repo: str = ""
    ref: str | None = None
    results: str = ""
    expected_findings: list[ExpectedFinding] = field(default_factory=list)
    known_false_positives: list[ExpectedFinding] = field(default_factory=list)


@dataclass(frozen=True)
class FindingMatch:
    expected_id: str
    produced_id: str | None
    matched: bool
    runtime_status: str | None = None
    runtime_ok: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "expected_id": self.expected_id,
            "produced_id": self.produced_id,
            "matched": self.matched,
            "runtime_status": self.runtime_status,
            "runtime_ok": self.runtime_ok,
        }


@dataclass(frozen=True)
class CaseScore:
    case_id: str
    expected_total: int
    true_positives: int
    false_negatives: int
    false_positive_hits: int
    runtime_checked: int
    runtime_correct: int
    matches: list[FindingMatch] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def recall(self) -> float:
        return self.true_positives / self.expected_total if self.expected_total else 0.0

    @property
    def precision(self) -> float:
        denom = self.true_positives + self.false_positive_hits
        return self.true_positives / denom if denom else 1.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return (2 * p * r / (p + r)) if (p + r) else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "expected_total": self.expected_total,
            "true_positives": self.true_positives,
            "false_negatives": self.false_negatives,
            "false_positive_hits": self.false_positive_hits,
            "recall": round(self.recall, 4),
            "precision_proxy": round(self.precision, 4),
            "f1_proxy": round(self.f1, 4),
            "runtime_checked": self.runtime_checked,
            "runtime_correct": self.runtime_correct,
            "runtime_accuracy": (
                round(self.runtime_correct / self.runtime_checked, 4)
                if self.runtime_checked
                else None
            ),
            "matches": [m.to_dict() for m in self.matches],
            "notes": list(self.notes),
        }


def load_corpus(corpus_dir: str | Path) -> list[EvalCase]:
    root = Path(corpus_dir).expanduser().resolve()
    if not root.is_dir():
        raise EvalError(f"corpus directory not found: {root}")
    cases = [_load_case(case_file) for case_file in sorted(root.glob(f"*/{CASE_FILE}"))]
    if not cases:
        raise EvalError(f"no {CASE_FILE} cases found under {root}")
    return cases


def _load_case(case_file: Path) -> EvalCase:
    try:
        data = yaml.safe_load(case_file.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as e:
        raise EvalError(f"invalid case yaml: {case_file}: {e}") from e
    if not isinstance(data, dict):
        raise EvalError(f"case must be a mapping: {case_file}")
    return EvalCase(
        id=str(data.get("id") or case_file.parent.name),
        path=case_file,
        repo=str(data.get("repo") or ""),
        ref=_optional_str(data.get("ref")),
        results=str(data.get("results") or ""),
        expected_findings=_load_expected(data.get("expected_findings")),
        known_false_positives=_load_expected(data.get("known_false_positives")),
    )


def _load_expected(items: Any) -> list[ExpectedFinding]:
    out: list[ExpectedFinding] = []
    if not isinstance(items, list):
        return out
    for raw in items:
        if not isinstance(raw, dict):
            continue
        out.append(
            ExpectedFinding(
                id=str(raw.get("id") or f"E{len(out) + 1:03d}"),
                category=str(raw.get("category") or ""),
                files=[str(f) for f in raw.get("files") or []],
                title_keywords=[str(k).lower() for k in raw.get("title_keywords") or []],
                severity=str(raw.get("severity") or "").lower(),
                expected_runtime=str(raw.get("expected_runtime") or ""),
                require_confirmed=bool(raw.get("require_confirmed", False)),
            )
        )
    return out


def match_finding(expected: ExpectedFinding, produced: dict[str, Any]) -> bool:
    """Return True only when every specified matcher on ``expected`` holds."""
    checks: list[bool] = []
    if expected.category:
        checks.append(_category_overlap(expected.category, str(produced.get("category") or "")))
    if expected.files:
        checks.append(_files_overlap(expected.files, produced.get("files") or []))
    if expected.title_keywords:
        text = " ".join(
            [str(produced.get("title") or ""), str(produced.get("summary") or "")]
        ).lower()
        checks.append(all(kw in text for kw in expected.title_keywords))
    if expected.severity:
        checks.append(str(produced.get("severity") or "").lower() == expected.severity)
    return bool(checks) and all(checks)


def score_case(
    case: EvalCase,
    triage: dict[str, Any] | None,
    runtime_summary: dict[str, Any] | None,
) -> CaseScore:
    notes: list[str] = []
    produced = _produced_findings(triage)
    if triage is None:
        notes.append("no TRIAGE.json artifact found; counting all expected as missed")
    runtime_by_id = _runtime_status_by_id(runtime_summary)

    matches: list[FindingMatch] = []
    tp = 0
    runtime_checked = 0
    runtime_correct = 0
    used_ids: set[str] = set()
    for expected in case.expected_findings:
        hit = _best_match(expected, produced, used_ids)
        matched = hit is not None
        if matched and expected.require_confirmed:
            matched = str(hit.get("verdict") or "").lower() in CONFIRMED_VERDICTS
        runtime_status: str | None = None
        runtime_ok: bool | None = None
        if matched and expected.expected_runtime:
            runtime_checked += 1
            runtime_status = runtime_by_id.get(str(hit.get("id")))
            runtime_ok = runtime_status == expected.expected_runtime
            if runtime_ok:
                runtime_correct += 1
        if matched and hit is not None:
            tp += 1
            used_ids.add(str(hit.get("id")))
        matches.append(
            FindingMatch(
                expected_id=expected.id,
                produced_id=str(hit.get("id")) if hit else None,
                matched=matched,
                runtime_status=runtime_status,
                runtime_ok=runtime_ok,
            )
        )

    fp_hits = 0
    for fp in case.known_false_positives:
        hit = _best_match(fp, produced, set())
        if hit is not None and str(hit.get("verdict") or "").lower() in CONFIRMED_VERDICTS:
            fp_hits += 1

    return CaseScore(
        case_id=case.id,
        expected_total=len(case.expected_findings),
        true_positives=tp,
        false_negatives=len(case.expected_findings) - tp,
        false_positive_hits=fp_hits,
        runtime_checked=runtime_checked,
        runtime_correct=runtime_correct,
        matches=matches,
        notes=notes,
    )


def aggregate(scores: list[CaseScore]) -> dict[str, Any]:
    tp = sum(s.true_positives for s in scores)
    fn = sum(s.false_negatives for s in scores)
    fp = sum(s.false_positive_hits for s in scores)
    expected = sum(s.expected_total for s in scores)
    runtime_checked = sum(s.runtime_checked for s in scores)
    runtime_correct = sum(s.runtime_correct for s in scores)
    recall = tp / expected if expected else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return {
        "cases": len(scores),
        "expected_total": expected,
        "true_positives": tp,
        "false_negatives": fn,
        "false_positive_hits": fp,
        "recall": round(recall, 4),
        "precision_proxy": round(precision, 4),
        "f1_proxy": round(f1, 4),
        "runtime_checked": runtime_checked,
        "runtime_correct": runtime_correct,
        "runtime_accuracy": (
            round(runtime_correct / runtime_checked, 4) if runtime_checked else None
        ),
        "per_case": [s.to_dict() for s in scores],
    }


def score_corpus(corpus_dir: str | Path, results_dir: str | Path) -> dict[str, Any]:
    cases = load_corpus(corpus_dir)
    results_root = Path(results_dir).expanduser().resolve()
    scores: list[CaseScore] = []
    for case in cases:
        run_dir = find_case_results(results_root, case)
        triage = _read_json(run_dir / "TRIAGE.json") if run_dir else None
        runtime = _read_json(run_dir / "verify" / "runtime-summary.json") if run_dir else None
        scores.append(score_case(case, triage, runtime))
    return aggregate(scores)


def find_case_results(results_dir: Path, case: EvalCase) -> Path | None:
    if case.results:
        candidate = Path(case.results)
        if not candidate.is_absolute():
            candidate = results_dir / candidate
        return candidate if candidate.exists() else None
    if not case.repo:
        return None
    base = results_dir / _safe_repo_name(Path(case.repo))
    if not base.is_dir():
        return None
    runs = sorted(d for d in base.iterdir() if d.is_dir())
    return runs[-1] if runs else None


def write_eval_report(out_dir: str | Path, summary: dict[str, Any]) -> tuple[Path, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    json_path = out / "EVAL-SUMMARY.json"
    md_path = out / "EVAL-SUMMARY.md"
    json_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(_render_markdown(summary), encoding="utf-8")
    return json_path, md_path


def _produced_findings(triage: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not isinstance(triage, dict):
        return []
    findings = triage.get("findings")
    return [f for f in findings if isinstance(f, dict)] if isinstance(findings, list) else []


def _runtime_status_by_id(runtime_summary: dict[str, Any] | None) -> dict[str, str]:
    if not isinstance(runtime_summary, dict):
        return {}
    out: dict[str, str] = {}
    for verdict in runtime_summary.get("verdicts") or []:
        if isinstance(verdict, dict) and verdict.get("finding_id"):
            out[str(verdict["finding_id"])] = str(verdict.get("status") or "")
    return out


def _best_match(
    expected: ExpectedFinding,
    produced: list[dict[str, Any]],
    used_ids: set[str],
) -> dict[str, Any] | None:
    for finding in produced:
        if str(finding.get("id")) in used_ids:
            continue
        if match_finding(expected, finding):
            return finding
    return None


def _category_overlap(expected: str, produced: str) -> bool:
    expected_tokens = _tokens(expected)
    produced_tokens = _tokens(produced)
    return bool(expected_tokens) and not expected_tokens.isdisjoint(produced_tokens)


def _files_overlap(globs: list[str], produced_files: Any) -> bool:
    files = [str(f) for f in produced_files] if isinstance(produced_files, list) else []
    for pattern in globs:
        has_separator = "/" in pattern
        for produced in files:
            if fnmatch.fnmatch(produced, pattern):
                return True
            if not has_separator and fnmatch.fnmatch(Path(produced).name, pattern):
                return True
    return False


def _tokens(text: str) -> set[str]:
    return {token for token in re.split(r"[^a-z0-9]+", text.lower()) if len(token) >= 3}


def _render_markdown(summary: dict[str, Any]) -> str:
    lines = [
        "# PITHOS Eval Summary",
        "",
        f"- Cases: {summary['cases']}",
        f"- Expected findings: {summary['expected_total']}",
        f"- True positives: {summary['true_positives']}",
        f"- False negatives: {summary['false_negatives']}",
        f"- Confirmed known false positives: {summary['false_positive_hits']}",
        f"- Recall: {summary['recall']}",
        f"- Precision (proxy): {summary['precision_proxy']}",
        f"- F1 (proxy): {summary['f1_proxy']}",
        f"- Runtime accuracy: {summary['runtime_accuracy']}",
        "",
        "## Per Case",
        "",
    ]
    for case in summary.get("per_case", []):
        lines.append(
            f"- `{case['case_id']}`: recall {case['recall']}, "
            f"precision {case['precision_proxy']}, "
            f"tp {case['true_positives']}/{case['expected_total']}"
        )
        for note in case.get("notes", []):
            lines.append(f"  - note: {note}")
    return "\n".join(lines) + "\n"


def _read_json(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _optional_str(value: Any) -> str | None:
    return None if value is None else str(value)


def _safe_repo_name(path: Path) -> str:
    name = path.name or "repo"
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", name).strip("-") or "repo"
