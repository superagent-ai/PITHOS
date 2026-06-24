# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Coverage for the PITHOS eval harness scorer."""

import json

from pithos import eval as pithos_eval
from pithos.eval import EvalCase, ExpectedFinding


def test_match_finding_requires_all_specified_matchers():
    expected = ExpectedFinding(
        id="E1",
        category="authorization bypass",
        files=["app/api/admin/**"],
        title_keywords=["admin"],
    )
    good = {
        "category": "authorization-bypass / tenant",
        "files": ["app/api/admin/route.ts"],
        "title": "Admin route missing auth",
    }
    wrong_files = {
        "category": "authorization bypass",
        "files": ["app/api/health/route.ts"],
        "title": "admin panel",
    }
    assert pithos_eval.match_finding(expected, good) is True
    assert pithos_eval.match_finding(expected, wrong_files) is False


def test_match_finding_basename_only_for_bare_patterns():
    expected = ExpectedFinding(id="E1", files=["handler.py"])
    produced = {"files": ["lambda/image-resizer/handler.py"]}
    assert pithos_eval.match_finding(expected, produced) is True


def test_score_case_computes_recall_and_runtime_accuracy(tmp_path):
    case = EvalCase(
        id="c1",
        path=tmp_path / "case.yaml",
        repo="repo",
        expected_findings=[
            ExpectedFinding(
                id="E1",
                category="authorization bypass",
                files=["app/api/admin/route.ts"],
                expected_runtime="confirmed_runtime",
                require_confirmed=True,
            ),
            ExpectedFinding(id="E2", category="ssrf", title_keywords=["webhook"]),
        ],
    )
    triage = {
        "findings": [
            {
                "id": "F001",
                "category": "authorization bypass",
                "files": ["app/api/admin/route.ts"],
                "title": "admin route",
                "verdict": "confirmed",
            }
        ]
    }
    runtime = {"verdicts": [{"finding_id": "F001", "status": "confirmed_runtime"}]}

    score = pithos_eval.score_case(case, triage, runtime)

    assert score.true_positives == 1
    assert score.false_negatives == 1
    assert score.recall == 0.5
    assert score.runtime_checked == 1
    assert score.runtime_correct == 1


def test_score_case_handles_missing_artifacts(tmp_path):
    case = EvalCase(
        id="c1",
        path=tmp_path / "case.yaml",
        expected_findings=[ExpectedFinding(id="E1", category="authorization bypass")],
    )

    score = pithos_eval.score_case(case, None, None)

    assert score.true_positives == 0
    assert score.false_negatives == 1
    assert any("no TRIAGE.json" in note for note in score.notes)


def test_known_false_positive_lowers_precision(tmp_path):
    case = EvalCase(
        id="c1",
        path=tmp_path / "case.yaml",
        expected_findings=[ExpectedFinding(id="E1", category="authorization bypass")],
        known_false_positives=[ExpectedFinding(id="FP1", category="information disclosure")],
    )
    triage = {
        "findings": [
            {
                "id": "F001",
                "category": "authorization bypass",
                "title": "x",
                "verdict": "confirmed",
            },
            {
                "id": "F002",
                "category": "information disclosure",
                "title": "y",
                "verdict": "confirmed",
            },
        ]
    }

    score = pithos_eval.score_case(case, triage, None)

    assert score.true_positives == 1
    assert score.false_positive_hits == 1
    assert score.precision == 0.5


def test_score_corpus_reads_artifacts_and_writes_report(tmp_path):
    corpus = tmp_path / "corpus" / "case1"
    corpus.mkdir(parents=True)
    (corpus / "case.yaml").write_text(
        "id: case1\n"
        "results: run\n"
        "expected_findings:\n"
        "  - id: E1\n"
        "    category: authorization bypass\n"
        "    files: ['app/api/admin/route.ts']\n",
        encoding="utf-8",
    )
    run_dir = tmp_path / "results" / "run"
    (run_dir / "verify").mkdir(parents=True)
    (run_dir / "TRIAGE.json").write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "id": "F001",
                        "category": "authorization bypass",
                        "files": ["app/api/admin/route.ts"],
                        "title": "admin",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    summary = pithos_eval.score_corpus(tmp_path / "corpus", tmp_path / "results")
    assert summary["recall"] == 1.0
    assert summary["cases"] == 1

    json_path, md_path = pithos_eval.write_eval_report(tmp_path / "out", summary)
    assert json_path.exists()
    assert md_path.exists()
    assert json.loads(json_path.read_text())["recall"] == 1.0
