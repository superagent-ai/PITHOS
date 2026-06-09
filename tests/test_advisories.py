# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Unit coverage for deterministic dependency advisory lookup."""

from pithos import advisories


def test_discover_dependencies_parses_exact_versions_and_skips_ranges(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package.json").write_text(
        """\
{
  "dependencies": {
    "exact-js": "1.2.3",
    "range-js": "^4.5.6"
  }
}
""",
        encoding="utf-8",
    )
    (repo / "requirements.txt").write_text(
        "exact-py==2.0.1\nrange-py>=3.0\n",
        encoding="utf-8",
    )
    (repo / "go.mod").write_text(
        """\
module example.com/app

require (
  golang.org/x/net v0.20.0
)
""",
        encoding="utf-8",
    )
    (repo / "Cargo.lock").write_text(
        """\
[[package]]
name = "exact-rs"
version = "0.1.0"
""",
        encoding="utf-8",
    )

    deps, skipped, errors = advisories.discover_dependencies(repo)

    assert errors == []
    assert {f"{d.ecosystem}:{d.name}@{d.version}" for d in deps} == {
        "Go:golang.org/x/net@v0.20.0",
        "PyPI:exact-py@2.0.1",
        "crates.io:exact-rs@0.1.0",
        "npm:exact-js@1.2.3",
    }
    assert {s.name for s in skipped} == {"range-js", "range-py"}


def test_query_osv_normalizes_advisories(monkeypatch):
    dep = advisories.Dependency("npm", "demo", "1.0.0", "package-lock.json", "package-lock")

    def fake_query(batch, *, timeout_s):
        assert batch == [dep]
        return {
            "results": [
                {
                    "vulns": [
                        {
                            "id": "GHSA-demo",
                            "aliases": ["CVE-2026-0001"],
                            "summary": "Demo issue",
                            "database_specific": {"severity": "HIGH"},
                            "references": [{"url": "https://example.test/advisory"}],
                            "affected": [
                                {
                                    "package": {"ecosystem": "npm", "name": "demo"},
                                    "ranges": [
                                        {"events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}
                                    ],
                                }
                            ],
                        }
                    ]
                }
            ]
        }

    monkeypatch.setattr(advisories, "_query_osv_batch", fake_query)

    result = advisories.query_osv([dep])

    assert result[0].advisory_id == "GHSA-demo"
    assert result[0].aliases == ["CVE-2026-0001"]
    assert result[0].severity == "high"
    assert result[0].fixed_versions == ["1.0.1"]
    assert result[0].reachability == "unknown"


def test_collect_dependency_advisories_records_nonfatal_lookup_errors(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package.json").write_text('{"dependencies":{"demo":"1.0.0"}}\n', encoding="utf-8")

    def boom(*args, **kwargs):
        raise RuntimeError("network down")

    monkeypatch.setattr(advisories, "query_osv", boom)

    report = advisories.collect_dependency_advisories(repo)

    assert report.status == "completed_with_errors"
    assert len(report.dependencies) == 1
    assert report.advisories == []
    assert "network down" in report.errors[0]


def test_advisory_prompt_summary_is_compact_json():
    report = advisories.AdvisoryReport(
        status="completed",
        dependencies=[],
        advisories=[],
        skipped=[],
        errors=[],
        elapsed_s=0.0,
    )

    summary = advisories.advisory_prompt_summary(report)

    assert '"status": "completed"' in summary
    assert "repo-specific reachability" in summary
