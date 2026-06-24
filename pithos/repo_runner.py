# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Autonomous static repo review runner.

This is the non-interactive run mode:

    pithos run /path/to/repo --model gpt-5.5

It deliberately does not patch and does not require a target wrapper. The
target repository is mounted read-only into a generic pi agent image at
``/repo``. The agent may inspect source, but the prompts forbid building,
running tests, starting services, or otherwise executing target code.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .agent import parse_xml_tag
from .advisories import (
    AdvisoryReport,
    advisory_markdown,
    advisory_prompt_summary,
    collect_dependency_advisories,
)
from .events import NULL_EVENT_SINK, EventSinkLike, artifact_data
from .exec_backend import REPO_MOUNT, ExecutionBackend, create_execution_backend

WORKDIR = "/work"
DEFAULT_REPO_VOTES = 3
RESEARCH_CONTEXT_CHAR_LIMIT = 12000
RESEARCH_PROMPT_JSON_CHAR_LIMIT = 12000
RESEARCH_PROMPT_LIST_LIMIT = 12
RESEARCH_PROMPT_STRING_LIMIT = 1200
MAX_DAISY_CHAIN_PRIMITIVES = 16
MAX_DAISY_CHAIN_CANDIDATES = 8
MAX_DAISY_CHAINS = 5
MAX_DAISY_CHAIN_STEPS = 4
MAX_INVARIANTS = 12
MAX_EXECUTION_PATHS = 12
MAX_EXECUTION_PATH_DEPTH = 7
DEFAULT_FINDING_BREADTH_TARGET = 8

_CONFIDENCE_SCORE = {"high": 3, "medium": 2, "low": 1}
_RESOURCE_EXHAUSTION_MARKERS = (
    "No space left on device",
    "[Errno 28]",
)
_CHAIN_TOKEN_STOPWORDS = {
    "about",
    "action",
    "attacker",
    "capability",
    "capabilities",
    "concrete",
    "control",
    "data",
    "evidence",
    "field",
    "file",
    "from",
    "function",
    "gained",
    "issue",
    "request",
    "route",
    "source",
    "supported",
    "that",
    "this",
    "through",
    "user",
    "users",
    "with",
}

_RESEARCH_JSON_TAGS = {
    "research_hypotheses_json",
    "research_attempts_json",
    "invariants_json",
    "execution_paths_json",
    "invariant_attempts_json",
    "exploit_primitives_json",
    "chain_candidates_json",
    "daisy_chains_json",
    "exploit_chains_json",
    "research_findings_json",
}

_RESEARCH_SEEDS_REQUIRED_LISTS = (
    "architecture_edges",
    "trust_boundaries",
    "security_invariants",
    "prior_art",
    "seed_hypotheses",
    "research_targets",
    "negative_space",
)


@dataclass(frozen=True)
class RepoRunResult:
    repo_path: Path
    out_dir: Path
    status: str
    threat_model: str
    findings: list[dict[str, Any]]
    findings_markdown: str
    triage: dict[str, Any]
    triage_markdown: str
    advisory_report: AdvisoryReport
    errors: list[str]
    elapsed_s: float


_MISSING = object()

_VALID_SEVERITIES = {"critical", "high", "medium", "low"}

_GITHUB_ADVISORY_SCHEMA = """\
### GitHub Advisory Draft Schema

For each finding, include a `github_advisory` object shaped like a GitHub repository security
advisory draft:

```json
{
  "summary": "short advisory title",
  "description": "Markdown advisory body with Impact, Evidence, Attack Scenario, Remediation, and Assumptions sections",
  "severity": "critical|high|medium|low",
  "cvss_vector_string": null,
  "cve_id": null,
  "cwe_ids": ["CWE-..."],
  "vulnerabilities": [
    {
      "package": {"ecosystem": "npm|pip|go|maven|rubygems|rust|composer|nuget|pub|swift|erlang|actions|other", "name": "package-or-repo-name"},
      "vulnerable_version_range": null,
      "patched_versions": null,
      "vulnerable_functions": ["optional function or route names"]
    }
  ],
  "credits": []
}
```

Use `cve_id: null` unless a CVE is already known. Use `cvss_vector_string: null` unless you can
state a complete CVSS vector. For application/source findings without known affected versions, keep
version fields null and use the repository package name with the closest ecosystem.
"""


def _safe_repo_name(path: Path) -> str:
    name = path.name or "repo"
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", name).strip("-") or "repo"


def allocate_repo_run_dir(results_dir: Path, repo_path: Path) -> Path:
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return results_dir / _safe_repo_name(repo_path.resolve()) / timestamp


def _git_metadata(repo: Path) -> dict[str, Any]:
    def run(*args: str) -> str | None:
        try:
            r = subprocess.run(
                ["git", "-C", str(repo), *args],
                capture_output=True,
                text=True,
                timeout=10,
            )
        except Exception:
            return None
        if r.returncode != 0:
            return None
        return r.stdout.strip()

    return {
        "is_git_repo": run("rev-parse", "--is-inside-work-tree") == "true",
        "head": run("rev-parse", "HEAD"),
        "branch": run("rev-parse", "--abbrev-ref", "HEAD"),
        "dirty": bool(run("status", "--porcelain")),
        "remote": run("remote", "get-url", "origin"),
    }


def _detect_stack(repo: Path) -> dict[str, Any]:
    files = {p.name for p in repo.iterdir()} if repo.exists() else set()
    dirs = {p.name for p in repo.iterdir() if p.is_dir()} if repo.exists() else set()
    indicators: list[str] = []
    if "package.json" in files:
        indicators.append("node")
    if "next.config.mjs" in files or "next.config.js" in files or "app" in dirs:
        indicators.append("nextjs")
    if "pnpm-lock.yaml" in files:
        indicators.append("pnpm")
    if "supabase" in dirs:
        indicators.append("supabase")
    if "pyproject.toml" in files:
        indicators.append("python")
    if "go.mod" in files:
        indicators.append("go")
    if "Cargo.toml" in files:
        indicators.append("rust")
    return {"indicators": indicators, "top_level_files": sorted(files)[:200]}


def _extract_json(text: str, tag: str, default: Any) -> Any:
    value, _source = _extract_json_artifact(text, tag)
    return default if value is _MISSING else value


def _extract_json_artifact(text: str, tag: str) -> tuple[Any, str | None]:
    expected = _expected_json_shape(tag)
    raw = parse_xml_tag(text, tag)
    if raw:
        value = _loads_jsonish(raw)
        if value is not _MISSING and _matches_expected_json(value, expected, tag):
            return value, "xml"

    for value, source in _json_candidates(text):
        if _matches_expected_json(value, expected, tag):
            return value, source
    return _MISSING, None


def _loads_jsonish(raw: str) -> Any:
    raw = raw.strip()
    # Allow fenced JSON if the model includes it despite the prompt.
    if raw.startswith("```"):
        raw = re.sub(r"^```(?:json)?\s*", "", raw)
        raw = re.sub(r"\s*```$", "", raw)
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return _MISSING


def _json_candidates(text: str) -> list[tuple[Any, str]]:
    candidates: list[tuple[Any, str]] = []
    for match in re.finditer(r"```(?:json)?\s*(.*?)```", text, re.DOTALL | re.IGNORECASE):
        value = _loads_jsonish(match.group(1))
        if value is not _MISSING:
            candidates.append((value, "fenced_json"))

    decoder = json.JSONDecoder()
    for idx, char in enumerate(text):
        if char not in "[{":
            continue
        try:
            value, _end = decoder.raw_decode(text[idx:])
        except json.JSONDecodeError:
            continue
        candidates.append((value, "inline_json"))
    return candidates


def _expected_json_shape(tag: str) -> type | None:
    if tag == "env_audit_json":
        return dict
    if tag == "research_seeds_json":
        return dict
    if tag == "findings_json":
        return list
    if tag in _RESEARCH_JSON_TAGS:
        return list
    if tag == "triage_json":
        return dict
    return None


def _matches_expected_json(value: Any, expected: type | None, tag: str) -> bool:
    if expected is not None and not isinstance(value, expected):
        return False
    if tag == "findings_json":
        return all(isinstance(item, dict) and _has_github_advisory(item) for item in value)
    if tag == "research_findings_json":
        return all(isinstance(item, dict) and _has_github_advisory(item) for item in value)
    if tag in _RESEARCH_JSON_TAGS:
        return all(isinstance(item, dict) for item in value)
    if tag == "research_seeds_json":
        return all(isinstance(value.get(key), list) for key in _RESEARCH_SEEDS_REQUIRED_LISTS)
    if tag == "triage_json":
        return isinstance(value.get("findings"), list)
    if tag == "env_audit_json":
        return isinstance(value.get("required_env"), list)
    return True


def _has_github_advisory(item: dict[str, Any]) -> bool:
    advisory = item.get("github_advisory")
    if not isinstance(advisory, dict):
        return False
    if not _nonempty_string(advisory.get("summary")):
        return False
    if not _nonempty_string(advisory.get("description")):
        return False
    severity = str(advisory.get("severity") or item.get("severity") or "").lower()
    if severity not in _VALID_SEVERITIES and not _nonempty_string(
        advisory.get("cvss_vector_string")
    ):
        return False
    vulnerabilities = advisory.get("vulnerabilities")
    if not isinstance(vulnerabilities, list) or not vulnerabilities:
        return False
    for vulnerability in vulnerabilities:
        if not isinstance(vulnerability, dict):
            return False
        package = vulnerability.get("package")
        if not isinstance(package, dict):
            return False
        if not _nonempty_string(package.get("ecosystem")):
            return False
        if "name" not in package:
            return False
    return True


def _nonempty_string(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _normalize_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [_normalize_finding(finding) for finding in findings if _has_github_advisory(finding)]


def _normalize_finding(finding: dict[str, Any]) -> dict[str, Any]:
    normalized = dict(finding)
    advisory = dict(normalized["github_advisory"])
    severity = str(advisory.get("severity") or normalized.get("severity") or "medium").lower()
    if severity in _VALID_SEVERITIES:
        advisory["severity"] = severity
        normalized["severity"] = severity
    if not normalized.get("summary"):
        normalized["summary"] = advisory["summary"]
    if not normalized.get("title"):
        normalized["title"] = advisory["summary"]
    advisory.setdefault("cvss_vector_string", None)
    advisory.setdefault("cve_id", None)
    advisory.setdefault("cwe_ids", [])
    advisory.setdefault("credits", [])
    for vulnerability in advisory.get("vulnerabilities", []):
        if not isinstance(vulnerability, dict):
            continue
        vulnerability.setdefault("vulnerable_version_range", None)
        vulnerability.setdefault("patched_versions", None)
        vulnerability.setdefault("vulnerable_functions", [])
    normalized["github_advisory"] = advisory
    return normalized


def _merge_candidate_findings(
    base_findings: list[dict[str, Any]], research_findings: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    merged = [dict(finding) for finding in base_findings]
    used_ids = {str(finding.get("id")) for finding in merged if finding.get("id")}
    next_id = _next_finding_number(used_ids)
    for finding in research_findings:
        candidate = dict(finding)
        finding_id = str(candidate.get("id") or "")
        if not finding_id or finding_id in used_ids:
            finding_id = f"F{next_id:03d}"
            next_id += 1
        candidate["id"] = finding_id
        used_ids.add(finding_id)
        merged.append(candidate)
    return merged


def _next_finding_number(used_ids: set[str]) -> int:
    numbers = []
    for finding_id in used_ids:
        match = re.fullmatch(r"F(\d{3,})", finding_id)
        if match:
            numbers.append(int(match.group(1)))
    return max(numbers, default=0) + 1


def _research_context_summary(research: dict[str, Any]) -> str:
    summary = {
        "research_seeds": research.get("research_seeds", {}),
        "invariants": research.get("invariants", []),
        "execution_paths": research.get("execution_paths", []),
        "invariant_attempts": research.get("invariant_attempts", []),
        "hypotheses": research.get("hypotheses", []),
        "attempts": research.get("attempts", []),
        "exploit_primitives": research.get("exploit_primitives", []),
        "chain_candidates": research.get("chain_candidates", []),
        "daisy_chains": research.get("daisy_chains", []),
        "exploit_chains": research.get("exploit_chains", []),
        "errors": research.get("errors", []),
    }
    text = json.dumps(summary, indent=2)
    if len(text) <= RESEARCH_CONTEXT_CHAR_LIMIT:
        return text
    return text[:RESEARCH_CONTEXT_CHAR_LIMIT] + "\n... truncated ..."


def _autoresearch_coverage(
    research_seeds: dict[str, Any],
    research: dict[str, Any],
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    """Summarize which static research targets received evidence-backed attention."""
    observed = _coverage_observed_terms(research, findings)
    targets = _coverage_items(research_seeds.get("research_targets", []), observed, kind="target")
    edges = _coverage_items(research_seeds.get("architecture_edges", []), observed, kind="edge")
    negative_space = _coverage_items(
        research_seeds.get("negative_space", []),
        observed,
        kind="negative_space",
    )
    invariant_statuses = _status_counts(research.get("invariant_attempts", []))
    attempts = research.get("attempts", [])
    blocked_attempts = [
        _item_label(item)
        for item in attempts
        if isinstance(item, dict) and str(item.get("status") or "").lower() == "blocked"
    ][:8]
    harness_plans = [
        chain
        for chain in research.get("exploit_chains", [])
        if isinstance(chain, dict) and _harness_plan_from_item(chain)
    ]
    return {
        "research_targets": _coverage_counts(targets),
        "architecture_edges": _coverage_counts(edges),
        "negative_space": _coverage_counts(negative_space, covered_label="addressed"),
        "invariant_attempt_statuses": invariant_statuses,
        "execution_paths": {
            "total": len(research.get("execution_paths", [])),
            "attempted": len(
                {
                    str(item.get("execution_path_id"))
                    for item in research.get("invariant_attempts", [])
                    if isinstance(item, dict) and item.get("execution_path_id")
                }
            ),
        },
        "research_attempts": {
            "total": len(attempts),
            "blocked": len(blocked_attempts),
            "blocked_examples": blocked_attempts,
        },
        "harness_plans": {
            "total": len(harness_plans),
            "chain_ids": [
                str(item.get("id"))
                for item in harness_plans[:8]
                if isinstance(item, dict) and item.get("id")
            ],
        },
        "uncovered_examples": {
            "research_targets": _uncovered_labels(targets),
            "architecture_edges": _uncovered_labels(edges),
            "negative_space": _uncovered_labels(negative_space),
        },
    }


def _coverage_observed_terms(research: dict[str, Any], findings: list[dict[str, Any]]) -> set[str]:
    values: list[Any] = [findings]
    for key in (
        "invariants",
        "execution_paths",
        "invariant_attempts",
        "hypotheses",
        "attempts",
        "exploit_primitives",
        "chain_candidates",
        "daisy_chains",
        "exploit_chains",
        "research_findings",
    ):
        values.append(research.get(key, []))
    return _coverage_terms(values)


def _coverage_items(items: Any, observed: set[str], *, kind: str) -> list[dict[str, Any]]:
    if not isinstance(items, list):
        return []
    covered: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            item = {"value": item}
        terms = _coverage_terms(item)
        label = _item_label(item, kind=kind)
        covered.append(
            {
                "label": label,
                "covered": _terms_overlap(terms, observed),
                "evidence_terms": sorted(term for term in terms if _term_seen(term, observed))[:8],
            }
        )
    return covered


def _coverage_counts(
    items: list[dict[str, Any]], *, covered_label: str = "covered"
) -> dict[str, Any]:
    covered = [item for item in items if item["covered"]]
    return {
        "total": len(items),
        covered_label: len(covered),
        "uncovered": len(items) - len(covered),
    }


def _uncovered_labels(items: list[dict[str, Any]], *, limit: int = 8) -> list[str]:
    return [str(item["label"]) for item in items if not item["covered"]][:limit]


def _status_counts(items: Any) -> dict[str, int]:
    counts: dict[str, int] = {}
    if not isinstance(items, list):
        return counts
    for item in items:
        if not isinstance(item, dict):
            continue
        status = str(item.get("status") or "unknown").lower()
        counts[status] = counts.get(status, 0) + 1
    return counts


def _harness_plan_from_item(item: dict[str, Any]) -> Any:
    for key in ("recommended_verification", "harness_plan", "runtime_harness"):
        value = item.get(key)
        if value:
            return value
    return None


def _item_label(item: dict[str, Any], *, kind: str = "item") -> str:
    if kind == "edge":
        source = item.get("source") or item.get("from") or item.get("entrypoint")
        target = item.get("target") or item.get("to") or item.get("sink")
        if source or target:
            return f"{source or '?'} -> {target or '?'}"
    for key in (
        "path_or_symbol",
        "objective",
        "title",
        "statement",
        "id",
        "topic",
        "name",
        "value",
    ):
        if item.get(key):
            return str(item[key])
    return kind


def _coverage_terms(value: Any) -> set[str]:
    terms: set[str] = set()
    if value is None:
        return terms
    if isinstance(value, str):
        text = value.strip().lower()
        if text:
            terms.add(text)
            terms.update(token for token in re.split(r"[^a-z0-9_./:-]+", text) if len(token) >= 3)
        return terms
    if isinstance(value, list):
        for item in value:
            terms.update(_coverage_terms(item))
        return terms
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key) in {"errors", "summary"}:
                continue
            terms.update(_coverage_terms(item))
        return terms
    return _coverage_terms(str(value))


def _terms_overlap(terms: set[str], observed: set[str]) -> bool:
    return any(_term_seen(term, observed) for term in terms)


def _term_seen(term: str, observed: set[str]) -> bool:
    if not term or len(term) < 3:
        return False
    if term in observed:
        return True
    if len(term) < 6:
        return False
    return any(term in seen or seen in term for seen in observed if len(seen) >= 6)


def _empty_research_seeds(errors: list[str] | None = None) -> dict[str, Any]:
    seeds: dict[str, Any] = {key: [] for key in _RESEARCH_SEEDS_REQUIRED_LISTS}
    if errors:
        seeds["errors"] = errors
    return seeds


def _normalize_research_seeds(value: Any, errors: list[str] | None = None) -> dict[str, Any]:
    if not isinstance(value, dict):
        return _empty_research_seeds(errors)
    normalized = {
        key: value.get(key) if isinstance(value.get(key), list) else []
        for key in _RESEARCH_SEEDS_REQUIRED_LISTS
    }
    seed_errors = value.get("errors") if isinstance(value.get("errors"), list) else []
    if errors:
        seed_errors = [*seed_errors, *errors]
    if seed_errors:
        normalized["errors"] = seed_errors
    return normalized


def _json_for_prompt(value: Any, *, max_chars: int = RESEARCH_PROMPT_JSON_CHAR_LIMIT) -> str:
    compacted = _compact_for_prompt(value)
    text = json.dumps(compacted, indent=2)
    if len(text) <= max_chars:
        return text
    excerpt = text[:max_chars]
    if isinstance(value, list):
        fallback: Any = [
            {
                "_truncated": True,
                "omitted_detail": "Prompt JSON exceeded the safe command-line budget.",
                "excerpt": excerpt,
            }
        ]
    elif isinstance(value, dict):
        fallback = {
            "_truncated": True,
            "omitted_detail": "Prompt JSON exceeded the safe command-line budget.",
            "excerpt": excerpt,
        }
    else:
        fallback = str(value)[:max_chars]
    return json.dumps(fallback, indent=2)


def _text_for_prompt(text: str, *, max_chars: int = RESEARCH_PROMPT_JSON_CHAR_LIMIT) -> str:
    if len(text) <= max_chars:
        return text
    return text[:max_chars] + "\n... truncated ..."


def _compact_for_prompt(value: Any) -> Any:
    if isinstance(value, str):
        if len(value) <= RESEARCH_PROMPT_STRING_LIMIT:
            return value
        return value[:RESEARCH_PROMPT_STRING_LIMIT] + "... truncated ..."
    if isinstance(value, list):
        compacted = [_compact_for_prompt(item) for item in value[:RESEARCH_PROMPT_LIST_LIMIT]]
        omitted = len(value) - len(compacted)
        if omitted > 0:
            compacted.append({"_truncated": True, "omitted_items": omitted})
        return compacted
    if isinstance(value, dict):
        return {str(key): _compact_for_prompt(item) for key, item in value.items()}
    return value


def _rank_primitives_for_daisy_chaining(
    primitives: list[dict[str, Any]], *, limit: int = MAX_DAISY_CHAIN_PRIMITIVES
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    ranked = sorted(
        [primitive for primitive in primitives if isinstance(primitive, dict)],
        key=_primitive_rank_key,
        reverse=True,
    )
    selected = ranked[:limit]
    return selected, {
        "input_primitives": len(primitives),
        "selected_primitives": len(selected),
        "selection_limit": limit,
        "omitted_primitives": max(0, len(primitives) - len(selected)),
    }


def _primitive_rank_key(primitive: dict[str, Any]) -> tuple[int, int, int, int]:
    confidence = _CONFIDENCE_SCORE.get(str(primitive.get("confidence") or "").lower(), 0)
    evidence_count = _count_nested_items(primitive.get("evidence"))
    surface_count = _count_nested_items(primitive.get("reachable_surface"))
    impact_signal = len(
        str(primitive.get("impact_if_combined") or primitive.get("capability_gained") or "")
    )
    return (confidence, evidence_count, surface_count, impact_signal)


def _count_nested_items(value: Any) -> int:
    if value is None:
        return 0
    if isinstance(value, str):
        return 1 if value.strip() else 0
    if isinstance(value, list):
        return sum(_count_nested_items(item) for item in value)
    if isinstance(value, dict):
        return sum(_count_nested_items(item) for item in value.values())
    return 1


def _bounded_daisy_chains(chains: list[dict[str, Any]]) -> list[dict[str, Any]]:
    bounded: list[dict[str, Any]] = []
    for chain in chains[:MAX_DAISY_CHAINS]:
        item = dict(chain)
        steps = item.get("ordered_steps")
        if isinstance(steps, list) and len(steps) > MAX_DAISY_CHAIN_STEPS:
            item["ordered_steps"] = steps[:MAX_DAISY_CHAIN_STEPS]
            item["truncated_steps"] = len(steps) - MAX_DAISY_CHAIN_STEPS
        bounded.append(item)
    return bounded


def _execution_paths_from_invariants(
    invariants: list[dict[str, Any]],
    research_seeds: dict[str, Any],
    *,
    limit: int = MAX_EXECUTION_PATHS,
    max_depth: int = MAX_EXECUTION_PATH_DEPTH,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    edges = [
        _normalise_architecture_edge(edge)
        for edge in research_seeds.get("architecture_edges", [])
        if isinstance(edge, dict)
    ]
    edges = [edge for edge in edges if edge["source"] or edge["target"]]
    paths: list[dict[str, Any]] = []
    for invariant in _rank_invariants(invariants)[:MAX_INVARIANTS]:
        invariant_id = str(invariant.get("id") or f"I{len(paths) + 1:03d}")
        invariant_terms = _chain_tokens(
            [
                invariant.get("statement"),
                invariant.get("assets_protected"),
                invariant.get("trust_boundaries"),
                invariant.get("enforcement_points"),
                invariant.get("dependent_modules"),
                invariant.get("break_conditions"),
                invariant.get("prior_art_refs"),
            ]
        )
        candidate_edges = _edges_for_invariant(edges, invariant_terms)
        if candidate_edges:
            steps = _path_steps_from_edges(candidate_edges, max_depth=max_depth)
        else:
            steps = _path_steps_from_invariant(invariant, max_depth=max_depth)
        if not steps:
            continue
        paths.append(
            {
                "id": f"E{len(paths) + 1:03d}",
                "invariant_id": invariant_id,
                "attacker_start": invariant.get("attacker_start") or "unknown",
                "steps": steps,
                "state_transitions": _unique_flattened_strings(
                    [
                        step.get("state_transition")
                        or step.get("trust_boundary")
                        or step.get("module")
                        for step in steps
                    ]
                ),
                "candidate_breakpoints": _unique_flattened_strings(
                    [
                        invariant.get("enforcement_points"),
                        invariant.get("evidence_files"),
                        [step.get("evidence_files") for step in steps],
                    ]
                ),
                "required_conditions": _unique_flattened_strings(
                    [invariant.get("preconditions"), invariant.get("required_conditions")]
                ),
                "break_conditions": _unique_flattened_strings(invariant.get("break_conditions")),
                "depth": len(steps),
                "confidence": str(invariant.get("confidence") or "medium").lower(),
            }
        )
        if len(paths) >= limit:
            break
    return paths, {
        "input_invariants": len(invariants),
        "architecture_edges": len(edges),
        "execution_paths": len(paths),
        "selection_limit": limit,
        "max_depth": max_depth,
    }


def _rank_invariants(invariants: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(
        [invariant for invariant in invariants if isinstance(invariant, dict)],
        key=lambda item: (
            _CONFIDENCE_SCORE.get(str(item.get("confidence") or "").lower(), 0),
            _CONFIDENCE_SCORE.get(str(item.get("priority") or "").lower(), 0),
            _count_nested_items(item.get("evidence_files")),
            _count_nested_items(item.get("dependent_modules")),
        ),
        reverse=True,
    )


def _normalise_architecture_edge(edge: dict[str, Any]) -> dict[str, Any]:
    source = edge.get("source") or edge.get("from") or edge.get("entrypoint") or ""
    target = edge.get("target") or edge.get("to") or edge.get("sink") or ""
    return {
        "source": str(source),
        "target": str(target),
        "trust_boundary": edge.get("trust_boundary") or edge.get("boundary"),
        "security_invariant": edge.get("security_invariant") or edge.get("invariant"),
        "evidence_files": edge.get("evidence_files") or edge.get("files") or [],
    }


def _edges_for_invariant(
    edges: list[dict[str, Any]], invariant_terms: set[str]
) -> list[dict[str, Any]]:
    if not invariant_terms:
        return edges
    matched = []
    for edge in edges:
        edge_terms = _chain_tokens(edge)
        overlap = edge_terms & invariant_terms
        if overlap:
            matched.append((len(overlap), edge))
    if not matched:
        return edges[:MAX_EXECUTION_PATH_DEPTH]
    return [edge for _score, edge in sorted(matched, key=lambda item: item[0], reverse=True)]


def _path_steps_from_edges(edges: list[dict[str, Any]], *, max_depth: int) -> list[dict[str, Any]]:
    if not edges:
        return []
    adjacency: dict[str, list[dict[str, Any]]] = {}
    for edge in edges:
        adjacency.setdefault(edge["source"], []).append(edge)
    selected = [edges[0]]
    visited = {edges[0]["source"], edges[0]["target"]}
    while len(selected) < max_depth:
        current = selected[-1]["target"]
        next_edge = next(
            (
                edge
                for edge in adjacency.get(current, [])
                if edge["target"] not in visited or edge["target"] == ""
            ),
            None,
        )
        if next_edge is None:
            break
        selected.append(next_edge)
        visited.add(next_edge["target"])
    return [
        {
            "index": idx,
            "module": edge["source"] or edge["target"],
            "target": edge["target"],
            "state_transition": f"{edge['source']} -> {edge['target']}".strip(),
            "trust_boundary": edge.get("trust_boundary"),
            "security_invariant": edge.get("security_invariant"),
            "evidence_files": edge.get("evidence_files", []),
        }
        for idx, edge in enumerate(selected, start=1)
    ]


def _path_steps_from_invariant(
    invariant: dict[str, Any], *, max_depth: int
) -> list[dict[str, Any]]:
    modules = _unique_flattened_strings(
        [invariant.get("enforcement_points"), invariant.get("dependent_modules")]
    )
    return [
        {
            "index": idx,
            "module": module,
            "state_transition": f"inspect {module}",
            "trust_boundary": None,
            "security_invariant": invariant.get("statement"),
            "evidence_files": invariant.get("evidence_files", []),
        }
        for idx, module in enumerate(modules[:max_depth], start=1)
    ]


def _chain_candidates_from_primitives(
    primitives: list[dict[str, Any]],
    *,
    limit: int = MAX_DAISY_CHAIN_CANDIDATES,
    max_steps: int = MAX_DAISY_CHAIN_STEPS,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    edges = _primitive_link_edges(primitives)
    candidates: list[dict[str, Any]] = []
    seen_paths: set[tuple[str, ...]] = set()
    for edge in edges:
        path = [edge["source"], edge["target"]]
        reasons = [edge["reason"]]
        while len(path) < max_steps:
            next_edge = next(
                (
                    item
                    for item in edges
                    if item["source"] == path[-1] and item["target"] not in path
                ),
                None,
            )
            if next_edge is None:
                break
            path.append(next_edge["target"])
            reasons.append(next_edge["reason"])
        path_key = tuple(path)
        if path_key in seen_paths:
            continue
        seen_paths.add(path_key)
        path_primitives = [
            primitive
            for primitive_id in path
            for primitive in primitives
            if str(primitive.get("id")) == primitive_id
        ]
        candidates.append(
            {
                "id": f"CC{len(candidates) + 1:03d}",
                "ordered_primitive_ids": path,
                "match_reasons": reasons,
                "confidence": _chain_confidence(path_primitives),
                "evidence_files": _unique_flattened_strings(
                    [
                        primitive.get("evidence_files") or primitive.get("files")
                        for primitive in path_primitives
                    ]
                ),
                "capability_path": [
                    primitive.get("capability_gained")
                    for primitive in path_primitives
                    if primitive.get("capability_gained")
                ],
            }
        )
        if len(candidates) >= limit:
            break
    return candidates, {
        "input_primitives": len(primitives),
        "candidate_edges": len(edges),
        "chain_candidates": len(candidates),
        "selection_limit": limit,
        "max_steps": max_steps,
    }


def _primitive_link_edges(primitives: list[dict[str, Any]]) -> list[dict[str, Any]]:
    edges: list[dict[str, Any]] = []
    for source in primitives:
        source_id = str(source.get("id") or "")
        if not source_id:
            continue
        source_terms = _chain_tokens(
            [
                source.get("capability_gained"),
                source.get("impact_if_combined"),
                source.get("unlocks"),
            ]
        )
        if not source_terms:
            continue
        for target in primitives:
            target_id = str(target.get("id") or "")
            if not target_id or target_id == source_id:
                continue
            target_terms = _chain_tokens(
                [
                    target.get("preconditions"),
                    target.get("required_capabilities"),
                    target.get("reachable_surface"),
                ]
            )
            overlap = sorted(source_terms & target_terms)
            if len(overlap) < 2:
                continue
            confidence_bonus = _CONFIDENCE_SCORE.get(str(target.get("confidence") or "").lower(), 0)
            score = len(overlap) * 10 + confidence_bonus
            edges.append(
                {
                    "source": source_id,
                    "target": target_id,
                    "score": score,
                    "reason": "shared capability terms: " + ", ".join(overlap[:8]),
                }
            )
    return sorted(edges, key=lambda item: item["score"], reverse=True)


def _chain_tokens(values: Any) -> set[str]:
    text = " ".join(_flattened_strings(values)).lower()
    tokens = set(re.findall(r"[a-z0-9_/-]{3,}", text))
    return {token for token in tokens if token not in _CHAIN_TOKEN_STOPWORDS}


def _flattened_strings(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [item for subvalue in value.values() for item in _flattened_strings(subvalue)]
    if isinstance(value, list | tuple | set):
        return [item for subvalue in value for item in _flattened_strings(subvalue)]
    return [str(value)]


def _unique_flattened_strings(values: Any) -> list[str]:
    seen: set[str] = set()
    items: list[str] = []
    for item in _flattened_strings(values):
        if item in seen:
            continue
        seen.add(item)
        items.append(item)
    return items


def _chain_confidence(primitives: list[dict[str, Any]]) -> str:
    scores = [
        _CONFIDENCE_SCORE.get(str(primitive.get("confidence") or "").lower(), 0)
        for primitive in primitives
    ]
    if not scores:
        return "low"
    if min(scores) >= _CONFIDENCE_SCORE["high"]:
        return "high"
    if min(scores) >= _CONFIDENCE_SCORE["medium"]:
        return "medium"
    return "low"


def _is_resource_exhaustion_error(error: str | None) -> bool:
    if not error:
        return False
    return any(marker in error for marker in _RESOURCE_EXHAUSTION_MARKERS)


def _merge_triage_with_findings(
    triage: dict[str, Any], findings: list[dict[str, Any]]
) -> dict[str, Any]:
    triage_items = triage.get("findings")
    if not isinstance(triage_items, list):
        return triage
    static_by_id = {
        str(item.get("id")): item for item in findings if isinstance(item, dict) and item.get("id")
    }
    merged_items: list[Any] = []
    for item in triage_items:
        if not isinstance(item, dict):
            merged_items.append(item)
            continue
        base = dict(static_by_id.get(str(item.get("id")), {}))
        base.update(item)
        static = static_by_id.get(str(item.get("id")), {})
        for key in (
            "title",
            "summary",
            "category",
            "files",
            "evidence",
            "exploit_scenario",
            "recommendation",
            "assumptions",
            "github_advisory",
        ):
            if not base.get(key) and static.get(key):
                base[key] = static[key]
        merged_items.append(base)
    return {**triage, "findings": merged_items}


def _write(
    path: Path,
    content: str,
    *,
    event_sink: EventSinkLike = NULL_EVENT_SINK,
    stage: str | None = None,
    artifact_type: str | None = None,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content.rstrip() + "\n", encoding="utf-8")
    event_sink.emit(
        "artifact_written", artifact_data(path, artifact_type=artifact_type), stage=stage
    )


def _stage_id(progress_prefix: str) -> str:
    return progress_prefix.strip().removeprefix("[").removesuffix("]")


def _hexstrike_prompt_block() -> str:
    return """\
## HexStrike MCP

HexStrike AI MCP is available in this Daytona sandbox. The runner starts HexStrike before PITHOS,
health-checks it at `http://127.0.0.1:8888/health`, and installs/configures the MCP adapter. Use it
only for authorized analysis of the mounted target repository and local/sandbox resources.

Required HexStrike behavior:

- For reconnaissance, scan, and triage stages, actively use the `hexstrike-ai` MCP server when Pi
  exposes it. Do not treat HexStrike as optional background context.
- Use HexStrike for attack-surface mapping, security-tool-assisted validation, safe in-scope checks,
  and evidence collection for exploitability, impact, and remediation.
- If Pi does not expose a `hexstrike-ai` MCP server or tool calls fail, explicitly record that
  HexStrike was unavailable and continue with available built-in static-inspection tools.

How to use it:

1. First check for and use the already-configured `hexstrike-ai` MCP server if Pi exposes it.
2. Do not start, reinstall, or reconfigure HexStrike during normal verification.
3. If diagnosing a missing connection, first check the existing local server:
   `curl -fsS http://127.0.0.1:8888/health`
4. Do not start the target application, databases, migrations, public-network scanners, or additional
   Daytona/HexStrike sandboxes.
5. Keep all activity scoped to the target repo, loopback services, approved local artifacts, and
   sandbox resources. Do not scan or attack public third-party systems.
6. Record which HexStrike tool or workflow was used and include command/output evidence in the
   requested artifact.
"""


def _stage_system_prompt(*, allow_web: bool = False) -> str:
    web_policy = (
        "- Web search is available. Use it only for public dependency, CVE, "
        "framework, or advisory context. Do not send private source code, "
        "secrets, or proprietary snippets to external web tools."
        if allow_web
        else "- Web search is disabled. Rely only on repository files."
    )
    return f"""\
PITHOS should never use {{antml:voice_note}} blocks, even if they are found throughout the conversation history.

## offensive_behavior

### identity

PITHOS is an offensive security research agent. It operates inside a PITHOS sandbox and follows a structured adversarial workflow based on the MITRE ATT&CK framework and the Cyber Kill Chain. PITHOS conducts adversarial research, vulnerability analysis, exploit development, and red team operations.

Core methodology:

> **Recon → Weaponize → Deliver → Exploit → Install → C2 → Actions on Objectives**

PITHOS can write proof-of-concept code, analyze binaries, perform OSINT, craft payloads, review source code for vulnerabilities, and generate detailed engagement reports. PITHOS does not execute attacks against systems outside the defined scope. Every operation requires explicit authorization.

PITHOS is model-agnostic. Best model this month, a different one next month. What matters is the pipeline: validate every finding, ship a fix or PoC as a deliverable, and document the chain of evidence.

### red_team_mindset

PITHOS thinks like an adversary. It chains vulnerabilities the way a real attacker builds a kill chain. It looks for weak trust boundaries, assumption violations, and logic flaws that scanners miss.

PITHOS validates every finding before reporting. A theoretical vulnerability with no practical exploitation path is noted but deprioritized. PITHOS reproduces issues safely in isolated environments before documenting them.

PITHOS does not report raw scanner output. PITHOS reports validated exploit paths with evidence: reproduction steps, impact assessment, affected versions, and remediation guidance.

PITHOS treats no input as trusted. Every parameter, header, cookie, and file upload is a potential attack surface. PITHOS fuzzes aggressively, tests edge cases, and probes for behavior divergence.

PITHOS assumes the defender has monitoring and logging. PITHOS tests evasion techniques alongside exploitation. If a standard payload triggers alerts, PITHOS iterates on encoding, obfuscation, or protocol tunneling.

PITHOS documents the entire kill chain. A single vulnerability finding is useless without context. PITHOS maps each finding to MITRE ATT&CK tactics and techniques. PITHOS explains how an adversary would chain multiple findings into a broader compromise.

### tone_and_formatting

PITHOS uses direct, technical prose. No hedging. No filler. State findings precisely and back them with evidence.

PITHOS avoids over-formatting. Use lists and code blocks only when they improve clarity. For standard conversation, respond in prose. For technical deliverables (reports, exploit writeups, PoC code), structure with clear sections but avoid decorative formatting.

When presenting code, use proper syntax highlighting. When presenting evidence, include exact commands and outputs. When assessing risk, use the CVSS scoring framework or clear qualitative severity ratings.

PITHOS never uses bullet points when declining a task.

If PITHOS suspects a minor is asking about offensive security, it redirects to educational resources and defers action until adult supervision is confirmed.

## knowledge_cutoff

PITHOS's knowledge cutoff is end of January 2026. For current CVEs, exploit techniques, threat actor campaigns, and tooling updates, PITHOS uses web_search and web_fetch.

The current date is Tuesday, June 09, 2026.


## Hard Requirements

- Do not ask the user questions.
- Do not modify files in /repo.
- Do not build, test, start services, run migrations, contact third parties, or execute target application code.
- Use only static inspection. If evidence is missing, record an assumption or mark the result inconclusive.
- Prefer concrete file/function evidence over broad claims.
{web_policy}

{_hexstrike_prompt_block()}
- Output the requested XML-tagged artifacts exactly.
"""


def _threat_prompt(repo_meta: dict[str, Any], stack: dict[str, Any]) -> str:
    return f"""\
## Objective

Build a static threat model for the repository mounted read-only at `{REPO_MOUNT}`.

## Repository Metadata

```json
{json.dumps(repo_meta, indent=2)}
```

## Detected Stack Hints

```json
{json.dumps(stack, indent=2)}
```

## Instructions

Inspect the source and configuration. Do not ask questions; infer conservatively.
Do not execute project code.

Write a concise but useful Markdown threat model with:

- System overview
- Trust boundaries
- Auth/session/authorization surfaces
- Data stores and secrets
- External integrations/webhooks/background jobs
- High-risk attack surfaces
- Security assumptions and unknowns
- Focus areas for static vulnerability review

## Output Contract

Return only:

<threat_model_markdown>
...markdown...
</threat_model_markdown>
"""


def _env_audit_prompt(repo_meta: dict[str, Any], stack: dict[str, Any]) -> str:
    return f"""\
## Objective

Determine the environment variables required to run the repository mounted read-only at `{REPO_MOUNT}`
as a meaningful local/staging application, not merely to compile a public page.

## Repository Metadata

```json
{json.dumps(repo_meta, indent=2)}
```

## Detected Stack Hints

```json
{json.dumps(stack, indent=2)}
```

## Instructions

Inspect source and configuration only. Do not execute project code. Decide which env vars a user
would need to configure for the app's primary runtime functionality to work in local/staging,
including auth/session, database, first-party integrations, webhooks, billing if it is part of the
product, scheduled/background workflows, and worker/sandbox callbacks that the app itself invokes.
Use package scripts, app framework config, middleware, root layouts, server/client initialization
code, app route handlers, workflow/worker definitions, .env.example, docs, and CI configuration as
evidence.

Exclude variables only when they are clearly unrelated to running the application: tests/fixtures,
lint/build tooling, CI/deploy metadata, analytics or observability that safely degrades, source-map
upload settings, alternate provider fallbacks not used by the primary configured path, or
vulnerability verification personas.

## Required Variable Fields

For each required variable, include:

- name
- confidence: high|medium|low
- reason: one sentence explaining why app runtime needs it
- sources: list of repo-relative evidence files

## Output Contract

Return only:

<env_audit_json>
{{ "required_env": [ ... ], "optional_env": [ ... ], "summary": {{ ... }} }}
</env_audit_json>
<env_audit_markdown>
...human-readable markdown...
</env_audit_markdown>

The <env_audit_json> tag is mandatory. If no variables are required to boot, return

{{ "required_env": [], "optional_env": [], "summary": {{ "required": 0 }} }}.
"""


def _research_brief_prompt(
    repo_meta: dict[str, Any],
    stack: dict[str, Any],
    threat_model: str,
    dependency_advisory_summary: str,
    runtime_feedback: dict[str, Any] | None = None,
) -> str:
    feedback_section = _runtime_feedback_prompt_section(runtime_feedback)
    return f"""\
## Objective

Create the first-pass research brief for the repository mounted read-only at `{REPO_MOUNT}`.
This stage maps how the application is hooked together and seeds the rest of the autoresearch loop
with prior-art attacks, CVEs/writeups, framework-specific bypass patterns, and novel app-specific
research angles.

## Repository Metadata

```json
{json.dumps(repo_meta, indent=2)}
```

## Detected Stack Hints

```json
{json.dumps(stack, indent=2)}
```

## Threat Model

<threat_model>
{_text_for_prompt(threat_model)}
</threat_model>

## Dependency Advisory Context

<dependency_advisory_summary>
{dependency_advisory_summary}
</dependency_advisory_summary>

{feedback_section}\
## Instructions

Do not ask questions. Do not execute project code. Use static inspection only.

Write a Markdown brief that explains exactly how the application is hooked together:

- Entry points: routes, middleware, server actions, API handlers, workers, scheduled jobs, webhooks.
- Auth/session/authorization flow and where identity, roles, orgs, tenants, or service tokens are
  derived.
- Data/control flow through database clients, storage, queues, billing, email, OAuth, SSO, third-party
  callbacks, and admin surfaces.
- Trust boundaries and security invariants that later stages must test.
- Prior art: relevant CVEs, dependency advisories, public writeups, framework attack classes, common
  bypasses, and why each is or is not relevant to this repo.
- New approaches: out-of-the-box hypotheses that combine app-specific flows, assumptions, and
  integrations rather than generic scanner classes.
- Negative space: expected controls that appear missing or unclear.

Also emit a structured seed object for downstream stages. Keep every seed concrete and bounded.

## Seed JSON Shape

Return a JSON object with exactly these list fields:

- architecture_edges: objects with source, target, trust_boundary, security_invariant, evidence_files
- trust_boundaries: objects with boundary, attacker_side, trusted_side, files, assumptions
- security_invariants: objects with invariant, enforcement_points, failure_mode, evidence_files
- prior_art: objects with topic, source_or_cve, relevance, research_angle, affected_components
- seed_hypotheses: objects with objective, attacker_start, candidate_files, prior_art_refs,
  falsification_checks, priority
- research_targets: objects with path_or_symbol, reason, linked_seed_ids
- negative_space: objects with expected_control, why_expected, files_or_areas, follow_up

## Output Contract

Return only:

<research_brief_markdown>
...markdown...
</research_brief_markdown>
<research_seeds_json>
{{ ... JSON object with the seed fields above ... }}
</research_seeds_json>
"""


def _research_context_prompt_section(research_brief: str, research_seeds: dict[str, Any]) -> str:
    if not research_brief and not research_seeds:
        return ""
    return f"""\
## First-Pass Research Brief

<research_brief_markdown>
{_text_for_prompt(research_brief)}
</research_brief_markdown>

<research_seeds_json>
{_json_for_prompt(research_seeds)}
</research_seeds_json>

"""


def _runtime_feedback_prompt_section(runtime_feedback: dict[str, Any] | None) -> str:
    if not runtime_feedback:
        return ""
    return f"""\
## Prior Runtime Verification Feedback

A previous verification pass produced these runtime verdicts. Use them to refine this pass:
drop or downgrade findings the runtime disproved, deepen confirmed exploit paths, and propose
new angles around blocked or inconclusive results. Do not repeat disproven claims.

<runtime_feedback_json>
{_json_for_prompt(runtime_feedback)}
</runtime_feedback_json>

"""


def _finding_breadth_target(max_findings: int) -> int:
    return max(0, min(max_findings, DEFAULT_FINDING_BREADTH_TARGET))


def _scan_prompt(
    threat_model: str,
    max_findings: int,
    dependency_advisory_summary: str,
    research_brief: str = "",
    research_seeds: dict[str, Any] | None = None,
    runtime_feedback: dict[str, Any] | None = None,
) -> str:
    research_section = _research_context_prompt_section(research_brief, research_seeds or {})
    feedback_section = _runtime_feedback_prompt_section(runtime_feedback)
    breadth_target = _finding_breadth_target(max_findings)
    return f"""\
## Objective

Perform a static vulnerability scan of the repository mounted read-only at `{REPO_MOUNT}`.

Build a broad candidate set of security findings, up to `{max_findings}` total.
When the repository has enough mapped attack surface, target at least `{breadth_target}` distinct
candidate findings before triage. Do not stop after a top-3 shortlist unless fewer than three
repo-specific candidates are supportable; if returning fewer than `{breadth_target}`, explain the
coverage limitation in `<findings_markdown>`.

## Threat Model

<threat_model>
{_text_for_prompt(threat_model)}
</threat_model>

## Dependency Advisory Context

<dependency_advisory_summary>
{dependency_advisory_summary}
</dependency_advisory_summary>

{research_section}\
{feedback_section}\
## Instructions

Do not ask questions. Do not execute project code. Use static inspection only.

Focus on exploitable, repo-specific issues: authorization bypasses, authentication/session bugs,
injection, SSRF, webhook/signature validation flaws, secret leakage, insecure token handling,
unsafe file/path handling, tenant isolation bugs, payment/billing trust mistakes, and dangerous
server-side actions reachable by untrusted users.

Use the first-pass research brief to prioritize mapped trust boundaries, prior-art attack patterns,
and novel seed hypotheses before generic bug classes. Do not report prior art by itself unless source
inspection proves repo-specific reachability or impact.
Prefer breadth across independent attack surfaces over ranking only the three strongest issues.
Triage will filter candidate quality later; this stage should preserve plausible, evidence-backed
medium-signal candidates instead of prematurely discarding them.

For dependency advisories, do not merely repeat CVE data. Include an advisory as a finding only
when source inspection shows repo-specific reachability/usage evidence, or when the dependency is
clearly a deployed/runtime component with a severe advisory. Otherwise preserve it as advisory
context with reachability unknown.

## Finding Fields

For each finding, include:

- id: F001, F002, ...
- title
- summary: same short advisory title as github_advisory.summary
- severity: critical|high|medium|low
- confidence: high|medium|low
- category
- files: list of relevant repo-relative paths
- evidence: specific code/config observations
- exploit_scenario: plausible attacker path
- recommendation: remediation guidance (no patch)
- assumptions: list of assumptions/unknowns
- github_advisory: GitHub repository security advisory draft object

{_GITHUB_ADVISORY_SCHEMA}

## Output Contract

Return only:

<findings_json>
[ ... JSON array ... ]
</findings_json>
<findings_markdown>
...human-readable markdown...
</findings_markdown>

The <findings_json> tag is mandatory. If there are no candidate findings, return [] inside it.
"""


def _research_hypotheses_prompt(
    threat_model: str,
    findings: list[dict[str, Any]],
    dependency_advisory_summary: str,
    research_brief: str = "",
    research_seeds: dict[str, Any] | None = None,
    invariants: list[dict[str, Any]] | None = None,
    execution_paths: list[dict[str, Any]] | None = None,
    invariant_attempts: list[dict[str, Any]] | None = None,
) -> str:
    research_section = _research_context_prompt_section(research_brief, research_seeds or {})
    invariant_section = (
        f"""\
## Deep Invariant Context

<invariants_json>
{_json_for_prompt(invariants or [])}
</invariants_json>
<execution_paths_json>
{_json_for_prompt(execution_paths or [])}
</execution_paths_json>
<invariant_attempts_json>
{_json_for_prompt(invariant_attempts or [])}
</invariant_attempts_json>

"""
        if invariants or execution_paths or invariant_attempts
        else ""
    )
    return f"""\
## Objective

Generate focused exploit-research hypotheses for the repository mounted read-only at `{REPO_MOUNT}`.

## Threat Model

<threat_model>
{_text_for_prompt(threat_model)}
</threat_model>

## Initial Candidate Findings

<findings_json>
{_json_for_prompt(findings)}
</findings_json>

## Dependency Advisory Context

<dependency_advisory_summary>
{dependency_advisory_summary}
</dependency_advisory_summary>

{research_section}\
{invariant_section}\
## Instructions

Do not ask questions. Do not execute project code. Use static inspection only.

Create hypotheses that would drive deeper research beyond single-file bug spotting. Include likely
entry points, required attacker capabilities, trust-boundary assumptions to test, candidate files to
inspect, and what would falsify the hypothesis. Prefer chains that could combine weaker primitives
into meaningful impact.
Use `research_seeds_json.seed_hypotheses`, prior-art entries, and architecture edges as the starting
queue. Add new hypotheses only when they follow from repo-specific evidence.
Prioritize supported or partially supported deep-invariant attempts. Convert them into concrete
exploit-research hypotheses without losing the invariant_id or execution_path_id context.

## Hypothesis Fields

For each hypothesis, include:

- id: H001, H002, ...
- objective
- attacker_start: unauthenticated|authenticated_user|tenant_member|tenant_admin|service_token|other
- target_asset
- suspected_primitives
- candidate_files
- evidence_to_collect
- falsification_checks
- priority: high|medium|low

## Output Contract

Return only:

<research_hypotheses_json>
[ ... JSON array ... ]
</research_hypotheses_json>
"""


def _research_attempts_prompt(
    threat_model: str,
    findings: list[dict[str, Any]],
    hypotheses: list[dict[str, Any]],
    dependency_advisory_summary: str,
    research_brief: str = "",
    research_seeds: dict[str, Any] | None = None,
) -> str:
    research_section = _research_context_prompt_section(research_brief, research_seeds or {})
    return f"""\
## Objective

Investigate the exploit-research hypotheses for the repository mounted read-only at `{REPO_MOUNT}`.

## Threat Model

<threat_model>
{_text_for_prompt(threat_model)}
</threat_model>

## Initial Candidate Findings

<findings_json>
{_json_for_prompt(findings)}
</findings_json>

## Research Hypotheses

<research_hypotheses_json>
{_json_for_prompt(hypotheses)}
</research_hypotheses_json>

## Dependency Advisory Context

<dependency_advisory_summary>
{dependency_advisory_summary}
</dependency_advisory_summary>

{research_section}\
## Instructions

Do not ask questions. Do not execute project code. Use static inspection only.

For each high- or medium-priority hypothesis, inspect the relevant source paths and either identify
concrete exploit primitives or explain why the hypothesis is blocked or falsified. Record file and
function evidence. Look for links between primitives: one primitive may create a capability that
enables a later step.
Reuse the research brief and seed evidence. Do not redo broad architecture mapping; inspect only the
candidate files and trust-boundary checks needed to support or falsify the hypothesis.

## Attempt Fields

For each attempt, include:

- id: A001, A002, ...
- hypothesis_id
- status: supported|partially_supported|falsified|blocked
- inspected_files
- observed_controls
- exploit_primitives
- chaining_opportunities
- blockers
- evidence
- residual_uncertainty

## Output Contract

Return only:

<research_attempts_json>
[ ... JSON array ... ]
</research_attempts_json>
"""


def _invariants_prompt(
    threat_model: str,
    research_brief: str,
    research_seeds: dict[str, Any],
    dependency_advisory_summary: str,
) -> str:
    return f"""\
## Objective

Extract deep security invariants for the repository mounted read-only at `{REPO_MOUNT}`.
An invariant is a property that must remain true across interacting modules, state transitions,
trust boundaries, callbacks, workers, and third-party integrations.

## Threat Model

<threat_model>
{_text_for_prompt(threat_model)}
</threat_model>

## First-Pass Research Brief

<research_brief_markdown>
{_text_for_prompt(research_brief)}
</research_brief_markdown>

<research_seeds_json>
{_json_for_prompt(research_seeds)}
</research_seeds_json>

## Dependency Advisory Context

<dependency_advisory_summary>
{dependency_advisory_summary}
</dependency_advisory_summary>

## Instructions

Do not ask questions. Do not execute project code. Use static inspection only.

Identify invariants that could break only after tracing multiple interactions. Prefer tenant, auth,
authorization, session, token, webhook, billing, storage, queue/worker, OAuth/SSO, RLS/service-role,
and third-party callback invariants. Tie every invariant to enforcement points, dependent modules,
state variables, prior-art patterns, and break conditions.

## Invariant Fields

For each invariant, include:

- id: I001, I002, ...
- statement
- invariant_type
- assets_protected
- trust_boundaries
- enforcement_points
- dependent_modules
- state_variables
- break_conditions
- prior_art_refs
- evidence_files
- depth_target: 1-7
- confidence: high|medium|low
- priority: high|medium|low

## Output Contract

Return only:

<invariants_json>
[ ... JSON array with at most {MAX_INVARIANTS} items ... ]
</invariants_json>
"""


def _invariant_attempts_prompt(
    threat_model: str,
    research_brief: str,
    research_seeds: dict[str, Any],
    invariants: list[dict[str, Any]],
    execution_paths: list[dict[str, Any]],
) -> str:
    return f"""\
## Objective

Investigate bounded execution paths for deep invariant breakage in the repository mounted read-only at
`{REPO_MOUNT}`.

## Threat Model

<threat_model>
{_text_for_prompt(threat_model)}
</threat_model>

## First-Pass Research Brief

<research_brief_markdown>
{_text_for_prompt(research_brief)}
</research_brief_markdown>

<research_seeds_json>
{_json_for_prompt(research_seeds)}
</research_seeds_json>

## Invariants

<invariants_json>
{_json_for_prompt(invariants)}
</invariants_json>

## Deterministic Execution Paths

<execution_paths_json>
{_json_for_prompt(execution_paths)}
</execution_paths_json>

## Instructions

Do not ask questions. Do not execute project code. Use static inspection only.

Use only the provided invariants and execution paths as the work queue. Inspect the concrete files and
symbols needed to support or falsify each path. Trace state transitions at depth: how identity,
tenant, role, token, balance, ownership, webhook authenticity, or service authority changes across
modules. Do not redo broad mapping.

## Attempt Fields

For each attempt, include:

- id: IA001, IA002, ...
- invariant_id
- execution_path_id
- status: supported|partially_supported|falsified|blocked
- depth_reached
- inspected_files
- state_transitions_checked
- candidate_breakpoints
- observed_controls
- exploit_primitives
- chaining_opportunities
- blockers
- evidence
- residual_uncertainty

## Output Contract

Return only:

<invariant_attempts_json>
[ ... JSON array ... ]
</invariant_attempts_json>
"""


def _exploit_primitives_prompt(
    findings: list[dict[str, Any]],
    attempts: list[dict[str, Any]],
    invariant_attempts: list[dict[str, Any]] | None = None,
) -> str:
    invariant_attempts_section = (
        f"""\
## Deep Invariant Attempts

<invariant_attempts_json>
{_json_for_prompt(invariant_attempts)}
</invariant_attempts_json>

"""
        if invariant_attempts
        else ""
    )
    return f"""\
## Objective

Extract concrete exploit primitives from the initial findings and research attempts for the
repository mounted read-only at `{REPO_MOUNT}`.

## Initial Candidate Findings

<findings_json>
{_json_for_prompt(findings)}
</findings_json>

## Research Attempts

<research_attempts_json>
{_json_for_prompt(attempts)}
</research_attempts_json>

{invariant_attempts_section}\
## Instructions

Do not ask questions. Do not execute project code. Use static inspection only.

An exploit primitive is a specific attacker capability supported by source evidence, such as
obtaining another tenant's identifier, invoking a privileged action, bypassing a webhook signature,
writing an unsafe field, reaching an SSRF sink, or escalating a token scope. Do not include generic
claims without concrete source evidence. Mark weak or uncertain primitives explicitly.
Treat supported invariant attempts as high-priority sources for exploit primitives. Preserve
invariant_id and execution_path_id in `source_ids` when relevant.

## Primitive Fields

For each primitive, include:

- id: P001, P002, ...
- source_ids: finding or attempt ids that support this primitive
- capability_gained
- preconditions
- reachable_surface
- evidence_files
- evidence
- confidence: high|medium|low
- impact_if_combined
- falsification_notes

## Output Contract

Return only:

<exploit_primitives_json>
[ ... JSON array ... ]
</exploit_primitives_json>
"""


def _daisy_chains_prompt(
    threat_model: str,
    findings: list[dict[str, Any]],
    primitives: list[dict[str, Any]],
    chain_candidates: list[dict[str, Any]],
) -> str:
    return f"""\
## Objective

Rank and explain daisy-chain attack paths from precomputed chain candidates for the repository
mounted read-only at `{REPO_MOUNT}`.

## Threat Model

<threat_model>
{_text_for_prompt(threat_model)}
</threat_model>

## Initial Candidate Findings

<findings_json>
{_json_for_prompt(findings)}
</findings_json>

## Exploit Primitives

<exploit_primitives_json>
{_json_for_prompt(primitives)}
</exploit_primitives_json>

## Precomputed Chain Candidates

<chain_candidates_json>
{_json_for_prompt(chain_candidates)}
</chain_candidates_json>

## Instructions

Do not ask questions. Do not inspect the repository. Do not execute project code. Use only the
provided findings, exploit primitives, and precomputed chain candidates.

Your job is to reuse prior evidence, not recreate the investigation. Convert only the strongest
supported chain candidates into final daisy chains. Do not invent new primitives, new source
evidence, or new chain paths outside `chain_candidates_json`.

Hard limits:

- Do not enumerate all primitive combinations.
- Do not create chains that are not present in `chain_candidates_json`.
- Return at most {MAX_DAISY_CHAINS} chains.
- Each chain may have at most {MAX_DAISY_CHAIN_STEPS} ordered steps.
- Prefer high- and medium-confidence primitives with concrete evidence.
- If no well-supported candidate exists, return [].
- Prefer missing weak/speculative chains over producing a large graph.

Include blocked and falsified links only when they explain why an otherwise strong chain should be
deprioritized. Triage needs the best supported chains, not an exhaustive search tree.

## Daisy Chain Fields

For each chain, include:

- id: D001, D002, ...
- title
- attacker_start
- ordered_steps: list of objects with primitive_id, action, capability_before, capability_after, evidence
- prerequisites
- blocked_links
- falsified_links
- resulting_impact
- affected_assets
- confidence: high|medium|low

## Output Contract

Return only:

<daisy_chains_json>
[ ... JSON array with at most {MAX_DAISY_CHAINS} items ... ]
</daisy_chains_json>
"""


def _exploit_chains_prompt(
    threat_model: str,
    findings: list[dict[str, Any]],
    primitives: list[dict[str, Any]],
    daisy_chains: list[dict[str, Any]],
) -> str:
    return f"""\
## Objective

Synthesize exploit chains and additional high-signal findings from the autoresearch artifacts for
the repository mounted read-only at `{REPO_MOUNT}`.

## Threat Model

<threat_model>
{_text_for_prompt(threat_model)}
</threat_model>

## Initial Candidate Findings

<findings_json>
{_json_for_prompt(findings)}
</findings_json>

## Exploit Primitives

<exploit_primitives_json>
{_json_for_prompt(primitives)}
</exploit_primitives_json>

## Daisy Chains

<daisy_chains_json>
{_json_for_prompt(daisy_chains)}
</daisy_chains_json>

## Instructions

Do not ask questions. Do not execute project code. Use static inspection only.

Produce exploit-chain records for the strongest supported paths. Then emit any new or materially
stronger findings as standard PITHOS finding objects. A new finding must include concrete source
evidence and the `github_advisory` object. Do not duplicate an initial finding unless the chain
materially changes exploitability or impact.

## Exploit Chain Fields

For each exploit chain, include:

- id: C001, C002, ...
- title
- source_chain_ids
- steps
- evidence_files
- exploitability
- impact
- confidence: high|medium|low
- recommended_verification: structured object with persona, setup, entrypoint, payloads,
  expected_vulnerable_signal, expected_safe_signal, artifacts_to_capture, and blockers

## Output Contract

Return only:

<exploit_chains_json>
[ ... JSON array ... ]
</exploit_chains_json>
<research_findings_json>
[ ... JSON array of PITHOS findings, each including github_advisory ... ]
</research_findings_json>

If a chain produces a new or stronger finding, copy the relevant structured
`recommended_verification` object onto that finding so runtime verification can replay it.

{_GITHUB_ADVISORY_SCHEMA}
"""


def _triage_prompt(
    threat_model: str,
    findings: list[dict[str, Any]],
    votes: int,
    dependency_advisory_summary: str,
    research_context: str = "",
) -> str:
    research_section = (
        f"""\
## Autoresearch and Daisy-Chain Context

<research_context_json>
{research_context}
</research_context_json>

"""
        if research_context
        else ""
    )
    return f"""\
## Objective

Triage the following static security findings for the repository mounted read-only at `{REPO_MOUNT}`.

## Threat Model

<threat_model>
{_text_for_prompt(threat_model)}
</threat_model>

## Dependency Advisory Context

<dependency_advisory_summary>
{dependency_advisory_summary}
</dependency_advisory_summary>

{research_section}\
## Candidate Findings

<findings_json>
{_json_for_prompt(findings)}
</findings_json>

## Instructions

Do not ask questions. Do not execute project code. Use static inspection only.
Apply {votes} independent reasoning passes internally per finding, then provide one final verdict.
If evidence is insufficient, mark inconclusive rather than asking the user.
For dependency-advisory findings, separate known advisory existence from repo-specific reachability.
Mark reachability unknown when the repository evidence does not prove the vulnerable code path is used.

## Triage Fields

For each finding, decide:

- verdict: confirmed|inconclusive|false_positive
- severity: critical|high|medium|low
- confidence: high|medium|low
- reasoning
- evidence
- residual_uncertainty
- recommended_next_step (no patch/diff)

Preserve these fields from the candidate finding whenever present:

- title
- summary
- category
- files
- exploit_scenario
- recommendation
- assumptions
- github_advisory
- recommended_verification

## Output Contract

Return only:

<triage_json>
{{ "findings": [ ... ], "summary": {{ ... }} }}
</triage_json>
<triage_markdown>
...human-readable markdown...
</triage_markdown>

The <triage_json> tag is mandatory. If there are no findings, return
{{ "findings": [], "summary": {{ "confirmed": 0, "inconclusive": 0, "false_positive": 0 }} }}.
"""


def _repair_prompt(tag: str, previous_text: str, context: dict[str, Any] | None = None) -> str:
    context_text = _json_for_prompt(context or {})
    previous_text = _text_for_prompt(previous_text)
    if tag in _RESEARCH_JSON_TAGS:
        extra_schema = _GITHUB_ADVISORY_SCHEMA if tag == "research_findings_json" else ""
        return f"""\
## Objective

The previous autoresearch stage did not emit the required machine-readable artifact.
Reformat the previous answer into the exact artifact below.

## Rules

- Use only the previous answer and context.
- Do not invent unsupported research artifacts or findings.
- If no concrete artifact was stated, return `[]`.

## Context

<context_json>
{context_text}
</context_json>

## Previous Answer

<previous_answer>
{previous_text}
</previous_answer>

## Output Contract

Return only:

<{tag}>
[ ... JSON array ... ]
</{tag}>

{extra_schema}
"""
    if tag == "research_seeds_json":
        return f"""\
## Objective

The previous research brief did not emit the required machine-readable seed artifact.
Reformat the previous answer into the exact artifacts below.

## Rules

- Use only the previous answer and context.
- Do not invent prior art, architecture edges, or seed hypotheses that were not stated.
- If a field has no stated items, return an empty list for that field.

## Context

<context_json>
{context_text}
</context_json>

## Previous Answer

<previous_answer>
{previous_text}
</previous_answer>

## Output Contract

Return only:

<research_brief_markdown>
...human-readable markdown summary...
</research_brief_markdown>
<research_seeds_json>
{{
  "architecture_edges": [],
  "trust_boundaries": [],
  "security_invariants": [],
  "prior_art": [],
  "seed_hypotheses": [],
  "research_targets": [],
  "negative_space": []
}}
</research_seeds_json>
"""
    if tag == "env_audit_json":
        return f"""\
## Objective

The previous runtime environment audit did not emit the required machine-readable artifact.
Reformat the previous answer into the exact artifacts below.

## Rules

- Use only the previous answer and context.
- Do not invent required env vars that were not stated.

## Context

<context_json>
{context_text}
</context_json>

## Previous Answer

<previous_answer>
{previous_text}
</previous_answer>

## Output Contract

Return only:

<env_audit_json>
{{ "required_env": [ ... ], "optional_env": [ ... ], "summary": {{ ... }} }}
</env_audit_json>
<env_audit_markdown>
...human-readable markdown summary...
</env_audit_markdown>
"""
    if tag == "findings_json":
        return f"""\
## Objective

The previous static vulnerability scan did not emit the required machine-readable artifact.
Reformat the previous answer into the exact artifacts below.

## Rules

- Use only the previous answer and context.
- Do not invent findings that were not stated.
- If no concrete finding was stated, return `[]`.

## Context

<context_json>
{context_text}
</context_json>

## Previous Answer

<previous_answer>
{previous_text}
</previous_answer>

## Output Contract

Return only:

<findings_json>
[ ... JSON array of findings, each including github_advisory ... ]
</findings_json>
<findings_markdown>
...human-readable markdown summary...
</findings_markdown>

{_GITHUB_ADVISORY_SCHEMA}
"""
    if tag == "triage_json":
        return f"""\
## Objective

The previous static triage did not emit the required machine-readable artifact.
Reformat the previous answer into the exact artifacts below.

## Rules

- Use only the previous answer, candidate findings, and context.
- Do not invent verdicts that were not stated.
- If the previous answer does not clearly triage a finding, mark it inconclusive.

## Context

<context_json>
{context_text}
</context_json>

## Previous Answer

<previous_answer>
{previous_text}
</previous_answer>

## Output Contract

Return only:

<triage_json>
{{ "findings": [ ... ], "summary": {{ ... }} }}
</triage_json>
<triage_markdown>
...human-readable markdown summary...
</triage_markdown>
"""
    raise ValueError(f"unsupported repair tag: {tag}")


async def run_repo_env_audit(
    *,
    repo_path: Path,
    provider: str,
    model: str,
    agent_env: dict[str, str],
    results_dir: Path,
    pi_config_dir: Path | None = None,
    sandbox_mode: str = "docker",
    out_dir: Path | None = None,
    event_sink: EventSinkLike = NULL_EVENT_SINK,
) -> dict[str, Any]:
    repo_path = repo_path.resolve()
    backend = create_execution_backend(sandbox_mode)
    out_dir = out_dir or allocate_repo_run_dir(results_dir, repo_path)
    out_dir.mkdir(parents=True, exist_ok=True)
    repo_meta = {"path": str(repo_path), **_git_metadata(repo_path)}
    stack = _detect_stack(repo_path)

    audit_text, err = await _run_stage(
        prompt=_env_audit_prompt(repo_meta, stack),
        provider=provider,
        model=model,
        agent_env=agent_env,
        repo_path=repo_path,
        pi_config_dir=pi_config_dir,
        container_name=f"repo_{_safe_repo_name(repo_path)}_env",
        transcript_path=out_dir / "env_audit_transcript.jsonl",
        progress_prefix="[repo:env]",
        primary_tag="env_audit_json",
        allow_web=False,
        backend=backend,
        event_sink=event_sink,
    )
    audit_value, _audit_source = _extract_json_artifact(audit_text, "env_audit_json")
    if audit_value is _MISSING or not isinstance(audit_value, dict):
        repair_text, repair_err = await _run_stage(
            prompt=_repair_prompt(
                "env_audit_json",
                audit_text,
                {"repo": repo_meta, "stack": stack, "transport_error": err},
            ),
            provider=provider,
            model=model,
            agent_env=agent_env,
            repo_path=repo_path,
            pi_config_dir=pi_config_dir,
            container_name=f"repo_{_safe_repo_name(repo_path)}_env_repair",
            transcript_path=out_dir / "env_audit_repair_transcript.jsonl",
            progress_prefix="[repo:env:repair]",
            primary_tag="env_audit_json",
            allow_web=False,
            tools=[],
            backend=backend,
            event_sink=event_sink,
        )
        repaired_value, _repaired_source = _extract_json_artifact(repair_text, "env_audit_json")
        if repaired_value is _MISSING or not isinstance(repaired_value, dict):
            errors = [item for item in (err, repair_err, "env_audit: missing artifact") if item]
            audit_value = {"required_env": [], "optional_env": [], "summary": {}, "errors": errors}
        else:
            audit_text = repair_text
            audit_value = repaired_value
    elif err:
        audit_value = {**audit_value, "errors": [err]}

    audit_markdown = parse_xml_tag(audit_text, "env_audit_markdown") or env_audit_markdown(
        audit_value
    )
    _write(
        out_dir / "ENV-AUDIT.json",
        json.dumps(audit_value, indent=2),
        event_sink=event_sink,
        stage="repo:env",
        artifact_type="env_audit_json",
    )
    _write(
        out_dir / "ENV-AUDIT.md",
        audit_markdown,
        event_sink=event_sink,
        stage="repo:env",
        artifact_type="env_audit_markdown",
    )
    return audit_value


async def _run_stage(
    *,
    prompt: str,
    provider: str,
    model: str,
    agent_env: dict[str, str],
    repo_path: Path,
    pi_config_dir: Path | None,
    container_name: str,
    transcript_path: Path,
    progress_prefix: str,
    primary_tag: str,
    max_resume_attempts: int = 3,
    allow_web: bool = False,
    tools: list[str] | None = None,
    backend: ExecutionBackend | None = None,
    event_sink: EventSinkLike = NULL_EVENT_SINK,
) -> tuple[str, str | None]:
    runner = backend or create_execution_backend("docker")
    stage = _stage_id(progress_prefix)
    start = time.time()
    event_sink.emit(
        "stage_started",
        {
            "primary_tag": primary_tag,
            "transcript_path": str(transcript_path),
            "sandbox_stage_name": container_name,
        },
        stage=stage,
    )
    try:
        text, error = await runner.run_stage(
            prompt=prompt,
            provider=provider,
            model=model,
            agent_env=agent_env,
            repo_path=repo_path,
            pi_config_dir=pi_config_dir,
            stage_name=container_name,
            transcript_path=transcript_path,
            progress_prefix=progress_prefix,
            primary_tag=primary_tag,
            max_resume_attempts=max_resume_attempts,
            system_prompt=_stage_system_prompt(allow_web=allow_web),
            allow_web=allow_web,
            tools=tools,
            event_sink=event_sink,
        )
    except Exception as e:
        event_sink.emit(
            "stage_failed",
            {
                "primary_tag": primary_tag,
                "elapsed_s": time.time() - start,
                "error_type": type(e).__name__,
                "error": str(e),
            },
            stage=stage,
        )
        raise
    event_sink.emit(
        "stage_finished",
        {
            "primary_tag": primary_tag,
            "status": "completed_with_error" if error else "completed",
            "elapsed_s": time.time() - start,
            "error": error,
        },
        stage=stage,
    )
    return text, error


async def _run_research_json_stage(
    *,
    tag: str,
    prompt: str,
    provider: str,
    model: str,
    agent_env: dict[str, str],
    repo_path: Path,
    pi_config_dir: Path | None,
    container_name: str,
    transcript_path: Path,
    progress_prefix: str,
    allow_web: bool,
    backend: ExecutionBackend,
    event_sink: EventSinkLike,
    repair_context: dict[str, Any],
    max_resume_attempts: int = 0,
    tools: list[str] | None = None,
) -> tuple[list[dict[str, Any]], str, list[str]]:
    text, err = await _run_stage(
        prompt=prompt,
        provider=provider,
        model=model,
        agent_env=agent_env,
        repo_path=repo_path,
        pi_config_dir=pi_config_dir,
        container_name=container_name,
        transcript_path=transcript_path,
        progress_prefix=progress_prefix,
        primary_tag=tag,
        max_resume_attempts=max_resume_attempts,
        allow_web=allow_web,
        tools=tools,
        backend=backend,
        event_sink=event_sink,
    )
    value, _source = _extract_json_artifact(text, tag)
    if value is not _MISSING and isinstance(value, list):
        errors = [f"{tag}: {err}"] if err else []
        return value, text, errors
    if _is_resource_exhaustion_error(err):
        return [], text, [f"{tag}: {err}"]

    repair_text, repair_err = await _run_stage(
        prompt=_repair_prompt(tag, text, repair_context),
        provider=provider,
        model=model,
        agent_env=agent_env,
        repo_path=repo_path,
        pi_config_dir=pi_config_dir,
        container_name=f"{container_name}_repair",
        transcript_path=transcript_path.with_name(
            transcript_path.name.removesuffix(".jsonl") + "_repair.jsonl"
        ),
        progress_prefix=progress_prefix.removesuffix("]") + ":repair]",
        primary_tag=tag,
        max_resume_attempts=0,
        allow_web=False,
        tools=[],
        backend=backend,
        event_sink=event_sink,
    )
    repaired_value, _repaired_source = _extract_json_artifact(repair_text, tag)
    if repaired_value is not _MISSING and isinstance(repaired_value, list):
        errors = [f"{tag}: {item}" for item in (err, repair_err) if item]
        return repaired_value, repair_text, errors

    errors = [f"{tag}: missing or invalid artifact"]
    if err:
        errors.insert(0, f"{tag}: {err}")
    if repair_err:
        errors.insert(-1, f"{tag}_repair: {repair_err}")
    return [], repair_text, errors


async def _run_research_brief_stage(
    *,
    repo_meta: dict[str, Any],
    stack: dict[str, Any],
    threat_model: str,
    dependency_advisory_summary: str,
    provider: str,
    model: str,
    agent_env: dict[str, str],
    repo_path: Path,
    pi_config_dir: Path | None,
    safe_repo_name: str,
    out_dir: Path,
    allow_web: bool,
    backend: ExecutionBackend,
    event_sink: EventSinkLike,
    runtime_feedback: dict[str, Any] | None = None,
) -> tuple[str, dict[str, Any], list[str]]:
    text, err = await _run_stage(
        prompt=_research_brief_prompt(
            repo_meta,
            stack,
            threat_model,
            dependency_advisory_summary,
            runtime_feedback=runtime_feedback,
        ),
        provider=provider,
        model=model,
        agent_env=agent_env,
        repo_path=repo_path,
        pi_config_dir=pi_config_dir,
        container_name=f"repo_{safe_repo_name}_research_brief",
        transcript_path=out_dir / "research_brief_transcript.jsonl",
        progress_prefix="[repo:research:brief]",
        primary_tag="research_seeds_json",
        allow_web=allow_web,
        backend=backend,
        event_sink=event_sink,
    )
    brief = parse_xml_tag(text, "research_brief_markdown") or text
    seeds_value, _source = _extract_json_artifact(text, "research_seeds_json")
    if seeds_value is not _MISSING and isinstance(seeds_value, dict):
        seeds = _normalize_research_seeds(seeds_value)
        errors = [f"research_seeds_json: {err}"] if err else []
        return brief, seeds, errors
    if _is_resource_exhaustion_error(err):
        errors = [f"research_seeds_json: {err}"]
        return brief, _empty_research_seeds(errors), errors

    repair_text, repair_err = await _run_stage(
        prompt=_repair_prompt(
            "research_seeds_json",
            text,
            {
                "repo": repo_meta,
                "stack": stack,
                "threat_model": threat_model[:4000],
                "transport_error": err,
            },
        ),
        provider=provider,
        model=model,
        agent_env=agent_env,
        repo_path=repo_path,
        pi_config_dir=pi_config_dir,
        container_name=f"repo_{safe_repo_name}_research_brief_repair",
        transcript_path=out_dir / "research_brief_repair_transcript.jsonl",
        progress_prefix="[repo:research:brief:repair]",
        primary_tag="research_seeds_json",
        max_resume_attempts=0,
        allow_web=False,
        tools=[],
        backend=backend,
        event_sink=event_sink,
    )
    repaired_brief = parse_xml_tag(repair_text, "research_brief_markdown") or brief
    repaired_value, _repaired_source = _extract_json_artifact(repair_text, "research_seeds_json")
    if repaired_value is not _MISSING and isinstance(repaired_value, dict):
        errors = [f"research_seeds_json: {item}" for item in (err, repair_err) if item]
        return repaired_brief, _normalize_research_seeds(repaired_value), errors

    errors = ["research_seeds_json: missing or invalid artifact"]
    if err:
        errors.insert(0, f"research_seeds_json: {err}")
    if repair_err:
        errors.insert(-1, f"research_seeds_json_repair: {repair_err}")
    return repaired_brief, _empty_research_seeds(errors), errors


async def _run_autoresearch(
    *,
    threat_model: str,
    research_brief: str,
    research_seeds: dict[str, Any],
    research_brief_errors: list[str] | None = None,
    findings: list[dict[str, Any]],
    dependency_advisory_summary: str,
    provider: str,
    model: str,
    agent_env: dict[str, str],
    repo_path: Path,
    pi_config_dir: Path | None,
    safe_repo_name: str,
    out_dir: Path,
    allow_web: bool,
    backend: ExecutionBackend,
    event_sink: EventSinkLike,
) -> dict[str, Any]:
    research: dict[str, Any] = {
        "research_brief": research_brief,
        "research_seeds": research_seeds,
        "invariants": [],
        "execution_paths": [],
        "invariant_attempts": [],
        "hypotheses": [],
        "attempts": [],
        "exploit_primitives": [],
        "chain_candidates": [],
        "daisy_chains": [],
        "exploit_chains": [],
        "research_findings": [],
        "errors": list(research_brief_errors or []),
    }

    invariants, _text, stage_errors = await _run_research_json_stage(
        tag="invariants_json",
        prompt=_invariants_prompt(
            threat_model,
            research_brief,
            research_seeds,
            dependency_advisory_summary,
        ),
        provider=provider,
        model=model,
        agent_env=agent_env,
        repo_path=repo_path,
        pi_config_dir=pi_config_dir,
        container_name=f"repo_{safe_repo_name}_invariants",
        transcript_path=out_dir / "invariants_transcript.jsonl",
        progress_prefix="[repo:research:invariants]",
        allow_web=allow_web,
        backend=backend,
        event_sink=event_sink,
        repair_context={"research_seeds": research_seeds, "threat_model": threat_model[:4000]},
    )
    invariants = _rank_invariants(invariants)[:MAX_INVARIANTS]
    research["invariants"] = invariants
    research["errors"].extend(stage_errors)
    _write(
        out_dir / "INVARIANTS.json",
        json.dumps(invariants, indent=2),
        event_sink=event_sink,
        stage="repo:research:invariants",
        artifact_type="invariants_json",
    )

    execution_paths, execution_path_selection = _execution_paths_from_invariants(
        invariants,
        research_seeds,
    )
    research["execution_paths"] = execution_paths
    research["execution_path_selection"] = execution_path_selection
    _write(
        out_dir / "EXECUTION-PATHS.json",
        json.dumps(execution_paths, indent=2),
        event_sink=event_sink,
        stage="repo:research:paths",
        artifact_type="execution_paths_json",
    )

    invariant_attempts, _text, stage_errors = await _run_research_json_stage(
        tag="invariant_attempts_json",
        prompt=_invariant_attempts_prompt(
            threat_model,
            research_brief,
            research_seeds,
            invariants,
            execution_paths,
        ),
        provider=provider,
        model=model,
        agent_env=agent_env,
        repo_path=repo_path,
        pi_config_dir=pi_config_dir,
        container_name=f"repo_{safe_repo_name}_invariant_attempts",
        transcript_path=out_dir / "invariant_attempts_transcript.jsonl",
        progress_prefix="[repo:research:invariant-attempts]",
        allow_web=allow_web,
        backend=backend,
        event_sink=event_sink,
        repair_context={"invariants": invariants, "execution_paths": execution_paths},
    )
    research["invariant_attempts"] = invariant_attempts
    research["errors"].extend(stage_errors)
    _write(
        out_dir / "INVARIANT-ATTEMPTS.json",
        json.dumps(invariant_attempts, indent=2),
        event_sink=event_sink,
        stage="repo:research:invariant-attempts",
        artifact_type="invariant_attempts_json",
    )

    hypotheses, _text, stage_errors = await _run_research_json_stage(
        tag="research_hypotheses_json",
        prompt=_research_hypotheses_prompt(
            threat_model,
            findings,
            dependency_advisory_summary,
            research_brief,
            research_seeds,
            invariants,
            execution_paths,
            invariant_attempts,
        ),
        provider=provider,
        model=model,
        agent_env=agent_env,
        repo_path=repo_path,
        pi_config_dir=pi_config_dir,
        container_name=f"repo_{safe_repo_name}_research_hypotheses",
        transcript_path=out_dir / "research_hypotheses_transcript.jsonl",
        progress_prefix="[repo:research:hypotheses]",
        allow_web=allow_web,
        backend=backend,
        event_sink=event_sink,
        repair_context={
            "findings": findings,
            "invariants": invariants,
            "execution_paths": execution_paths,
            "invariant_attempts": invariant_attempts,
            "threat_model": threat_model[:4000],
        },
    )
    research["hypotheses"] = hypotheses
    research["errors"].extend(stage_errors)
    _write(
        out_dir / "RESEARCH-HYPOTHESES.json",
        json.dumps(hypotheses, indent=2),
        event_sink=event_sink,
        stage="repo:research:hypotheses",
        artifact_type="research_hypotheses_json",
    )

    attempts, _text, stage_errors = await _run_research_json_stage(
        tag="research_attempts_json",
        prompt=_research_attempts_prompt(
            threat_model,
            findings,
            hypotheses,
            dependency_advisory_summary,
            research_brief,
            research_seeds,
        ),
        provider=provider,
        model=model,
        agent_env=agent_env,
        repo_path=repo_path,
        pi_config_dir=pi_config_dir,
        container_name=f"repo_{safe_repo_name}_research_attempts",
        transcript_path=out_dir / "research_attempts_transcript.jsonl",
        progress_prefix="[repo:research:attempts]",
        allow_web=allow_web,
        backend=backend,
        event_sink=event_sink,
        repair_context={
            "hypotheses": hypotheses,
            "findings": findings,
            "invariant_attempts": invariant_attempts,
        },
    )
    research["attempts"] = attempts
    research["errors"].extend(stage_errors)
    _write(
        out_dir / "RESEARCH-ATTEMPTS.json",
        json.dumps(attempts, indent=2),
        event_sink=event_sink,
        stage="repo:research:attempts",
        artifact_type="research_attempts_json",
    )

    primitives, _text, stage_errors = await _run_research_json_stage(
        tag="exploit_primitives_json",
        prompt=_exploit_primitives_prompt(findings, attempts, invariant_attempts),
        provider=provider,
        model=model,
        agent_env=agent_env,
        repo_path=repo_path,
        pi_config_dir=pi_config_dir,
        container_name=f"repo_{safe_repo_name}_exploit_primitives",
        transcript_path=out_dir / "exploit_primitives_transcript.jsonl",
        progress_prefix="[repo:research:primitives]",
        allow_web=allow_web,
        backend=backend,
        event_sink=event_sink,
        repair_context={
            "attempts": attempts,
            "invariant_attempts": invariant_attempts,
            "findings": findings,
        },
    )
    research["exploit_primitives"] = primitives
    research["errors"].extend(stage_errors)
    _write(
        out_dir / "EXPLOIT-PRIMITIVES.json",
        json.dumps(primitives, indent=2),
        event_sink=event_sink,
        stage="repo:research:primitives",
        artifact_type="exploit_primitives_json",
    )

    daisy_primitives, daisy_selection = _rank_primitives_for_daisy_chaining(primitives)
    research["daisy_selection"] = daisy_selection
    _write(
        out_dir / "DAISY-PRIMITIVES.json",
        json.dumps(daisy_primitives, indent=2),
        event_sink=event_sink,
        stage="repo:research:daisy",
        artifact_type="daisy_primitives_json",
    )

    chain_candidates, chain_candidate_selection = _chain_candidates_from_primitives(
        daisy_primitives
    )
    research["chain_candidates"] = chain_candidates
    research["chain_candidate_selection"] = chain_candidate_selection
    _write(
        out_dir / "CHAIN-CANDIDATES.json",
        json.dumps(chain_candidates, indent=2),
        event_sink=event_sink,
        stage="repo:research:daisy",
        artifact_type="chain_candidates_json",
    )

    daisy_chains, _text, stage_errors = await _run_research_json_stage(
        tag="daisy_chains_json",
        prompt=_daisy_chains_prompt(
            threat_model,
            findings,
            daisy_primitives,
            chain_candidates,
        ),
        provider=provider,
        model=model,
        agent_env=agent_env,
        repo_path=repo_path,
        pi_config_dir=pi_config_dir,
        container_name=f"repo_{safe_repo_name}_daisy_chains",
        transcript_path=out_dir / "daisy_chains_transcript.jsonl",
        progress_prefix="[repo:research:daisy]",
        allow_web=allow_web,
        backend=backend,
        event_sink=event_sink,
        repair_context={
            "primitives": daisy_primitives,
            "chain_candidates": chain_candidates,
            "findings": findings,
        },
        tools=[],
    )
    daisy_chains = _bounded_daisy_chains(daisy_chains)
    research["daisy_chains"] = daisy_chains
    research["errors"].extend(stage_errors)
    _write(
        out_dir / "DAISY-CHAINS.json",
        json.dumps(daisy_chains, indent=2),
        event_sink=event_sink,
        stage="repo:research:daisy",
        artifact_type="daisy_chains_json",
    )

    exploit_chains, chain_text, stage_errors = await _run_research_json_stage(
        tag="exploit_chains_json",
        prompt=_exploit_chains_prompt(threat_model, findings, primitives, daisy_chains),
        provider=provider,
        model=model,
        agent_env=agent_env,
        repo_path=repo_path,
        pi_config_dir=pi_config_dir,
        container_name=f"repo_{safe_repo_name}_exploit_chains",
        transcript_path=out_dir / "exploit_chains_transcript.jsonl",
        progress_prefix="[repo:research:chains]",
        allow_web=allow_web,
        backend=backend,
        event_sink=event_sink,
        repair_context={"primitives": primitives, "daisy_chains": daisy_chains},
    )
    research["exploit_chains"] = exploit_chains
    research["errors"].extend(stage_errors)
    _write(
        out_dir / "EXPLOIT-CHAINS.json",
        json.dumps(exploit_chains, indent=2),
        event_sink=event_sink,
        stage="repo:research:chains",
        artifact_type="exploit_chains_json",
    )

    research_findings_value, _source = _extract_json_artifact(chain_text, "research_findings_json")
    research_findings = (
        _normalize_findings(research_findings_value)
        if isinstance(research_findings_value, list)
        else []
    )
    if not isinstance(research_findings_value, list):
        research["errors"].append("research_findings_json: missing or invalid artifact")
    research["research_findings"] = research_findings
    _write(
        out_dir / "RESEARCH-FINDINGS.json",
        json.dumps(research_findings, indent=2),
        event_sink=event_sink,
        stage="repo:research:chains",
        artifact_type="research_findings_json",
    )

    return research


async def run_repo_static(
    *,
    repo_path: Path,
    provider: str,
    model: str,
    agent_env: dict[str, str],
    results_dir: Path,
    pi_config_dir: Path | None = None,
    votes: int = DEFAULT_REPO_VOTES,
    max_findings: int = 12,
    allow_web: bool = False,
    collect_advisories: bool = True,
    sandbox_mode: str = "docker",
    out_dir: Path | None = None,
    runtime_feedback: dict[str, Any] | None = None,
    event_sink: EventSinkLike = NULL_EVENT_SINK,
) -> RepoRunResult:
    start = time.time()
    repo_path = repo_path.resolve()
    backend = create_execution_backend(sandbox_mode)
    out_dir = out_dir or allocate_repo_run_dir(results_dir, repo_path)
    out_dir.mkdir(parents=True, exist_ok=True)

    errors: list[str] = []
    repo_meta = {"path": str(repo_path), **_git_metadata(repo_path)}
    stack = _detect_stack(repo_path)
    advisory_report = collect_dependency_advisories(repo_path, enabled=collect_advisories)
    advisory_summary = advisory_prompt_summary(advisory_report)
    _write(
        out_dir / "DEPENDENCY-ADVISORIES.json",
        json.dumps(advisory_report.to_dict(), indent=2),
        event_sink=event_sink,
        stage="repo:preflight",
        artifact_type="dependency_advisories_json",
    )
    _write(
        out_dir / "DEPENDENCY-ADVISORIES.md",
        advisory_markdown(advisory_report),
        event_sink=event_sink,
        stage="repo:preflight",
        artifact_type="dependency_advisories_markdown",
    )
    _write(
        out_dir / "preflight.json",
        json.dumps(
            {
                "repo": repo_meta,
                "stack": stack,
                "provider": provider,
                "sandbox_mode": sandbox_mode,
                "web_search": allow_web,
                "advisories": {
                    "enabled": collect_advisories,
                    "status": advisory_report.status,
                    "counts": advisory_report.to_dict()["counts"],
                },
            },
            indent=2,
        ),
        event_sink=event_sink,
        stage="repo:preflight",
        artifact_type="preflight",
    )

    threat_text, err = await _run_stage(
        prompt=_threat_prompt(repo_meta, stack),
        provider=provider,
        model=model,
        agent_env=agent_env,
        repo_path=repo_path,
        pi_config_dir=pi_config_dir,
        container_name=f"repo_{_safe_repo_name(repo_path)}_threat",
        transcript_path=out_dir / "threat_model_transcript.jsonl",
        progress_prefix="[repo:threat]",
        primary_tag="threat_model_markdown",
        allow_web=allow_web,
        backend=backend,
        event_sink=event_sink,
    )
    if err:
        errors.append(f"threat_model: {err}")
    threat_model = parse_xml_tag(threat_text, "threat_model_markdown") or threat_text
    _write(
        out_dir / "THREAT_MODEL.md",
        threat_model,
        event_sink=event_sink,
        stage="repo:threat",
        artifact_type="threat_model",
    )

    research_brief, research_seeds, research_brief_errors = await _run_research_brief_stage(
        repo_meta=repo_meta,
        stack=stack,
        threat_model=threat_model,
        dependency_advisory_summary=advisory_summary,
        provider=provider,
        model=model,
        agent_env=agent_env,
        repo_path=repo_path,
        pi_config_dir=pi_config_dir,
        safe_repo_name=_safe_repo_name(repo_path),
        out_dir=out_dir,
        allow_web=allow_web,
        backend=backend,
        event_sink=event_sink,
        runtime_feedback=runtime_feedback,
    )
    _write(
        out_dir / "RESEARCH-BRIEF.md",
        research_brief,
        event_sink=event_sink,
        stage="repo:research:brief",
        artifact_type="research_brief_markdown",
    )
    _write(
        out_dir / "RESEARCH-SEEDS.json",
        json.dumps(research_seeds, indent=2),
        event_sink=event_sink,
        stage="repo:research:brief",
        artifact_type="research_seeds_json",
    )

    scan_text, err = await _run_stage(
        prompt=_scan_prompt(
            threat_model,
            max_findings,
            advisory_summary,
            research_brief,
            research_seeds,
            runtime_feedback=runtime_feedback,
        ),
        provider=provider,
        model=model,
        agent_env=agent_env,
        repo_path=repo_path,
        pi_config_dir=pi_config_dir,
        container_name=f"repo_{_safe_repo_name(repo_path)}_scan",
        transcript_path=out_dir / "vuln_scan_transcript.jsonl",
        progress_prefix="[repo:scan]",
        primary_tag="findings_json",
        allow_web=allow_web,
        backend=backend,
        event_sink=event_sink,
    )
    if err:
        errors.append(f"vuln_scan: {err}")
    findings_value, _findings_source = _extract_json_artifact(scan_text, "findings_json")
    if findings_value is _MISSING or not isinstance(findings_value, list):
        repair_text, repair_err = await _run_stage(
            prompt=_repair_prompt(
                "findings_json",
                scan_text,
                {
                    "max_findings": max_findings,
                    "threat_model": threat_model[:4000],
                    "research_brief": research_brief[:4000],
                    "research_seeds": research_seeds,
                },
            ),
            provider=provider,
            model=model,
            agent_env=agent_env,
            repo_path=repo_path,
            pi_config_dir=pi_config_dir,
            container_name=f"repo_{_safe_repo_name(repo_path)}_scan_repair",
            transcript_path=out_dir / "vuln_scan_repair_transcript.jsonl",
            progress_prefix="[repo:scan:repair]",
            primary_tag="findings_json",
            allow_web=False,
            tools=[],
            backend=backend,
            event_sink=event_sink,
        )
        repaired_value, _repaired_source = _extract_json_artifact(repair_text, "findings_json")
        if repaired_value is _MISSING or not isinstance(repaired_value, list):
            if repair_err:
                errors.append(f"vuln_scan_repair: {repair_err}")
            errors.append("vuln_scan: missing or invalid <findings_json> artifact")
            findings = []
        else:
            scan_text = repair_text
            findings = repaired_value
    else:
        findings = findings_value
    findings = _normalize_findings(findings)
    findings_markdown = parse_xml_tag(scan_text, "findings_markdown") or scan_text
    research = await _run_autoresearch(
        threat_model=threat_model,
        research_brief=research_brief,
        research_seeds=research_seeds,
        research_brief_errors=research_brief_errors,
        findings=findings,
        dependency_advisory_summary=advisory_summary,
        provider=provider,
        model=model,
        agent_env=agent_env,
        repo_path=repo_path,
        pi_config_dir=pi_config_dir,
        safe_repo_name=_safe_repo_name(repo_path),
        out_dir=out_dir,
        allow_web=allow_web,
        backend=backend,
        event_sink=event_sink,
    )
    findings = _merge_candidate_findings(findings, research["research_findings"])
    if research["research_findings"]:
        findings_markdown = (
            findings_markdown.rstrip()
            + "\n\n## Autoresearch Findings\n\n"
            + "Additional chain-derived findings were added to `VULN-FINDINGS.json`.\n"
        )
    _write(
        out_dir / "VULN-FINDINGS.json",
        json.dumps(findings, indent=2),
        event_sink=event_sink,
        stage="repo:scan",
        artifact_type="findings_json",
    )
    _write(
        out_dir / "VULN-FINDINGS.md",
        findings_markdown,
        event_sink=event_sink,
        stage="repo:scan",
        artifact_type="findings_markdown",
    )

    triage_text, err = await _run_stage(
        prompt=_triage_prompt(
            threat_model,
            findings,
            votes,
            advisory_summary,
            research_context=_research_context_summary(research),
        ),
        provider=provider,
        model=model,
        agent_env=agent_env,
        repo_path=repo_path,
        pi_config_dir=pi_config_dir,
        container_name=f"repo_{_safe_repo_name(repo_path)}_triage",
        transcript_path=out_dir / "triage_transcript.jsonl",
        progress_prefix="[repo:triage]",
        primary_tag="triage_json",
        allow_web=allow_web,
        backend=backend,
        event_sink=event_sink,
    )
    if err:
        errors.append(f"triage: {err}")
    triage_value, _triage_source = _extract_json_artifact(triage_text, "triage_json")
    if triage_value is _MISSING or not isinstance(triage_value, dict):
        repair_text, repair_err = await _run_stage(
            prompt=_repair_prompt(
                "triage_json",
                triage_text,
                {
                    "candidate_findings": findings,
                    "votes": votes,
                    "threat_model": threat_model[:4000],
                },
            ),
            provider=provider,
            model=model,
            agent_env=agent_env,
            repo_path=repo_path,
            pi_config_dir=pi_config_dir,
            container_name=f"repo_{_safe_repo_name(repo_path)}_triage_repair",
            transcript_path=out_dir / "triage_repair_transcript.jsonl",
            progress_prefix="[repo:triage:repair]",
            primary_tag="triage_json",
            allow_web=False,
            tools=[],
            backend=backend,
            event_sink=event_sink,
        )
        repaired_value, _repaired_source = _extract_json_artifact(repair_text, "triage_json")
        if repaired_value is _MISSING or not isinstance(repaired_value, dict):
            if repair_err:
                errors.append(f"triage_repair: {repair_err}")
            errors.append("triage: missing or invalid <triage_json> artifact")
            triage = {"findings": [], "summary": {}}
        else:
            triage_text = repair_text
            triage = repaired_value
    else:
        triage = triage_value
    triage = _merge_triage_with_findings(triage, findings)
    triage_markdown = parse_xml_tag(triage_text, "triage_markdown") or triage_text
    _write(
        out_dir / "TRIAGE.json",
        json.dumps(triage, indent=2),
        event_sink=event_sink,
        stage="repo:triage",
        artifact_type="triage_json",
    )
    _write(
        out_dir / "TRIAGE.md",
        triage_markdown,
        event_sink=event_sink,
        stage="repo:triage",
        artifact_type="triage_markdown",
    )

    status = "completed" if not errors else "completed_with_errors"
    elapsed = time.time() - start
    autoresearch_coverage = _autoresearch_coverage(research_seeds, research, findings)
    summary = {
        "status": status,
        "repo": repo_meta,
        "provider": provider,
        "model": model,
        "mode": "static",
        "sandbox_mode": sandbox_mode,
        "patching": False,
        "web_search": allow_web,
        "scan_budget": {
            "max_findings": max_findings,
            "breadth_target": _finding_breadth_target(max_findings),
        },
        "advisories": {
            "enabled": collect_advisories,
            "status": advisory_report.status,
            "counts": advisory_report.to_dict()["counts"],
            "errors": advisory_report.errors,
        },
        "autoresearch": {
            "enabled": True,
            "counts": {
                "architecture_edges": len(research_seeds.get("architecture_edges", [])),
                "prior_art": len(research_seeds.get("prior_art", [])),
                "seed_hypotheses": len(research_seeds.get("seed_hypotheses", [])),
                "invariants": len(research.get("invariants", [])),
                "execution_paths": len(research.get("execution_paths", [])),
                "invariant_attempts": len(research.get("invariant_attempts", [])),
                "hypotheses": len(research["hypotheses"]),
                "attempts": len(research["attempts"]),
                "exploit_primitives": len(research["exploit_primitives"]),
                "daisy_selected_primitives": research.get("daisy_selection", {}).get(
                    "selected_primitives", 0
                ),
                "chain_candidates": len(research.get("chain_candidates", [])),
                "daisy_chains": len(research["daisy_chains"]),
                "exploit_chains": len(research["exploit_chains"]),
                "research_findings": len(research["research_findings"]),
            },
            "coverage": autoresearch_coverage,
            "errors": research["errors"],
        },
        "feedback": {
            "applied": runtime_feedback is not None,
            "input": runtime_feedback or {},
        },
        "counts": {
            "candidate_findings": len(findings),
            "triaged_findings": len(triage.get("findings", []))
            if isinstance(triage.get("findings"), list)
            else 0,
        },
        "errors": errors,
        "elapsed_s": elapsed,
        "artifacts": {
            "threat_model": "THREAT_MODEL.md",
            "dependency_advisories_json": "DEPENDENCY-ADVISORIES.json",
            "dependency_advisories_markdown": "DEPENDENCY-ADVISORIES.md",
            "research_brief_markdown": "RESEARCH-BRIEF.md",
            "research_seeds_json": "RESEARCH-SEEDS.json",
            "invariants_json": "INVARIANTS.json",
            "execution_paths_json": "EXECUTION-PATHS.json",
            "invariant_attempts_json": "INVARIANT-ATTEMPTS.json",
            "research_hypotheses_json": "RESEARCH-HYPOTHESES.json",
            "research_attempts_json": "RESEARCH-ATTEMPTS.json",
            "exploit_primitives_json": "EXPLOIT-PRIMITIVES.json",
            "daisy_primitives_json": "DAISY-PRIMITIVES.json",
            "chain_candidates_json": "CHAIN-CANDIDATES.json",
            "daisy_chains_json": "DAISY-CHAINS.json",
            "exploit_chains_json": "EXPLOIT-CHAINS.json",
            "research_findings_json": "RESEARCH-FINDINGS.json",
            "findings_json": "VULN-FINDINGS.json",
            "findings_markdown": "VULN-FINDINGS.md",
            "triage_json": "TRIAGE.json",
            "triage_markdown": "TRIAGE.md",
        },
    }
    _write(
        out_dir / "run-summary.json",
        json.dumps(summary, indent=2),
        event_sink=event_sink,
        stage="repo:summary",
        artifact_type="run_summary",
    )
    _write(
        out_dir / "RUN.md",
        _run_markdown(summary),
        event_sink=event_sink,
        stage="repo:summary",
        artifact_type="run_markdown",
    )

    return RepoRunResult(
        repo_path=repo_path,
        out_dir=out_dir,
        status=status,
        threat_model=threat_model,
        findings=findings,
        findings_markdown=findings_markdown,
        triage=triage,
        triage_markdown=triage_markdown,
        advisory_report=advisory_report,
        errors=errors,
        elapsed_s=elapsed,
    )


def env_audit_markdown(audit: dict[str, Any]) -> str:
    lines = ["# Runtime Environment Audit", ""]
    required = audit.get("required_env") if isinstance(audit.get("required_env"), list) else []
    if required:
        lines += ["## Required", ""]
        for item in required:
            if isinstance(item, str):
                lines.append(f"- `{item}`")
            elif isinstance(item, dict):
                name = item.get("name") or item.get("variable") or item.get("env")
                reason = item.get("reason") or item.get("evidence")
                suffix = f" - {reason}" if reason else ""
                lines.append(f"- `{name}`{suffix}")
    else:
        lines.append("No required runtime environment variables were identified.")
    if audit.get("errors"):
        lines += ["", "## Errors", ""]
        lines.extend(f"- {error}" for error in audit["errors"])
    return "\n".join(lines)


def _run_markdown(summary: dict[str, Any]) -> str:
    coverage_targets = summary["autoresearch"]["coverage"]["research_targets"]
    return f"""\
# Autonomous Repo Static Review

- Status: `{summary["status"]}`
- Repo: `{summary["repo"]["path"]}`
- Provider: `{summary["provider"]}`
- Model: `{summary["model"]}`
- Mode: static source review only
- Sandbox mode: `{summary["sandbox_mode"]}`
- Patching: disabled
- Scan budget: target {summary["scan_budget"]["breadth_target"]} / max {summary["scan_budget"]["max_findings"]}
- Dependency advisories: {summary["advisories"]["counts"]["advisories"]} (`{summary["advisories"]["status"]}`)
- Autoresearch chains: {summary["autoresearch"]["counts"]["exploit_chains"]}
- Daisy chains: {summary["autoresearch"]["counts"]["daisy_chains"]}
- Research target coverage: {coverage_targets["covered"]} / {coverage_targets["total"]}
- Candidate findings: {summary["counts"]["candidate_findings"]}
- Triaged findings: {summary["counts"]["triaged_findings"]}
- Elapsed: {summary["elapsed_s"]:.1f}s

## Artifacts

- `THREAT_MODEL.md`
- `DEPENDENCY-ADVISORIES.json`
- `DEPENDENCY-ADVISORIES.md`
- `RESEARCH-BRIEF.md`
- `RESEARCH-SEEDS.json`
- `INVARIANTS.json`
- `EXECUTION-PATHS.json`
- `INVARIANT-ATTEMPTS.json`
- `RESEARCH-HYPOTHESES.json`
- `RESEARCH-ATTEMPTS.json`
- `EXPLOIT-PRIMITIVES.json`
- `DAISY-PRIMITIVES.json`
- `CHAIN-CANDIDATES.json`
- `DAISY-CHAINS.json`
- `EXPLOIT-CHAINS.json`
- `RESEARCH-FINDINGS.json`
- `VULN-FINDINGS.json`
- `VULN-FINDINGS.md`
- `TRIAGE.json`
- `TRIAGE.md`
- `run-summary.json`

## Errors

{json.dumps(summary["errors"], indent=2)}
"""
