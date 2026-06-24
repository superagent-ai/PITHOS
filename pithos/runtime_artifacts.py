# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Data contracts for app/runtime verification."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

RUNTIME_CONFIRMED = "confirmed_runtime"
RUNTIME_NOT_REPRODUCED = "not_reproduced"
RUNTIME_BLOCKED = "blocked"
RUNTIME_INCONCLUSIVE = "inconclusive_runtime"

RUNTIME_STATUSES = {
    RUNTIME_CONFIRMED,
    RUNTIME_NOT_REPRODUCED,
    RUNTIME_BLOCKED,
    RUNTIME_INCONCLUSIVE,
}


@dataclass(frozen=True)
class RuntimeFinding:
    id: str
    title: str
    severity: str = "medium"
    confidence: str = "medium"
    category: str = ""
    files: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    exploit_scenario: str = ""
    recommendation: str = ""
    assumptions: list[str] = field(default_factory=list)
    static_verdict: str | None = None
    recommended_verification: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "RuntimeFinding":
        return cls(
            id=str(d.get("id") or d.get("finding_id") or "F000"),
            title=str(d.get("title") or "Untitled finding"),
            severity=str(d.get("severity") or "medium"),
            confidence=str(d.get("confidence") or "medium"),
            category=str(d.get("category") or ""),
            files=[str(v) for v in d.get("files") or []],
            evidence=_string_list(d.get("evidence")),
            exploit_scenario=str(d.get("exploit_scenario") or ""),
            recommendation=str(d.get("recommendation") or d.get("recommended_next_step") or ""),
            assumptions=_string_list(d.get("assumptions")),
            static_verdict=d.get("verdict"),
            recommended_verification=_verification_plan_dict(d),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class VerificationPlan:
    finding_id: str
    plugin: str
    objective: str
    preconditions: list[str] = field(default_factory=list)
    probe: dict[str, Any] = field(default_factory=dict)
    oracle: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ProbeArtifact:
    finding_id: str
    plugin: str
    kind: str
    content: str
    expected_vulnerable_signal: str
    expected_safe_signal: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RuntimeVerdict:
    finding_id: str
    title: str
    plugin: str
    status: str
    confidence: str
    evidence: list[str] = field(default_factory=list)
    error: str | None = None
    artifacts: dict[str, str] = field(default_factory=dict)
    timings: dict[str, float] = field(default_factory=dict)
    plan: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        if self.status not in RUNTIME_STATUSES:
            raise ValueError(f"invalid runtime status: {self.status}")

    @property
    def passed(self) -> bool:
        return self.status == RUNTIME_CONFIRMED

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def load_runtime_findings(path: Path) -> list[RuntimeFinding]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, list):
        raw = data
    elif isinstance(data, dict):
        raw = data.get("findings") or []
    else:
        raw = []
    return [RuntimeFinding.from_dict(x) for x in raw if isinstance(x, dict)]


def write_runtime_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if hasattr(data, "to_dict"):
        data = data.to_dict()
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def _string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def _verification_plan_dict(d: dict[str, Any]) -> dict[str, Any]:
    value = (
        d.get("recommended_verification") or d.get("harness_plan") or d.get("runtime_harness") or {}
    )
    if isinstance(value, dict):
        return {str(k): v for k, v in value.items()}
    if isinstance(value, list):
        return {"steps": value}
    if isinstance(value, str) and value.strip():
        return {"notes": value.strip()}
    return {}
