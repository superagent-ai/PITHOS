# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Runtime verifier plugin families.

These plugins keep model-generated findings separate from deterministic
verification oracles. A plugin may still be blocked when the runtime profile
lacks required services, personas, or safe mocks.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Protocol

from . import agent_image, docker_ops, sandbox as agent_sandbox
from .agent import parse_xml_tag, run_agent, run_agent_process
from .computer_use import (
    COMPUTER_USE_DAYTONA,
    COMPUTER_USE_ENV,
    COMPUTER_USE_NONE,
    DAYTONA_SAFE_API_PATHS,
    IMAGE_MODEL_ENV,
    IMAGE_PROVIDER_ENV,
    VERIFIER_MODEL_ENV,
    VERIFIER_PROVIDER_ENV,
    normalize_computer_use_mode,
)
from .events import NULL_EVENT_SINK
from .runtime_artifacts import (
    RUNTIME_BLOCKED,
    RUNTIME_CONFIRMED,
    RUNTIME_INCONCLUSIVE,
    RUNTIME_NOT_REPRODUCED,
    ProbeArtifact,
    RuntimeFinding,
    RuntimeVerdict,
    VerificationPlan,
    write_runtime_json,
)
from .runtime_profile import AppRuntimeProfile, required_env_names
from .runtime_sandbox import EphemeralAppSandbox


class VerifierPlugin(Protocol):
    name: str

    def make_plan(self, finding: RuntimeFinding) -> VerificationPlan: ...

    def verify(self, finding: RuntimeFinding, out_dir: Path) -> RuntimeVerdict: ...


def select_plugin(profile: AppRuntimeProfile, finding: RuntimeFinding) -> VerifierPlugin:
    text = " ".join([finding.title, finding.category, *finding.files, *finding.evidence]).lower()
    if "oauth" in text and "organization" in text:
        return _oracle_or_generic(profile, OAuthSubjectVerifier)
    if "webhook" in text and ("ssrf" in text or "dns" in text or "outbound" in text):
        return _oracle_or_generic(profile, WebhookSsrfVerifier)
    if "event" in text and ("cross-organization" in text or "customer" in text or "member" in text):
        return _oracle_or_generic(profile, EventTenantVerifier)
    if "image-resizer" in text or ("s3" in text and "image" in text):
        return _oracle_or_generic(profile, MediaProcessingVerifier)
    if "scope" in text and any(word in text for word in ("payout", "account", "read")):
        return _oracle_or_generic(profile, TokenScopeVerifier)
    if profile.database.get("type") in {"supabase", "postgres", "postgresql"} and any(
        f.startswith("supabase/migrations/") for f in finding.files
    ):
        return SqlRlsVerifier(profile)
    if any(word in text for word in ("rls", "policy", "tenant", "billing", "credit_balance")):
        return SqlRlsVerifier(profile)
    if profile.verification.get("execute_app") and _finding_harness_plan(finding):
        return HarnessReplayVerifier(profile)
    if _route_from_finding(finding):
        return HttpApiVerifier(profile)
    if profile.verification.get("execute_app"):
        return LiveAgentVerifier(profile)
    return HttpApiVerifier(profile)


class SqlRlsVerifier:
    name = "sql_rls"

    def __init__(self, profile: AppRuntimeProfile):
        self.profile = profile

    def make_plan(self, finding: RuntimeFinding) -> VerificationPlan:
        probe = self._probe_kind(finding)
        return VerificationPlan(
            finding_id=finding.id,
            plugin=self.name,
            objective=(
                "Verify whether the database policy/migration state permits "
                "the vulnerable operation described by the finding."
            ),
            preconditions=[
                "Repository contains Supabase/Postgres migrations.",
                "Migration files represent the effective database policy state.",
            ],
            probe={"kind": probe, "migrations": self.profile.database.get("migrations")},
            oracle={
                "confirmed_runtime": "Applied policy state permits the vulnerable operation.",
                "not_reproduced": "Applied policy state blocks the vulnerable operation.",
            },
        )

    def verify(self, finding: RuntimeFinding, out_dir: Path) -> RuntimeVerdict:
        start = time.time()
        plan = self.make_plan(finding)
        finding_dir = out_dir / finding.id
        write_runtime_json(finding_dir / "plan.json", plan)

        migrations_rel = self.profile.database.get("migrations")
        if not migrations_rel:
            verdict = self._blocked(finding, plan, "runtime profile has no database.migrations")
            write_runtime_json(finding_dir / "verdict.json", verdict)
            return verdict
        migrations_dir = self.profile.repo_path / migrations_rel
        if not migrations_dir.is_dir():
            verdict = self._blocked(finding, plan, f"migrations dir not found: {migrations_dir}")
            write_runtime_json(finding_dir / "verdict.json", verdict)
            return verdict

        sql_files = sorted(migrations_dir.glob("*.sql"))
        combined = "\n\n".join(
            f"-- file: {p.relative_to(self.profile.repo_path)}\n"
            + p.read_text(encoding="utf-8", errors="replace")
            for p in sql_files
        )
        (finding_dir / "combined-migrations.sql").write_text(combined, encoding="utf-8")

        probe = ProbeArtifact(
            finding_id=finding.id,
            plugin=self.name,
            kind=plan.probe["kind"],
            content=self._probe_description(plan.probe["kind"]),
            expected_vulnerable_signal=str(plan.oracle["confirmed_runtime"]),
            expected_safe_signal=str(plan.oracle["not_reproduced"]),
        )
        write_runtime_json(finding_dir / "probe.json", probe)

        if plan.probe["kind"] == "organization_members_insert":
            verdict = self._verify_org_members_insert(finding, plan, combined)
        elif plan.probe["kind"] == "organizations_billing_update":
            verdict = self._verify_org_billing_update(finding, plan, combined)
        else:
            verdict = RuntimeVerdict(
                finding_id=finding.id,
                title=finding.title,
                plugin=self.name,
                status=RUNTIME_INCONCLUSIVE,
                confidence="low",
                evidence=[
                    "No SQL/RLS oracle is implemented for this finding shape yet.",
                    "Add a profile-specific probe or route it to another plugin.",
                ],
                plan=plan.to_dict(),
            )
        verdict.timings["sql_rls"] = time.time() - start
        write_runtime_json(finding_dir / "verdict.json", verdict)
        self._write_markdown(finding_dir / "VERDICT.md", verdict)
        return verdict

    def _verify_org_members_insert(
        self, finding: RuntimeFinding, plan: VerificationPlan, combined: str
    ) -> RuntimeVerdict:
        broad_insert = _policy_exists(
            combined,
            table="organization_members",
            operation="INSERT",
            policy_name="Allow member creation during org setup",
            predicate=r"WITH\s+CHECK\s*\(\s*true\s*\)",
        )
        broad_policy_dropped = bool(
            re.search(
                r'DROP\s+POLICY\s+IF\s+EXISTS\s+"Allow member creation during org setup"\s+ON\s+organization_members',
                combined,
                re.IGNORECASE,
            )
        )
        weak_invite_insert = _policy_exists(
            combined,
            table="organization_members",
            operation="INSERT",
            policy_name="Users can join via invite",
            predicate=r"WITH\s+CHECK\s*\(\s*user_id\s*=\s*auth\.uid\(\)\s*\)",
        )
        evidence = [
            "Checked effective migration SQL for organization_members INSERT policies.",
            f"Broad setup insert policy present: {broad_insert}.",
            f"Broad setup insert policy explicitly dropped later: {broad_policy_dropped}.",
            f"Weak invite insert policy present: {weak_invite_insert}.",
        ]
        if broad_insert and not broad_policy_dropped:
            return RuntimeVerdict(
                finding_id=finding.id,
                title=finding.title,
                plugin=self.name,
                status=RUNTIME_CONFIRMED,
                confidence="high",
                evidence=evidence
                + [
                    "The surviving WITH CHECK (true) INSERT policy permits authenticated insertion independent of invite validation or forced role.",
                ],
                plan=plan.to_dict(),
            )
        if weak_invite_insert:
            return RuntimeVerdict(
                finding_id=finding.id,
                title=finding.title,
                plugin=self.name,
                status=RUNTIME_CONFIRMED,
                confidence="medium",
                evidence=evidence
                + [
                    "The invite INSERT policy only binds user_id to auth.uid() and does not constrain organization_id or role.",
                ],
                plan=plan.to_dict(),
            )
        return RuntimeVerdict(
            finding_id=finding.id,
            title=finding.title,
            plugin=self.name,
            status=RUNTIME_NOT_REPRODUCED,
            confidence="medium",
            evidence=evidence + ["No permissive organization_members INSERT policy was found."],
            plan=plan.to_dict(),
        )

    def _verify_org_billing_update(
        self, finding: RuntimeFinding, plan: VerificationPlan, combined: str
    ) -> RuntimeVerdict:
        billing_columns = all(
            re.search(
                rf"ALTER\s+TABLE\s+organizations\s+ADD\s+COLUMN[^\n]*\b{col}\b", combined, re.I
            )
            for col in ("credit_balance", "stripe_customer_id")
        )
        owner_update = bool(
            re.search(
                r"CREATE\s+POLICY\s+\"(?:Owners can update organizations|Owners can update billing settings)\""
                r".{0,500}?ON\s+organizations\s+FOR\s+UPDATE",
                combined,
                re.IGNORECASE | re.DOTALL,
            )
        )
        column_revoke = bool(
            re.search(
                r"REVOKE\s+UPDATE\s*\([^)]*(?:credit_balance|stripe_customer_id)",
                combined,
                re.IGNORECASE | re.DOTALL,
            )
        )
        evidence = [
            "Checked organizations billing columns and UPDATE policies in migrations.",
            f"Billing-authoritative columns on organizations found: {billing_columns}.",
            f"Owner-scoped organizations UPDATE policy found: {owner_update}.",
            f"Column-level UPDATE revoke for billing fields found: {column_revoke}.",
            "Postgres RLS UPDATE policies authorize rows, not individual columns; column privileges must separately restrict billing fields.",
        ]
        if billing_columns and owner_update and not column_revoke:
            return RuntimeVerdict(
                finding_id=finding.id,
                title=finding.title,
                plugin=self.name,
                status=RUNTIME_CONFIRMED,
                confidence="high",
                evidence=evidence
                + [
                    "Owners authorized to update organization rows can include credit_balance/Stripe fields unless column privileges or a later migration blocks them.",
                ],
                plan=plan.to_dict(),
            )
        if billing_columns and owner_update and column_revoke:
            return RuntimeVerdict(
                finding_id=finding.id,
                title=finding.title,
                plugin=self.name,
                status=RUNTIME_NOT_REPRODUCED,
                confidence="medium",
                evidence=evidence
                + ["A column-level revoke appears to restrict the sensitive billing fields."],
                plan=plan.to_dict(),
            )
        return RuntimeVerdict(
            finding_id=finding.id,
            title=finding.title,
            plugin=self.name,
            status=RUNTIME_INCONCLUSIVE,
            confidence="low",
            evidence=evidence + ["Required billing-column or owner-update signals were missing."],
            plan=plan.to_dict(),
        )

    def _probe_kind(self, finding: RuntimeFinding) -> str:
        text = " ".join(
            [finding.title, finding.category, *finding.files, *finding.evidence]
        ).lower()
        if "organization_members" in text and ("insert" in text or "join" in text):
            return "organization_members_insert"
        if "credit_balance" in text or ("billing" in text and "organizations" in text):
            return "organizations_billing_update"
        return "generic_sql_rls"

    def _probe_description(self, kind: str) -> str:
        if kind == "organization_members_insert":
            return (
                "Inspect effective Supabase migrations for organization_members INSERT "
                "policies that allow arbitrary tenant membership insertion."
            )
        if kind == "organizations_billing_update":
            return (
                "Inspect effective Supabase migrations for owner-wide organizations "
                "UPDATE policies combined with billing-authoritative columns."
            )
        return "Inspect Supabase/Postgres migrations for the policy shape in the finding."

    def _blocked(
        self, finding: RuntimeFinding, plan: VerificationPlan, reason: str
    ) -> RuntimeVerdict:
        verdict = RuntimeVerdict(
            finding_id=finding.id,
            title=finding.title,
            plugin=self.name,
            status=RUNTIME_BLOCKED,
            confidence="low",
            evidence=[reason],
            error=reason,
            plan=plan.to_dict(),
        )
        return verdict

    def _write_markdown(self, path: Path, verdict: RuntimeVerdict) -> None:
        lines = [
            f"# Runtime Verdict: {verdict.finding_id}",
            "",
            f"- Status: `{verdict.status}`",
            f"- Plugin: `{verdict.plugin}`",
            f"- Confidence: `{verdict.confidence}`",
            "",
            "## Evidence",
            "",
            *[f"- {item}" for item in verdict.evidence],
        ]
        if verdict.error:
            lines += ["", "## Error", "", verdict.error]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")


class SourceOracleVerifier:
    """Base class for deterministic source-level runtime oracles.

    These checks do not ask the model to judge. They inspect the concrete code
    paths that a runtime probe would exercise and return explicit pass/fail
    evidence. They are useful before an app profile exists and complement later
    HTTP/browser probes.
    """

    name = "source_oracle"
    objective = "Verify a finding-specific source invariant with a deterministic oracle."
    kind = "generic_source_oracle"
    # Repo-relative files this oracle hard-depends on. When any are absent the
    # finding is routed to the GenericSourceOracleVerifier instead.
    REQUIRED_FILES: tuple[str, ...] = ()

    def __init__(self, profile: AppRuntimeProfile):
        self.profile = profile

    def make_plan(self, finding: RuntimeFinding) -> VerificationPlan:
        return VerificationPlan(
            finding_id=finding.id,
            plugin=self.name,
            objective=self.objective,
            preconditions=[
                "The repository checkout contains the files cited by the finding.",
                "The checked source path is the code path a runtime probe would exercise.",
            ],
            probe={"kind": self.kind, "files": finding.files},
            oracle={
                "confirmed_runtime": "The vulnerable source invariant is present.",
                "not_reproduced": "The expected safe invariant or mitigation is present.",
            },
        )

    def verify(self, finding: RuntimeFinding, out_dir: Path) -> RuntimeVerdict:
        start = time.time()
        finding_dir = out_dir / finding.id
        finding_dir.mkdir(parents=True, exist_ok=True)
        plan = self.make_plan(finding)
        write_runtime_json(finding_dir / "plan.json", plan)
        probe = ProbeArtifact(
            finding_id=finding.id,
            plugin=self.name,
            kind=self.kind,
            content=self.objective,
            expected_vulnerable_signal=str(plan.oracle["confirmed_runtime"]),
            expected_safe_signal=str(plan.oracle["not_reproduced"]),
        )
        write_runtime_json(finding_dir / "probe.json", probe)

        verdict = self._verify_source(finding, plan)
        verdict.timings[self.name] = time.time() - start
        write_runtime_json(finding_dir / "verdict.json", verdict)
        _write_verdict_markdown(finding_dir / "VERDICT.md", verdict)
        return verdict

    def _verify_source(self, finding: RuntimeFinding, plan: VerificationPlan) -> RuntimeVerdict:
        raise NotImplementedError

    def _read(self, path: str) -> str:
        p = self.profile.repo_path / path
        return p.read_text(encoding="utf-8", errors="replace") if p.exists() else ""

    def _missing(
        self, finding: RuntimeFinding, plan: VerificationPlan, path: str
    ) -> RuntimeVerdict:
        return RuntimeVerdict(
            finding_id=finding.id,
            title=finding.title,
            plugin=self.name,
            status=RUNTIME_BLOCKED,
            confidence="low",
            evidence=[f"Required source file not found: {path}"],
            error=f"missing source file: {path}",
            plan=plan.to_dict(),
        )


# General source signatures keyed by vulnerability class. These are heuristic
# regex checks applied to the files a finding actually cites, so the oracle
# generalizes to arbitrary repositories instead of hardcoded paths.
_GENERIC_SIGNATURES: dict[str, dict[str, tuple[str, ...]]] = {
    "authz": {
        "vulnerable": (
            r"export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)",
            r"@(?:router|app|blueprint)\.(?:get|post|put|patch|delete)\s*\(",
            r"\b(?:app|router)\.(?:get|post|put|patch|delete)\s*\(",
        ),
        "safe": (
            r"require[_-]?auth",
            r"require[_-]?user",
            r"getServerSession",
            r"\bauthorize\b",
            r"\bpermission",
            r"login_required",
            r"current[_-]?user",
            r"\brole\b",
            r"verify[_-]?token",
        ),
    },
    "ssrf": {
        "vulnerable": (
            r"requests\.(?:get|post|put|delete)\s*\(",
            r"httpx\.(?:AsyncClient|get|post)\b",
            r"\bfetch\s*\(",
            r"urlopen\s*\(",
            r"\.post\(\s*[\w.]*url",
        ),
        "safe": (
            r"is_blocked",
            r"allow[_-]?list",
            r"validate[_-]?url",
            r"\bssrf\b",
            r"block[_-]?private",
            r"ipaddress",
            r"getaddrinfo",
            r"resolve\(",
        ),
    },
    "tenant": {
        "vulnerable": (
            r"\.in_\(\s*select\(",
            r"organization_id\s*=\s*[^=]",
            r"tenant_id\s*=\s*[^=]",
        ),
        "safe": (
            r"organization_id\s*==",
            r"==\s*organization_id",
            r"tenant_id\s*==",
            r"==\s*tenant_id",
            r"ForeignKeyConstraint",
            r"where[^\n]*organization_id",
        ),
    },
    "scope": {
        "vulnerable": (
            r"scopes?\s*&",
            r"any\([^)]*scope",
            r"read[_-][^\n]*write",
        ),
        "safe": (
            r"required_scopes\s*==",
            r"write[_-]?only",
            r"\bscope\s*==",
            r"issubset",
        ),
    },
    "media": {
        "vulnerable": (
            r"Image\.open",
            r"\.read\(\)",
            r"decompress",
        ),
        "safe": (
            r"MAX_IMAGE_PIXELS",
            r"DecompressionBomb",
            r"ContentLength",
            r"head_object",
            r"max[_-]?size",
            r"size[^\n]*limit",
        ),
    },
}


def _generic_signature_class(finding: RuntimeFinding) -> str:
    text = " ".join(
        [
            finding.title,
            finding.category,
            finding.exploit_scenario,
            *finding.evidence,
            *finding.files,
        ]
    ).lower()
    if ("ssrf" in text or "webhook" in text) and any(
        word in text for word in ("ssrf", "dns", "outbound", "url", "request")
    ):
        return "ssrf"
    if any(
        word in text
        for word in ("tenant", "organization", "cross-organization", "customer", "member", "rls")
    ):
        return "tenant"
    if "scope" in text and any(
        word in text for word in ("payout", "account", "token", "read", "write")
    ):
        return "scope"
    if any(word in text for word in ("image", "resizer", "decompress", "media", "s3")):
        return "media"
    if any(word in text for word in ("oauth", "auth", "permission", "login", "session", "access")):
        return "authz"
    return ""


class GenericSourceOracleVerifier(SourceOracleVerifier):
    """Deterministic source oracle that works on the files a finding cites.

    Unlike the repo-specific oracles, this verifier never hardcodes paths. It
    classifies the finding into a vulnerability class and applies general regex
    signatures to the cited files, returning a heuristic confirmed/not-reproduced
    verdict (medium confidence) or inconclusive when signals are absent.
    """

    name = "generic_source_oracle"
    kind = "generic_source_signature"
    objective = "Verify a finding using general source signatures over the files it cites."

    def _verify_source(self, finding: RuntimeFinding, plan: VerificationPlan) -> RuntimeVerdict:
        inspected: list[str] = []
        blobs: list[str] = []
        for rel in finding.files:
            text = self._read(rel)
            if text:
                inspected.append(rel)
                blobs.append(f"# file: {rel}\n{text}")
        if not inspected:
            return RuntimeVerdict(
                finding_id=finding.id,
                title=finding.title,
                plugin=self.name,
                status=RUNTIME_BLOCKED,
                confidence="low",
                evidence=["None of the finding's cited files were found in the checkout."],
                error="cited files not found",
                plan=plan.to_dict(),
            )

        sig_class = _generic_signature_class(finding)
        signatures = _GENERIC_SIGNATURES.get(sig_class)
        if not signatures:
            return RuntimeVerdict(
                finding_id=finding.id,
                title=finding.title,
                plugin=self.name,
                status=RUNTIME_INCONCLUSIVE,
                confidence="low",
                evidence=[
                    f"No general signature class matched (class={sig_class or 'unknown'}).",
                    f"Inspected files: {', '.join(inspected)}.",
                ],
                plan=plan.to_dict(),
            )

        blob = "\n\n".join(blobs)
        vulnerable_hits = [p for p in signatures["vulnerable"] if re.search(p, blob, re.IGNORECASE)]
        safe_hits = [p for p in signatures["safe"] if re.search(p, blob, re.IGNORECASE)]
        evidence = [
            f"Generic source oracle class: {sig_class}.",
            f"Inspected files: {', '.join(inspected)}.",
            f"Vulnerable signal patterns matched: {len(vulnerable_hits)}.",
            f"Safe/mitigation signal patterns matched: {len(safe_hits)}.",
        ]
        if vulnerable_hits and not safe_hits:
            return RuntimeVerdict(
                finding_id=finding.id,
                title=finding.title,
                plugin=self.name,
                status=RUNTIME_CONFIRMED,
                confidence="medium",
                evidence=evidence
                + ["A vulnerable source signal is present with no offsetting mitigation signal."],
                plan=plan.to_dict(),
            )
        if safe_hits:
            return RuntimeVerdict(
                finding_id=finding.id,
                title=finding.title,
                plugin=self.name,
                status=RUNTIME_NOT_REPRODUCED,
                confidence="medium",
                evidence=evidence + ["A mitigation signal is present in the cited source."],
                plan=plan.to_dict(),
            )
        return RuntimeVerdict(
            finding_id=finding.id,
            title=finding.title,
            plugin=self.name,
            status=RUNTIME_INCONCLUSIVE,
            confidence="low",
            evidence=evidence + ["No decisive source signal matched for this class."],
            plan=plan.to_dict(),
        )


def _oracle_files_present(profile: AppRuntimeProfile, oracle_cls: type) -> bool:
    required = getattr(oracle_cls, "REQUIRED_FILES", ())
    return bool(required) and all((profile.repo_path / rel).exists() for rel in required)


def _oracle_or_generic(
    profile: AppRuntimeProfile,
    oracle_cls: type,
) -> VerifierPlugin:
    if _oracle_files_present(profile, oracle_cls):
        return oracle_cls(profile)
    return GenericSourceOracleVerifier(profile)


class OAuthSubjectVerifier(SourceOracleVerifier):
    name = "oauth_subject"
    kind = "oauth_organization_subject_binding"
    objective = "Verify that OAuth organization-subject resolution binds user membership to the requested organization."
    REQUIRED_FILES = (
        "server/polar/oauth2/grants/authorization_code.py",
        "server/polar/oauth2/grants/web.py",
    )

    def _verify_source(self, finding: RuntimeFinding, plan: VerificationPlan) -> RuntimeVerdict:
        paths = [
            "server/polar/oauth2/grants/authorization_code.py",
            "server/polar/oauth2/grants/web.py",
        ]
        evidence: list[str] = []
        vulnerable_paths = 0
        for path in paths:
            text = self._read(path)
            if not text:
                return self._missing(finding, plan, path)
            has_org_lookup = "def _get_organization_admin" in text
            joins_membership = bool(re.search(r"\.join\(\s*UserOrganization\b", text))
            filters_user = "UserOrganization.user_id == user.id" in text
            filters_target_org = (
                "UserOrganization.organization_id == Organization.id" in text
                or "UserOrganization.organization_id == organization_id" in text
            )
            filters_role = any(s in text for s in ("role", "can_manage", "admin"))
            if has_org_lookup and joins_membership and filters_user and not filters_target_org:
                vulnerable_paths += 1
            evidence.append(
                f"{path}: organization lookup={has_org_lookup}, membership join={joins_membership}, "
                f"user filter={filters_user}, target-org membership binding={filters_target_org}, role/admin check signal={filters_role}."
            )
        if vulnerable_paths:
            return RuntimeVerdict(
                finding_id=finding.id,
                title=finding.title,
                plugin=self.name,
                status=RUNTIME_CONFIRMED,
                confidence="high",
                evidence=evidence
                + [
                    "The OAuth organization-subject query can return the requested Organization using any active membership row for the user.",
                ],
                plan=plan.to_dict(),
            )
        return RuntimeVerdict(
            finding_id=finding.id,
            title=finding.title,
            plugin=self.name,
            status=RUNTIME_NOT_REPRODUCED,
            confidence="medium",
            evidence=evidence
            + [
                "Organization-subject lookups appear to bind membership to the requested organization."
            ],
            plan=plan.to_dict(),
        )


class TokenScopeVerifier(SourceOracleVerifier):
    name = "token_scope"
    kind = "read_scope_write_endpoint"
    objective = "Verify that mutating account/payout endpoints require write scopes, not read-or-write scope sets."
    REQUIRED_FILES = (
        "server/polar/auth/dependencies.py",
        "server/polar/authz/dependencies.py",
    )

    def _verify_source(self, finding: RuntimeFinding, plan: VerificationPlan) -> RuntimeVerdict:
        auth = self._read("server/polar/auth/dependencies.py")
        deps = self._read("server/polar/authz/dependencies.py")
        account = self._read("server/polar/account/endpoints.py")
        payout = self._read("server/polar/payout_account/endpoints.py")
        if not auth:
            return self._missing(finding, plan, "server/polar/auth/dependencies.py")
        if not deps:
            return self._missing(finding, plan, "server/polar/authz/dependencies.py")

        any_scope_auth = "auth_subject.scopes & self.required_scopes" in auth
        payout_guard_read_or_write = bool(
            re.search(
                r"PayoutAccountPolicyGuard.*?required_scopes=\{[^}]*Scope\.payouts_read[^}]*Scope\.payouts_write",
                deps,
                re.DOTALL,
            )
        )
        payout_write_alias_shared = bool(
            re.search(
                r"AuthorizePayoutAccountWrite\s*=.*?Depends\(PayoutAccountPolicyGuard\(\)\)",
                deps,
                re.DOTALL,
            )
        )
        account_guard_read_or_write = bool(
            re.search(
                r"AccountPolicyGuard.*?required_scopes=\{[^}]*Scope\.transactions_read[^}]*Scope\.transactions_write[^}]*Scope\.payouts_read[^}]*Scope\.payouts_write",
                deps,
                re.DOTALL,
            )
        )
        account_write_alias_shared = (
            "AuthorizeAccountWrite" in deps
            and "AccountPolicyGuard(finance_policy.can_manage)" in deps
        )
        mutating_usage = any(
            s in account + payout
            for s in ("@router.patch", "@router.delete", "onboarding-link", "dashboard-link")
        )
        evidence = [
            f"Authenticator accepts any intersecting required scope: {any_scope_auth}.",
            f"PayoutAccountPolicyGuard includes read and write scopes: {payout_guard_read_or_write}.",
            f"AuthorizePayoutAccountWrite reuses the shared payout guard: {payout_write_alias_shared}.",
            f"AccountPolicyGuard includes finance read and write scopes: {account_guard_read_or_write}.",
            f"AuthorizeAccountWrite reuses the shared account guard: {account_write_alias_shared}.",
            f"Mutating account/payout endpoint usage observed: {mutating_usage}.",
        ]
        if (
            any_scope_auth
            and mutating_usage
            and (
                (payout_guard_read_or_write and payout_write_alias_shared)
                or (account_guard_read_or_write and account_write_alias_shared)
            )
        ):
            return RuntimeVerdict(
                finding_id=finding.id,
                title=finding.title,
                plugin=self.name,
                status=RUNTIME_CONFIRMED,
                confidence="high",
                evidence=evidence
                + [
                    "Read scopes can satisfy write endpoint guards because the authenticator uses any-of scope semantics.",
                ],
                plan=plan.to_dict(),
            )
        return RuntimeVerdict(
            finding_id=finding.id,
            title=finding.title,
            plugin=self.name,
            status=RUNTIME_NOT_REPRODUCED,
            confidence="medium",
            evidence=evidence + ["Write endpoint guards appear to require write-only scopes."],
            plan=plan.to_dict(),
        )


class WebhookSsrfVerifier(SourceOracleVerifier):
    name = "webhook_ssrf"
    kind = "delivery_time_outbound_url_validation"
    objective = (
        "Verify whether webhook delivery revalidates DNS/IP destinations before outbound requests."
    )
    REQUIRED_FILES = (
        "server/polar/webhook/schemas.py",
        "server/polar/webhook/tasks.py",
    )

    def _verify_source(self, finding: RuntimeFinding, plan: VerificationPlan) -> RuntimeVerdict:
        schemas = self._read("server/polar/webhook/schemas.py")
        tasks = self._read("server/polar/webhook/tasks.py")
        httpx_mw = self._read("server/polar/worker/_httpx.py")
        if not schemas:
            return self._missing(finding, plan, "server/polar/webhook/schemas.py")
        if not tasks:
            return self._missing(finding, plan, "server/polar/webhook/tasks.py")

        hostnames_allowed = "except ValueError:\n        return False" in schemas
        config_time_validator = (
            "validate_not_localhost" in schemas and "is_blocked_webhook_host" in schemas
        )
        delivery_posts_stored_url = (
            "client.post(\n                event.webhook_endpoint.url" in tasks
        )
        delivery_revalidates = any(
            s in tasks for s in ("is_blocked_webhook_host", "ip_address", "getaddrinfo", "resolve")
        )
        plain_httpx = "httpx.AsyncClient()" in httpx_mw
        evidence = [
            f"Hostname validation allows ordinary hostnames without DNS resolution: {hostnames_allowed}.",
            f"Create/update schema validates URL host at configuration time: {config_time_validator}.",
            f"Delivery posts to stored webhook endpoint URL: {delivery_posts_stored_url}.",
            f"Delivery-time DNS/IP validation signal found: {delivery_revalidates}.",
            f"Worker uses plain httpx.AsyncClient without custom transport: {plain_httpx}.",
        ]
        if (
            hostnames_allowed
            and delivery_posts_stored_url
            and not delivery_revalidates
            and plain_httpx
        ):
            return RuntimeVerdict(
                finding_id=finding.id,
                title=finding.title,
                plugin=self.name,
                status=RUNTIME_CONFIRMED,
                confidence="high",
                evidence=evidence
                + [
                    "A hostname accepted at configuration time can resolve to a private destination later at delivery time.",
                ],
                plan=plan.to_dict(),
            )
        return RuntimeVerdict(
            finding_id=finding.id,
            title=finding.title,
            plugin=self.name,
            status=RUNTIME_NOT_REPRODUCED,
            confidence="medium",
            evidence=evidence
            + [
                "Webhook delivery appears to include delivery-time outbound destination validation."
            ],
            plan=plan.to_dict(),
        )


class EventTenantVerifier(SourceOracleVerifier):
    name = "event_tenant"
    kind = "event_customer_member_org_binding"
    objective = "Verify that event customer/member identifiers are validated against the same organization as the event."
    REQUIRED_FILES = ("server/polar/event/service.py",)

    def _verify_source(self, finding: RuntimeFinding, plan: VerificationPlan) -> RuntimeVerdict:
        service = self._read("server/polar/event/service.py")
        model = self._read("server/polar/models/event.py")
        if not service:
            return self._missing(finding, plan, "server/polar/event/service.py")

        org_permission = "permission=OrganizationPermission.events_ingest" in service
        customer_any_membership = bool(
            re.search(
                r"Customer\.organization_id\.in_\(\s*select\(UserOrganization\.organization_id\)",
                service,
                re.DOTALL,
            )
        )
        member_any_membership = bool(
            re.search(
                r"Member\.organization_id\.in_\(\s*select\(UserOrganization\.organization_id\)",
                service,
                re.DOTALL,
            )
        )
        validators_take_event_org = (
            "validate_customer_id(index, event_create.customer_id, organization_id)" in service
            or "validate_member_id(index, event_create.member_id, organization_id)" in service
        )
        event_stores_org = 'event_dict["organization_id"] = organization_id' in service
        composite_constraint_signal = (
            "ForeignKeyConstraint" in model
            and "organization_id" in model
            and "customer_id" in model
        )
        evidence = [
            f"Event organization requires events_ingest permission: {org_permission}.",
            f"Customer validation accepts customers from any user membership organization: {customer_any_membership}.",
            f"Member validation accepts members from any user membership organization: {member_any_membership}.",
            f"Customer/member validators receive resolved event organization: {validators_take_event_org}.",
            f"Event stores resolved event organization separately: {event_stores_org}.",
            f"Model-level composite organization/customer constraint signal: {composite_constraint_signal}.",
        ]
        if (
            org_permission
            and event_stores_org
            and (customer_any_membership or member_any_membership)
            and not validators_take_event_org
            and not composite_constraint_signal
        ):
            return RuntimeVerdict(
                finding_id=finding.id,
                title=finding.title,
                plugin=self.name,
                status=RUNTIME_CONFIRMED,
                confidence="high",
                evidence=evidence
                + [
                    "Customer/member validation is not bound to the resolved event organization before storing the event.",
                ],
                plan=plan.to_dict(),
            )
        return RuntimeVerdict(
            finding_id=finding.id,
            title=finding.title,
            plugin=self.name,
            status=RUNTIME_NOT_REPRODUCED,
            confidence="medium",
            evidence=evidence
            + [
                "Event ingestion appears to bind customer/member identifiers to the event organization."
            ],
            plan=plan.to_dict(),
        )


class MediaProcessingVerifier(SourceOracleVerifier):
    name = "media_processing"
    kind = "image_resizer_resource_limits"
    objective = "Verify that image resizing enforces source object and decompression limits before full reads/parsing."
    REQUIRED_FILES = ("lambda/image-resizer/handler.py",)

    def _verify_source(self, finding: RuntimeFinding, plan: VerificationPlan) -> RuntimeVerdict:
        handler = self._read("lambda/image-resizer/handler.py")
        if not handler:
            return self._missing(finding, plan, "lambda/image-resizer/handler.py")
        get_object = "s3.get_object" in handler
        full_body_read = (
            'response["Body"].read()' in handler or "response['Body'].read()" in handler
        )
        head_content_length = "ContentLength" in handler and (
            "head_object" in handler or "response.get" in handler
        )
        opens_before_pixel_check = (
            handler.find("Image.open") != -1
            and handler.find("orig_w * orig_h >") != -1
            and handler.find("Image.open") < handler.find("orig_w * orig_h >")
        )
        pil_limit = "MAX_IMAGE_PIXELS" in handler or "DecompressionBomb" in handler
        output_cap = re.search(r"len\(\s*resized_bytes\s*\)\s*[<>]=?\s*\d+", handler) is not None
        evidence = [
            f"Fetches original object via S3 get_object: {get_object}.",
            f"Reads full S3 body before size checks: {full_body_read}.",
            f"ContentLength/source-size limit signal found: {head_content_length}.",
            f"Image.open occurs before pixel-count guard: {opens_before_pixel_check}.",
            f"PIL decompression-bomb limit signal found: {pil_limit}.",
            f"Resized output byte cap signal found: {output_cap}.",
        ]
        if (
            get_object
            and full_body_read
            and opens_before_pixel_check
            and not head_content_length
            and not pil_limit
        ):
            return RuntimeVerdict(
                finding_id=finding.id,
                title=finding.title,
                plugin=self.name,
                status=RUNTIME_CONFIRMED,
                confidence="high",
                evidence=evidence
                + [
                    "The Lambda can read and parse large source images before enforcing application-level resource limits.",
                ],
                plan=plan.to_dict(),
            )
        return RuntimeVerdict(
            finding_id=finding.id,
            title=finding.title,
            plugin=self.name,
            status=RUNTIME_NOT_REPRODUCED,
            confidence="medium",
            evidence=evidence
            + [
                "Image resizing appears to enforce source/image resource limits before expensive processing."
            ],
            plan=plan.to_dict(),
        )


class LiveAgentVerifier:
    name = "live_agent"

    def __init__(self, profile: AppRuntimeProfile):
        self.profile = profile

    def make_plan(self, finding: RuntimeFinding) -> VerificationPlan:
        harness_plan = _finding_harness_plan(finding)
        return VerificationPlan(
            finding_id=finding.id,
            plugin=self.name,
            objective=(
                "Use a constrained verification agent in a disposable runtime workspace "
                "to reproduce or disprove the finding against the live project."
            ),
            preconditions=[
                "Live verification was explicitly enabled.",
                "Runtime profile preflight completed successfully.",
                "The agent may run the project only in the copied sandbox workspace.",
                "Live verification uses configured staging, sandbox, mock, local, or loopback resources.",
            ],
            probe={
                "kind": "agent_led_live_verification",
                "install": self.profile.install_command,
                "start": self.profile.start_command,
                "healthcheck": self.profile.healthcheck_url,
                "harness_plan": harness_plan,
            },
            oracle={
                "confirmed_runtime": "The agent reproduced the unsafe behavior with live evidence.",
                "not_reproduced": "The live system rejected or prevented the unsafe behavior.",
                "inconclusive_runtime": "The agent could not reach a reliable runtime conclusion.",
            },
        )

    def verify(self, finding: RuntimeFinding, out_dir: Path) -> RuntimeVerdict:
        start = time.time()
        finding_dir = out_dir / finding.id
        finding_dir.mkdir(parents=True, exist_ok=True)
        plan = self.make_plan(finding)
        write_runtime_json(finding_dir / "plan.json", plan)
        probe = ProbeArtifact(
            finding_id=finding.id,
            plugin=self.name,
            kind="agent_led_live_verification",
            content="Verification agent derives safe reproduction steps from the finding and repo.",
            expected_vulnerable_signal=str(plan.oracle["confirmed_runtime"]),
            expected_safe_signal=str(plan.oracle["not_reproduced"]),
        )
        write_runtime_json(finding_dir / "probe.json", probe)
        harness_plan = _finding_harness_plan(finding)
        if harness_plan:
            _write_harness_artifacts(finding_dir, finding, harness_plan)

        if not self.profile.verification.get("execute_app"):
            verdict = self._blocked(finding, plan, "app execution not enabled")
        elif not self.profile.verification.get("preflight", {}).get("ready"):
            verdict = self._blocked(
                finding,
                plan,
                "runtime environment preflight failed; see verify/RUNTIME-SETUP.md",
            )
        else:
            try:
                verdict = self._run_live_agent(finding, finding_dir, plan)
            except Exception as e:
                verdict = RuntimeVerdict(
                    finding_id=finding.id,
                    title=finding.title,
                    plugin=self.name,
                    status=RUNTIME_BLOCKED,
                    confidence="low",
                    evidence=["Could not run the live verification agent safely."],
                    error=f"{type(e).__name__}: {e}",
                    plan=plan.to_dict(),
                )

        if harness_plan:
            _attach_harness_artifacts(verdict)
        verdict.timings[self.name] = time.time() - start
        write_runtime_json(finding_dir / "verdict.json", verdict)
        _write_verdict_markdown(finding_dir / "VERDICT.md", verdict)
        return verdict

    def _run_live_agent(
        self, finding: RuntimeFinding, finding_dir: Path, plan: VerificationPlan
    ) -> RuntimeVerdict:
        agent_cfg = dict(self.profile.verification.get("agent") or {})
        command = self.profile.verification.get("agent_command") or agent_cfg.get("command")
        if command:
            return self._run_agent_command(str(command), finding, finding_dir, plan)
        if agent_cfg.get("runner") == "pi":
            return self._run_pi_agent(agent_cfg, finding, finding_dir, plan)
        return self._blocked(
            finding,
            plan,
            "no verification agent configured; pass --execute-app through pithos run or set verification.agent_command",
        )

    def _run_agent_command(
        self,
        command: str,
        finding: RuntimeFinding,
        finding_dir: Path,
        plan: VerificationPlan,
    ) -> RuntimeVerdict:
        with EphemeralAppSandbox(self.profile, finding_dir) as app:
            assert app.repo_copy is not None
            agent_dir = app.repo_copy / ".pithos-live-verification"
            agent_dir.mkdir(parents=True, exist_ok=True)
            finding_path = agent_dir / "finding.json"
            output_path = agent_dir / "verdict.json"
            finding_path.write_text(
                json.dumps(finding.to_dict(), indent=2) + "\n", encoding="utf-8"
            )
            if app.backend == "docker":
                env_paths = {
                    "PITHOS_FINDING_JSON": "/work/repo/.pithos-live-verification/finding.json",
                    "PITHOS_VERDICT_JSON": "/work/repo/.pithos-live-verification/verdict.json",
                    "PITHOS_ARTIFACTS_DIR": "/work/repo/.pithos-live-verification",
                }
            else:
                env_paths = {
                    "PITHOS_FINDING_JSON": str(finding_path),
                    "PITHOS_VERDICT_JSON": str(output_path),
                    "PITHOS_ARTIFACTS_DIR": str(agent_dir),
                }
            setup_results = app.prepare(build=bool(self.profile.build_command), seed=True)
            app.start_services()
            app.start_terminals()
            if self.profile.start_command:
                app.start(name="app")
                if self.profile.healthcheck_url and not app.wait_healthcheck(timeout=60):
                    raise RuntimeError("healthcheck did not become ready")
            result = app.run(
                command,
                timeout=int(self.profile.verification.get("agent_timeout_s") or 900),
                extra_env=env_paths,
            )
            write_runtime_json(
                finding_dir / "agent-command.json",
                {
                    "command": command,
                    "setup": [r.to_dict() for r in setup_results],
                    "result": result.to_dict(),
                },
            )
            payload = (
                output_path.read_text(encoding="utf-8") if output_path.exists() else result.stdout
            )
        verdict_data = _extract_verdict_payload(payload)
        if not verdict_data:
            return RuntimeVerdict(
                finding_id=finding.id,
                title=finding.title,
                plugin=self.name,
                status=RUNTIME_INCONCLUSIVE,
                confidence="low",
                evidence=[
                    "Verification command completed but did not emit a valid RuntimeVerdict JSON payload.",
                    result.stdout[:1000],
                ],
                plan=plan.to_dict(),
            )
        return _verdict_from_payload(finding, plan, verdict_data, plugin=self.name)

    def _run_pi_agent(
        self,
        agent_cfg: dict[str, object],
        finding: RuntimeFinding,
        finding_dir: Path,
        plan: VerificationPlan,
    ) -> RuntimeVerdict:
        provider = str(agent_cfg.get("provider") or "")
        model = str(agent_cfg.get("model") or "")
        if not provider or not model:
            return self._blocked(finding, plan, "verification agent provider/model is missing")
        computer_use_mode = _profile_computer_use_mode(self.profile)
        with EphemeralAppSandbox(self.profile, finding_dir) as app:
            assert app.repo_copy is not None
            assert app.root is not None
            transcript = finding_dir / "live-agent-transcript.jsonl"
            _write_image_analysis_helper(
                finding_dir,
                _profile_image_agent_config(self.profile),
            )
            if app.backend == "local":
                local_env = _local_pi_env(
                    app,
                    agent_cfg,
                    computer_use=computer_use_mode,
                    provider=provider,
                    model=model,
                    image_agent_cfg=_profile_image_agent_config(self.profile),
                )
                result = asyncio.run(
                    run_agent_process(
                        _localize_live_agent_paths(
                            _live_agent_prompt(self.profile, finding),
                            repo_path=app.repo_copy,
                            artifacts_path=finding_dir,
                        ),
                        command_prefix=["pi"],
                        provider=provider,
                        model=model,
                        session_dir=str(app.root / ".pi-sessions"),
                        cwd=str(app.root),
                        env=local_env,
                        transcript_path=str(transcript),
                        progress_prefix=f"[verify {finding.id}]",
                        tools=_live_agent_tools(computer_use_mode),
                        system_prompt=_localize_live_agent_paths(
                            _live_agent_system_prompt(computer_use_mode),
                            repo_path=app.repo_copy,
                            artifacts_path=finding_dir,
                        ),
                        skill_paths=_live_agent_skill_paths(computer_use_mode),
                        event_sink=getattr(self, "event_sink", NULL_EVENT_SINK),
                    )
                )
                return self._verdict_from_agent_result(finding, finding_dir, plan, result)
            mounts = agent_sandbox.provider_mounts(
                Path(str(agent_cfg["pi_config_dir"])) if agent_cfg.get("pi_config_dir") else None
            )
            mounts += [
                (str(app.repo_copy), "/work/repo", "rw"),
                (str(finding_dir), "/work/artifacts", "rw"),
            ]
            container_env = {
                **agent_sandbox.container_env({}),
                **app.verification_env(),
                **_image_agent_env(_profile_image_agent_config(self.profile)),
            }
            container_name = f"pithos-live-{finding.id.lower()}-{int(time.time())}"
            network = self.profile.environment.get("network")
            if not isinstance(network, str):
                network = agent_sandbox.network()
            image = agent_image.ensure_base()
            container = docker_ops.run(
                image,
                name=container_name,
                runtime=agent_sandbox.runtime(),
                network=network,
                memory="4g",
                env=container_env,
                mounts=mounts,
            )
            try:
                result = asyncio.run(
                    run_agent(
                        _live_agent_prompt(self.profile, finding),
                        container=container,
                        provider=provider,
                        model=model,
                        transcript_path=str(transcript),
                        progress_prefix=f"[verify:{finding.id}]",
                        tools=_live_agent_tools(computer_use_mode),
                        system_prompt=_live_agent_system_prompt(computer_use_mode),
                        skill_paths=_live_agent_skill_paths(computer_use_mode),
                        event_sink=getattr(self, "event_sink", NULL_EVENT_SINK),
                    )
                )
            finally:
                docker_ops.rm(container)
        return self._verdict_from_agent_result(finding, finding_dir, plan, result)

    def _verdict_from_agent_result(
        self,
        finding: RuntimeFinding,
        finding_dir: Path,
        plan: VerificationPlan,
        result,
    ) -> RuntimeVerdict:
        output = result.find_tagged_message("runtime_verdict_json")
        (finding_dir / "live-agent-output.txt").write_text(
            result.last_assistant_message or output,
            encoding="utf-8",
        )
        verdict_data = _extract_verdict_payload(output)
        if not verdict_data:
            return RuntimeVerdict(
                finding_id=finding.id,
                title=finding.title,
                plugin=self.name,
                status=RUNTIME_INCONCLUSIVE,
                confidence="low",
                evidence=[
                    "Verification agent did not emit a valid <runtime_verdict_json> payload.",
                    result.error or "No agent transport error was reported.",
                ],
                error=result.error,
                artifacts={"transcript": str(finding_dir / "live-agent-transcript.jsonl")},
                plan=plan.to_dict(),
            )
        verdict = _verdict_from_payload(finding, plan, verdict_data, plugin=self.name)
        verdict.artifacts["transcript"] = str(finding_dir / "live-agent-transcript.jsonl")
        if _profile_computer_use_mode(self.profile) == COMPUTER_USE_DAYTONA:
            daytona_policy = _daytona_computer_use_policy(result)
            if daytona_policy:
                return RuntimeVerdict(
                    finding_id=finding.id,
                    title=finding.title,
                    plugin=self.name,
                    status=RUNTIME_BLOCKED,
                    confidence="low",
                    evidence=[
                        "Daytona computer use was requested, but the live-agent transcript did "
                        "not include any Daytona Toolbox Computer Use API call.",
                        *daytona_policy,
                    ],
                    error="missing Daytona computer-use API evidence",
                    artifacts={"transcript": str(finding_dir / "live-agent-transcript.jsonl")},
                    plan=plan.to_dict(),
                )
        return verdict

    def _blocked(
        self, finding: RuntimeFinding, plan: VerificationPlan, reason: str
    ) -> RuntimeVerdict:
        return RuntimeVerdict(
            finding_id=finding.id,
            title=finding.title,
            plugin=self.name,
            status=RUNTIME_BLOCKED,
            confidence="low",
            evidence=[reason],
            error=reason,
            plan=plan.to_dict(),
        )


class HarnessReplayVerifier(LiveAgentVerifier):
    name = "harness_replay"

    def make_plan(self, finding: RuntimeFinding) -> VerificationPlan:
        harness_plan = _finding_harness_plan(finding)
        return VerificationPlan(
            finding_id=finding.id,
            plugin=self.name,
            objective=(
                "Replay the structured exploit harness plan in a disposable runtime workspace "
                "and capture proof-of-concept evidence."
            ),
            preconditions=[
                "Live verification was explicitly enabled.",
                "Runtime profile preflight completed successfully.",
                "The finding includes a structured recommended_verification harness plan.",
                "Replay uses only configured local, staging, mock, or loopback resources.",
            ],
            probe={
                "kind": "structured_harness_replay",
                "install": self.profile.install_command,
                "start": self.profile.start_command,
                "healthcheck": self.profile.healthcheck_url,
                "harness_plan": harness_plan,
            },
            oracle={
                "confirmed_runtime": "Harness replay reproduced the unsafe behavior.",
                "not_reproduced": "Harness replay observed the expected safe rejection.",
                "inconclusive_runtime": "Harness replay could not reach a reliable conclusion.",
            },
        )


class HttpApiVerifier:
    name = "http_api"

    def __init__(self, profile: AppRuntimeProfile):
        self.profile = profile

    def make_plan(self, finding: RuntimeFinding) -> VerificationPlan:
        route = _route_from_finding(finding)
        method = _harness_method(_finding_harness_plan(finding)) or "GET"
        return VerificationPlan(
            finding_id=finding.id,
            plugin=self.name,
            objective=(
                "Probe an HTTP/API route with anonymous and profile-declared personas for the "
                "authorization or validation issue described by the finding."
            ),
            preconditions=[
                "Runtime profile can start the application.",
                "Runtime profile provides safe test personas or tokens.",
                "Any third-party side effects are mocked locally.",
            ],
            probe={"route": route, "method": method, "personas": sorted(self.profile.personas)},
            oracle={
                "confirmed_runtime": "Unauthorized or low-privilege persona receives a success response.",
                "not_reproduced": "Route rejects unauthorized personas with 401/403/404.",
            },
        )

    def verify(self, finding: RuntimeFinding, out_dir: Path) -> RuntimeVerdict:
        start = time.time()
        plan = self.make_plan(finding)
        finding_dir = out_dir / finding.id
        finding_dir.mkdir(parents=True, exist_ok=True)
        write_runtime_json(finding_dir / "plan.json", plan)

        if not self.profile.verification.get("execute_app"):
            verdict = RuntimeVerdict(
                finding_id=finding.id,
                title=finding.title,
                plugin=self.name,
                status=RUNTIME_BLOCKED,
                confidence="low",
                evidence=[
                    "HTTP/API verification would execute application code.",
                    "Pass --execute-app with a safe runtime profile to enable this probe family.",
                ],
                error="app execution not enabled",
                plan=plan.to_dict(),
            )
            write_runtime_json(finding_dir / "verdict.json", verdict)
            return verdict

        if not self.profile.verification.get("preflight", {}).get("ready"):
            verdict = RuntimeVerdict(
                finding_id=finding.id,
                title=finding.title,
                plugin=self.name,
                status=RUNTIME_BLOCKED,
                confidence="low",
                evidence=[
                    "runtime environment preflight failed; see verify/RUNTIME-SETUP.md",
                ],
                error="runtime environment preflight failed",
                plan=plan.to_dict(),
            )
            write_runtime_json(finding_dir / "verdict.json", verdict)
            return verdict

        if not self.profile.start_command or not self.profile.healthcheck_url:
            verdict = RuntimeVerdict(
                finding_id=finding.id,
                title=finding.title,
                plugin=self.name,
                status=RUNTIME_BLOCKED,
                confidence="low",
                evidence=[
                    "HTTP/API verification requires start and healthcheck fields in the runtime profile.",
                    "No safe app runtime was started.",
                ],
                error="missing start/healthcheck runtime profile fields",
                plan=plan.to_dict(),
            )
            write_runtime_json(finding_dir / "verdict.json", verdict)
            return verdict

        if not self.profile.personas:
            verdict = RuntimeVerdict(
                finding_id=finding.id,
                title=finding.title,
                plugin=self.name,
                status=RUNTIME_BLOCKED,
                confidence="low",
                evidence=[
                    "HTTP/API verification requires safe test personas or tokens in the runtime profile.",
                ],
                error="missing personas in runtime profile",
                plan=plan.to_dict(),
            )
            write_runtime_json(finding_dir / "verdict.json", verdict)
            return verdict

        route = str(plan.probe.get("route") or "")
        if not route:
            verdict = RuntimeVerdict(
                finding_id=finding.id,
                title=finding.title,
                plugin=self.name,
                status=RUNTIME_INCONCLUSIVE,
                confidence="low",
                evidence=["Could not infer an HTTP route from finding file paths."],
                plan=plan.to_dict(),
            )
            write_runtime_json(finding_dir / "verdict.json", verdict)
            return verdict

        try:
            with EphemeralAppSandbox(self.profile, finding_dir) as app:
                app.prepare(build=False, seed=True)
                app.start()
                if not app.wait_healthcheck(timeout=60):
                    raise RuntimeError("healthcheck did not become ready")
                matrix = self._run_matrix(route, str(plan.probe["method"]))
                write_runtime_json(finding_dir / "http-matrix.json", matrix)
                verdict = self._verdict_from_matrix(finding, plan, matrix)
        except Exception as e:
            verdict = RuntimeVerdict(
                finding_id=finding.id,
                title=finding.title,
                plugin=self.name,
                status=RUNTIME_BLOCKED,
                confidence="low",
                evidence=["Could not start/probe the app runtime safely."],
                error=f"{type(e).__name__}: {e}",
                plan=plan.to_dict(),
            )
        verdict.timings["http_api"] = time.time() - start
        write_runtime_json(finding_dir / "verdict.json", verdict)
        return verdict

    def _run_matrix(self, route: str, method: str) -> dict[str, Any]:
        url = _join_url(str(self.profile.healthcheck_url), route)
        personas = [{"name": "anonymous", "headers": {}}]
        for name, config in sorted(self.profile.personas.items()):
            headers = _persona_headers(config)
            personas.append({"name": name, "headers": headers})
        results = [
            _http_probe(
                url,
                method=method,
                persona=str(persona["name"]),
                headers=dict(persona["headers"]),
            )
            for persona in personas
        ]
        return {"route": route, "url": url, "method": method, "results": results}

    def _verdict_from_matrix(
        self,
        finding: RuntimeFinding,
        plan: VerificationPlan,
        matrix: dict[str, Any],
    ) -> RuntimeVerdict:
        results = matrix["results"]
        anonymous = next((item for item in results if item["persona"] == "anonymous"), None)
        successful = [item for item in results if _http_success(int(item["status"]))]
        rejected = [item for item in results if int(item["status"]) in {401, 403, 404}]
        evidence = [
            f"Probed {matrix['method']} {matrix['route']} as {len(results)} persona(s).",
            "HTTP matrix: " + ", ".join(f"{item['persona']}={item['status']}" for item in results),
            f"Captured detailed matrix artifact with URL {matrix['url']}.",
        ]
        if anonymous and _http_success(int(anonymous["status"])) and _auth_finding(finding):
            return RuntimeVerdict(
                finding_id=finding.id,
                title=finding.title,
                plugin=self.name,
                status=RUNTIME_CONFIRMED,
                confidence="medium",
                evidence=evidence
                + [
                    "Anonymous access succeeded for an auth/authorization finding, "
                    "which is a direct missing-auth runtime signal.",
                ],
                artifacts={"http_matrix": "http-matrix.json"},
                plan=plan.to_dict(),
            )
        if rejected and len(rejected) == len(results):
            return RuntimeVerdict(
                finding_id=finding.id,
                title=finding.title,
                plugin=self.name,
                status=RUNTIME_NOT_REPRODUCED,
                confidence="medium",
                evidence=evidence
                + ["All configured personas were rejected with 401/403/404 responses."],
                artifacts={"http_matrix": "http-matrix.json"},
                plan=plan.to_dict(),
            )
        return RuntimeVerdict(
            finding_id=finding.id,
            title=finding.title,
            plugin=self.name,
            status=RUNTIME_INCONCLUSIVE,
            confidence="low",
            evidence=evidence
            + [
                f"{len(successful)} persona(s) received success responses, but no "
                "category-specific HTTP oracle could prove unsafe impact.",
            ],
            artifacts={"http_matrix": "http-matrix.json"},
            plan=plan.to_dict(),
        )


def _policy_exists(
    sql: str,
    *,
    table: str,
    operation: str,
    policy_name: str,
    predicate: str,
) -> bool:
    pattern = (
        rf"CREATE\s+POLICY\s+\"{re.escape(policy_name)}\""
        rf".{{0,800}}?ON\s+{re.escape(table)}\s+FOR\s+{operation}"
        rf".{{0,800}}?{predicate}"
    )
    return bool(re.search(pattern, sql, re.IGNORECASE | re.DOTALL))


def _write_verdict_markdown(path: Path, verdict: RuntimeVerdict) -> None:
    lines = [
        f"# Runtime Verdict: {verdict.finding_id}",
        "",
        f"- Status: `{verdict.status}`",
        f"- Plugin: `{verdict.plugin}`",
        f"- Confidence: `{verdict.confidence}`",
        "",
        "## Evidence",
        "",
        *[f"- {item}" for item in verdict.evidence],
    ]
    if verdict.error:
        lines += ["", "## Error", "", verdict.error]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _route_from_files(files: list[str]) -> str | None:
    for f in files:
        if f.startswith("app/api/") and f.endswith(("/route.ts", "/route.tsx")):
            route = "/" + f.removeprefix("app/").removesuffix("/route.ts").removesuffix(
                "/route.tsx"
            )
            return route.replace("[", ":").replace("]", "")
    return None


def _route_from_finding(finding: RuntimeFinding) -> str | None:
    harness_plan = _finding_harness_plan(finding)
    for key in ("route", "endpoint", "path", "entrypoint", "url"):
        value = harness_plan.get(key)
        if isinstance(value, str) and value.strip():
            return _path_from_route_or_url(value)
    return _route_from_files(finding.files)


def _path_from_route_or_url(value: str) -> str:
    value = value.strip()
    if value.startswith(("http://", "https://")):
        parsed = urllib.parse.urlparse(value)
        path = parsed.path or "/"
        return path + (f"?{parsed.query}" if parsed.query else "")
    if value.startswith("/"):
        return value
    return "/" + value


def _finding_harness_plan(finding: RuntimeFinding) -> dict[str, Any]:
    plan = dict(finding.recommended_verification or {})
    if not plan:
        return {}
    return plan


def _harness_method(harness_plan: dict[str, Any]) -> str | None:
    method = harness_plan.get("method") or harness_plan.get("http_method")
    if not method and isinstance(harness_plan.get("request"), dict):
        method = harness_plan["request"].get("method")
    if not method:
        return None
    method = str(method).strip().upper()
    return method if re.fullmatch(r"[A-Z]{3,10}", method) else None


def _join_url(base: str, route: str) -> str:
    base = base.rstrip("/") + "/"
    return urllib.parse.urljoin(base, route.lstrip("/"))


def _persona_headers(config: Any) -> dict[str, str]:
    if not isinstance(config, dict):
        return {}
    headers: dict[str, str] = {}
    auth_env = config.get("auth_header_env")
    if auth_env:
        value = os.environ.get(str(auth_env), "")
        if value:
            headers["Authorization"] = value
    bearer_env = config.get("bearer_token_env")
    if bearer_env:
        value = os.environ.get(str(bearer_env), "")
        if value:
            headers["Authorization"] = f"Bearer {value}"
    header_env = config.get("headers")
    if isinstance(header_env, dict):
        for key, value in header_env.items():
            resolved = _resolve_header_value(value)
            if resolved:
                headers[str(key)] = resolved
    return headers


def _resolve_header_value(value: Any) -> str:
    if isinstance(value, str) and value.startswith("env:"):
        return os.environ.get(value[4:], "")
    if isinstance(value, str) and value.startswith("$"):
        return os.environ.get(value.removeprefix("${").removesuffix("}").removeprefix("$"), "")
    return str(value) if value else ""


def _http_probe(
    url: str,
    *,
    method: str,
    persona: str,
    headers: dict[str, str],
) -> dict[str, Any]:
    safe_headers = {key: _redacted_header_value(key, value) for key, value in headers.items()}
    request = urllib.request.Request(url, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=10) as resp:
            body = resp.read(4096).decode("utf-8", errors="replace")
            return {
                "persona": persona,
                "status": resp.status,
                "headers": safe_headers,
                "body_excerpt": body[:500],
                "error": None,
            }
    except urllib.error.HTTPError as e:
        body = e.read(4096).decode("utf-8", errors="replace")
        return {
            "persona": persona,
            "status": e.code,
            "headers": safe_headers,
            "body_excerpt": body[:500],
            "error": None,
        }
    except Exception as e:
        return {
            "persona": persona,
            "status": 0,
            "headers": safe_headers,
            "body_excerpt": "",
            "error": f"{type(e).__name__}: {e}",
        }


def _redacted_header_value(key: str, value: str) -> str:
    if key.lower() in {"authorization", "cookie", "x-api-key"} and value:
        return "<redacted>"
    return value


def _http_success(status: int) -> bool:
    return 200 <= status < 400


def _auth_finding(finding: RuntimeFinding) -> bool:
    text = " ".join(
        [
            finding.title,
            finding.category,
            finding.exploit_scenario,
            *finding.evidence,
        ]
    ).lower()
    return any(word in text for word in ("auth", "authorization", "permission", "scope"))


def _write_harness_artifacts(
    finding_dir: Path, finding: RuntimeFinding, harness_plan: dict[str, Any]
) -> None:
    write_runtime_json(finding_dir / "harness-plan.json", harness_plan)
    replay = _harness_replay_script(finding, harness_plan)
    (finding_dir / "replay.sh").write_text(replay, encoding="utf-8")
    write_runtime_json(
        finding_dir / "coverage.json",
        {
            "finding_id": finding.id,
            "harness_plan": bool(harness_plan),
            "entrypoint": harness_plan.get("entrypoint")
            or harness_plan.get("route")
            or harness_plan.get("endpoint"),
            "expected_vulnerable_signal": harness_plan.get("expected_vulnerable_signal"),
            "expected_safe_signal": harness_plan.get("expected_safe_signal"),
            "artifacts_to_capture": harness_plan.get("artifacts_to_capture") or [],
        },
    )


def _attach_harness_artifacts(verdict: RuntimeVerdict) -> None:
    verdict.artifacts.setdefault("harness_plan", "harness-plan.json")
    verdict.artifacts.setdefault("replay_script", "replay.sh")
    verdict.artifacts.setdefault("coverage", "coverage.json")


def _harness_replay_script(finding: RuntimeFinding, harness_plan: dict[str, Any]) -> str:
    method = _harness_method(harness_plan) or "GET"
    route = _path_from_route_or_url(
        str(
            harness_plan.get("route")
            or harness_plan.get("endpoint")
            or harness_plan.get("entrypoint")
            or "/"
        )
    )
    payloads = harness_plan.get("payloads") or []
    payload_note = json.dumps(payloads, indent=2) if payloads else "[]"
    return f"""#!/bin/sh
set -eu

# Generated by PITHOS for replaying finding {finding.id}: {finding.title}
# Review profile personas, mocks, and seed data before running outside PITHOS.

BASE_URL="${{PITHOS_BASE_URL:-http://127.0.0.1:3000}}"
echo "Replay {method} $BASE_URL{route}"
echo 'Payload ideas:'
cat <<'JSON'
{payload_note}
JSON
curl -i -X {method} "$BASE_URL{route}"
"""


def _local_pi_env(
    app: EphemeralAppSandbox,
    agent_cfg: dict[str, object],
    *,
    computer_use: str = COMPUTER_USE_NONE,
    provider: str = "",
    model: str = "",
    image_agent_cfg: dict[str, str] | None = None,
) -> dict[str, str]:
    env = app.env()
    env["PI_OFFLINE"] = "1"
    env["PI_SKIP_VERSION_CHECK"] = "1"
    env["PI_TELEMETRY"] = "0"
    if normalize_computer_use_mode(computer_use) == COMPUTER_USE_DAYTONA:
        _strip_daytona_sandbox_credentials(env)
        env[COMPUTER_USE_ENV] = COMPUTER_USE_DAYTONA
        env[VERIFIER_PROVIDER_ENV] = provider
        env[VERIFIER_MODEL_ENV] = model
        env.update(_image_agent_env(image_agent_cfg))
    if agent_cfg.get("pi_config_dir"):
        assert app.root is not None
        pi_config_dir = Path(str(agent_cfg["pi_config_dir"]))
        target = app.root / "home" / ".pi" / "agent"
        target.mkdir(parents=True, exist_ok=True)
        for name in ("auth.json", "models.json"):
            source = pi_config_dir / name
            if source.is_file():
                shutil.copy2(source, target / name)
        env["HOME"] = str(app.root / "home")
    return env


def _image_agent_env(image_agent_cfg: dict[str, str] | None) -> dict[str, str]:
    if not image_agent_cfg:
        return {}
    provider = image_agent_cfg.get("provider")
    model = image_agent_cfg.get("model")
    if not provider or not model:
        return {}
    return {IMAGE_PROVIDER_ENV: provider, IMAGE_MODEL_ENV: model}


def _write_image_analysis_helper(finding_dir: Path, image_agent_cfg: dict[str, str]) -> None:
    if not image_agent_cfg:
        return
    helper = finding_dir / "pithos-image-analyze.py"
    helper.write_text(
        """#!/usr/bin/env python3
import base64
import json
import mimetypes
import os
from pathlib import Path
import subprocess
import sys


IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp"}


def blocks_to_text(content):
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\\n".join(
            block.get("text", "")
            for block in content
            if isinstance(block, dict) and block.get("type") == "text"
        )
    return ""


def discover_images(root):
    return sorted(
        path
        for path in root.rglob("*")
        if path.is_file() and path.suffix.lower() in IMAGE_EXTS
    )


def main():
    provider = os.environ.get("PITHOS_IMAGE_PROVIDER")
    model = os.environ.get("PITHOS_IMAGE_MODEL")
    if not provider or not model:
        raise SystemExit("PITHOS_IMAGE_PROVIDER and PITHOS_IMAGE_MODEL must both be set")

    artifact_root = Path(__file__).resolve().parent
    output_dir = artifact_root / "daytona-computer-use"
    output_dir.mkdir(parents=True, exist_ok=True)
    requested = [Path(arg) for arg in sys.argv[1:]]
    images = [path for path in requested if path.is_file()]
    if not images:
        images = discover_images(output_dir)
    if not images:
        raise SystemExit("no screenshot image artifacts found")

    image_payloads = []
    for path in images:
        mime = mimetypes.guess_type(path.name)[0] or "image/png"
        image_payloads.append(
            {
                "type": "image",
                "data": base64.b64encode(path.read_bytes()).decode("ascii"),
                "mimeType": mime,
            }
        )

    prompt = (
        "Analyze these PITHOS runtime-verification screenshots. Return concise textual "
        "observations: visible UI state, readable text, selected/focused controls, error "
        "messages, security-relevant evidence, and which screenshot path each observation "
        "came from. Screenshot paths: "
        + ", ".join(str(path) for path in images)
    )
    request = {
        "id": "pithos-image-analysis",
        "type": "prompt",
        "message": prompt,
        "images": image_payloads,
    }
    env = os.environ.copy()
    env.setdefault("PI_OFFLINE", "1")
    env.setdefault("PI_SKIP_VERSION_CHECK", "1")
    env.setdefault("PI_TELEMETRY", "0")
    proc = subprocess.Popen(
        ["pi", "--mode", "rpc", "--provider", provider, "--model", model, "--no-session"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    assert proc.stdin is not None
    assert proc.stdout is not None
    proc.stdin.write(json.dumps(request) + "\\n")
    proc.stdin.flush()
    proc.stdin.close()

    jsonl_path = output_dir / "image-analysis.jsonl"
    markdown_path = output_dir / "image-analysis.md"
    assistant_text = []
    with jsonl_path.open("w", encoding="utf-8") as transcript:
        for line in proc.stdout:
            transcript.write(line)
            transcript.flush()
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if event.get("type") == "message_end":
                message = event.get("message") or {}
                if message.get("role") == "assistant":
                    text = blocks_to_text(message.get("content"))
                    if text.strip():
                        assistant_text.append(text.strip())
            if event.get("type") == "agent_end":
                break
    if proc.poll() is None:
        proc.terminate()
    stderr = proc.stderr.read() if proc.stderr else ""
    markdown = "\\n\\n".join(assistant_text).strip()
    if not markdown:
        markdown = "No assistant image-analysis text was produced."
    if stderr.strip():
        markdown += "\\n\\n## stderr\\n\\n```\\n" + stderr.strip()[:4000] + "\\n```"
    markdown_path.write_text(markdown + "\\n", encoding="utf-8")
    print(f"Wrote image analysis to {markdown_path}")


if __name__ == "__main__":
    main()
""",
        encoding="utf-8",
    )


def _strip_daytona_sandbox_credentials(env: dict[str, str]) -> None:
    for key in list(env):
        upper = key.upper()
        if "DAYTONA" in upper or upper.startswith("SUPERAGENT"):
            env.pop(key, None)


def _profile_computer_use_mode(profile: AppRuntimeProfile) -> str:
    try:
        return normalize_computer_use_mode(str(profile.verification.get("computer_use") or "none"))
    except ValueError:
        return COMPUTER_USE_NONE


def _profile_image_agent_config(profile: AppRuntimeProfile) -> dict[str, str]:
    image_agent = profile.verification.get("image_agent")
    if not isinstance(image_agent, dict):
        return {}
    provider = str(image_agent.get("provider") or "")
    model = str(image_agent.get("model") or "")
    if not provider or not model:
        return {}
    return {"provider": provider, "model": model}


def _live_agent_tools(computer_use: str) -> list[str]:
    normalize_computer_use_mode(computer_use)
    return ["read", "bash"]


def _live_agent_skill_paths(computer_use: str) -> list[str]:
    if normalize_computer_use_mode(computer_use) != COMPUTER_USE_DAYTONA:
        return []
    return [str(_daytona_computer_use_skill_path())]


def _daytona_computer_use_skill_path() -> Path:
    return Path(__file__).resolve().parent / "skills" / "daytona-computer-use"


def _localize_live_agent_paths(text: str, *, repo_path: Path, artifacts_path: Path) -> str:
    return text.replace("/work/repo", str(repo_path)).replace(
        "/work/artifacts", str(artifacts_path)
    )


def _live_agent_image_analysis_prompt(profile: AppRuntimeProfile) -> str:
    if not _profile_image_agent_config(profile):
        return ""
    return f"""\

Configured image-analysis delegate:

- `{IMAGE_PROVIDER_ENV}` and `{IMAGE_MODEL_ENV}` are set for this live agent.
- PITHOS wrote `/work/artifacts/pithos-image-analyze.py`. It uses Pi RPC image payloads, not text
  paths, so the configured vision-capable model receives the actual screenshot bytes.
- After capturing screenshot artifacts, run the helper so the image model can describe the
  screenshots for your main verification loop.
- Save the JSONL/text output under `/work/artifacts/daytona-computer-use/`, for example:

```bash
mkdir -p /work/artifacts/daytona-computer-use
python3 /work/artifacts/pithos-image-analyze.py
```

- Read `/work/artifacts/daytona-computer-use/image-analysis.md` before deciding the runtime verdict,
  and cite its artifact path and observations in `runtime_verdict_json.evidence`.
"""


def _live_agent_daytona_prompt(profile: AppRuntimeProfile) -> str:
    if _profile_computer_use_mode(profile) != COMPUTER_USE_DAYTONA:
        return ""
    image_prompt = _live_agent_image_analysis_prompt(profile)
    return f"""\
## Mandatory Daytona Desktop Verification Skill

Verify this finding the way a Cursor agent verifies a feature: use the computer, open visible tools,
interact with the live software, and produce screenshot-backed evidence.

PITHOS loaded the `daytona-computer-use` skill for this run. Read and follow that skill before any
desktop, browser UI, screenshot, accessibility, mouse, keyboard, window, display, or recording work.

Superagent has already started Daytona Computer Use and enabled recordings. Use the local Daytona
Toolbox Computer Use API at `http://127.0.0.1:2280`; do not use `cu-*` shim commands.

Required workflow:

1. Start with Computer Use API visibility: call `/computeruse/status`, `/computeruse/display/info`,
   `/computeruse/display/windows`, `/computeruse/a11y/tree`, and `/computeruse/screenshot`, writing
   JSON and decoded screenshot artifacts under `/work/artifacts`.
2. Use normal `read` and `bash` tools when needed to understand or set up the project, but do not
   accept or reject the finding from source review, typechecking, unit tests, or headless scripts alone.
3. Open and use desktop-visible software through the API workflow in the skill:
   - For web/app behavior, start the app if needed, open a browser to the local URL, click/type through
     the vulnerable or protected flow, and capture before/after screenshots.
   - For terminal-only behavior, open or focus a visible terminal, run the relevant command flow there,
     and capture screenshots of the terminal evidence.
4. Inspect screenshot image artifacts directly when the configured Pi model supports image inputs
   (for example GPT-5.5). If image inspection is unavailable or ambiguous, fall back to textual
   evidence from `/computeruse/a11y/tree`, browser/DOM output, terminal logs, and app responses
   instead of claiming that screenshots cannot be used.
5. The final verdict must cite the Computer Use API calls, screenshots, image/text observations, and
   visible desktop observations that
   confirm, disprove, or block the finding. A verdict based only on `read`, `grep`, package install,
   build, test, or a reproduction script is invalid for Daytona computer-use verification.

{image_prompt}
"""


def _live_agent_harness_prompt(finding: RuntimeFinding) -> str:
    harness_plan = _finding_harness_plan(finding)
    if not harness_plan:
        return ""
    return f"""\
## Structured Exploit Harness Plan

PITHOS static research produced a replay plan for this finding. Treat it as the primary runtime
workflow unless live evidence falsifies a precondition. Reproduce the steps in the disposable
workspace, capture the requested artifacts, and write any proof-of-concept helpers under
`/work/artifacts`.

<harness_plan_json>
{json.dumps(harness_plan, indent=2)}
</harness_plan_json>

Your verdict evidence must explain which plan steps were attempted, which expected vulnerable or
safe signal appeared, and where the replay artifacts were written.
"""


def _daytona_computer_use_policy(result) -> list[str]:
    for msg in getattr(result, "messages", []) or []:
        if msg.get("role") != "assistant":
            continue
        content = msg.get("content")
        if not isinstance(content, list):
            continue
        for block in content:
            if not isinstance(block, dict) or block.get("type") != "toolCall":
                continue
            name = str(block.get("name") or "")
            if name != "bash":
                continue
            args = block.get("arguments")
            command = args.get("command") if isinstance(args, dict) else ""
            if _bash_command_uses_daytona_api(str(command)):
                return []
    return ["no Daytona Toolbox Computer Use API call was run"]


def _normalize_daytona_command_text(command: str) -> str:
    for dash in ("\u2010", "\u2011", "\u2012", "\u2013", "\u2014", "\u2212"):
        command = command.replace(dash, "-")
    return command.lower()


def _daytona_bash_segments(command: str) -> list[str]:
    return [
        segment.strip()
        for segment in re.split(r"\s*(?:&&|\|\||;|\n|\|)\s*", command)
        if segment.strip()
    ]


def _segment_calls_safe_daytona_api(segment: str) -> bool:
    return _segment_calls_daytona_api_path(segment, DAYTONA_SAFE_API_PATHS)


def _segment_calls_daytona_api_path(segment: str, paths: tuple[str, ...]) -> bool:
    for path in paths:
        if _daytona_api_path_pattern(path).search(segment):
            return True
    return False


def _daytona_api_path_pattern(path: str) -> re.Pattern[str]:
    pattern = re.escape(path)
    pattern = pattern.replace(re.escape("{processName}"), r"[^/?#\s]+")
    pattern = pattern.replace(re.escape("{id}"), r"[^/?#\s]+")
    return re.compile(pattern)


def _bash_command_uses_daytona_api(command: str) -> bool:
    normalized = _normalize_daytona_command_text(command)
    for segment in _daytona_bash_segments(normalized):
        if _segment_calls_safe_daytona_api(segment):
            return True
    return False


def _extract_verdict_payload(text: str) -> dict[str, object] | None:
    raw = parse_xml_tag(text, "runtime_verdict_json") or text.strip()
    if raw.startswith("```"):
        raw = re.sub(r"^```(?:json)?\s*", "", raw)
        raw = re.sub(r"\s*```$", "", raw)
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


def _verdict_from_payload(
    finding: RuntimeFinding,
    plan: VerificationPlan,
    payload: dict[str, object],
    *,
    plugin: str,
) -> RuntimeVerdict:
    status = str(payload.get("status") or RUNTIME_INCONCLUSIVE)
    confidence = str(payload.get("confidence") or "low")
    evidence_raw = payload.get("evidence") or []
    evidence = (
        [str(item) for item in evidence_raw]
        if isinstance(evidence_raw, list)
        else [str(evidence_raw)]
    )
    artifacts = payload.get("artifacts") if isinstance(payload.get("artifacts"), dict) else {}
    error = payload.get("error")
    try:
        return RuntimeVerdict(
            finding_id=finding.id,
            title=finding.title,
            plugin=plugin,
            status=status,
            confidence=confidence,
            evidence=evidence,
            error=str(error) if error else None,
            artifacts={str(k): str(v) for k, v in dict(artifacts or {}).items()},
            plan=plan.to_dict(),
        )
    except ValueError:
        return RuntimeVerdict(
            finding_id=finding.id,
            title=finding.title,
            plugin=plugin,
            status=RUNTIME_INCONCLUSIVE,
            confidence="low",
            evidence=[
                f"Verification agent emitted invalid status: {status}",
                *evidence,
            ],
            plan=plan.to_dict(),
        )


def _live_agent_system_prompt(computer_use: str = COMPUTER_USE_NONE) -> str:
    prompt = """\
You are running authorized live security verification inside a disposable PITHOS sandbox.

Hard requirements:
- Do not modify the original source checkout. Work only inside /work/repo and /work/artifacts.
- Do not fix code, commit code, open PRs, or make unrelated changes.
- Use only the configured staging, sandbox, mock, local, or loopback resources. Do not contact
  production systems or real customer data.
- Prefer local tests, scripts, seeded data, local services, and loopback targets when they provide
  reliable evidence.
- Output exactly one <runtime_verdict_json>...</runtime_verdict_json> object.
"""
    if normalize_computer_use_mode(computer_use) != COMPUTER_USE_DAYTONA:
        return prompt
    return (
        prompt
        + """
Daytona Computer Use:
- The outer Superagent Daytona sandbox has already started Daytona Computer Use and enabled
  recordings for this live agent.
- PITHOS loaded the `daytona-computer-use` skill. Use that skill's Daytona Toolbox API workflow for
  desktop, browser UI, screenshots, accessibility, mouse, keyboard, window, display, and recording
  evidence.
- Do not use `cu-*` shim commands, create wrappers, start Xvfb, start XFCE, start x11vnc, start
  noVNC, or create a nested Daytona sandbox yourself.
- Do not kill `/usr/local/lib/daytona-computer-use`, `/usr/local/bin/daytona`, or PID 1. Do not run
  `/usr/local/bin/daytona`, and do not restart Xvfb, x11vnc, noVNC, xfce, Daytona services, or
  Daytona Computer Use.
- Do not use raw VNC, X11, window-manager, display, or Daytona infrastructure commands directly.
  Desktop/computer-use control and diagnostics must use the local Toolbox API only.
- You may use normal read/bash tools to understand or set up the project, but every Daytona verdict
  must be verified through visible desktop interaction: browser flows, terminal flows, screenshots,
  accessibility tree evidence, or other Toolbox API observations.
- Your first computer-use bash actions should call `/computeruse/status` and
  `/computeruse/screenshot`.
- Open/use browser or terminal windows as needed, like a Cursor agent verifying a feature in its VM.
- Take another screenshot after desktop/UI actions. If your configured Pi model supports image inputs
  such as GPT-5.5, inspect the screenshot image directly; otherwise corroborate the screenshot with
  `/computeruse/a11y/tree`, DOM output, terminal output, logs, or other textual UI evidence.
- If `PITHOS_IMAGE_PROVIDER` and `PITHOS_IMAGE_MODEL` are set, use that configured Pi image-analysis
  delegate for screenshot PNG artifacts before emitting your verdict, then cite the resulting
  analysis artifact and observations.
- Include the Toolbox API endpoints you called and their artifact paths in the final runtime verdict
  evidence.
- Treat coordinates as screenshot/API-space coordinates when display scaling is reported.
- If any Toolbox API call returns `connection is shut down`, stop using Computer Use and emit a
  blocked verdict with evidence that Daytona Computer Use infrastructure is unavailable.
- If UI actions do not affect the expected screen, use `/computeruse/status`,
  `/computeruse/display/info`, `/computeruse/display/windows`, `/computeruse/process-status`, and
  `/computeruse/a11y/tree` diagnostics before trying more actions.
"""
    )


def _live_agent_prompt(profile: AppRuntimeProfile, finding: RuntimeFinding) -> str:
    profile_summary = {
        "install": profile.install_command,
        "build": profile.build_command,
        "start": profile.start_command,
        "healthcheck": profile.healthcheck_url,
        "seed": profile.seed_command,
        "required_env": required_env_names(profile),
        "services": profile.services,
        "terminals": profile.terminals,
        "personas": profile.personas,
        "mocks": profile.mocks,
    }
    return f"""\
Verify this PITHOS finding against the live project mounted at /work/repo.

{_live_agent_daytona_prompt(profile)}
{_live_agent_harness_prompt(finding)}
Finding:
{json.dumps(finding.to_dict(), indent=2)}

Runtime profile:
{json.dumps(profile_summary, indent=2)}

Use the repo's own tests, scripts, commands, app startup, database clients, workers, queues,
browser-like requests, or local mocks as appropriate. You decide the reproduction workflow.

Write any supporting evidence under /work/artifacts. Return only:
<runtime_verdict_json>
{{
  "status": "confirmed_runtime|not_reproduced|inconclusive_runtime|blocked",
  "confidence": "high|medium|low",
  "evidence": [
    "what you ran",
    "what live signal you observed",
    "why that confirms, disproves, or blocks the finding"
  ],
  "artifacts": {{}}
}}
</runtime_verdict_json>
"""
