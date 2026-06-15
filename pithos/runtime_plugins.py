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
import re
import shlex
import shutil
import time
import urllib.request
from pathlib import Path
from typing import Callable, Protocol

from . import agent_image, docker_ops, sandbox as agent_sandbox
from .agent import parse_xml_tag, run_agent, run_agent_process
from .computer_use import (
    COMPUTER_USE_DAYTONA,
    COMPUTER_USE_ENV,
    COMPUTER_USE_NONE,
    DAYTONA_COMMANDS,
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
        return OAuthSubjectVerifier(profile)
    if "webhook" in text and ("ssrf" in text or "dns" in text or "outbound" in text):
        return WebhookSsrfVerifier(profile)
    if "event" in text and ("cross-organization" in text or "customer" in text or "member" in text):
        return EventTenantVerifier(profile)
    if "image-resizer" in text or ("s3" in text and "image" in text):
        return MediaProcessingVerifier(profile)
    if "scope" in text and any(word in text for word in ("payout", "account", "read")):
        return TokenScopeVerifier(profile)
    if profile.database.get("type") in {"supabase", "postgres", "postgresql"} and any(
        f.startswith("supabase/migrations/") for f in finding.files
    ):
        return SqlRlsVerifier(profile)
    if any(word in text for word in ("rls", "policy", "tenant", "billing", "credit_balance")):
        return SqlRlsVerifier(profile)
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


class OAuthSubjectVerifier(SourceOracleVerifier):
    name = "oauth_subject"
    kind = "oauth_organization_subject_binding"
    objective = "Verify that OAuth organization-subject resolution binds user membership to the requested organization."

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
            if app.backend == "local":
                local_env = _local_pi_env(
                    app,
                    agent_cfg,
                    computer_use=computer_use_mode,
                    provider=provider,
                    model=model,
                )
                if computer_use_mode == COMPUTER_USE_DAYTONA:
                    healthcheck_error = _daytona_computer_use_healthcheck(
                        app,
                        finding_dir,
                        local_env,
                    )
                    if healthcheck_error:
                        initial_healthcheck_error = healthcheck_error
                        recycle_error = _daytona_computer_use_recycle(
                            app,
                            finding_dir,
                            local_env,
                            initial_healthcheck_error,
                        )
                        if not recycle_error:
                            post_recycle_healthcheck_error = _daytona_computer_use_healthcheck(
                                app,
                                finding_dir,
                                local_env,
                                artifact_name="computer-use-healthcheck-after-recycle",
                            )
                            healthcheck_error = (
                                [
                                    "Daytona Computer Use remained unhealthy after one "
                                    "orchestrator-owned recycle.",
                                    "Initial healthcheck failure:",
                                    *initial_healthcheck_error,
                                    "Post-recycle healthcheck failure:",
                                    *post_recycle_healthcheck_error,
                                ]
                                if post_recycle_healthcheck_error
                                else None
                            )
                        if recycle_error or healthcheck_error:
                            evidence = recycle_error or healthcheck_error
                            return RuntimeVerdict(
                                finding_id=finding.id,
                                title=finding.title,
                                plugin=self.name,
                                status=RUNTIME_BLOCKED,
                                confidence="low",
                                evidence=evidence,
                                error="computer_use_infra_unhealthy",
                                artifacts={
                                    "computer_use_healthcheck": str(
                                        finding_dir / "computer-use-healthcheck"
                                    ),
                                    "computer_use_recycle": str(
                                        finding_dir / "computer-use-recycle"
                                    ),
                                    "computer_use_healthcheck_after_recycle": str(
                                        finding_dir
                                        / "computer-use-healthcheck-after-recycle"
                                    ),
                                },
                                plan=plan.to_dict(),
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
                        message_guard=_live_agent_message_guard(computer_use_mode),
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
            container_env = {**agent_sandbox.container_env({}), **app.verification_env()}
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
                        message_guard=_live_agent_message_guard(computer_use_mode),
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
            if _profile_computer_use_mode(self.profile) == COMPUTER_USE_DAYTONA and (
                daytona_guard_error := _daytona_guard_error(result)
            ):
                return RuntimeVerdict(
                    finding_id=finding.id,
                    title=finding.title,
                    plugin=self.name,
                    status=RUNTIME_BLOCKED,
                    confidence="low",
                    evidence=[daytona_guard_error],
                    error=daytona_guard_error,
                    artifacts={"transcript": str(finding_dir / "live-agent-transcript.jsonl")},
                    plan=plan.to_dict(),
                )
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
                        "not include any cu-* computer-use command.",
                        *daytona_policy,
                    ],
                    error="missing Daytona computer-use evidence",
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


class HttpApiVerifier:
    name = "http_api"

    def __init__(self, profile: AppRuntimeProfile):
        self.profile = profile

    def make_plan(self, finding: RuntimeFinding) -> VerificationPlan:
        route = _route_from_files(finding.files)
        return VerificationPlan(
            finding_id=finding.id,
            plugin=self.name,
            objective="Probe an HTTP/API route for the authorization or validation issue described by the finding.",
            preconditions=[
                "Runtime profile can start the application.",
                "Runtime profile provides safe test personas or tokens.",
                "Any third-party side effects are mocked locally.",
            ],
            probe={"route": route, "method": "GET"},
            oracle={
                "confirmed_runtime": "Unsafe status/body/side effect observed.",
                "not_reproduced": "Route rejected the unsafe request.",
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

        route = plan.probe.get("route")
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
                url = self.profile.healthcheck_url.rstrip("/") + route
                with urllib.request.urlopen(url, timeout=10) as resp:
                    body = resp.read(4096).decode("utf-8", errors="replace")
                verdict = RuntimeVerdict(
                    finding_id=finding.id,
                    title=finding.title,
                    plugin=self.name,
                    status=RUNTIME_INCONCLUSIVE,
                    confidence="low",
                    evidence=[
                        f"Route {route} responded with HTTP {resp.status}.",
                        "No category-specific HTTP oracle is implemented for this finding yet.",
                        body[:500],
                    ],
                    plan=plan.to_dict(),
                )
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


def _local_pi_env(
    app: EphemeralAppSandbox,
    agent_cfg: dict[str, object],
    *,
    computer_use: str = COMPUTER_USE_NONE,
    provider: str = "",
    model: str = "",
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


def _strip_daytona_sandbox_credentials(env: dict[str, str]) -> None:
    for key in list(env):
        upper = key.upper()
        if "DAYTONA" in upper or upper.startswith("SUPERAGENT"):
            env.pop(key, None)


def _daytona_computer_use_healthcheck(
    app: EphemeralAppSandbox,
    finding_dir: Path,
    env: dict[str, str],
    *,
    artifact_name: str = "computer-use-healthcheck",
) -> list[str] | None:
    health_dir = finding_dir / artifact_name
    health_dir.mkdir(parents=True, exist_ok=True)
    q = shlex.quote(str(health_dir))
    command = f"""set -e
for cmd in cu-info cu-status cu-display cu-windows cu-a11y-tree cu-screenshot cu-process-status; do
  command -v "$cmd" >/dev/null || {{ echo "missing $cmd" >&2; exit 127; }}
done
cu-info > {q}/cu-info.json
cu-status > {q}/cu-status.json
cu-display > {q}/cu-display.json
cu-windows > {q}/cu-windows.json
cu-process-status xvfb > {q}/process-xvfb.json
cu-process-status xfce > {q}/process-xfce.json
cu-process-status x11vnc > {q}/process-x11vnc.json
cu-process-status novnc > {q}/process-novnc.json
python3 - <<'PY'
import json
import pathlib
import sys

root = pathlib.Path({str(health_dir)!r})
processes = ("xvfb", "xfce", "x11vnc", "novnc")


def is_running(value):
    if isinstance(value, list):
        return any(is_running(item) for item in value)
    if not isinstance(value, dict):
        return False
    if any(value.get(key) is True for key in ("running", "ready", "started", "healthy")):
        return True
    status = str(value.get("status") or value.get("state") or value.get("phase") or "").lower()
    if status in {"running", "ready", "started", "healthy", "up"}:
        return True
    return any(is_running(item) for item in value.values() if isinstance(item, (dict, list)))


unhealthy = []
for process in processes:
    data = json.loads((root / f"process-{{process}}.json").read_text(encoding="utf-8"))
    if not is_running(data):
        unhealthy.append(f"{{process}}: {{json.dumps(data, sort_keys=True)[:500]}}")

if unhealthy:
    print("Computer Use process healthcheck failed:", file=sys.stderr)
    print("\\n".join(unhealthy), file=sys.stderr)
    sys.exit(1)
PY
cu-a11y-tree --scope focused --max-depth 1 > {q}/a11y-tree.json
cu-screenshot {q}/screenshot.png --show-cursor > {q}/screenshot.json
test -s {q}/screenshot.png
"""
    result = app.run(command, timeout=60, extra_env=env)
    write_runtime_json(health_dir / "result.json", result.to_dict())
    if result.returncode == 0:
        return None
    output = "\n".join(part for part in (result.stdout, result.stderr) if part).strip()
    evidence = [
        "Daytona Computer Use healthcheck failed before launching the live verification agent.",
        "The live agent was not started because Computer Use is owned by the outer orchestrator.",
        f"Healthcheck artifacts: {health_dir}",
    ]
    if output:
        evidence.append(output[:2000])
    else:
        evidence.append(f"Healthcheck command exited with code {result.returncode}.")
    return evidence


def _daytona_computer_use_recycle(
    app: EphemeralAppSandbox,
    finding_dir: Path,
    env: dict[str, str],
    initial_healthcheck_error: list[str],
) -> list[str] | None:
    recycle_dir = finding_dir / "computer-use-recycle"
    recycle_dir.mkdir(parents=True, exist_ok=True)
    q = shlex.quote(str(recycle_dir))
    command = f"""set -e
command -v cu-api >/dev/null || {{ echo "missing cu-api" >&2; exit 127; }}
set +e
cu-api POST /stop > {q}/stop.json
stop_rc=$?
echo "$stop_rc" > {q}/stop.exit
sleep 2
cu-api POST /start > {q}/start.json
start_rc=$?
echo "$start_rc" > {q}/start.exit
sleep 3
exit "$start_rc"
"""
    result = app.run(command, timeout=90, extra_env=env)
    write_runtime_json(recycle_dir / "result.json", result.to_dict())
    if result.returncode == 0:
        return None
    output = "\n".join(part for part in (result.stdout, result.stderr) if part).strip()
    evidence = [
        "Daytona Computer Use healthcheck failed before launching the live verification agent.",
        "PITHOS attempted one orchestrator-owned Computer Use stop/start recycle.",
        "The live agent was not started because Computer Use remained owned by the outer orchestrator.",
        f"Recycle artifacts: {recycle_dir}",
        "Initial healthcheck failure:",
        *initial_healthcheck_error,
    ]
    if output:
        evidence.append(output[:2000])
    else:
        evidence.append(f"Recycle command exited with code {result.returncode}.")
    return evidence


def _profile_computer_use_mode(profile: AppRuntimeProfile) -> str:
    try:
        return normalize_computer_use_mode(str(profile.verification.get("computer_use") or "none"))
    except ValueError:
        return COMPUTER_USE_NONE


def _live_agent_tools(computer_use: str) -> list[str]:
    normalize_computer_use_mode(computer_use)
    return ["read", "bash"]


def _live_agent_message_guard(computer_use: str) -> Callable[[dict], str | None] | None:
    if normalize_computer_use_mode(computer_use) != COMPUTER_USE_DAYTONA:
        return None
    return _daytona_message_guard


def _localize_live_agent_paths(text: str, *, repo_path: Path, artifacts_path: Path) -> str:
    return text.replace("/work/repo", str(repo_path)).replace(
        "/work/artifacts", str(artifacts_path)
    )


def _live_agent_daytona_prompt(profile: AppRuntimeProfile) -> str:
    if _profile_computer_use_mode(profile) != COMPUTER_USE_DAYTONA:
        return ""
    return """\
## Mandatory Daytona Desktop Verification

Verify this finding the way a Cursor agent verifies a feature: use the computer, open visible tools,
interact with the live software, and produce screenshot-backed evidence.

Superagent has already installed the `cu-*` computer-use primitives in this Daytona sandbox. Use those
commands directly from bash; do not create wrappers, call a Daytona API yourself, or start a nested
desktop.

Every desktop, display, window, mouse, keyboard, screenshot, accessibility, VNC, X11, Daytona, and
Computer Use infrastructure operation must go through a `cu-*` command. Do not kill, restart,
replace, or repair Daytona computer-use infrastructure. In particular, do not kill
`/usr/local/lib/daytona-computer-use`, `/usr/local/bin/daytona`, or PID 1, and do not run
`/usr/local/bin/daytona`. If a `cu-*` command returns `connection is shut down`, stop computer-use
attempts and mark runtime verification blocked due to Daytona computer-use infrastructure failure.

Required workflow:

1. Start with computer visibility:

```bash
cu-info && cu-screenshot /work/artifacts/agent-initial-screenshot.png --show-cursor
```

2. Use normal `read` and `bash` tools when needed to understand or set up the project, but do not
   accept or reject the finding from source review, typechecking, unit tests, or headless scripts alone.
3. Open and use desktop-visible tools for verification:
   - For web/app behavior, start the app if needed, open a browser to the local URL, click/type through
     the vulnerable or protected flow, and capture before/after screenshots.
   - For terminal-only behavior, open or focus a visible terminal, run the relevant command flow there,
     and capture screenshots of the terminal evidence.
   - Use `cu-click`, `cu-right-click`, `cu-double-click`, `cu-type`, `cu-key`, `cu-hotkey`,
     `cu-scroll`, `cu-drag`, `cu-position`, `cu-windows`, `cu-a11y-*`, and screenshots as needed.
4. Inspect screenshot image artifacts directly when the configured Pi model supports image inputs
   (for example GPT-5.5). If image inspection is unavailable or ambiguous, fall back to textual
   evidence from `cu-a11y-tree`, browser/DOM output, terminal logs, and app responses instead of
   claiming that screenshots cannot be used.
5. The final verdict must cite the `cu-*` commands, screenshots, image/text observations, and visible
   desktop observations that
   confirm, disprove, or block the finding. A verdict based only on `read`, `grep`, package install,
   build, test, or a reproduction script is invalid for Daytona computer-use verification.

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
            if _bash_command_uses_daytona(str(command)):
                return []
    return ["no cu-* computer-use command was run"]


def _daytona_message_guard(msg: dict) -> str | None:
    role = msg.get("role")
    if role == "assistant":
        for block in msg.get("content", []) or []:
            if not isinstance(block, dict) or block.get("type") != "toolCall":
                continue
            if block.get("name") != "bash":
                continue
            args = block.get("arguments")
            command = args.get("command") if isinstance(args, dict) else ""
            if reason := _blocked_daytona_bash_command_reason(str(command)):
                return f"Daytona computer-use guard blocked bash command: {reason}"
    if role == "toolResult" and _message_contains_text(msg, "connection is shut down"):
        return (
            "Daytona computer-use infrastructure unavailable: cu-* returned "
            "`connection is shut down`"
        )
    return None


def _blocked_daytona_bash_command_reason(command: str) -> str | None:
    normalized = _normalize_daytona_command_text(command)
    for segment in _daytona_bash_segments(normalized):
        command_name = _daytona_segment_command_name(segment)
        if command_name.startswith("cu-"):
            continue
        if _segment_references_daytona_port(segment):
            return "attempted to probe Daytona desktop or computer-use ports directly"
        if "/usr/local/bin/daytona" in segment:
            return "attempted to access /usr/local/bin/daytona outside cu-* commands"
        if "/usr/local/lib/daytona-computer-use" in segment:
            return "attempted to access /usr/local/lib/daytona-computer-use outside cu-* commands"
        if _segment_runs_daytona_desktop_tool(segment, command_name):
            return "attempted to access Daytona desktop infrastructure outside cu-* commands"
        if _segment_kills_daytona_infra(segment, command_name):
            return "attempted to kill Daytona computer-use processes"
        if _segment_kills_pid_one(segment, command_name):
            return "attempted to kill PID 1"
    return None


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


def _daytona_segment_command_name(segment: str) -> str:
    try:
        tokens = shlex.split(segment)
    except ValueError:
        tokens = segment.split()
    idx = 0
    while idx < len(tokens) and re.match(r"^[a-z_][a-z0-9_]*=", tokens[idx]):
        idx += 1
    while idx < len(tokens) and Path(tokens[idx]).name in {"sudo", "env", "command"}:
        idx += 1
        while idx < len(tokens) and re.match(r"^[a-z_][a-z0-9_]*=", tokens[idx]):
            idx += 1
    if idx >= len(tokens):
        return ""
    return Path(tokens[idx]).name


def _segment_references_daytona_port(segment: str) -> bool:
    if re.search(r"/dev/tcp/(?:127\.0\.0\.1|localhost)/(?:5900|5901|6080|22221|2280)\b", segment):
        return True
    return bool(
        re.search(
            r"\b(?:nc|netcat|telnet|curl|lsof|ss|netstat)\b[^\n;&|]*"
            r"(?:127\.0\.0\.1|localhost|:)(?:\s+|:)?(?:5900|5901|6080|22221|2280)\b",
            segment,
        )
    )


def _segment_runs_daytona_desktop_tool(segment: str, command_name: str) -> bool:
    desktop_tools = {
        "vncdo",
        "vncdotool",
        "x11vnc",
        "xvfb",
        "xvfb-run",
        "novnc",
        "xdotool",
        "xwininfo",
        "xprop",
        "wmctrl",
        "xdpyinfo",
    }
    if command_name in desktop_tools:
        return True
    return bool(
        command_name in {"bash", "sh", "timeout", "python", "python3", "node", "npx"}
        and re.search(
            r"\b(?:" + "|".join(re.escape(tool) for tool in desktop_tools) + r")\b", segment
        )
    )


def _segment_kills_daytona_infra(segment: str, command_name: str) -> bool:
    if command_name in {"kill", "pkill", "killall"}:
        return bool(re.search(r"\bdaytona(?:-computer-use)?\b", segment))
    return bool(
        command_name in {"bash", "sh", "timeout"}
        and re.search(r"\b(?:kill|pkill|killall)\b[^\n;&|]*\bdaytona(?:-computer-use)?\b", segment)
    )


def _segment_kills_pid_one(segment: str, command_name: str) -> bool:
    if command_name == "kill":
        return bool(re.search(r"\b1\b", segment))
    return bool(
        command_name in {"bash", "sh", "timeout"} and re.search(r"\bkill\b[^\n;&|]*\b1\b", segment)
    )


def _message_contains_text(msg: dict, needle: str) -> bool:
    content = msg.get("content")
    if isinstance(content, str):
        return needle.lower() in content.lower()
    if isinstance(content, list):
        for block in content:
            if not isinstance(block, dict):
                continue
            text = block.get("text")
            if isinstance(text, str) and needle.lower() in text.lower():
                return True
    return False


def _daytona_guard_error(result) -> str | None:
    error = getattr(result, "error", None)
    if not isinstance(error, str):
        return None
    if error.startswith("Daytona computer-use guard blocked"):
        return error
    if error.startswith("Daytona computer-use infrastructure unavailable"):
        return error
    return None


def _bash_command_uses_daytona(command: str) -> bool:
    for segment in re.split(r"\s*(?:&&|\|\||;|\n)\s*", command):
        segment = segment.strip()
        if not segment:
            continue
        token = segment.split()[0]
        if Path(token).name in DAYTONA_COMMANDS:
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
- The outer Superagent Daytona sandbox has already started Daytona Computer Use and installed the
  `cu-*` primitives in PATH for this live agent.
- Do not create `cu-*` wrappers, call Daytona APIs directly, start Xvfb, start XFCE, start x11vnc,
  start noVNC, or create a nested Daytona sandbox yourself.
- Do not kill `/usr/local/lib/daytona-computer-use`, `/usr/local/bin/daytona`, or PID 1. Do not run
  `/usr/local/bin/daytona`, and do not restart Xvfb, x11vnc, noVNC, xfce, Daytona services, or
  Daytona Computer Use.
- Do not use raw VNC, X11, window-manager, display, or Daytona infrastructure commands directly.
  Desktop/computer-use control and diagnostics must use `cu-*` commands only.
- Use the Superagent-provided bash commands to control the existing desktop:
  `cu-info`, `cu-status`, `cu-display`, `cu-windows`, `cu-position`, `cu-screenshot`,
  `cu-screenshot-region`, `cu-screenshot-compressed`, `cu-click`, `cu-right-click`,
  `cu-double-click`, `cu-move`, `cu-type`, `cu-key`, `cu-hotkey`, `cu-scroll`, `cu-drag`,
  `cu-a11y-*`, `cu-recording-*`, and `cu-api`.
- You may use normal read/bash tools to understand or set up the project, but every Daytona verdict
  must be verified through visible desktop interaction: browser flows, terminal flows, screenshots,
  accessibility tree evidence, or other `cu-*` observations.
- Your first computer-use bash actions should run `cu-info` and `cu-screenshot`.
- Open/use browser or terminal windows as needed, like a Cursor agent verifying a feature in its VM.
- Take another screenshot after desktop/UI actions. If your configured Pi model supports image inputs
  such as GPT-5.5, inspect the screenshot image directly; otherwise corroborate the screenshot with
  `cu-a11y-tree`, DOM output, terminal output, logs, or other textual UI evidence.
- Include the `cu-*` commands you ran and their artifact paths in the final runtime verdict evidence.
- Treat coordinates as screenshot/API-space coordinates when display scaling is reported.
- If any `cu-*` command returns `connection is shut down`, stop using computer-use commands and emit a
  blocked verdict with evidence that Daytona computer-use infrastructure is unavailable.
- If UI actions do not affect the expected screen, use `cu-info`, `cu-display`, `cu-windows`,
  `cu-process-status`, and `cu-a11y-tree` diagnostics before trying more actions.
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
