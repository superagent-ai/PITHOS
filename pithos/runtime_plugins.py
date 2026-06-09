# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Runtime verifier plugin families.

These plugins keep model-generated findings separate from deterministic
verification oracles. A plugin may still be blocked when the runtime profile
lacks required services, personas, or safe mocks.
"""

from __future__ import annotations

import re
import time
import urllib.request
from pathlib import Path
from typing import Protocol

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
from .runtime_profile import AppRuntimeProfile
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
