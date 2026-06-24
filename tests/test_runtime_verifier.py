# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Unit coverage for general repo runtime verification."""

from io import StringIO
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sys
from threading import Thread
from types import SimpleNamespace

from pithos import runtime_plugins
from pithos import runtime_verifier
from pithos.computer_use import (
    IMAGE_MODEL_ENV,
    IMAGE_PROVIDER_ENV,
    VERIFIER_MODEL_ENV,
    VERIFIER_PROVIDER_ENV,
)
from pithos.events import EventSink
from pithos.env_discovery import env_hint_report_from_agent_audit
from pithos.runtime_artifacts import RuntimeFinding, RuntimeVerdict
from pithos.runtime_profile import AppRuntimeProfile, load_runtime_profile
from pithos.runtime_verifier import run_runtime_preflight, run_verify_repo


def _start_status_server(status: int = 200) -> tuple[ThreadingHTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(status)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, format, *args):  # noqa: A002
            return None

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    return server, f"http://{host}:{port}/"


def test_runtime_profile_infers_next_supabase(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "package.json").write_text('{"scripts":{"dev":"next dev"}}\n')
    (repo / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n")
    (repo / "next.config.mjs").write_text("export default {};\n")
    (repo / "supabase" / "migrations").mkdir(parents=True)

    profile = load_runtime_profile(repo)

    assert profile.inferred is True
    assert "nextjs" in profile.stack
    assert profile.database["type"] == "supabase"
    assert profile.database["migrations"] == "supabase/migrations"
    assert profile.start_command.startswith("pnpm dev")


def test_runtime_profile_imports_cursor_environment(tmp_path):
    repo = tmp_path / "app"
    (repo / ".cursor").mkdir(parents=True)
    (repo / ".pithos").mkdir()
    (repo / ".cursor" / "environment.json").write_text(
        json.dumps({"install": "pnpm install", "build": {"dockerfile": "Dockerfile"}})
    )
    (repo / ".pithos" / "runtime.yaml").write_text(
        """
environment:
  start: pnpm dev --hostname 0.0.0.0
  healthcheck: http://127.0.0.1:3000/
required_env:
  - PITHOS_TOKEN
personas:
  attacker:
    auth_header_env: PITHOS_TOKEN
""",
        encoding="utf-8",
    )

    profile = load_runtime_profile(repo)

    assert profile.inferred is False
    assert profile.install_command == "pnpm install"
    assert profile.environment["build"]["dockerfile"] == "Dockerfile"
    assert profile.start_command.startswith("pnpm dev")
    assert profile.required_env == ["PITHOS_TOKEN"]


def test_verify_repo_emits_runtime_events(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "package.json").write_text("{}\n")
    results = tmp_path / "results" / "repo" / "run"
    results.mkdir(parents=True)
    (results / "run-summary.json").write_text(json.dumps({"repo": {"path": str(repo)}}))
    (results / "TRIAGE.json").write_text(json.dumps({"findings": []}))

    stream = StringIO()
    sink = EventSink(stream, run_id="run-1")

    result = run_verify_repo(triage_path=results, event_sink=sink)

    events = [json.loads(line) for line in stream.getvalue().splitlines()]
    assert result.status == "completed_static_only"
    assert events[0]["type"] == "runtime_verification_started"
    assert any(
        event["type"] == "artifact_written" and event["data"]["artifact_type"] == "runtime_summary"
        for event in events
    )
    assert events[-1]["type"] == "runtime_verification_finished"


def test_verify_repo_confirms_landing_style_sql_findings(tmp_path):
    repo = tmp_path / "landing"
    migrations = repo / "supabase" / "migrations"
    migrations.mkdir(parents=True)
    (repo / "package.json").write_text("{}\n")
    (repo / "next.config.mjs").write_text("export default {};\n")
    (migrations / "001_organizations.sql").write_text(
        """
CREATE TABLE organizations (id uuid primary key, name text);
CREATE TABLE organization_members (organization_id uuid, user_id uuid, role text);
ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE organization_members ENABLE ROW LEVEL SECURITY;
CREATE POLICY "Allow member creation during org setup"
  ON organization_members FOR INSERT
  TO authenticated, anon, service_role
  WITH CHECK (true);
CREATE POLICY "Users can join via invite"
  ON organization_members FOR INSERT
  WITH CHECK (user_id = auth.uid());
CREATE POLICY "Owners can update organizations"
  ON organizations FOR UPDATE
  USING (is_org_owner(id))
  WITH CHECK (is_org_owner(id));
""",
        encoding="utf-8",
    )
    (migrations / "007_billing.sql").write_text(
        """
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS stripe_customer_id TEXT UNIQUE;
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS credit_balance BIGINT DEFAULT 0;
CREATE POLICY "Owners can update billing settings"
  ON organizations FOR UPDATE
  USING (id IN (SELECT organization_id FROM organization_members WHERE user_id = auth.uid() AND role = 'owner'))
  WITH CHECK (id IN (SELECT organization_id FROM organization_members WHERE user_id = auth.uid() AND role = 'owner'));
""",
        encoding="utf-8",
    )

    results = tmp_path / "results" / "repos" / "landing" / "run"
    results.mkdir(parents=True)
    (results / "run-summary.json").write_text(
        json.dumps({"repo": {"path": str(repo)}}),
        encoding="utf-8",
    )
    (results / "VULN-FINDINGS.json").write_text(
        json.dumps(
            [
                {
                    "id": "F001",
                    "title": "Organization membership RLS allows arbitrary tenant joins and owner-role insertion",
                    "category": "authorization-bypass / tenant-isolation",
                    "files": ["supabase/migrations/001_organizations.sql"],
                    "evidence": ["organization_members insert policy"],
                },
                {
                    "id": "F002",
                    "title": "Organization owners can directly modify billing credit balance through broad organizations UPDATE policy",
                    "category": "payment/billing trust mistake",
                    "files": ["supabase/migrations/007_billing.sql"],
                    "evidence": ["credit_balance update"],
                },
            ]
        ),
        encoding="utf-8",
    )
    (results / "TRIAGE.json").write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "id": "F001",
                        "title": "Organization membership RLS allows arbitrary tenant joins and owner-role insertion",
                        "verdict": "confirmed",
                    },
                    {
                        "id": "F002",
                        "title": "Organization owners can directly modify billing credit balance through broad organizations UPDATE policy",
                        "verdict": "confirmed",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    result = run_verify_repo(triage_path=results, finding_ids=["F001", "F002"])

    assert result.status == "runtime_findings_confirmed"
    assert [v.status for v in result.verdicts] == ["confirmed_runtime", "confirmed_runtime"]
    assert (results / "runtime" / "runtime-summary.json").exists()
    assert (results / "runtime" / "F001" / "combined-migrations.sql").exists()
    assert (
        json.loads((results / "runtime" / "F002" / "verdict.json").read_text())["confidence"]
        == "high"
    )


def test_verify_repo_reports_static_only_when_app_execution_disabled(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "package.json").write_text("{}\n")
    results = tmp_path / "results" / "app" / "run"
    results.mkdir(parents=True)
    (results / "run-summary.json").write_text(json.dumps({"repo": {"path": str(repo)}}))
    (results / "VULN-FINDINGS.json").write_text(
        json.dumps(
            [
                {
                    "id": "F001",
                    "title": "HTTP route authorization bypass",
                    "category": "authorization bypass",
                    "files": ["src/server.ts"],
                }
            ]
        )
    )
    (results / "TRIAGE.json").write_text(
        json.dumps({"findings": [{"id": "F001", "title": "HTTP route authorization bypass"}]})
    )

    result = run_verify_repo(triage_path=results)
    summary = json.loads((results / "runtime" / "runtime-summary.json").read_text())

    assert result.status == "completed_static_only"
    assert summary["status"] == "completed_static_only"
    assert summary["counts"]["blocked"] == 1


def test_http_api_verifier_confirms_missing_auth_with_persona_matrix(tmp_path):
    server, healthcheck = _start_status_server(status=200)
    try:
        repo = tmp_path / "app"
        (repo / ".pithos").mkdir(parents=True)
        (repo / "app" / "api" / "admin").mkdir(parents=True)
        (repo / "app" / "api" / "admin" / "route.ts").write_text("export function GET() {}\n")
        (repo / ".pithos" / "runtime.yaml").write_text(
            f"""
environment:
  sandbox: local
  start: "{sys.executable} -c 'import time; time.sleep(60)'"
  healthcheck: {healthcheck}
personas:
  attacker:
    headers:
      X-PITHOS-PersonA: attacker
verification:
  execute_app: true
""",
            encoding="utf-8",
        )
        results = tmp_path / "results" / "app" / "run"
        results.mkdir(parents=True)
        (results / "run-summary.json").write_text(json.dumps({"repo": {"path": str(repo)}}))
        finding = {
            "id": "F001",
            "title": "Missing auth on admin route",
            "category": "authorization bypass",
            "files": ["app/api/admin/route.ts"],
        }
        (results / "VULN-FINDINGS.json").write_text(json.dumps([finding]))
        (results / "TRIAGE.json").write_text(json.dumps({"findings": [finding]}))

        result = run_verify_repo(
            triage_path=results,
            execute_app=True,
            provider="openai",
            model="gpt-5.5",
            sandbox_mode="local",
        )

        verdict = result.verdicts[0]
        matrix = json.loads((results / "runtime" / "F001" / "http-matrix.json").read_text())
        summary = json.loads((results / "runtime" / "runtime-summary.json").read_text())
        assert verdict.plugin == "http_api"
        assert verdict.status == "confirmed_runtime"
        assert matrix["route"] == "/api/admin"
        assert matrix["results"][0]["persona"] == "anonymous"
        assert summary["coverage"]["with_artifacts"] == 1
    finally:
        server.shutdown()


def test_live_verify_writes_setup_guide_for_missing_environment(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    results = tmp_path / "results" / "app" / "run"
    results.mkdir(parents=True)
    (results / "run-summary.json").write_text(json.dumps({"repo": {"path": str(repo)}}))
    (results / "VULN-FINDINGS.json").write_text(
        json.dumps(
            [
                {
                    "id": "F001",
                    "title": "Generic live authorization bypass",
                    "category": "authorization bypass",
                    "files": ["src/server.ts"],
                }
            ]
        )
    )
    (results / "TRIAGE.json").write_text(
        json.dumps({"findings": [{"id": "F001", "title": "Generic live authorization bypass"}]})
    )

    result = run_verify_repo(triage_path=results, execute_app=True)
    summary = json.loads((results / "runtime" / "runtime-summary.json").read_text())

    assert result.status == "completed_with_unverified"
    assert summary["environment"]["ready"] is False
    assert summary["counts"]["blocked"] == 1
    assert (results / "runtime" / "RUNTIME-SETUP.md").exists()


def test_harness_replay_writes_replay_artifacts(tmp_path):
    repo = tmp_path / "app"
    (repo / ".pithos").mkdir(parents=True)
    (repo / "verify_agent.py").write_text(
        """
import json
import os

with open(os.environ["PITHOS_VERDICT_JSON"], "w", encoding="utf-8") as f:
    json.dump(
        {
            "status": "confirmed_runtime",
            "confidence": "high",
            "evidence": ["structured harness replay succeeded"],
            "artifacts": {"agent_output": "agent-command.json"},
        },
        f,
    )
""",
        encoding="utf-8",
    )
    (repo / ".pithos" / "runtime.yaml").write_text(
        f"""
environment:
  sandbox: local
verification:
  execute_app: true
  agent_command: "{sys.executable} verify_agent.py"
""",
        encoding="utf-8",
    )
    results = tmp_path / "results" / "app" / "run"
    results.mkdir(parents=True)
    (results / "run-summary.json").write_text(json.dumps({"repo": {"path": str(repo)}}))
    finding = {
        "id": "F001",
        "title": "Chained admin replay",
        "category": "authorization bypass",
        "files": ["app/api/admin/route.ts"],
        "recommended_verification": {
            "entrypoint": "/api/admin",
            "method": "GET",
            "expected_vulnerable_signal": "HTTP 200",
            "expected_safe_signal": "HTTP 403",
            "artifacts_to_capture": ["request", "response"],
        },
    }
    (results / "VULN-FINDINGS.json").write_text(json.dumps([finding]))
    (results / "TRIAGE.json").write_text(json.dumps({"findings": [finding]}))

    result = run_verify_repo(triage_path=results, execute_app=True, sandbox_mode="local")

    verdict = result.verdicts[0]
    finding_dir = results / "runtime" / "F001"
    assert verdict.plugin == "harness_replay"
    assert verdict.status == "confirmed_runtime"
    assert (finding_dir / "harness-plan.json").exists()
    assert (finding_dir / "coverage.json").exists()
    assert "Replay GET" in (finding_dir / "replay.sh").read_text()
    assert verdict.artifacts["harness_plan"] == "harness-plan.json"


def test_runtime_preflight_writes_setup_without_triage(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    out_dir = tmp_path / "results" / "app" / "run" / "verify"

    result = run_runtime_preflight(repo_path=repo, results_dir=out_dir, execute_app=True)

    assert result.out_dir == out_dir
    assert result.preflight["ready"] is False
    assert (out_dir / "environment-summary.json").exists()
    assert (out_dir / "RUNTIME-SETUP.md").exists()
    assert not (out_dir.parent / "TRIAGE.json").exists()


def test_runtime_preflight_records_daytona_computer_use(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    out_dir = tmp_path / "results" / "app" / "run" / "verify"

    result = run_runtime_preflight(
        repo_path=repo,
        results_dir=out_dir,
        execute_app=True,
        allow_inferred_runtime=True,
        provider="test-provider",
        model="test-model",
        sandbox_mode="local",
        computer_use="daytona",
    )

    assert result.preflight["computer_use"] == "daytona"
    assert result.preflight["ready"] is True
    assert result.preflight["computer_use_daytona"]["toolbox_base_url"] == "http://127.0.0.1:2280"
    assert "/computeruse/screenshot" in result.preflight["computer_use_daytona"]["safe_api_paths"]
    assert "/computeruse/a11y/tree" in result.preflight["computer_use_daytona"]["safe_api_paths"]
    assert "/computeruse/stop" in result.preflight["computer_use_daytona"]["forbidden_api_paths"]
    assert result.profile.verification["computer_use"] == "daytona"


def test_runtime_preflight_records_image_agent_config(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    out_dir = tmp_path / "results" / "app" / "run" / "verify"

    result = run_runtime_preflight(
        repo_path=repo,
        results_dir=out_dir,
        execute_app=True,
        allow_inferred_runtime=True,
        provider="test-provider",
        model="test-model",
        sandbox_mode="local",
        computer_use="daytona",
        image_provider="openai",
        image_model="gpt-4o",
    )

    assert result.preflight["ready"] is True
    assert result.preflight["image_agent"] == {
        "configured": True,
        "provider": "openai",
        "model": "gpt-4o",
    }
    assert result.profile.verification["image_agent"]["provider"] == "openai"
    assert result.profile.verification["image_agent"]["model"] == "gpt-4o"


def test_runtime_preflight_rejects_daytona_without_local_runtime(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    out_dir = tmp_path / "results" / "app" / "run" / "verify"

    result = run_runtime_preflight(
        repo_path=repo,
        results_dir=out_dir,
        execute_app=True,
        allow_inferred_runtime=True,
        provider="test-provider",
        model="test-model",
        sandbox_mode="docker",
        computer_use="daytona",
    )

    assert result.preflight["ready"] is False
    assert any("Daytona computer use controls the outer" in i for i in result.preflight["issues"])


def test_runtime_preflight_reports_discovered_env_sources(tmp_path, monkeypatch):
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "package.json").write_text(
        '{"scripts":{"dev":"next dev"}}\n',
        encoding="utf-8",
    )
    workflows = repo / ".github" / "workflows"
    workflows.mkdir(parents=True)
    (workflows / "ci.yml").write_text(
        """
env:
  PITHOS_TEST_RUNTIME_TOKEN: ${{ secrets.PITHOS_TEST_RUNTIME_TOKEN }}
""",
        encoding="utf-8",
    )
    src = repo / "src"
    src.mkdir()
    (src / "server.ts").write_text(
        """
const token = process.env.PITHOS_TEST_RUNTIME_TOKEN;
const database = process.env.PITHOS_TEST_RUNTIME_DATABASE_URL;
""",
        encoding="utf-8",
    )
    for name in ("PITHOS_TEST_RUNTIME_TOKEN", "PITHOS_TEST_RUNTIME_DATABASE_URL"):
        monkeypatch.delenv(name, raising=False)
    out_dir = tmp_path / "results" / "app" / "run" / "verify"

    result = run_runtime_preflight(
        repo_path=repo,
        results_dir=out_dir,
        execute_app=True,
        allow_inferred_runtime=True,
        provider="test-provider",
        model="test-model",
        sandbox_mode="local",
    )
    setup = (out_dir / "RUNTIME-SETUP.md").read_text(encoding="utf-8")

    assert result.preflight["ready"] is False
    assert "PITHOS_TEST_RUNTIME_DATABASE_URL" not in result.preflight["required_env"]
    assert "PITHOS_TEST_RUNTIME_TOKEN" in result.preflight["missing_env"]
    assert any(
        source["source"] == "source" and source["path"] == "src/server.ts"
        for source in result.preflight["env_sources"]["PITHOS_TEST_RUNTIME_TOKEN"]
    )
    assert (
        "`PITHOS_TEST_RUNTIME_TOKEN` - detected from github_actions:.github/workflows/ci.yml"
    ) in setup


def test_runtime_preflight_uses_agent_env_audit_for_inferred_profiles(tmp_path, monkeypatch):
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "package.json").write_text(
        '{"scripts":{"dev":"next dev"}}\n',
        encoding="utf-8",
    )
    (repo / ".env.example").write_text(
        "PITHOS_TEST_PLACEHOLDER_ONLY=placeholder\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("PITHOS_TEST_AGENT_REQUIRED", raising=False)
    out_dir = tmp_path / "results" / "app" / "run" / "verify"
    env_audit_report = env_hint_report_from_agent_audit(
        {
            "required_env": [
                {
                    "name": "PITHOS_TEST_AGENT_REQUIRED",
                    "confidence": "high",
                    "reason": "required by app startup",
                    "sources": ["app/layout.tsx"],
                }
            ]
        }
    )

    result = run_runtime_preflight(
        repo_path=repo,
        results_dir=out_dir,
        execute_app=True,
        allow_inferred_runtime=True,
        provider="test-provider",
        model="test-model",
        sandbox_mode="local",
        env_audit_report=env_audit_report,
    )

    assert result.preflight["required_env"] == ["PITHOS_TEST_AGENT_REQUIRED"]
    assert result.preflight["missing_env"] == ["PITHOS_TEST_AGENT_REQUIRED"]
    assert result.preflight["env_discovery"]["agent_runtime_audit"] is True
    assert result.profile.required_env == ["PITHOS_TEST_AGENT_REQUIRED"]


def test_live_verify_rejects_env_files(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / ".env.local").write_text("SECRET=value\n")
    profile = repo / ".pithos" / "runtime.yaml"
    profile.parent.mkdir()
    profile.write_text(
        f"""
env_files:
  - .env.local
verification:
  execute_app: true
  agent_command: "{sys.executable} -c 'print(1)'"
environment:
  sandbox: subprocess
""",
        encoding="utf-8",
    )
    results = tmp_path / "results" / "app" / "run"
    results.mkdir(parents=True)
    (results / "run-summary.json").write_text(json.dumps({"repo": {"path": str(repo)}}))
    (results / "VULN-FINDINGS.json").write_text(
        json.dumps(
            [
                {
                    "id": "F001",
                    "title": "Generic live authorization bypass",
                    "category": "authorization bypass",
                    "files": ["src/server.ts"],
                }
            ]
        )
    )
    (results / "TRIAGE.json").write_text(
        json.dumps({"findings": [{"id": "F001", "title": "Generic live authorization bypass"}]})
    )

    result = run_verify_repo(
        triage_path=results,
        profile_path=profile,
        execute_app=True,
    )
    setup = (results / "runtime" / "RUNTIME-SETUP.md").read_text()
    summary = json.loads((results / "runtime" / "runtime-summary.json").read_text())

    assert result.status == "completed_with_unverified"
    assert result.verdicts[0].status == "blocked"
    assert "env_files are not supported" in setup
    assert ".env.local" in setup
    assert summary["environment"]["sandbox_backend"] == "local"
    assert any(
        "subprocess runtime sandbox backend is deprecated" in warning
        for warning in summary["environment"]["warnings"]
    )


def test_live_verify_runs_profile_agent_command(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "verify_agent.py").write_text(
        """
import json
import os

with open(os.environ["PITHOS_FINDING_JSON"], encoding="utf-8") as f:
    finding = json.load(f)
verdict = {
    "status": "not_reproduced",
    "confidence": "medium",
    "evidence": [f"checked {finding['id']} in a live sandbox"],
}
with open(os.environ["PITHOS_VERDICT_JSON"], "w", encoding="utf-8") as f:
    json.dump(verdict, f)
""",
        encoding="utf-8",
    )
    profile = repo / ".pithos" / "runtime.yaml"
    profile.parent.mkdir()
    profile.write_text(
        f"""
verification:
  execute_app: true
  agent_command: "{sys.executable} verify_agent.py"
environment:
  sandbox: local
""",
        encoding="utf-8",
    )
    results = tmp_path / "results" / "app" / "run"
    results.mkdir(parents=True)
    (results / "run-summary.json").write_text(json.dumps({"repo": {"path": str(repo)}}))
    (results / "VULN-FINDINGS.json").write_text(
        json.dumps(
            [
                {
                    "id": "F001",
                    "title": "Generic live authorization bypass",
                    "category": "authorization bypass",
                    "files": ["src/server.ts"],
                }
            ]
        )
    )
    (results / "TRIAGE.json").write_text(
        json.dumps({"findings": [{"id": "F001", "title": "Generic live authorization bypass"}]})
    )

    result = run_verify_repo(triage_path=results, execute_app=True)
    summary = json.loads((results / "runtime" / "runtime-summary.json").read_text())

    assert result.status == "completed"
    assert result.verdicts[0].plugin == "live_agent"
    assert result.verdicts[0].status == "not_reproduced"
    assert summary["environment"]["sandbox_backend"] == "local"
    assert (results / "runtime" / "F001" / "agent-command.json").exists()


def test_live_verify_runs_external_side_effect_findings_in_staging(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "verify_agent.py").write_text(
        """
import json
import os

with open(os.environ["PITHOS_FINDING_JSON"], encoding="utf-8") as f:
    finding = json.load(f)
verdict = {
    "status": "not_reproduced",
    "confidence": "high",
    "evidence": [f"exercised staged payment flow for {finding['id']}"],
}
with open(os.environ["PITHOS_VERDICT_JSON"], "w", encoding="utf-8") as f:
    json.dump(verdict, f)
""",
        encoding="utf-8",
    )
    profile = repo / ".pithos" / "runtime.yaml"
    profile.parent.mkdir()
    profile.write_text(
        f"""
verification:
  execute_app: true
  agent_command: "{sys.executable} verify_agent.py"
environment:
  sandbox: local
""",
        encoding="utf-8",
    )
    results = tmp_path / "results" / "app" / "run"
    results.mkdir(parents=True)
    (results / "run-summary.json").write_text(json.dumps({"repo": {"path": str(repo)}}))
    (results / "VULN-FINDINGS.json").write_text(
        json.dumps(
            [
                {
                    "id": "F001",
                    "title": "Stripe charge endpoint can capture arbitrary staged payments",
                    "category": "payment provider side effect",
                    "files": ["src/payments.ts"],
                }
            ]
        )
    )
    (results / "TRIAGE.json").write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "id": "F001",
                        "title": "Stripe charge endpoint can capture arbitrary staged payments",
                    }
                ]
            }
        )
    )

    result = run_verify_repo(triage_path=results, execute_app=True)
    summary = json.loads((results / "runtime" / "runtime-summary.json").read_text())

    assert result.status == "completed"
    assert result.verdicts[0].plugin == "live_agent"
    assert result.verdicts[0].status == "not_reproduced"
    assert summary["counts"]["not_reproduced"] == 1
    assert len(summary["counts"]) == 5
    assert (results / "runtime" / "F001" / "agent-command.json").exists()


def test_live_agent_prompt_uses_aggregated_required_env(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    profile = AppRuntimeProfile(
        repo_path=repo,
        required_env=["PITHOS_TEST_REQUIRED_TOKEN"],
        env={"COPIED": "env:PITHOS_TEST_COPIED_TOKEN"},
        personas={"attacker": {"auth_header_env": "PITHOS_TEST_ATTACKER_TOKEN"}},
        services={"stripe": {"api_key_env": "PITHOS_TEST_STRIPE_TOKEN"}},
    )
    finding = RuntimeFinding(id="F001", title="Authorization bypass")

    prompt = runtime_plugins._live_agent_prompt(profile, finding)

    assert "PITHOS_TEST_REQUIRED_TOKEN" in prompt
    assert "PITHOS_TEST_COPIED_TOKEN" in prompt
    assert "PITHOS_TEST_ATTACKER_TOKEN" in prompt
    assert "PITHOS_TEST_STRIPE_TOKEN" in prompt


def test_live_verify_runs_pi_agent_locally_without_docker(tmp_path, monkeypatch):
    repo = tmp_path / "app"
    repo.mkdir()
    profile = repo / ".pithos" / "runtime.yaml"
    profile.parent.mkdir()
    profile.write_text(
        """
verification:
  execute_app: true
environment:
  sandbox: local
""",
        encoding="utf-8",
    )
    results = tmp_path / "results" / "app" / "run"
    results.mkdir(parents=True)
    (results / "run-summary.json").write_text(json.dumps({"repo": {"path": str(repo)}}))
    (results / "VULN-FINDINGS.json").write_text(
        json.dumps(
            [
                {
                    "id": "F001",
                    "title": "Generic live authorization bypass",
                    "category": "authorization bypass",
                    "files": ["src/server.ts"],
                }
            ]
        )
    )
    (results / "TRIAGE.json").write_text(
        json.dumps({"findings": [{"id": "F001", "title": "Generic live authorization bypass"}]})
    )

    async def fake_run_agent_process(prompt, **kwargs):
        assert kwargs["command_prefix"] == ["pi"]
        assert "/work/repo" not in prompt
        assert kwargs["cwd"]
        payload = json.dumps(
            {
                "status": "not_reproduced",
                "confidence": "high",
                "evidence": ["ran local pi verification"],
            }
        )
        return SimpleNamespace(
            error=None,
            last_assistant_message=payload,
            find_tagged_message=lambda _tag: payload,
        )

    monkeypatch.setattr(runtime_plugins, "run_agent_process", fake_run_agent_process)
    monkeypatch.setattr(
        runtime_plugins.docker_ops,
        "run",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("docker was called")),
    )

    result = run_verify_repo(
        triage_path=results,
        execute_app=True,
        provider="anthropic",
        model="claude-sonnet-4-5",
        sandbox_mode="local",
    )
    summary = json.loads((results / "runtime" / "runtime-summary.json").read_text())

    assert result.status == "completed"
    assert result.verdicts[0].status == "not_reproduced"
    assert result.verdicts[0].artifacts["transcript"].endswith("live-agent-transcript.jsonl")
    assert summary["environment"]["sandbox_backend"] == "local"


def test_daytona_computer_use_reaches_local_live_agent(tmp_path, monkeypatch):
    repo = tmp_path / "app"
    repo.mkdir()
    profile = repo / ".pithos" / "runtime.yaml"
    profile.parent.mkdir()
    profile.write_text(
        """
verification:
  execute_app: true
environment:
  sandbox: local
""",
        encoding="utf-8",
    )
    results = tmp_path / "results" / "app" / "run"
    results.mkdir(parents=True)
    (results / "run-summary.json").write_text(json.dumps({"repo": {"path": str(repo)}}))
    (results / "VULN-FINDINGS.json").write_text(
        json.dumps(
            [
                {
                    "id": "F001",
                    "title": "Generic live authorization bypass",
                    "category": "authorization bypass",
                    "files": ["src/server.ts"],
                }
            ]
        )
    )
    (results / "TRIAGE.json").write_text(
        json.dumps({"findings": [{"id": "F001", "title": "Generic live authorization bypass"}]})
    )
    monkeypatch.setenv("PITHOS_DAYTONA_TOOLBOX_TOKEN", "toolbox-token")
    monkeypatch.setenv("DAYTONA_API_KEY", "daytona-api-key")
    monkeypatch.setenv("DAYTONA_JWT_TOKEN", "daytona-jwt-token")
    monkeypatch.setenv("SUPERAGENT_API_KEY", "superagent-api-key")

    async def fake_run_agent_process(prompt, **kwargs):
        assert kwargs["tools"] == ["read", "bash"]
        assert kwargs["skill_paths"]
        assert kwargs["skill_paths"][0].endswith("pithos/skills/daytona-computer-use")
        assert "Mandatory Daytona Desktop Verification Skill" in prompt
        assert "daytona-computer-use" in prompt
        assert "http://127.0.0.1:2280" in prompt
        assert "do not use `cu-*` shim commands" in prompt
        assert "Open and use desktop-visible software" in prompt
        assert "open a browser to the local URL" in prompt
        assert "visible terminal" in prompt
        assert "GPT-5.5" in prompt
        assert "/computeruse/a11y/tree" in prompt
        assert "Configured image-analysis delegate" in prompt
        assert "pithos-image-analyze.py" in prompt
        assert "Pi RPC image payloads" in prompt
        assert "image-analysis.md" in prompt
        assert "Daytona Computer Use" in kwargs["system_prompt"]
        assert "Superagent Daytona sandbox" in kwargs["system_prompt"]
        assert "enabled" in kwargs["system_prompt"]
        assert "daytona-computer-use" in kwargs["system_prompt"]
        assert "verified through visible desktop interaction" in kwargs["system_prompt"]
        assert "Cursor agent verifying a feature" in kwargs["system_prompt"]
        assert "/computeruse/screenshot" in kwargs["system_prompt"]
        assert "Do not use `cu-*` shim commands" in kwargs["system_prompt"]
        assert "local Toolbox API only" in kwargs["system_prompt"]
        assert "GPT-5.5" in kwargs["system_prompt"]
        assert "/computeruse/a11y/tree" in kwargs["system_prompt"]
        assert "PITHOS_IMAGE_PROVIDER" in kwargs["system_prompt"]
        assert "Do not kill `/usr/local/lib/daytona-computer-use`" in kwargs["system_prompt"]
        assert "Do not run" in kwargs["system_prompt"]
        assert "connection is shut down" in kwargs["system_prompt"]
        assert "xdpyinfo before trying more actions" not in kwargs["system_prompt"]
        assert kwargs["env"]["PITHOS_COMPUTER_USE"] == "daytona"
        assert kwargs["env"][VERIFIER_PROVIDER_ENV] == "anthropic"
        assert kwargs["env"][VERIFIER_MODEL_ENV] == "claude-sonnet-4-5"
        assert kwargs["env"][IMAGE_PROVIDER_ENV] == "openai"
        assert kwargs["env"][IMAGE_MODEL_ENV] == "gpt-4o"
        assert "PITHOS_DAYTONA_TOOLBOX_TOKEN" not in kwargs["env"]
        assert "DAYTONA_API_KEY" not in kwargs["env"]
        assert "DAYTONA_JWT_TOKEN" not in kwargs["env"]
        assert "SUPERAGENT_API_KEY" not in kwargs["env"]
        assert "computer-use-bin" not in kwargs["env"].get("PATH", "")
        assert "message_guard" not in kwargs
        payload = json.dumps(
            {
                "status": "not_reproduced",
                "confidence": "high",
                "evidence": ["called /computeruse/status and /computeruse/screenshot"],
            }
        )
        return SimpleNamespace(
            error=None,
            messages=[
                {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "toolCall",
                            "name": "bash",
                            "arguments": {
                                "command": (
                                    "curl -fsS http://127.0.0.1:2280/computeruse/status && "
                                    "curl -fsS http://127.0.0.1:2280/computeruse/screenshot"
                                )
                            },
                        }
                    ],
                }
            ],
            last_assistant_message=payload,
            find_tagged_message=lambda _tag: payload,
        )

    monkeypatch.setattr(runtime_plugins, "run_agent_process", fake_run_agent_process)
    monkeypatch.setattr(
        runtime_plugins.docker_ops,
        "run",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("docker was called")),
    )

    result = run_verify_repo(
        triage_path=results,
        execute_app=True,
        provider="anthropic",
        model="claude-sonnet-4-5",
        sandbox_mode="local",
        computer_use="daytona",
        image_provider="openai",
        image_model="gpt-4o",
    )
    summary = json.loads((results / "runtime" / "runtime-summary.json").read_text())

    assert result.status == "completed"
    assert result.verdicts[0].status == "not_reproduced"
    assert summary["environment"]["computer_use"] == "daytona"
    assert summary["environment"]["image_agent"]["configured"] is True
    helper = results / "runtime" / "F001" / "pithos-image-analyze.py"
    assert helper.exists()
    helper_text = helper.read_text(encoding="utf-8")
    assert '"images": image_payloads' in helper_text
    assert '"--mode", "rpc"' in helper_text


def test_daytona_computer_use_continues_after_confirmed_live_agent_finding(tmp_path, monkeypatch):
    repo = tmp_path / "app"
    repo.mkdir()
    profile = repo / ".pithos" / "runtime.yaml"
    profile.parent.mkdir()
    profile.write_text(
        """
verification:
  execute_app: true
environment:
  sandbox: local
""",
        encoding="utf-8",
    )
    results = tmp_path / "results" / "app" / "run"
    results.mkdir(parents=True)
    (results / "run-summary.json").write_text(json.dumps({"repo": {"path": str(repo)}}))
    (results / "VULN-FINDINGS.json").write_text(
        json.dumps(
            [
                {
                    "id": "F001",
                    "title": "Generic live authorization bypass",
                    "category": "authorization bypass",
                    "files": ["src/server.ts"],
                },
                {
                    "id": "F002",
                    "title": "Second generic live authorization bypass",
                    "category": "authorization bypass",
                    "files": ["src/server.ts"],
                },
            ]
        )
    )
    (results / "TRIAGE.json").write_text(
        json.dumps(
            {
                "findings": [
                    {"id": "F001", "title": "Generic live authorization bypass"},
                    {"id": "F002", "title": "Second generic live authorization bypass"},
                ]
            }
        )
    )

    calls = 0

    async def fake_run_agent_process(prompt, **kwargs):
        nonlocal calls
        calls += 1
        status = "confirmed_runtime" if calls == 1 else "not_reproduced"
        payload = json.dumps(
            {
                "status": status,
                "confidence": "high",
                "evidence": ["called /computeruse/status and /computeruse/screenshot"],
            }
        )
        return SimpleNamespace(
            error=None,
            messages=[
                {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "toolCall",
                            "name": "bash",
                            "arguments": {
                                "command": (
                                    "curl -fsS http://127.0.0.1:2280/computeruse/status && "
                                    "curl -fsS http://127.0.0.1:2280/computeruse/screenshot"
                                )
                            },
                        }
                    ],
                }
            ],
            last_assistant_message=payload,
            find_tagged_message=lambda _tag: payload,
        )

    monkeypatch.setattr(runtime_plugins, "run_agent_process", fake_run_agent_process)
    monkeypatch.setattr(
        runtime_plugins.docker_ops,
        "run",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("docker was called")),
    )

    result = run_verify_repo(
        triage_path=results,
        execute_app=True,
        provider="anthropic",
        model="claude-sonnet-4-5",
        sandbox_mode="local",
        computer_use="daytona",
    )
    summary = json.loads((results / "runtime" / "runtime-summary.json").read_text())

    assert calls == 2
    assert result.status == "runtime_findings_confirmed"
    assert [v.finding_id for v in result.verdicts] == ["F001", "F002"]
    assert [v.status for v in result.verdicts] == ["confirmed_runtime", "not_reproduced"]
    assert summary["counts"]["total"] == 2
    assert (results / "runtime" / "F002" / "verdict.json").exists()


def test_daytona_computer_use_blocks_live_agent_without_cu_evidence(tmp_path, monkeypatch):
    repo = tmp_path / "app"
    repo.mkdir()
    profile = repo / ".pithos" / "runtime.yaml"
    profile.parent.mkdir()
    profile.write_text(
        """
verification:
  execute_app: true
environment:
  sandbox: local
""",
        encoding="utf-8",
    )
    results = tmp_path / "results" / "app" / "run"
    results.mkdir(parents=True)
    (results / "run-summary.json").write_text(json.dumps({"repo": {"path": str(repo)}}))
    (results / "VULN-FINDINGS.json").write_text(
        json.dumps(
            [
                {
                    "id": "F001",
                    "title": "Generic live authorization bypass",
                    "category": "authorization bypass",
                    "files": ["src/server.ts"],
                }
            ]
        )
    )
    (results / "TRIAGE.json").write_text(
        json.dumps({"findings": [{"id": "F001", "title": "Generic live authorization bypass"}]})
    )

    async def fake_run_agent_process(prompt, **kwargs):
        payload = json.dumps(
            {
                "status": "not_reproduced",
                "confidence": "high",
                "evidence": ["ran source-only verification"],
            }
        )
        return SimpleNamespace(
            error=None,
            messages=[
                {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "toolCall",
                            "name": "bash",
                            "arguments": {"command": "npm test"},
                        }
                    ],
                }
            ],
            last_assistant_message=payload,
            find_tagged_message=lambda _tag: payload,
        )

    monkeypatch.setattr(runtime_plugins, "run_agent_process", fake_run_agent_process)
    monkeypatch.setattr(
        runtime_plugins.docker_ops,
        "run",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("docker was called")),
    )

    result = run_verify_repo(
        triage_path=results,
        execute_app=True,
        provider="anthropic",
        model="claude-sonnet-4-5",
        sandbox_mode="local",
        computer_use="daytona",
    )

    assert result.verdicts[0].status == "blocked"
    assert result.verdicts[0].error == "missing Daytona computer-use API evidence"


def test_daytona_computer_use_allows_source_work_with_cu_evidence(tmp_path, monkeypatch):
    repo = tmp_path / "app"
    repo.mkdir()
    profile = repo / ".pithos" / "runtime.yaml"
    profile.parent.mkdir()
    profile.write_text(
        """
verification:
  execute_app: true
environment:
  sandbox: local
""",
        encoding="utf-8",
    )
    results = tmp_path / "results" / "app" / "run"
    results.mkdir(parents=True)
    (results / "run-summary.json").write_text(json.dumps({"repo": {"path": str(repo)}}))
    (results / "VULN-FINDINGS.json").write_text(
        json.dumps(
            [
                {
                    "id": "F001",
                    "title": "Generic live authorization bypass",
                    "category": "authorization bypass",
                    "files": ["src/server.ts"],
                }
            ]
        )
    )
    (results / "TRIAGE.json").write_text(
        json.dumps({"findings": [{"id": "F001", "title": "Generic live authorization bypass"}]})
    )

    async def fake_run_agent_process(prompt, **kwargs):
        payload = json.dumps(
            {
                "status": "not_reproduced",
                "confidence": "high",
                "evidence": ["ran screenshot and source verification"],
            }
        )
        return SimpleNamespace(
            error=None,
            messages=[
                {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "toolCall",
                            "name": "bash",
                            "arguments": {
                                "command": (
                                    "curl -fsS http://127.0.0.1:2280/computeruse/status && "
                                    "curl -fsS http://127.0.0.1:2280/computeruse/screenshot"
                                )
                            },
                        },
                        {
                            "type": "toolCall",
                            "name": "bash",
                            "arguments": {"command": "cat src/server.ts"},
                        },
                    ],
                }
            ],
            last_assistant_message=payload,
            find_tagged_message=lambda _tag: payload,
        )

    monkeypatch.setattr(runtime_plugins, "run_agent_process", fake_run_agent_process)
    monkeypatch.setattr(
        runtime_plugins.docker_ops,
        "run",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("docker was called")),
    )

    result = run_verify_repo(
        triage_path=results,
        execute_app=True,
        provider="anthropic",
        model="claude-sonnet-4-5",
        sandbox_mode="local",
        computer_use="daytona",
    )

    assert result.verdicts[0].status == "not_reproduced"
    assert result.verdicts[0].confidence == "high"


def test_verify_repo_confirms_polar_style_source_oracles(tmp_path):
    repo = tmp_path / "polar"
    (repo / "server/polar/oauth2/grants").mkdir(parents=True)
    (repo / "server/polar/authz").mkdir(parents=True)
    (repo / "server/polar/auth").mkdir(parents=True)
    (repo / "server/polar/account").mkdir(parents=True)
    (repo / "server/polar/payout_account").mkdir(parents=True)
    (repo / "server/polar/webhook").mkdir(parents=True)
    (repo / "server/polar/worker").mkdir(parents=True)
    (repo / "server/polar/event").mkdir(parents=True)
    (repo / "server/polar/models").mkdir(parents=True)
    (repo / "lambda/image-resizer").mkdir(parents=True)
    (repo / "package.json").write_text("{}\n")

    oauth_lookup = """
def _get_organization_admin(self, organization_id, user):
    statement = (
        select(Organization)
        .join(
            UserOrganization,
            onclause=and_(
                UserOrganization.user_id == user.id,
                UserOrganization.is_deleted.is_(False),
            ),
        )
        .where(Organization.id == organization_id)
    )
"""
    (repo / "server/polar/oauth2/grants/authorization_code.py").write_text(oauth_lookup)
    (repo / "server/polar/oauth2/grants/web.py").write_text(oauth_lookup)
    (repo / "server/polar/auth/dependencies.py").write_text(
        "if auth_subject.scopes & self.required_scopes:\n    return auth_subject\n"
    )
    (repo / "server/polar/authz/dependencies.py").write_text(
        """
def AccountPolicyGuard():
    required_scopes={Scope.transactions_read, Scope.transactions_write, Scope.payouts_read, Scope.payouts_write}
AuthorizeAccountWrite = Depends(AccountPolicyGuard(finance_policy.can_manage))
def PayoutAccountPolicyGuard():
    required_scopes={Scope.payouts_read, Scope.payouts_write}
AuthorizePayoutAccountWrite = Depends(PayoutAccountPolicyGuard())
"""
    )
    (repo / "server/polar/account/endpoints.py").write_text("@router.patch('/accounts/{id}')\n")
    (repo / "server/polar/payout_account/endpoints.py").write_text(
        "@router.delete('/payout-accounts/{id}')\n"
    )
    (repo / "server/polar/webhook/schemas.py").write_text(
        """
def is_blocked_webhook_host(host):
    try:
        return not ipaddress.ip_address(host).is_global
    except ValueError:
        return False
class WebhookEndpointCreate:
    def validate_not_localhost(self): return is_blocked_webhook_host('x')
"""
    )
    (repo / "server/polar/webhook/tasks.py").write_text(
        "response = await client.post(\n                event.webhook_endpoint.url,\n                timeout=10.0,\n            )\n"
    )
    (repo / "server/polar/worker/_httpx.py").write_text("_httpx = httpx.AsyncClient()\n")
    (repo / "server/polar/event/service.py").write_text(
        """
allowed_organizations = await get_accessible_org_ids(session, auth_subject, permission=OrganizationPermission.events_ingest)
validate_customer_id(index, event_create.customer_id)
validate_member_id(index, event_create.member_id)
Customer.organization_id.in_(
    select(UserOrganization.organization_id)
)
Member.organization_id.in_(
    select(UserOrganization.organization_id)
)
event_dict["organization_id"] = organization_id
"""
    )
    (repo / "server/polar/models/event.py").write_text("class Event: pass\n")
    (repo / "lambda/image-resizer/handler.py").write_text(
        """
response = s3.get_object(Bucket=bucket, Key=original_key)
original_bytes = response["Body"].read()
img = Image.open(io.BytesIO(image_bytes))
if orig_w * orig_h > 25_000_000:
    return None
"""
    )

    results = tmp_path / "results" / "repos" / "polar" / "run"
    results.mkdir(parents=True)
    (results / "run-summary.json").write_text(json.dumps({"repo": {"path": str(repo)}}))
    findings = [
        {
            "id": "F001",
            "title": "OAuth organization-subject validation allows tokens for unrelated organizations",
            "category": "authorization bypass / tenant isolation",
            "files": ["server/polar/oauth2/grants/authorization_code.py"],
        },
        {
            "id": "F002",
            "title": "Read-scoped tokens can perform account and payout-account mutations",
            "category": "authorization bypass / scope enforcement",
            "files": ["server/polar/authz/dependencies.py"],
        },
        {
            "id": "F003",
            "title": "Customer-controlled outbound webhook URLs are vulnerable to DNS-rebinding SSRF",
            "category": "SSRF / outbound webhooks",
            "files": ["server/polar/webhook/schemas.py"],
        },
        {
            "id": "F004",
            "title": "Event ingestion allows cross-organization customer and member attribution",
            "category": "tenant isolation / data integrity",
            "files": ["server/polar/event/service.py"],
        },
        {
            "id": "F005",
            "title": "Image-resizer Lambda performs unbounded S3 reads and image processing on request-controlled images",
            "category": "denial of service / unsafe media processing",
            "files": ["lambda/image-resizer/handler.py"],
        },
    ]
    (results / "VULN-FINDINGS.json").write_text(json.dumps(findings))
    (results / "TRIAGE.json").write_text(
        json.dumps({"findings": [{**f, "verdict": "confirmed"} for f in findings]})
    )

    result = run_verify_repo(triage_path=results)

    assert result.status == "runtime_findings_confirmed"
    assert {v.plugin for v in result.verdicts} == {
        "oauth_subject",
        "token_scope",
        "webhook_ssrf",
        "event_tenant",
        "media_processing",
    }
    assert [v.status for v in result.verdicts] == ["confirmed_runtime"] * 5


def test_generic_source_oracle_confirms_without_hardcoded_paths(tmp_path):
    repo = tmp_path / "app"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "handler.ts").write_text(
        "export async function POST(req) { return doThing(req); }\n", encoding="utf-8"
    )
    profile = AppRuntimeProfile(repo_path=repo)
    finding = RuntimeFinding(
        id="F1",
        title="Missing auth on admin POST handler",
        category="authorization bypass",
        files=["src/handler.ts"],
    )

    plugin = runtime_plugins.GenericSourceOracleVerifier(profile)
    verdict = plugin.verify(finding, tmp_path / "out")

    assert plugin.name == "generic_source_oracle"
    assert verdict.status == "confirmed_runtime"


def test_generic_source_oracle_not_reproduced_with_mitigation(tmp_path):
    repo = tmp_path / "app"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "handler.ts").write_text(
        "export async function POST(req) { await requireAuth(req); return ok(); }\n",
        encoding="utf-8",
    )
    profile = AppRuntimeProfile(repo_path=repo)
    finding = RuntimeFinding(
        id="F1",
        title="Missing auth on admin POST handler",
        category="authorization bypass",
        files=["src/handler.ts"],
    )

    verdict = runtime_plugins.GenericSourceOracleVerifier(profile).verify(finding, tmp_path / "out")

    assert verdict.status == "not_reproduced"


def test_generic_source_oracle_blocks_when_files_missing(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    profile = AppRuntimeProfile(repo_path=repo)
    finding = RuntimeFinding(
        id="F1", title="x", category="authorization bypass", files=["does/not/exist.ts"]
    )

    verdict = runtime_plugins.GenericSourceOracleVerifier(profile).verify(finding, tmp_path / "out")

    assert verdict.status == "blocked"


def test_select_plugin_falls_back_to_generic_when_oracle_files_absent(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    profile = AppRuntimeProfile(repo_path=repo)
    finding = RuntimeFinding(
        id="F1",
        title="OAuth organization subject confusion",
        category="authorization bypass",
        files=["src/oauth.ts"],
    )

    plugin = runtime_plugins.select_plugin(profile, finding)

    assert isinstance(plugin, runtime_plugins.GenericSourceOracleVerifier)


def test_select_plugin_keeps_specific_oracle_when_files_present(tmp_path):
    repo = tmp_path / "app"
    (repo / "server/polar/oauth2/grants").mkdir(parents=True)
    (repo / "server/polar/oauth2/grants/authorization_code.py").write_text("x\n")
    (repo / "server/polar/oauth2/grants/web.py").write_text("x\n")
    profile = AppRuntimeProfile(repo_path=repo)
    finding = RuntimeFinding(
        id="F1",
        title="OAuth organization subject confusion",
        category="authorization bypass",
        files=["server/polar/oauth2/grants/authorization_code.py"],
    )

    plugin = runtime_plugins.select_plugin(profile, finding)

    assert isinstance(plugin, runtime_plugins.OAuthSubjectVerifier)


def test_summarize_runtime_feedback_groups_and_flags_unresolved():
    verdicts = [
        RuntimeVerdict(
            finding_id="F1",
            title="confirmed finding",
            plugin="generic_source_oracle",
            status="confirmed_runtime",
            confidence="high",
            evidence=["confirmed"],
        ),
        RuntimeVerdict(
            finding_id="F2",
            title="blocked finding",
            plugin="live_agent",
            status="blocked",
            confidence="low",
            evidence=["blocked"],
        ),
    ]
    result = SimpleNamespace(verdicts=verdicts, status="completed_with_unverified")

    feedback = runtime_verifier.summarize_runtime_feedback(result)

    assert feedback["counts"]["confirmed_runtime"] == 1
    assert len(feedback["confirmed_runtime"]) == 1
    assert len(feedback["blocked"]) == 1
    assert runtime_verifier.runtime_feedback_has_unresolved(feedback) is True


def test_runtime_feedback_resolved_when_all_decided():
    verdicts = [
        RuntimeVerdict(
            finding_id="F1",
            title="confirmed finding",
            plugin="generic_source_oracle",
            status="confirmed_runtime",
            confidence="high",
            evidence=["confirmed"],
        ),
    ]
    result = SimpleNamespace(verdicts=verdicts, status="runtime_findings_confirmed")

    feedback = runtime_verifier.summarize_runtime_feedback(result)

    assert runtime_verifier.runtime_feedback_has_unresolved(feedback) is False
