# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Unit coverage for general repo runtime verification."""

from io import StringIO
import json
import sys
from types import SimpleNamespace

from pithos import runtime_plugins
from pithos.computer_use import VERIFIER_MODEL_ENV, VERIFIER_PROVIDER_ENV
from pithos.events import EventSink
from pithos.env_discovery import env_hint_report_from_agent_audit
from pithos.runtime_artifacts import RuntimeFinding
from pithos.runtime_profile import AppRuntimeProfile, load_runtime_profile
from pithos.runtime_verifier import run_runtime_preflight, run_verify_repo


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
    assert "cu-screenshot" in result.preflight["computer_use_daytona"]["commands"]
    assert "cu-right-click" in result.preflight["computer_use_daytona"]["commands"]
    assert "cu-api" in result.preflight["computer_use_daytona"]["commands"]
    assert result.profile.verification["computer_use"] == "daytona"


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
        assert "Mandatory Daytona Desktop Verification" in prompt
        assert "Superagent has already installed the `cu-*`" in prompt
        assert "Open and use desktop-visible tools for verification" in prompt
        assert "open a browser to the local URL" in prompt
        assert "visible terminal" in prompt
        assert "GPT-5.5" in prompt
        assert "cu-a11y-tree" in prompt
        assert "Do not kill" in prompt
        assert "/usr/local/lib/daytona-computer-use" in prompt
        assert "connection is shut down" in prompt
        assert "Daytona Computer Use" in kwargs["system_prompt"]
        assert "Superagent Daytona sandbox" in kwargs["system_prompt"]
        assert "installed the" in kwargs["system_prompt"]
        assert "verified through visible desktop interaction" in kwargs["system_prompt"]
        assert "Cursor agent verifying a feature" in kwargs["system_prompt"]
        assert "cu-right-click" in kwargs["system_prompt"]
        assert "cu-api" in kwargs["system_prompt"]
        assert "cu-screenshot" in kwargs["system_prompt"]
        assert "Do not create `cu-*` wrappers" in kwargs["system_prompt"]
        assert "must use `cu-*` commands only" in kwargs["system_prompt"]
        assert "GPT-5.5" in kwargs["system_prompt"]
        assert "cu-a11y-tree" in kwargs["system_prompt"]
        assert "Do not kill `/usr/local/lib/daytona-computer-use`" in kwargs["system_prompt"]
        assert "Do not run" in kwargs["system_prompt"]
        assert "connection is shut down" in kwargs["system_prompt"]
        assert "xdpyinfo before trying more actions" not in kwargs["system_prompt"]
        assert kwargs["env"]["PITHOS_COMPUTER_USE"] == "daytona"
        assert kwargs["env"][VERIFIER_PROVIDER_ENV] == "anthropic"
        assert kwargs["env"][VERIFIER_MODEL_ENV] == "claude-sonnet-4-5"
        assert "PITHOS_DAYTONA_TOOLBOX_TOKEN" not in kwargs["env"]
        assert "DAYTONA_API_KEY" not in kwargs["env"]
        assert "DAYTONA_JWT_TOKEN" not in kwargs["env"]
        assert "SUPERAGENT_API_KEY" not in kwargs["env"]
        assert "computer-use-bin" not in kwargs["env"].get("PATH", "")
        guard = kwargs["message_guard"]
        assert guard is not None
        for command in (
            "cu-info && cu-screenshot before.png",
            "cu-process-status xvfb",
            "cu-process-status x11vnc | python3 -m json.tool",
            "npm test",
            "python3 scripts/reproduce.py",
        ):
            assert (
                guard(
                    {
                        "role": "assistant",
                        "content": [
                            {
                                "type": "toolCall",
                                "name": "bash",
                                "arguments": {"command": command},
                            }
                        ],
                    }
                )
                is None
            )
        for command in (
            "kill -9 $(pgrep daytona)",
            "pkill -f daytona",
            "killall daytona",
            "kill -9 $(pgrep daytona-computer-use)",
            "/usr/local/bin/daytona status",
            "/usr/local/lib/daytona-computer-use --help",
            "vncdo -s 127.0.0.1::5901 capture screen.png",
            "vncdotool -s 127.0.0.1::5901 capture screen.png",
            "xdotool getwindowgeometry 1234",
            "xwininfo -id 1234",
            "xdpyinfo | head -5",
            "wmctrl -l",
            "xprop -root",
            "timeout 2 bash -c 'echo > /dev/tcp/127.0.0.1/5901'",
            "nc -zv 127.0.0.1 5901",
            "telnet localhost 5901",
            "curl -v telnet://127.0.0.1:5901",
        ):
            reason = guard(
                {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "toolCall",
                            "name": "bash",
                            "arguments": {"command": command},
                        }
                    ],
                }
            )
            assert reason is not None
            assert "Daytona computer-use guard blocked" in reason
        reason = guard(
            {
                "role": "toolResult",
                "content": [{"type": "text", "text": "cu-info: connection is shut down"}],
            }
        )
        assert reason is not None
        assert "infrastructure unavailable" in reason
        payload = json.dumps(
            {
                "status": "not_reproduced",
                "confidence": "high",
                "evidence": ["ran cu-info and cu-screenshot before verification"],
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
                            "arguments": {"command": "cu-info && cu-screenshot before.png"},
                        }
                    ],
                }
            ],
            last_assistant_message=payload,
            find_tagged_message=lambda _tag: payload,
        )

    monkeypatch.setattr(runtime_plugins, "run_agent_process", fake_run_agent_process)
    monkeypatch.setattr(
        runtime_plugins,
        "_daytona_computer_use_healthcheck",
        lambda app, finding_dir, env: None,
    )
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

    assert result.status == "completed"
    assert result.verdicts[0].status == "not_reproduced"
    assert summary["environment"]["computer_use"] == "daytona"


def test_daytona_computer_use_healthcheck_blocks_before_live_agent(tmp_path, monkeypatch):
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

    async def fake_run_agent_process(*args, **kwargs):
        raise AssertionError("live agent should not start when healthcheck fails")

    monkeypatch.setattr(runtime_plugins, "run_agent_process", fake_run_agent_process)
    monkeypatch.setattr(
        runtime_plugins,
        "_daytona_computer_use_healthcheck",
        lambda app, finding_dir, env: [
            "Daytona Computer Use healthcheck failed before launching the live verification agent.",
            "VNC server is not started",
        ],
    )
    monkeypatch.setattr(
        runtime_plugins,
        "_daytona_computer_use_recycle",
        lambda app, finding_dir, env, initial_error: [
            "PITHOS attempted one orchestrator-owned Computer Use stop/start recycle.",
            "VNC server is not started",
        ],
    )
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
    assert result.verdicts[0].error == "computer_use_infra_unhealthy"
    assert any("VNC server is not started" in item for item in result.verdicts[0].evidence)


def test_daytona_computer_use_recycles_before_live_agent(tmp_path, monkeypatch):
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

    calls = {"agent": 0, "recycle": 0, "healthcheck": 0}

    def fake_healthcheck(app, finding_dir, env, *, artifact_name="computer-use-healthcheck"):
        calls["healthcheck"] += 1
        if calls["healthcheck"] == 1:
            return [
                "Daytona Computer Use healthcheck failed before launching the live verification agent.",
                "x protocol authentication refused: Maximum number of clients reached",
            ]
        assert artifact_name == "computer-use-healthcheck-after-recycle"
        return None

    def fake_recycle(app, finding_dir, env, initial_error):
        calls["recycle"] += 1
        assert "Maximum number of clients reached" in "\n".join(initial_error)
        return None

    async def fake_run_agent_process(prompt, **kwargs):
        calls["agent"] += 1
        payload = json.dumps(
            {
                "status": "not_reproduced",
                "confidence": "high",
                "evidence": ["ran cu-info and cu-screenshot before verification"],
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
                            "arguments": {"command": "cu-info && cu-screenshot before.png"},
                        }
                    ],
                }
            ],
            last_assistant_message=payload,
            find_tagged_message=lambda _tag: payload,
        )

    monkeypatch.setattr(runtime_plugins, "run_agent_process", fake_run_agent_process)
    monkeypatch.setattr(runtime_plugins, "_daytona_computer_use_healthcheck", fake_healthcheck)
    monkeypatch.setattr(runtime_plugins, "_daytona_computer_use_recycle", fake_recycle)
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

    assert calls == {"agent": 1, "recycle": 1, "healthcheck": 2}
    assert result.verdicts[0].status == "not_reproduced"


def test_daytona_computer_use_recycle_uses_cu_api(tmp_path):
    commands: list[str] = []

    class Result:
        returncode = 0
        stdout = ""
        stderr = ""

        def to_dict(self):
            return {"returncode": self.returncode, "stdout": self.stdout, "stderr": self.stderr}

    class App:
        def run(self, command, *, timeout, extra_env):
            commands.append(command)
            assert timeout == 90
            assert extra_env == {"PITHOS_COMPUTER_USE": "daytona"}
            return Result()

    error = runtime_plugins._daytona_computer_use_recycle(
        App(),
        tmp_path,
        {"PITHOS_COMPUTER_USE": "daytona"},
        ["initial healthcheck failed"],
    )

    assert error is None
    assert "cu-api POST /stop" in commands[0]
    assert "cu-api POST /start" in commands[0]
    assert "curl" not in commands[0]
    assert (tmp_path / "computer-use-recycle" / "result.json").exists()


def test_daytona_computer_use_continues_after_confirmed_live_agent_finding(
    tmp_path, monkeypatch
):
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
                "evidence": ["ran cu-info and cu-screenshot before verification"],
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
                            "arguments": {"command": "cu-info && cu-screenshot before.png"},
                        }
                    ],
                }
            ],
            last_assistant_message=payload,
            find_tagged_message=lambda _tag: payload,
        )

    monkeypatch.setattr(runtime_plugins, "run_agent_process", fake_run_agent_process)
    monkeypatch.setattr(
        runtime_plugins,
        "_daytona_computer_use_healthcheck",
        lambda app, finding_dir, env: None,
    )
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
        runtime_plugins,
        "_daytona_computer_use_healthcheck",
        lambda app, finding_dir, env: None,
    )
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
    assert result.verdicts[0].error == "missing Daytona computer-use evidence"


def test_daytona_guard_error_blocks_live_agent_verdict(tmp_path, monkeypatch):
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

    error = (
        "Daytona computer-use guard blocked bash command: "
        "attempted to kill Daytona computer-use processes"
    )

    async def fake_run_agent_process(prompt, **kwargs):
        return SimpleNamespace(
            error=error,
            messages=[],
            last_assistant_message="",
            find_tagged_message=lambda _tag: "",
        )

    monkeypatch.setattr(runtime_plugins, "run_agent_process", fake_run_agent_process)
    monkeypatch.setattr(
        runtime_plugins,
        "_daytona_computer_use_healthcheck",
        lambda app, finding_dir, env: None,
    )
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
    assert result.verdicts[0].error == error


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
                            "arguments": {"command": "cu-info && cu-screenshot before.png"},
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
        runtime_plugins,
        "_daytona_computer_use_healthcheck",
        lambda app, finding_dir, env: None,
    )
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
