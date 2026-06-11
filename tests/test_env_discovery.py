# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Coverage for deterministic runtime env discovery."""

import pytest

from pithos.env_discovery import (
    collect_env_hints,
    env_hint_report_from_agent_audit,
    env_names_from_examples,
)


def test_collect_env_hints_from_examples_ci_and_source(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / ".env.example").write_text(
        """
PITHOS_TEST_PUBLIC_URL=https://example.test
NODE_ENV=test
""",
        encoding="utf-8",
    )
    workflows = repo / ".github" / "workflows"
    workflows.mkdir(parents=True)
    (workflows / "ci.yml").write_text(
        """
name: ci
env:
  PITHOS_TEST_API_TOKEN: ${{ secrets.PITHOS_TEST_API_TOKEN }}
  GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ vars.PITHOS_TEST_STAGE }}"
""",
        encoding="utf-8",
    )
    src = repo / "src"
    src.mkdir()
    (src / "server.ts").write_text(
        """
const db = process.env.PITHOS_TEST_DATABASE_URL;
const webhook = process.env["PITHOS_TEST_WEBHOOK_SECRET"];
const nodeEnv = process.env.NODE_ENV;
""",
        encoding="utf-8",
    )
    (repo / "worker.py").write_text(
        'import os\nsecret = os.getenv("PITHOS_TEST_PYTHON_SECRET")\n',
        encoding="utf-8",
    )

    report = collect_env_hints(repo)

    assert report.required_names() == [
        "PITHOS_TEST_API_TOKEN",
        "PITHOS_TEST_PUBLIC_URL",
        "PITHOS_TEST_STAGE",
    ]
    assert "PITHOS_TEST_DATABASE_URL" in report.observed_names()
    assert "PITHOS_TEST_PYTHON_SECRET" in report.observed_names()
    assert "PITHOS_TEST_WEBHOOK_SECRET" in report.observed_names()
    assert env_names_from_examples(repo) == ["PITHOS_TEST_PUBLIC_URL"]
    sources = report.sources_by_name()
    assert sources["PITHOS_TEST_API_TOKEN"][0]["source"] == "github_actions"
    assert sources["PITHOS_TEST_DATABASE_URL"][0]["path"] == "src/server.ts"
    assert "NODE_ENV" not in sources
    assert "GITHUB_TOKEN" not in sources


def test_collect_env_hints_ignores_skipped_directories(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    node_modules = repo / "node_modules" / "pkg"
    node_modules.mkdir(parents=True)
    (node_modules / "index.js").write_text(
        "const secret = process.env.PITHOS_TEST_DEPENDENCY_SECRET;\n",
        encoding="utf-8",
    )

    report = collect_env_hints(repo)

    assert "PITHOS_TEST_DEPENDENCY_SECRET" not in report.required_names()


def test_collect_env_hints_ignores_symlinked_inputs(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    outside_env = outside / "external.env"
    outside_env.write_text("PITHOS_TEST_OUTSIDE_EXAMPLE=value\n", encoding="utf-8")
    outside_workflow = outside / "workflow.yml"
    outside_workflow.write_text(
        "env:\n  PITHOS_TEST_OUTSIDE_WORKFLOW: ${{ secrets.PITHOS_TEST_OUTSIDE_WORKFLOW }}\n",
        encoding="utf-8",
    )
    outside_source = outside / "external.py"
    outside_source.write_text(
        'import os\nsecret = os.getenv("PITHOS_TEST_OUTSIDE_SOURCE")\n',
        encoding="utf-8",
    )
    try:
        (repo / ".env.example").symlink_to(outside_env)
        workflows = repo / ".github" / "workflows"
        workflows.mkdir(parents=True)
        (workflows / "ci.yml").symlink_to(outside_workflow)
        (repo / "linked.py").symlink_to(outside_source)
    except OSError as e:
        pytest.skip(f"symlinks unavailable: {e}")

    report = collect_env_hints(repo)

    assert "PITHOS_TEST_OUTSIDE_EXAMPLE" not in report.observed_names()
    assert "PITHOS_TEST_OUTSIDE_WORKFLOW" not in report.observed_names()
    assert "PITHOS_TEST_OUTSIDE_SOURCE" not in report.observed_names()
    assert env_names_from_examples(repo) == []


def test_collect_env_hints_ignores_symlinked_workflow_directory(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    outside_workflows = tmp_path / "outside-workflows"
    outside_workflows.mkdir()
    (outside_workflows / "ci.yml").write_text(
        "env:\n  PITHOS_TEST_OUTSIDE_WORKFLOW_DIR: value\n",
        encoding="utf-8",
    )
    try:
        github_dir = repo / ".github"
        github_dir.mkdir()
        (github_dir / "workflows").symlink_to(outside_workflows, target_is_directory=True)
    except OSError as e:
        pytest.skip(f"symlinks unavailable: {e}")

    report = collect_env_hints(repo)

    assert "PITHOS_TEST_OUTSIDE_WORKFLOW_DIR" not in report.observed_names()


def test_env_hint_report_from_agent_audit_requires_agent_classified_names():
    report = env_hint_report_from_agent_audit(
        {
            "required_env": [
                {
                    "name": "PITHOS_TEST_BOOT_DATABASE_URL",
                    "confidence": "high",
                    "reason": "Supabase client initializes during app layout.",
                    "sources": ["lib/supabase/client.ts"],
                },
                {
                    "variable": "NODE_ENV",
                    "reason": "generic runtime noise should be ignored",
                },
                "PITHOS_TEST_BOOT_SECRET",
            ],
            "optional_env": [{"name": "PITHOS_TEST_OPTIONAL_WEBHOOK"}],
        }
    )

    assert report.required_names() == [
        "PITHOS_TEST_BOOT_DATABASE_URL",
        "PITHOS_TEST_BOOT_SECRET",
    ]
    sources = report.sources_by_name()
    assert sources["PITHOS_TEST_BOOT_DATABASE_URL"][0]["source"] == "agent_runtime"
    assert sources["PITHOS_TEST_BOOT_DATABASE_URL"][0]["path"] == "lib/supabase/client.ts"
    assert "PITHOS_TEST_OPTIONAL_WEBHOOK" not in report.observed_names()
