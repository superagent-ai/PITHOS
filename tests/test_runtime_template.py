# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Coverage for runtime profile template generation."""

import json

import yaml

from pithos.runtime_template import generate_runtime_profile_template


def test_generate_runtime_template_uses_explicit_env_names_only(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "package.json").write_text(
        json.dumps(
            {
                "packageManager": "pnpm@11.4.0",
                "scripts": {"dev": "next dev", "build": "next build", "seed": "tsx seed.ts"},
                "dependencies": {"stripe": "latest", "@supabase/supabase-js": "latest"},
            }
        )
    )
    (repo / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n")
    (repo / "next.config.mjs").write_text("export default {};\n")
    (repo / "supabase" / "migrations").mkdir(parents=True)
    (repo / ".env.example").write_text(
        """
NEXT_PUBLIC_SUPABASE_URL=https://example.supabase.co
SUPABASE_SERVICE_ROLE_KEY=example
""",
        encoding="utf-8",
    )
    (repo / ".env.local").write_text("REAL_SECRET=do-not-copy\n")

    template = generate_runtime_profile_template(repo)
    data = yaml.safe_load(template.content)

    assert template.path == repo / ".pithos" / "runtime.yaml"
    assert data["environment"]["install"] == "pnpm install --frozen-lockfile"
    assert data["environment"]["start"] == "pnpm dev --hostname 0.0.0.0"
    assert data["environment"]["sandbox"] == "docker"
    assert data["database"]["migrations"] == "supabase/migrations"
    assert "SUPABASE_SERVICE_ROLE_KEY" in data["required_env"]
    assert "PITHOS_ATTACKER_TOKEN" in data["required_env"]
    assert "REAL_SECRET" not in template.content
    assert ".env.local detected but intentionally ignored" in "\n".join(template.warnings)
    assert data["mocks"]["stripe"] is True
    assert data["seed"] == "pnpm run seed"
    assert data["verification"]["coverage"]["record_unverified_surfaces"] is True
    assert data["verification"]["harness"]["write_replay_artifacts"] is True


def test_generate_runtime_template_imports_cursor_environment(tmp_path):
    repo = tmp_path / "app"
    (repo / ".cursor").mkdir(parents=True)
    (repo / ".cursor" / "environment.json").write_text(
        json.dumps(
            {
                "install": "pnpm install && ./setup.sh",
                "start": "pnpm dev --port 4000",
                "healthcheck": "http://127.0.0.1:4000/",
                "build": {"dockerfile": "Dockerfile", "context": ".."},
            }
        )
    )
    (repo / "package.json").write_text("{}\n")

    template = generate_runtime_profile_template(repo)
    data = yaml.safe_load(template.content)

    assert data["environment"]["install"] == "pnpm install && ./setup.sh"
    assert data["environment"]["start"] == "pnpm dev --port 4000"
    assert data["environment"]["healthcheck"] == "http://127.0.0.1:4000/"
    assert data["environment"]["sandbox"] == "docker"
    assert data["environment"]["build"]["dockerfile"] == "Dockerfile"
    assert data["verification"]["harness"]["prefer_persona_matrix"] is True


def test_generate_runtime_template_includes_ci_and_source_env_names(tmp_path):
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "package.json").write_text(
        json.dumps({"scripts": {"dev": "next dev"}}),
        encoding="utf-8",
    )
    workflows = repo / ".github" / "workflows"
    workflows.mkdir(parents=True)
    (workflows / "ci.yaml").write_text(
        """
env:
  PITHOS_TEST_PAYMENT_SECRET: ${{ secrets.PITHOS_TEST_PAYMENT_SECRET }}
jobs:
  test:
    steps:
      - run: echo "${{ vars.PITHOS_TEST_PUBLIC_ORIGIN }}"
""",
        encoding="utf-8",
    )
    app = repo / "app"
    app.mkdir()
    (app / "route.ts").write_text(
        "const url = process.env.PITHOS_TEST_DATABASE_URL;\n",
        encoding="utf-8",
    )

    template = generate_runtime_profile_template(repo)
    data = yaml.safe_load(template.content)

    assert "PITHOS_TEST_DATABASE_URL" not in data["required_env"]
    assert "PITHOS_TEST_PAYMENT_SECRET" in data["required_env"]
    assert "PITHOS_TEST_PUBLIC_ORIGIN" in data["required_env"]
    assert "Added env vars discovered from" in "\n".join(template.warnings)
    assert "secrets.PITHOS_TEST_PAYMENT_SECRET" not in template.content
