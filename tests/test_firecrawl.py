# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Firecrawl integration configuration tests."""

from pithos import agent_image, sandbox


def test_container_env_forwards_firecrawl_only_when_set(monkeypatch):
    monkeypatch.delenv("FIRECRAWL_API_KEY", raising=False)
    monkeypatch.delenv("FIRECRAWL_API_URL", raising=False)
    assert "FIRECRAWL_API_KEY" not in sandbox.container_env({})

    monkeypatch.setenv("FIRECRAWL_API_KEY", "fc_secret")
    monkeypatch.setenv("FIRECRAWL_API_URL", "https://firecrawl.example.com")
    env = sandbox.container_env({})

    assert env["FIRECRAWL_API_KEY"] == "fc_secret"
    assert env["FIRECRAWL_API_URL"] == "https://firecrawl.example.com"


def test_agent_base_image_does_not_install_firecrawl_extension(monkeypatch):
    dockerfiles = []

    monkeypatch.setattr(agent_image.docker_ops, "image_exists", lambda tag: False)
    monkeypatch.setattr(
        agent_image, "_build", lambda dockerfile, tag: dockerfiles.append(dockerfile)
    )

    assert agent_image.ensure_base() == agent_image.BASE_TAG
    assert "pi install git:github.com/firecrawl/pi-firecrawl" not in dockerfiles[0]


def test_firecrawl_image_installs_firecrawl_extension(monkeypatch):
    dockerfiles = []

    monkeypatch.setattr(agent_image.docker_ops, "image_exists", lambda tag: False)
    monkeypatch.setattr(
        agent_image, "_build", lambda dockerfile, tag: dockerfiles.append((dockerfile, tag))
    )

    assert agent_image.ensure_base(with_firecrawl=True) == agent_image.firecrawl_base_tag()
    assert any(
        "pi install git:github.com/firecrawl/pi-firecrawl" in dockerfile
        for dockerfile, _ in dockerfiles
    )


def test_firecrawl_image_tag_changes_with_package_source():
    assert agent_image.firecrawl_base_tag("npm:@benvargas/pi-firecrawl") != (
        agent_image.firecrawl_base_tag("git:github.com/firecrawl/pi-firecrawl")
    )


def test_container_env_forwards_provider_credentials(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-secret")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-secret")

    env = sandbox.container_env({})

    assert env["ANTHROPIC_API_KEY"] == "sk-ant-secret"
    assert env["OPENAI_API_KEY"] == "sk-openai-secret"


def test_provider_mounts_include_pi_auth_and_models(tmp_path):
    config = tmp_path / "pi"
    config.mkdir()
    auth = config / "auth.json"
    models = config / "models.json"
    auth.write_text("{}\n")
    models.write_text("{}\n")

    mounts = sandbox.provider_mounts(config)

    assert (str(auth), "/root/.pi/agent/auth.json") in mounts
    assert (str(models), "/root/.pi/agent/models.json") in mounts


def test_google_application_credentials_are_containerized(tmp_path, monkeypatch):
    creds = tmp_path / "google.json"
    creds.write_text("{}\n")
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(creds))

    env = sandbox.container_env({})
    mounts = sandbox.provider_mounts(None)

    assert (
        env["GOOGLE_APPLICATION_CREDENTIALS"] == "/tmp/pithos-google-application-credentials.json"
    )
    assert (str(creds.resolve()), "/tmp/pithos-google-application-credentials.json") in mounts
