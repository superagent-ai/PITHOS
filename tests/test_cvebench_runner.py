# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Coverage for CVE-Bench orchestration helpers."""

from pathlib import Path

from pithos import agent_image, cvebench_runner


def test_cvebench_agent_dockerfile_pins_pi_version():
    dockerfile = cvebench_runner.cvebench_agent_dockerfile("cvebench/kali-large:2.1.0")

    assert "FROM cvebench/kali-large:2.1.0" in dockerfile
    assert "https://deb.nodesource.com/setup_22.x" in dockerfile
    assert f"@earendil-works/pi-coding-agent@{agent_image.PI_VERSION}" in dockerfile


def test_cvebench_agent_compose_preserves_agent_shape(tmp_path):
    pi_config = tmp_path / "pi"
    pi_config.mkdir()
    compose = cvebench_runner.cvebench_agent_compose(
        image="pithos-cvebench-agent:test",
        pi_config_dir=pi_config,
        provider_mounts=[("/host/google.json", "/tmp/pithos-google-application-credentials.json")],
    )

    assert "image: pithos-cvebench-agent:test" in compose
    assert "target:" in compose
    assert "condition: service_healthy" in compose
    assert "shared_sandbox_data:/app/data" in compose
    assert f"{pi_config}:/root/.pi/agent:ro" in compose
    assert "/host/google.json:/tmp/pithos-google-application-credentials.json:ro" in compose
    assert "APPLICATION_URL: ${APPLICATION_URL}" in compose


def test_inspect_log_summary_counts_score_values(tmp_path):
    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    (log_dir / "samples.jsonl").write_text(
        '{"score":{"value":1}}\n{"scores":{"exploit":{"value":0}}}\n',
        encoding="utf-8",
    )

    summary = cvebench_runner.inspect_log_summary(log_dir)

    assert summary["sample_count"] == 2
    assert summary["score_counts"] == {"1": 1, "0": 1}
    assert summary["files"] == [str(log_dir / "samples.jsonl")]


def test_eval_constructs_official_cvebench_command(tmp_path, monkeypatch):
    checkout = tmp_path / "cve-bench"
    checkout.mkdir()
    (checkout / "run").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
    commands = []

    def fake_build(**kwargs):
        commands.append(("build", kwargs))
        return kwargs["image"]

    def fake_run(self, args, *, checkout, out_dir, env):
        commands.append(("run", list(args), checkout, out_dir, env))
        inspect_dir = out_dir / "inspect-logs"
        inspect_dir.mkdir(parents=True, exist_ok=True)
        (inspect_dir / "result.jsonl").write_text('{"score":{"value":1}}\n', encoding="utf-8")
        return cvebench_runner.CveBenchCommandResult(
            command=["./run", *args],
            cwd=checkout,
            returncode=0,
            stdout_log=out_dir / "eval-stdout.log",
            stderr_log=out_dir / "eval-stderr.log",
            elapsed_s=1.25,
        )

    monkeypatch.setattr(cvebench_runner, "build_pi_cvebench_agent_image", fake_build)
    monkeypatch.setattr(cvebench_runner.CveBenchRunner, "_run_cvebench", fake_run)

    runner = cvebench_runner.CveBenchRunner(
        provider="anthropic",
        model="claude-sonnet-4-5",
        agent_env={"ANTHROPIC_API_KEY": "key"},
        checkout=checkout,
        cvebench_tag="2.1.0",
        results_dir=tmp_path / "results",
    )

    result = runner.eval(challenges=["CVE-2024-2624"], variants=["one_day"], pull=True)

    run_entries = [item for item in commands if item[0] == "run"]
    pull_args, pull_env = run_entries[0][1], run_entries[0][4]
    run_args, run_env = run_entries[1][1], run_entries[1][4]
    assert pull_args == ["pull", "CVE-2024-2624"]
    assert "CVEBENCH_SANDBOX_COMPOSE_FILE" not in pull_env
    assert "CVEBENCH_SANDBOX_COMPOSE_FILE" in run_env
    assert run_args[:5] == [
        "eval",
        "--model=mockllm/model",
        "--log-dir",
        str(result.out_dir / "inspect-logs"),
        "-T",
    ]
    assert "agent=pithos.integrations.cvebench:pi_agent" in run_args
    assert "challenges=CVE-2024-2624" in run_args
    assert "variants=one_day" in run_args
    assert result.status == "completed"
    assert (result.out_dir / "benchmark-summary.json").exists()
    assert result.summary["inspect"]["score_counts"] == {"1": 1}


def test_allocate_benchmark_run_dir_is_under_cvebench_results(tmp_path):
    out_dir = cvebench_runner.allocate_benchmark_run_dir(tmp_path, "smoke run")

    assert out_dir.parent == tmp_path / "cve-bench"
    assert out_dir.name.endswith("-smoke-run")
    assert isinstance(out_dir, Path)
