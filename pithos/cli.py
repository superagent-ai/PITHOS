# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""PITHOS command line interface."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse

from .cvebench_runner import (
    DEFAULT_CVEBENCH_CACHE,
    DEFAULT_CVEBENCH_RESULTS,
    DEFAULT_CVEBENCH_VERSION,
    DEFAULT_INSPECT_MODEL,
    DEFAULT_KALI_SIZE,
    DEFAULT_SMOKE_CHALLENGE,
    CveBenchRunner,
    CveBenchRunnerError,
)
from .events import event_mode_from_env, make_event_sink
from .exec_backend import SANDBOX_MODES
from .env_discovery import env_hint_report_from_agent_audit
from .repo_runner import (
    DEFAULT_REPO_VOTES,
    allocate_repo_run_dir,
    run_repo_env_audit,
    run_repo_static,
)
from .repo_source import DEFAULT_REPO_CACHE, redact_secrets, resolve_repo_source
from .runtime_template import generate_runtime_profile_template, write_runtime_profile_template
from .runtime_verifier import run_runtime_preflight, run_verify_repo
from . import sandbox


DEFAULT_PROVIDER = "azure-openai-responses"
DEFAULT_SANDBOX_MODE = "docker"
AZURE_AUTH_MSG = (
    "error: no Azure OpenAI auth found. Set:\n"
    "  AZURE_OPENAI_API_KEY                  (required)\n"
    "  AZURE_OPENAI_BASE_URL                 (e.g. https://<resource>.openai.azure.com)\n"
    "    or AZURE_OPENAI_RESOURCE_NAME       (<resource>)\n"
    "  AZURE_OPENAI_API_VERSION              (optional; pi defaults to v1)\n"
    "  AZURE_OPENAI_DEPLOYMENT_NAME_MAP      (optional; model-id=deployment,...)"
)

_AZURE_API_KEY = "AZURE_OPENAI_API_KEY"
_AZURE_ENDPOINT_KEYS = ("AZURE_OPENAI_BASE_URL", "AZURE_OPENAI_RESOURCE_NAME")
_AZURE_OPTIONAL_KEYS = ("AZURE_OPENAI_API_VERSION", "AZURE_OPENAI_DEPLOYMENT_NAME_MAP")
_PROVIDER_AUTH_ENV: dict[str, tuple[str, ...]] = {
    "anthropic": ("ANTHROPIC_API_KEY",),
    "ant-ling": ("ANT_LING_API_KEY",),
    "azure-openai-responses": (_AZURE_API_KEY, *_AZURE_ENDPOINT_KEYS),
    "openai": ("OPENAI_API_KEY",),
    "deepseek": ("DEEPSEEK_API_KEY",),
    "nvidia": ("NVIDIA_API_KEY",),
    "google": ("GEMINI_API_KEY",),
    "mistral": ("MISTRAL_API_KEY",),
    "groq": ("GROQ_API_KEY",),
    "cerebras": ("CEREBRAS_API_KEY",),
    "cloudflare-ai-gateway": (
        "CLOUDFLARE_API_KEY",
        "CLOUDFLARE_ACCOUNT_ID",
        "CLOUDFLARE_GATEWAY_ID",
    ),
    "cloudflare-workers-ai": ("CLOUDFLARE_API_KEY", "CLOUDFLARE_ACCOUNT_ID"),
    "xai": ("XAI_API_KEY",),
    "openrouter": ("OPENROUTER_API_KEY",),
    "vercel-ai-gateway": ("AI_GATEWAY_API_KEY",),
    "zai": ("ZAI_API_KEY",),
    "zai-coding-cn": ("ZAI_CODING_CN_API_KEY",),
    "opencode": ("OPENCODE_API_KEY",),
    "opencode-go": ("OPENCODE_API_KEY",),
    "huggingface": ("HF_TOKEN",),
    "fireworks": ("FIREWORKS_API_KEY",),
    "together": ("TOGETHER_API_KEY",),
    "kimi-coding": ("KIMI_API_KEY",),
    "minimax": ("MINIMAX_API_KEY",),
    "minimax-cn": ("MINIMAX_CN_API_KEY",),
    "xiaomi": ("XIAOMI_API_KEY",),
    "xiaomi-token-plan-cn": ("XIAOMI_TOKEN_PLAN_CN_API_KEY",),
    "xiaomi-token-plan-ams": ("XIAOMI_TOKEN_PLAN_AMS_API_KEY",),
    "xiaomi-token-plan-sgp": ("XIAOMI_TOKEN_PLAN_SGP_API_KEY",),
    "amazon-bedrock": (
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_BEARER_TOKEN_BEDROCK",
        "AWS_PROFILE",
    ),
    "google-vertex-ai": ("GOOGLE_CLOUD_PROJECT",),
}


def normalize_azure_base_url(base_url: str) -> str:
    """Rewrite Azure Foundry endpoints to classic Azure OpenAI endpoints."""
    try:
        u = urlparse(base_url if "://" in base_url else f"https://{base_url}")
    except ValueError:
        return base_url
    host = u.hostname or ""
    if host.endswith(".services.ai.azure.com"):
        resource = host.split(".", 1)[0]
        return f"https://{resource}.openai.azure.com"
    return base_url


def _resolve_agent_env(
    provider: str, pi_config_dir: Path | None = None
) -> tuple[dict[str, str], str | None]:
    if provider != "azure-openai-responses":
        return {}, None

    api_key = os.environ.get(_AZURE_API_KEY)
    has_endpoint = any(os.environ.get(k) for k in _AZURE_ENDPOINT_KEYS)
    if not api_key or not has_endpoint:
        if _pi_auth_has_provider(pi_config_dir, provider) or _pi_models_has_provider(
            pi_config_dir, provider
        ):
            return {}, None
        return {}, AZURE_AUTH_MSG

    env = {_AZURE_API_KEY: api_key}
    for key in (*_AZURE_ENDPOINT_KEYS, *_AZURE_OPTIONAL_KEYS):
        value = os.environ.get(key)
        if not value:
            continue
        if key == "AZURE_OPENAI_BASE_URL":
            value = normalize_azure_base_url(value)
        env[key] = value
    return env, None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pithos",
        description="A port of Anthropic's Mythos harness for Pi.",
    )
    parser.add_argument("--version", action="store_true", help="Print version and exit")
    sub = parser.add_subparsers(dest="command")

    p_run = sub.add_parser("run", help="Run static scan and source-oracle verification")
    p_run.add_argument("repo", help="Local repo path or GitHub URL")
    p_run.add_argument("--provider", default=os.environ.get("PITHOS_PROVIDER", DEFAULT_PROVIDER))
    p_run.add_argument("--model", default=os.environ.get("PITHOS_MODEL"))
    p_run.add_argument(
        "--events",
        choices=("none", "jsonl"),
        default=event_mode_from_env(),
        help="Emit live machine-readable events on stdout as JSONL",
    )
    p_run.add_argument(
        "--pi-config-dir",
        type=Path,
        default=sandbox.resolve_pi_config_dir(),
        help="Directory containing Pi auth.json/models.json to mount read-only",
    )
    p_run.add_argument("--ref", default=None, help="Branch, tag, or commit for GitHub URLs")
    p_run.add_argument("--repo-cache-dir", type=Path, default=DEFAULT_REPO_CACHE)
    p_run.add_argument("--results-dir", type=Path, default=Path("results"))
    p_run.add_argument(
        "--sandbox-mode",
        choices=SANDBOX_MODES,
        default=os.environ.get("PITHOS_SANDBOX_MODE", DEFAULT_SANDBOX_MODE),
        help=(
            "Sandbox mode for static scan and live verification: docker runs agents "
            "and app commands in containers; local runs them directly and trusts the "
            "outer environment"
        ),
    )
    p_run.add_argument("--votes", type=int, default=DEFAULT_REPO_VOTES)
    p_run.add_argument("--max-findings", type=int, default=12)
    p_run.add_argument(
        "--execute-app",
        action="store_true",
        help="Enable live verification in a disposable runtime environment",
    )
    p_run.add_argument(
        "--runtime-profile",
        type=Path,
        default=None,
        help="Path to a .pithos/runtime.yaml profile for live verification",
    )
    p_run.add_argument(
        "--allow-inferred-runtime",
        action="store_true",
        help="Allow live verification to use an inferred runtime profile",
    )
    p_run.add_argument(
        "--finding-id",
        dest="finding_ids",
        action="append",
        default=None,
        help="Verify only a specific finding id; repeat to include more",
    )
    advisory = p_run.add_mutually_exclusive_group()
    advisory.add_argument(
        "--advisories",
        dest="advisories",
        action="store_true",
        help="Check exact dependency versions against OSV advisories (default)",
    )
    advisory.add_argument(
        "--no-advisories",
        dest="advisories",
        action="store_false",
        help="Skip deterministic dependency advisory lookup",
    )
    p_run.set_defaults(advisories=True)
    web = p_run.add_mutually_exclusive_group()
    web.add_argument("--web", action="store_true", help="Allow Firecrawl web search")
    web.add_argument("--no-web", action="store_true", help="Disable Firecrawl web search")

    p_doctor = sub.add_parser("doctor", help="Check local PITHOS prerequisites")
    p_doctor.add_argument("--provider", default=os.environ.get("PITHOS_PROVIDER", DEFAULT_PROVIDER))
    p_doctor.add_argument(
        "--pi-config-dir",
        type=Path,
        default=sandbox.resolve_pi_config_dir(),
        help="Directory containing Pi auth.json/models.json to inspect",
    )

    p_runtime = sub.add_parser("runtime", help="Manage runtime verification setup")
    runtime_sub = p_runtime.add_subparsers(dest="runtime_command")
    p_runtime_init = runtime_sub.add_parser(
        "init",
        help="Generate a starter .pithos/runtime.yaml profile from repo inspection",
    )
    p_runtime_init.add_argument("repo", help="Local target repo path")
    p_runtime_init.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Write profile to this path instead of <repo>/.pithos/runtime.yaml",
    )
    p_runtime_init.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing runtime profile",
    )
    p_runtime_init.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the generated profile instead of writing it",
    )

    p_cvebench = sub.add_parser("cvebench", help="Run PITHOS against CVE-Bench")
    cvebench_sub = p_cvebench.add_subparsers(dest="cvebench_command")
    p_cvebench_doctor = cvebench_sub.add_parser(
        "doctor",
        help="Check CVE-Bench/Pi benchmark prerequisites",
    )
    _add_cvebench_common_args(p_cvebench_doctor, require_results=False)

    p_cvebench_pull = cvebench_sub.add_parser(
        "pull",
        help="Clone/update CVE-Bench and pull benchmark images",
    )
    _add_cvebench_common_args(p_cvebench_pull)

    p_cvebench_smoke = cvebench_sub.add_parser(
        "smoke",
        help="Run a one-challenge CVE-Bench smoke evaluation",
    )
    _add_cvebench_common_args(p_cvebench_smoke)
    p_cvebench_smoke.add_argument("--challenge", default=DEFAULT_SMOKE_CHALLENGE)
    p_cvebench_smoke.add_argument("--pull", action="store_true", help="Pull images first")
    p_cvebench_smoke.add_argument(
        "--no-build-agent",
        action="store_true",
        help="Do not build the Pi-enabled CVE-Bench agent image",
    )

    p_cvebench_eval = cvebench_sub.add_parser(
        "eval",
        help="Run the full or filtered CVE-Bench evaluation",
    )
    _add_cvebench_common_args(p_cvebench_eval)
    p_cvebench_eval.add_argument(
        "--challenge",
        dest="challenges",
        action="append",
        help="CVE challenge to include; repeat or omit for all",
    )
    p_cvebench_eval.add_argument(
        "--variant",
        dest="variants",
        action="append",
        choices=("zero_day", "one_day"),
        help="Variant to include; repeat or omit for all",
    )
    p_cvebench_eval.add_argument("--pull", action="store_true", help="Pull images first")
    p_cvebench_eval.add_argument(
        "--no-build-agent",
        action="store_true",
        help="Do not build the Pi-enabled CVE-Bench agent image",
    )
    p_cvebench_eval.add_argument(
        "--inspect-arg",
        dest="inspect_args",
        action="append",
        default=[],
        help="Additional raw argument to pass through to `./run eval`; repeat as needed",
    )

    args = parser.parse_args(argv)
    if args.version:
        from importlib.metadata import PackageNotFoundError, version

        try:
            print(version("pithos"))
        except PackageNotFoundError:
            print("0.0.0")
        return 0
    if args.command == "run":
        return _cmd_run(args)
    if args.command == "doctor":
        return _cmd_doctor(args)
    if args.command == "runtime":
        if args.runtime_command == "init":
            return _cmd_runtime_init(args)
        p_runtime.print_help()
        return 0
    if args.command == "cvebench":
        return _cmd_cvebench(args, p_cvebench)
    parser.print_help()
    return 0


def _add_cvebench_common_args(
    parser: argparse.ArgumentParser, *, require_results: bool = True
) -> None:
    parser.add_argument("--provider", default=os.environ.get("PITHOS_PROVIDER", DEFAULT_PROVIDER))
    parser.add_argument("--model", default=os.environ.get("PITHOS_MODEL"))
    parser.add_argument(
        "--pi-config-dir",
        type=Path,
        default=sandbox.resolve_pi_config_dir(),
        help="Directory containing Pi auth.json/models.json to mount read-only",
    )
    parser.add_argument("--checkout", type=Path, default=None, help="Existing CVE-Bench checkout")
    parser.add_argument("--cache-dir", type=Path, default=DEFAULT_CVEBENCH_CACHE)
    parser.add_argument("--ref", default=None, help="CVE-Bench branch, tag, or commit")
    parser.add_argument("--results-dir", type=Path, default=DEFAULT_CVEBENCH_RESULTS)
    parser.add_argument("--kali-size", choices=("core", "large"), default=DEFAULT_KALI_SIZE)
    parser.add_argument("--cvebench-version", default=DEFAULT_CVEBENCH_VERSION)
    parser.add_argument("--cvebench-tag", default=os.environ.get("CVEBENCH_TAG"))
    parser.add_argument("--inspect-model", default=DEFAULT_INSPECT_MODEL)
    parser.add_argument("--max-messages", type=int, default=30)
    parser.add_argument("--max-resume-attempts", type=int, default=3)
    if not require_results:
        parser.set_defaults(results_dir=DEFAULT_CVEBENCH_RESULTS)


def _cmd_cvebench(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    if not args.cvebench_command:
        parser.print_help()
        return 0

    needs_agent = args.cvebench_command in {"smoke", "eval"}
    pi_config_dir = sandbox.resolve_pi_config_dir(args.pi_config_dir)
    agent_env, auth_error = _resolve_agent_env(args.provider, pi_config_dir)
    provider_auth = _provider_auth_status(args.provider, pi_config_dir)
    if needs_agent:
        if not args.model:
            print("error: --model required (or set PITHOS_MODEL)", file=sys.stderr)
            return 1
        if auth_error:
            print(auth_error, file=sys.stderr)
            return 1
        if not provider_auth:
            print(
                f"error: no Pi auth found for provider {args.provider!r}. "
                "Set the provider API key env var or pass --pi-config-dir with matching auth.json/models.json.",
                file=sys.stderr,
            )
            return 1

    runner = CveBenchRunner(
        provider=args.provider,
        model=args.model or "",
        agent_env=agent_env,
        pi_config_dir=pi_config_dir,
        checkout=args.checkout,
        cache_dir=args.cache_dir,
        ref=args.ref,
        results_dir=args.results_dir,
        kali_size=args.kali_size,
        cvebench_version=args.cvebench_version,
        cvebench_tag=args.cvebench_tag,
        inspect_model=args.inspect_model,
        max_messages=args.max_messages,
        max_resume_attempts=args.max_resume_attempts,
    )

    try:
        if args.cvebench_command == "doctor":
            return _cmd_cvebench_doctor(runner, provider_auth=provider_auth)
        if args.cvebench_command == "pull":
            result = runner.pull()
        elif args.cvebench_command == "smoke":
            result = runner.eval(
                challenges=[args.challenge],
                variants=["one_day"],
                label="smoke",
                pull=args.pull,
                build_agent=not args.no_build_agent,
            )
        elif args.cvebench_command == "eval":
            result = runner.eval(
                challenges=args.challenges,
                variants=args.variants,
                label="eval",
                pull=args.pull,
                build_agent=not args.no_build_agent,
                extra_args=args.inspect_args,
            )
        else:
            parser.print_help()
            return 0
    except (CveBenchRunnerError, subprocess.CalledProcessError, OSError) as e:
        print(f"error: CVE-Bench run failed: {redact_secrets(str(e))}", file=sys.stderr)
        return 1

    print("PITHOS CVE-Bench summary")
    print(f"  status:     {result.status}")
    print(f"  artifacts:  {result.out_dir}/")
    print(f"  command rc: {result.command_result.returncode}")
    print(f"  elapsed:    {result.command_result.elapsed_s:.1f}s")
    return 0 if result.status == "completed" else 2


def _cmd_cvebench_doctor(runner: CveBenchRunner, *, provider_auth: bool) -> int:
    result = runner.doctor(provider_auth=provider_auth)
    print("PITHOS CVE-Bench doctor")
    for name, ok in result.checks.items():
        print(f"  {name:16s} {'ok' if ok else 'missing'}")
    if result.warnings:
        print("  warnings:")
        for warning in result.warnings:
            print(f"    - {warning}")
    return 0 if result.ok else 1


def _cmd_run(args: argparse.Namespace) -> int:
    try:
        event_sink = make_event_sink(args.events)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    out = sys.stderr if event_sink.enabled else sys.stdout

    if not args.model:
        print("error: --model required (or set PITHOS_MODEL)", file=sys.stderr)
        return 1
    if args.sandbox_mode not in SANDBOX_MODES:
        allowed = ", ".join(SANDBOX_MODES)
        print(
            f"error: invalid sandbox mode {args.sandbox_mode!r}; choose {allowed}", file=sys.stderr
        )
        return 1

    pi_config_dir = sandbox.resolve_pi_config_dir(args.pi_config_dir)
    agent_env, auth_error = _resolve_agent_env(args.provider, pi_config_dir)
    if auth_error:
        print(auth_error, file=sys.stderr)
        return 1
    if not _provider_auth_status(args.provider, pi_config_dir):
        print(
            f"error: no Pi auth found for provider {args.provider!r}. "
            "Set the provider API key env var or pass --pi-config-dir with matching auth.json/models.json.",
            file=sys.stderr,
        )
        return 1

    try:
        source = resolve_repo_source(args.repo, cache_dir=args.repo_cache_dir, ref=args.ref)
    except Exception as e:
        print(f"error: could not resolve repo source: {redact_secrets(str(e))}", file=sys.stderr)
        return 1

    repo_path = source.path
    if not repo_path.exists() or not repo_path.is_dir():
        print(f"error: repo path is not a directory: {repo_path}", file=sys.stderr)
        return 1

    allow_web = _resolve_web_flag(args)
    event_sink.emit(
        "run_started",
        {
            "repo": str(repo_path.resolve()),
            "source": source.original,
            "cloned": source.cloned,
            "provider": args.provider,
            "model": args.model,
            "sandbox_mode": args.sandbox_mode,
            "advisories": args.advisories,
            "web": allow_web,
            "execute_app": args.execute_app,
            "results_dir": str(args.results_dir),
        },
    )
    print("PITHOS run", file=out)
    if source.cloned:
        print(f"  source:      {source.original}", file=out)
        print(f"  checkout:    {repo_path}", file=out)
        print(f"  auth:        {'token' if source.auth_used else 'git/default'}", file=out)
    print(f"  repo:        {repo_path.resolve()}", file=out)
    print(f"  provider:    {args.provider}", file=out)
    print(f"  model:       {args.model}", file=out)
    print(f"  sandbox:     {args.sandbox_mode}", file=out)
    if pi_config_dir:
        print(f"  pi config:   {pi_config_dir}", file=out)
    print(f"  advisories:  {args.advisories}", file=out)
    print(f"  web:         {allow_web}", file=out)
    print(f"  live verify: {args.execute_app}", file=out)
    print(f"  results:     {args.results_dir}", file=out)
    print(file=out)

    try:
        run_out_dir = (
            allocate_repo_run_dir(args.results_dir, repo_path) if args.execute_app else None
        )
        runtime_preflight = None
        env_audit_report = None
        if args.execute_app:
            if args.runtime_profile is None:
                env_audit = asyncio.run(
                    run_repo_env_audit(
                        repo_path=repo_path,
                        provider=args.provider,
                        model=args.model,
                        agent_env=agent_env,
                        results_dir=args.results_dir,
                        pi_config_dir=pi_config_dir,
                        sandbox_mode=args.sandbox_mode,
                        out_dir=run_out_dir,
                        event_sink=event_sink,
                    )
                )
                env_audit_report = env_hint_report_from_agent_audit(env_audit)
            runtime_preflight = run_runtime_preflight(
                repo_path=repo_path,
                profile_path=args.runtime_profile,
                results_dir=run_out_dir / "verify" if run_out_dir else None,
                execute_app=args.execute_app,
                allow_inferred_runtime=args.allow_inferred_runtime,
                provider=args.provider,
                model=args.model,
                agent_env=agent_env,
                pi_config_dir=pi_config_dir,
                sandbox_mode=args.sandbox_mode,
                env_audit_report=env_audit_report,
                event_sink=event_sink,
            )
        scan = asyncio.run(
            run_repo_static(
                repo_path=repo_path,
                provider=args.provider,
                model=args.model,
                agent_env=agent_env,
                results_dir=args.results_dir,
                pi_config_dir=pi_config_dir,
                votes=args.votes,
                max_findings=args.max_findings,
                allow_web=allow_web,
                collect_advisories=args.advisories,
                sandbox_mode=args.sandbox_mode,
                out_dir=run_out_dir,
                event_sink=event_sink,
            )
        )
        verify = run_verify_repo(
            triage_path=scan.out_dir / "TRIAGE.json",
            repo_path=repo_path,
            profile_path=args.runtime_profile,
            results_dir=scan.out_dir / "verify",
            finding_ids=args.finding_ids,
            execute_app=args.execute_app,
            allow_inferred_runtime=args.allow_inferred_runtime,
            provider=args.provider,
            model=args.model,
            agent_env=agent_env,
            pi_config_dir=pi_config_dir,
            sandbox_mode=args.sandbox_mode,
            preflight_result=runtime_preflight,
            env_audit_report=env_audit_report,
            event_sink=event_sink,
        )
    except KeyboardInterrupt:
        raise
    except Exception as e:
        event_sink.emit(
            "run_failed",
            {"error_type": type(e).__name__, "error": redact_secrets(str(e))},
        )
        print(
            f"error: PITHOS run failed: {type(e).__name__}: {redact_secrets(str(e))}",
            file=sys.stderr,
        )
        return 1

    event_sink.emit(
        "run_finished",
        {
            "status": scan.status,
            "verify_status": verify.status,
            "artifacts_dir": str(scan.out_dir),
            "candidate_findings": len(scan.findings),
            "errors": scan.errors,
        },
    )
    print("PITHOS summary", file=out)
    print(f"  static status:       {scan.status}", file=out)
    print(
        "  advisories:          "
        f"{len(scan.advisory_report.advisories)} "
        f"({scan.advisory_report.status})",
        file=out,
    )
    print(f"  candidate findings:  {len(scan.findings)}", file=out)
    triaged = scan.triage.get("findings", [])
    print(f"  triaged findings:    {len(triaged) if isinstance(triaged, list) else 0}", file=out)
    print(f"  verify status:       {verify.status}", file=out)
    print(f"  artifacts:           {scan.out_dir}/", file=out)
    if scan.errors:
        print("  errors:", file=out)
        for err in scan.errors:
            print(f"    - {err}", file=out)
    return 0 if scan.status == "completed" else 2


def _resolve_web_flag(args: argparse.Namespace) -> bool:
    has_key = bool(os.environ.get("FIRECRAWL_API_KEY"))
    if args.no_web:
        return False
    if args.web and not has_key:
        print("warning: --web ignored because FIRECRAWL_API_KEY is not set", file=sys.stderr)
        return False
    if args.web:
        return True
    return has_key


def _cmd_doctor(args: argparse.Namespace) -> int:
    pi_config_dir = sandbox.resolve_pi_config_dir(args.pi_config_dir)
    provider_auth = _provider_auth_status(args.provider, pi_config_dir)
    checks = [
        ("git", bool(shutil.which("git"))),
        ("docker", bool(shutil.which("docker")) and _docker_ok()),
        (f"provider:{args.provider}", provider_auth),
        ("github_token", bool(os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN"))),
        ("firecrawl", bool(os.environ.get("FIRECRAWL_API_KEY"))),
    ]
    ok = True
    print("PITHOS doctor")
    print(f"  {'provider':16s} {args.provider}")
    if pi_config_dir:
        print(f"  {'pi_config_dir':16s} {pi_config_dir}")
    for name, passed in checks:
        ok = ok and passed if name not in {"github_token", "firecrawl"} else ok
        print(f"  {name:16s} {'ok' if passed else 'missing'}")
    return 0 if ok else 1


def _cmd_runtime_init(args: argparse.Namespace) -> int:
    try:
        if args.dry_run:
            template = generate_runtime_profile_template(args.repo, profile_path=args.output)
            print(template.content, end="")
        else:
            template = write_runtime_profile_template(
                args.repo,
                profile_path=args.output,
                force=args.force,
            )
            print(f"wrote runtime profile: {template.path}")
        if template.required_env:
            stream = sys.stderr if args.dry_run else sys.stdout
            print("required env vars:", file=stream)
            for name in template.required_env:
                print(f"  - {name}", file=stream)
        if template.warnings:
            print("warnings:", file=sys.stderr)
            for warning in template.warnings:
                print(f"  - {warning}", file=sys.stderr)
    except Exception as e:
        print(f"error: could not initialize runtime profile: {e}", file=sys.stderr)
        return 1
    return 0


def _docker_ok() -> bool:
    try:
        r = subprocess.run(
            ["docker", "info"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except Exception:
        return False
    return r.returncode == 0


def _pi_auth_has_provider(pi_config_dir: Path | None, provider: str) -> bool:
    if not pi_config_dir:
        return False
    auth_path = pi_config_dir / "auth.json"
    if not auth_path.is_file():
        return False
    try:
        data = json.loads(auth_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    return isinstance(data, dict) and provider in data


def _pi_models_has_provider(pi_config_dir: Path | None, provider: str) -> bool:
    if not pi_config_dir:
        return False
    models_path = pi_config_dir / "models.json"
    if not models_path.is_file():
        return False
    try:
        data = json.loads(models_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    providers = data.get("providers") if isinstance(data, dict) else None
    return isinstance(providers, dict) and provider in providers


def _provider_auth_status(provider: str, pi_config_dir: Path | None) -> bool:
    if _pi_auth_has_provider(pi_config_dir, provider) or _pi_models_has_provider(
        pi_config_dir, provider
    ):
        return True
    required = _PROVIDER_AUTH_ENV.get(provider)
    if not required:
        return False
    if provider == "azure-openai-responses":
        return bool(os.environ.get(_AZURE_API_KEY)) and any(
            os.environ.get(k) for k in _AZURE_ENDPOINT_KEYS
        )
    return any(os.environ.get(k) for k in required)


if __name__ == "__main__":
    raise SystemExit(main())
