"""Host-side, authorization-gated RIFTAVYR configuration wizard (stdlib only)."""
from __future__ import annotations

import argparse
import contextlib
import getpass
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

PROVIDERS = ("openai", "anthropic", "openrouter", "gemini", "groq", "custom")
EXCLUDED = ("/logout", "/signout", "/admin/delete")


def _target(value: str) -> tuple[str, str, int | None]:
    try:
        parsed = urlsplit(value)
        host, port = parsed.hostname, parsed.port
    except ValueError as exc:
        raise ValueError("Target must be a valid http(s) URL with a hostname") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not host or parsed.username or parsed.password:
        raise ValueError("Target must be a credential-free http(s) URL with a hostname")
    if any(ord(char) < 32 or char.isspace() for char in value) or parsed.fragment:
        raise ValueError("Target URL cannot contain control characters or a fragment")
    host = host.lower().rstrip(".")
    if not host or not re.fullmatch(r"[a-z0-9:.%-]+", host):
        raise ValueError("Target hostname is invalid")
    return host, parsed.scheme.lower(), port


def _ask(prompt: str, default: str = "") -> str:
    answer = input(f"{prompt}{f' [{default}]' if default else ''}: ").strip()
    return answer or default


def _scope_yaml(host: str, subdomains: bool, explicit_port: int | None) -> str:
    ports = sorted({80, 443, *([explicit_port] if explicit_port else [])})
    lines = [
        "allowed_domains:", f"  - {json.dumps(host)}", "include_subdomains: " + ("true" if subdomains else "false"),
        "allowed_schemes:", '  - "http"', '  - "https"', "allowed_ports:",
        *(f"  - {port}" for port in ports), "excluded_paths:",
        *(f"  - {json.dumps(path)}" for path in EXCLUDED), "allow_private_ips: false", "",
    ]
    return "\n".join(lines)


def _backup_existing(path: Path) -> Path | None:
    """Preserve user configuration before any wizard write."""
    if not path.exists():
        return None
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")  # noqa: UP017 - host Python may be 3.10
    backup = path.with_name(f"{path.name}.bak.{stamp}")
    suffix = 1
    while backup.exists():
        backup = path.with_name(f"{path.name}.bak.{stamp}.{suffix}")
        suffix += 1
    shutil.copy2(path, backup)
    return backup


def _atomic_write(path: Path, content: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    try:
        temporary.write_text(content, encoding="utf-8")
        temporary.chmod(mode)
        os.replace(temporary, path)
    finally:
        with contextlib.suppress(FileNotFoundError):
            temporary.unlink()


def _configure_api_login(root: Path, allowed_host: str, include_subdomains: bool) -> bool:
    answer = _ask("Configure API login credentials for authenticated testing? [y/N]", "N")
    if answer.lower() != "y":
        return False
    login_url = _ask("API login URL")
    username = _ask("Login username")
    password = getpass.getpass("Login password (hidden): ")
    if not login_url or not username or not password:
        print("Incomplete login details; authenticated profile was not created.", file=sys.stderr)
        return False
    parsed = urlsplit(login_url)
    login_host = (parsed.hostname or "").lower().rstrip(".")
    host_allowed = login_host == allowed_host or (
        include_subdomains and login_host.endswith("." + allowed_host)
    )
    if parsed.scheme not in {"http", "https"} or not login_host or not host_allowed:
        print("Login URL must use HTTP(S) and remain inside the authorized target scope.", file=sys.stderr)
        return False
    env_path = root / ".env"
    existing = env_path.read_text(encoding="utf-8") if env_path.is_file() else ""
    additions = []
    for key, value in (("RIFTAVYR_USER_A_EMAIL", username), ("RIFTAVYR_USER_A_PASSWORD", password)):
        if re.search(rf"(?m)^{key}=", existing):
            existing = re.sub(rf"(?m)^{key}=.*$", f"{key}={json.dumps(value)}", existing)
        else:
            additions.append(f"{key}={json.dumps(value)}")
    _atomic_write(env_path, existing.rstrip() + ("\n" if existing.strip() else "") +
                  ("\n".join(additions) + "\n" if additions else ""), 0o600)
    profile = (
        "verify_logout_invalidation: false\n"
        "identities:\n"
        "  user_a:\n"
        "    role: standard_user\n"
        "    auth_method: api_login\n"
        f"    login_url: {json.dumps(login_url)}\n"
        "    credentials:\n"
        '      username: "${RIFTAVYR_USER_A_EMAIL}"\n'
        '      password: "${RIFTAVYR_USER_A_PASSWORD}"\n'
        "    token_json_path: access_token\n"
        "    refresh_token_json_path: refresh_token\n"
        "    header_name: Authorization\n"
        "    header_prefix: Bearer\n"
    )
    _atomic_write(root / "config" / "auth_profiles.yaml", profile, 0o600)
    return True


def initialize(args: argparse.Namespace, root: Path, *, docker_setup: bool = True) -> int:
    target = args.target if args.target is not None else _ask("Target URL")
    try:
        host, _scheme, _port = _target(target)
    except ValueError as exc:
        print(f"riftavyr init: {exc}", file=sys.stderr)
        return 2
    if args.yes:
        print(f"Authorization confirmed with --yes for {host}.")
    else:
        answer = _ask("Do you own this system or have written permission to test it? [y/N]", "N")
        if answer.lower() != "y":
            print("Authorization not confirmed; no files were written.", file=sys.stderr)
            return 2
    subdomains = args.subdomains
    if subdomains is None:
        subdomains = "yes" if _ask("Include subdomains? [y/N]", "N").lower() == "y" else "no"
    mode = args.mode or _ask("Default scan mode (quick, standard, deep)", "standard")
    if mode not in {"quick", "standard", "deep"}:
        print("riftavyr init: mode must be quick, standard, or deep", file=sys.stderr)
        return 2
    provider = args.provider
    fully_specified = args.target is not None and args.yes and args.subdomains is not None and args.mode is not None
    if (provider is None and not (args.non_interactive or fully_specified)
            and _ask("Configure optional AI investigation? [y/N]", "N").lower() == "y"):
        provider = _ask(f"Provider ({', '.join(PROVIDERS)})", "openai").lower()
    if provider and provider not in PROVIDERS:
        print(f"riftavyr init: provider must be one of {', '.join(PROVIDERS)}", file=sys.stderr)
        return 2

    try:
        (root / "config").mkdir(parents=True, exist_ok=True)
        # Never silently overwrite operator-owned configuration.
        for existing in (root / "riftavyr.yaml", root / "config" / "scope.yaml"):
            backup = _backup_existing(existing)
            if backup:
                print(f"Preserved existing configuration: {backup}")
        _atomic_write(
            root / "config" / "scope.yaml",
            _scope_yaml(host, subdomains == "yes", _target(target)[2]),
            0o600,
        )
        lines = ["scan:", f"  mode: {json.dumps(mode)}", "scope:", "  auto: false"]
        if provider:
            lines += ["ai:", "  enabled: auto", f"  provider: {json.dumps(provider)}",
                      '  model: "gpt-4o-mini"', '  api_key: "${RIFTAVYR_LLM_API_KEY}"']
        config = root / "riftavyr.yaml"
        _atomic_write(config, "\n".join(lines) + "\n", 0o600)
        example, env_file = root / ".env.example", root / ".env"
        if not env_file.exists():
            if example.is_file():
                shutil.copyfile(example, env_file)
            else:  # pip installs have no template
                env_file.touch(mode=0o600)
            env_file.chmod(0o600)
        if not (args.non_interactive or fully_specified) and not getattr(args, 'skip_login', False):
            _configure_api_login(root, host, subdomains == 'yes')
    except OSError as exc:
        print(f"riftavyr init: unable to write configuration: {exc}", file=sys.stderr)
        return 1

    if docker_setup and (root / "docker-compose.yml").is_file():
        try:
            # Build the agent sandbox image up front so `--agents on` never
            # silently falls back to an image that was never built. This step
            # used to exist only in deploy/riftavyr_init.py; it is now part of
            # the one canonical init path so every entry point gets it.
            subprocess.run(
                ["docker", "compose", "--profile", "sandbox-build", "build", "agent-sandbox-image"],
                cwd=root, check=True,
            )
            subprocess.run(["sh", "-ec", ". ./scripts/docker-common.sh; docker_start"], cwd=root, check=True)
            subprocess.run(["docker", "compose", "restart", "egress-proxy"], cwd=root, check=True)
            container = subprocess.run(["docker", "compose", "ps", "-q", "egress-proxy"],
                                       cwd=root, check=True, text=True, capture_output=True).stdout.strip()
            if not container:
                raise RuntimeError("egress-proxy container is not running")
            for _ in range(30):
                health = subprocess.run(["docker", "inspect", "-f", "{{.State.Health.Status}}", container],
                                        check=False, text=True, capture_output=True).stdout.strip()
                if health == "healthy":
                    break
                if health == "unhealthy":
                    raise RuntimeError("egress-proxy became unhealthy")
                time.sleep(2)
            else:
                raise RuntimeError("timed out waiting for egress-proxy health")
            subprocess.run(["docker", "compose", "exec", "-T", "security-analyzer",
                            "riftavyr", "doctor", "--profile", "full-scanner"], cwd=root, check=False)
        except (OSError, subprocess.CalledProcessError, RuntimeError) as exc:
            print(f"Configuration was written, but Docker setup needs attention: {exc}", file=sys.stderr)
    print(f"Scope configured for {host}; subdomains={'yes' if subdomains == 'yes' else 'no'}.")
    print(f"Next command: riftavyr -u {target}")
    return 0


def main(argv: list[str] | None = None, *, docker_setup: bool = True) -> int:
    parser = argparse.ArgumentParser(prog="riftavyr init", description=__doc__)
    parser.add_argument("--target")
    parser.add_argument("--yes", action="store_true", help="Confirm authorization for this target")
    parser.add_argument("--subdomains", choices=("yes", "no"))
    parser.add_argument("--mode", choices=("quick", "standard", "deep"))
    parser.add_argument("--provider", choices=PROVIDERS)
    parser.add_argument("--non-interactive", action="store_true")
    parser.add_argument("--skip-login", action="store_true", help="Skip the optional authenticated-testing prompt")
    args = parser.parse_args(argv)
    if args.non_interactive and (args.target is None or not args.yes or args.subdomains is None or not args.mode):
        parser.error("--non-interactive requires --target, --yes, --subdomains and --mode")
    return initialize(args, Path.cwd(), docker_setup=docker_setup)


if __name__ == "__main__":
    raise SystemExit(main())
