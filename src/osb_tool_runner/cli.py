"""Command line interface: osb-runner check | run | python | policy | serve-mcp."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .backends import LocalUnsafeBackend, OpenSandboxBackend
from .policy import Policy
from .runner import ToolRunner


def _backend(args, policy: Policy):
    if args.backend == "local-unsafe":
        print("WARNING: local-unsafe backend runs commands on THIS machine with no isolation. "
              "Use it only for development.", file=sys.stderr)
        return LocalUnsafeBackend(policy)
    return OpenSandboxBackend(policy, domain=args.domain, api_key=args.api_key, protocol=args.protocol)


def _print(result, as_json: bool) -> int:
    print(json.dumps(result.to_dict(), indent=2) if as_json else result.summary())
    if not result.allowed:
        return 3
    return 0 if result.ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="osb-runner",
                                     description="Run AI agent tool calls inside OpenSandbox, behind a policy.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--policy", type=Path, help="policy JSON file (default: built-in defaults)")
    parser.add_argument("--audit", type=Path, help="append a JSONL audit record per tool call")
    parser.add_argument("--backend", choices=["opensandbox", "local-unsafe"], default="opensandbox")
    parser.add_argument("--domain", help="OpenSandbox server domain (default: OPEN_SANDBOX_DOMAIN)")
    parser.add_argument("--api-key", help="OpenSandbox API key (default: OPEN_SANDBOX_API_KEY)")
    parser.add_argument("--protocol", default="http", choices=["http", "https"])
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_check = sub.add_parser("check", help="check a command against the policy without running it")
    p_check.add_argument("command")
    p_run = sub.add_parser("run", help="run a shell command in the sandbox")
    p_run.add_argument("command")
    p_run.add_argument("--json", action="store_true")
    p_py = sub.add_parser("python", help="run a Python file in the sandbox")
    p_py.add_argument("file", type=Path)
    p_py.add_argument("--json", action="store_true")
    p_pol = sub.add_parser("policy", help="show or validate a policy")
    p_pol.add_argument("action", choices=["show", "validate"])
    sub.add_parser("serve-mcp", help="serve run_command / run_python as MCP tools over stdio")
    args = parser.parse_args(argv)

    try:
        policy = Policy.load(args.policy)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.cmd == "policy":
        if args.action == "validate":
            print(f"policy OK: {args.policy or 'built-in defaults'}")
        else:
            print(json.dumps(policy.to_dict(), indent=2))
        return 0
    if args.cmd == "check":
        decision = policy.check_command(args.command)
        print("ALLOWED" if decision.allowed else "BLOCKED:\n- " + "\n- ".join(decision.reasons))
        return 0 if decision.allowed else 3

    runner = ToolRunner(policy, _backend(args, policy), audit_path=args.audit)
    if args.cmd == "serve-mcp":
        from .mcp_server import serve
        serve(runner)
        return 0
    with runner:
        if args.cmd == "run":
            return _print(runner.run_command(args.command), args.json)
        if not args.file.is_file():
            print(f"error: file not found: {args.file}", file=sys.stderr)
            return 2
        return _print(runner.run_python(args.file.read_text(encoding="utf-8")), args.json)


if __name__ == "__main__":
    sys.exit(main())
