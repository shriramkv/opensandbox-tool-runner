"""MCP server exposing the sandbox runner as tools, so goose (or any MCP client) runs code safely.

Tools:
  run_command(command)  run a shell command inside the sandbox
  run_python(code)      run a Python snippet inside the sandbox
  sandbox_policy()      show the active policy so the agent knows its limits
"""
from __future__ import annotations

import json

from .runner import ToolRunner

INSTRUCTIONS = (
    "Use these tools to run shell commands and Python code. Everything runs inside an isolated "
    "OpenSandbox container with a restricted network and an allow-listed set of commands, never on "
    "the user's machine. If a call is BLOCKED, read the reason and change the approach; do not try "
    "to bypass the policy. Call sandbox_policy first if you are unsure what is allowed."
)


def _server_class():
    try:  # mcp >= 2
        from mcp.server.mcpserver import MCPServer
        return MCPServer
    except ImportError:
        try:  # mcp 1.x
            from mcp.server.fastmcp import FastMCP
            return FastMCP
        except ImportError as exc:
            raise RuntimeError("the MCP SDK is not installed: pip install 'opensandbox-tool-runner[mcp]'") from exc


def build_server(runner: ToolRunner):
    server = _server_class()(name="opensandbox-tool-runner", instructions=INSTRUCTIONS)

    @server.tool(description="Run a shell command inside the OpenSandbox container and return "
                             "exit code, stdout and stderr. Commands are checked against the policy first.")
    def run_command(command: str, timeout_seconds: int = 0) -> str:
        return runner.run_command(command, timeout_seconds or None).summary()

    @server.tool(description="Run a Python 3 snippet inside the OpenSandbox container and return "
                             "exit code, stdout and stderr.")
    def run_python(code: str, timeout_seconds: int = 0) -> str:
        return runner.run_python(code, timeout_seconds or None).summary()

    @server.tool(description="Show the active sandbox policy: image, allowed commands, network "
                             "egress allow list, timeouts and output limits.")
    def sandbox_policy() -> str:
        return json.dumps(runner.policy.to_dict(), indent=2)

    return server


def serve(runner: ToolRunner) -> None:
    server = build_server(runner)
    try:
        server.run("stdio")
    finally:
        runner.close()
