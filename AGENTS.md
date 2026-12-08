# AGENTS.md

Guidance for AI coding agents working in this repository.

## Layout

- `src/osb_tool_runner/policy.py`: policy model and checks. Pure Python, no I/O besides loading the file.
- `src/osb_tool_runner/backends.py`: `OpenSandboxBackend` (real isolation) and `LocalUnsafeBackend` (development only).
- `src/osb_tool_runner/runner.py`: policy check, execution, redaction, truncation, audit log.
- `src/osb_tool_runner/mcp_server.py`: MCP tools for goose and other clients.
- `policies/`: example policies. `tests/`: unit tests that need no OpenSandbox server.

## Rules

- A blocked call must never reach a backend. Keep the policy check before any backend call.
- Built-in deny patterns in `policy.py` apply even when the allow list is `["*"]`. Do not weaken them.
- Redact secrets before output reaches the agent and before anything is written to the audit log.
- `LocalUnsafeBackend` must stay opt-in and must keep printing its warning.
- Keep the core package dependency-free; SDKs stay behind the `sandbox` and `mcp` extras.

## Before you finish

```bash
pip install -e ".[all]"
python -m unittest discover -s tests
```
