"""ToolRunner: policy check, sandbox execution, output limits, secret redaction and audit log."""
from __future__ import annotations

import json
import re
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .backends import Backend
from .policy import Policy

SNIPPET_PATH = "/tmp/agent_snippet.py"

SECRET_PATTERNS = [
    (re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"sk-[A-Za-z0-9_\-]{20,}"), "[REDACTED_API_KEY]"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{20,}"), "Bearer [REDACTED]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----"),
     "[REDACTED_PRIVATE_KEY]"),
]


def redact(text: str) -> str:
    for pattern, replacement in SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def truncate(text: str, limit: int) -> tuple[str, bool]:
    data = text.encode("utf-8")
    if len(data) <= limit:
        return text, False
    head = data[: limit // 2].decode("utf-8", "ignore")
    tail = data[-limit // 2:].decode("utf-8", "ignore")
    return f"{head}\n... [{len(data) - limit} bytes truncated] ...\n{tail}", True


@dataclass
class RunResult:
    tool: str
    allowed: bool
    reasons: list[str] = field(default_factory=list)
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    error: str | None = None
    truncated: bool = False
    duration_ms: int = 0
    backend: str = ""

    @property
    def ok(self) -> bool:
        return self.allowed and self.error is None and self.exit_code == 0

    def summary(self) -> str:
        """Compact text an agent can read."""
        if not self.allowed:
            return "BLOCKED by sandbox policy:\n- " + "\n- ".join(self.reasons)
        parts = [f"exit_code: {self.exit_code}"]
        if self.timed_out:
            parts.append("status: timed out")
        if self.error:
            parts.append(f"error: {self.error}")
        if self.stdout:
            parts.append(f"stdout:\n{self.stdout.rstrip()}")
        if self.stderr:
            parts.append(f"stderr:\n{self.stderr.rstrip()}")
        if self.truncated:
            parts.append("(output truncated by policy)")
        return "\n".join(parts)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["ok"] = self.ok
        return data


class ToolRunner:
    def __init__(self, policy: Policy, backend: Backend, audit_path: str | Path | None = None):
        self.policy = policy
        self.backend = backend
        self.audit_path = Path(audit_path) if audit_path else None

    # ---------- public tools ----------
    def run_command(self, command: str, timeout_s: int | None = None) -> RunResult:
        decision = self.policy.check_command(command)
        return self._execute("run_command", command, decision, lambda t: self.backend.run(command, t), timeout_s)

    def run_python(self, code: str, timeout_s: int | None = None) -> RunResult:
        decision = self.policy.check_code(code)

        def go(t: int):
            self.backend.write_file(SNIPPET_PATH, code)
            return self.backend.run(f"python {SNIPPET_PATH}", t)

        return self._execute("run_python", code, decision, go, timeout_s)

    def close(self) -> None:
        self.backend.close()

    def __enter__(self) -> "ToolRunner":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ---------- internals ----------
    def _execute(self, tool, tool_input, decision, call, timeout_s) -> RunResult:
        limit = self.policy.command_timeout_seconds
        timeout = min(timeout_s, limit) if timeout_s else limit
        result = RunResult(tool=tool, allowed=decision.allowed, reasons=list(decision.reasons),
                           backend=self.backend.name)
        if decision.allowed:
            start = time.monotonic()
            try:
                raw = call(timeout)
            except Exception as exc:  # backend failure is reported, never raised into the agent
                result.error = f"backend error: {exc}"
            else:
                half = self.policy.max_output_bytes // 2
                stdout, cut_out = truncate(redact(raw.stdout), half)
                stderr, cut_err = truncate(redact(raw.stderr), half)
                result.exit_code, result.stdout, result.stderr = raw.exit_code, stdout, stderr
                result.timed_out, result.error = raw.timed_out, redact(raw.error) if raw.error else None
                result.truncated = cut_out or cut_err
            result.duration_ms = int((time.monotonic() - start) * 1000)
        self._audit(result, tool_input)
        return result

    def _audit(self, result: RunResult, tool_input: str) -> None:
        if not self.audit_path:
            return
        record = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tool": result.tool,
            "input": truncate(redact(tool_input), 2000)[0],
            "allowed": result.allowed,
            "reasons": result.reasons,
            "exit_code": result.exit_code,
            "timed_out": result.timed_out,
            "error": result.error,
            "duration_ms": result.duration_ms,
            "backend": result.backend,
        }
        self.audit_path.parent.mkdir(parents=True, exist_ok=True)
        with self.audit_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record) + "\n")
