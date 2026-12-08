"""Execution policy: what an agent may run, and with which sandbox limits.

A policy is a JSON file. Every tool call is checked against it *before* anything reaches
the sandbox, so a blocked call never costs a sandbox round trip.
"""
from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Patterns that are blocked whatever the allow list says.
BUILTIN_DENY = [
    (r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", "download piped into a shell"),
    (r"\bbase64\s+(-d|--decode)\b[^|]*\|\s*(ba|z)?sh\b", "decoded payload piped into a shell"),
    (r"\brm\s+-[a-zA-Z]*[rf][a-zA-Z]*\s+(/|~|\$HOME)(\s|$)", "recursive delete of root or home"),
    (r":\(\)\s*\{\s*:\|:&\s*\};:", "fork bomb"),
    (r"\bmkfs(\.\w+)?\b", "filesystem format"),
    (r"\bdd\s+[^|;&]*of=/dev/", "raw write to a device"),
    (r"/dev/tcp/", "raw TCP socket via bash"),
    (r"\b(nc|ncat|netcat)\b[^|;&]*\s-e\s", "netcat reverse shell"),
    (r"\bsudo\b", "privilege escalation"),
    (r"\bchmod\s+-?R?\s*777\s+/(\s|$)", "world-writable root"),
]

SEGMENT_SPLIT = re.compile(r"\|\||&&|\||;|\n")


@dataclass
class Decision:
    allowed: bool
    reasons: list[str] = field(default_factory=list)


@dataclass
class Policy:
    image: str = "python:3.11-slim"
    command_timeout_seconds: int = 30
    sandbox_ttl_seconds: int = 600
    resources: dict[str, str] = field(default_factory=lambda: {"cpu": "1", "memory": "1Gi"})
    network_default: str = "deny"
    network_allow: list[str] = field(default_factory=list)
    allow_commands: list[str] = field(default_factory=list)  # empty or ["*"] means any command
    deny_patterns: list[str] = field(default_factory=list)
    max_output_bytes: int = 20_000
    max_code_bytes: int = 100_000
    env: dict[str, str] = field(default_factory=dict)

    # ---------- loading ----------
    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Policy":
        network = data.get("network", {})
        commands = data.get("commands", {})
        policy = cls(
            image=data.get("image", cls.image),
            command_timeout_seconds=int(data.get("command_timeout_seconds", 30)),
            sandbox_ttl_seconds=int(data.get("sandbox_ttl_seconds", 600)),
            resources={str(k): str(v) for k, v in data.get("resources", {"cpu": "1", "memory": "1Gi"}).items()},
            network_default=network.get("default", "deny"),
            network_allow=list(network.get("allow", [])),
            allow_commands=list(commands.get("allow", [])),
            deny_patterns=list(commands.get("deny_patterns", [])),
            max_output_bytes=int(data.get("max_output_bytes", 20_000)),
            max_code_bytes=int(data.get("max_code_bytes", 100_000)),
            env={str(k): str(v) for k, v in data.get("env", {}).items()},
        )
        problems = policy.problems()
        if problems:
            raise ValueError("invalid policy: " + "; ".join(problems))
        return policy

    @classmethod
    def load(cls, path: str | Path | None) -> "Policy":
        if path is None:
            return cls.from_dict({})
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    def problems(self) -> list[str]:
        found = []
        if self.network_default not in {"allow", "deny"}:
            found.append("network.default must be 'allow' or 'deny'")
        if not 1 <= self.command_timeout_seconds <= 3600:
            found.append("command_timeout_seconds must be between 1 and 3600")
        if self.sandbox_ttl_seconds < self.command_timeout_seconds:
            found.append("sandbox_ttl_seconds must be at least command_timeout_seconds")
        if self.max_output_bytes < 256:
            found.append("max_output_bytes must be at least 256")
        for pattern in self.deny_patterns:
            try:
                re.compile(pattern)
            except re.error as exc:
                found.append(f"bad deny pattern {pattern!r}: {exc}")
        return found

    def to_dict(self) -> dict[str, Any]:
        return {
            "image": self.image,
            "command_timeout_seconds": self.command_timeout_seconds,
            "sandbox_ttl_seconds": self.sandbox_ttl_seconds,
            "resources": self.resources,
            "network": {"default": self.network_default, "allow": self.network_allow},
            "commands": {"allow": self.allow_commands, "deny_patterns": self.deny_patterns},
            "max_output_bytes": self.max_output_bytes,
            "max_code_bytes": self.max_code_bytes,
            "env": {k: "***" for k in self.env},
        }

    # ---------- checks ----------
    def check_command(self, command: str) -> Decision:
        reasons: list[str] = []
        if not command or not command.strip():
            return Decision(False, ["empty command"])
        for pattern, label in BUILTIN_DENY:
            if re.search(pattern, command):
                reasons.append(f"blocked: {label}")
        for pattern in self.deny_patterns:
            if re.search(pattern, command):
                reasons.append(f"blocked by policy pattern {pattern!r}")
        if self.allow_commands and "*" not in self.allow_commands:
            for program in self._programs(command):
                if program not in self.allow_commands:
                    reasons.append(f"'{program}' is not in the allowed command list")
        return Decision(not reasons, reasons)

    def check_code(self, code: str) -> Decision:
        size = len(code.encode("utf-8"))
        if not code.strip():
            return Decision(False, ["empty code"])
        if size > self.max_code_bytes:
            return Decision(False, [f"code is {size} bytes (max {self.max_code_bytes})"])
        return self.check_command("python /tmp/agent_snippet.py")

    @staticmethod
    def _programs(command: str) -> list[str]:
        programs = []
        for segment in SEGMENT_SPLIT.split(command):
            segment = segment.strip().lstrip("(").strip()
            if not segment:
                continue
            try:
                tokens = shlex.split(segment)
            except ValueError:
                tokens = segment.split()
            # skip leading VAR=value assignments
            while tokens and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tokens[0]):
                tokens = tokens[1:]
            if tokens:
                programs.append(Path(tokens[0]).name)
        return programs
