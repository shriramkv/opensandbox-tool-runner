"""Execution backends.

* ``OpenSandboxBackend`` runs commands inside an OpenSandbox container. This is the real one.
* ``LocalUnsafeBackend`` runs commands as local subprocesses. It is NOT isolated and exists only
  for development and demos without an OpenSandbox server. It must be chosen explicitly.
"""
from __future__ import annotations

import os
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import timedelta
from typing import Protocol

from .policy import Policy


@dataclass
class ExecResult:
    exit_code: int | None
    stdout: str
    stderr: str
    timed_out: bool = False
    error: str | None = None


class Backend(Protocol):
    name: str

    def run(self, command: str, timeout_s: int) -> ExecResult: ...
    def write_file(self, path: str, content: str) -> None: ...
    def close(self) -> None: ...


class OpenSandboxBackend:
    """Runs tool calls in one OpenSandbox sandbox, created lazily and reused for the session.

    Connection settings come from arguments or the SDK's environment variables
    ``OPEN_SANDBOX_DOMAIN`` and ``OPEN_SANDBOX_API_KEY``.
    """

    name = "opensandbox"

    def __init__(self, policy: Policy, domain: str | None = None, api_key: str | None = None,
                 protocol: str = "http"):
        self.policy = policy
        self._domain, self._api_key, self._protocol = domain, api_key, protocol
        self._sandbox = None

    def _ensure(self):
        if self._sandbox is not None:
            return self._sandbox
        try:
            from opensandbox import SandboxSync
            from opensandbox.config import ConnectionConfigSync
            from opensandbox.models.sandboxes import NetworkPolicy, NetworkRule
        except ImportError as exc:  # pragma: no cover - depends on optional extra
            raise RuntimeError(
                "the OpenSandbox SDK is not installed: pip install 'opensandbox-tool-runner[sandbox]'"
            ) from exc

        config = ConnectionConfigSync(domain=self._domain, api_key=self._api_key, protocol=self._protocol)
        network = NetworkPolicy(
            defaultAction=self.policy.network_default,
            egress=[NetworkRule(action="allow", target=host) for host in self.policy.network_allow],
        )
        self._sandbox = SandboxSync.create(
            self.policy.image,
            connection_config=config,
            timeout=timedelta(seconds=self.policy.sandbox_ttl_seconds),
            env=self.policy.env or None,
            resource=self.policy.resources or None,
            network_policy=network,
            metadata={"created-by": "opensandbox-tool-runner"},
        )
        return self._sandbox

    def run(self, command: str, timeout_s: int) -> ExecResult:
        from opensandbox.models.execd import RunCommandOpts

        sandbox = self._ensure()
        try:
            execution = sandbox.commands.run(command, opts=RunCommandOpts(timeout=timedelta(seconds=timeout_s)))
        except Exception as exc:  # SDK raises SandboxException subclasses
            message = str(exc)
            return ExecResult(None, "", "", timed_out="timeout" in message.lower(), error=message)
        stdout = "".join(_line(m.text) for m in execution.logs.stdout)
        stderr = "".join(_line(m.text) for m in execution.logs.stderr)
        exit_code = execution.exit_code
        error = None
        if execution.error is not None:
            error = f"{execution.error.name}: {execution.error.value}"
            if exit_code is None:
                exit_code = execution.error.exit_code
        if exit_code is None and error is None:
            exit_code = 0
        return ExecResult(exit_code, stdout, stderr, error=error)

    def write_file(self, path: str, content: str) -> None:
        from opensandbox.models.filesystem import WriteEntry

        self._ensure().files.write_files([WriteEntry(path=path, data=content, mode=644)])

    def close(self) -> None:
        if self._sandbox is not None:
            try:
                self._sandbox.destroy()  # terminates the remote sandbox and closes local resources
            finally:
                self._sandbox = None


class LocalUnsafeBackend:
    """Local subprocess backend for development. NOT a sandbox: no isolation at all."""

    name = "local-unsafe"

    def __init__(self, policy: Policy):
        self.policy = policy
        self._dir = tempfile.TemporaryDirectory(prefix="osb-runner-")

    def _path(self, path: str) -> str:
        # Map sandbox paths like /tmp/agent_snippet.py into the scratch directory.
        return os.path.join(self._dir.name, path.lstrip("/").replace("/", "_"))

    def run(self, command: str, timeout_s: int) -> ExecResult:
        command = command.replace("/tmp/agent_snippet.py", self._path("/tmp/agent_snippet.py"))
        env = {**os.environ, **self.policy.env}
        try:
            proc = subprocess.run(command, shell=True, cwd=self._dir.name, env=env,
                                  capture_output=True, text=True, timeout=timeout_s)
        except subprocess.TimeoutExpired as exc:
            return ExecResult(None, _text(exc.stdout), _text(exc.stderr), timed_out=True,
                              error=f"timed out after {timeout_s}s")
        return ExecResult(proc.returncode, proc.stdout, proc.stderr)

    def write_file(self, path: str, content: str) -> None:
        with open(self._path(path), "w", encoding="utf-8") as handle:
            handle.write(content)

    def close(self) -> None:
        self._dir.cleanup()


def _line(text: str) -> str:
    return text if text.endswith("\n") else text + "\n"


def _text(value) -> str:
    if value is None:
        return ""
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else value
