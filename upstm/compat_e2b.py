"""Drop-in E2B-compatible Sandbox shim wrapping UpstmClient / PlatformClient."""

from __future__ import annotations

import json
import math
import re
import shlex
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .client import (
    PlatformClient,
    PlatformError,
    UpstmClient,
    _extract_sandbox_id,
    _format_sandbox_preview_host,
    _normalize_exec_result,
    parse_sandbox_id,
)

_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


@dataclass(frozen=True)
class CommandResult:
    exit_code: int
    stdout: str
    stderr: str
    error: str | None = None


def _build_command(
    cmd: str | list[str],
    *,
    cwd: str | None = None,
    envs: dict[str, str] | None = None,
) -> list[str]:
    if isinstance(cmd, list) and not cwd and not envs:
        return cmd
    parts: list[str] = []
    if envs:
        for k, v in envs.items():
            if not _ENV_KEY_RE.match(k):
                raise ValueError(f"invalid environment variable name: {k!r}")
            parts.append(f"export {k}={shlex.quote(v)}")
    if cwd:
        parts.append(f"cd {shlex.quote(cwd)}")
    if isinstance(cmd, list):
        parts.append(" ".join(shlex.quote(arg) for arg in cmd))
    else:
        parts.append(cmd)
    return ["/bin/sh", "-lc", " && ".join(parts)]


class E2BCommands:
    def __init__(self, client: PlatformClient, sandbox_id: str) -> None:
        self._client = client
        self._sandbox_id = sandbox_id

    def run(
        self,
        cmd: str | list[str],
        *,
        timeout: float | None = None,
        timeout_ms: int | None = None,
        cwd: str | None = None,
        envs: dict[str, str] | None = None,
        on_stdout: Callable[[str], Any] | None = None,
        on_stderr: Callable[[str], Any] | None = None,
    ) -> CommandResult:
        resolved_timeout_ms = (
            timeout_ms
            if timeout_ms is not None
            else (int(math.ceil(timeout * 1000)) if timeout is not None else 10_000)
        )
        command = _build_command(cmd, cwd=cwd, envs=envs)
        if on_stdout is not None or on_stderr is not None:
            frames = self._client.exec_sandbox_stream(
                self._sandbox_id, command, timeout_ms=resolved_timeout_ms
            )
            stdout_parts: list[str] = []
            stderr_parts: list[str] = []
            exit_code: int | None = None
            for frame in frames:
                typ = frame.get("type")
                data = frame.get("data")
                if typ == "stdout" and isinstance(data, str):
                    stdout_parts.append(data)
                    if on_stdout is not None:
                        on_stdout(data)
                elif typ == "stderr" and isinstance(data, str):
                    stderr_parts.append(data)
                    if on_stderr is not None:
                        on_stderr(data)
                elif typ == "error":
                    code = frame.get("code")
                    msg = frame.get("message") or frame.get("error") or data
                    raise PlatformError(
                        status=500,
                        code=code if isinstance(code, str) and code else "exec_stream_error",
                        message=msg if isinstance(msg, str) and msg else "exec stream error",
                        retryable=False,
                        body=json.dumps(frame),
                    )
                elif typ == "exit" and isinstance(frame.get("exit_code"), int) and not isinstance(frame.get("exit_code"), bool):
                    exit_code = frame["exit_code"]
            if exit_code is None:
                raise PlatformError(
                    status=502,
                    code="exec_stream_incomplete",
                    message="exec stream ended without an exit frame",
                    retryable=False,
                )
            stdout = "".join(stdout_parts)
            stderr = "".join(stderr_parts)
            err = (stderr or f"exit code {exit_code}") if exit_code != 0 else None
            return CommandResult(
                exit_code=exit_code, stdout=stdout, stderr=stderr, error=err
            )

        raw = self._client.exec_sandbox(
            self._sandbox_id, command, timeout_ms=resolved_timeout_ms
        )
        norm = _normalize_exec_result(raw)
        exit_code = int(norm["exit_code"])
        stdout = str(norm["stdout"])
        stderr = str(norm["stderr"])
        err = (stderr or f"exit code {exit_code}") if exit_code != 0 else None
        return CommandResult(
            exit_code=exit_code, stdout=stdout, stderr=stderr, error=err
        )


def _normalize_e2b_workspace_path(path: str) -> str:
    if "\x00" in path:
        raise PlatformError(
            status=400,
            code="invalid_path",
            message=(
                f"invalid sandbox file path {path!r}: path contains NUL byte; "
                "pass a workspace-relative path (e.g. 'notes.txt') or '/workspace/...'"
            ),
            retryable=False,
        )
    if not path:
        raise PlatformError(
            status=400,
            code="invalid_path",
            message=(
                "invalid sandbox file path '': path must not be empty; "
                "pass a workspace-relative path (e.g. 'notes.txt') or '/workspace/...'"
            ),
            retryable=False,
        )
    if path in {"/workspace", "/workspace/"}:
        return "."
    if path.startswith("/workspace/"):
        rel = path[len("/workspace/") :]
        if not rel or rel.startswith("/") or any(part == ".." for part in rel.split("/")):
            raise PlatformError(
                status=400,
                code="invalid_path",
                message=(
                    f"invalid sandbox file path {path!r}: upstm sandbox file APIs are scoped "
                    "to /workspace and forbid path traversal ('..'); pass a clean "
                    "workspace-relative path (e.g. 'notes.txt') or '/workspace/...'"
                ),
                retryable=False,
            )
        return rel
    if path.startswith("/"):
        raise PlatformError(
            status=400,
            code="invalid_path",
            message=(
                f"absolute path {path!r} is outside /workspace: upstm sandbox file APIs only "
                "operate inside /workspace; pass a workspace-relative path (e.g. 'notes.txt') "
                "or '/workspace/...', or use commands.run(...) to access paths outside /workspace"
            ),
            retryable=False,
        )
    if any(part == ".." for part in path.split("/")):
        raise PlatformError(
            status=400,
            code="invalid_path",
            message=(
                f"invalid sandbox file path {path!r}: path traversal ('..') is forbidden; "
                "pass a clean workspace-relative path inside /workspace"
            ),
            retryable=False,
        )
    return path


class E2BFiles:
    def __init__(self, client: PlatformClient, sandbox_id: str) -> None:
        self._client = client
        self._sandbox_id = sandbox_id

    def read(self, path: str, *, format: str = "text") -> str | bytes:
        data = self._client.read_file(
            self._sandbox_id, _normalize_e2b_workspace_path(path)
        )
        if format == "bytes":
            return data
        return data.decode("utf-8")

    def write(
        self,
        path: str,
        data: str | bytes,
        *,
        mode: str | None = None,
        create_dirs: bool = True,
    ) -> dict[str, Any]:
        return self._client.write_file(
            self._sandbox_id,
            _normalize_e2b_workspace_path(path),
            data,
            mode=mode,
            create_dirs=create_dirs,
        )

    def list(self, path: str = ".") -> dict[str, Any]:
        return self._client.list_files(
            self._sandbox_id, _normalize_e2b_workspace_path(path)
        )

    def exists(self, path: str) -> bool:
        try:
            self._client.stat_file(
                self._sandbox_id, _normalize_e2b_workspace_path(path)
            )
            return True
        except PlatformError as err:
            if err.status == 404:
                return False
            raise

    def remove(self, path: str) -> dict[str, Any]:
        return self._client.delete_file(
            self._sandbox_id, _normalize_e2b_workspace_path(path)
        )


class E2BSandbox:
    """Drop-in E2B-compatible Sandbox backed by Upstm microVMs."""

    def __init__(
        self,
        sandbox_id: str,
        client: PlatformClient,
        *,
        metadata: Any = None,
    ) -> None:
        parse_sandbox_id(sandbox_id)
        self.sandbox_id = sandbox_id
        self.client = client
        self.commands = E2BCommands(client, sandbox_id)
        self.files = E2BFiles(client, sandbox_id)
        self.metadata = metadata

    @property
    def id(self) -> str:
        return self.sandbox_id

    @classmethod
    def create(
        cls,
        template: str | None = None,
        *,
        timeout: int | None = None,
        api_key: str | None = None,
        api_url: str | None = None,
        org_id: str | None = None,
        region: str | None = None,
        client: PlatformClient | None = None,
        vcpu_count: int | None = None,
        mem_size_mib: int | None = None,
        data_disk_mib: int | None = None,
        unrestricted_egress: bool | None = None,
        egress_allowlist: list[str] | tuple[str, ...] | None = None,
        public_preview: bool | None = None,
        idempotency_key: str | None = None,
    ) -> E2BSandbox:
        if template is not None and template != "base":
            raise PlatformError(
                status=400,
                code="template_unsupported",
                message=f'E2BSandbox.create only supports the "base" template (received {template!r})',
                retryable=False,
            )
        resolved_client = client or UpstmClient.from_env(
            api_key=api_key,
            api_url=api_url,
            org_id=org_id,
            region=region,
        )
        created = resolved_client.create_sandbox(
            region=region,
            vcpu_count=vcpu_count,
            mem_size_mib=mem_size_mib,
            data_disk_mib=data_disk_mib,
            unrestricted_egress=unrestricted_egress,
            egress_allowlist=egress_allowlist,
            public_preview=public_preview,
            idle_timeout_secs=timeout,
            idempotency_key=idempotency_key,
        )
        sid = _extract_sandbox_id(created)
        return cls(sid, resolved_client, metadata=created)

    @classmethod
    def connect(
        cls,
        sandbox_id: str,
        *,
        api_key: str | None = None,
        api_url: str | None = None,
        org_id: str | None = None,
        region: str | None = None,
        client: PlatformClient | None = None,
    ) -> E2BSandbox:
        resolved_client = client or UpstmClient.from_env(
            api_key=api_key,
            api_url=api_url,
            org_id=org_id,
            region=region,
        )
        detail = resolved_client.get_sandbox(sandbox_id)
        return cls(sandbox_id, resolved_client, metadata=detail)

    def pause(
        self, generation_id: str | None = None, reason: str | None = None
    ) -> dict[str, Any]:
        return self.client.pause_sandbox(
            self.sandbox_id, generation_id=generation_id, reason=reason
        )

    def resume(self) -> dict[str, Any]:
        return self.client.resume_sandbox(self.sandbox_id)

    def fork(
        self,
        *,
        child_sandbox_id: str | None = None,
        generation_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> E2BSandbox:
        forked = self.client.fork_sandbox(
            self.sandbox_id,
            child_sandbox_id=child_sandbox_id,
            generation_id=generation_id,
            idempotency_key=idempotency_key,
        )
        child_id = _extract_sandbox_id(forked)
        return E2BSandbox(child_id, self.client, metadata=forked)

    def kill(self) -> dict[str, Any]:
        return self.client.stop_sandbox(self.sandbox_id)

    def get_host(self, port: int = 3000) -> str:
        return _format_sandbox_preview_host(
            self.client.base_url, self.sandbox_id, port
        )

    def __enter__(self) -> E2BSandbox:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.kill()


Sandbox = E2BSandbox

__all__ = [
    "CommandResult",
    "E2BCommands",
    "E2BFiles",
    "E2BSandbox",
    "Sandbox",
]
