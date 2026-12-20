"""Sandbox, template, volume, webhook, preview, and OTLP client APIs."""

from __future__ import annotations

import base64
import json
import urllib.error
import urllib.request
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any, Literal

from ._swarms import SwarmHandle
from ._transport import (
    PlatformError,
    _build_query_path,
    _consume_exec_frames,
    _extract_sandbox_id,
    _find_header_value,
    _format_sandbox_preview_host,
    _generate_request_id,
    _generate_traceparent,
    _iter_cursor_pages,
    _iter_sse_events,
    _normalize_exec_result,
    _optional_org_id,
    _PlatformClientBase,
    _quote_seg,
    parse_sandbox_id,
)

if TYPE_CHECKING:
    from .client import PlatformClient


class _SandboxClientMixin(_PlatformClientBase):

    def list_sandboxes(
        self,
        region: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        cell_id: str | None = None,
        state: str | None = None,
        project_id: str | None = None,
    ) -> dict[str, Any]:
        path = _build_query_path(
            "/v1/sandboxes",
            {
                "region": region,
                "limit": limit,
                "cursor": cursor,
                "cell_id": cell_id,
                "state": state,
                "project_id": project_id,
            },
        )
        return self._request_json("GET", path, region=region)

    def iter_sandboxes(
        self,
        region: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        cell_id: str | None = None,
        state: str | None = None,
        project_id: str | None = None,
    ) -> Iterator[dict[str, Any]]:
        return _iter_cursor_pages(
            lambda cur: self.list_sandboxes(
                region=region,
                limit=limit,
                cursor=cur,
                cell_id=cell_id,
                state=state,
                project_id=project_id,
            ),
            "sandboxes",
            cursor=cursor,
        )

    def get_sandbox(self, sandbox_id: str) -> dict[str, Any]:
        parsed = parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        return self._request_json("GET", f"/v1/sandboxes/{sb}", region=parsed.region)

    def exec_sandbox_stream(
        self,
        sandbox_id: str,
        command: list[str],
        timeout_ms: int = 10_000,
        *,
        wait_for_ports: list[int] | tuple[int, ...] | None = None,
        wait_ports_timeout_ms: int | None = None,
    ) -> list[dict[str, Any]]:
        parsed = parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        payload: dict[str, Any] = {"command": command, "timeout_ms": timeout_ms}
        if wait_for_ports is not None:
            payload["wait_for_ports"] = list(wait_for_ports)
        if wait_ports_timeout_ms is not None:
            payload["wait_ports_timeout_ms"] = wait_ports_timeout_ms
        data = json.dumps(payload).encode("utf-8")
        raw = self._request_raw(
            "POST",
            f"/v1/sandboxes/{sb}/exec/stream",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/x-ndjson",
            },
            data=data,
            region=parsed.region,
            timeout_s=self._exec_http_timeout_s(timeout_ms, wait_ports_timeout_ms),
        )
        return _consume_exec_frames(raw)

    def wait_for_ports(
        self,
        sandbox_id: str,
        ports: list[int] | tuple[int, ...],
        timeout_ms: int = 15_000,
    ) -> dict[str, Any]:
        parsed = parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        return self._request_json(
            "POST",
            f"/v1/sandboxes/{sb}/ports/wait",
            region=parsed.region,
            body={"ports": list(ports), "timeout_ms": timeout_ms},
            timeout_s=self._exec_http_timeout_s(timeout_ms),
        )

    def checkpoint_sandbox(
        self,
        sandbox_id: str,
        generation_id: str | None = None,
    ) -> dict[str, Any]:
        parsed = parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        body: dict[str, Any] = {}
        if generation_id is not None:
            body["generation_id"] = generation_id
        return self._request_json(
            "POST",
            f"/v1/sandboxes/{sb}/checkpoint",
            region=parsed.region,
            body=body,
        )

    def restore_sandbox(
        self,
        generation_id: str,
        region: str | None = None,
        sandbox_id: str | None = None,
        idempotency_key: str | None = None,
        target_cell_id: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"generation_id": generation_id}
        if region or self.region:
            body["region"] = region or self.region
        if sandbox_id is not None:
            parse_sandbox_id(sandbox_id)
            body["sandbox_id"] = sandbox_id
        if idempotency_key is not None:
            body["idempotency_key"] = idempotency_key
        if target_cell_id is not None:
            body["target_cell_id"] = target_cell_id
        return self._request_json(
            "POST",
            "/v1/sandboxes/restore",
            region=region,
            body=body,
            idempotency_key=idempotency_key,
        )

    def create_volume(
        self,
        volume_id: str,
        size_gib: int,
        region: str | None = None,
        cell_id: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"volume_id": volume_id, "size_gib": size_gib}
        if region or self.region:
            body["region"] = region or self.region
        if cell_id is not None:
            body["cell_id"] = cell_id
        return self._request_json("POST", "/v1/volumes", region=region, body=body)

    def branch_volume(
        self,
        parent_volume_id: str,
        from_snapshot: str,
        child_volume_id: str,
        region: str | None = None,
        cell_id: str | None = None,
    ) -> dict[str, Any]:
        pvid = _quote_seg(parent_volume_id)
        body: dict[str, Any] = {
            "from_snapshot": from_snapshot,
            "child_volume_id": child_volume_id,
        }
        if region or self.region:
            body["region"] = region or self.region
        if cell_id is not None:
            body["cell_id"] = cell_id
        return self._request_json(
            "POST", f"/v1/volumes/{pvid}/branch", region=region, body=body
        )

    def attach_volume(
        self, volume_id: str, sandbox_id: str, read_only: bool = False
    ) -> dict[str, Any]:
        parsed = parse_sandbox_id(sandbox_id)
        vid = _quote_seg(volume_id)
        return self._request_json(
            "POST",
            f"/v1/volumes/{vid}/attach",
            region=parsed.region,
            body={"sandbox_id": sandbox_id, "read_only": read_only},
        )

    def detach_volume(self, volume_id: str, sandbox_id: str) -> dict[str, Any]:
        parsed = parse_sandbox_id(sandbox_id)
        vid = _quote_seg(volume_id)
        return self._request_json(
            "POST",
            f"/v1/volumes/{vid}/detach",
            region=parsed.region,
            body={"sandbox_id": sandbox_id},
        )

    def snapshot_volume(
        self,
        volume_id: str,
        snapshot_id: str,
        region: str | None = None,
        cell_id: str | None = None,
    ) -> dict[str, Any]:
        vid = _quote_seg(volume_id)
        body: dict[str, Any] = {"snapshot_id": snapshot_id}
        if region or self.region:
            body["region"] = region or self.region
        if cell_id is not None:
            body["cell_id"] = cell_id
        return self._request_json(
            "POST", f"/v1/volumes/{vid}/snapshot", region=region, body=body
        )

    def list_checkpoints(
        self,
        sandbox_id: str,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        parsed = parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        target = _build_query_path(
            f"/v1/sandboxes/{sb}/checkpoints", {"limit": limit, "cursor": cursor}
        )
        return self._request_json("GET", target, region=parsed.region)

    def read_checkpoint_file(
        self, sandbox_id: str, generation_id: str, path: str
    ) -> bytes:
        parsed = parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        gen = _quote_seg(generation_id)
        target = _build_query_path(
            f"/v1/sandboxes/{sb}/checkpoints/{gen}/files", {"path": path}
        )
        return self._request_raw("GET", target, region=parsed.region)

    def list_checkpoint_files(
        self, sandbox_id: str, generation_id: str, path: str = "."
    ) -> dict[str, Any]:
        parsed = parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        gen = _quote_seg(generation_id)
        target = _build_query_path(
            f"/v1/sandboxes/{sb}/checkpoints/{gen}/files",
            {"path": path, "list": "1"},
        )
        return self._request_json("GET", target, region=parsed.region)

    def stat_checkpoint_file(
        self, sandbox_id: str, generation_id: str, path: str
    ) -> dict[str, Any]:
        parsed = parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        gen = _quote_seg(generation_id)
        target = _build_query_path(
            f"/v1/sandboxes/{sb}/checkpoints/{gen}/files",
            {"path": path, "stat": "1"},
        )
        return self._request_json("GET", target, region=parsed.region)

    def pty_ws_url(
        self,
        sandbox_id: str,
        cols: int = 80,
        rows: int = 24,
        session_id: str | None = None,
        attach: bool = False,
        cmd: list[str] | str | None = None,
        org_id: str | None = None,
    ) -> str:
        parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        if self.base_url.startswith("https://"):
            ws_base = "wss://" + self.base_url[len("https://") :]
        elif self.base_url.startswith("http://"):
            ws_base = "ws://" + self.base_url[len("http://") :]
        else:
            ws_base = self.base_url
        params: dict[str, Any] = {
            "org": _optional_org_id(org_id, self.org_id),
            "pty": "1",
            "cols": str(cols),
            "rows": str(rows),
        }
        if session_id is not None:
            params["session_id"] = session_id
        if attach:
            params["attach"] = "1"
        if cmd is not None:
            params["cmd"] = json.dumps(cmd) if isinstance(cmd, list) else cmd
        return f"{ws_base}{_build_query_path(f'/v1/sandboxes/{sb}/tty', params)}"

    def pty_ws_protocols(self, token: str | None = None) -> list[str]:
        tok = token if token is not None else self._resolve_bearer()
        if not tok:
            raise ValueError("bearer_token is required for pty_ws_protocols")
        b64url = base64.urlsafe_b64encode(tok.encode("utf-8")).decode("ascii").rstrip("=")
        return [f"base64.bearer.{b64url}", "upstm.tty.v1"]

    def pause_sandbox(
        self,
        sandbox_id: str,
        generation_id: str | None = None,
        reason: str | None = None,
    ) -> dict[str, Any]:
        parsed = parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        body: dict[str, Any] = {}
        if generation_id is not None:
            body["generation_id"] = generation_id
        if reason is not None:
            body["reason"] = reason
        return self._request_json(
            "POST", f"/v1/sandboxes/{sb}/pause", region=parsed.region, body=body
        )

    def resume_sandbox(self, sandbox_id: str) -> dict[str, Any]:
        parsed = parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        return self._request_json(
            "POST", f"/v1/sandboxes/{sb}/resume", region=parsed.region, body={}
        )

    def git_cache(
        self,
        sandbox_id: str,
        repo_url: str,
        ref_name: str | None = None,
    ) -> dict[str, Any]:
        parsed = parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        body: dict[str, Any] = {"repo_url": repo_url}
        if ref_name is not None:
            body["ref_name"] = ref_name
        return self._request_json(
            "POST", f"/v1/sandboxes/{sb}/git-cache", region=parsed.region, body=body
        )

    def list_templates(
        self,
        org_id: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        visibility: str | None = None,
        name: str | None = None,
    ) -> dict[str, Any]:
        path = _build_query_path(
            "/v1/templates",
            {
                "org_id": _optional_org_id(org_id, self.org_id),
                "limit": limit,
                "cursor": cursor,
                "visibility": visibility,
                "name": name,
            },
        )
        return self._request_json("GET", path)

    def iter_templates(
        self,
        org_id: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        visibility: str | None = None,
        name: str | None = None,
    ) -> Iterator[dict[str, Any]]:
        return _iter_cursor_pages(
            lambda cur: self.list_templates(
                org_id=org_id,
                limit=limit,
                cursor=cur,
                visibility=visibility,
                name=name,
            ),
            "templates",
            cursor=cursor,
        )

    def create_template(
        self,
        name: str,
        template_id: str | None = None,
        description: str | None = None,
        default_generation_id: str | None = None,
        visibility: str | None = None,
        org_id: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"name": name}
        oid = _optional_org_id(org_id, self.org_id)
        if oid is not None:
            body["org_id"] = oid
        if template_id is not None:
            body["template_id"] = template_id
        if description is not None:
            body["description"] = description
        if default_generation_id is not None:
            body["default_generation_id"] = default_generation_id
        if visibility is not None:
            body["visibility"] = visibility
        return self._request_json("POST", "/v1/templates", body=body)

    def get_template(self, template_id: str) -> dict[str, Any]:
        tid = _quote_seg(template_id)
        return self._request_json("GET", f"/v1/templates/{tid}")

    def delete_template(self, template_id: str) -> dict[str, Any]:
        tid = _quote_seg(template_id)
        return self._request_json("DELETE", f"/v1/templates/{tid}")

    def list_template_builds(
        self,
        template_id: str,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        tid = _quote_seg(template_id)
        path = _build_query_path(
            f"/v1/templates/{tid}/builds",
            {"limit": limit, "cursor": cursor},
        )
        return self._request_json("GET", path)

    def iter_template_builds(
        self,
        template_id: str,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> Iterator[dict[str, Any]]:
        return _iter_cursor_pages(
            lambda cur: self.list_template_builds(
                template_id, limit=limit, cursor=cur
            ),
            "builds",
            cursor=cursor,
        )

    def get_template_build(self, template_id: str, build_id: str) -> dict[str, Any]:
        tid = _quote_seg(template_id)
        bid = _quote_seg(build_id)
        return self._request_json("GET", f"/v1/templates/{tid}/builds/{bid}")

    def get_build_logs(self, build_id: str) -> dict[str, Any]:
        bid = _quote_seg(build_id)
        return self._request_json("GET", f"/v1/builds/{bid}/logs")

    def stream_events(
        self,
        subject: str | None = None,
        after_seq: int | None = None,
        max_events: int | None = None,
        timeout_s: float | None = None,
    ) -> Iterator[dict[str, Any]]:
        path = _build_query_path(
            "/v1/events/stream",
            {
                "subject": subject,
                "after_seq": after_seq,
                "max_events": max_events,
            },
        )
        resp = self._open(
            "GET",
            path,
            extra_headers={"Accept": "text/event-stream"},
            timeout_s=timeout_s,
        )
        return _iter_sse_events(resp)

    def iter_registry_credentials(
        self,
        org_id: str | None = None,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> Iterator[dict[str, Any]]:
        return _iter_cursor_pages(
            lambda cur: self.list_registry_credentials(
                org_id=org_id, limit=limit, cursor=cur
            ),
            "credentials",
            cursor=cursor,
        )

    def revoke_preview_tickets(
        self,
        sandbox_id: str,
        port: int | None = None,
    ) -> dict[str, Any]:
        parsed = parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        qs = f"?port={port}" if port is not None else ""
        return self._request_json(
            "DELETE", f"/v1/sandboxes/{sb}/preview/tickets{qs}", region=parsed.region
        )

    def list_previews(
        self,
        sandbox_id: str,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        parsed = parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        path = _build_query_path(
            f"/v1/sandboxes/{sb}/previews", {"limit": limit, "cursor": cursor}
        )
        return self._request_json("GET", path, region=parsed.region)

    def iter_previews(
        self,
        sandbox_id: str,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> Iterator[dict[str, Any]]:
        return _iter_cursor_pages(
            lambda cur: self.list_previews(sandbox_id, limit=limit, cursor=cur),
            "previews",
            cursor=cursor,
        )

    def iter_preview_domains(
        self,
        org_id: str | None = None,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> Iterator[dict[str, Any]]:
        return _iter_cursor_pages(
            lambda cur: self.list_preview_domains(
                org_id=org_id, limit=limit, cursor=cur
            ),
            "domains",
            cursor=cursor,
        )

    def create_preview_domain(
        self,
        hostname: str,
        sandbox_id: str,
        port: int = 3000,
        org_id: str | None = None,
    ) -> dict[str, Any]:
        parse_sandbox_id(sandbox_id)
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json(
            "POST",
            f"/v1/orgs/{oid}/preview-domains",
            body={"hostname": hostname, "sandbox_id": sandbox_id, "port": port},
        )

    def delete_preview_domain(
        self,
        hostname: str,
        org_id: str | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        host = _quote_seg(hostname)
        return self._request_json("DELETE", f"/v1/orgs/{oid}/preview-domains/{host}")

    def configure_egress(
        self,
        sandbox_id: str,
        allow_hosts: list[str] | None = None,
        allow_ports: list[Literal[80, 443]] | None = None,
        max_connections: int | None = None,
        rules: list[dict[str, Any]] | None = None,
        unrestricted_egress: bool = False,
    ) -> dict[str, Any]:
        """Omit allow_ports for 80 and 443 on allowed hosts. [] denies all tenant ports.

        Credential rules also require port 80 or 443, even with unrestricted_egress.
        """
        parsed = parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        body: dict[str, Any] = {"unrestricted_egress": unrestricted_egress}
        if allow_hosts is not None:
            body["allow_hosts"] = allow_hosts
        if allow_ports is not None:
            body["allow_ports"] = allow_ports
        if max_connections is not None:
            body["max_connections"] = max_connections
        if rules is not None:
            body["rules"] = rules
        return self._request_json(
            "POST", f"/v1/sandboxes/{sb}/egress", region=parsed.region, body=body
        )

    def rotate_egress_secrets(
        self,
        sandbox_id: str,
        rules: list[dict[str, Any]],
    ) -> dict[str, Any]:
        parsed = parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        return self._request_json(
            "POST",
            f"/v1/sandboxes/{sb}/egress/rotate",
            region=parsed.region,
            body={"rules": rules},
        )

    def iter_webhooks(
        self,
        org_id: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        enabled: bool | None = None,
        event: str | None = None,
    ) -> Iterator[dict[str, Any]]:
        return _iter_cursor_pages(
            lambda cur: self.list_webhooks(
                org_id=org_id,
                limit=limit,
                cursor=cur,
                enabled=enabled,
                event=event,
            ),
            "webhooks",
            cursor=cursor,
        )

    def create_webhook(
        self,
        endpoint: str,
        secret: str | None = None,
        secret_ref: str | None = None,
        events: list[str] | None = None,
        enabled: bool | None = None,
        sink_id: str | None = None,
        org_id: str | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        body: dict[str, Any] = {"endpoint": endpoint}
        if secret is not None:
            body["secret"] = secret
        if secret_ref is not None:
            body["secret_ref"] = secret_ref
        if events is not None:
            body["events"] = events
        if enabled is not None:
            body["enabled"] = enabled
        if sink_id is not None:
            body["sink_id"] = sink_id
        return self._request_json("POST", f"/v1/orgs/{oid}/webhooks", body=body)

    def delete_webhook(self, webhook_id: str, org_id: str | None = None) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        wid = _quote_seg(webhook_id)
        return self._request_json("DELETE", f"/v1/orgs/{oid}/webhooks/{wid}")

    def test_webhook(
        self,
        webhook_id: str,
        org_id: str | None = None,
        event_type: str | None = None,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        wid = _quote_seg(webhook_id)
        body: dict[str, Any] = {}
        if event_type is not None:
            body["event_type"] = event_type
        if payload is not None:
            body["payload"] = payload
        return self._request_json("POST", f"/v1/orgs/{oid}/webhooks/{wid}/test", body=body)

    def list_webhook_deliveries(
        self,
        webhook_id: str,
        org_id: str | None = None,
        status: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        wid = _quote_seg(webhook_id)
        path = _build_query_path(
            f"/v1/orgs/{oid}/webhooks/{wid}/deliveries",
            {
                "status": status,
                "limit": limit,
                "cursor": cursor,
            },
        )
        return self._request_json("GET", path)

    def iter_webhook_deliveries(
        self,
        webhook_id: str,
        org_id: str | None = None,
        status: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> Iterator[dict[str, Any]]:
        return _iter_cursor_pages(
            lambda cur: self.list_webhook_deliveries(
                webhook_id,
                org_id=org_id,
                status=status,
                limit=limit,
                cursor=cur,
            ),
            ("deliveries", "items"),
            cursor=cursor,
        )

    def redeliver_webhook(
        self,
        webhook_id: str,
        delivery_id: str | int,
        org_id: str | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        wid = _quote_seg(webhook_id)
        did = _quote_seg(str(delivery_id))
        return self._request_json(
            "POST",
            f"/v1/orgs/{oid}/webhooks/{wid}/deliveries/{did}/redeliver",
            body={},
        )

    def get_openrouter_credential(self, org_id: str | None = None) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json("GET", f"/v1/orgs/{oid}/credentials/openrouter")

    def set_openrouter_credential(self, api_key: str, org_id: str | None = None) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json("PUT", f"/v1/orgs/{oid}/credentials/openrouter", body={"api_key": api_key})

    def delete_openrouter_credential(self, org_id: str | None = None) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json("DELETE", f"/v1/orgs/{oid}/credentials/openrouter")

    def verify_otlp_sink(
        self,
        org_id: str | None = None,
        *,
        probe: bool = False,
        endpoint_url: str | None = None,
        headers: dict[str, str] | None = None,
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        try:
            sink = self.get_otlp_sink(org_id)
        except PlatformError as err:
            if err.status == 404:
                return {
                    "ok": False,
                    "configured": False,
                    "enabled": False,
                    "error": err.message,
                }
            raise
        base_url = (endpoint_url or sink.get("endpoint_url") or "").rstrip("/")
        target_url = (
            base_url if base_url.endswith("/v1/traces") else f"{base_url}/v1/traces"
        )
        enabled = bool(sink.get("enabled"))
        probe_status: int | None = None
        probe_ok: bool | None = None
        probe_error: str | None = None
        if probe:
            req_headers = {
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": self._user_agent(),
            }
            if headers:
                req_headers.update(headers)
            if _find_header_value(req_headers, "x-request-id") is None:
                req_headers["X-Request-Id"] = _generate_request_id()
            if _find_header_value(req_headers, "traceparent") is None:
                req_headers["traceparent"] = self.traceparent or _generate_traceparent()
            req = urllib.request.Request(
                target_url,
                data=b'{"resourceSpans":[]}',
                headers=req_headers,
                method="POST",
            )
            t_out = self.timeout_s if timeout_s is None else timeout_s
            try:
                with urllib.request.urlopen(req, timeout=t_out) as resp:
                    probe_status = int(resp.status)
                    probe_ok = 200 <= probe_status < 300
            except urllib.error.HTTPError as err:
                probe_status = int(err.code)
                probe_ok = False
                probe_error = f"OTLP endpoint probe returned HTTP {err.code}"
            except Exception as err:  # noqa: BLE001
                probe_ok = False
                probe_error = str(err)
        ok = enabled and (bool(probe_ok) if probe else True)
        result: dict[str, Any] = {
            "ok": ok,
            "configured": True,
            "enabled": enabled,
            "endpoint_url": sink.get("endpoint_url"),
            "header_names": sink.get("header_names", []),
            "sink": sink,
        }
        if probe_status is not None:
            result["probe_status"] = probe_status
        if probe_ok is not None:
            result["probe_ok"] = probe_ok
        if probe_error is not None:
            result["error"] = probe_error
        return result

    def iter_volumes(
        self,
        region: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        cell_id: str | None = None,
        attached: bool | None = None,
    ) -> Iterator[dict[str, Any]]:
        return _iter_cursor_pages(
            lambda cur: self.list_volumes(
                region=region,
                limit=limit,
                cursor=cur,
                cell_id=cell_id,
                attached=attached,
            ),
            "volumes",
            cursor=cursor,
        )

    def get_volume(self, volume_id: str, region: str | None = None) -> dict[str, Any]:
        vid = _quote_seg(volume_id)
        reg = region or self.region
        path = _build_query_path(f"/v1/volumes/{vid}", {"region": reg})
        return self._request_json("GET", path, region=region)

    def delete_volume(self, volume_id: str, region: str | None = None) -> dict[str, Any]:
        vid = _quote_seg(volume_id)
        reg = region or self.region
        path = _build_query_path(f"/v1/volumes/{vid}", {"region": reg})
        return self._request_json("DELETE", path, region=region)


class Sandbox:
    """Ergonomic high-level wrapper around an Upstm microVM sandbox."""

    def __init__(
        self,
        sandbox_id: str,
        client: PlatformClient,
        *,
        region: str | None = None,
        metadata: Any = None,
    ) -> None:
        parsed = parse_sandbox_id(sandbox_id)
        self.sandbox_id = sandbox_id
        self.client = client
        self.region = region or parsed.region
        self.metadata = metadata

    @classmethod
    def create(
        cls,
        *,
        client: PlatformClient | None = None,
        region: str | None = None,
        fallback_regions: list[str] | tuple[str, ...] | None = None,
        compat_class: str | None = None,
        idempotency_key: str | None = None,
        sandbox_id: str | None = None,
        volume_id: str | None = None,
        vcpu_count: int | None = None,
        mem_size_mib: int | None = None,
        data_disk_mib: int | None = None,
        unrestricted_egress: bool | None = None,
        egress_allowlist: list[str] | tuple[str, ...] | None = None,
        public_preview: bool | None = None,
        idle_timeout_secs: int | None = None,
        strict_io_idle: bool | None = None,
        stop_grace_secs: int | None = None,
        agent_context_note: str | None = None,
        lifecycle: dict[str, Any] | None = None,
        platform_identity: dict[str, Any] | bool | None = None,
    ) -> Sandbox:
        if not client:
            from .client import PlatformClient

            resolved_client = PlatformClient.from_env()
        else:
            resolved_client = client
        created = resolved_client.create_sandbox(
            region=region,
            idempotency_key=idempotency_key,
            sandbox_id=sandbox_id,
            volume_id=volume_id,
            vcpu_count=vcpu_count,
            mem_size_mib=mem_size_mib,
            data_disk_mib=data_disk_mib,
            fallback_regions=fallback_regions,
            compat_class=compat_class,
            unrestricted_egress=unrestricted_egress,
            egress_allowlist=egress_allowlist,
            public_preview=public_preview,
            idle_timeout_secs=idle_timeout_secs,
            strict_io_idle=strict_io_idle,
            stop_grace_secs=stop_grace_secs,
            agent_context_note=agent_context_note,
            lifecycle=lifecycle,
            platform_identity=platform_identity,
        )
        sid = _extract_sandbox_id(created)
        return cls(
            sid,
            resolved_client,
            region=region or resolved_client.region,
            metadata=created,
        )

    @classmethod
    def connect(
        cls, sandbox_id: str, *, client: PlatformClient | None = None
    ) -> Sandbox:
        if not client:
            from .client import PlatformClient

            resolved_client = PlatformClient.from_env()
        else:
            resolved_client = client
        detail = resolved_client.get_sandbox(sandbox_id)
        return cls(sandbox_id, resolved_client, metadata=detail)

    def exec(
        self,
        command: str | list[str],
        *,
        timeout_ms: int = 10_000,
        idempotency_key: str | None = None,
        wait_for_ports: list[int] | tuple[int, ...] | None = None,
        wait_ports_timeout_ms: int | None = None,
    ) -> dict[str, Any]:
        cmd = ["/bin/sh", "-lc", command] if isinstance(command, str) else command
        raw = self.client.exec_sandbox(
            self.sandbox_id,
            cmd,
            timeout_ms=timeout_ms,
            idempotency_key=idempotency_key,
            wait_for_ports=wait_for_ports,
            wait_ports_timeout_ms=wait_ports_timeout_ms,
        )
        return _normalize_exec_result(raw)

    def exec_stream(
        self,
        command: str | list[str],
        *,
        timeout_ms: int = 10_000,
        wait_for_ports: list[int] | tuple[int, ...] | None = None,
        wait_ports_timeout_ms: int | None = None,
    ) -> list[dict[str, Any]]:
        cmd = ["/bin/sh", "-lc", command] if isinstance(command, str) else command
        return self.client.exec_sandbox_stream(
            self.sandbox_id,
            cmd,
            timeout_ms=timeout_ms,
            wait_for_ports=wait_for_ports,
            wait_ports_timeout_ms=wait_ports_timeout_ms,
        )

    def wait_for_ports(
        self,
        ports: list[int] | tuple[int, ...],
        *,
        timeout_ms: int = 15_000,
    ) -> dict[str, Any]:
        return self.client.wait_for_ports(
            self.sandbox_id, ports, timeout_ms=timeout_ms
        )

    def read_file(self, path: str) -> bytes:
        return self.client.read_file(self.sandbox_id, path)

    def read_text(self, path: str, encoding: str = "utf-8") -> str:
        return self.read_file(path).decode(encoding)

    def write_file(
        self,
        path: str,
        data: bytes | str,
        *,
        mode: str | None = None,
        create_dirs: bool = True,
    ) -> dict[str, Any]:
        return self.client.write_file(
            self.sandbox_id, path, data, mode=mode, create_dirs=create_dirs
        )

    def list_files(self, path: str = ".") -> dict[str, Any]:
        return self.client.list_files(self.sandbox_id, path)

    def stat_file(self, path: str) -> dict[str, Any]:
        return self.client.stat_file(self.sandbox_id, path)

    def list_checkpoints(
        self, *, limit: int | None = None, cursor: str | None = None
    ) -> dict[str, Any]:
        return self.client.list_checkpoints(self.sandbox_id, limit=limit, cursor=cursor)

    def read_checkpoint_file(self, generation_id: str, path: str) -> bytes:
        return self.client.read_checkpoint_file(self.sandbox_id, generation_id, path)

    def read_checkpoint_text(
        self, generation_id: str, path: str, encoding: str = "utf-8"
    ) -> str:
        return self.read_checkpoint_file(generation_id, path).decode(encoding)

    def list_checkpoint_files(
        self, generation_id: str, path: str = "."
    ) -> dict[str, Any]:
        return self.client.list_checkpoint_files(self.sandbox_id, generation_id, path)

    def stat_checkpoint_file(
        self, generation_id: str, path: str
    ) -> dict[str, Any]:
        return self.client.stat_checkpoint_file(self.sandbox_id, generation_id, path)

    def delete_file(self, path: str) -> dict[str, Any]:
        return self.client.delete_file(self.sandbox_id, path)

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
        count: int | None = None,
        child_sandbox_ids: list[str] | tuple[str, ...] | None = None,
        metadata: list[dict[str, Any]] | tuple[dict[str, Any], ...] | None = None,
        platform_identity: dict[str, Any] | bool | None = None,
    ) -> Sandbox | dict[str, Any]:
        resp = self.client.fork_sandbox(
            self.sandbox_id,
            child_sandbox_id=child_sandbox_id,
            generation_id=generation_id,
            idempotency_key=idempotency_key,
            count=count,
            child_sandbox_ids=child_sandbox_ids,
            metadata=metadata,
            platform_identity=platform_identity,
        )
        if count is not None or child_sandbox_ids is not None:
            forks = []
            for item in resp.get("forks", []):
                cid = _extract_sandbox_id(item)
                forks.append({**item, "sandbox": Sandbox(cid, self.client, metadata=item)})
            return {**resp, "forks": forks}
        child_id = _extract_sandbox_id(resp)
        return Sandbox(child_id, self.client, metadata=resp)

    def swarm(
        self,
        *,
        title: str | None = None,
        project_id: str | None = None,
        max_concurrency: int | None = None,
        max_spend_micros: int | None = None,
        max_wall_secs: int | None = None,
        idempotency_key: str | None = None,
    ) -> SwarmHandle:
        resolved_title = (title or "").strip() or f"swarm-{self.sandbox_id[-8:]}"
        snap = self.client.create_swarm(
            resolved_title,
            parent_sandbox_id=self.sandbox_id,
            project_id=project_id,
            max_concurrency=max_concurrency,
            max_spend_micros=max_spend_micros,
            max_wall_secs=max_wall_secs,
            idempotency_key=idempotency_key,
        )
        return SwarmHandle(snap["swarm_id"], self.client, snap)

    def checkpoint(self, generation_id: str | None = None) -> dict[str, Any]:
        return self.client.checkpoint_sandbox(
            self.sandbox_id, generation_id=generation_id
        )

    def stop(self) -> dict[str, Any]:
        return self.client.stop_sandbox(self.sandbox_id)

    def kill(self) -> dict[str, Any]:
        return self.stop()

    def metrics(self, serial_bytes: int | None = None) -> dict[str, Any]:
        return self.client.get_sandbox_metrics(
            self.sandbox_id, serial_bytes=serial_bytes
        )

    def serial(self, max_bytes: int | None = None) -> dict[str, Any]:
        return self.client.read_serial(self.sandbox_id, max_bytes=max_bytes)

    def preview(
        self,
        port: int,
        *,
        target_addr: str | None = None,
        public: bool = False,
    ) -> dict[str, Any]:
        return self.client.register_preview(
            self.sandbox_id, port, target_addr=target_addr, public=public
        )

    def mint_preview_ticket(
        self,
        port: int | None = None,
        *,
        ttl_secs: int | None = None,
        read_only: bool | None = None,
        embed: bool | None = None,
    ) -> dict[str, Any]:
        return self.client.mint_preview_ticket(
            self.sandbox_id,
            port=port,
            ttl_secs=ttl_secs,
            read_only=read_only,
            embed=embed,
        )

    def revoke_preview_tickets(self, port: int | None = None) -> dict[str, Any]:
        return self.client.revoke_preview_tickets(self.sandbox_id, port=port)

    def list_previews(
        self, *, limit: int | None = None, cursor: str | None = None
    ) -> dict[str, Any]:
        return self.client.list_previews(
            self.sandbox_id, limit=limit, cursor=cursor
        )

    def iter_previews(
        self, *, limit: int | None = None, cursor: str | None = None
    ) -> Iterator[dict[str, Any]]:
        return self.client.iter_previews(
            self.sandbox_id, limit=limit, cursor=cursor
        )

    def get_host(self, port: int = 3000) -> str:
        return _format_sandbox_preview_host(
            self.client.base_url, self.sandbox_id, port
        )

    def __enter__(self) -> Sandbox:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()
