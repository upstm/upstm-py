"""Zero-dependency Python SDK for Upstream HTTP/1.1 REST + Edge HMAC gateway."""

from __future__ import annotations

import importlib.metadata
import json
import os
import time
import uuid
from collections.abc import Callable, Iterator
from typing import Any

from . import _orgs, _runs, _sandboxes, _swarms
from ._orgs import _OrgsClientMixin, _ProjectsNamespace
from ._runs import RuntimeClient, _RunsClientMixin, _RunsNamespace
from ._sandboxes import Sandbox, _SandboxClientMixin
from ._swarms import SwarmHandle, _SwarmsClientMixin, _SwarmsNamespace
from ._transport import (
    DEFAULT_API_URL,
    DEFAULT_REGION,
    IDEMPOTENT_METHODS,
    MUTATING_METHODS,
    RETRYABLE_STATUS_CODES,
    SHORT_WAIT_THRESHOLD_MS,
    _UNSET,
    DiffScopeViolationError,
    ParsedSandboxId,
    PlatformError,
    TemplateBuildMachine,
    WebhookVerificationError,
    _build_query_path,
    _find_header_value,
    _generate_request_id,
    _generate_traceparent,
    _iter_sse_events,
    _normalize_platform_identity,
    _normalize_traceparent,
    _open_with_retries,
    _optional_org_id,
    _quote_seg,
    _resolve_env_connection,
    parse_sandbox_id,
    sign_edge_mac,
    verify_webhook_signature,
)
from ._transport import (  # noqa: F401
    _ALL_ZERO_SPAN_ID,
    _ALL_ZERO_TRACE_ID,
    _HEX64_RE,
    _INT_STR_RE,
    _SAFE_OPENER,
    _SANDBOX_RE,
    _SENSITIVE_REDIRECT_HEADERS,
    _STATUS_ERROR_CODES,
    _W3C_TRACEPARENT_RE,
    _compute_retry_delay_s,
    _consume_exec_frames,
    _extract_sandbox_id,
    _extract_trace_id_from_traceparent,
    _format_sandbox_preview_host,
    _get_safe_opener,
    _iter_cursor_pages,
    _normalize_exec_result,
    _parse_error_response,
    _parse_retry_after_seconds,
    _SafeRedirectHandler,
    _url_origin,
)

_FALLBACK_SDK_VERSION = "0.1.0a1"
_FALLBACK_USER_AGENT = "upstm-python/0.1.0a1"


def _resolve_sdk_version() -> str:
    try:
        return importlib.metadata.version("upstm")
    except importlib.metadata.PackageNotFoundError:
        return _FALLBACK_SDK_VERSION


SDK_VERSION = _resolve_sdk_version()
DEFAULT_USER_AGENT = (
    _FALLBACK_USER_AGENT
    if SDK_VERSION == _FALLBACK_SDK_VERSION
    else f"upstm-python/{SDK_VERSION}"
)


def _iter_header_cursor_pages(
    fetch_page: Callable[[str | None], tuple[Any, Any]],
    items_keys: str | tuple[str, ...] = (),
    *,
    cursor: str | None = None,
) -> Iterator[dict[str, Any]]:
    keys = (items_keys,) if isinstance(items_keys, str) else items_keys
    seen_cursors: set[str] = set()
    current_cursor = cursor
    while True:
        payload, headers = fetch_page(current_cursor)
        next_cur: str | None = None
        if isinstance(payload, list):
            for item in payload:
                yield item
        elif isinstance(payload, dict):
            data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
            if isinstance(data, dict):
                for key in keys:
                    items = data.get(key)
                    if isinstance(items, list):
                        for item in items:
                            yield item
                raw_next = data.get("next_cursor")
                if isinstance(raw_next, str) and raw_next:
                    next_cur = raw_next
        header_cur = headers.get("X-Next-Cursor") if headers is not None else None
        if isinstance(header_cur, str) and header_cur:
            next_cur = header_cur
        if not isinstance(next_cur, str) or not next_cur or next_cur in seen_cursors:
            break
        seen_cursors.add(next_cur)
        current_cursor = next_cur


class PlatformClient(
    _SandboxClientMixin,
    _RunsClientMixin,
    _OrgsClientMixin,
    _SwarmsClientMixin,
):
    """HTTP/1.1 client for the stateless `platform-gateway` API."""

    def __init__(
        self,
        base_url: str,
        org_id: str | None = None,
        edge_secret: str | bytes | None = None,
        timeout_s: float = 30.0,
        bearer_token: str | None = None,
        bearer_token_provider: Callable[[], str] | None = None,
        region: str | None = None,
        traceparent: str | None = None,
        max_retries: int = 3,
        retry_base_delay_s: float = 0.25,
        retry_max_delay_s: float = 30.0,
    ) -> None:
        if max_retries < 0:
            raise ValueError("max_retries must be >= 0")
        self.base_url = base_url.rstrip("/")
        self.org_id = (org_id or "").strip()
        self.edge_secret: bytes | None = (
            edge_secret.encode("utf-8")
            if isinstance(edge_secret, str)
            else edge_secret
        )
        self.timeout_s = timeout_s
        self.bearer_token = bearer_token
        self.bearer_token_provider = bearer_token_provider
        self.region = region
        self.traceparent: str | None = (
            _normalize_traceparent(traceparent) if traceparent is not None else None
        )
        self.max_retries = max_retries
        self.retry_base_delay_s = max(0.0, retry_base_delay_s)
        self.retry_max_delay_s = max(0.0, retry_max_delay_s)
        self.swarms = _SwarmsNamespace(self)
        self.runs = _RunsNamespace(self)
        self.projects = _ProjectsNamespace(self)

    @classmethod
    def from_env(
        cls,
        *,
        api_key: str | None = None,
        bearer_token: str | None = None,
        base_url: str | None = None,
        api_url: str | None = None,
        org_id: str | None = None,
        region: str | None = None,
        edge_secret: str | bytes | None = None,
        traceparent: str | None = None,
        timeout_s: float = 30.0,
        max_retries: int = 3,
        retry_base_delay_s: float = 0.25,
        retry_max_delay_s: float = 30.0,
    ) -> PlatformClient:
        resolved_url, resolved_token, resolved_org, resolved_traceparent = (
            _resolve_env_connection(
                api_key=api_key,
                bearer_token=bearer_token,
                base_url=base_url,
                api_url=api_url,
                org_id=org_id,
                traceparent=traceparent,
            )
        )
        resolved_region = (
            region
            or os.environ.get("UPSTM_REGION", "").strip()
            or DEFAULT_REGION
        )
        return cls(
            base_url=resolved_url,
            org_id=resolved_org,
            edge_secret=edge_secret,
            timeout_s=timeout_s,
            bearer_token=resolved_token,
            region=resolved_region,
            traceparent=resolved_traceparent,
            max_retries=max_retries,
            retry_base_delay_s=retry_base_delay_s,
            retry_max_delay_s=retry_max_delay_s,
        )

    def _resolve_org_id(self, org_id: str | None = None) -> str:
        resolved = (org_id or self.org_id or "").strip()
        if not resolved:
            raise ValueError(
                "org_id is required for this organization-scoped endpoint (set UPSTM_ORG_ID or pass org_id)"
            )
        return resolved

    @staticmethod
    def verify_webhook_signature(
        payload: bytes | str,
        signature: str,
        timestamp: int | str,
        secret: str | bytes,
        *,
        tolerance_secs: int | float = 300,
        now_secs: int | float | None = None,
    ) -> bool:
        """Verify an Upstm webhook HMAC-SHA256 signature and timestamp replay tolerance."""
        return verify_webhook_signature(
            payload,
            signature,
            timestamp,
            secret,
            tolerance_secs=tolerance_secs,
            now_secs=now_secs,
        )

    def _resolve_bearer(self) -> str | None:
        if self.bearer_token_provider is not None:
            return self.bearer_token_provider()
        return self.bearer_token

    def _auth_header(self, request_id: str | None = None) -> dict[str, Any]:
        if self.edge_secret is None:
            raise ValueError("edge_secret is required for Edge-HMAC calls")
        org_id = self._resolve_org_id()
        rid = request_id or f"req-{uuid.uuid4().hex[:16]}"
        ts = int(time.time())
        mac = sign_edge_mac(self.edge_secret, org_id, rid, ts)
        return {
            "org_id": org_id,
            "request_id": rid,
            "timestamp_unix": ts,
            "edge_mac_hex": mac,
        }

    def _rest_headers(
        self,
        extra: dict[str, str] | None = None,
        include_org: bool = True,
        region: str | None = None,
    ) -> dict[str, str]:
        caller_req_id = _find_header_value(extra, "x-request-id")
        caller_traceparent = _find_header_value(extra, "traceparent")
        headers: dict[str, str] = {"User-Agent": DEFAULT_USER_AGENT}
        if include_org and self.org_id:
            headers["X-Upstm-Org-Id"] = self.org_id
        reg = region or self.region
        if reg:
            headers["X-Upstm-Region"] = reg
        tok = self._resolve_bearer()
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
        if include_org and self.org_id and self.edge_secret is not None:
            auth = self._auth_header(caller_req_id)
            if caller_req_id is None:
                headers["X-Request-Id"] = auth["request_id"]
            headers["X-Upstm-Edge-Ts"] = str(auth["timestamp_unix"])
            headers["X-Upstm-Edge-Mac"] = auth["edge_mac_hex"]
        elif caller_req_id is None:
            headers["X-Request-Id"] = _generate_request_id()
        if caller_traceparent is None:
            headers["traceparent"] = self.traceparent or _generate_traceparent()
        if extra:
            headers.update(extra)
        return headers

    def _user_agent(self) -> str:
        return DEFAULT_USER_AGENT

    def _paginate_header_cursor(
        self,
        fetch_page: Callable[[str | None], tuple[Any, Any]],
        items_keys: str | tuple[str, ...] = (),
        *,
        cursor: str | None = None,
    ) -> Iterator[dict[str, Any]]:
        return _iter_header_cursor_pages(fetch_page, items_keys, cursor=cursor)

    def _open(
        self,
        method: str,
        path: str,
        *,
        include_org: bool = True,
        region: str | None = None,
        extra_headers: dict[str, str] | None = None,
        data: bytes | None = None,
        idempotency_key: str | None = None,
        idempotent: bool = False,
        timeout_s: float | None = None,
    ) -> Any:
        def _build() -> dict[str, str]:
            return self._rest_headers(
                extra=extra_headers,
                include_org=include_org,
                region=region,
            )

        return _open_with_retries(
            method=method,
            url=f"{self.base_url}{path}",
            build_headers=_build,
            data=data,
            timeout_s=self.timeout_s if timeout_s is None else timeout_s,
            max_retries=self.max_retries,
            retry_base_delay_s=self.retry_base_delay_s,
            retry_max_delay_s=self.retry_max_delay_s,
            idempotency_key=idempotency_key,
            idempotent=idempotent,
        )

    def _exec_http_timeout_s(
        self, timeout_ms: int, wait_ports_timeout_ms: int | None = None
    ) -> float:
        total_wait_ms = max(0, timeout_ms) + max(0, wait_ports_timeout_ms or 0)
        return max(self.timeout_s, (total_wait_ms + 5_000) / 1000.0)

    def _request_raw(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        data: bytes | None = None,
        *,
        include_org: bool = True,
        region: str | None = None,
        idempotency_key: str | None = None,
        idempotent: bool = False,
        timeout_s: float | None = None,
    ) -> bytes:
        with self._open(
            method,
            path,
            include_org=include_org,
            region=region,
            extra_headers=headers,
            data=data,
            idempotency_key=idempotency_key,
            idempotent=idempotent,
            timeout_s=timeout_s,
        ) as resp:
            return resp.read()

    def _request_json_with_headers(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body: dict[str, Any] | None = None,
        *,
        include_org: bool = True,
        region: str | None = None,
        idempotency_key: str | None = None,
        idempotent: bool = False,
        timeout_s: float | None = None,
    ) -> tuple[Any, Any]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req_headers = {"Accept": "application/json"}
        if data is not None:
            req_headers["Content-Type"] = "application/json"
        if headers:
            req_headers.update(headers)
        with self._open(
            method,
            path,
            include_org=include_org,
            region=region,
            extra_headers=req_headers,
            data=data,
            idempotency_key=idempotency_key,
            idempotent=idempotent,
            timeout_s=timeout_s,
        ) as resp:
            raw = resp.read()
            resp_headers = resp.headers
        if not raw or not raw.strip():
            return {}, resp_headers
        return json.loads(raw.decode("utf-8")), resp_headers

    def _request_json(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body: dict[str, Any] | None = None,
        *,
        include_org: bool = True,
        region: str | None = None,
        idempotency_key: str | None = None,
        idempotent: bool = False,
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        payload, _ = self._request_json_with_headers(
            method,
            path,
            headers=headers,
            body=body,
            include_org=include_org,
            region=region,
            idempotency_key=idempotency_key,
            idempotent=idempotent,
            timeout_s=timeout_s,
        )
        return payload

    def _request_json_page(
        self,
        path: str,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        query: dict[str, Any] | None = None,
        region: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = dict(query) if query else {}
        params["limit"] = limit
        params["cursor"] = cursor
        return self._request_json(
            "GET", _build_query_path(path, params), region=region
        )

    def _list_org_resource_page(
        self,
        build_path: Callable[[str], str],
        org_id: str | None = None,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json_page(
            build_path(oid), limit=limit, cursor=cursor
        )

    def healthz(self) -> dict[str, Any]:
        return self._request_json("GET", "/healthz", include_org=False)

    def get_openapi(self) -> dict[str, Any]:
        return self._request_json("GET", "/v1/openapi.json", include_org=False)

    def create_sandbox(
        self,
        region: str | None = None,
        idempotency_key: str | None = None,
        sandbox_id: str | None = None,
        volume_id: str | None = None,
        vcpu_count: int | None = None,
        mem_size_mib: int | None = None,
        data_disk_mib: int | None = None,
        *,
        fallback_regions: list[str] | tuple[str, ...] | None = None,
        compat_class: str | None = None,
        unrestricted_egress: bool | None = None,
        egress_allowlist: list[str] | tuple[str, ...] | None = None,
        public_preview: bool | None = None,
        idle_timeout_secs: int | None = None,
        strict_io_idle: bool | None = None,
        stop_grace_secs: int | None = None,
        agent_context_note: str | None = None,
        lifecycle: dict[str, Any] | None = None,
        platform_identity: dict[str, Any] | bool | None = None,
        swarm_id: str | None = None,
        member_name: str | None = None,
        role: str | None = None,
        project_id: str | None = None,
        env_tier: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {}
        reg = region or self.region
        if reg:
            body["region"] = reg
        if fallback_regions is not None:
            body["fallback_regions"] = list(fallback_regions)
        if compat_class is not None:
            body["compat_class"] = compat_class
        if idempotency_key is not None:
            body["idempotency_key"] = idempotency_key
        if sandbox_id is not None:
            parse_sandbox_id(sandbox_id)
            body["sandbox_id"] = sandbox_id
        if volume_id is not None:
            body["volume_id"] = volume_id
        if vcpu_count is not None:
            body["vcpu_count"] = vcpu_count
        if mem_size_mib is not None:
            body["mem_size_mib"] = mem_size_mib
        if data_disk_mib is not None:
            body["data_disk_mib"] = data_disk_mib
        if unrestricted_egress is not None:
            body["unrestricted_egress"] = unrestricted_egress
        if egress_allowlist is not None:
            body["egress_allowlist"] = list(egress_allowlist)
        if public_preview is not None:
            body["public_preview"] = public_preview
        if idle_timeout_secs is not None:
            body["idle_timeout_secs"] = idle_timeout_secs
        if strict_io_idle is not None:
            body["strict_io_idle"] = strict_io_idle
        if stop_grace_secs is not None:
            body["stop_grace_secs"] = stop_grace_secs
        if agent_context_note is not None:
            body["agent_context_note"] = agent_context_note
        if lifecycle is not None:
            lc: dict[str, Any] = {}
            on_timeout = lifecycle.get("on_timeout", lifecycle.get("onTimeout"))
            if on_timeout is not None:
                lc["on_timeout"] = on_timeout
            auto_resume = lifecycle.get("auto_resume", lifecycle.get("autoResume"))
            if auto_resume is not None:
                lc["auto_resume"] = auto_resume
            paused_ret = lifecycle.get(
                "paused_retention_ms", lifecycle.get("pausedRetentionMs")
            )
            if paused_ret is not None:
                lc["paused_retention_ms"] = paused_ret
            body["lifecycle"] = lc
        pi = _normalize_platform_identity(platform_identity)
        if pi is not None:
            body["platform_identity"] = pi
        if swarm_id is not None:
            body["swarm_id"] = swarm_id
        if member_name is not None:
            body["member_name"] = member_name
        if role is not None:
            body["role"] = role
        extra_headers: dict[str, str] = {}
        if fallback_regions:
            extra_headers["X-Upstm-Fallback-Regions"] = ",".join(fallback_regions)
        if compat_class:
            extra_headers["X-Upstm-Compat-Class"] = compat_class
        if project_id is not None:
            extra_headers["X-Upstm-Project-Id"] = project_id
        if env_tier is not None:
            extra_headers["X-Upstm-Env"] = env_tier
        return self._request_json(
            "POST",
            "/v1/sandboxes",
            headers=extra_headers or None,
            body=body,
            region=reg,
            idempotency_key=idempotency_key,
        )

    def exec_sandbox(
        self,
        sandbox_id: str,
        command: list[str],
        timeout_ms: int = 10_000,
        *,
        idempotency_key: str | None = None,
        wait_for_ports: list[int] | tuple[int, ...] | None = None,
        wait_ports_timeout_ms: int | None = None,
    ) -> dict[str, Any]:
        parsed = parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        body: dict[str, Any] = {"command": command, "timeout_ms": timeout_ms}
        if wait_for_ports is not None:
            body["wait_for_ports"] = list(wait_for_ports)
        if wait_ports_timeout_ms is not None:
            body["wait_ports_timeout_ms"] = wait_ports_timeout_ms
        return self._request_json(
            "POST",
            f"/v1/sandboxes/{sb}/exec",
            region=parsed.region,
            body=body,
            idempotency_key=idempotency_key,
            timeout_s=self._exec_http_timeout_s(timeout_ms, wait_ports_timeout_ms),
        )

    def stop_sandbox(self, sandbox_id: str) -> dict[str, Any]:
        parsed = parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        return self._request_json("DELETE", f"/v1/sandboxes/{sb}", region=parsed.region)

    def fork_sandbox(
        self,
        sandbox_id: str,
        child_sandbox_id: str | None = None,
        generation_id: str | None = None,
        idempotency_key: str | None = None,
        *,
        count: int | None = None,
        child_sandbox_ids: list[str] | tuple[str, ...] | None = None,
        metadata: list[dict[str, Any]] | tuple[dict[str, Any], ...] | None = None,
        platform_identity: dict[str, Any] | bool | None = None,
    ) -> dict[str, Any]:
        parsed = parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        body: dict[str, Any] = {}
        if child_sandbox_id is not None:
            parse_sandbox_id(child_sandbox_id)
            body["child_sandbox_id"] = child_sandbox_id
        if generation_id is not None:
            body["generation_id"] = generation_id
        if idempotency_key is not None:
            body["idempotency_key"] = idempotency_key
        if count is not None:
            body["count"] = count
        if child_sandbox_ids is not None:
            for cid in child_sandbox_ids:
                parse_sandbox_id(cid)
            body["child_sandbox_ids"] = list(child_sandbox_ids)
        if metadata is not None:
            body["metadata"] = list(metadata)
        pi = _normalize_platform_identity(platform_identity)
        if pi is not None:
            body["platform_identity"] = pi
        return self._request_json(
            "POST",
            f"/v1/sandboxes/{sb}/fork",
            region=parsed.region,
            body=body,
            idempotency_key=idempotency_key,
        )

    def read_file(self, sandbox_id: str, path: str) -> bytes:
        parsed = parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        target = _build_query_path(f"/v1/sandboxes/{sb}/files", {"path": path})
        return self._request_raw("GET", target, region=parsed.region)

    def stat_file(self, sandbox_id: str, path: str) -> dict[str, Any]:
        parsed = parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        target = _build_query_path(
            f"/v1/sandboxes/{sb}/files", {"path": path, "stat": "1"}
        )
        return self._request_json("GET", target, region=parsed.region)

    def list_files(self, sandbox_id: str, path: str = ".") -> dict[str, Any]:
        parsed = parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        target = _build_query_path(
            f"/v1/sandboxes/{sb}/files", {"path": path, "list": "1"}
        )
        return self._request_json("GET", target, region=parsed.region)

    def write_file(
        self,
        sandbox_id: str,
        path: str,
        data: bytes | str,
        mode: str | None = None,
        create_dirs: bool = True,
    ) -> dict[str, Any]:
        parsed = parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        target = _build_query_path(
            f"/v1/sandboxes/{sb}/files",
            {
                "path": path,
                "create_dirs": "1" if create_dirs else "0",
                "mode": mode,
            },
        )
        raw_bytes = data.encode("utf-8") if isinstance(data, str) else data
        resp = self._request_raw(
            "PUT",
            target,
            headers={
                "Content-Type": "application/octet-stream",
                "Accept": "application/json",
            },
            data=raw_bytes,
            region=parsed.region,
        )
        return json.loads(resp.decode("utf-8"))

    def delete_file(self, sandbox_id: str, path: str) -> dict[str, Any]:
        parsed = parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        target = _build_query_path(f"/v1/sandboxes/{sb}/files", {"path": path})
        return self._request_json("DELETE", target, region=parsed.region)

    def sign_file_url(
        self,
        sandbox_id: str,
        path: str,
        method: str | None = None,
        ttl_secs: int | None = None,
    ) -> dict[str, Any]:
        parsed = parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        body: dict[str, Any] = {"path": path}
        if method is not None:
            body["method"] = method
        if ttl_secs is not None:
            body["ttl_secs"] = ttl_secs
        return self._request_json(
            "POST",
            f"/v1/sandboxes/{sb}/files/sign",
            region=parsed.region,
            body=body,
        )

    def download_signed_file(self, sandbox_id: str, path: str, token: str) -> bytes:
        parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        target = _build_query_path(
            f"/v1/signed/sandboxes/{sb}/files", {"path": path, "token": token}
        )
        return self._request_raw("GET", target, include_org=False)

    def upload_signed_file(
        self,
        sandbox_id: str,
        path: str,
        token: str,
        data: bytes | str,
    ) -> dict[str, Any]:
        parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        target = _build_query_path(
            f"/v1/signed/sandboxes/{sb}/files", {"path": path, "token": token}
        )
        raw_bytes = data.encode("utf-8") if isinstance(data, str) else data
        resp = self._request_raw(
            "PUT",
            target,
            headers={
                "Content-Type": "application/octet-stream",
                "Accept": "application/json",
            },
            data=raw_bytes,
            include_org=False,
        )
        return json.loads(resp.decode("utf-8"))

    def read_serial(self, sandbox_id: str, max_bytes: int | None = None) -> dict[str, Any]:
        parsed = parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        path = _build_query_path(f"/v1/sandboxes/{sb}/serial", {"max_bytes": max_bytes})
        return self._request_json("GET", path, region=parsed.region)

    def get_sandbox_metrics(self, sandbox_id: str, serial_bytes: int | None = None) -> dict[str, Any]:
        parsed = parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        path = _build_query_path(
            f"/v1/sandboxes/{sb}/metrics", {"serial_bytes": serial_bytes}
        )
        return self._request_json("GET", path, region=parsed.region)

    def trigger_template_build(
        self,
        template_id: str,
        org_id: str | None = None,
        dockerfile: str | None = None,
        from_image: str | None = None,
        target_size_mib: int | None = None,
        generation_id: str | None = None,
        env: dict[str, str] | None = None,
        inline_files: dict[str, str] | None = None,
        machine: TemplateBuildMachine | None = None,
    ) -> dict[str, Any]:
        """Set target_size_mib for the root disk. Omit generation_id with machine."""
        tid = _quote_seg(template_id)
        body: dict[str, Any] = {}
        oid = _optional_org_id(org_id, self.org_id)
        if oid is not None:
            body["org_id"] = oid
        if dockerfile is not None:
            body["dockerfile"] = dockerfile
        if from_image is not None:
            body["from_image"] = from_image
        if target_size_mib is not None:
            body["target_size_mib"] = target_size_mib
        if generation_id is not None:
            body["generation_id"] = generation_id
        if env is not None:
            body["env"] = env
        if inline_files is not None:
            body["inline_files"] = inline_files
        if machine is not None:
            body["machine"] = machine
        return self._request_json("POST", f"/v1/templates/{tid}/builds", body=body)

    def stream_build_logs(
        self,
        build_id: str,
        template_id: str | None = None,
    ) -> Iterator[dict[str, Any]]:
        bid = _quote_seg(build_id)
        if template_id is not None:
            tid = _quote_seg(template_id)
            path = f"/v1/templates/{tid}/builds/{bid}/logs"
        else:
            path = f"/v1/builds/{bid}/logs"
        resp = self._open("GET", path, extra_headers={"Accept": "text/event-stream"})
        return _iter_sse_events(resp)

    def storage_gc(
        self,
        org_id: str | None = None,
        keep_generation_ids: list[str] | None = None,
        *,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {}
        oid = _optional_org_id(org_id, self.org_id)
        if oid is not None:
            body["org_id"] = oid
        if keep_generation_ids is not None:
            body["keep_generation_ids"] = keep_generation_ids
        return self._request_json(
            "POST",
            "/v1/storage/gc",
            body=body,
            idempotency_key=idempotency_key,
        )

    def list_registry_credentials(
        self,
        org_id: str | None = None,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        path = _build_query_path(
            "/v1/templates/registry-credentials",
            {
                "org_id": _optional_org_id(org_id, self.org_id),
                "limit": limit,
                "cursor": cursor,
            },
        )
        return self._request_json("GET", path)

    def upsert_registry_credential(
        self,
        registry: str,
        username: str | None = None,
        password: str | None = None,
        token: str | None = None,
        org_id: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "registry": registry,
        }
        oid = _optional_org_id(org_id, self.org_id)
        if oid is not None:
            body["org_id"] = oid
        if username is not None:
            body["username"] = username
        if password is not None:
            body["password"] = password
        if token is not None:
            body["token"] = token
        return self._request_json("POST", "/v1/templates/registry-credentials", body=body)

    def delete_registry_credential(
        self,
        registry: str,
        org_id: str | None = None,
    ) -> dict[str, Any]:
        reg = _quote_seg(registry)
        path = _build_query_path(
            f"/v1/templates/registry-credentials/{reg}",
            {"org_id": _optional_org_id(org_id, self.org_id)},
        )
        return self._request_json("DELETE", path)

    def register_preview(
        self,
        sandbox_id: str,
        port: int,
        target_addr: str | None = None,
        public: bool = False,
    ) -> dict[str, Any]:
        parsed = parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        body: dict[str, Any] = {"port": port, "public": public}
        if target_addr is not None:
            body["target_addr"] = target_addr
        return self._request_json(
            "POST", f"/v1/sandboxes/{sb}/previews", region=parsed.region, body=body
        )

    def mint_preview_ticket(
        self,
        sandbox_id: str,
        port: int | None = None,
        *,
        ttl_secs: int | None = None,
        read_only: bool | None = None,
        embed: bool | None = None,
    ) -> dict[str, Any]:
        parsed = parse_sandbox_id(sandbox_id)
        sb = _quote_seg(sandbox_id)
        body: dict[str, Any] = {}
        if port is not None:
            body["port"] = port
        if ttl_secs is not None:
            body["ttl_secs"] = ttl_secs
        if read_only is not None:
            body["read_only"] = read_only
        if embed is not None:
            body["embed"] = embed
        return self._request_json(
            "POST", f"/v1/sandboxes/{sb}/preview/ticket", region=parsed.region, body=body
        )

    def list_preview_domains(
        self,
        org_id: str | None = None,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        return self._list_org_resource_page(
            lambda oid: f"/v1/orgs/{oid}/preview-domains",
            org_id,
            limit=limit,
            cursor=cursor,
        )

    def list_webhooks(
        self,
        org_id: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        enabled: bool | None = None,
        event: str | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        path = _build_query_path(
            f"/v1/orgs/{oid}/webhooks",
            {
                "limit": limit,
                "cursor": cursor,
                "enabled": enabled,
                "event": event,
            },
        )
        return self._request_json("GET", path)

    def get_otlp_sink(self, org_id: str | None = None) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json("GET", f"/v1/orgs/{oid}/otlp-sink")

    def upsert_otlp_sink(
        self,
        endpoint_url: str,
        *,
        enabled: bool = True,
        headers: dict[str, str] | None = None,
        max_batches_per_sec: int | None = None,
        burst_batches: int | None = None,
        max_bytes_per_sec: int | None = None,
        burst_bytes: int | None = None,
        org_id: str | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        body: dict[str, Any] = {
            "endpoint_url": endpoint_url,
            "enabled": enabled,
        }
        if headers is not None:
            body["headers"] = headers
        if max_batches_per_sec is not None:
            body["max_batches_per_sec"] = max_batches_per_sec
        if burst_batches is not None:
            body["burst_batches"] = burst_batches
        if max_bytes_per_sec is not None:
            body["max_bytes_per_sec"] = max_bytes_per_sec
        if burst_bytes is not None:
            body["burst_bytes"] = burst_bytes
        return self._request_json("PUT", f"/v1/orgs/{oid}/otlp-sink", body=body)

    def delete_otlp_sink(self, org_id: str | None = None) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json("DELETE", f"/v1/orgs/{oid}/otlp-sink")

    def get_org_security_policy(self, org_id: str | None = None) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json("GET", f"/v1/orgs/{oid}/security")

    def update_org_security_policy(
        self,
        *,
        default_region: str | None = None,
        allowed_regions: list[str] | tuple[str, ...] | None = None,
        fallback_regions: list[str] | tuple[str, ...] | None = None,
        compat_class: Any = _UNSET,
        kms_provider: str | None = None,
        kms_key_id: str | None = None,
        active_dek_version: int | None = None,
        rotate_dek: bool = False,
        org_id: str | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        body: dict[str, Any] = {}
        if default_region is not None:
            body["default_region"] = default_region
        if allowed_regions is not None:
            body["allowed_regions"] = list(allowed_regions)
        if fallback_regions is not None:
            body["fallback_regions"] = list(fallback_regions)
        if compat_class is not _UNSET:
            body["compat_class"] = compat_class
        if kms_provider is not None:
            body["kms_provider"] = kms_provider
        if kms_key_id is not None:
            body["kms_key_id"] = kms_key_id
        if active_dek_version is not None:
            body["active_dek_version"] = active_dek_version
        if rotate_dek:
            body["rotate_dek"] = True
        return self._request_json("PUT", f"/v1/orgs/{oid}/security", body=body)

    def rotate_org_dek(self, org_id: str | None = None) -> dict[str, Any]:
        return self.update_org_security_policy(rotate_dek=True, org_id=org_id)

    def list_volumes(
        self,
        region: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        cell_id: str | None = None,
        attached: bool | None = None,
    ) -> dict[str, Any]:
        reg = region or self.region
        path = _build_query_path(
            "/v1/volumes",
            {
                "region": reg,
                "limit": limit,
                "cursor": cursor,
                "cell_id": cell_id,
                "attached": attached,
            },
        )
        return self._request_json("GET", path, region=region)

    def list_run_events(
        self,
        run_id: str,
        *,
        after: str | None = None,
    ) -> dict[str, Any]:
        path = _build_query_path(f"/v1/runs/{_quote_seg(run_id)}/events", {"after": after})
        return self._request_json("GET", path)

    def replay_run(self, run_id: str, failed_attempt: int) -> dict[str, Any]:
        return self._request_json(
            "POST",
            f"/v1/runs/{_quote_seg(run_id)}/replay",
            body={"failed_attempt": failed_attempt},
        )

    def cancel_run(
        self,
        work_id: str,
        *,
        expected_epoch: int | None = None,
        epoch: int | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {}
        resolved_epoch = expected_epoch if expected_epoch is not None else epoch
        if resolved_epoch is not None:
            body["expected_epoch"] = resolved_epoch
        return self._request_json(
            "POST", f"/v1/runs/{_quote_seg(work_id)}/cancel", body=body
        )

    def update_schedule(
        self,
        schedule_id: str,
        *,
        org_id: str | None = None,
        enabled: bool | None = None,
        cron_expr: str | None = None,
        fire_input: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        body: dict[str, Any] = {}
        if fire_input is not None:
            body["fire_input"] = fire_input
        if enabled is not None:
            body["enabled"] = enabled
        if cron_expr is not None:
            body["cron_expr"] = cron_expr
        return self._request_json(
            "PATCH", f"/v1/schedules/{oid}/{_quote_seg(schedule_id)}", body=body
        )

    def get_org_usage_timeseries(
        self,
        org_id: str | None = None,
        *,
        from_unix: int | None = None,
        to_unix: int | None = None,
        bucket_secs: int | None = None,
        bucket: str | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        path = _build_query_path(
            f"/v1/orgs/{oid}/usage/timeseries",
            {
                "from_unix": from_unix,
                "to_unix": to_unix,
                "bucket_secs": bucket_secs,
                "bucket": bucket,
                "limit": limit,
            },
        )
        return self._request_json("GET", path)

UpstmClient = PlatformClient

for _submod in (_orgs, _runs, _sandboxes, _swarms):
    setattr(_submod, "PlatformClient", PlatformClient)

__all__ = [
    "DEFAULT_API_URL",
    "DEFAULT_REGION",
    "DEFAULT_USER_AGENT",
    "IDEMPOTENT_METHODS",
    "MUTATING_METHODS",
    "RETRYABLE_STATUS_CODES",
    "SDK_VERSION",
    "SHORT_WAIT_THRESHOLD_MS",
    "DiffScopeViolationError",
    "ParsedSandboxId",
    "PlatformClient",
    "PlatformError",
    "RuntimeClient",
    "Sandbox",
    "SwarmHandle",
    "TemplateBuildMachine",
    "UpstmClient",
    "WebhookVerificationError",
    "parse_sandbox_id",
    "sign_edge_mac",
    "verify_webhook_signature",
]
