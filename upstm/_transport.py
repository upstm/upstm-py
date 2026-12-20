"""Shared transport, auth, error, retry, and helper utilities for upstm."""

from __future__ import annotations

import datetime
import email.utils
import hashlib
import hmac
import json
import math
import os
import random
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, TypedDict

SHORT_WAIT_THRESHOLD_MS = 5_000
DEFAULT_API_URL = "https://platform-api.upstream.build"
DEFAULT_REGION = "euc"
_UNSET = object()

RETRYABLE_STATUS_CODES = frozenset({429, 502, 503, 504})
IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "PUT", "DELETE"})
MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_SENSITIVE_REDIRECT_HEADERS = frozenset(
    {
        "authorization",
        "x-upstm-api-key",
        "cookie",
        "x-upstm-edge-mac",
        "x-upstm-edge-ts",
        "proxy-authorization",
    }
)

_STATUS_ERROR_CODES: dict[int, str] = {
    400: "bad_request",
    401: "unauthorized",
    403: "forbidden",
    404: "not_found",
    409: "conflict",
    413: "payload_too_large",
    429: "rate_limited",
    502: "bad_gateway",
    503: "service_unavailable",
    504: "gateway_timeout",
}

_SANDBOX_RE = re.compile(r"^sb-([a-z]{3})([0-9]{2,5})-([0-9a-f]{32})$")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_INT_STR_RE = re.compile(r"^-?\d+$")


class PlatformError(RuntimeError):
    """Structured HTTP error raised by PlatformClient and RuntimeClient."""

    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        *,
        request_id: str | None = None,
        trace_id: str | None = None,
        retryable: bool | None = None,
        body: Any = None,
    ) -> None:
        req_id = (
            request_id.strip()
            if isinstance(request_id, str) and request_id.strip()
            else None
        )
        tr_id = (
            trace_id.strip()
            if isinstance(trace_id, str) and trace_id.strip()
            else None
        )
        id_parts: list[str] = []
        if req_id is not None:
            id_parts.append(f"request_id={req_id}")
        if tr_id is not None:
            id_parts.append(f"trace_id={tr_id}")
        suffix = f" [{', '.join(id_parts)}]" if id_parts else ""
        super().__init__(f"HTTP {status} ({code}): {message}{suffix}")
        self.status = status
        self.code = code
        self.message = message
        self.request_id = req_id
        self.trace_id = tr_id
        self.retryable = (
            retryable if retryable is not None else status in RETRYABLE_STATUS_CODES
        )
        self.body = body


class DiffScopeViolationError(PlatformError):
    """Raised on HTTP 422 ``diff_scope_violation`` with the offending patch paths."""

    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        *,
        violated_paths: list[str] | None = None,
        request_id: str | None = None,
        trace_id: str | None = None,
        retryable: bool | None = None,
        body: Any = None,
    ) -> None:
        super().__init__(
            status,
            code,
            message,
            request_id=request_id,
            trace_id=trace_id,
            retryable=retryable,
            body=body,
        )
        self.violated_paths: list[str] = list(violated_paths or [])


class WebhookVerificationError(ValueError):
    """Raised when webhook HMAC signature verification or timestamp tolerance fails."""

    def __init__(self, message: str, *, code: str = "webhook_verification_failed") -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class TemplateBuildMachine(TypedDict):
    """CPU and RAM for the build and restore, plus a whole-GiB workspace."""

    vcpu: int
    memory_mib: int
    data_disk_mib: int


@dataclass(frozen=True)
class ParsedSandboxId:
    raw: str
    region: str
    cell_id: str
    suffix: str


def parse_sandbox_id(sandbox_id: str) -> ParsedSandboxId:
    m = _SANDBOX_RE.match(sandbox_id)
    if not m:
        raise ValueError(f"invalid sandbox_id: {sandbox_id!r}")
    region, num, suffix = m.group(1), m.group(2), m.group(3)
    return ParsedSandboxId(
        raw=sandbox_id,
        region=region,
        cell_id=f"{region}{num}",
        suffix=suffix,
    )


def sign_edge_mac(secret: bytes, org_id: str, request_id: str, timestamp_unix: int) -> str:
    payload = f"v1|{org_id}|{request_id}|{timestamp_unix}".encode("utf-8")
    return hmac.new(secret, payload, hashlib.sha256).hexdigest()


def verify_webhook_signature(
    payload: bytes | str,
    signature: str,
    timestamp: int | str,
    secret: str | bytes,
    *,
    tolerance_secs: int | float = 300,
    now_secs: int | float | None = None,
) -> bool:
    """Verify an Upstm webhook HMAC-SHA256 signature and timestamp replay window.

    Verifies ``v1:{timestamp}:{raw_body}`` against ``sha256=<hex>`` using
    constant-time ``hmac.compare_digest`` and enforces ``|now - ts| <= tolerance_secs``.
    Returns ``True`` on success or raises ``WebhookVerificationError`` on failure.
    """
    if isinstance(secret, str):
        secret_bytes = secret.encode("utf-8")
    elif isinstance(secret, (bytes, bytearray)):
        secret_bytes = bytes(secret)
    else:
        raise WebhookVerificationError(
            "webhook secret must be str or bytes", code="webhook_invalid_input"
        )
    if not secret_bytes:
        raise WebhookVerificationError(
            "webhook secret must not be empty", code="webhook_invalid_input"
        )

    if (
        isinstance(tolerance_secs, bool)
        or not isinstance(tolerance_secs, (int, float))
        or not math.isfinite(tolerance_secs)
        or tolerance_secs < 0
    ):
        raise WebhookVerificationError(
            "tolerance_secs must be a non-negative finite number",
            code="webhook_invalid_input",
        )

    if isinstance(timestamp, bool):
        raise WebhookVerificationError(
            "invalid webhook timestamp", code="webhook_timestamp_invalid"
        )
    if isinstance(timestamp, int):
        ts = timestamp
    elif isinstance(timestamp, str):
        stripped_ts = timestamp.strip()
        if not _INT_STR_RE.match(stripped_ts):
            raise WebhookVerificationError(
                f"invalid webhook timestamp: {timestamp!r}",
                code="webhook_timestamp_invalid",
            )
        ts = int(stripped_ts)
    else:
        raise WebhookVerificationError(
            "webhook timestamp must be int or numeric string",
            code="webhook_timestamp_invalid",
        )

    resolved_now = time.time() if now_secs is None else now_secs
    if (
        isinstance(resolved_now, bool)
        or not isinstance(resolved_now, (int, float))
        or not math.isfinite(resolved_now)
    ):
        raise WebhookVerificationError(
            "now_secs must be a finite number", code="webhook_invalid_input"
        )
    if abs(resolved_now - ts) > tolerance_secs:
        raise WebhookVerificationError(
            f"webhook timestamp {ts} outside replay tolerance ({tolerance_secs}s from {resolved_now})",
            code="webhook_timestamp_expired",
        )

    if not isinstance(signature, str):
        raise WebhookVerificationError(
            "webhook signature must be a string", code="webhook_signature_malformed"
        )
    sig_str = signature.strip()
    if not sig_str.startswith("sha256="):
        raise WebhookVerificationError(
            "invalid webhook signature format; expected sha256=<64-char hex>",
            code="webhook_signature_malformed",
        )
    hex_part = sig_str[7:]
    if not _HEX64_RE.match(hex_part):
        raise WebhookVerificationError(
            "invalid webhook signature digest; expected 64 hex characters",
            code="webhook_signature_malformed",
        )
    actual_digest = bytes.fromhex(hex_part)

    if isinstance(payload, str):
        raw_body = payload.encode("utf-8")
    elif isinstance(payload, (bytes, bytearray)):
        raw_body = bytes(payload)
    else:
        raise WebhookVerificationError(
            "webhook payload must be str or bytes", code="webhook_invalid_input"
        )

    signed_payload = f"v1:{ts}:".encode("utf-8") + raw_body
    expected_digest = hmac.new(secret_bytes, signed_payload, hashlib.sha256).digest()
    if not hmac.compare_digest(expected_digest, actual_digest):
        raise WebhookVerificationError(
            "webhook signature mismatch", code="webhook_signature_invalid"
        )
    return True


def _quote_seg(segment: str) -> str:
    return urllib.parse.quote(segment, safe="")


def _build_query_path(path: str, params: dict[str, Any] | None) -> str:
    if not params:
        return path
    pairs: list[str] = []
    for k, v in params.items():
        if v is None:
            continue
        if isinstance(v, bool):
            encoded_val = "true" if v else "false"
        else:
            encoded_val = str(v)
        pairs.append(f"{_quote_seg(k)}={_quote_seg(encoded_val)}")
    if not pairs:
        return path
    return f"{path}?{'&'.join(pairs)}"


_W3C_TRACEPARENT_RE = re.compile(
    r"^([0-9a-fA-F]{2})-([0-9a-fA-F]{32})-([0-9a-fA-F]{16})-([0-9a-fA-F]{2})(?:-.+)?$"
)
_ALL_ZERO_TRACE_ID = "0" * 32
_ALL_ZERO_SPAN_ID = "0" * 16


def _generate_traceparent() -> str:
    trace_id = os.urandom(16).hex()
    while trace_id == _ALL_ZERO_TRACE_ID:
        trace_id = os.urandom(16).hex()
    span_id = os.urandom(8).hex()
    while span_id == _ALL_ZERO_SPAN_ID:
        span_id = os.urandom(8).hex()
    return f"00-{trace_id}-{span_id}-01"


def _generate_request_id() -> str:
    return f"req-{uuid.uuid4().hex[:16]}"


def _extract_trace_id_from_traceparent(raw: str | None) -> str | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    m = _W3C_TRACEPARENT_RE.match(raw.strip())
    if not m:
        return None
    version = m.group(1).lower()
    trace_id = m.group(2).lower()
    parent_id = m.group(3).lower()
    if version == "ff" or trace_id == _ALL_ZERO_TRACE_ID or parent_id == _ALL_ZERO_SPAN_ID:
        return None
    return trace_id


def _normalize_traceparent(raw: str) -> str:
    trimmed = raw.strip()
    m = _W3C_TRACEPARENT_RE.match(trimmed)
    if not m:
        raise ValueError(f"invalid W3C traceparent header: {raw!r}")
    version = m.group(1).lower()
    trace_id = m.group(2).lower()
    parent_id = m.group(3).lower()
    flags = m.group(4).lower()
    if version == "ff" or trace_id == _ALL_ZERO_TRACE_ID or parent_id == _ALL_ZERO_SPAN_ID:
        raise ValueError(f"invalid W3C traceparent header: {raw!r}")
    suffix = trimmed[55:]
    return f"{version}-{trace_id}-{parent_id}-{flags}{suffix}"


def _find_header_value(headers: dict[str, str] | None, target_name: str) -> str | None:
    if not headers:
        return None
    lower = target_name.lower()
    for k, v in headers.items():
        if k.lower() == lower and isinstance(v, str) and v.strip():
            return v.strip()
    return None


def _parse_error_response(
    status: int,
    raw_body: str,
    headers: Any = None,
) -> PlatformError:
    header_req_id: str | None = None
    header_trace_id: str | None = None
    if headers is not None:
        val = headers.get("X-Request-Id") or headers.get("x-request-id")
        if isinstance(val, str) and val.strip():
            header_req_id = val.strip()
        tp_val = headers.get("traceparent") or headers.get("Traceparent")
        if isinstance(tp_val, str) and tp_val.strip():
            header_trace_id = _extract_trace_id_from_traceparent(tp_val)

    code = _STATUS_ERROR_CODES.get(status, "http_error")
    message = raw_body or f"HTTP {status}"
    request_id = header_req_id
    trace_id = header_trace_id
    retryable: bool | None = None
    parsed_body: Any = raw_body

    if raw_body:
        try:
            parsed = json.loads(raw_body)
            parsed_body = parsed
            if isinstance(parsed, dict):
                nested = parsed.get("error") if isinstance(parsed.get("error"), dict) else None
                detail = (
                    parsed.get("error_detail")
                    if isinstance(parsed.get("error_detail"), dict)
                    else None
                )
                legacy = (
                    parsed.get("data")
                    if parsed.get("result") == "error" and isinstance(parsed.get("data"), dict)
                    else None
                )
                for src in (nested, detail, legacy, parsed):
                    if isinstance(src, dict) and isinstance(src.get("code"), str) and src["code"]:
                        code = src["code"]
                        break
                for src in (nested, detail, legacy, parsed):
                    if (
                        isinstance(src, dict)
                        and isinstance(src.get("message"), str)
                        and src["message"]
                    ):
                        message = src["message"]
                        break
                else:
                    if isinstance(parsed.get("error"), str) and parsed["error"]:
                        message = parsed["error"]
                for src in (nested, detail, legacy, parsed):
                    if (
                        isinstance(src, dict)
                        and isinstance(src.get("request_id"), str)
                        and src["request_id"].strip()
                    ):
                        request_id = src["request_id"].strip()
                        break
                for src in (nested, detail, legacy, parsed):
                    if (
                        isinstance(src, dict)
                        and isinstance(src.get("trace_id"), str)
                        and src["trace_id"].strip()
                    ):
                        trace_id = src["trace_id"].strip()
                        break
                for src in (nested, detail, legacy, parsed):
                    if isinstance(src, dict) and isinstance(src.get("retryable"), bool):
                        retryable = src["retryable"]
                        break
        except json.JSONDecodeError:
            parsed_body = raw_body

    if status == 422 and code == "diff_scope_violation":
        raw_paths = (
            parsed_body.get("violated_paths")
            if isinstance(parsed_body, dict)
            else None
        )
        violated_paths = (
            [str(p) for p in raw_paths] if isinstance(raw_paths, list) else []
        )
        return DiffScopeViolationError(
            status,
            code,
            message,
            violated_paths=violated_paths,
            request_id=request_id,
            trace_id=trace_id,
            retryable=retryable,
            body=parsed_body,
        )

    return PlatformError(
        status,
        code,
        message,
        request_id=request_id,
        trace_id=trace_id,
        retryable=retryable,
        body=parsed_body,
    )


def _parse_retry_after_seconds(value: str | None) -> float | None:
    if not value:
        return None
    raw = value.strip()
    if not raw:
        return None
    secs: float | None = None
    try:
        secs = float(raw)
    except ValueError:
        secs = None
    if secs is not None and math.isfinite(secs):
        return max(0.0, secs)
    try:
        dt = email.utils.parsedate_to_datetime(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return max(0.0, dt.timestamp() - time.time())
    except (TypeError, ValueError, OverflowError):
        return None


def _compute_retry_delay_s(
    attempt: int,
    retry_after_header: str | None,
    base_delay_s: float,
    max_delay_s: float,
) -> float:
    retry_after = _parse_retry_after_seconds(retry_after_header)
    if retry_after is not None:
        return min(retry_after, max_delay_s)
    exp = min(max_delay_s, base_delay_s * (2**attempt))
    if exp <= 0.0:
        return 0.0
    return exp * random.uniform(0.5, 1.0)


def _url_origin(url: str) -> tuple[str, str, int | None]:
    parts = urllib.parse.urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    port = parts.port
    if port is None:
        port = 443 if scheme == "https" else (80 if scheme == "http" else None)
    return (scheme, host, port)


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Strip sensitive auth headers when following cross-origin HTTP redirects."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None
        if _url_origin(req.full_url) != _url_origin(new_req.full_url):
            for header_name in list(new_req.headers.keys()):
                if header_name.lower() in _SENSITIVE_REDIRECT_HEADERS:
                    del new_req.headers[header_name]
            for header_name in list(new_req.unredirected_hdrs.keys()):
                if header_name.lower() in _SENSITIVE_REDIRECT_HEADERS:
                    del new_req.unredirected_hdrs[header_name]
        return new_req


_SAFE_OPENER = urllib.request.build_opener(_SafeRedirectHandler())


def _get_safe_opener() -> urllib.request.OpenerDirector:
    cafile = os.environ.get("SSL_CERT_FILE", "").strip() or None
    if not cafile:
        return _SAFE_OPENER
    ctx = ssl.create_default_context(cafile=cafile)
    return urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        _SafeRedirectHandler(),
    )


def _open_with_retries(
    *,
    method: str,
    url: str,
    build_headers: Callable[[], dict[str, str]],
    data: bytes | None,
    timeout_s: float,
    max_retries: int,
    retry_base_delay_s: float,
    retry_max_delay_s: float,
    idempotency_key: str | None = None,
    idempotent: bool = False,
) -> Any:
    upper_method = method.upper()
    is_safe_method = upper_method in IDEMPOTENT_METHODS
    effective_idem_key: str | None = idempotency_key
    if effective_idem_key is None and idempotent and upper_method in MUTATING_METHODS:
        effective_idem_key = str(uuid.uuid4())

    attempt = 0
    while True:
        req_headers = build_headers()
        has_header_idem = any(
            k.lower() == "idempotency-key" and bool(v)
            for k, v in req_headers.items()
        )
        if effective_idem_key and not has_header_idem:
            req_headers["Idempotency-Key"] = effective_idem_key
        can_retry = (
            is_safe_method
            or bool(effective_idem_key)
            or has_header_idem
            or idempotent
        )
        req = urllib.request.Request(
            url,
            data=data,
            headers=req_headers,
            method=upper_method,
        )
        try:
            return _get_safe_opener().open(req, timeout=timeout_s)
        except urllib.error.HTTPError as exc:
            try:
                raw = exc.read().decode("utf-8", errors="replace")
                headers = exc.headers
                status = exc.code
            finally:
                exc.close()
            if can_retry and status in RETRYABLE_STATUS_CODES and attempt < max_retries:
                retry_after = headers.get("Retry-After") if headers is not None else None
                delay = _compute_retry_delay_s(
                    attempt, retry_after, retry_base_delay_s, retry_max_delay_s
                )
                if delay > 0.0:
                    time.sleep(delay)
                attempt += 1
                continue
            raise _parse_error_response(status, raw, headers) from exc


def _iter_sse_events(resp: Any) -> Iterator[dict[str, Any]]:
    with resp:
        event_name = "message"
        event_id: str | None = None
        data_lines: list[str] = []
        for raw_line in resp:
            line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
            if line == "":
                if data_lines:
                    ev: dict[str, Any] = {
                        "event": event_name,
                        "data": "\n".join(data_lines),
                    }
                    if event_id is not None:
                        ev["id"] = event_id
                    yield ev
                event_name = "message"
                event_id = None
                data_lines = []
                continue
            if line.startswith(":"):
                continue
            if line.startswith("event:"):
                event_name = line[6:].strip() or "message"
            elif line.startswith("data:"):
                val = line[5:]
                data_lines.append(val[1:] if val.startswith(" ") else val)
            elif line.startswith("id:"):
                event_id = line[3:].strip()
        if data_lines:
            ev = {"event": event_name, "data": "\n".join(data_lines)}
            if event_id is not None:
                ev["id"] = event_id
            yield ev


def _iter_cursor_pages(
    fetch_page: Callable[[str | None], dict[str, Any]],
    items_keys: str | tuple[str, ...],
    *,
    cursor: str | None = None,
) -> Iterator[dict[str, Any]]:
    keys = (items_keys,) if isinstance(items_keys, str) else items_keys
    seen_cursors: set[str] = set()
    current_cursor = cursor
    while True:
        resp = fetch_page(current_cursor)
        data = resp.get("data") if isinstance(resp.get("data"), dict) else resp
        if isinstance(data, dict):
            for key in keys:
                items = data.get(key)
                if isinstance(items, list):
                    for item in items:
                        yield item
            next_cur = data.get("next_cursor")
        else:
            next_cur = None
        if not isinstance(next_cur, str) or not next_cur or next_cur in seen_cursors:
            break
        seen_cursors.add(next_cur)
        current_cursor = next_cur


def _extract_sandbox_id(payload: Any) -> str:
    if isinstance(payload, dict):
        for key in ("sandbox_id", "child_sandbox_id"):
            val = payload.get(key)
            if isinstance(val, str) and val:
                return val
        sb = payload.get("sandbox")
        if isinstance(sb, dict) and isinstance(sb.get("sandbox_id"), str) and sb["sandbox_id"]:
            return sb["sandbox_id"]
        data = payload.get("data")
        if isinstance(data, dict):
            for key in ("sandbox_id", "child_sandbox_id"):
                val = data.get(key)
                if isinstance(val, str) and val:
                    return val
            sb = data.get("sandbox")
            if isinstance(sb, dict) and isinstance(sb.get("sandbox_id"), str) and sb["sandbox_id"]:
                return sb["sandbox_id"]
    raise ValueError("unable to extract sandbox_id from gateway response")


def _normalize_exec_result(payload: Any) -> dict[str, Any]:
    obj = payload if isinstance(payload, dict) else {}
    nested = obj.get("data")
    data = nested if isinstance(nested, dict) else obj
    exit_code = data.get("exit_code")
    if not isinstance(exit_code, int):
        exit_code = data.get("exitCode") if isinstance(data.get("exitCode"), int) else 0
    stdout = data.get("stdout") if isinstance(data.get("stdout"), str) else ""
    stderr = data.get("stderr") if isinstance(data.get("stderr"), str) else ""
    return {
        "exit_code": exit_code,
        "stdout": stdout,
        "stderr": stderr,
        "raw": payload,
    }


def _format_sandbox_preview_host(base_url: str, sandbox_id: str, port: int = 3000) -> str:
    if not isinstance(base_url, str) or not base_url.strip():
        raise ValueError("base_url must be a non-empty valid URL for sandbox preview host")
    parsed = urllib.parse.urlsplit(base_url)
    netloc = parsed.netloc
    if not parsed.scheme or not netloc:
        raise ValueError(f"invalid base_url for sandbox preview host: {base_url!r}")
    for prefix in ("platform-api.", "api."):
        if netloc.startswith(prefix):
            netloc = netloc[len(prefix) :]
            break
    return f"{port}-{sandbox_id}.{netloc}"


def _normalize_platform_identity(
    platform_identity: dict[str, Any] | bool | None,
) -> dict[str, Any] | None:
    if platform_identity is None:
        return None
    if isinstance(platform_identity, bool):
        return {"enabled": platform_identity}
    out: dict[str, Any] = {"enabled": bool(platform_identity.get("enabled", True))}
    role = platform_identity.get("role")
    if role is not None:
        out["role"] = str(role)
    caps = platform_identity.get("capabilities")
    if caps is not None:
        out["capabilities"] = [str(c) for c in caps]
    projs = platform_identity.get(
        "project_ids", platform_identity.get("projectIds")
    )
    if projs is not None:
        out["project_ids"] = [str(p) for p in projs]
    env_tier = platform_identity.get(
        "env_tier", platform_identity.get("envTier")
    )
    if env_tier is not None:
        out["env_tier"] = str(env_tier)
    return out


def _resolve_env_connection(
    *,
    api_key: str | None = None,
    bearer_token: str | None = None,
    base_url: str | None = None,
    api_url: str | None = None,
    org_id: str | None = None,
    traceparent: str | None = None,
) -> tuple[str, str | None, str | None, str | None]:
    auth_mode = os.environ.get("UPSTM_AUTH_MODE", "").strip().lower()
    explicit_token = api_key or bearer_token
    if explicit_token is not None:
        resolved_token: str | None = explicit_token
    elif auth_mode == "host_proxy":
        resolved_token = None
    else:
        resolved_token = (
            os.environ.get("UPSTM_API_KEY", "").strip()
            or os.environ.get("UPSTM_TOKEN", "").strip()
            or os.environ.get("UPSTM_BEARER_TOKEN", "").strip()
            or None
        )
    resolved_url = (
        base_url
        or api_url
        or os.environ.get("UPSTM_API_URL", "").strip()
        or DEFAULT_API_URL
    )
    resolved_org = (
        org_id
        or os.environ.get("UPSTM_ORG_ID", "").strip()
        or os.environ.get("UPSTM_ORG", "").strip()
        or None
    )
    resolved_traceparent: str | None = None
    if traceparent is not None:
        resolved_traceparent = _normalize_traceparent(traceparent)
    else:
        env_tp = os.environ.get("TRACEPARENT", "").strip()
        if _extract_trace_id_from_traceparent(env_tp) is not None:
            resolved_traceparent = _normalize_traceparent(env_tp)
    return resolved_url, resolved_token, resolved_org, resolved_traceparent


def _optional_org_id(org_id: str | None, client_org_id: str) -> str | None:
    return org_id or client_org_id or None


def _consume_exec_frames(raw: bytes) -> list[dict[str, Any]]:
    text = raw.decode("utf-8")
    frames = [json.loads(line) for line in text.splitlines() if line.strip()]
    saw_exit = False
    for frame in frames:
        if not isinstance(frame, dict):
            continue
        if frame.get("type") == "error":
            code = frame.get("code")
            msg = frame.get("message") or frame.get("error") or frame.get("data")
            raise PlatformError(
                status=500,
                code=code if isinstance(code, str) and code else "exec_stream_error",
                message=msg if isinstance(msg, str) and msg else "exec stream error",
                retryable=False,
                body=json.dumps(frame),
            )
        exit_code = frame.get("exit_code")
        if (
            frame.get("type") == "exit"
            and isinstance(exit_code, int)
            and not isinstance(exit_code, bool)
        ):
            saw_exit = True
    if not saw_exit:
        raise PlatformError(
            status=502,
            code="exec_stream_incomplete",
            message="exec stream ended without an exit frame",
            retryable=False,
        )
    return frames


class _PlatformClientBase:
    """Typing-only structural contract for PlatformClient domain mixins."""

    if TYPE_CHECKING:
        base_url: str
        org_id: str
        region: str | None
        timeout_s: float
        traceparent: str | None

        def _resolve_org_id(self, org_id: str | None = None) -> str: ...
        def _resolve_bearer(self) -> str | None: ...
        def _user_agent(self) -> str: ...
        def _open(self, *args: Any, **kwargs: Any) -> Any: ...
        def _exec_http_timeout_s(
            self, timeout_ms: int, wait_ports_timeout_ms: int | None = None
        ) -> float: ...
        def _request_raw(self, *args: Any, **kwargs: Any) -> bytes: ...
        def _request_json_with_headers(
            self, *args: Any, **kwargs: Any
        ) -> tuple[Any, Any]: ...
        def _request_json(self, *args: Any, **kwargs: Any) -> Any: ...
        def _request_json_page(self, *args: Any, **kwargs: Any) -> dict[str, Any]: ...
        def _list_org_resource_page(
            self, *args: Any, **kwargs: Any
        ) -> dict[str, Any]: ...
        def _paginate_header_cursor(
            self, *args: Any, **kwargs: Any
        ) -> Iterator[dict[str, Any]]: ...
        def get_otlp_sink(self, org_id: str | None = None) -> dict[str, Any]: ...
        def list_volumes(self, *args: Any, **kwargs: Any) -> dict[str, Any]: ...
        def list_webhooks(self, *args: Any, **kwargs: Any) -> dict[str, Any]: ...
        def list_preview_domains(self, *args: Any, **kwargs: Any) -> dict[str, Any]: ...
        def list_registry_credentials(
            self, *args: Any, **kwargs: Any
        ) -> dict[str, Any]: ...
