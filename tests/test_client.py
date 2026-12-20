import hashlib
import hmac
import http.server
import json
import os
import re
import sys
import threading
import time
import unittest
import urllib.parse
import uuid

_SDK_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _SDK_ROOT not in sys.path:
    sys.path.insert(0, _SDK_ROOT)

from upstm import (
    DEFAULT_USER_AGENT,
    SDK_VERSION,
    SHORT_WAIT_THRESHOLD_MS,
    PlatformClient,
    PlatformError,
    RuntimeClient,
    Sandbox,
    SwarmHandle,
    WebhookVerificationError,
    parse_sandbox_id,
    sign_edge_mac,
    verify_webhook_signature,
)
from upstm.client import _format_sandbox_preview_host


def _sign_webhook(secret: bytes, timestamp: int | str, payload: bytes) -> str:
    msg = f"v1:{timestamp}:".encode("utf-8") + payload
    return "sha256=" + hmac.new(secret, msg, hashlib.sha256).hexdigest()


class _MockGatewayHandler(http.server.BaseHTTPRequestHandler):
    seen_auth: list[str] = []
    seen_idempotency_keys: list[tuple[str, str, str | None]] = []
    seen_paths: list[str] = []
    retry_attempts: dict[str, int] = {}

    def log_message(self, format, *args):  # noqa: A002
        pass

    def _record_meta(self, method: str) -> None:
        self.__class__.seen_paths.append(f"{method} {self.path}")
        self.__class__.seen_idempotency_keys.append(
            (method, self.path, self.headers.get("Idempotency-Key"))
        )

    def _send_json(
        self, code: int, obj: object, headers: dict[str, str] | None = None
    ) -> None:
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        self._record_meta("GET")
        auth = self.headers.get("Authorization", "")
        if auth:
            self.__class__.seen_auth.append(auth)

        parsed_url = urllib.parse.urlparse(self.path)
        p = parsed_url.path
        qs = urllib.parse.parse_qs(parsed_url.query)

        if p == "/healthz":
            self._send_json(
                200,
                {"result": "health", "data": {"gateway_id": "gw-1", "stateless": True}},
            )
            return
        if p == "/v1/openapi.json":
            self._send_json(200, {"openapi": "3.1.0", "paths": {"/v1/sandboxes": {}}})
            return
        if p == "/v1/events/stream":
            raw = (
                b": connected\n\n"
                b"id: 1\nevent: runs.org-acme.submitted\n"
                b'data: {"seq":1,"work_id":"wk-1"}\n\n'
                b": keepalive\n\n"
                b"id: 2\nevent: runs.org-acme.completed\n"
                b'data: {"seq":2,\n'
                b'data: "status":"ok"}\n\n'
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if p == "/v1/runs":
            cur = qs.get("cursor", [None])[0]
            if cur is None and qs.get("limit") == ["1"]:
                self._send_json(
                    200,
                    {"runs": [{"work_id": "wk-1"}], "next_cursor": "run-c1"},
                )
            elif cur == "run-c1":
                self._send_json(
                    200,
                    {"runs": [{"work_id": "wk-2"}], "next_cursor": None},
                )
            else:
                self._send_json(200, {"runs": [], "next_cursor": None})
            return
        if p == "/v1/runs/fail-canonical":
            self._send_json(
                404,
                {
                    "code": "run_not_found",
                    "message": "run does not exist",
                    "request_id": "req-rt-404",
                    "retryable": False,
                    "error": {
                        "code": "run_not_found",
                        "message": "run does not exist",
                        "request_id": "req-rt-404",
                        "retryable": False,
                    },
                },
            )
            return
        if p.startswith("/v1/runs/"):
            self._send_json(200, {"work_id": urllib.parse.unquote(p.split("/")[-1])})
            return
        if p.startswith("/v1/sandboxes"):
            if self.headers.get("User-Agent") != DEFAULT_USER_AGENT:
                self.send_response(403)
                self.end_headers()
                return
            if (
                self.headers.get("Authorization") == "Bearer upk_py_rest"
                and self.headers.get("X-Upstm-Org-Id") == "org-acme"
            ):
                if p == "/v1/sandboxes":
                    cur = qs.get("cursor", [None])[0]
                    if qs.get("limit") == ["1"] and cur is None:
                        self._send_json(
                            200,
                            {
                                "result": "sandboxes",
                                "data": {
                                    "sandboxes": [{"sandbox": {"sandbox_id": "sb-1"}}],
                                    "unreachable_cells": [],
                                    "next_cursor": "sb-c1",
                                },
                            },
                        )
                    elif cur == "sb-c1":
                        self._send_json(
                            200,
                            {
                                "result": "sandboxes",
                                "data": {
                                    "sandboxes": [{"sandbox": {"sandbox_id": "sb-2"}}],
                                    "unreachable_cells": [],
                                    "next_cursor": None,
                                },
                            },
                        )
                    else:
                        self._send_json(
                            200,
                            {
                                "result": "sandboxes",
                                "data": {
                                    "sandboxes": [],
                                    "unreachable_cells": [],
                                    "next_cursor": None,
                                },
                            },
                        )
                elif p.endswith("/files"):
                    if qs.get("stat") == ["1"]:
                        self._send_json(
                            200, {"path": qs["path"][0], "size": 12, "is_dir": False}
                        )
                    elif qs.get("list") == ["1"]:
                        self._send_json(
                            200,
                            {"path": qs["path"][0], "entries": [{"name": "a.txt"}]},
                        )
                    else:
                        raw = b"file-bytes"
                        self.send_response(200)
                        self.send_header("Content-Type", "application/octet-stream")
                        self.send_header("Content-Length", str(len(raw)))
                        self.end_headers()
                        self.wfile.write(raw)
                elif p.endswith("/serial"):
                    self._send_json(
                        200,
                        {
                            "sandbox_id": p.split("/")[3],
                            "content": "boot ok\n",
                            "truncated": False,
                        },
                    )
                elif p.endswith("/metrics"):
                    self._send_json(200, {"cpu_pct": 12.5, "mem_mib": 128})
                elif p.endswith("/previews"):
                    self._send_json(
                        200,
                        {"sandbox_id": p.split("/")[3], "previews": [{"port": 3000}]},
                    )
                else:
                    sb = p.split("/")[-1]
                    self._send_json(
                        200,
                        {
                            "result": "sandbox_detail",
                            "data": {"cell_id": "fsn01", "sandbox": {"sandbox_id": sb}},
                        },
                    )
                return
        if self.path.startswith("/v1/signed/sandboxes/") and "/files?" in self.path:
            assert "path" in qs and "token" in qs
            raw = b"signed-bytes"
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if p.startswith("/v1/templates/registry-credentials"):
            self._send_json(
                200, {"credentials": [{"registry": "ghcr.io", "username": "bot"}]}
            )
            return
        if p.startswith("/v1/templates"):
            if p == "/v1/templates":
                cur = qs.get("cursor", [None])[0]
                if cur == "retry429":
                    count = self.__class__.retry_attempts.get("429", 0) + 1
                    self.__class__.retry_attempts["429"] = count
                    if count <= 2:
                        self._send_json(
                            429,
                            {
                                "code": "rate_limited",
                                "message": "slow down",
                                "request_id": f"req-429-{count}",
                                "retryable": True,
                                "error": {
                                    "code": "rate_limited",
                                    "message": "slow down",
                                    "request_id": f"req-429-{count}",
                                    "retryable": True,
                                },
                            },
                            headers={"Retry-After": "0.02"},
                        )
                        return
                    self._send_json(200, {"templates": [{"template_id": "tpl-ok"}], "next_cursor": None})
                    return
                if cur == "exhaust503":
                    count = self.__class__.retry_attempts.get("exhaust503", 0) + 1
                    self.__class__.retry_attempts["exhaust503"] = count
                    self._send_json(
                        503,
                        {
                            "code": "service_unavailable",
                            "message": "still unavailable",
                            "request_id": f"req-503-{count}",
                            "retryable": True,
                        },
                    )
                    return
                if qs.get("limit") == ["1"] and cur is None:
                    self._send_json(
                        200,
                        {
                            "templates": [{"template_id": "tpl-1"}],
                            "next_cursor": "tpl-c1",
                        },
                    )
                elif cur == "tpl-c1":
                    self._send_json(
                        200,
                        {"templates": [{"template_id": "tpl-2"}], "next_cursor": None},
                    )
                else:
                    self._send_json(
                        200, {"templates": [{"template_id": "tpl-1"}], "next_cursor": None}
                    )
            elif p.endswith("/builds"):
                self._send_json(200, {"builds": [{"build_id": "bld-1"}]})
            elif p.endswith("/logs"):
                if "text/event-stream" in self.headers.get("Accept", ""):
                    raw = (
                        b"data: step 1 ok\n\n"
                        b'event: status\ndata: {"status": "succeeded"}\n\n'
                        b"event: done\ndata: {}\n\n"
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                else:
                    self._send_json(
                        200, {"build_id": p.split("/")[-2], "logs": ["step 1 ok"]}
                    )
            elif "/builds/" in p:
                self._send_json(
                    200, {"build_id": p.split("/")[-1], "status": "succeeded"}
                )
            else:
                self._send_json(
                    200, {"template_id": urllib.parse.unquote(p.split("/")[-1])}
                )
            return
        if p.startswith("/v1/builds/") and p.endswith("/logs"):
            if "text/event-stream" in self.headers.get("Accept", ""):
                raw = (
                    b"data: step 1 ok\n\n"
                    b'event: status\ndata: {"status": "succeeded"}\n\n'
                    b"event: done\ndata: {}\n\n"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            else:
                self._send_json(
                    200, {"build_id": p.split("/")[3], "logs": ["step 1 ok"]}
                )
            return
        if p.startswith("/v1/orgs/"):
            if p.endswith("/preview-domains"):
                self._send_json(200, {"domains": [{"hostname": "app.example.com"}]})
            elif p.endswith("/webhooks"):
                cur = qs.get("cursor", [None])[0]
                if qs.get("limit") == ["1"] and cur is None:
                    self._send_json(
                        200,
                        {"webhooks": [{"webhook_id": "wh-1"}], "next_cursor": "wh-c1"},
                    )
                elif cur == "wh-c1":
                    self._send_json(
                        200,
                        {"webhooks": [{"webhook_id": "wh-2"}], "next_cursor": None},
                    )
                else:
                    self._send_json(
                        200, {"webhooks": [{"webhook_id": "wh-1"}], "next_cursor": None}
                    )
            elif p.endswith("/deliveries"):
                cur = qs.get("cursor", [None])[0]
                if cur is None:
                    self._send_json(
                        200,
                        {
                            "deliveries": [
                                {"outbox_id": 10, "status": "dlq", "http_status": 502}
                            ],
                            "next_cursor": "del-c1",
                        },
                    )
                else:
                    self._send_json(
                        200,
                        {
                            "deliveries": [
                                {"outbox_id": 9, "status": "delivered", "http_status": 200}
                            ],
                            "next_cursor": None,
                        },
                    )
            elif p.endswith("/audit"):
                cur = qs.get("cursor", [None])[0]
                if cur is None:
                    self._send_json(
                        200,
                        {
                            "events": [{"event_id": "ev-1"}],
                            "platform_events": [{"event_id": "pev-1"}],
                            "next_cursor": "aud-c1",
                        },
                    )
                else:
                    self._send_json(
                        200,
                        {
                            "events": [{"event_id": "ev-2"}],
                            "platform_events": [],
                            "next_cursor": None,
                        },
                    )
            elif p.endswith("/abac-policies"):
                self._send_json(
                    200,
                    {
                        "org_id": urllib.parse.unquote(p.split("/")[3]),
                        "enforce_permit_mode": False,
                        "rules": [
                            {
                                "id": "rule-allow-admin",
                                "effect": "permit",
                                "roles": ["admin"],
                            }
                        ],
                    },
                )
            elif p.endswith("/otlp-sink"):
                self._send_json(
                    200,
                    {
                        "org_id": urllib.parse.unquote(p.split("/")[3]),
                        "endpoint_url": "https://otel.acme.test/v1/traces",
                        "enabled": True,
                        "header_names": ["Authorization"],
                        "max_batches_per_sec": 50,
                        "burst_batches": 100,
                        "max_bytes_per_sec": 1048576,
                        "burst_bytes": 2097152,
                        "updated_at": 1765000000,
                        "updated_by": "usr-py",
                    },
                )
            elif p.endswith("/security"):
                self._send_json(
                    200,
                    {
                        "org_id": urllib.parse.unquote(p.split("/")[3]),
                        "default_region": "euc",
                        "allowed_regions": ["euc"],
                        "fallback_regions": ["fsn"],
                        "compat_class": "x86_64-amd-genoa",
                        "kms_provider": "k8s_secret",
                        "kms_key_id": "k8s-local",
                        "active_dek_version": 1,
                        "deleted_at": None,
                    },
                )
            return
        if p == "/v1/federation/regions":
            if qs.get("mode") == ["retry429"]:
                count = self.__class__.retry_attempts.get("429", 0) + 1
                self.__class__.retry_attempts["429"] = count
                if count <= 2:
                    self._send_json(
                        429,
                        {
                            "code": "rate_limited",
                            "message": "slow down",
                            "request_id": f"req-429-{count}",
                            "retryable": True,
                            "error": {
                                "code": "rate_limited",
                                "message": "slow down",
                                "request_id": f"req-429-{count}",
                                "retryable": True,
                            },
                        },
                        headers={"Retry-After": "0.02"},
                    )
                    return
            self._send_json(200, {"regions": [{"region": "fsn", "healthy": True}]})
            return
        if p == "/v1/admin/audit-partitions":
            self._send_json(
                200, {"partitions": [{"name": "audit_2026_12", "month": "2026-12"}]}
            )
            return
        if p.startswith("/v1/volumes"):
            if p == "/v1/volumes":
                cur = qs.get("cursor", [None])[0]
                if qs.get("limit") == ["1"] and cur is None:
                    self._send_json(
                        200,
                        {"volumes": [{"volume_id": "vol-1"}], "next_cursor": "vol-c1"},
                    )
                elif cur == "vol-c1":
                    self._send_json(
                        200,
                        {"volumes": [{"volume_id": "vol-2"}], "next_cursor": None},
                    )
                else:
                    self._send_json(
                        200, {"volumes": [{"volume_id": "vol-py"}], "next_cursor": None}
                    )
            else:
                self._send_json(
                    200,
                    {"volume": {"volume_id": urllib.parse.unquote(p.split("/")[-1])}},
                )
            return
        if p == "/v1/sandboxes":
            org = self.headers["X-Upstm-Org-Id"]
            rid = self.headers["X-Request-Id"]
            ts = int(self.headers["X-Upstm-Edge-Ts"])
            mac = self.headers["X-Upstm-Edge-Mac"]
            expected = sign_edge_mac(b"sdk-secret", org, rid, ts)
            if mac != expected:
                self.send_response(401)
                self.end_headers()
                return
            self._send_json(
                200,
                {
                    "result": "sandboxes",
                    "data": {"sandboxes": [], "unreachable_cells": []},
                },
            )
            return
        self._send_json(
            404,
            {
                "code": "not_found",
                "message": "route not found",
                "request_id": "req-404",
                "retryable": False,
                "error": {
                    "code": "not_found",
                    "message": "route not found",
                    "request_id": "req-404",
                    "retryable": False,
                },
            },
        )

    def do_PUT(self):  # noqa: N802
        self._record_meta("PUT")
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        parsed_url = urllib.parse.urlparse(self.path)
        p = parsed_url.path
        qs = urllib.parse.parse_qs(parsed_url.query)
        if p.startswith("/v1/sandboxes/") and p.endswith("/files"):
            assert self.headers.get("Content-Type") == "application/octet-stream"
            assert "path" in qs
            self._send_json(
                200, {"written": True, "path": qs["path"][0], "bytes": len(raw)}
            )
            return
        if p.startswith("/v1/signed/sandboxes/") and p.endswith("/files"):
            assert "path" in qs and "token" in qs
            self._send_json(
                200, {"written": True, "path": qs["path"][0], "bytes": len(raw)}
            )
            return
        if p.startswith("/v1/orgs/") and p.endswith("/abac-policies"):
            payload = json.loads(raw.decode() or "{}")
            self._send_json(200, {"updated": True, "rules": payload.get("rules", [])})
            return
        if p.startswith("/v1/orgs/") and p.endswith("/otlp-sink"):
            payload = json.loads(raw.decode() or "{}")
            headers = payload.get("headers")
            self._send_json(
                200,
                {
                    "org_id": urllib.parse.unquote(p.split("/")[3]),
                    "endpoint_url": payload["endpoint_url"],
                    "enabled": payload.get("enabled", True),
                    "header_names": sorted(headers.keys()) if isinstance(headers, dict) else ["Authorization"],
                    "max_batches_per_sec": payload.get("max_batches_per_sec", 50),
                    "burst_batches": payload.get("burst_batches", 100),
                    "max_bytes_per_sec": payload.get("max_bytes_per_sec", 1048576),
                    "burst_bytes": payload.get("burst_bytes", 2097152),
                    "updated_at": 1765000001,
                    "updated_by": "usr-py",
                },
            )
            return
        if p.startswith("/v1/orgs/") and p.endswith("/security"):
            payload = json.loads(raw.decode() or "{}")
            next_dek = 2 if payload.get("rotate_dek") else 1
            self._send_json(
                200,
                {
                    "policy": {
                        "org_id": urllib.parse.unquote(p.split("/")[3]),
                        "default_region": payload.get("default_region", "euc"),
                        "allowed_regions": payload.get("allowed_regions", ["euc"]),
                        "fallback_regions": payload.get("fallback_regions", []),
                        "compat_class": payload.get("compat_class")
                        if "compat_class" in payload
                        else "x86_64-amd-genoa",
                        "kms_provider": payload.get("kms_provider", "k8s_secret"),
                        "kms_key_id": payload.get("kms_key_id", "k8s-local"),
                        "active_dek_version": next_dek,
                        "deleted_at": None,
                    },
                    "active_dek_version": next_dek,
                    "dek_kek_version": "kek-v2",
                },
            )
            return
        self.send_response(404)
        self.end_headers()

    def do_DELETE(self):  # noqa: N802
        self._record_meta("DELETE")
        parsed_url = urllib.parse.urlparse(self.path)
        p = parsed_url.path
        qs = urllib.parse.parse_qs(parsed_url.query)
        if p.startswith("/v1/sandboxes/") and p.endswith("/files"):
            self._send_json(200, {"deleted": True, "path": qs["path"][0]})
            return
        if p.startswith("/v1/sandboxes/") and p.endswith("/preview/tickets"):
            port = qs.get("port", [None])[0]
            self._send_json(
                200,
                {
                    "ok": True,
                    "port": int(port) if port is not None else None,
                    "revocation_epoch": 2,
                },
            )
            return
        if (
            p.startswith("/v1/sandboxes/")
            and self.headers.get("Authorization") == "Bearer upk_py_rest"
        ):
            self._send_json(200, {"result": "stopped", "data": {"cell_id": "fsn01"}})
            return
        if p.startswith("/v1/templates/registry-credentials/"):
            self._send_json(
                200,
                {"deleted": True, "registry": urllib.parse.unquote(p.split("/")[-1])},
            )
            return
        if p.startswith("/v1/templates/"):
            self._send_json(
                200,
                {"deleted": True, "template_id": urllib.parse.unquote(p.split("/")[-1])},
            )
            return
        if p.startswith("/v1/orgs/") and "/preview-domains/" in p:
            self._send_json(
                200,
                {"deleted": True, "hostname": urllib.parse.unquote(p.split("/")[-1])},
            )
            return
        if p.startswith("/v1/orgs/") and p.endswith("/otlp-sink"):
            self._send_json(200, {"deleted": True})
            return
        if p.startswith("/v1/orgs/") and "/webhooks/" in p:
            wid = urllib.parse.unquote(p.split("/")[-1])
            if wid == "missing-wh":
                self._send_json(
                    404,
                    {
                        "code": "not_found",
                        "message": "webhook not found",
                        "request_id": "req-404",
                        "retryable": False,
                        "error": {
                            "code": "not_found",
                            "message": "webhook not found",
                            "request_id": "req-404",
                            "retryable": False,
                        },
                    },
                )
                return
            self._send_json(
                200,
                {"deleted": True, "webhook_id": wid},
            )
            return
        if p.startswith("/v1/volumes/"):
            self._send_json(
                200,
                {"deleted": True, "volume_id": urllib.parse.unquote(p.split("/")[-1])},
            )
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):  # noqa: N802
        self._record_meta("POST")
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length).decode() or "{}")
        auth = self.headers.get("Authorization", "")
        if auth:
            self.__class__.seen_auth.append(auth)
        if self.path == "/v1/sandboxes":
            assert self.headers.get("User-Agent") == DEFAULT_USER_AGENT
            assert self.headers.get("X-Upstm-Org-Id") == "org-acme"
            self._send_json(
                200,
                {
                    "result": "sandbox_launched",
                    "data": {
                        "cell_id": "fsn01",
                        "sandbox_id": "sb-fsn01-0123456789abcdef0123456789abcdef",
                    },
                },
            )
            return
        if self.path.endswith("/fork"):
            self._send_json(
                200,
                {
                    "sandbox_id": "sb-fsn01-fedcba9876543210fedcba9876543210",
                    "generation_id": payload.get("generation_id"),
                },
            )
            return
        if self.path.endswith("/files/sign"):
            self._send_json(
                200,
                {
                    "url": "/v1/signed/sandboxes/sb/files?path=x&token=tok-1",
                    "token": "tok-1",
                    "expires_at": 9999999999,
                },
            )
            return
        if self.path.endswith("/pause"):
            self._send_json(200, {"status": "paused"})
            return
        if self.path.endswith("/resume"):
            self._send_json(200, {"status": "running", "woken": True})
            return
        if self.path.endswith("/git-cache"):
            self._send_json(200, {"cached": True, "repo_url": payload["repo_url"]})
            return
        if self.path == "/v1/templates/registry-credentials":
            self._send_json(200, {"registry": payload["registry"], "updated": True})
            return
        if self.path == "/v1/storage/gc":
            count = self.__class__.retry_attempts.get("gc_503", 0) + 1
            if payload.get("keep_generation_ids") == ["retry-503"]:
                self.__class__.retry_attempts["gc_503"] = count
                if count == 1:
                    self._send_json(
                        503,
                        {
                            "code": "service_unavailable",
                            "message": "transient upstream",
                            "request_id": "req-503-1",
                            "retryable": True,
                            "error": {
                                "code": "service_unavailable",
                                "message": "transient upstream",
                                "request_id": "req-503-1",
                                "retryable": True,
                            },
                        },
                    )
                    return
                if count == 2:
                    self._send_json(
                        503,
                        {
                            "code": "service_unavailable",
                            "message": "still transient",
                            "request_id": "req-503-2",
                            "retryable": True,
                        },
                    )
                    return
            self._send_json(
                200,
                {
                    "org_id": payload.get("org_id", "org-acme"),
                    "live_generations": len(payload.get("keep_generation_ids", [])),
                    "cold_tier_swept": True,
                    "cold_tier_report": {
                        "live_generations": len(payload.get("keep_generation_ids", [])),
                        "live_chunks": 12,
                        "deleted_keys": 4,
                    },
                    "idem": self.headers.get("Idempotency-Key"),
                },
            )
            return
        if self.path == "/v1/templates":
            self._send_json(
                200,
                {
                    "template_id": payload.get("template_id", "tpl-1"),
                    "name": payload["name"],
                    "default_generation_id": payload.get("default_generation_id"),
                    "visibility": payload.get("visibility"),
                },
            )
            return
        if self.path.startswith("/v1/templates/") and self.path.endswith("/builds"):
            self._send_json(
                200,
                {
                    "build_id": "bld-1",
                    "status": "queued",
                    "inline_files": payload.get("inline_files"),
                },
            )
            return
        if self.path.endswith("/previews"):
            self._send_json(
                200, {"result": "preview_registered", "data": {"port": payload["port"]}}
            )
            return
        if self.path.endswith("/preview/ticket"):
            self._send_json(
                200,
                {
                    "ticket": "ptk-1",
                    "port": payload.get("port", 3000),
                    "ttl_secs": payload.get("ttl_secs", 60),
                    "read_only": payload.get("read_only", False),
                    "embed": payload.get("embed", False),
                },
            )
            return
        if self.path.endswith("/egress"):
            self._send_json(
                200,
                {
                    "result": "egress_configured",
                    "data": {"allow_hosts": payload.get("allow_hosts", [])},
                },
            )
            return
        if self.path.endswith("/egress/rotate"):
            self._send_json(200, {"rotated": True})
            return
        if self.path.startswith("/v1/orgs/") and self.path.endswith("/preview-domains"):
            self._send_json(
                200,
                {"hostname": payload["hostname"], "sandbox_id": payload["sandbox_id"]},
            )
            return
        if self.path.startswith("/v1/orgs/") and self.path.endswith("/webhooks"):
            self._send_json(
                200, {"webhook_id": "wh-1", "endpoint": payload["endpoint"]}
            )
            return
        if self.path.startswith("/v1/orgs/") and self.path.endswith("/test"):
            parts = urllib.parse.urlparse(self.path).path.split("/")
            self._send_json(
                200,
                {
                    "queued": True,
                    "webhook_id": urllib.parse.unquote(parts[-2]),
                    "outbox_id": 42,
                    "event_type": payload.get("event_type"),
                },
            )
            return
        if self.path.startswith("/v1/orgs/") and self.path.endswith("/redeliver"):
            parts = urllib.parse.urlparse(self.path).path.split("/")
            self._send_json(
                200,
                {
                    "redelivered": True,
                    "webhook_id": urllib.parse.unquote(parts[-4]),
                    "delivery_id": urllib.parse.unquote(parts[-2]),
                },
            )
            return
        if self.path.startswith("/v1/orgs/") and self.path.endswith(
            "/abac-policies/evaluate"
        ):
            self._send_json(
                200,
                {
                    "decision": "allow",
                    "matched_policy_id": "rule-allow-admin",
                    "reason": "permit_policy:rule-allow-admin",
                    "ctx": payload,
                },
            )
            return
        if self.path == "/v1/admin/audit-partitions/ensure":
            self._send_json(
                200,
                {"ensured": True, "months_ahead": payload.get("months_ahead", 6)},
            )
            return
        if self.path.endswith("/exec"):
            cmd = payload.get("command") or []
            if cmd == ["fail-503"]:
                count = self.__class__.retry_attempts.get("exec_503", 0) + 1
                self.__class__.retry_attempts["exec_503"] = count
                self._send_json(
                    503,
                    {
                        "code": "service_unavailable",
                        "message": "exec timed out",
                        "request_id": f"req-exec-503-{count}",
                        "retryable": True,
                    },
                )
                return
            self._send_json(
                200,
                {
                    "result": "exec_result",
                    "data": {"cell_id": "fsn01", "exit_code": 0, "stdout": "py-ok"},
                },
            )
            return
        if self.path.endswith("/exec/stream"):
            raw = '{"type":"stdout","data":"py-stream\\n"}\n{"type":"exit","exit_code":0}\n'.encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if self.path.endswith("/checkpoint"):
            self._send_json(
                200,
                {
                    "result": "suspended",
                    "data": {
                        "cell_id": "fsn01",
                        "generation_id": "a" * 32,
                        "slot_released": False,
                    },
                },
            )
            return
        if self.path == "/v1/sandboxes/restore":
            self._send_json(
                200,
                {
                    "result": "sandbox_restored",
                    "data": {
                        "cell_id": "fsn01",
                        "sandbox_id": "sb-fsn01-0123456789abcdef0123456789abcdef",
                    },
                },
            )
            return
        if self.path == "/v1/volumes":
            self._send_json(
                200,
                {
                    "result": "volume",
                    "data": {
                        "cell_id": "fsn01",
                        "volume": {"volume_id": payload["volume_id"]},
                    },
                },
            )
            return
        if self.path.startswith("/v1/volumes/") and self.path.endswith("/attach"):
            self._send_json(
                200, {"result": "volume_attached", "data": {"volume_id": "vol-py"}}
            )
            return
        if self.path.startswith("/v1/volumes/") and self.path.endswith("/detach"):
            self._send_json(
                200,
                {"result": "volume", "data": {"volume": {"head_snapshot": "vol-py-s1"}}},
            )
            return
        if self.path.startswith("/v1/volumes/") and self.path.endswith("/snapshot"):
            self._send_json(
                200,
                {
                    "result": "volume_snapshot_published",
                    "data": {"snapshot_id": payload["snapshot_id"]},
                },
            )
            return
        if self.path.startswith("/v1/volumes/") and self.path.endswith("/branch"):
            self._send_json(
                200,
                {
                    "result": "volume",
                    "data": {"volume": {"volume_id": payload["child_volume_id"]}},
                },
            )
            return
        if self.path == "/v1/runs":
            self._send_json(
                200,
                {
                    "work_id": payload["work_id"],
                    "idempotency_key": payload.get("idempotency_key"),
                },
            )
            return
        if self.path.endswith("/wait/event"):
            self._send_json(
                200,
                {
                    "already_resolved": False,
                    "waitpoint": {"signal_name": payload["signal_name"]},
                },
            )
            return
        if self.path.startswith("/v1/signals/"):
            self._send_json(
                200,
                {
                    "signal": {"signal_name": urllib.parse.unquote(self.path.split("/")[-1])},
                    "woken_runs": [1],
                },
            )
            return
        if self.path.endswith("/batch-fork"):
            self._send_json(
                200,
                {
                    "batch": {"expected_count": len(payload["items"])},
                    "children": payload["items"],
                },
            )
            return
        if self.path.endswith("/prewarm"):
            self._send_json(
                200, {"cells_warmed": ["fsn01", "fsn02"], "failed_cells": []}
            )
            return
        if self.path.endswith("/evacuate"):
            self._send_json(
                200, {"partner_cell_id": "fsn02", "evacuated": [], "failed": []}
            )
            return
        self.send_response(404)
        self.end_headers()


class TestUpstmPythonSdk(unittest.TestCase):
    def test_version_and_user_agent(self) -> None:
        self.assertEqual(SDK_VERSION, "0.1.0a1")
        self.assertEqual(DEFAULT_USER_AGENT, "upstm-python/0.1.0a1")

    def test_sandbox_id_parsing_and_traversal_rejection(self) -> None:
        parsed = parse_sandbox_id("sb-fsn01-0123456789abcdef0123456789abcdef")
        self.assertEqual(parsed.region, "fsn")
        self.assertEqual(parsed.cell_id, "fsn01")
        parsed_byoc = parse_sandbox_id("sb-deu33902-0123456789abcdef0123456789abcdef")
        self.assertEqual(parsed_byoc.region, "deu")
        self.assertEqual(parsed_byoc.cell_id, "deu33902")
        with self.assertRaises(ValueError):
            parse_sandbox_id("../etc/passwd")
        with self.assertRaises(ValueError):
            parse_sandbox_id("sb-FSN01-0123456789abcdef0123456789abcdef")

    def test_edge_hmac_and_http_round_trip(self) -> None:
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockGatewayHandler)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            port = server.server_address[1]
            client = PlatformClient(f"http://127.0.0.1:{port}", "org-acme", "sdk-secret")
            h = client.healthz()
            self.assertTrue(h["data"]["stateless"])
            ws = client.list_sandboxes(region="fsn")
            self.assertEqual(ws["data"]["unreachable_cells"], [])
        finally:
            server.shutdown()
            server.server_close()

    def test_webhook_signature_verification(self) -> None:
        secret = b"whsec_test_secret_123"
        body = b'{"event":"sandbox.paused","sandbox_id":"sb-euc01-123"}'
        now = 1_765_000_500
        sig = _sign_webhook(secret, now - 10, body)

        # Valid standalone + client helper (bytes/str payload, int/str timestamp, upper hex)
        self.assertTrue(
            verify_webhook_signature(
                body, sig, now - 10, secret, tolerance_secs=300, now_secs=now
            )
        )
        self.assertTrue(
            PlatformClient.verify_webhook_signature(
                body.decode("utf-8"),
                sig.upper().replace("SHA256=", "sha256="),
                str(now - 10),
                secret.decode("utf-8"),
                tolerance_secs=300,
                now_secs=now,
            )
        )

        # Expired past and future timestamps fail replay tolerance
        with self.assertRaises(WebhookVerificationError) as old_exc:
            verify_webhook_signature(
                body,
                _sign_webhook(secret, now - 301, body),
                now - 301,
                secret,
                tolerance_secs=300,
                now_secs=now,
            )
        self.assertEqual(old_exc.exception.code, "webhook_timestamp_expired")

        with self.assertRaises(WebhookVerificationError) as fut_exc:
            verify_webhook_signature(
                body,
                _sign_webhook(secret, now + 301, body),
                now + 301,
                secret,
                tolerance_secs=300,
                now_secs=now,
            )
        self.assertEqual(fut_exc.exception.code, "webhook_timestamp_expired")

        # Tampered payload or signature or wrong secret
        with self.assertRaises(WebhookVerificationError) as tam_exc:
            verify_webhook_signature(
                body + b" ", sig, now - 10, secret, tolerance_secs=300, now_secs=now
            )
        self.assertEqual(tam_exc.exception.code, "webhook_signature_invalid")

        with self.assertRaises(WebhookVerificationError):
            verify_webhook_signature(
                body, "sha256=not-hex", now - 10, secret, now_secs=now
            )
        with self.assertRaises(WebhookVerificationError):
            verify_webhook_signature(body, sig, now - 10, "", now_secs=now)

    def test_platform_client_encodes_resource_requests_streams_events_and_paginates_lists(self) -> None:
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockGatewayHandler)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            port = server.server_address[1]
            c = PlatformClient(
                f"http://127.0.0.1:{port}",
                "org-acme",
                bearer_token="upk_py_rest",
                region="fsn",
                retry_base_delay_s=0.01,
                retry_max_delay_s=0.05,
            )
            sb = "sb-fsn01-0123456789abcdef0123456789abcdef"

            # 1. Fork & explicit Idempotency-Key header
            _MockGatewayHandler.seen_idempotency_keys.clear()
            forked = c.fork_sandbox(sb, generation_id="gen-1", idempotency_key="fk-1")
            self.assertEqual(forked["generation_id"], "gen-1")
            self.assertEqual(_MockGatewayHandler.seen_idempotency_keys[-1][2], "fk-1")

            # 2. Files & Pre-Signed URLs
            self.assertEqual(c.read_file(sb, "/workspace/a.txt"), b"file-bytes")
            self.assertEqual(c.stat_file(sb, "/workspace/a.txt")["size"], 12)
            self.assertEqual(c.list_files(sb, "/workspace")["entries"][0]["name"], "a.txt")
            self.assertTrue(c.write_file(sb, "/workspace/a.txt", b"hello", mode="0644")["written"])
            self.assertTrue(c.delete_file(sb, "/workspace/a.txt")["deleted"])
            signed = c.sign_file_url(sb, "/workspace/a.txt", method="GET", ttl_secs=120)
            self.assertEqual(signed["token"], "tok-1")
            self.assertEqual(c.download_signed_file(sb, "/workspace/a.txt", "tok-1"), b"signed-bytes")
            self.assertTrue(c.upload_signed_file(sb, "/workspace/a.txt", "tok-1", b"up")["written"])

            # 3. PTY WS with ?org= query param (including wss:// and org override)
            ws_url = c.pty_ws_url(sb, cols=120, rows=40, session_id="s1", attach=True, cmd=["/bin/sh"])
            self.assertTrue(ws_url.startswith(f"ws://127.0.0.1:{port}/v1/sandboxes/{sb}/tty?"))
            ws_qs = urllib.parse.parse_qs(urllib.parse.urlparse(ws_url).query)
            self.assertEqual(ws_qs["org"], ["org-acme"])
            self.assertEqual(ws_qs["pty"], ["1"])
            self.assertEqual(ws_qs["cols"], ["120"])
            tls_client = PlatformClient("https://platform-api.upstream.build", "org/a b", bearer_token="tok")
            tls_ws = tls_client.pty_ws_url(sb)
            self.assertTrue(tls_ws.startswith(f"wss://platform-api.upstream.build/v1/sandboxes/{sb}/tty?"))
            self.assertIn("org=org%2Fa%20b", tls_ws)
            protos = c.pty_ws_protocols()
            self.assertEqual(protos[1], "upstm.tty.v1")
            self.assertTrue(protos[0].startswith("base64.bearer."))

            # 4. Serial, Metrics & Lifecycle
            self.assertEqual(c.read_serial(sb, max_bytes=1024)["content"], "boot ok\n")
            self.assertEqual(c.get_sandbox_metrics(sb, serial_bytes=512)["mem_mib"], 128)
            self.assertEqual(c.pause_sandbox(sb, reason="idle")["status"], "paused")
            self.assertTrue(c.resume_sandbox(sb)["woken"])
            self.assertTrue(c.git_cache(sb, "https://github.com/octocat/Hello-World.git", ref_name="main")["cached"])

            # 5. Templates & Builds (default_generation_id + visibility)
            self.assertEqual(c.list_templates()["templates"][0]["template_id"], "tpl-1")
            created_tpl = c.create_template(
                "py-dev",
                template_id="tpl-1",
                default_generation_id="c" * 32,
                visibility="org",
            )
            self.assertEqual(created_tpl["template_id"], "tpl-1")
            self.assertEqual(created_tpl["default_generation_id"], "c" * 32)
            self.assertEqual(created_tpl["visibility"], "org")
            self.assertEqual(c.get_template("tpl-1")["template_id"], "tpl-1")
            self.assertEqual(c.list_template_builds("tpl-1")["builds"][0]["build_id"], "bld-1")
            self.assertEqual(c.trigger_template_build("tpl-1", from_image="ubuntu:24.04")["build_id"], "bld-1")
            self.assertEqual(c.get_template_build("tpl-1", "bld-1")["status"], "succeeded")
            self.assertEqual(c.get_build_logs("bld-1")["logs"], ["step 1 ok"])
            self.assertTrue(c.delete_template("tpl-1")["deleted"])

            # 6. Previews & Custom Preview Domains
            self.assertEqual(c.register_preview(sb, 3000)["data"]["port"], 3000)
            tkt = c.mint_preview_ticket(sb, port=3000, ttl_secs=45, read_only=True, embed=True)
            self.assertEqual(tkt["ticket"], "ptk-1")
            self.assertEqual(tkt["ttl_secs"], 45)
            self.assertTrue(tkt["read_only"])
            self.assertTrue(tkt["embed"])
            self.assertEqual(c.revoke_preview_tickets(sb, port=3000)["revocation_epoch"], 2)
            self.assertEqual(c.list_previews(sb)["previews"][0]["port"], 3000)
            self.assertEqual(c.list_preview_domains()["domains"][0]["hostname"], "app.example.com")
            self.assertEqual(c.create_preview_domain("app.example.com", sb, port=3000)["hostname"], "app.example.com")
            self.assertTrue(c.delete_preview_domain("app.example.com")["deleted"])

            # 7. Egress & Secret Rotation
            self.assertEqual(c.configure_egress(sb, allow_hosts=["api.openai.com"])["data"]["allow_hosts"], ["api.openai.com"])
            self.assertTrue(c.rotate_egress_secrets(sb, [{"host": "api.openai.com", "secret_ref": "OPENAI_API_KEY"}])["rotated"])

            # 8. Webhooks + test / deliveries / redeliver
            self.assertEqual(c.list_webhooks()["webhooks"][0]["webhook_id"], "wh-1")
            self.assertEqual(c.create_webhook("https://hooks.example.com/ev", events=["sandbox.paused"])["webhook_id"], "wh-1")
            test_res = c.test_webhook("wh/special", event_type="webhook.test")
            self.assertTrue(test_res["queued"])
            self.assertEqual(test_res["webhook_id"], "wh/special")
            dels = c.list_webhook_deliveries("wh-1", status="dlq", limit=1)
            self.assertEqual(dels["deliveries"][0]["outbox_id"], 10)
            redel = c.redeliver_webhook("wh-1", 10)
            self.assertTrue(redel["redelivered"])
            self.assertEqual(redel["delivery_id"], "10")
            self.assertTrue(c.delete_webhook("wh-1")["deleted"])

            # 10. Volumes CRUD
            self.assertEqual(c.list_volumes()["volumes"][0]["volume_id"], "vol-py")
            self.assertEqual(c.get_volume("vol-py")["volume"]["volume_id"], "vol-py")
            self.assertTrue(c.delete_volume("vol-py")["deleted"])

            # 11. inline_files, SSE stream_build_logs, storage_gc, registry credentials
            bld = c.trigger_template_build(
                "tpl-1",
                from_image="busybox:1.36",
                inline_files={"app/hello.txt": "hi\n"},
            )
            self.assertEqual(bld["inline_files"], {"app/hello.txt": "hi\n"})
            events = list(c.stream_build_logs("bld-1"))
            self.assertEqual(
                events,
                [
                    {"event": "message", "data": "step 1 ok"},
                    {"event": "status", "data": '{"status": "succeeded"}'},
                    {"event": "done", "data": "{}"},
                ],
            )
            gc = c.storage_gc(keep_generation_ids=["gen-1"])
            self.assertEqual(gc["org_id"], "org-acme")
            self.assertEqual(gc["live_generations"], 1)
            self.assertTrue(gc["cold_tier_swept"])
            self.assertEqual(gc["cold_tier_report"]["deleted_keys"], 4)

            # Guest OTLP BYO sink & Org Security/KMS parity
            self.assertEqual(c.get_otlp_sink()["endpoint_url"], "https://otel.acme.test/v1/traces")
            up_sink = c.upsert_otlp_sink(
                "https://otel2.acme.test/v1/traces",
                enabled=True,
                headers={},
                max_batches_per_sec=10,
            )
            self.assertEqual(up_sink["header_names"], [])
            self.assertTrue(c.delete_otlp_sink()["deleted"])

            self.assertEqual(c.get_org_security_policy()["active_dek_version"], 1)
            cleared_compat = c.update_org_security_policy(
                compat_class=None,
                kms_provider="aws_kms",
                kms_key_id="arn:aws:kms:eu-central-1:123:key/k1",
            )
            self.assertIsNone(cleared_compat["policy"]["compat_class"])
            rotated_dek = c.rotate_org_dek()
            self.assertEqual(rotated_dek["active_dek_version"], 2)
            self.assertEqual(c.list_registry_credentials()["credentials"][0]["registry"], "ghcr.io")
            self.assertTrue(c.upsert_registry_credential("ghcr.io", username="bot", token="tok")["updated"])
            self.assertTrue(c.delete_registry_credential("ghcr.io")["deleted"])

            # 12. ABAC policies, federation regions, audit partitions
            self.assertEqual(c.get_abac_policies()["rules"][0]["effect"], "permit")
            self.assertTrue(
                c.set_abac_policies(
                    {"rules": [{"id": "rule-deny-viewer", "effect": "forbid", "roles": ["viewer"]}]}
                )["updated"]
            )
            ev = c.evaluate_abac({"role": "admin", "action": "exec", "resource_type": "sandbox"})
            self.assertEqual(ev["decision"], "allow")
            self.assertEqual(ev["matched_policy_id"], "rule-allow-admin")
            self.assertEqual(ev["ctx"]["action"], "exec")
            self.assertEqual(c.list_federation_regions()["regions"][0]["region"], "fsn")
            self.assertEqual(c.list_audit_partitions()["partitions"][0]["name"], "audit_2026_12")
            self.assertEqual(c.ensure_audit_partitions(months_ahead=9)["months_ahead"], 9)

            # 13. /v1/events/stream SSE + 7 pagination iterators
            sse_stream = list(c.stream_events(subject="runs.org-acme.>", after_seq=0, max_events=2))
            self.assertEqual(
                sse_stream,
                [
                    {
                        "event": "runs.org-acme.submitted",
                        "id": "1",
                        "data": '{"seq":1,"work_id":"wk-1"}',
                    },
                    {
                        "event": "runs.org-acme.completed",
                        "id": "2",
                        "data": '{"seq":2,\n"status":"ok"}',
                    },
                ],
            )
            self.assertEqual(
                [x["sandbox"]["sandbox_id"] for x in c.iter_sandboxes(region="fsn", limit=1)],
                ["sb-1", "sb-2"],
            )
            self.assertEqual(
                [x["volume_id"] for x in c.iter_volumes(region="fsn", limit=1)],
                ["vol-1", "vol-2"],
            )
            self.assertEqual(
                [x["template_id"] for x in c.iter_templates(limit=1)],
                ["tpl-1", "tpl-2"],
            )
            self.assertEqual(
                [x["webhook_id"] for x in c.iter_webhooks(limit=1)],
                ["wh-1", "wh-2"],
            )
            self.assertEqual(
                [x["event_id"] for x in c.iter_org_audit(limit=1)],
                ["ev-1", "pev-1", "ev-2"],
            )
            self.assertEqual(
                [x["work_id"] for x in c.iter_runs(limit=1)],
                ["wk-1", "wk-2"],
            )
            self.assertEqual(
                [x["outbox_id"] for x in c.iter_webhook_deliveries("wh-1")],
                [10, 9],
            )
        finally:
            server.shutdown()
            server.server_close()

    def test_retries_auto_idempotency_url_quoting_and_canonical_errors(self) -> None:
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockGatewayHandler)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            port = server.server_address[1]
            c = PlatformClient(
                f"http://127.0.0.1:{port}",
                "org/space one",
                bearer_token="upk_py_rest",
                retry_base_delay_s=0.01,
                retry_max_delay_s=0.05,
                max_retries=3,
            )

            # 1) 429 Retry-After honored via public method
            _MockGatewayHandler.retry_attempts.clear()
            _MockGatewayHandler.seen_idempotency_keys.clear()
            t0 = time.monotonic()
            tpl_retry = c.list_templates(cursor="retry429")
            elapsed = time.monotonic() - t0
            self.assertEqual(tpl_retry["templates"][0]["template_id"], "tpl-ok")
            self.assertEqual(_MockGatewayHandler.retry_attempts["429"], 3)
            self.assertGreaterEqual(elapsed, 0.03)
            # GET must not receive auto Idempotency-Key
            self.assertIsNone(_MockGatewayHandler.seen_idempotency_keys[-1][2])

            # 1b) 503 retry exhaustion respects max_retries=2 (1 + 2 = 3 attempts)
            _MockGatewayHandler.retry_attempts.clear()
            exhaust_client = PlatformClient(
                f"http://127.0.0.1:{port}",
                "org/space one",
                bearer_token="upk_py_rest",
                retry_base_delay_s=0.005,
                retry_max_delay_s=0.01,
                max_retries=2,
            )
            with self.assertRaises(PlatformError) as ex_503:
                exhaust_client.list_templates(cursor="exhaust503")
            self.assertEqual(_MockGatewayHandler.retry_attempts["exhaust503"], 3)
            self.assertEqual(ex_503.exception.status, 503)
            self.assertEqual(ex_503.exception.code, "service_unavailable")
            self.assertTrue(ex_503.exception.retryable)

            # 2) BUG-111: POST without explicit Idempotency-Key MUST NOT auto-retry on 503
            sb = "sb-fsn01-0123456789abcdef0123456789abcdef"
            _MockGatewayHandler.retry_attempts.clear()
            _MockGatewayHandler.seen_idempotency_keys.clear()
            with self.assertRaises(PlatformError) as exec_err:
                c.exec_sandbox(sb, ["fail-503"])
            self.assertEqual(exec_err.exception.status, 503)
            self.assertEqual(_MockGatewayHandler.retry_attempts.get("exec_503"), 1)
            exec_keys = [
                k for m, p, k in _MockGatewayHandler.seen_idempotency_keys if m == "POST" and p.endswith("/exec")
            ]
            self.assertEqual(exec_keys, [None])

            # 2b) 503 retries on POST WITH explicit Idempotency-Key reuse that exact key
            _MockGatewayHandler.retry_attempts.clear()
            _MockGatewayHandler.seen_idempotency_keys.clear()
            gc_res = c.storage_gc(
                keep_generation_ids=["retry-503"],
                idempotency_key="gc-retry-1",
            )
            self.assertEqual(gc_res["live_generations"], 1)
            self.assertTrue(gc_res["cold_tier_swept"])
            keys = [k for m, p, k in _MockGatewayHandler.seen_idempotency_keys if m == "POST" and p == "/v1/storage/gc"]
            self.assertEqual(keys, ["gc-retry-1"] * 3)

            # 3) Canonical PlatformError parsing on PlatformClient and RuntimeClient
            with self.assertRaises(PlatformError) as gw_err:
                c.delete_webhook("missing-wh")
            self.assertEqual(gw_err.exception.status, 404)
            self.assertEqual(gw_err.exception.code, "not_found")
            self.assertEqual(gw_err.exception.request_id, "req-404")
            self.assertFalse(gw_err.exception.retryable)

            # 4) URL quoting on path segments & query values
            _MockGatewayHandler.seen_paths.clear()
            tpl = c.get_template("tpl/a b?x=1")
            self.assertEqual(tpl["template_id"], "tpl/a b?x=1")
            self.assertIn("GET /v1/templates/tpl%2Fa%20b%3Fx%3D1", _MockGatewayHandler.seen_paths)

            rt = RuntimeClient(f"http://127.0.0.1:{port}", "org/space one")
            run = rt.get_run("wk/1 2")
            self.assertEqual(run["work_id"], "wk/1 2")
            self.assertIn("GET /v1/runs/wk%2F1%202", _MockGatewayHandler.seen_paths)
            rt.list_run_events("wk/1 2", after="a&b")
            self.assertIn("GET /v1/runs/wk%2F1%202/events?after=a%26b", _MockGatewayHandler.seen_paths)
            rt.list_run_events("wk/1 2")
            self.assertIn("GET /v1/runs/wk%2F1%202/events", _MockGatewayHandler.seen_paths)

            with self.assertRaises(PlatformError) as rt_err:
                rt.get_run("fail-canonical")
            self.assertEqual(rt_err.exception.status, 404)
            self.assertEqual(rt_err.exception.code, "run_not_found")
            self.assertEqual(rt_err.exception.message, "run does not exist")
            self.assertEqual(rt_err.exception.request_id, "req-rt-404")
            self.assertFalse(rt_err.exception.retryable)
            self.assertIsInstance(rt_err.exception.body, dict)
        finally:
            server.shutdown()
            server.server_close()

    def test_platform_client_retires_workspace_rpc(self) -> None:
        self.assertFalse(hasattr(PlatformClient, "rpc"))
        for verb in ("launch", "exec", "stop"):
            method = f"{verb}_workspace"
            self.assertFalse(hasattr(PlatformClient, method), method)
        self.assertFalse(hasattr(PlatformClient, "list_workspaces"))
        self.assertTrue(hasattr(PlatformClient, "list_sandboxes"))

    def test_bearer_only_rest_sandboxes_volumes_and_openapi(self) -> None:
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockGatewayHandler)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            port = server.server_address[1]
            client = PlatformClient(
                f"http://127.0.0.1:{port}",
                "org-acme",
                bearer_token="upk_py_rest",
                region="fsn",
            )
            api = client.get_openapi()
            self.assertEqual(api["openapi"], "3.1.0")
            created = client.create_sandbox()
            sb = created["data"]["sandbox_id"]
            self.assertEqual(client.list_sandboxes()["data"]["unreachable_cells"], [])
            self.assertEqual(client.get_sandbox(sb)["data"]["sandbox"]["sandbox_id"], sb)
            self.assertEqual(client.exec_sandbox(sb, ["echo", "ok"])["data"]["stdout"], "py-ok")
            stream = client.exec_sandbox_stream(sb, ["echo", "stream"])
            self.assertEqual(stream[0]["data"], "py-stream\n")
            ckpt = client.checkpoint_sandbox(sb)
            self.assertFalse(ckpt["data"]["slot_released"])
            gen = ckpt["data"]["generation_id"]
            self.assertEqual(client.restore_sandbox(gen)["result"], "sandbox_restored")
            self.assertEqual(client.stop_sandbox(sb)["result"], "stopped")
            self.assertEqual(client.create_volume("vol-py", 2)["result"], "volume")
            self.assertEqual(client.attach_volume("vol-py", sb)["result"], "volume_attached")
            self.assertEqual(client.detach_volume("vol-py", sb)["result"], "volume")
            self.assertEqual(client.snapshot_volume("vol-py", "vol-py-s1")["data"]["snapshot_id"], "vol-py-s1")
            self.assertEqual(client.branch_volume("vol-py", "vol-py-s1", "vol-py-b")["data"]["volume"]["volume_id"], "vol-py-b")
            # Bearer-only callers (edge_secret=None) must send Authorization on exec_sandbox_stream.
            _MockGatewayHandler.seen_auth.clear()
            ws_stream = client.exec_sandbox_stream(sb, ["echo", "stream"])
            self.assertEqual(ws_stream[0]["data"], "py-stream\n")
            self.assertEqual(_MockGatewayHandler.seen_auth, ["Bearer upk_py_rest"])
        finally:
            server.shutdown()
            server.server_close()

    def test_runtime_client_durable_waits_oidc_provider_and_short_wait(self) -> None:
        _MockGatewayHandler.seen_auth.clear()
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockGatewayHandler)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            port = server.server_address[1]
            calls = [0]

            def next_oidc_token() -> str:
                calls[0] += 1
                return f"oidc-tok-{calls[0]}"

            rt = RuntimeClient(
                f"http://127.0.0.1:{port}",
                "org-acme",
                bearer_token_provider=next_oidc_token,
            )
            self.assertEqual(SHORT_WAIT_THRESHOLD_MS, 5000)

            # 1) Local 5s short-wait hold completes locally with zero HTTP round-trips!
            short = rt.wait_for_duration("wk-short", 15, local_short_wait=True)
            self.assertEqual(short["mode"], "short_wait_local")
            self.assertFalse(short["checkpointed"])
            self.assertEqual(calls[0], 0)

            # 2) Idempotent submit + event wait + signal + batch fork + prewarm + evacuate + SSE + pagination
            sub = rt.submit_run("wk-1", "req-1", idempotency_key="idem-1")
            self.assertEqual(sub["idempotency_key"], "idem-1")
            ev = rt.wait_for_event("wk-1", "approval.done")
            self.assertEqual(ev["waitpoint"]["signal_name"], "approval.done")
            sig = rt.emit_signal("approval.done", {"ok": True})
            self.assertEqual(sig["signal"]["signal_name"], "approval.done")
            batch = rt.batch_fork_and_wait("wk-1", [{"work_id": "wk-c1"}, {"work_id": "wk-c2"}])
            self.assertEqual(batch["batch"]["expected_count"], 2)
            pw = rt.prewarm_generation("a" * 32, region="fsn")
            self.assertEqual(len(pw["cells_warmed"]), 2)
            evac = rt.evacuate_cell("fsn01", region="fsn")
            self.assertEqual(evac["partner_cell_id"], "fsn02")
            self.assertEqual(_MockGatewayHandler.seen_auth[0], "Bearer oidc-tok-1")
            self.assertEqual(_MockGatewayHandler.seen_auth[-1], "Bearer oidc-tok-6")

            self.assertEqual(
                [x["work_id"] for x in rt.iter_runs(limit=1)],
                ["wk-1", "wk-2"],
            )
            self.assertEqual(
                [x["event_id"] for x in rt.iter_org_audit(limit=1)],
                ["ev-1", "pev-1", "ev-2"],
            )
            rt_sse = list(rt.stream_events(subject="runs.>", max_events=2))
            self.assertEqual(len(rt_sse), 2)
            self.assertEqual(rt_sse[0]["event"], "runs.org-acme.submitted")
        finally:
            server.shutdown()
            server.server_close()

    def test_cross_origin_redirect_strips_auth_headers(self) -> None:
        received_target_headers: list[dict[str, str]] = []
        received_same_origin_headers: list[dict[str, str]] = []

        class _TargetHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                received_target_headers.append(
                    {k.lower(): v for k, v in self.headers.items()}
                )
                body = json.dumps({"ok": True, "target": "cross-origin"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        target_server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TargetHandler)
        target_port = target_server.server_address[1]
        t_target = threading.Thread(target=target_server.serve_forever, daemon=True)
        t_target.start()

        class _OriginHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                if self.path == "/v1/redirect-cross":
                    self.send_response(302)
                    self.send_header("Location", f"http://127.0.0.1:{target_port}/landed")
                    self.end_headers()
                    return
                if self.path == "/v1/redirect-same":
                    self.send_response(302)
                    self.send_header("Location", "/v1/same-target")
                    self.end_headers()
                    return
                if self.path == "/v1/same-target":
                    received_same_origin_headers.append(
                        {k.lower(): v for k, v in self.headers.items()}
                    )
                    body = json.dumps({"ok": True, "target": "same-origin"}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

        origin_server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _OriginHandler)
        origin_port = origin_server.server_address[1]
        t_origin = threading.Thread(target=origin_server.serve_forever, daemon=True)
        t_origin.start()

        try:
            c = PlatformClient(
                f"http://127.0.0.1:{origin_port}",
                "org-acme",
                edge_secret="secret-edge-key",
                bearer_token="upk_secret_bearer_token",
            )
            extra = {
                "X-Upstm-Api-Key": "upk_secret_api_key",
                "Cookie": "session=secret-cookie",
            }
            cross_res = c._request_json("GET", "/v1/redirect-cross", headers=extra)
            self.assertEqual(cross_res["target"], "cross-origin")
            self.assertEqual(len(received_target_headers), 1)
            hdrs = received_target_headers[0]
            self.assertNotIn("authorization", hdrs)
            self.assertNotIn("x-upstm-api-key", hdrs)
            self.assertNotIn("cookie", hdrs)
            self.assertNotIn("x-upstm-edge-mac", hdrs)
            self.assertNotIn("x-upstm-edge-ts", hdrs)

            same_res = c._request_json("GET", "/v1/redirect-same", headers=extra)
            self.assertEqual(same_res["target"], "same-origin")
            self.assertEqual(len(received_same_origin_headers), 1)
            self.assertEqual(
                received_same_origin_headers[0].get("authorization"),
                "Bearer upk_secret_bearer_token",
            )

            # Stripe webhook helper posts raw JSON with Stripe-Signature header
            class _WhHandler(http.server.BaseHTTPRequestHandler):
                captured: list[tuple[str, str | None, bytes]] = []

                def do_POST(self) -> None:  # noqa: N802
                    length = int(self.headers.get("Content-Length", "0"))
                    body = self.rfile.read(length)
                    _WhHandler.captured.append(
                        (self.path, self.headers.get("Stripe-Signature"), body)
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"received":true,"duplicate":false}')

                def log_message(self, format: str, *args: object) -> None:
                    return

            wh_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _WhHandler)
            wh_thread = threading.Thread(target=wh_srv.serve_forever, daemon=True)
            wh_thread.start()
            try:
                wh_client = PlatformClient(
                    f"http://127.0.0.1:{wh_srv.server_address[1]}",
                    "org-acme",
                )
                wh_res = wh_client.send_stripe_webhook(
                    {"id": "evt_py_1", "type": "invoice.paid", "data": {"object": {}}},
                    "t=1796000000,v1=deadbeef",
                )
                self.assertTrue(wh_res["received"])
                self.assertEqual(_WhHandler.captured[0][0], "/v1/webhooks/stripe")
                self.assertEqual(
                    _WhHandler.captured[0][1], "t=1796000000,v1=deadbeef"
                )
            finally:
                wh_srv.shutdown()
                wh_srv.server_close()
        finally:
            origin_server.shutdown()
            origin_server.server_close()
            target_server.shutdown()
            target_server.server_close()

    def test_sandbox_agent_context_note_and_checkpoint_inspection(self) -> None:
        sb_id = "sb-euc01-abababababababababababababababab"
        gen_id = "aaaabbbbccccddddeeeeffff00001111"
        seen: list[tuple[str, str, dict[str, object] | None]] = []

        class _CkptHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(n).decode("utf-8"))
                seen.append(("POST", self.path, payload))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"sandbox_id": sb_id}).encode("utf-8"))

            def do_GET(self) -> None:  # noqa: N802
                seen.append(("GET", self.path, None))
                if self.path.startswith(f"/v1/sandboxes/{sb_id}/checkpoints?"):
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(
                        json.dumps(
                            {
                                "sandbox_id": sb_id,
                                "checkpoints": [
                                    {
                                        "generation_id": gen_id,
                                        "parent_generation_id": None,
                                        "kind": "checkpoint",
                                        "created_at_unix": 42,
                                        "mount_path": f"/.upstm/checkpoints/{gen_id}",
                                    }
                                ],
                                "next_cursor": None,
                            }
                        ).encode("utf-8")
                    )
                elif (
                    self.path
                    == f"/v1/sandboxes/{sb_id}/checkpoints/{gen_id}/files?path=src%2Flib.rs"
                ):
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.end_headers()
                    self.wfile.write(b"pub fn v() -> u8 { 1 }\n")
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, format: str, *args: object) -> None:
                return

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _CkptHandler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            client = PlatformClient(
                f"http://127.0.0.1:{srv.server_address[1]}",
                "org-acme",
                bearer_token="upk_py_checkpoint",
            )
            sb = Sandbox.create(
                client=client,
                region="euc",
                agent_context_note="Inspect prior generation before patching",
            )
            self.assertEqual(
                seen[0][2]["agent_context_note"],  # type: ignore[index]
                "Inspect prior generation before patching",
            )
            ckpts = sb.list_checkpoints(limit=10)
            self.assertEqual(ckpts["checkpoints"][0]["generation_id"], gen_id)
            txt = sb.read_checkpoint_text(gen_id, "src/lib.rs")
            self.assertEqual(txt, "pub fn v() -> u8 { 1 }\n")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_sandbox_creation_sends_lifecycle_and_batch_fork_reports_partial_success(self) -> None:
        sb_id = "sb-euc01-cacacacacacacacacacacacacacacaca"
        child_id = "sb-euc01-dadadadadadadadadadadadadadadada"
        seen: list[tuple[str, dict[str, object]]] = []

        class _BatchForkHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(n).decode("utf-8"))
                seen.append((self.path, payload))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                if self.path == "/v1/sandboxes":
                    self.wfile.write(json.dumps({"sandbox_id": sb_id}).encode("utf-8"))
                elif self.path == f"/v1/sandboxes/{sb_id}/fork":
                    self.wfile.write(
                        json.dumps(
                            {
                                "parent_sandbox_id": sb_id,
                                "generation_id": "0" * 32,
                                "requested_count": 2,
                                "succeeded_count": 1,
                                "failed_count": 1,
                                "forks": [
                                    {
                                        "index": 0,
                                        "cell_id": "euc01",
                                        "sandbox_id": child_id,
                                        "child_sandbox_id": child_id,
                                        "generation_id": "0" * 32,
                                        "launch_id": "a" * 64,
                                        "slot": 1,
                                        "adopted_gates": 9,
                                        "restore_ms": 12,
                                        "adopt_ms": 8,
                                    }
                                ],
                                "errors": [
                                    {
                                        "index": 1,
                                        "child_sandbox_id": None,
                                        "code": "no_capacity",
                                        "message": "full",
                                        "retryable": True,
                                    }
                                ],
                            }
                        ).encode("utf-8")
                    )
                elif self.path == f"/v1/sandboxes/{sb_id}/exec":
                    self.wfile.write(
                        json.dumps(
                            {"result": "exec_result", "data": {"exit_code": 0, "stdout": "ok"}}
                        ).encode("utf-8")
                    )
                elif self.path == f"/v1/sandboxes/{sb_id}/ports/wait":
                    self.wfile.write(
                        json.dumps(
                            {"ready": True, "ports": [3000, 8080], "elapsed_ms": 14}
                        ).encode("utf-8")
                    )
                else:
                    self.wfile.write(b"{}")

            def log_message(self, format: str, *args: object) -> None:
                return

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _BatchForkHandler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            client = PlatformClient(
                f"http://127.0.0.1:{srv.server_address[1]}",
                "org-acme",
                bearer_token="upk_py_batch",
            )
            sb = Sandbox.create(
                client=client,
                region="euc",
                lifecycle={
                    "on_timeout": "pause",
                    "auto_resume": True,
                    "paused_retention_ms": 86_400_000,
                },
            )
            self.assertEqual(
                seen[0][1]["lifecycle"],
                {
                    "on_timeout": "pause",
                    "auto_resume": True,
                    "paused_retention_ms": 86_400_000,
                },
            )
            batch = sb.fork(count=2, metadata=[{"b": 1}, {"b": 2}])
            self.assertEqual(batch["succeeded_count"], 1)  # type: ignore[index]
            self.assertEqual(batch["failed_count"], 1)  # type: ignore[index]
            self.assertEqual(batch["forks"][0]["sandbox"].sandbox_id, child_id)  # type: ignore[index]
            sb.exec(["node", "srv.js"], wait_for_ports=[3000], wait_ports_timeout_ms=5000)
            self.assertEqual(seen[2][1]["wait_for_ports"], [3000])
            self.assertEqual(seen[2][1]["wait_ports_timeout_ms"], 5000)
            pw = sb.wait_for_ports([3000, 8080], timeout_ms=12000)
            self.assertTrue(pw["ready"])
            self.assertEqual(seen[3][1], {"ports": [3000, 8080], "timeout_ms": 12000})
        finally:
            srv.shutdown()
            srv.server_close()

    def test_host_proxy_clients_omit_bearer_auth_and_sandbox_forwards_identity_options(self) -> None:
        from unittest import mock

        seen: list[tuple[str, str, dict[str, str], Any]] = []
        sb_id = "sb-euc01-acdc0000000000000000000000000081"
        child_id = "sb-euc01-acdc0000000000000000000000000082"

        class _HostProxyHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                seen.append(("GET", self.path, hdrs, None))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"sandboxes":[],"runs":[]}')

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                seen.append(("POST", self.path, hdrs, payload))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                if self.path == "/v1/sandboxes":
                    self.wfile.write(json.dumps({"sandbox_id": sb_id}).encode("utf-8"))
                elif self.path.endswith("/fork"):
                    self.wfile.write(json.dumps({"child_sandbox_id": child_id}).encode("utf-8"))
                else:
                    self.wfile.write(b"{}")

            def log_message(self, format: str, *args: object) -> None:
                return

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _HostProxyHandler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}"
            env_patch = {
                "UPSTM_API_URL": url,
                "UPSTM_ORG": "org-py-identity",
                "UPSTM_AUTH_MODE": "host_proxy",
                "UPSTM_API_KEY": "must-not-be-sent",
                "NO_PROXY": "127.0.0.1,localhost",
            }
            with mock.patch.dict(os.environ, env_patch, clear=False):
                os.environ.pop("UPSTM_ORG_ID", None)
                pc = PlatformClient.from_env()
                rc = RuntimeClient.from_env()
                self.assertEqual(pc.org_id, "org-py-identity")
                self.assertIsNone(pc.bearer_token)
                self.assertEqual(rc.org_id, "org-py-identity")
                self.assertIsNone(rc.bearer_token)

                pc.list_sandboxes()
                rc.list_runs()
                self.assertNotIn("authorization", seen[0][2])
                self.assertEqual(seen[0][2].get("x-upstm-org-id"), "org-py-identity")
                self.assertNotIn("authorization", seen[1][2])
                self.assertEqual(seen[1][2].get("x-upstm-org-id"), "org-py-identity")

                sb = Sandbox.create(
                    client=pc,
                    region="euc",
                    platform_identity={
                        "enabled": True,
                        "role": "developer",
                        "capabilities": ["sandbox:read"],
                        "project_ids": ["proj-a"],
                        "env_tier": "staging",
                    },
                )
                self.assertEqual(
                    seen[2][3]["platform_identity"],
                    {
                        "enabled": True,
                        "role": "developer",
                        "capabilities": ["sandbox:read"],
                        "project_ids": ["proj-a"],
                        "env_tier": "staging",
                    },
                )
                child = sb.fork(platform_identity=False)
                self.assertEqual(child.sandbox_id, child_id)  # type: ignore[union-attr]
                self.assertEqual(seen[3][3]["platform_identity"], {"enabled": False})
        finally:
            srv.shutdown()
            srv.server_close()

    def test_clients_follow_pagination_bound_swarm_waits_and_encode_scoped_mutations(self) -> None:
        sb_id = "sb-fsn01-0123456789abcdef0123456789abcde0"
        seen: list[tuple[str, str, dict[str, list[str]], dict[str, str], Any]] = []
        otlp_trace_probes: list[str] = []
        swarm_wait_calls = 0

        class _OtlpBareHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(n)
                if self.path == "/v1/traces":
                    otlp_trace_probes.append(self.path)
                    body = b'{"partialSuccess":{}}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    body = b'{"error":"not_found"}'
                    self.send_response(404)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

        otlp_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _OtlpBareHandler)
        otlp_port = otlp_srv.server_address[1]
        threading.Thread(target=otlp_srv.serve_forever, daemon=True).start()

        class _RequestContractHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def _send(
                self, code: int, obj: object, headers: dict[str, str] | None = None
            ) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                if headers:
                    for k, v in headers.items():
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

            def _handle(self, method: str) -> None:
                nonlocal swarm_wait_calls
                n = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(n) if n > 0 else b""
                payload = json.loads(raw.decode("utf-8")) if raw else None
                parsed = urllib.parse.urlsplit(self.path)
                qs = urllib.parse.parse_qs(parsed.query)
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                seen.append((method, parsed.path, qs, hdrs, payload))

                if method == "POST" and parsed.path == f"/v1/sandboxes/{sb_id}/exec/stream":
                    cmd = (payload or {}).get("command") or []
                    if cmd == ["err-frame"]:
                        nd = b'{"type":"stdout","data":"partial"}\n{"type":"error","code":"exec_failed","message":"crashed"}\n'
                    elif cmd == ["no-exit"]:
                        nd = b'{"type":"stdout","data":"truncated"}\n'
                    else:
                        nd = b'{"type":"exit","exit_code":0}\n'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/x-ndjson")
                    self.send_header("Content-Length", str(len(nd)))
                    self.end_headers()
                    self.wfile.write(nd)
                elif method == "GET" and parsed.path == "/v1/cells":
                    if "cursor" not in qs:
                        self._send(200, [{"cell_id": "c1"}], {"X-Next-Cursor": "c-2"})
                    else:
                        self._send(200, [{"cell_id": "c2"}])
                elif method == "GET" and parsed.path == "/v1/runs/wk-cancel/turns":
                    if "cursor" not in qs:
                        self._send(200, [{"turn_seq": 1}], {"X-Next-Cursor": "t-2"})
                    else:
                        self._send(200, [{"turn_seq": 2}])
                elif method == "GET" and parsed.path == "/v1/dead-letters/org-contract":
                    if "cursor" not in qs:
                        self._send(200, [{"work_id": "d1"}], {"X-Next-Cursor": "d-2"})
                    else:
                        self._send(200, [{"work_id": "d2"}])
                elif method == "GET" and parsed.path == "/v1/schedules/org-contract":
                    if "cursor" not in qs:
                        self._send(200, [{"schedule_id": "s1"}], {"X-Next-Cursor": "s-2"})
                    else:
                        self._send(200, [{"schedule_id": "s2"}])
                elif method == "GET" and parsed.path == "/v1/templates/tpl-builds/builds":
                    if "cursor" not in qs:
                        self._send(200, {"builds": [{"build_id": "b1"}], "next_cursor": "b-2"})
                    else:
                        self._send(200, {"builds": [{"build_id": "b2"}], "next_cursor": None})
                elif method == "GET" and parsed.path == "/v1/templates/registry-credentials":
                    if "cursor" not in qs:
                        self._send(200, {"credentials": [{"registry": "ghcr.io"}], "next_cursor": "rc-2"})
                    else:
                        self._send(200, {"credentials": [{"registry": "docker.io"}], "next_cursor": None})
                elif method == "GET" and parsed.path == f"/v1/sandboxes/{sb_id}/previews":
                    if "cursor" not in qs:
                        self._send(200, {"previews": [{"port": 3000}], "next_cursor": "pv-2"})
                    else:
                        self._send(200, {"previews": [{"port": 8080}], "next_cursor": None})
                elif method == "GET" and parsed.path == "/v1/orgs/org-contract/preview-domains":
                    if "cursor" not in qs:
                        self._send(200, {"domains": [{"hostname": "a.example.com"}], "next_cursor": "pd-2"})
                    else:
                        self._send(200, {"domains": [{"hostname": "b.example.com"}], "next_cursor": None})
                elif method == "GET" and parsed.path == "/v1/orgs/org-contract/otlp-sink":
                    self._send(
                        200,
                        {
                            "org_id": "org-contract",
                            "endpoint_url": f"http://127.0.0.1:{otlp_port}",
                            "enabled": True,
                            "header_names": [],
                        },
                    )
                elif method == "GET" and parsed.path == "/v1/swarms/sw-manual/wait":
                    swarm_wait_calls += 1
                    self._send(
                        200,
                        {
                            "swarm_id": "sw-manual",
                            "state": "running",
                            "done": [{"member": "a", "state": "bound"}],
                            "active": [],
                            "timed_out": False,
                            "next_seq": 1,
                        },
                    )
                elif method == "POST" and parsed.path.endswith("/billing/outbox/redrive"):
                    self._send(200, {"redriven": payload["outbox_id"] == 42})
                elif method == "GET" and parsed.path == "/v1/swarms/sw-manual":
                    self._send(
                        200,
                        {
                            "org_id": "org-contract",
                            "swarm_id": "sw-manual",
                            "state": "running",
                            "members": [],
                        },
                    )
                else:
                    self._send(200, {"ok": True})

            def do_GET(self) -> None:  # noqa: N802
                self._handle("GET")

            def do_POST(self) -> None:  # noqa: N802
                self._handle("POST")

            def do_PATCH(self) -> None:  # noqa: N802
                self._handle("PATCH")

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RequestContractHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}"
            pc = PlatformClient(url, "org-contract", bearer_token="upk_py_contract")
            rc = RuntimeClient(url, "org-contract", bearer_token="upk_py_contract")

            # #118: _exec_http_timeout_s threads timeout_ms + wait_ports_timeout_ms + 5s
            self.assertAlmostEqual(pc._exec_http_timeout_s(45_000, 15_000), 65.0)
            from unittest import mock
            with mock.patch.object(pc, "_open", wraps=pc._open) as open_spy:
                pc.exec_sandbox(
                    sb_id, ["echo", "hi"], timeout_ms=45_000, wait_ports_timeout_ms=15_000
                )
                self.assertAlmostEqual(open_spy.call_args.kwargs["timeout_s"], 65.0)

            # #115: _consume_exec_frames fails closed on error frame or missing exit frame
            with self.assertRaises(PlatformError) as cm_err:
                pc.exec_sandbox_stream(sb_id, ["err-frame"])
            self.assertEqual(cm_err.exception.code, "exec_failed")
            with self.assertRaises(PlatformError) as cm_eof:
                pc.exec_sandbox_stream(sb_id, ["no-exit"])
            self.assertEqual(cm_eof.exception.code, "exec_stream_incomplete")

            # #188: iter_header_cursor_pages across 4 X-Next-Cursor endpoints
            self.assertEqual([c["cell_id"] for c in pc.iter_cells(limit=1)], ["c1", "c2"])
            self.assertEqual(
                [t["turn_seq"] for t in pc.iter_run_turns("wk-cancel", limit=1)], [1, 2]
            )
            self.assertEqual(
                [d["work_id"] for d in rc.iter_dead_letters(limit=1)], ["d1", "d2"]
            )
            self.assertEqual(
                [s["schedule_id"] for s in pc.iter_schedules(limit=1)], ["s1", "s2"]
            )

            # #338: 6 paginated endpoints + iter_*
            self.assertEqual(
                [b["build_id"] for b in pc.iter_template_builds("tpl-builds", limit=1)],
                ["b1", "b2"],
            )
            self.assertEqual(
                [cr["registry"] for cr in pc.iter_registry_credentials(limit=1)],
                ["ghcr.io", "docker.io"],
            )
            sb_wrap = Sandbox(sb_id, pc)
            self.assertEqual(
                [p["port"] for p in sb_wrap.iter_previews(limit=1)], [3000, 8080]
            )
            self.assertEqual(
                [d["hostname"] for d in pc.iter_preview_domains(limit=1)],
                ["a.example.com", "b.example.com"],
            )

            # #237: SwarmHandle.outcome() bounded backoff + deadline
            sw = SwarmHandle(
                "sw-manual",
                pc,
                {"org_id": "org-contract", "swarm_id": "sw-manual", "state": "running"},
            )
            with self.assertRaises(PlatformError) as cm_sw:
                sw.outcome(max_wait_secs=0.35, poll_interval_s=0.04, max_backoff_s=0.12)
            self.assertEqual(cm_sw.exception.status, 408)
            self.assertEqual(cm_sw.exception.code, "swarm_outcome_timeout")
            self.assertTrue(1 <= swarm_wait_calls <= 6)

            # #185, #326, #327, #328, #329, #330, #157/#333, #334, #336, #337, #339, #343
            rc.cancel_run("wk-cancel", expected_epoch=2)
            cancel_call = next(r for r in seen if r[0] == "POST" and r[1] == "/v1/runs/wk-cancel/cancel")
            self.assertEqual(cancel_call[4], {"expected_epoch": 2})

            pc.grant_billing_credits(250)
            credit_call = next(r for r in seen if r[0] == "POST" and r[1] == "/v1/orgs/org-contract/billing/credits")
            self.assertIn("idempotency-key", credit_call[3])

            self.assertEqual(pc.redrive_billing_outbox(42), {"redriven": True})
            self.assertEqual(
                pc.redrive_billing_outbox(2**63 - 1, org_id="org-other"),
                {"redriven": False},
            )
            for invalid in (True, 0, -1, 2.5, 2**63):
                with self.assertRaises(ValueError):
                    pc.redrive_billing_outbox(invalid)
            redrives = [r for r in seen if r[1].endswith("/billing/outbox/redrive")]
            self.assertEqual(len(redrives), 2)
            for req, org, row in zip(redrives, ["org-contract", "org-other"], [42, 2**63 - 1]):
                self.assertEqual(req[:3], ("POST", f"/v1/orgs/{org}/billing/outbox/redrive", {}))
                self.assertEqual(req[3]["authorization"], "Bearer upk_py_contract")
                self.assertEqual(req[3]["x-upstm-org-id"], org)
                self.assertEqual(req[4], {"outbox_id": row})

            pc.create_org_role("ops", capabilities=["sandbox:exec"])
            role_call = next(r for r in seen if r[0] == "POST" and r[1] == "/v1/orgs/org-contract/roles")
            self.assertEqual(role_call[4]["permissions"], [{"capability": "sandbox:exec"}])
            self.assertNotIn("capabilities", role_call[4])

            otlp_res = pc.verify_otlp_sink(probe=True)
            self.assertTrue(otlp_res["ok"])
            self.assertEqual(otlp_trace_probes, ["/v1/traces"])

            pc.upsert_schedule("s1", "0 * * * *", fire_input={"n": 1})
            upsert_sch = next(r for r in seen if r[0] == "POST" and r[1] == "/v1/schedules")
            self.assertEqual(upsert_sch[4]["fire_input"], {"n": 1})
            self.assertNotIn("last_fired_at", upsert_sch[4])
            self.assertNotIn("enabled", upsert_sch[4])

            pc.update_schedule("s1", enabled=False, fire_input={})
            patch_sch = next(r for r in seen if r[0] == "PATCH" and r[1] == "/v1/schedules/org-contract/s1")
            self.assertEqual(patch_sch[4], {"enabled": False, "fire_input": {}})
            self.assertNotIn("payload", patch_sch[4])

            pc.trigger_schedule("s1", idempotency_key="idem-sched-1")
            trig_sch = next(r for r in seen if r[0] == "POST" and r[1] == "/v1/schedules/org-contract/s1/trigger")
            self.assertEqual(trig_sch[4], {})
            self.assertEqual(trig_sch[3].get("idempotency-key"), "idem-sched-1")

            rc.upsert_schedule("s2", "0 2 * * *", fire_input={"n": 2})
            self.assertEqual(seen[-1][4]["fire_input"], {"n": 2})
            rc.update_schedule("s2", fire_input={})
            self.assertEqual(seen[-1][4], {"fire_input": {}})

            rc.set_quota(12)
            quota_call = next(r for r in seen if r[0] == "POST" and r[1] == "/v1/quotas")
            self.assertEqual(quota_call[4], {"org_id": "org-contract", "max_concurrent_runs": 12})

            pc.upsert_registry_credential("ghcr.io", token="ghp_tok")
            cred_call = next(r for r in seen if r[0] == "POST" and r[1] == "/v1/templates/registry-credentials")
            self.assertEqual(cred_call[4]["token"], "ghp_tok")

            pc.claim_org_domain("sso.example.com", sso_enforced=True)
            pc.verify_org_domain("sso.example.com")
            verify_dom = next(r for r in seen if r[0] == "POST" and r[1] == "/v1/orgs/org-contract/domains/sso.example.com/verify")
            self.assertEqual(verify_dom[4], {})

            pc.configure_egress(sb_id, allow_hosts=["api.openai.com"])
            egress_call = next(r for r in seen if r[0] == "POST" and r[1] == f"/v1/sandboxes/{sb_id}/egress")
            self.assertNotIn("upstream_override", egress_call[4])
            self.assertNotIn("allow_ports", egress_call[4])
            for ports in ([], [443], [80, 443]):
                pc.configure_egress(sb_id, allow_ports=ports)
                self.assertEqual(seen[-1][4]["allow_ports"], ports)

            pc.get_org_usage_timeseries(from_unix=1000, to_unix=2000, bucket_secs=300, limit=24)
            ts_call = next(r for r in seen if r[1] == "/v1/orgs/org-contract/usage/timeseries")
            self.assertEqual(ts_call[2]["from_unix"], ["1000"])
            self.assertEqual(ts_call[2]["to_unix"], ["2000"])
            self.assertEqual(ts_call[2]["bucket_secs"], ["300"])
            self.assertEqual(ts_call[2]["limit"], ["24"])

            # #334: unset org_id omits org_id query parameter
            no_org = PlatformClient(url, bearer_token="upk_no_org")
            no_org.list_runs(state="running")
            runs_call = next(r for r in seen if r[1] == "/v1/runs")
            self.assertNotIn("org_id", runs_call[2])
            self.assertEqual(runs_call[2]["state"], ["running"])

            # #1779: server-side runs filters (q, queue, root_only, created_after, created_before)
            pc.list_runs(
                q="deploy",
                queue="gpu",
                root_only=True,
                created_after=1700000000000,
                created_before="2026-12-19T12:00:00Z",
            )
            filtered_runs = next(
                r for r in seen if r[1] == "/v1/runs" and r[2].get("q") == ["deploy"]
            )
            self.assertEqual(filtered_runs[2]["queue"], ["gpu"])
            self.assertEqual(filtered_runs[2]["root_only"], ["true"])
            self.assertEqual(filtered_runs[2]["created_after"], ["1700000000000"])
            self.assertEqual(filtered_runs[2]["created_before"], ["2026-12-19T12:00:00Z"])

            # #1683: run metrics + queue telemetry (org alignment, scope headers, query params)
            pc.get_run_metrics(
                window="6h",
                bucket="30m",
                queue="default",
                project_id="proj-a",
                env_tier="prod",
            )
            metrics_call = next(r for r in seen if r[1] == "/v1/runs/metrics")
            self.assertEqual(metrics_call[0], "GET")
            self.assertEqual(metrics_call[2]["org_id"], ["org-contract"])
            self.assertEqual(metrics_call[2]["window"], ["6h"])
            self.assertEqual(metrics_call[2]["bucket"], ["30m"])
            self.assertEqual(metrics_call[2]["queue"], ["default"])
            self.assertEqual(metrics_call[3]["x-upstm-org-id"], "org-contract")
            self.assertEqual(metrics_call[3]["x-upstm-project-id"], "proj-a")
            self.assertEqual(metrics_call[3]["x-upstm-env"], "prod")

            rc.list_queues(window="7d", queue="batch")
            queues_call = next(r for r in seen if r[1] == "/v1/queues")
            self.assertEqual(queues_call[0], "GET")
            self.assertEqual(queues_call[2]["org_id"], ["org-contract"])
            self.assertEqual(queues_call[2]["window"], ["7d"])
            self.assertEqual(queues_call[2]["queue"], ["batch"])
            self.assertNotIn("bucket", queues_call[2])
            self.assertNotIn("x-upstm-project-id", queues_call[3])

            pc.runs.queues(org_id="org-other")
            other_queues = [r for r in seen if r[1] == "/v1/queues"][-1]
            self.assertEqual(other_queues[2]["org_id"], ["org-other"])
            self.assertEqual(other_queues[3]["x-upstm-org-id"], "org-other")

            rc.get_run_metrics(org_id="org-other")
            other_metrics = [r for r in seen if r[1] == "/v1/runs/metrics"][-1]
            self.assertEqual(other_metrics[2]["org_id"], ["org-other"])
            self.assertEqual(other_metrics[3]["x-upstm-org-id"], "org-other")

            no_org.runs.metrics()
            no_org_metrics = [r for r in seen if r[1] == "/v1/runs/metrics"][-1]
            self.assertNotIn("org_id", no_org_metrics[2])
            self.assertNotIn("x-upstm-org-id", no_org_metrics[3])
        finally:
            srv.shutdown()
            srv.server_close()
            otlp_srv.shutdown()
            otlp_srv.server_close()

    def test_clients_propagate_request_and_trace_ids_and_surface_stream_errors(self) -> None:
        traceparent_re = re.compile(r"^00-[0-9a-f]{32}-[0-9a-f]{16}-01$")
        req_id_re = re.compile(r"^req-[0-9a-f]{16}$")
        seen: list[tuple[str, str, dict[str, str]]] = []
        otlp_seen: list[tuple[str, str, dict[str, str]]] = []

        class _OtlpHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                pass

            def do_POST(self) -> None:  # noqa: N802
                otlp_seen.append(
                    (
                        "POST",
                        self.path,
                        {k.lower(): v for k, v in self.headers.items()},
                    )
                )
                body = json.dumps({"partialSuccess": {}}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        otlp_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _OtlpHandler)
        otlp_port = otlp_srv.server_address[1]
        threading.Thread(target=otlp_srv.serve_forever, daemon=True).start()

        class _TraceHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                pass

            def do_GET(self) -> None:  # noqa: N802
                seen.append(
                    (
                        "GET",
                        self.path,
                        {k.lower(): v for k, v in self.headers.items()},
                    )
                )
                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path == "/v1/err-json-trace":
                    body = json.dumps(
                        {
                            "error_detail": {
                                "code": "upstream_bad",
                                "message": "gateway down",
                                "request_id": "req-body-trace",
                                "trace_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                            }
                        }
                    ).encode("utf-8")
                    self.send_response(502)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("X-Request-Id", "req-hdr-ignored")
                    self.send_header(
                        "traceparent",
                        "00-11111111111111111111111111111111-2222222222222222-01",
                    )
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif parsed.path == "/v1/err-header-traceparent":
                    body = json.dumps(
                        {"error": {"code": "overloaded", "message": "try later"}}
                    ).encode("utf-8")
                    self.send_response(503)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("X-Request-Id", "req-hdr-trace")
                    self.send_header(
                        "traceparent",
                        "00-abcdef0123456789abcdef0123456789-0123456789abcdef-01",
                    )
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif parsed.path == "/v1/err-only-reqid":
                    body = json.dumps(
                        {"code": "bad_input", "message": "missing field"}
                    ).encode("utf-8")
                    self.send_response(400)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("X-Request-Id", "req-only-trace")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif parsed.path == "/v1/err-only-traceid":
                    body = json.dumps(
                        {
                            "code": "not_found",
                            "message": "missing item",
                            "trace_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        }
                    ).encode("utf-8")
                    self.send_response(404)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif parsed.path == "/v1/err-no-ids":
                    body = b"plain error"
                    self.send_response(400)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif parsed.path == "/v1/events/stream":
                    if "malformed" in parsed.query:
                        sse = b"event: swarm.org-trace.malformed.lifecycle\ndata: {not-valid-json\n\n"
                    else:
                        sse = b'event: swarm.org-trace.sw-ok.lifecycle\ndata: {"state":"running"}\n\n'
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Content-Length", str(len(sse)))
                    self.end_headers()
                    self.wfile.write(sse)
                elif parsed.path == "/v1/orgs/org-trace/otlp-sink":
                    body = json.dumps(
                        {
                            "enabled": True,
                            "endpoint_url": f"http://127.0.0.1:{otlp_port}",
                            "header_names": [],
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    body = json.dumps(
                        {"result": "ok", "data": {"gateway_id": "gw", "stateless": True}}
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TraceHandler)
        port = srv.server_address[1]
        base_url = f"http://127.0.0.1:{port}"
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        try:
            pc = PlatformClient(
                base_url,
                org_id="org-trace",
                bearer_token="upk_py_trace",
                max_retries=0,
            )
            pc.healthz()
            pc.list_sandboxes()
            evs = list(pc.stream_events(subject="swarm.org-trace.sw-ok.>", max_events=1))
            self.assertEqual(len(evs), 1)
            pc.verify_otlp_sink(probe=True)

            self.assertEqual(len(seen), 4)
            for _, _, hdrs in seen:
                self.assertRegex(hdrs.get("traceparent", ""), traceparent_re)
                self.assertRegex(hdrs.get("x-request-id", ""), req_id_re)
            self.assertNotEqual(seen[0][2]["x-request-id"], seen[1][2]["x-request-id"])
            self.assertNotEqual(seen[0][2]["traceparent"], seen[1][2]["traceparent"])

            self.assertEqual(len(otlp_seen), 1)
            self.assertRegex(otlp_seen[0][2].get("traceparent", ""), traceparent_re)
            self.assertRegex(otlp_seen[0][2].get("x-request-id", ""), req_id_re)

            # Caller-provided traceparent pass-through (RuntimeClient + from_env + extra_headers)
            caller_tp = "00-fedcba9876543210fedcba9876543210-1234567890abcdef-01"
            rt = RuntimeClient(
                base_url,
                org_id="org-trace",
                bearer_token="upk_rt_trace",
                traceparent=caller_tp,
                max_retries=0,
            )
            rt.healthz()
            self.assertEqual(seen[4][2]["traceparent"], caller_tp)
            self.assertRegex(seen[4][2]["x-request-id"], req_id_re)

            saved_env = {
                k: os.environ.get(k)
                for k in ("TRACEPARENT", "UPSTM_API_URL", "UPSTM_ORG_ID", "UPSTM_API_KEY")
            }
            try:
                os.environ["TRACEPARENT"] = caller_tp
                os.environ["UPSTM_API_URL"] = base_url
                os.environ["UPSTM_ORG_ID"] = "org-trace"
                os.environ["UPSTM_API_KEY"] = "upk_env_trace"
                env_pc = PlatformClient.from_env(max_retries=0)
                env_pc.list_sandboxes()
                self.assertEqual(seen[5][2]["traceparent"], caller_tp)
            finally:
                for k, v in saved_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

            with self.assertRaises(ValueError):
                PlatformClient(base_url, traceparent="bad-traceparent")

            # PlatformError.trace_id extraction & message formatting
            with self.assertRaises(PlatformError) as cm_json:
                pc._request_json("GET", "/v1/err-json-trace")
            self.assertEqual(cm_json.exception.request_id, "req-body-trace")
            self.assertEqual(
                cm_json.exception.trace_id, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            )
            self.assertEqual(
                str(cm_json.exception),
                "HTTP 502 (upstream_bad): gateway down "
                "[request_id=req-body-trace, trace_id=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa]",
            )

            with self.assertRaises(PlatformError) as cm_hdr:
                pc._request_json("GET", "/v1/err-header-traceparent")
            self.assertEqual(cm_hdr.exception.request_id, "req-hdr-trace")
            self.assertEqual(
                cm_hdr.exception.trace_id, "abcdef0123456789abcdef0123456789"
            )
            self.assertEqual(
                str(cm_hdr.exception),
                "HTTP 503 (overloaded): try later "
                "[request_id=req-hdr-trace, trace_id=abcdef0123456789abcdef0123456789]",
            )

            with self.assertRaises(PlatformError) as cm_req:
                pc._request_json("GET", "/v1/err-only-reqid")
            self.assertEqual(cm_req.exception.request_id, "req-only-trace")
            self.assertIsNone(cm_req.exception.trace_id)
            self.assertEqual(
                str(cm_req.exception),
                "HTTP 400 (bad_input): missing field [request_id=req-only-trace]",
            )

            with self.assertRaises(PlatformError) as cm_tr:
                pc._request_json("GET", "/v1/err-only-traceid")
            self.assertIsNone(cm_tr.exception.request_id)
            self.assertEqual(
                cm_tr.exception.trace_id, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            )
            self.assertEqual(
                str(cm_tr.exception),
                "HTTP 404 (not_found): missing item "
                "[trace_id=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb]",
            )

            with self.assertRaises(PlatformError) as cm_none:
                pc._request_json("GET", "/v1/err-no-ids")
            self.assertIsNone(cm_none.exception.request_id)
            self.assertIsNone(cm_none.exception.trace_id)
            self.assertEqual(
                str(cm_none.exception), "HTTP 400 (bad_request): plain error"
            )

            # Fixed silent swallows
            with self.assertRaises(ValueError):
                _format_sandbox_preview_host("", "sb-euc01-0123")
            with self.assertRaises(ValueError):
                _format_sandbox_preview_host("not-a-url", "sb-euc01-0123")

            bad_swarm = SwarmHandle(
                "malformed",
                pc,
                {"org_id": "org-trace", "swarm_id": "malformed", "state": "running"},
            )
            with self.assertRaises(ValueError):
                list(bad_swarm.events())
        finally:
            srv.shutdown()
            srv.server_close()
            otlp_srv.shutdown()
            otlp_srv.server_close()


if __name__ == "__main__":
    unittest.main()
