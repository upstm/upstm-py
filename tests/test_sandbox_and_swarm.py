import http.server
import inspect
import json
import os
import sys
import threading
import unittest
import urllib.parse

_SDK_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _SDK_ROOT not in sys.path:
    sys.path.insert(0, _SDK_ROOT)

from upstm import (  # noqa: E402
    DEFAULT_API_URL,
    DEFAULT_REGION,
    E2BSandbox,
    PlatformClient,
    PlatformError,
    DiffScopeViolationError,
    RuntimeClient,
    Sandbox,
    SwarmHandle,
    UpstmClient,
)
from upstm.compat_e2b import (  # noqa: E402
    Sandbox as E2BCompatDirectSandbox,
    _normalize_e2b_workspace_path,
)


class TestRetiredClientMethods(unittest.TestCase):
    def test_eval_and_kv_methods_and_eval_spend_parameter_are_absent(self) -> None:
        for client in (PlatformClient, UpstmClient, RuntimeClient):
            for method in (
                "run_eval_suite", "branch_eval_case", "eval_gate",
                "compare_evals", "list_eval_runs", "get_eval_run",
                "kv_put", "kv_get",
            ):
                self.assertFalse(hasattr(client, method), method)
            for method in ("set_quota", "upsert_schedule", "replay_dead_letter"):
                self.assertTrue(callable(getattr(client, method)))
            self.assertNotIn(
                "max_eval_spend_micros", inspect.signature(client.set_quota).parameters
            )
        self.assertNotIn(
            "max_eval_spend_micros",
            inspect.signature(PlatformClient.update_org_quota_config).parameters,
        )


class TestSandboxAndSwarmClients(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_env = {
            k: os.environ.get(k)
            for k in (
                "UPSTM_API_KEY",
                "UPSTM_TOKEN",
                "UPSTM_BEARER_TOKEN",
                "UPSTM_API_URL",
                "UPSTM_ORG_ID",
                "UPSTM_REGION",
            )
        }

    def tearDown(self) -> None:
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def test_from_env_defaults_and_fallbacks(self) -> None:
        for k in self._saved_env:
            os.environ.pop(k, None)
        os.environ["UPSTM_BEARER_TOKEN"] = "tok-bearer"
        c1 = UpstmClient.from_env()
        self.assertEqual(c1.base_url, DEFAULT_API_URL)
        self.assertEqual(c1.region, DEFAULT_REGION)
        self.assertEqual(c1.org_id, "")
        self.assertEqual(c1.bearer_token, "tok-bearer")

        os.environ["UPSTM_TOKEN"] = "tok-token"
        c2 = UpstmClient.from_env()
        self.assertEqual(c2.bearer_token, "tok-token")

        os.environ["UPSTM_API_KEY"] = "upk_live_env_py"
        os.environ["UPSTM_ORG_ID"] = "org-env"
        os.environ["UPSTM_REGION"] = "fsn"
        c3 = UpstmClient.from_env()
        self.assertEqual(c3.bearer_token, "upk_live_env_py")
        self.assertEqual(c3.org_id, "org-env")
        self.assertEqual(c3.region, "fsn")

    def test_sandbox_dx_e2b_compat_otlp_verify_and_openapi_parity(self) -> None:
        sb_id = "sb-fsn01-abcdefabcdefabcdefabcdefabcdefab"
        child_id = "sb-fsn01-1234567890abcdef1234567890abcdef"
        recorded: list[tuple[str, str, dict | None]] = []
        otlp_probes: list[bytes] = []

        class _OtlpCollector(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                pass

            def do_POST(self):  # noqa: N802
                n = int(self.headers.get("Content-Length", "0"))
                otlp_probes.append(self.rfile.read(n))
                body = b'{"partialSuccess":{}}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        otlp_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _OtlpCollector)
        otlp_port = otlp_srv.server_address[1]
        threading.Thread(target=otlp_srv.serve_forever, daemon=True).start()

        class _ParityHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                pass

            def _read_body(self) -> bytes:
                n = int(self.headers.get("Content-Length", "0"))
                return self.rfile.read(n) if n > 0 else b""

            def _send_json(self, code: int, obj: object) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _handle(self, method: str) -> None:
                raw = self._read_body()
                parsed = urllib.parse.urlsplit(self.path)
                qs = urllib.parse.parse_qs(parsed.query)
                body_json = None
                if raw:
                    try:
                        body_json = json.loads(raw.decode("utf-8"))
                    except Exception:
                        body_json = None
                recorded.append((method, parsed.path, body_json))

                if method == "GET" and parsed.path == "/.well-known/upstm-auth":
                    self._send_json(200, {"issuer": "https://auth.upstream.build"})
                elif method == "DELETE" and parsed.path.startswith("/scim/v2/Users/"):
                    self.send_response(204)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                elif method == "POST" and parsed.path == "/v1/sandboxes":
                    self._send_json(
                        200,
                        {"result": "sandbox_launched", "data": {"sandbox_id": sb_id}},
                    )
                elif method == "GET" and parsed.path == f"/v1/sandboxes/{sb_id}":
                    self._send_json(
                        200,
                        {"result": "sandbox_detail", "data": {"sandbox": {"sandbox_id": sb_id}}},
                    )
                elif method == "POST" and parsed.path == f"/v1/sandboxes/{sb_id}/exec":
                    self._send_json(
                        200,
                        {"result": "exec_result", "data": {"exit_code": 0, "stdout": "py-ok", "stderr": ""}},
                    )
                elif method == "POST" and parsed.path == f"/v1/sandboxes/{sb_id}/exec/stream":
                    cmd = (body_json or {}).get("command") or []
                    if cmd == ["err-frame"]:
                        nd = b'{"type":"stdout","data":"half"}\n{"type":"error","code":"exec_failed","message":"boom"}\n'
                    elif cmd == ["no-exit"]:
                        nd = b'{"type":"stdout","data":"truncated"}\n'
                    else:
                        nd = b'{"type":"stdout","data":"py-stream"}\n{"type":"exit","exit_code":0}\n'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/x-ndjson")
                    self.send_header("Content-Length", str(len(nd)))
                    self.end_headers()
                    self.wfile.write(nd)
                elif method == "GET" and parsed.path == f"/v1/sandboxes/{sb_id}/files":
                    if qs.get("stat") == ["1"]:
                        fpath = qs.get("path", [""])[0]
                        if fpath == "missing.txt":
                            self._send_json(404, {"code": "not_found", "message": "missing"})
                        elif fpath == "forbidden.txt":
                            self._send_json(403, {"code": "forbidden", "message": "denied"})
                        elif fpath == "error.txt":
                            self._send_json(500, {"code": "internal_error", "message": "boom"})
                        else:
                            self._send_json(200, {"path": fpath, "size": 5})
                    elif qs.get("list") == ["1"]:
                        self._send_json(200, {"entries": [{"name": "hello.txt"}]})
                    else:
                        data = b"hello"
                        self.send_response(200)
                        self.send_header("Content-Type", "application/octet-stream")
                        self.send_header("Content-Length", str(len(data)))
                        self.end_headers()
                        self.wfile.write(data)
                elif method == "PUT" and parsed.path == f"/v1/sandboxes/{sb_id}/files":
                    self._send_json(200, {"written": True})
                elif method == "DELETE" and parsed.path == f"/v1/sandboxes/{sb_id}/files":
                    self._send_json(200, {"deleted": True})
                elif method == "POST" and parsed.path == f"/v1/sandboxes/{sb_id}/fork":
                    self._send_json(200, {"sandbox_id": child_id})
                elif method == "GET" and parsed.path == "/v1/orgs/org-env/otlp-sink":
                    self._send_json(
                        200,
                        {
                            "org_id": "org-env",
                            "endpoint_url": f"http://127.0.0.1:{otlp_port}/v1/traces",
                            "enabled": True,
                            "header_names": ["Authorization"],
                        },
                    )
                elif method == "GET" and parsed.path == "/v1/events/stream":
                    sse = b'id: 7\nevent: sandbox.started\ndata: {"ok":true}\n\n'
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Content-Length", str(len(sse)))
                    self.end_headers()
                    self.wfile.write(sse)
                else:
                    self._send_json(200, {"ok": True, "method": method, "path": parsed.path})

            def do_GET(self):  # noqa: N802
                self._handle("GET")

            def do_POST(self):  # noqa: N802
                self._handle("POST")

            def do_PUT(self):  # noqa: N802
                self._handle("PUT")

            def do_PATCH(self):  # noqa: N802
                self._handle("PATCH")

            def do_DELETE(self):  # noqa: N802
                self._handle("DELETE")

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ParityHandler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        os.environ["UPSTM_API_KEY"] = "upk_live_test"
        os.environ["UPSTM_API_URL"] = f"http://127.0.0.1:{port}"
        os.environ["UPSTM_ORG_ID"] = "org-env"
        os.environ["UPSTM_REGION"] = "fsn"

        try:
            # 1) 3-line DX: Sandbox.create()
            with Sandbox.create() as sb:
                self.assertEqual(sb.sandbox_id, sb_id)
                res = sb.exec("echo py-ok")
                self.assertEqual(res["exit_code"], 0)
                self.assertEqual(res["stdout"], "py-ok")
                self.assertEqual(sb.read_text("/hello.txt"), "hello")
                sb.write_file("/hello.txt", "world")
                forked = sb.fork()
                self.assertEqual(forked.sandbox_id, child_id)
                self.assertRegex(sb.get_host(3000), r"^3000-sb-fsn01-")
                forked.kill()

            # 2) E2B drop-in compat shim
            with E2BSandbox.create("base", timeout=60) as e2b:
                self.assertEqual(e2b.id, sb_id)
                cmd = e2b.commands.run("echo py-ok", cwd="/tmp", envs={"FOO": "bar"})
                self.assertEqual(cmd.exit_code, 0)
                self.assertEqual(cmd.stdout, "py-ok")
                chunks: list[str] = []
                stream_res = e2b.commands.run(["echo", "s"], on_stdout=chunks.append)
                self.assertEqual("".join(chunks), "py-stream")
                self.assertEqual(stream_res.exit_code, 0)
                self.assertEqual(e2b.files.read("/workspace/hello.txt"), "hello")
                self.assertEqual(e2b.files.read("/workspace/hello.txt", format="bytes"), b"hello")
                e2b.files.write("a.txt", "abc")
                self.assertTrue(e2b.files.exists("a.txt"))
                self.assertFalse(e2b.files.exists("missing.txt"))
                # #335: non-404 errors (403, 500) must propagate rather than returning False
                with self.assertRaises(PlatformError) as cm_403:
                    e2b.files.exists("/workspace/forbidden.txt")
                self.assertEqual(cm_403.exception.status, 403)
                with self.assertRaises(PlatformError) as cm_500:
                    e2b.files.exists("error.txt")
                self.assertEqual(cm_500.exception.status, 500)
                # #115: E2BCommands.run fails closed on error frame or missing exit frame
                with self.assertRaises(PlatformError) as cm_e2b_err:
                    e2b.commands.run(["err-frame"], on_stdout=lambda _d: None)
                self.assertEqual(cm_e2b_err.exception.code, "exec_failed")
                with self.assertRaises(PlatformError) as cm_e2b_eof:
                    e2b.commands.run(["no-exit"], on_stdout=lambda _d: None)
                self.assertEqual(cm_e2b_eof.exception.code, "exec_stream_incomplete")
                # #120: E2BSandbox.create fails closed on non-"base" template
                with self.assertRaises(PlatformError) as cm_tpl:
                    E2BSandbox.create("custom-gpu")
                self.assertEqual(cm_tpl.exception.status, 400)
                self.assertEqual(cm_tpl.exception.code, "template_unsupported")
                e2b.files.remove("a.txt")
                e2b.pause()
                e2b.resume()
                e2b_fork = e2b.fork()
                self.assertEqual(e2b_fork.sandbox_id, child_id)
                self.assertRegex(e2b.get_host(8080), r"^8080-sb-fsn01-")
                e2b_fork.kill()

            e2b_conn = E2BCompatDirectSandbox.connect(sb_id)
            self.assertEqual(e2b_conn.sandbox_id, sb_id)

            # 3) verify_otlp_sink & stream_events
            client = UpstmClient.from_env()
            otlp_res = client.verify_otlp_sink(probe=True)
            self.assertTrue(otlp_res["ok"])
            self.assertEqual(otlp_res["probe_status"], 200)
            self.assertEqual(len(otlp_probes), 1)

            events = list(client.stream_events(subject="sandbox.>", max_events=1))
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["event"], "sandbox.started")

            # 4) All newly added OpenAPI parity endpoints
            client.get_auth_discovery()
            client.exchange_sts_token("jwt-1", ttl_secs=300)
            client.mcp_call("tools/list", {})
            client.list_scim_users(count=10)
            client.create_scim_user({"userName": "alice@example.com"})
            client.get_scim_user("u-1")
            client.replace_scim_user("u-1", {"userName": "alice@example.com"})
            client.patch_scim_user("u-1", {"active": False})
            client.delete_scim_user("u-1")
            client.list_scim_groups()
            client.create_scim_group({"displayName": "eng", "roleName": "developer"})
            client.patch_scim_group({"displayName": "eng", "members": []})
            client.list_cells(limit=10)
            client.drain_cell("euc01", True)
            client.evacuate_cell("euc01", "euc")
            client.list_scheduler_pools()
            client.submit_run("wk-1", "req-1")
            assert not hasattr(client, "dequeue_run")
            client.get_run("wk-1")
            client.cancel_run("wk-1", expected_epoch=1)
            client.approve_run("wk-1", approved=True)
            client.signal_run("wk-1")
            client.suspend_run("wk-1", epoch=1, sandbox_id=sb_id, checkpoint="a" * 32)
            client.list_run_turns("wk-1")
            client.record_run_turn("wk-1", action="begin", epoch=1)
            client.complete_run("wk-1", 1)
            client.fail_run("wk-1", "boom")
            client.wait_for_event("wk-1", "sig")
            client.wait_for_duration("wk-1", 6000)
            client.batch_fork_and_wait("wk-1", [{"work_id": "wk-2"}])
            client.reap_batches()
            client.emit_signal("sig", {"ok": True})
            client.list_dead_letters()
            client.replay_dead_letter("wk-1")
            client.prewarm_generation("a" * 32)
            client.list_schedules()
            client.upsert_schedule("sch-1", "* * * * *")
            client.update_schedule("sch-1", enabled=False)
            client.delete_schedule("sch-1")
            client.tick_schedules()
            client.set_quota(10)
            client.get_quota()
            client.org_usage()
            client.get_org_usage_timeseries(bucket="hour")
            client.list_orgs()
            client.list_api_keys()
            client.create_api_key("ci-key", role="developer")
            client.revoke_api_key("key-1")
            client.list_audit_sinks()
            client.create_audit_sink("webhook_hmac", "https://siem.example/in")
            client.delete_audit_sink("sink-1")
            client.get_billing_license()
            client.get_org_billing()
            client.get_billing_summary()
            client.create_billing_checkout("https://a/ok", "https://a/no", plan_tier="pro")
            client.grant_billing_credits(500)
            client.export_org_billing(period="2026-12")
            client.list_billing_invoices()
            client.update_billing_plan(plan_tier="scale")
            client.create_billing_portal(return_url="https://a/back")
            client.list_org_domains()
            client.claim_org_domain("example.com")
            client.verify_org_domain("example.com")
            client.list_group_bindings()
            client.create_group_binding("devs", "developer")
            client.delete_group_binding("b-1")
            client.list_org_leases()
            client.list_org_members()
            client.upsert_org_member("u-1", "a@b.c", "developer")
            client.remove_org_member("u-1")
            client.list_oidc_trust_policies()
            client.create_oidc_trust_policy("https://token.actions.githubusercontent.com", "repo:a/*")
            client.delete_oidc_trust_policy("pol-1")
            client.list_projects()
            client.create_project("proj-1")
            client.list_project_environments("proj-1")
            client.set_project_environments("proj-1", ["dev", "prod"])
            client.delete_project("proj-1")
            client.get_org_quota_config()
            client.update_org_quota_config(max_concurrent_sandboxes=20)
            client.list_org_roles()
            client.create_org_role("runner", capabilities=["sandbox:exec"])
            client.delete_org_role("role-1")
            client.list_scim_tokens()
            client.create_scim_token("okta")
            client.revoke_scim_token("st-1")
            client.get_org_sso()
            client.update_org_sso("https://idp.example", "cid-1")
            client.get_support_access_policy()
            client.set_support_access_policy("REQUIRES_APPROVAL")
            client.approve_support_access("sess-1")
            client.impersonate_org(ticket_id="INC-1", reason="debug")
            client.delete_org(confirm_org_id="org-env")

            # 5) Durable Swarms parity methods (member management retired in #1198)
            client.list_swarms(
                limit=20,
                cursor="cur-1",
                state="running",
                parent_sandbox_id=sb_id,
                q="auth",
            )
            client.create_swarm(
                "fix-auth-race",
                parent_sandbox_id=sb_id,
                max_concurrency=4,
                max_spend_micros=2_000_000,
                max_wall_secs=120,
                idempotency_key="sw-idem-py-1",
            )
            client.get_swarm("sw-1")
            client.get_swarm_board(
                "sw-1", after_seq=2, target_member="branch-a", limit=50
            )
            client.post_swarm_board(
                "sw-1",
                "@branch-a verify lock order",
                target_member="branch-a",
                kind="board_post",
                labels=["concurrency"],
                priority=5,
                summary="Verify lock",
            )
            client.get_swarm_board_digest(
                "sw-1", max_tokens=1024, salience_falsified=True
            )
            client.patch_swarm_board(
                "sw-1",
                4,
                expected_revision=2,
                state="done",
                outcome="confirmed",
                lease_token="ltok_py_1",
            )
            client.lease_swarm_board(
                "sw-1",
                4,
                action="renew",
                holder="branch-a",
                lease_token="ltok_py_1",
                ttl_secs=90,
            )
            client.claim_next_swarm_board(
                "sw-1",
                holder="branch-a",
                label="concurrency",
                max_reopens=3,
                ttl_secs=120,
            )
            client.get_swarm_board_clock("sw-1")
            client.report_swarm_friction(
                "sw-1",
                "Missing seed",
                "db seed file absent",
                labels=["env"],
            )
            client.cancel_swarm("sw-1", action="close")
            client.wait_swarm(
                "sw-1",
                members=["branch-a", "branch-c"],
                any=True,
                timeout_secs=15,
                after_seq=3,
            )

            paths_seen = {(m, p) for m, p, _ in recorded}
            self.assertIn(("GET", "/.well-known/upstm-auth"), paths_seen)
            self.assertIn(("POST", "/v1/platform/support/impersonate"), paths_seen)
            self.assertIn(("DELETE", "/v1/orgs/org-env"), paths_seen)
            for expected_op in (
                ("GET", "/v1/swarms"),
                ("POST", "/v1/swarms"),
                ("GET", "/v1/swarms/sw-1"),
                ("GET", "/v1/swarms/sw-1/board"),
                ("POST", "/v1/swarms/sw-1/board"),
                ("PATCH", "/v1/swarms/sw-1/board/4"),
                ("POST", "/v1/swarms/sw-1/board/4/lease"),
                ("POST", "/v1/swarms/sw-1/board/claim-next"),
                ("GET", "/v1/swarms/sw-1/board/clock"),
                ("POST", "/v1/swarms/sw-1/cancel"),
                ("GET", "/v1/swarms/sw-1/wait"),
            ):
                self.assertIn(expected_op, paths_seen)
            create_rec = next(
                b for m, p, b in recorded if m == "POST" and p == "/v1/swarms"
            )
            self.assertEqual(create_rec["title"], "fix-auth-race")
            self.assertEqual(create_rec["max_spend_micros"], 2_000_000)
        finally:
            srv.shutdown()
            srv.server_close()
            otlp_srv.shutdown()
            otlp_srv.server_close()

    def test_swarm_handle_streams_events_and_returns_outcome(self) -> None:
        sb_id = "sb-fsn01-0123456789abcdef0123456789abcdef"
        seen: list[tuple[str, str, dict | None]] = []
        state_box = {"state": "running", "wait_polls": 0}

        class _SwarmHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                pass

            def _send_json(self, code: int, obj: object) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _handle(self, method: str) -> None:
                n = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(n) if n > 0 else b""
                body = json.loads(raw.decode("utf-8")) if raw else None
                parsed = urllib.parse.urlsplit(self.path)
                seen.append((method, parsed.path, body))

                if method == "POST" and parsed.path == "/v1/sandboxes":
                    self._send_json(200, {"sandbox_id": sb_id})
                elif method == "POST" and parsed.path == "/v1/swarms":
                    self._send_json(
                        201,
                        {
                            "org_id": "org-swarm",
                            "swarm_id": "sw-py-fluent",
                            "title": body["title"],
                            "state": "running",
                            "parent_sandbox_id": body["parent_sandbox_id"],
                            "spend_micros": 0,
                            "members": [],
                        },
                    )
                elif method == "GET" and parsed.path == "/v1/events/stream":
                    sse = (
                        b'event: swarm.org-swarm.sw-py-fluent.lifecycle\ndata: {"state":"running"}\n\n'
                        b'event: swarm.org-swarm.sw-py-fluent.wrapping_up\ndata: {"state":"wrapping_up","reason":"budget_reserve_90pct"}\n\n'
                        b'event: swarm.org-swarm.sw-py-fluent.settled\ndata: {"state":"closed","revoked_count":1}\n\n'
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Content-Length", str(len(sse)))
                    self.end_headers()
                    self.wfile.write(sse)
                elif method == "GET" and parsed.path == "/v1/swarms/sw-py-fluent/wait":
                    state_box["wait_polls"] += 1
                    state_box["state"] = "closed"
                    self._send_json(
                        200,
                        {
                            "swarm_id": "sw-py-fluent",
                            "state": "closed",
                            "done": [],
                            "active": [],
                            "timed_out": False,
                            "next_seq": 4,
                        },
                    )
                elif method == "GET" and parsed.path == "/v1/swarms/sw-py-fluent":
                    st = state_box["state"]
                    self._send_json(
                        200,
                        {
                            "org_id": "org-swarm",
                            "swarm_id": "sw-py-fluent",
                            "state": st,
                            "spend_micros": 300,
                            "members": [
                                {
                                    "member_name": "fix-a",
                                    "state": "failed" if st == "closed" else "bound",
                                },
                                {
                                    "member_name": "fix-b",
                                    "state": "released" if st == "closed" else "bound",
                                },
                            ],
                        },
                    )
                else:
                    self._send_json(200, {"ok": True})

            def do_GET(self):  # noqa: N802
                self._handle("GET")

            def do_POST(self):  # noqa: N802
                self._handle("POST")

            def do_DELETE(self):  # noqa: N802
                self._handle("DELETE")

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SwarmHandler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            client = UpstmClient(
                base_url=f"http://127.0.0.1:{port}",
                org_id="org-swarm",
                bearer_token="upk_py_swarm",
            )
            sb = Sandbox.create(client=client)
            with sb.swarm(max_concurrency=8, max_spend_micros=2_000_000) as swarm:
                self.assertIsInstance(swarm, SwarmHandle)
                create_body = next(
                    b for (m, p, b) in seen if (m, p) == ("POST", "/v1/swarms")
                )
                self.assertNotIn("members", create_body)
                # Member management is retired (#1198): the handle exposes only
                # the board, event, wait and whole-swarm operations.
                public = sorted(n for n in dir(SwarmHandle) if not n.startswith("_"))
                self.assertEqual(
                    public,
                    [
                        "board", "board_audit", "board_clock", "board_digest", "cancel",
                        "claim_next", "events", "get_cursor", "lease_board", "outcome",
                        "patch_board", "post_board", "put_cursor", "refresh",
                        "report_friction", "resolve_board", "wait",
                    ],
                )
                self.assertEqual(
                    [
                        n for n in dir(client)
                        if "swarm" in n and "member" in n and not n.startswith("_")
                    ],
                    [],
                )

                evs = list(swarm.events())
                self.assertEqual([e["kind"] for e in evs], ["lifecycle", "wrapping_up", "settled"])
                self.assertEqual(evs[2]["payload"]["revoked_count"], 1)

                out = swarm.outcome()
                self.assertEqual(out["state"], "closed")
                self.assertEqual(out["revoked_count"], 1)
                self.assertEqual(state_box["wait_polls"], 1)

            # Because swarm reached terminal `closed`, __exit__ must NOT call /cancel
            self.assertFalse(
                any(p == "/v1/swarms/sw-py-fluent/cancel" for _, p, _ in seen)
            )
            # cancel_reason on cancel
            swarm.cancel(action="cancel", cancel_reason="budget_exhausted")
            self.assertTrue(
                any(
                    p == "/v1/swarms/sw-py-fluent/cancel" and b.get("cancel_reason") == "budget_exhausted"
                    for (_, p, b) in seen
                    if b
                )
            )
            # Verify early exit on active swarm DOES call /cancel
            with sb.swarm() as active_sw:
                self.assertEqual(active_sw.snapshot["state"], "running")
            self.assertTrue(
                any(p == "/v1/swarms/sw-py-fluent/cancel" for _, p, _ in seen)
            )
        finally:
            srv.shutdown()
            srv.server_close()

    def test_e2b_files_workspace_path_normalization_and_rejection(self) -> None:
        # Valid workspace-relative and /workspace/... normalizations
        self.assertEqual(_normalize_e2b_workspace_path("/workspace"), ".")
        self.assertEqual(_normalize_e2b_workspace_path("/workspace/"), ".")
        self.assertEqual(_normalize_e2b_workspace_path("/workspace/blob.bin"), "blob.bin")
        self.assertEqual(
            _normalize_e2b_workspace_path("/workspace/qa dir/ünïcødé ✓/notes 📝.txt"),
            "qa dir/ünïcødé ✓/notes 📝.txt",
        )
        self.assertEqual(
            _normalize_e2b_workspace_path("qa dir/ünïcødé ✓/notes 📝.txt"),
            "qa dir/ünïcødé ✓/notes 📝.txt",
        )
        self.assertEqual(_normalize_e2b_workspace_path("foo..bar.txt"), "foo..bar.txt")
        self.assertEqual(_normalize_e2b_workspace_path("."), ".")

        # Non-/workspace absolute paths fail closed with actionable guidance
        for bad_abs in (
            "/tmp/qa dir/notes.txt",
            "/home/user/app.py",
            "/hello.txt",
            "/",
            "/workspace2/foo.txt",
        ):
            with self.assertRaises(PlatformError, msg=bad_abs) as cm:
                _normalize_e2b_workspace_path(bad_abs)
            self.assertEqual(cm.exception.status, 400)
            self.assertEqual(cm.exception.code, "invalid_path")
            self.assertFalse(cm.exception.retryable)
            self.assertIn("/workspace", cm.exception.message)
            self.assertIn("workspace-relative", cm.exception.message)
            self.assertIn("commands.run", cm.exception.message)

        # Traversal, malformed /workspace/, empty, and NUL paths fail closed
        for bad_rel in (
            "/workspace//foo.txt",
            "/workspace/../etc/passwd",
            "../etc/passwd",
            "sub/../../etc/passwd",
            "",
            "bad\x00path.txt",
        ):
            with self.assertRaises(PlatformError, msg=bad_rel) as cm:
                _normalize_e2b_workspace_path(bad_rel)
            self.assertEqual(cm.exception.status, 400)
            self.assertEqual(cm.exception.code, "invalid_path")
            self.assertFalse(cm.exception.retryable)

        # HTTP-boundary proof across all 5 E2BFiles methods (read, write, list, exists, remove)
        sb_id = "sb-fsn01-abcdefabcdefabcdefabcdefabcdefab"
        recorded_queries: list[tuple[str, dict[str, list[str]]]] = []

        class _FilesHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                pass

            def _send_json(self, code: int, obj: object) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _handle(self, method: str) -> None:
                n = int(self.headers.get("Content-Length", "0"))
                if n > 0:
                    self.rfile.read(n)
                parsed = urllib.parse.urlsplit(self.path)
                qs = urllib.parse.parse_qs(parsed.query)
                recorded_queries.append((method, qs))
                if method == "GET" and qs.get("stat") == ["1"]:
                    self._send_json(200, {"path": qs.get("path", [""])[0], "size": 3})
                elif method == "GET" and qs.get("list") == ["1"]:
                    self._send_json(200, {"entries": []})
                elif method == "GET":
                    body = b"abc"
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self._send_json(200, {"ok": True})

            def do_GET(self):  # noqa: N802
                self._handle("GET")

            def do_PUT(self):  # noqa: N802
                self._handle("PUT")

            def do_DELETE(self):  # noqa: N802
                self._handle("DELETE")

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _FilesHandler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            client = UpstmClient(
                base_url=f"http://127.0.0.1:{port}",
                org_id="org-e2b",
                bearer_token="upk_py_e2b",
            )
            e2b = E2BSandbox(sb_id, client)
            ws_unicode = "/workspace/qa dir/ünïcødé ✓/notes 📝.txt"
            rel_unicode = "qa dir/ünïcødé ✓/notes 📝.txt"

            e2b.files.write(ws_unicode, "abc")
            self.assertEqual(e2b.files.read(ws_unicode), "abc")
            self.assertTrue(e2b.files.exists(ws_unicode))
            e2b.files.list("/workspace")
            e2b.files.list("/workspace/")
            e2b.files.remove(rel_unicode)

            wire_paths = [qs.get("path", [""])[0] for _, qs in recorded_queries]
            self.assertEqual(
                wire_paths,
                [rel_unicode, rel_unicode, rel_unicode, ".", ".", rel_unicode],
            )

            recorded_queries.clear()
            for rejected in ("/tmp/qa dir/notes.txt", "/workspace/../etc/passwd"):
                for op in (
                    lambda p=rejected: e2b.files.read(p),
                    lambda p=rejected: e2b.files.write(p, "data"),
                    lambda p=rejected: e2b.files.list(p),
                    lambda p=rejected: e2b.files.exists(p),
                    lambda p=rejected: e2b.files.remove(p),
                ):
                    with self.assertRaises(PlatformError) as cm:
                        op()
                    self.assertEqual(cm.exception.status, 400)
                    self.assertEqual(cm.exception.code, "invalid_path")
            self.assertEqual(recorded_queries, [])
        finally:
            srv.shutdown()
            srv.server_close()


class TestGp06SwarmRunAndProjectParity(unittest.TestCase):
    def test_gp06_methods_namespaces_and_diff_scope_violation_mapping(self) -> None:
        recorded: list[tuple[str, str, dict | None, dict[str, str]]] = []
        run_id = "run-0123456789abcdef0123456789abcdef"

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                pass

            def _handle(self, method: str) -> None:
                n = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(n) if n > 0 else b""
                parsed = urllib.parse.urlsplit(self.path)
                body_json = json.loads(raw.decode("utf-8")) if raw else None
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                recorded.append((method, self.path, body_json, hdrs))

                if method == "POST" and parsed.path == "/v1/runs":
                    spec = (body_json or {}).get("spec") or {}
                    if spec.get("diff_scope_guard"):
                        err = json.dumps({
                            "code": "diff_scope_violation",
                            "message": "diff_scope_violation: evals/eval.py",
                            "violated_paths": ["evals/eval.py", "evals/helper.py"],
                        }).encode("utf-8")
                        self.send_response(422)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(err)))
                        self.end_headers()
                        self.wfile.write(err)
                        return
                    resp = json.dumps({"run_id": run_id}).encode("utf-8")
                elif method == "GET" and parsed.path == f"/v1/runs/{run_id}/artifacts/patch.diff":
                    data = b"+ok\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/x-diff")
                    self.send_header("X-Upstm-Artifact-Blake3", "ab" * 32)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                elif method == "GET" and parsed.path == "/v1/swarms/sw-1/board/audit":
                    resp = json.dumps({"swarm_id": "sw-1", "total_entries": 5, "thrashing_entries": []}).encode("utf-8")
                elif method == "POST" and parsed.path == "/v1/swarms/sw-1/board/7/resolve":
                    resp = json.dumps({"seq": 7, "revision": 2, "state": "done", "outcome": "confirmed"}).encode("utf-8")
                elif parsed.path == "/v1/swarms/sw-1/cursors/director":
                    resp = json.dumps({"cursor_key": "director", "last_board_seq": 7, "last_chat_seq": 1, "state_json": {}}).encode("utf-8")
                elif parsed.path == "/v1/projects/proj-1/swarm-board":
                    resp = json.dumps({"project_id": "proj-1", "swarm_count": 2, "entries": [], "messages": []}).encode("utf-8")
                else:
                    resp = json.dumps({"ok": True}).encode("utf-8")

                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

            def do_GET(self):  # noqa: N802
                self._handle("GET")

            def do_POST(self):  # noqa: N802
                self._handle("POST")

            def do_PUT(self):  # noqa: N802
                self._handle("PUT")

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            client = UpstmClient(
                base_url=f"http://127.0.0.1:{port}",
                org_id="org-gp06",
                bearer_token="upk_gp06",
            )
            with self.assertRaises(ValueError):
                client.create_swarm("bad", coordinator_shell=True)

            client.create_sandbox(
                swarm_id="sw-1",
                member_name="worker-a",
                role="worker",
                project_id="proj-1",
                env_tier="dev",
                platform_identity={"enabled": True, "capabilities": ["swarm:read", "swarm:board"]},
            )
            sb_req = next(r for r in recorded if r[0] == "POST" and r[1] == "/v1/sandboxes")
            self.assertEqual(sb_req[2]["swarm_id"], "sw-1")
            self.assertEqual(sb_req[2]["member_name"], "worker-a")
            self.assertEqual(sb_req[2]["role"], "worker")
            self.assertEqual(sb_req[3]["x-upstm-project-id"], "proj-1")
            self.assertEqual(sb_req[3]["x-upstm-env"], "dev")

            resolved = client.swarms.resolve_decision("sw-1", 7, expected_revision=1, outcome="confirmed", note="lgtm")
            self.assertEqual(resolved["state"], "done")
            audit = client.swarms.board_audit("sw-1")
            self.assertEqual(audit["total_entries"], 5)
            client.swarms.board_digest("sw-1", after_seq=2, lane="deltanet", label="bug", max_tokens=1024)
            client.swarms.put_cursor("sw-1", "director", last_board_seq=7, state_json={"frontier": "g1"})
            cur = client.swarms.get_cursor("sw-1", "director", member_name="coordinator")
            self.assertEqual(cur["last_board_seq"], 7)

            raw_bytes, meta = client.runs.get_artifact(run_id, "patch.diff", project_id="proj-1", env_tier="dev", with_metadata=True)
            self.assertEqual(raw_bytes, b"+ok\n")
            self.assertEqual(meta["blake3_hex"], "ab" * 32)
            client.runs.list_artifacts(run_id, project_id="proj-1", env_tier="dev")

            proj_board = client.projects.swarm_board("proj-1", outcome="falsified", lane="deltanet")
            self.assertEqual(proj_board["swarm_count"], 2)

            with self.assertRaises(DiffScopeViolationError) as cm:
                client.runs.submit_managed(
                    {
                        "source": {"kind": "template", "template_id": "tpl-eval"},
                        "command": ["pytest"],
                        "patch_from_run": {"run_id": run_id, "artifact_name": "patch.diff"},
                        "diff_scope_guard": {"allow_globs": ["src/**"], "deny_globs": ["evals/**"]},
                    },
                    project_id="proj-1",
                    env_tier="dev",
                )
            self.assertEqual(cm.exception.status, 422)
            self.assertEqual(cm.exception.code, "diff_scope_violation")
            self.assertEqual(cm.exception.violated_paths, ["evals/eval.py", "evals/helper.py"])
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
