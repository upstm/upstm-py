"""Runs, schedules, ABAC, SCIM, cells, quotas, and RuntimeClient APIs."""

from __future__ import annotations

import time
from collections.abc import Callable, Iterator
from typing import TYPE_CHECKING, Any, cast

from ._transport import (
    _UNSET,
    DEFAULT_REGION,
    SHORT_WAIT_THRESHOLD_MS,
    _build_query_path,
    _iter_cursor_pages,
    _optional_org_id,
    _PlatformClientBase,
    _quote_seg,
    _resolve_env_connection,
    parse_sandbox_id,
)

if TYPE_CHECKING:
    from .client import PlatformClient


class _RunsClientMixin(_PlatformClientBase):

    def get_abac_policies(self, org_id: str | None = None) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json("GET", f"/v1/orgs/{oid}/abac-policies")

    def set_abac_policies(
        self, policy: dict[str, Any], org_id: str | None = None
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json("PUT", f"/v1/orgs/{oid}/abac-policies", body=policy)

    def evaluate_abac(
        self, ctx: dict[str, Any], org_id: str | None = None
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json(
            "POST", f"/v1/orgs/{oid}/abac-policies/evaluate", body=ctx
        )

    def list_federation_regions(self) -> dict[str, Any]:
        return self._request_json("GET", "/v1/federation/regions")

    def list_audit_partitions(self) -> dict[str, Any]:
        return self._request_json("GET", "/v1/admin/audit-partitions")

    def ensure_audit_partitions(self, months_ahead: int = 6) -> dict[str, Any]:
        return self._request_json(
            "POST",
            "/v1/admin/audit-partitions/ensure",
            body={"months_ahead": months_ahead},
        )

    def org_audit(
        self,
        limit: int = 50,
        cursor: str | None = None,
        source: str | None = None,
        scope: str | None = None,
        cell: str | None = None,
        org_id: str | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        path = _build_query_path(
            f"/v1/orgs/{oid}/audit",
            {
                "limit": limit,
                "cursor": cursor,
                "source": source,
                "scope": scope,
                "cell": cell,
            },
        )
        return self._request_json("GET", path)

    def iter_org_audit(
        self,
        limit: int = 50,
        cursor: str | None = None,
        source: str | None = None,
        scope: str | None = None,
        cell: str | None = None,
        org_id: str | None = None,
    ) -> Iterator[dict[str, Any]]:
        return _iter_cursor_pages(
            lambda cur: self.org_audit(
                limit=limit,
                cursor=cur,
                source=source,
                scope=scope,
                cell=cell,
                org_id=org_id,
            ),
            ("events", "platform_events"),
            cursor=cursor,
        )

    def list_runs(
        self,
        limit: int = 100,
        cursor: str | None = None,
        state: str | None = None,
        org_id: str | None = None,
        *,
        q: str | None = None,
        queue: str | None = None,
        root_only: bool | None = None,
        created_after: str | int | None = None,
        created_before: str | int | None = None,
    ) -> dict[str, Any]:
        path = _build_query_path(
            "/v1/runs",
            {
                "org_id": _optional_org_id(org_id, self.org_id),
                "limit": limit,
                "cursor": cursor,
                "state": state,
                "q": q,
                "queue": queue,
                "root_only": "true" if root_only else ("false" if root_only is False else None),
                "created_after": str(created_after) if created_after is not None else None,
                "created_before": str(created_before) if created_before is not None else None,
            },
        )
        return self._request_json("GET", path)

    def iter_runs(
        self,
        limit: int = 100,
        cursor: str | None = None,
        state: str | None = None,
        org_id: str | None = None,
        *,
        q: str | None = None,
        queue: str | None = None,
        root_only: bool | None = None,
        created_after: str | int | None = None,
        created_before: str | int | None = None,
    ) -> Iterator[dict[str, Any]]:
        return _iter_cursor_pages(
            lambda cur: self.list_runs(
                limit=limit,
                cursor=cur,
                state=state,
                org_id=org_id,
                q=q,
                queue=queue,
                root_only=root_only,
                created_after=created_after,
                created_before=created_before,
            ),
            "runs",
            cursor=cursor,
        )

    def _telemetry_request(
        self,
        org_id: str | None,
        project_id: str | None,
        env_tier: str | None,
    ) -> tuple[str | None, dict[str, str] | None, bool]:
        resolved_org = _optional_org_id(org_id, self.org_id)
        # The runtime rejects an org header that differs from `?org_id=`.
        org_override = resolved_org is not None and resolved_org != self.org_id
        headers: dict[str, str] = {}
        if org_override and resolved_org is not None:
            headers["X-Upstm-Org-Id"] = resolved_org
        if project_id is not None:
            headers["X-Upstm-Project-Id"] = project_id
        if env_tier is not None:
            headers["X-Upstm-Env"] = env_tier
        return resolved_org, (headers or None), not org_override

    def get_run_metrics(
        self,
        *,
        window: str | None = None,
        bucket: str | None = None,
        queue: str | None = None,
        org_id: str | None = None,
        project_id: str | None = None,
        env_tier: str | None = None,
    ) -> dict[str, Any]:
        resolved_org, headers, include_org = self._telemetry_request(
            org_id, project_id, env_tier
        )
        path = _build_query_path(
            "/v1/runs/metrics",
            {
                "org_id": resolved_org,
                "window": window,
                "bucket": bucket,
                "queue": queue,
            },
        )
        return self._request_json(
            "GET", path, headers=headers, include_org=include_org
        )

    def list_queues(
        self,
        *,
        window: str | None = None,
        queue: str | None = None,
        org_id: str | None = None,
        project_id: str | None = None,
        env_tier: str | None = None,
    ) -> dict[str, Any]:
        resolved_org, headers, include_org = self._telemetry_request(
            org_id, project_id, env_tier
        )
        path = _build_query_path(
            "/v1/queues",
            {"org_id": resolved_org, "window": window, "queue": queue},
        )
        return self._request_json(
            "GET", path, headers=headers, include_org=include_org
        )

    def get_auth_discovery(self) -> dict[str, Any]:
        return self._request_json("GET", "/.well-known/upstm-auth", include_org=False)

    def exchange_sts_token(
        self,
        subject_token: str,
        *,
        grant_type: str = "urn:ietf:params:oauth:grant-type:token-exchange",
        subject_token_type: str = "urn:ietf:params:oauth:token-type:jwt",
        org_id: str | None = None,
        ttl_secs: int | None = None,
        project_ids: list[str] | None = None,
        env_tier: str | None = None,
        capabilities: list[str] | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "subject_token": subject_token,
            "grant_type": grant_type,
            "subject_token_type": subject_token_type,
        }
        oid = _optional_org_id(org_id, self.org_id)
        if oid is not None:
            body["org_id"] = oid
        if ttl_secs is not None:
            body["ttl_secs"] = ttl_secs
        if project_ids is not None:
            body["project_ids"] = project_ids
        if env_tier is not None:
            body["env_tier"] = env_tier
        if capabilities is not None:
            body["capabilities"] = capabilities
        return self._request_json(
            "POST", "/v1/auth/sts/exchange", body=body, include_org=False
        )

    def mcp_call(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        id: str | int | None = 1,
        jsonrpc: str = "2.0",
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"jsonrpc": jsonrpc, "id": id, "method": method}
        if params is not None:
            body["params"] = params
        return self._request_json("POST", "/mcp", body=body)

    def list_scim_users(
        self,
        *,
        filter: str | None = None,
        start_index: int | None = None,
        count: int | None = None,
    ) -> dict[str, Any]:
        path = _build_query_path(
            "/scim/v2/Users",
            {"filter": filter, "startIndex": start_index, "count": count},
        )
        return self._request_json("GET", path)

    def create_scim_user(self, user: dict[str, Any]) -> dict[str, Any]:
        return self._request_json("POST", "/scim/v2/Users", body=user)

    def get_scim_user(self, user_id: str) -> dict[str, Any]:
        return self._request_json("GET", f"/scim/v2/Users/{_quote_seg(user_id)}")

    def replace_scim_user(self, user_id: str, user: dict[str, Any]) -> dict[str, Any]:
        return self._request_json(
            "PUT", f"/scim/v2/Users/{_quote_seg(user_id)}", body=user
        )

    def patch_scim_user(self, user_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        return self._request_json(
            "PATCH", f"/scim/v2/Users/{_quote_seg(user_id)}", body=patch
        )

    def delete_scim_user(self, user_id: str) -> dict[str, Any]:
        return self._request_json("DELETE", f"/scim/v2/Users/{_quote_seg(user_id)}")

    def list_scim_groups(self) -> dict[str, Any]:
        return self._request_json("GET", "/scim/v2/Groups")

    def create_scim_group(self, group: dict[str, Any]) -> dict[str, Any]:
        return self._request_json("POST", "/scim/v2/Groups", body=group)

    def patch_scim_group(self, patch: dict[str, Any]) -> dict[str, Any]:
        return self._request_json("PATCH", "/scim/v2/Groups", body=patch)

    def list_cells(
        self, *, limit: int | None = None, cursor: str | None = None
    ) -> dict[str, Any]:
        path = _build_query_path("/v1/cells", {"limit": limit, "cursor": cursor})
        return self._request_json("GET", path)

    def iter_cells(
        self, *, limit: int | None = None, cursor: str | None = None
    ) -> Iterator[dict[str, Any]]:
        return self._paginate_header_cursor(
            lambda cur: self._request_json_with_headers(
                "GET",
                _build_query_path("/v1/cells", {"limit": limit, "cursor": cur}),
            ),
            "cells",
            cursor=cursor,
        )

    def drain_cell(self, cell_id: str, draining: bool = True) -> dict[str, Any]:
        return self._request_json(
            "POST",
            f"/v1/cells/{_quote_seg(cell_id)}/drain",
            body={"draining": draining},
        )

    def evacuate_cell(
        self,
        cell_id: str,
        region: str | None = None,
        org_id: str | None = None,
    ) -> dict[str, Any]:
        return self._request_json(
            "POST",
            f"/v1/cells/{_quote_seg(cell_id)}/evacuate",
            body={
                "org_id": org_id or self.org_id or "platform",
                "region": region or self.region or DEFAULT_REGION,
            },
        )

    def list_scheduler_pools(self) -> dict[str, Any]:
        return self._request_json("GET", "/v1/scheduler/pools")

    def submit_run(
        self,
        work_id: str,
        request_id: str,
        priority: str = "interactive",
        queue: str = "default",
        preferred_cell: str | None = None,
        idempotency_key: str | None = None,
        idempotency_scope: str = "global",
        idempotency_ttl_secs: int = 3600,
        *,
        org_id: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "org_id": self._resolve_org_id(org_id),
            "work_id": work_id,
            "request_id": request_id,
            "priority": priority,
            "queue": queue,
        }
        if preferred_cell:
            body["preferred_cell"] = preferred_cell
        if idempotency_key:
            body["idempotency_key"] = idempotency_key
            body["idempotency_scope"] = idempotency_scope
            body["idempotency_ttl_secs"] = idempotency_ttl_secs
        return self._request_json(
            "POST", "/v1/runs", body=body, idempotency_key=idempotency_key
        )

    def submit_managed_run(
        self,
        spec: dict[str, Any],
        *,
        project_id: str,
        env_tier: str,
        org_id: str | None = None,
        region: str | None = None,
        queue: str | None = None,
        priority: str | None = None,
        swarm_id: str | None = None,
        member_name: str | None = None,
        lane: str | None = None,
        estimated_cost_micros: int | None = None,
        approval_justification: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "org_id": self._resolve_org_id(org_id),
            "project_id": project_id,
            "env_tier": env_tier,
            "spec": spec,
        }
        if region is not None:
            body["region"] = region
        if queue is not None:
            body["queue"] = queue
        if priority is not None:
            body["priority"] = priority
        if swarm_id is not None:
            body["swarm_id"] = swarm_id
        if member_name is not None:
            body["member_name"] = member_name
        if lane is not None:
            body["lane"] = lane
        if estimated_cost_micros is not None:
            body["estimated_cost_micros"] = estimated_cost_micros
        if approval_justification is not None:
            body["approval_justification"] = approval_justification
        headers = {
            "X-Upstm-Run-Kind": "managed",
            "X-Upstm-Project-Id": project_id,
            "X-Upstm-Env": env_tier,
        }
        return self._request_json(
            "POST",
            "/v1/runs",
            headers=headers,
            body=body,
            region=region,
            idempotency_key=idempotency_key,
        )

    def get_run(self, work_id: str) -> dict[str, Any]:
        return self._request_json("GET", f"/v1/runs/{_quote_seg(work_id)}")

    def list_run_artifacts(
        self,
        work_id: str,
        *,
        project_id: str | None = None,
        env_tier: str | None = None,
    ) -> dict[str, Any]:
        headers: dict[str, str] = {"X-Upstm-Run-Kind": "managed"}
        if project_id is not None:
            headers["X-Upstm-Project-Id"] = project_id
        if env_tier is not None:
            headers["X-Upstm-Env"] = env_tier
        return self._request_json(
            "GET",
            f"/v1/runs/{_quote_seg(work_id)}/artifacts",
            headers=headers,
        )

    def get_run_artifact(
        self,
        work_id: str,
        artifact_name: str,
        *,
        project_id: str | None = None,
        env_tier: str | None = None,
        with_metadata: bool = False,
    ) -> bytes | tuple[bytes, dict[str, str]]:
        headers: dict[str, str] = {"X-Upstm-Run-Kind": "managed"}
        if project_id is not None:
            headers["X-Upstm-Project-Id"] = project_id
        if env_tier is not None:
            headers["X-Upstm-Env"] = env_tier
        path = f"/v1/runs/{_quote_seg(work_id)}/artifacts/{_quote_seg(artifact_name)}"
        with self._open("GET", path, extra_headers=headers) as resp:
            raw = resp.read()
            if not with_metadata:
                return raw
            meta = {
                "blake3_hex": str(resp.headers.get("X-Upstm-Artifact-Blake3") or ""),
                "media_type": str(resp.headers.get("Content-Type") or "application/octet-stream"),
            }
            return raw, meta

    def approve_run(
        self, work_id: str, *, approved: bool, region: str | None = None
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"approved": approved}
        reg = region or self.region
        if reg:
            body["region"] = reg
        return self._request_json(
            "POST", f"/v1/runs/{_quote_seg(work_id)}/approve", body=body, region=reg
        )

    def signal_run(
        self, work_id: str, *, region: str | None = None
    ) -> dict[str, Any]:
        body: dict[str, Any] = {}
        reg = region or self.region
        if reg:
            body["region"] = reg
        return self._request_json(
            "POST", f"/v1/runs/{_quote_seg(work_id)}/signal", body=body, region=reg
        )

    def suspend_run(
        self,
        work_id: str,
        *,
        epoch: int,
        sandbox_id: str,
        checkpoint: str,
        wait: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        parse_sandbox_id(sandbox_id)
        body: dict[str, Any] = {
            "epoch": epoch,
            "sandbox_id": sandbox_id,
            "checkpoint": checkpoint,
        }
        if wait is not None:
            body["wait"] = wait
        return self._request_json(
            "POST", f"/v1/runs/{_quote_seg(work_id)}/suspend", body=body
        )

    def list_run_turns(
        self, work_id: str, *, limit: int | None = None, cursor: str | None = None
    ) -> dict[str, Any]:
        path = _build_query_path(
            f"/v1/runs/{_quote_seg(work_id)}/turns",
            {"limit": limit, "cursor": cursor},
        )
        return self._request_json("GET", path)

    def iter_run_turns(
        self, work_id: str, *, limit: int | None = None, cursor: str | None = None
    ) -> Iterator[dict[str, Any]]:
        base = f"/v1/runs/{_quote_seg(work_id)}/turns"
        return self._paginate_header_cursor(
            lambda cur: self._request_json_with_headers(
                "GET", _build_query_path(base, {"limit": limit, "cursor": cur})
            ),
            "turns",
            cursor=cursor,
        )

    def record_run_turn(
        self,
        work_id: str,
        *,
        action: str,
        epoch: int | None = None,
        prompt_sha256: str | None = None,
        turn_seq: int | None = None,
        output_summary: str | None = None,
        reason: str | None = None,
        keys_cleared: bool | None = None,
        owner_locked: bool | None = None,
        vm_stopped: bool | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"action": action}
        if epoch is not None:
            body["epoch"] = epoch
        if prompt_sha256 is not None:
            body["prompt_sha256"] = prompt_sha256
        if turn_seq is not None:
            body["turn_seq"] = turn_seq
        if output_summary is not None:
            body["output_summary"] = output_summary
        if reason is not None:
            body["reason"] = reason
        if keys_cleared is not None:
            body["keys_cleared"] = keys_cleared
        if owner_locked is not None:
            body["owner_locked"] = owner_locked
        if vm_stopped is not None:
            body["vm_stopped"] = vm_stopped
        return self._request_json(
            "POST", f"/v1/runs/{_quote_seg(work_id)}/turns", body=body
        )

    def complete_run(self, work_id: str, epoch: int = 1) -> dict[str, Any]:
        return self._request_json(
            "POST", f"/v1/runs/{_quote_seg(work_id)}/complete", body={"epoch": epoch}
        )

    def fail_run(
        self,
        work_id: str,
        error: str,
        max_attempts: int = 3,
        base_backoff_secs: int = 5,
        now_secs: int | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "error": error,
            "max_attempts": max_attempts,
            "base_backoff_secs": base_backoff_secs,
        }
        if now_secs is not None:
            body["now_secs"] = now_secs
        return self._request_json(
            "POST", f"/v1/runs/{_quote_seg(work_id)}/fail", body=body
        )

    def wait_for_event(
        self, work_id: str, signal_name: str, waitpoint_id: str | None = None
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"signal_name": signal_name}
        if waitpoint_id:
            body["waitpoint_id"] = waitpoint_id
        return self._request_json(
            "POST", f"/v1/runs/{_quote_seg(work_id)}/wait/event", body=body
        )

    def wait_for_duration(
        self, work_id: str, duration_ms: int, checkpoint: str | None = None
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"duration_ms": duration_ms}
        if checkpoint:
            body["checkpoint"] = checkpoint
        return self._request_json(
            "POST", f"/v1/runs/{_quote_seg(work_id)}/wait/duration", body=body
        )

    def batch_fork_and_wait(
        self,
        parent_work_id: str,
        items: list[dict[str, Any]],
        *,
        batch_id: str | None = None,
        seal: bool = True,
        deadline_secs: int = 300,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "items": items,
            "seal": seal,
            "deadline_secs": deadline_secs,
        }
        if batch_id:
            body["batch_id"] = batch_id
        return self._request_json(
            "POST", f"/v1/runs/{_quote_seg(parent_work_id)}/batch-fork", body=body
        )

    def reap_batches(self, now_secs: int | None = None) -> dict[str, Any]:
        body = {"now_secs": now_secs} if now_secs is not None else {}
        return self._request_json("POST", "/v1/batches/reap", body=body)

    def emit_signal(
        self,
        name: str,
        payload: dict[str, Any] | None = None,
        org_id: str | None = None,
    ) -> dict[str, Any]:
        return self._request_json(
            "POST",
            f"/v1/signals/{_quote_seg(name)}",
            body={"org_id": self._resolve_org_id(org_id), "payload": payload or {}},
        )

    def list_dead_letters(
        self,
        org_id: str | None = None,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        path = _build_query_path(
            f"/v1/dead-letters/{oid}", {"limit": limit, "cursor": cursor}
        )
        return self._request_json("GET", path)

    def iter_dead_letters(
        self,
        org_id: str | None = None,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> Iterator[dict[str, Any]]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        base = f"/v1/dead-letters/{oid}"
        return self._paginate_header_cursor(
            lambda cur: self._request_json_with_headers(
                "GET", _build_query_path(base, {"limit": limit, "cursor": cur})
            ),
            "dead_letters",
            cursor=cursor,
        )

    def replay_dead_letter(self, work_id: str) -> dict[str, Any]:
        return self._request_json(
            "POST", f"/v1/dead-letters/{_quote_seg(work_id)}/replay", body={}
        )

    def prewarm_generation(
        self,
        generation_id: str,
        *,
        org_id: str | None = None,
        region: str | None = None,
        target_count: int = 1,
        max_cells: int = 8,
        source_peer_addr: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "org_id": self._resolve_org_id(org_id),
            "region": region or self.region or DEFAULT_REGION,
            "target_count": target_count,
            "max_cells": max_cells,
        }
        if source_peer_addr:
            body["source_peer_addr"] = source_peer_addr
        return self._request_json(
            "POST", f"/v1/generations/{_quote_seg(generation_id)}/prewarm", body=body
        )

    def list_schedules(
        self,
        org_id: str | None = None,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        path = _build_query_path(
            f"/v1/schedules/{oid}", {"limit": limit, "cursor": cursor}
        )
        return self._request_json("GET", path)

    def iter_schedules(
        self,
        org_id: str | None = None,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> Iterator[dict[str, Any]]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        base = f"/v1/schedules/{oid}"
        return self._paginate_header_cursor(
            lambda cur: self._request_json_with_headers(
                "GET", _build_query_path(base, {"limit": limit, "cursor": cur})
            ),
            "schedules",
            cursor=cursor,
        )

    def upsert_schedule(
        self,
        schedule_id: str,
        cron_expr: str,
        *,
        org_id: str | None = None,
        queue: str = "default",
        priority: str = "batch",
        next_fire_at: int | None = None,
        enabled: bool | None = None,
        fire_input: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "schedule_id": schedule_id,
            "org_id": self._resolve_org_id(org_id),
            "queue": queue,
            "cron_expr": cron_expr,
            "priority": priority,
        }
        if fire_input is not None:
            body["fire_input"] = fire_input
        if enabled is not None:
            body["enabled"] = enabled
        if next_fire_at is not None:
            body["next_fire_at"] = next_fire_at
        return self._request_json("POST", "/v1/schedules", body=body)

    def delete_schedule(
        self, schedule_id: str, org_id: str | None = None
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json(
            "DELETE", f"/v1/schedules/{oid}/{_quote_seg(schedule_id)}"
        )

    def trigger_schedule(
        self,
        schedule_id: str,
        *,
        org_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json(
            "POST",
            f"/v1/schedules/{oid}/{_quote_seg(schedule_id)}/trigger",
            body={},
            idempotency_key=idempotency_key,
        )

    def tick_schedules(self, now_secs: int | None = None) -> dict[str, Any]:
        body = {"now_secs": now_secs} if now_secs is not None else {}
        return self._request_json("POST", "/v1/schedules/tick", body=body)

    def set_quota(
        self,
        max_concurrent_runs: int | None = None,
        max_vcpu_seconds: int | None = None,
        *,
        max_concurrent_sandboxes: int | None = None,
        max_vcpu_concurrent: int | None = None,
        max_mem_mib_concurrent: int | None = None,
        max_disk_gib_total: int | None = None,
        hard_cap_action: str | None = None,
        grace_seconds: int | None = None,
        plan_tier: str | None = None,
        billing_verified: bool | None = None,
        stripe_customer_id: Any = _UNSET,
        org_id: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"org_id": self._resolve_org_id(org_id)}
        if max_concurrent_runs is not None:
            body["max_concurrent_runs"] = max_concurrent_runs
        if max_vcpu_seconds is not None:
            body["max_vcpu_seconds"] = max_vcpu_seconds
        if max_concurrent_sandboxes is not None:
            body["max_concurrent_sandboxes"] = max_concurrent_sandboxes
        if max_vcpu_concurrent is not None:
            body["max_vcpu_concurrent"] = max_vcpu_concurrent
        if max_mem_mib_concurrent is not None:
            body["max_mem_mib_concurrent"] = max_mem_mib_concurrent
        if max_disk_gib_total is not None:
            body["max_disk_gib_total"] = max_disk_gib_total
        if hard_cap_action is not None:
            body["hard_cap_action"] = hard_cap_action
        if grace_seconds is not None:
            body["grace_seconds"] = grace_seconds
        if plan_tier is not None:
            body["plan_tier"] = plan_tier
        if billing_verified is not None:
            body["billing_verified"] = billing_verified
        if stripe_customer_id is not _UNSET:
            body["stripe_customer_id"] = stripe_customer_id
        return self._request_json("POST", "/v1/quotas", body=body)

    def get_quota(self, org_id: str | None = None) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json("GET", f"/v1/quotas/{oid}")

    def org_usage(self, org_id: str | None = None) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json("GET", f"/v1/orgs/{oid}/usage")


class RuntimeClient:
    """Zero-dependency HTTP/1.1 client for `runtime-engine` durable runs, cron, and DLQ."""

    def __init__(
        self,
        base_url: str,
        org_id: str,
        timeout_s: float = 20.0,
        bearer_token: str | None = None,
        bearer_token_provider: Callable[[], str] | None = None,
        traceparent: str | None = None,
        max_retries: int = 3,
        retry_base_delay_s: float = 0.25,
        retry_max_delay_s: float = 30.0,
    ) -> None:
        from .client import PlatformClient

        self._client = PlatformClient(
            base_url=base_url,
            org_id=org_id,
            timeout_s=timeout_s,
            bearer_token=bearer_token,
            bearer_token_provider=bearer_token_provider,
            traceparent=traceparent,
            max_retries=max_retries,
            retry_base_delay_s=retry_base_delay_s,
            retry_max_delay_s=retry_max_delay_s,
        )

    @property
    def base_url(self) -> str:
        return self._client.base_url

    @base_url.setter
    def base_url(self, value: str) -> None:
        self._client.base_url = value

    @property
    def org_id(self) -> str:
        return self._client.org_id

    @org_id.setter
    def org_id(self, value: str) -> None:
        self._client.org_id = value

    @property
    def timeout_s(self) -> float:
        return self._client.timeout_s

    @timeout_s.setter
    def timeout_s(self, value: float) -> None:
        self._client.timeout_s = value

    @property
    def bearer_token(self) -> str | None:
        return self._client.bearer_token

    @bearer_token.setter
    def bearer_token(self, value: str | None) -> None:
        self._client.bearer_token = value

    @property
    def bearer_token_provider(self) -> Callable[[], str] | None:
        return self._client.bearer_token_provider

    @bearer_token_provider.setter
    def bearer_token_provider(self, value: Callable[[], str] | None) -> None:
        self._client.bearer_token_provider = value

    @property
    def max_retries(self) -> int:
        return self._client.max_retries

    @max_retries.setter
    def max_retries(self, value: int) -> None:
        self._client.max_retries = value

    @property
    def retry_base_delay_s(self) -> float:
        return self._client.retry_base_delay_s

    @retry_base_delay_s.setter
    def retry_base_delay_s(self, value: float) -> None:
        self._client.retry_base_delay_s = value

    @property
    def retry_max_delay_s(self) -> float:
        return self._client.retry_max_delay_s

    @retry_max_delay_s.setter
    def retry_max_delay_s(self, value: float) -> None:
        self._client.retry_max_delay_s = value

    @classmethod
    def from_env(
        cls,
        *,
        api_key: str | None = None,
        bearer_token: str | None = None,
        base_url: str | None = None,
        api_url: str | None = None,
        org_id: str | None = None,
        traceparent: str | None = None,
        timeout_s: float = 20.0,
        max_retries: int = 3,
        retry_base_delay_s: float = 0.25,
        retry_max_delay_s: float = 30.0,
    ) -> RuntimeClient:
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
        if not resolved_org:
            raise ValueError(
                "org_id is required (set UPSTM_ORG_ID or UPSTM_ORG or pass org_id)"
            )
        return cls(
            base_url=resolved_url,
            org_id=resolved_org,
            timeout_s=timeout_s,
            bearer_token=resolved_token,
            traceparent=resolved_traceparent,
            max_retries=max_retries,
            retry_base_delay_s=retry_base_delay_s,
            retry_max_delay_s=retry_max_delay_s,
        )

    def healthz(self) -> dict[str, Any]:
        return self._client.healthz()

    def submit_run(
        self,
        work_id: str,
        request_id: str,
        priority: str = "interactive",
        queue: str = "default",
        preferred_cell: str | None = None,
        idempotency_key: str | None = None,
        idempotency_scope: str = "global",
        idempotency_ttl_secs: int = 3600,
    ) -> dict[str, Any]:
        return self._client.submit_run(
            work_id,
            request_id,
            priority=priority,
            queue=queue,
            preferred_cell=preferred_cell,
            idempotency_key=idempotency_key,
            idempotency_scope=idempotency_scope,
            idempotency_ttl_secs=idempotency_ttl_secs,
        )

    def list_runs(
        self,
        limit: int = 100,
        cursor: str | None = None,
        state: str | None = None,
        org_id: str | None = None,
        *,
        q: str | None = None,
        queue: str | None = None,
        root_only: bool | None = None,
        created_after: str | int | None = None,
        created_before: str | int | None = None,
    ) -> dict[str, Any]:
        return self._client.list_runs(
            limit=limit,
            cursor=cursor,
            state=state,
            org_id=org_id,
            q=q,
            queue=queue,
            root_only=root_only,
            created_after=created_after,
            created_before=created_before,
        )

    def iter_runs(
        self,
        limit: int = 100,
        cursor: str | None = None,
        state: str | None = None,
        org_id: str | None = None,
        *,
        q: str | None = None,
        queue: str | None = None,
        root_only: bool | None = None,
        created_after: str | int | None = None,
        created_before: str | int | None = None,
    ) -> Iterator[dict[str, Any]]:
        return self._client.iter_runs(
            limit=limit,
            cursor=cursor,
            state=state,
            org_id=org_id,
            q=q,
            queue=queue,
            root_only=root_only,
            created_after=created_after,
            created_before=created_before,
        )

    def get_run(self, work_id: str) -> dict[str, Any]:
        return self._client.get_run(work_id)

    def get_run_metrics(
        self,
        *,
        window: str | None = None,
        bucket: str | None = None,
        queue: str | None = None,
        org_id: str | None = None,
        project_id: str | None = None,
        env_tier: str | None = None,
    ) -> dict[str, Any]:
        return self._client.get_run_metrics(
            window=window,
            bucket=bucket,
            queue=queue,
            org_id=org_id,
            project_id=project_id,
            env_tier=env_tier,
        )

    def list_queues(
        self,
        *,
        window: str | None = None,
        queue: str | None = None,
        org_id: str | None = None,
        project_id: str | None = None,
        env_tier: str | None = None,
    ) -> dict[str, Any]:
        return self._client.list_queues(
            window=window,
            queue=queue,
            org_id=org_id,
            project_id=project_id,
            env_tier=env_tier,
        )

    def list_run_events(
        self,
        run_id: str,
        *,
        after: str | None = None,
    ) -> dict[str, Any]:
        return self._client.list_run_events(run_id, after=after)

    def replay_run(self, run_id: str, failed_attempt: int) -> dict[str, Any]:
        return self._client.replay_run(run_id, failed_attempt)

    def cancel_run(
        self,
        work_id: str,
        *,
        expected_epoch: int | None = None,
        epoch: int | None = None,
    ) -> dict[str, Any]:
        return self._client.cancel_run(
            work_id, expected_epoch=expected_epoch, epoch=epoch
        )

    def complete_run(self, work_id: str, epoch: int = 1) -> dict[str, Any]:
        return self._client.complete_run(work_id, epoch=epoch)

    def wait_for_event(
        self,
        work_id: str,
        signal_name: str,
        waitpoint_id: str | None = None,
    ) -> dict[str, Any]:
        return self._client.wait_for_event(
            work_id, signal_name, waitpoint_id=waitpoint_id
        )

    def emit_signal(self, name: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        return self._client.emit_signal(name, payload=payload)

    def wait_for_duration(
        self,
        work_id: str,
        duration_ms: int,
        local_short_wait: bool = True,
        checkpoint: str | None = None,
    ) -> dict[str, Any]:
        if local_short_wait and duration_ms <= SHORT_WAIT_THRESHOLD_MS:
            time.sleep(max(0, duration_ms) / 1000.0)
            return {
                "mode": "short_wait_local",
                "work_id": work_id,
                "hold_ms": duration_ms,
                "threshold_ms": SHORT_WAIT_THRESHOLD_MS,
                "checkpointed": False,
            }
        return self._client.wait_for_duration(work_id, duration_ms, checkpoint=checkpoint)

    def batch_fork_and_wait(
        self,
        parent_work_id: str,
        items: list[dict[str, Any]],
        batch_id: str | None = None,
        seal: bool = True,
        deadline_secs: int = 300,
    ) -> dict[str, Any]:
        return self._client.batch_fork_and_wait(
            parent_work_id,
            items,
            batch_id=batch_id,
            seal=seal,
            deadline_secs=deadline_secs,
        )

    def prewarm_generation(
        self,
        generation_id: str,
        region: str = "euc",
        target_count: int = 1,
        max_cells: int = 8,
        source_peer_addr: str | None = None,
    ) -> dict[str, Any]:
        return self._client.prewarm_generation(
            generation_id,
            region=region,
            target_count=target_count,
            max_cells=max_cells,
            source_peer_addr=source_peer_addr,
        )

    def evacuate_cell(self, cell_id: str, region: str = "euc") -> dict[str, Any]:
        return self._client.evacuate_cell(cell_id, region=region)

    def fail_run(
        self,
        work_id: str,
        error: str,
        max_attempts: int = 3,
        base_backoff_secs: int = 5,
        now_secs: int | None = None,
    ) -> dict[str, Any]:
        return self._client.fail_run(
            work_id,
            error,
            max_attempts=max_attempts,
            base_backoff_secs=base_backoff_secs,
            now_secs=now_secs,
        )

    def list_dead_letters(
        self,
        org_id: str | None = None,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> list[dict[str, Any]]:
        return cast(
            "list[dict[str, Any]]",
            self._client.list_dead_letters(org_id, limit=limit, cursor=cursor),
        )

    def iter_dead_letters(
        self,
        org_id: str | None = None,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> Iterator[dict[str, Any]]:
        return self._client.iter_dead_letters(
            org_id, limit=limit, cursor=cursor
        )

    def replay_dead_letter(self, work_id: str) -> dict[str, Any]:
        return self._client.replay_dead_letter(work_id)

    def upsert_schedule(
        self,
        schedule_id: str,
        cron_expr: str,
        queue: str = "default",
        priority: str = "batch",
        next_fire_at: int | None = None,
        enabled: bool | None = None,
        fire_input: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return self._client.upsert_schedule(
            schedule_id,
            cron_expr,
            queue=queue,
            priority=priority,
            next_fire_at=next_fire_at,
            enabled=enabled,
            fire_input=fire_input,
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
        return self._client.update_schedule(
            schedule_id,
            org_id=org_id,
            enabled=enabled,
            cron_expr=cron_expr,
            fire_input=fire_input,
        )

    def trigger_schedule(
        self,
        schedule_id: str,
        *,
        org_id: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        return self._client.trigger_schedule(
            schedule_id,
            org_id=org_id,
            idempotency_key=idempotency_key,
        )

    def tick_schedules(self, now_secs: int | None = None) -> dict[str, Any]:
        return self._client.tick_schedules(now_secs=now_secs)

    def set_quota(
        self,
        max_concurrent_runs: int | None = None,
        max_vcpu_seconds: int | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        return self._client.set_quota(
            max_concurrent_runs,
            max_vcpu_seconds=max_vcpu_seconds,
            **kwargs,
        )

    def get_quota(self) -> dict[str, Any]:
        return self._client.get_quota()

    def org_usage(self) -> dict[str, Any]:
        return self._client.org_usage()

    def org_audit(
        self,
        limit: int = 50,
        cursor: str | None = None,
        source: str | None = None,
        scope: str | None = None,
        cell: str | None = None,
        org_id: str | None = None,
    ) -> dict[str, Any]:
        return self._client.org_audit(
            limit=limit,
            cursor=cursor,
            source=source,
            scope=scope,
            cell=cell,
            org_id=org_id,
        )

    def iter_org_audit(
        self,
        limit: int = 50,
        cursor: str | None = None,
        source: str | None = None,
        scope: str | None = None,
        cell: str | None = None,
        org_id: str | None = None,
    ) -> Iterator[dict[str, Any]]:
        return self._client.iter_org_audit(
            limit=limit,
            cursor=cursor,
            source=source,
            scope=scope,
            cell=cell,
            org_id=org_id,
        )

    def stream_events(
        self,
        subject: str | None = None,
        after_seq: int | None = None,
        max_events: int | None = None,
        timeout_s: float | None = None,
    ) -> Iterator[dict[str, Any]]:
        return self._client.stream_events(
            subject=subject,
            after_seq=after_seq,
            max_events=max_events,
            timeout_s=timeout_s,
        )


class _RunsNamespace:
    def __init__(self, client: PlatformClient) -> None:
        self._client = client

    def metrics(
        self,
        *,
        window: str | None = None,
        bucket: str | None = None,
        queue: str | None = None,
        org_id: str | None = None,
        project_id: str | None = None,
        env_tier: str | None = None,
    ) -> dict[str, Any]:
        return self._client.get_run_metrics(
            window=window,
            bucket=bucket,
            queue=queue,
            org_id=org_id,
            project_id=project_id,
            env_tier=env_tier,
        )

    def queues(
        self,
        *,
        window: str | None = None,
        queue: str | None = None,
        org_id: str | None = None,
        project_id: str | None = None,
        env_tier: str | None = None,
    ) -> dict[str, Any]:
        return self._client.list_queues(
            window=window,
            queue=queue,
            org_id=org_id,
            project_id=project_id,
            env_tier=env_tier,
        )

    def submit_managed(
        self,
        spec: dict[str, Any],
        *,
        project_id: str,
        env_tier: str,
        org_id: str | None = None,
        region: str | None = None,
        queue: str | None = None,
        priority: str | None = None,
        swarm_id: str | None = None,
        member_name: str | None = None,
        lane: str | None = None,
        estimated_cost_micros: int | None = None,
        approval_justification: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        return self._client.submit_managed_run(
            spec,
            project_id=project_id,
            env_tier=env_tier,
            org_id=org_id,
            region=region,
            queue=queue,
            priority=priority,
            swarm_id=swarm_id,
            member_name=member_name,
            lane=lane,
            estimated_cost_micros=estimated_cost_micros,
            approval_justification=approval_justification,
            idempotency_key=idempotency_key,
        )

    def list_artifacts(
        self,
        work_id: str,
        *,
        project_id: str | None = None,
        env_tier: str | None = None,
    ) -> dict[str, Any]:
        return self._client.list_run_artifacts(
            work_id, project_id=project_id, env_tier=env_tier
        )

    def get_artifact(
        self,
        work_id: str,
        artifact_name: str,
        *,
        project_id: str | None = None,
        env_tier: str | None = None,
        with_metadata: bool = False,
    ) -> bytes | tuple[bytes, dict[str, str]]:
        return self._client.get_run_artifact(
            work_id,
            artifact_name,
            project_id=project_id,
            env_tier=env_tier,
            with_metadata=with_metadata,
        )
