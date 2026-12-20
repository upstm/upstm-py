"""Durable swarms, agent sessions, board, chat, and SwarmHandle APIs."""

from __future__ import annotations

import json
import math
import time
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

from ._transport import (
    PlatformError,
    _build_query_path,
    _iter_cursor_pages,
    _PlatformClientBase,
    _quote_seg,
)

if TYPE_CHECKING:
    from .client import PlatformClient


class _SwarmsClientMixin(_PlatformClientBase):

    def list_swarms(
        self,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        state: str | None = None,
        parent_sandbox_id: str | None = None,
        q: str | None = None,
    ) -> dict[str, Any]:
        path = _build_query_path(
            "/v1/swarms",
            {
                "limit": limit,
                "cursor": cursor,
                "state": state,
                "parent_sandbox_id": parent_sandbox_id,
                "q": q,
            },
        )
        return self._request_json("GET", path)

    def iter_swarms(
        self,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        state: str | None = None,
        parent_sandbox_id: str | None = None,
        q: str | None = None,
    ) -> Iterator[dict[str, Any]]:
        return _iter_cursor_pages(
            lambda cur: self.list_swarms(
                limit=limit,
                cursor=cur,
                state=state,
                parent_sandbox_id=parent_sandbox_id,
                q=q,
            ),
            "swarms",
            cursor=cursor,
        )

    def create_swarm(
        self,
        title: str,
        *,
        goal: str | None = None,
        model: str | None = None,
        parent_sandbox_id: str | None = None,
        template_id: str | None = None,
        project_id: str | None = None,
        max_concurrency: int | None = None,
        max_spend_micros: int | None = None,
        max_wall_secs: int | None = None,
        coordinator_template_id: str | None = None,
        coordinator_shell: bool | None = None,
        budget_policy: dict[str, Any] | None = None,
        schedule: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        if coordinator_shell and not (coordinator_template_id and coordinator_template_id.strip()):
            raise ValueError("coordinator_shell=True requires coordinator_template_id")
        body: dict[str, Any] = {"title": title}
        if goal is not None:
            body["goal"] = goal
        if model is not None:
            body["model"] = model
        if parent_sandbox_id is not None:
            body["parent_sandbox_id"] = parent_sandbox_id
        if template_id is not None:
            body["template_id"] = template_id
        if project_id is not None:
            body["project_id"] = project_id
        if max_concurrency is not None:
            body["max_concurrency"] = max_concurrency
        if max_spend_micros is not None:
            body["max_spend_micros"] = max_spend_micros
        if max_wall_secs is not None:
            body["max_wall_secs"] = max_wall_secs
        if coordinator_template_id is not None:
            body["coordinator_template_id"] = coordinator_template_id
        if coordinator_shell is not None:
            body["coordinator_shell"] = coordinator_shell
        if budget_policy is not None:
            body["budget_policy"] = budget_policy
        if schedule is not None:
            body["schedule"] = schedule
        if idempotency_key is not None:
            body["idempotency_key"] = idempotency_key
        return self._request_json(
            "POST", "/v1/swarms", body=body, idempotency_key=idempotency_key
        )

    def get_swarm(self, swarm_id: str) -> dict[str, Any]:
        return self._request_json("GET", f"/v1/swarms/{_quote_seg(swarm_id)}")

    def get_swarm_board(
        self,
        swarm_id: str,
        *,
        after_seq: int | None = None,
        kind: str | None = None,
        state: str | None = None,
        label: str | None = None,
        lane: str | None = None,
        outcome: str | None = None,
        parent_seq: int | None = None,
        target_member: str | None = None,
        include_broadcast: bool | None = None,
        salience_falsified: bool | None = None,
        view: str | None = None,
        max_tokens: int | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        path = _build_query_path(
            f"/v1/swarms/{_quote_seg(swarm_id)}/board",
            {
                "after_seq": after_seq,
                "kind": kind,
                "state": state,
                "label": label,
                "lane": lane,
                "outcome": outcome,
                "parent_seq": parent_seq,
                "target_member": target_member,
                "include_broadcast": include_broadcast,
                "salience_falsified": salience_falsified,
                "view": view,
                "max_tokens": max_tokens,
                "limit": limit,
            },
        )
        return self._request_json("GET", path)

    def list_agent_sessions(
        self,
        *,
        swarm_id: str | None = None,
        member: str | None = None,
        sandbox_id: str | None = None,
        work_id: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        path = _build_query_path(
            "/v1/agent-sessions",
            {
                "swarm_id": swarm_id,
                "member": member,
                "sandbox_id": sandbox_id,
                "work_id": work_id,
                "limit": limit,
                "cursor": cursor,
            },
        )
        return self._request_json("GET", path)

    def get_agent_session(self, session_id: str) -> dict[str, Any]:
        return self._request_json("GET", f"/v1/agent-sessions/{_quote_seg(session_id)}")

    def list_agent_session_turns(self, session_id: str) -> dict[str, Any]:
        return self._request_json(
            "GET", f"/v1/agent-sessions/{_quote_seg(session_id)}/turns"
        )

    def list_agent_session_entries(
        self,
        session_id: str,
        *,
        after_seq: int | None = None,
        limit: int | None = None,
        turn: int | None = None,
    ) -> dict[str, Any]:
        path = _build_query_path(
            f"/v1/agent-sessions/{_quote_seg(session_id)}/entries",
            {"after_seq": after_seq, "limit": limit, "turn": turn},
        )
        return self._request_json("GET", path)

    def get_swarm_chat(
        self,
        swarm_id: str,
        *,
        after_seq: int | None = None,
        limit: int | None = None,
        tail: bool | None = None,
    ) -> dict[str, Any]:
        path = _build_query_path(
            f"/v1/swarms/{_quote_seg(swarm_id)}/chat",
            {"after_seq": after_seq, "limit": limit, "tail": tail},
        )
        return self._request_json("GET", path)

    def post_swarm_chat(
        self,
        swarm_id: str,
        body: str,
        *,
        actions: list[dict[str, Any]] | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"body": body}
        if actions is not None:
            payload["actions"] = actions
        if idempotency_key is not None:
            payload["idempotency_key"] = idempotency_key
        return self._request_json(
            "POST", f"/v1/swarms/{_quote_seg(swarm_id)}/chat", body=payload
        )

    def get_swarm_board_digest(
        self,
        swarm_id: str,
        *,
        after_seq: int | None = None,
        lane: str | None = None,
        label: str | None = None,
        max_tokens: int | None = None,
        salience_falsified: bool | None = None,
    ) -> dict[str, Any]:
        return self.get_swarm_board(
            swarm_id,
            after_seq=after_seq,
            lane=lane,
            label=label,
            view="digest",
            max_tokens=max_tokens,
            salience_falsified=salience_falsified,
        )

    def post_swarm_board(
        self,
        swarm_id: str,
        body: str,
        *,
        target_member: str | None = None,
        kind: str | None = None,
        state: str | None = None,
        sender_kind: str | None = None,
        parent_seq: int | None = None,
        lane: str | None = None,
        run_id: str | None = None,
        attempt_id: str | None = None,
        source_generation_id: str | None = None,
        result_generation_id: str | None = None,
        agent_session_id: str | None = None,
        requires_resolution: bool | None = None,
        links: list[dict[str, Any]] | None = None,
        labels: list[str] | None = None,
        priority: int | None = None,
        summary: str | None = None,
        outcome: str | None = None,
        payload_json: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"body": body}
        if target_member is not None:
            payload["target_member"] = target_member
        if kind is not None:
            payload["kind"] = kind
        if state is not None:
            payload["state"] = state
        if sender_kind is not None:
            payload["sender_kind"] = sender_kind
        if parent_seq is not None:
            payload["parent_seq"] = parent_seq
        if lane is not None:
            payload["lane"] = lane
        if run_id is not None:
            payload["run_id"] = run_id
        if attempt_id is not None:
            payload["attempt_id"] = attempt_id
        if source_generation_id is not None:
            payload["source_generation_id"] = source_generation_id
        if result_generation_id is not None:
            payload["result_generation_id"] = result_generation_id
        if agent_session_id is not None:
            payload["agent_session_id"] = agent_session_id
        if requires_resolution is not None:
            payload["requires_resolution"] = requires_resolution
        if links is not None:
            payload["links"] = links
        if labels is not None:
            payload["labels"] = labels
        if priority is not None:
            payload["priority"] = priority
        if summary is not None:
            payload["summary"] = summary
        if outcome is not None:
            payload["outcome"] = outcome
        if payload_json is not None:
            payload["payload_json"] = payload_json
        if idempotency_key is not None:
            payload["idempotency_key"] = idempotency_key
        return self._request_json(
            "POST", f"/v1/swarms/{_quote_seg(swarm_id)}/board", body=payload
        )

    def resolve_swarm_board(
        self,
        swarm_id: str,
        seq: int,
        *,
        expected_revision: int,
        outcome: str,
        note: str | None = None,
        coordinator_override: bool | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "expected_revision": expected_revision,
            "outcome": outcome,
        }
        if note is not None:
            payload["note"] = note
        if coordinator_override is not None:
            payload["coordinator_override"] = coordinator_override
        return self._request_json(
            "POST",
            f"/v1/swarms/{_quote_seg(swarm_id)}/board/{seq}/resolve",
            body=payload,
        )

    def get_swarm_board_audit(self, swarm_id: str) -> dict[str, Any]:
        return self._request_json(
            "GET", f"/v1/swarms/{_quote_seg(swarm_id)}/board/audit"
        )

    def get_swarm_cursor(
        self,
        swarm_id: str,
        cursor_key: str,
        *,
        member_name: str | None = None,
    ) -> dict[str, Any]:
        path = _build_query_path(
            f"/v1/swarms/{_quote_seg(swarm_id)}/cursors/{_quote_seg(cursor_key)}",
            {"member_name": member_name},
        )
        return self._request_json("GET", path)

    def put_swarm_cursor(
        self,
        swarm_id: str,
        cursor_key: str,
        *,
        last_board_seq: int = 0,
        last_chat_seq: int = 0,
        state_json: dict[str, Any] | None = None,
        member_name: str | None = None,
        expected_updated_at_ms: int | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "last_board_seq": last_board_seq,
            "last_chat_seq": last_chat_seq,
            "state_json": state_json if state_json is not None else {},
        }
        if member_name is not None:
            payload["member_name"] = member_name
        if expected_updated_at_ms is not None:
            payload["expected_updated_at_ms"] = expected_updated_at_ms
        return self._request_json(
            "PUT",
            f"/v1/swarms/{_quote_seg(swarm_id)}/cursors/{_quote_seg(cursor_key)}",
            body=payload,
        )

    def get_project_swarm_board(
        self,
        project_id: str,
        *,
        outcome: str | None = None,
        label: str | None = None,
        lane: str | None = None,
        kind: str | None = None,
        state: str | None = None,
        view: str | None = None,
        max_tokens: int | None = None,
        salience_falsified: bool | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        path = _build_query_path(
            f"/v1/projects/{_quote_seg(project_id)}/swarm-board",
            {
                "outcome": outcome,
                "label": label,
                "lane": lane,
                "kind": kind,
                "state": state,
                "view": view,
                "max_tokens": max_tokens,
                "salience_falsified": salience_falsified,
                "limit": limit,
            },
        )
        return self._request_json("GET", path)

    def patch_swarm_board(
        self,
        swarm_id: str,
        seq: int,
        *,
        expected_revision: int,
        state: str | None = None,
        outcome: str | None = None,
        summary: str | None = None,
        body: str | None = None,
        payload_json: dict[str, Any] | None = None,
        lease_token: str | None = None,
        coordinator_override: bool | None = None,
        reopen_reason: str | None = None,
    ) -> dict[str, Any]:
        """Compare-and-swap patch of board entry ``seq`` at ``expected_revision``.

        ``state`` (``open``/``done``/``rejected``) applies to task and friction
        entries only. Result, decision and post entries have no lifecycle (state
        ``n/a``): set their verdict with ``outcome`` and leave ``state`` unset, or
        the call fails with 409. A ``done`` or ``rejected`` entry must be reopened
        to ``open`` (with ``reopen_reason``) before it can move to the other.
        """
        payload: dict[str, Any] = {"expected_revision": expected_revision}
        if state is not None:
            payload["state"] = state
        if outcome is not None:
            payload["outcome"] = outcome
        if summary is not None:
            payload["summary"] = summary
        if body is not None:
            payload["body"] = body
        if payload_json is not None:
            payload["payload_json"] = payload_json
        if lease_token is not None:
            payload["lease_token"] = lease_token
        if coordinator_override is not None:
            payload["coordinator_override"] = coordinator_override
        if reopen_reason is not None:
            payload["reopen_reason"] = reopen_reason
        return self._request_json(
            "PATCH", f"/v1/swarms/{_quote_seg(swarm_id)}/board/{seq}", body=payload
        )

    def lease_swarm_board(
        self,
        swarm_id: str,
        seq: int,
        *,
        action: str,
        holder: str | None = None,
        lease_token: str | None = None,
        ttl_secs: int | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"action": action}
        if holder is not None:
            payload["holder"] = holder
        if lease_token is not None:
            payload["lease_token"] = lease_token
        if ttl_secs is not None:
            payload["ttl_secs"] = ttl_secs
        return self._request_json(
            "POST",
            f"/v1/swarms/{_quote_seg(swarm_id)}/board/{seq}/lease",
            body=payload,
        )

    def claim_next_swarm_board(
        self,
        swarm_id: str,
        *,
        holder: str,
        label: str | None = None,
        target_member: str | None = None,
        max_reopens: int | None = None,
        ttl_secs: int | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"holder": holder}
        if label is not None:
            payload["label"] = label
        if target_member is not None:
            payload["target_member"] = target_member
        if max_reopens is not None:
            payload["max_reopens"] = max_reopens
        if ttl_secs is not None:
            payload["ttl_secs"] = ttl_secs
        return self._request_json(
            "POST",
            f"/v1/swarms/{_quote_seg(swarm_id)}/board/claim-next",
            body=payload,
        )

    def get_swarm_board_clock(self, swarm_id: str) -> dict[str, Any]:
        return self._request_json(
            "GET", f"/v1/swarms/{_quote_seg(swarm_id)}/board/clock"
        )

    def report_swarm_friction(
        self,
        swarm_id: str,
        summary: str,
        body: str,
        *,
        labels: list[str] | None = None,
        priority: int | None = None,
        parent_seq: int | None = None,
        target_member: str | None = None,
        payload_json: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        return self.post_swarm_board(
            swarm_id,
            body,
            kind="friction",
            summary=summary,
            labels=labels,
            priority=priority,
            parent_seq=parent_seq,
            target_member=target_member,
            payload_json=payload_json,
            idempotency_key=idempotency_key,
        )

    def cancel_swarm(
        self,
        swarm_id: str,
        *,
        action: str | None = None,
        cancel_reason: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {}
        if action is not None:
            payload["action"] = action
        if cancel_reason is not None:
            payload["cancel_reason"] = cancel_reason
        return self._request_json(
            "POST", f"/v1/swarms/{_quote_seg(swarm_id)}/cancel", body=payload
        )

    def wait_swarm(
        self,
        swarm_id: str,
        *,
        members: list[str] | tuple[str, ...] | str | None = None,
        any: bool | None = None,
        timeout_secs: int | None = None,
        after_seq: int | None = None,
    ) -> dict[str, Any]:
        members_param = (
            ",".join(members) if isinstance(members, (list, tuple)) else members
        )
        path = _build_query_path(
            f"/v1/swarms/{_quote_seg(swarm_id)}/wait",
            {
                "members": members_param,
                "any": any,
                "timeout_secs": timeout_secs,
                "after_seq": after_seq,
            },
        )
        return self._request_json("GET", path)


class SwarmHandle:
    """Fluent handle around a durable swarm."""

    def __init__(
        self,
        swarm_id: str,
        client: PlatformClient,
        snapshot: dict[str, Any],
    ) -> None:
        self.swarm_id = swarm_id
        self.client = client
        self.snapshot = snapshot

    def refresh(self) -> dict[str, Any]:
        self.snapshot = self.client.get_swarm(self.swarm_id)
        return self.snapshot

    def board(
        self,
        *,
        after_seq: int | None = None,
        kind: str | None = None,
        state: str | None = None,
        label: str | None = None,
        lane: str | None = None,
        outcome: str | None = None,
        parent_seq: int | None = None,
        target_member: str | None = None,
        include_broadcast: bool | None = None,
        salience_falsified: bool | None = None,
        view: str | None = None,
        max_tokens: int | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        return self.client.get_swarm_board(
            self.swarm_id,
            after_seq=after_seq,
            kind=kind,
            state=state,
            label=label,
            lane=lane,
            outcome=outcome,
            parent_seq=parent_seq,
            target_member=target_member,
            include_broadcast=include_broadcast,
            salience_falsified=salience_falsified,
            view=view,
            max_tokens=max_tokens,
            limit=limit,
        )

    def board_digest(
        self,
        *,
        after_seq: int | None = None,
        lane: str | None = None,
        label: str | None = None,
        max_tokens: int | None = None,
        salience_falsified: bool | None = None,
    ) -> dict[str, Any]:
        return self.client.get_swarm_board_digest(
            self.swarm_id,
            after_seq=after_seq,
            lane=lane,
            label=label,
            max_tokens=max_tokens,
            salience_falsified=salience_falsified,
        )

    def post_board(
        self,
        body: str,
        *,
        target_member: str | None = None,
        kind: str | None = None,
        state: str | None = None,
        sender_kind: str | None = None,
        parent_seq: int | None = None,
        lane: str | None = None,
        run_id: str | None = None,
        attempt_id: str | None = None,
        source_generation_id: str | None = None,
        result_generation_id: str | None = None,
        agent_session_id: str | None = None,
        requires_resolution: bool | None = None,
        links: list[dict[str, Any]] | None = None,
        labels: list[str] | None = None,
        priority: int | None = None,
        summary: str | None = None,
        outcome: str | None = None,
        payload_json: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        return self.client.post_swarm_board(
            self.swarm_id,
            body,
            target_member=target_member,
            kind=kind,
            state=state,
            sender_kind=sender_kind,
            parent_seq=parent_seq,
            lane=lane,
            run_id=run_id,
            attempt_id=attempt_id,
            source_generation_id=source_generation_id,
            result_generation_id=result_generation_id,
            agent_session_id=agent_session_id,
            requires_resolution=requires_resolution,
            links=links,
            labels=labels,
            priority=priority,
            summary=summary,
            outcome=outcome,
            payload_json=payload_json,
            idempotency_key=idempotency_key,
        )

    def patch_board(
        self,
        seq: int,
        *,
        expected_revision: int,
        state: str | None = None,
        outcome: str | None = None,
        summary: str | None = None,
        body: str | None = None,
        payload_json: dict[str, Any] | None = None,
        lease_token: str | None = None,
        coordinator_override: bool | None = None,
        reopen_reason: str | None = None,
    ) -> dict[str, Any]:
        """Patch board entry ``seq``; see :meth:`PlatformClient.patch_swarm_board`.

        ``state`` is for task and friction entries only; ``n/a`` entries
        (result, decision, post) take ``outcome``. ``done`` <-> ``rejected``
        needs a reopen to ``open`` first.
        """
        return self.client.patch_swarm_board(
            self.swarm_id,
            seq,
            expected_revision=expected_revision,
            state=state,
            outcome=outcome,
            summary=summary,
            body=body,
            payload_json=payload_json,
            lease_token=lease_token,
            coordinator_override=coordinator_override,
            reopen_reason=reopen_reason,
        )

    def lease_board(
        self,
        seq: int,
        *,
        action: str,
        holder: str | None = None,
        lease_token: str | None = None,
        ttl_secs: int | None = None,
    ) -> dict[str, Any]:
        return self.client.lease_swarm_board(
            self.swarm_id,
            seq,
            action=action,
            holder=holder,
            lease_token=lease_token,
            ttl_secs=ttl_secs,
        )

    def claim_next(
        self,
        *,
        holder: str,
        label: str | None = None,
        target_member: str | None = None,
        max_reopens: int | None = None,
        ttl_secs: int | None = None,
    ) -> dict[str, Any]:
        return self.client.claim_next_swarm_board(
            self.swarm_id,
            holder=holder,
            label=label,
            target_member=target_member,
            max_reopens=max_reopens,
            ttl_secs=ttl_secs,
        )

    def board_clock(self) -> dict[str, Any]:
        return self.client.get_swarm_board_clock(self.swarm_id)

    def board_audit(self) -> dict[str, Any]:
        return self.client.get_swarm_board_audit(self.swarm_id)

    def resolve_board(
        self,
        seq: int,
        *,
        expected_revision: int,
        outcome: str,
        note: str | None = None,
        coordinator_override: bool | None = None,
    ) -> dict[str, Any]:
        return self.client.resolve_swarm_board(
            self.swarm_id,
            seq,
            expected_revision=expected_revision,
            outcome=outcome,
            note=note,
            coordinator_override=coordinator_override,
        )

    def get_cursor(
        self,
        cursor_key: str,
        *,
        member_name: str | None = None,
    ) -> dict[str, Any]:
        return self.client.get_swarm_cursor(
            self.swarm_id, cursor_key, member_name=member_name
        )

    def put_cursor(
        self,
        cursor_key: str,
        *,
        last_board_seq: int = 0,
        last_chat_seq: int = 0,
        state_json: dict[str, Any] | None = None,
        member_name: str | None = None,
        expected_updated_at_ms: int | None = None,
    ) -> dict[str, Any]:
        return self.client.put_swarm_cursor(
            self.swarm_id,
            cursor_key,
            last_board_seq=last_board_seq,
            last_chat_seq=last_chat_seq,
            state_json=state_json,
            member_name=member_name,
            expected_updated_at_ms=expected_updated_at_ms,
        )

    def report_friction(
        self,
        summary: str,
        body: str,
        *,
        labels: list[str] | None = None,
        priority: int | None = None,
        parent_seq: int | None = None,
        target_member: str | None = None,
        payload_json: dict[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        return self.client.report_swarm_friction(
            self.swarm_id,
            summary,
            body,
            labels=labels,
            priority=priority,
            parent_seq=parent_seq,
            target_member=target_member,
            payload_json=payload_json,
            idempotency_key=idempotency_key,
        )

    def wait(
        self,
        *,
        members: list[str] | tuple[str, ...] | str | None = None,
        any: bool | None = None,
        timeout_secs: int | None = None,
        after_seq: int | None = None,
    ) -> dict[str, Any]:
        return self.client.wait_swarm(
            self.swarm_id,
            members=members,
            any=any,
            timeout_secs=timeout_secs,
            after_seq=after_seq,
        )

    def cancel(
        self, *, action: str | None = None, cancel_reason: str | None = None
    ) -> dict[str, Any]:
        self.snapshot = self.client.cancel_swarm(
            self.swarm_id, action=action, cancel_reason=cancel_reason
        )
        return self.snapshot

    def events(
        self,
        *,
        after_seq: int | None = None,
        max_events: int | None = None,
        timeout_s: float | None = None,
    ) -> Iterator[dict[str, Any]]:
        org_id = self.snapshot.get("org_id") or self.client.org_id
        subject = (
            f"swarm.{org_id}.{self.swarm_id}.>"
            if org_id
            else f"swarm.*.{self.swarm_id}.>"
        )
        for ev in self.client.stream_events(
            subject=subject,
            after_seq=after_seq,
            max_events=max_events,
            timeout_s=timeout_s,
        ):
            name = ev.get("event", "")
            if name.endswith(".settled"):
                kind = "settled"
            elif name.endswith(".wrapping_up"):
                kind = "wrapping_up"
            elif name.endswith(".lifecycle"):
                kind = "lifecycle"
            elif name.endswith(".board"):
                kind = "board"
            elif name.endswith(".activity"):
                kind = "activity"
            else:
                kind = name
            payload = None
            raw_data = ev.get("data", "")
            if isinstance(raw_data, str) and raw_data.strip():
                try:
                    parsed = json.loads(raw_data)
                except json.JSONDecodeError as exc:
                    raise ValueError(
                        f"Invalid JSON in swarm event {name!r}: {exc}"
                    ) from exc
                if isinstance(parsed, dict):
                    payload = parsed
            yield {
                "kind": kind,
                "event": name,
                "id": ev.get("id"),
                "data": raw_data,
                "payload": payload,
            }

    def outcome(
        self,
        *,
        timeout_secs: int = 25,
        max_wait_secs: float | None = None,
        poll_interval_s: float = 0.25,
        max_backoff_s: float = 5.0,
    ) -> dict[str, Any]:
        terminal = {"closed", "canceled", "failed"}
        per_wait_timeout = max(1, int(timeout_secs))
        overall_wait = (
            float(max_wait_secs)
            if max_wait_secs is not None
            else float(timeout_secs if timeout_secs != 25 else 60)
        )
        deadline = time.monotonic() + max(0.0, overall_wait)
        backoff = max(0.01, float(poll_interval_s))
        cap_backoff = max(backoff, float(max_backoff_s))

        snap = self.refresh()
        while snap.get("state") not in terminal:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise PlatformError(
                    status=408,
                    code="swarm_outcome_timeout",
                    message=(
                        f"Swarm {self.swarm_id} did not reach a terminal state within "
                        f"{overall_wait}s (state={snap.get('state')})"
                    ),
                    retryable=True,
                )
            wait_secs = max(1, min(per_wait_timeout, math.ceil(remaining)))
            self.wait(any=False, timeout_secs=wait_secs)
            snap = self.refresh()
            if snap.get("state") in terminal:
                break
            after = deadline - time.monotonic()
            if after <= 0:
                raise PlatformError(
                    status=408,
                    code="swarm_outcome_timeout",
                    message=(
                        f"Swarm {self.swarm_id} did not reach a terminal state within "
                        f"{overall_wait}s (state={snap.get('state')})"
                    ),
                    retryable=True,
                )
            time.sleep(min(backoff, after))
            backoff = min(cap_backoff, backoff * 2.0)
        members = snap.get("members") or []
        revoked_count = sum(1 for m in members if m.get("state") in ("released", "revoked"))
        return {
            "state": snap.get("state"),
            "revoked_count": revoked_count,
            "spend_micros": snap.get("spend_micros", 0),
            "snapshot": snap,
        }

    def __enter__(self) -> SwarmHandle:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self.snapshot.get("state") not in {"closed", "canceled", "failed"}:
            self.cancel()


class _SwarmsNamespace:
    def __init__(self, client: PlatformClient) -> None:
        self._client = client

    def resolve_decision(
        self,
        swarm_id: str,
        seq: int,
        *,
        expected_revision: int,
        outcome: str,
        note: str | None = None,
        coordinator_override: bool | None = None,
    ) -> dict[str, Any]:
        return self._client.resolve_swarm_board(
            swarm_id,
            seq,
            expected_revision=expected_revision,
            outcome=outcome,
            note=note,
            coordinator_override=coordinator_override,
        )

    def board_audit(self, swarm_id: str) -> dict[str, Any]:
        return self._client.get_swarm_board_audit(swarm_id)

    def board_digest(
        self,
        swarm_id: str,
        *,
        after_seq: int | None = None,
        lane: str | None = None,
        label: str | None = None,
        max_tokens: int | None = None,
        salience_falsified: bool | None = None,
    ) -> dict[str, Any]:
        return self._client.get_swarm_board_digest(
            swarm_id,
            after_seq=after_seq,
            lane=lane,
            label=label,
            max_tokens=max_tokens,
            salience_falsified=salience_falsified,
        )

    def get_cursor(
        self,
        swarm_id: str,
        cursor_key: str,
        *,
        member_name: str | None = None,
    ) -> dict[str, Any]:
        return self._client.get_swarm_cursor(
            swarm_id, cursor_key, member_name=member_name
        )

    def put_cursor(
        self,
        swarm_id: str,
        cursor_key: str,
        *,
        last_board_seq: int = 0,
        last_chat_seq: int = 0,
        state_json: dict[str, Any] | None = None,
        member_name: str | None = None,
        expected_updated_at_ms: int | None = None,
    ) -> dict[str, Any]:
        return self._client.put_swarm_cursor(
            swarm_id,
            cursor_key,
            last_board_seq=last_board_seq,
            last_chat_seq=last_chat_seq,
            state_json=state_json,
            member_name=member_name,
            expected_updated_at_ms=expected_updated_at_ms,
        )
