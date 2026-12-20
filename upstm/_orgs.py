"""Organizations, billing, RBAC, SSO, domains, and projects client APIs."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from ._transport import (
    _UNSET,
    _build_query_path,
    _PlatformClientBase,
    _quote_seg,
)

if TYPE_CHECKING:
    from .client import PlatformClient


class _OrgsClientMixin(_PlatformClientBase):

    def list_orgs(
        self, *, limit: int | None = None, cursor: str | None = None
    ) -> dict[str, Any]:
        path = _build_query_path("/v1/orgs", {"limit": limit, "cursor": cursor})
        return self._request_json("GET", path)

    def delete_org(
        self,
        org_id: str | None = None,
        *,
        confirm: str | None = None,
        confirm_org_id: str | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        path = _build_query_path(f"/v1/orgs/{oid}", {"confirm": confirm})
        body = {"confirm_org_id": confirm_org_id} if confirm_org_id is not None else None
        return self._request_json("DELETE", path, body=body)

    def list_api_keys(
        self,
        org_id: str | None = None,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        return self._list_org_resource_page(
            lambda oid: f"/v1/orgs/{oid}/api-keys", org_id, limit=limit, cursor=cursor
        )

    def create_api_key(
        self,
        name: str,
        *,
        org_id: str | None = None,
        role: str | None = None,
        expires_in_secs: int | None = None,
        env_tier: str | None = None,
        project_ids: list[str] | None = None,
        capabilities: list[str] | None = None,
        cidr_allowlist: list[str] | None = None,
        custom_role_id: str | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        body: dict[str, Any] = {"name": name}
        if role is not None:
            body["role"] = role
        if expires_in_secs is not None:
            body["expires_in_secs"] = expires_in_secs
        if env_tier is not None:
            body["env_tier"] = env_tier
        if project_ids is not None:
            body["project_ids"] = project_ids
        if capabilities is not None:
            body["capabilities"] = capabilities
        if cidr_allowlist is not None:
            body["cidr_allowlist"] = cidr_allowlist
        if custom_role_id is not None:
            body["custom_role_id"] = custom_role_id
        return self._request_json("POST", f"/v1/orgs/{oid}/api-keys", body=body)

    def revoke_api_key(
        self, key_id: str, org_id: str | None = None
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json(
            "DELETE", f"/v1/orgs/{oid}/api-keys/{_quote_seg(key_id)}"
        )

    def list_audit_sinks(
        self,
        org_id: str | None = None,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        return self._list_org_resource_page(
            lambda oid: f"/v1/orgs/{oid}/audit-sinks", org_id, limit=limit, cursor=cursor
        )

    def create_audit_sink(
        self,
        kind: str,
        endpoint: str,
        *,
        secret: str | None = None,
        enabled: bool | None = None,
        org_id: str | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        body: dict[str, Any] = {"kind": kind, "endpoint": endpoint}
        if secret is not None:
            body["secret"] = secret
        if enabled is not None:
            body["enabled"] = enabled
        return self._request_json("POST", f"/v1/orgs/{oid}/audit-sinks", body=body)

    def delete_audit_sink(
        self, sink_id: str, org_id: str | None = None
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json(
            "DELETE", f"/v1/orgs/{oid}/audit-sinks/{_quote_seg(sink_id)}"
        )

    def get_billing_license(self) -> dict[str, Any]:
        return self._request_json("GET", "/v1/billing/license")

    def get_org_billing(self, org_id: str | None = None) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json("GET", f"/v1/orgs/{oid}/billing")

    def get_billing_summary(self, org_id: str | None = None) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json("GET", f"/v1/orgs/{oid}/billing/summary")

    def create_billing_checkout(
        self,
        success_url: str,
        cancel_url: str,
        *,
        plan_tier: str | None = None,
        topup_cents: int | None = None,
        org_id: str | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        body: dict[str, Any] = {
            "success_url": success_url,
            "cancel_url": cancel_url,
        }
        if plan_tier is not None:
            body["plan_tier"] = plan_tier
        if topup_cents is not None:
            body["topup_cents"] = topup_cents
        return self._request_json(
            "POST", f"/v1/orgs/{oid}/billing/checkout", body=body
        )

    def grant_billing_credits(
        self,
        amount_cents: int,
        *,
        idempotency_key: str | None = None,
        reason: str | None = None,
        org_id: str | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        body: dict[str, Any] = {"amount_cents": amount_cents}
        if idempotency_key is not None:
            body["idempotency_key"] = idempotency_key
        if reason is not None:
            body["reason"] = reason
        return self._request_json(
            "POST",
            f"/v1/orgs/{oid}/billing/credits",
            body=body,
            idempotency_key=idempotency_key,
            idempotent=True,
        )

    def redrive_billing_outbox(
        self, outbox_id: int, *, org_id: str | None = None
    ) -> dict[str, Any]:
        """Requeue one reconciled, unsent event as a platform billing administrator."""
        if type(outbox_id) is not int or not 0 < outbox_id < 2**63:
            raise ValueError("outbox_id must be a positive signed 64-bit integer")
        org = self._resolve_org_id(org_id)
        oid = _quote_seg(org)
        return self._request_json(
            "POST",
            f"/v1/orgs/{oid}/billing/outbox/redrive",
            headers={"X-Upstm-Org-Id": org},
            include_org=org == self.org_id,
            body={"outbox_id": outbox_id},
        )

    def export_org_billing(
        self, org_id: str | None = None, *, period: str | None = None
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        path = _build_query_path(f"/v1/orgs/{oid}/billing/export", {"period": period})
        return self._request_json("GET", path)

    def list_billing_invoices(
        self,
        org_id: str | None = None,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        return self._list_org_resource_page(
            lambda oid: f"/v1/orgs/{oid}/billing/invoices",
            org_id,
            limit=limit,
            cursor=cursor,
        )

    def update_billing_spend_cap(
        self, *, monthly_spend_cap_cents: int | None, org_id: str | None = None
    ) -> dict[str, Any]:
        """Set the monthly cap in cents, or pass None to clear it."""
        oid = _quote_seg(self._resolve_org_id(org_id))
        body = {"monthly_spend_cap_cents": monthly_spend_cap_cents}
        return self._request_json("PATCH", f"/v1/orgs/{oid}/billing/spend-cap", body=body)

    def update_billing_plan(
        self,
        *,
        plan_tier: str | None = None,
        monthly_spend_cap_cents: Any = _UNSET,
        org_id: str | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        body: dict[str, Any] = {}
        if plan_tier is not None:
            body["plan_tier"] = plan_tier
        if monthly_spend_cap_cents is not _UNSET:
            body["monthly_spend_cap_cents"] = monthly_spend_cap_cents
        return self._request_json("PATCH", f"/v1/orgs/{oid}/billing/plan", body=body)

    def create_billing_portal(
        self, *, return_url: str | None = None, org_id: str | None = None
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        body = {"return_url": return_url} if return_url is not None else {}
        return self._request_json("POST", f"/v1/orgs/{oid}/billing/portal", body=body)

    def send_stripe_webhook(
        self, payload: bytes | str | dict[str, Any], stripe_signature: str
    ) -> dict[str, Any]:
        if isinstance(payload, dict):
            raw = json.dumps(payload).encode("utf-8")
        elif isinstance(payload, str):
            raw = payload.encode("utf-8")
        else:
            raw = payload
        resp = self._open(
            "POST",
            "/v1/webhooks/stripe",
            include_org=False,
            extra_headers={
                "Content-Type": "application/json",
                "Stripe-Signature": stripe_signature,
            },
            data=raw,
        )
        text = resp.read().decode("utf-8")
        return json.loads(text) if text.strip() else {}

    def list_org_domains(
        self,
        org_id: str | None = None,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        return self._list_org_resource_page(
            lambda oid: f"/v1/orgs/{oid}/domains", org_id, limit=limit, cursor=cursor
        )

    def claim_org_domain(
        self,
        domain: str,
        *,
        sso_enforced: bool | None = None,
        org_id: str | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        body: dict[str, Any] = {"domain": domain}
        if sso_enforced is not None:
            body["sso_enforced"] = sso_enforced
        return self._request_json("POST", f"/v1/orgs/{oid}/domains", body=body)

    def verify_org_domain(
        self,
        domain: str,
        org_id: str | None = None,
        *,
        sso_enforced: bool | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        body: dict[str, Any] = {}
        if sso_enforced is not None:
            body["sso_enforced"] = sso_enforced
        return self._request_json(
            "POST", f"/v1/orgs/{oid}/domains/{_quote_seg(domain)}/verify", body=body
        )

    def delete_org_domain(
        self, domain: str, org_id: str | None = None
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json(
            "DELETE", f"/v1/orgs/{oid}/domains/{_quote_seg(domain)}"
        )

    def list_group_bindings(
        self,
        org_id: str | None = None,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        return self._list_org_resource_page(
            lambda oid: f"/v1/orgs/{oid}/group-bindings",
            org_id,
            limit=limit,
            cursor=cursor,
        )

    def create_group_binding(
        self,
        external_group: str,
        role_name: str,
        *,
        project_ids: list[str] | None = None,
        env_tier: str | None = None,
        org_id: str | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        body: dict[str, Any] = {
            "external_group": external_group,
            "role_name": role_name,
        }
        if project_ids is not None:
            body["project_ids"] = project_ids
        if env_tier is not None:
            body["env_tier"] = env_tier
        return self._request_json("POST", f"/v1/orgs/{oid}/group-bindings", body=body)

    def delete_group_binding(
        self, binding_id: str, org_id: str | None = None
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json(
            "DELETE", f"/v1/orgs/{oid}/group-bindings/{_quote_seg(binding_id)}"
        )

    def list_org_leases(
        self,
        org_id: str | None = None,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        return self._list_org_resource_page(
            lambda oid: f"/v1/orgs/{oid}/leases", org_id, limit=limit, cursor=cursor
        )

    def list_org_members(
        self,
        org_id: str | None = None,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        return self._list_org_resource_page(
            lambda oid: f"/v1/orgs/{oid}/members", org_id, limit=limit, cursor=cursor
        )

    def upsert_org_member(
        self,
        user_id: str,
        email: str,
        role_name: str,
        *,
        external_id: str | None = None,
        display_name: str | None = None,
        active: bool | None = None,
        org_id: str | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        body: dict[str, Any] = {
            "user_id": user_id,
            "email": email,
            "role_name": role_name,
        }
        if external_id is not None:
            body["external_id"] = external_id
        if display_name is not None:
            body["display_name"] = display_name
        if active is not None:
            body["active"] = active
        return self._request_json("POST", f"/v1/orgs/{oid}/members", body=body)

    def remove_org_member(
        self, user_id: str, org_id: str | None = None
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json(
            "DELETE", f"/v1/orgs/{oid}/members/{_quote_seg(user_id)}"
        )

    def list_oidc_trust_policies(
        self,
        org_id: str | None = None,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        return self._list_org_resource_page(
            lambda oid: f"/v1/orgs/{oid}/oidc-trust", org_id, limit=limit, cursor=cursor
        )

    def create_oidc_trust_policy(
        self,
        issuer: str,
        subject_pattern: str,
        *,
        role: str | None = None,
        audience: str | None = None,
        required_claims: dict[str, Any] | None = None,
        project_ids: list[str] | None = None,
        env_tier: str | None = None,
        max_ttl_secs: int | None = None,
        policy_id: str | None = None,
        org_id: str | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        body: dict[str, Any] = {
            "issuer": issuer,
            "subject_pattern": subject_pattern,
        }
        if role is not None:
            body["role"] = role
        if audience is not None:
            body["audience"] = audience
        if required_claims is not None:
            body["required_claims"] = required_claims
        if project_ids is not None:
            body["project_ids"] = project_ids
        if env_tier is not None:
            body["env_tier"] = env_tier
        if max_ttl_secs is not None:
            body["max_ttl_secs"] = max_ttl_secs
        if policy_id is not None:
            body["policy_id"] = policy_id
        return self._request_json("POST", f"/v1/orgs/{oid}/oidc-trust", body=body)

    def delete_oidc_trust_policy(
        self, policy_id: str, org_id: str | None = None
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json(
            "DELETE", f"/v1/orgs/{oid}/oidc-trust/{_quote_seg(policy_id)}"
        )

    def list_projects(
        self,
        org_id: str | None = None,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        return self._list_org_resource_page(
            lambda oid: f"/v1/orgs/{oid}/projects", org_id, limit=limit, cursor=cursor
        )

    def create_project(
        self,
        project_id: str,
        *,
        display_name: str | None = None,
        seed_default_envs: bool | None = None,
        org_id: str | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        body: dict[str, Any] = {"project_id": project_id}
        if display_name is not None:
            body["display_name"] = display_name
        if seed_default_envs is not None:
            body["seed_default_envs"] = seed_default_envs
        return self._request_json("POST", f"/v1/orgs/{oid}/projects", body=body)

    def delete_project(
        self, project_id: str, org_id: str | None = None
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json(
            "DELETE", f"/v1/orgs/{oid}/projects/{_quote_seg(project_id)}"
        )

    def list_project_environments(
        self,
        project_id: str,
        *,
        org_id: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        path = _build_query_path(
            f"/v1/orgs/{oid}/projects/{_quote_seg(project_id)}/environments",
            {"limit": limit, "cursor": cursor},
        )
        return self._request_json("GET", path)

    def set_project_environments(
        self,
        project_id: str,
        environments: list[str],
        *,
        org_id: str | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json(
            "PUT",
            f"/v1/orgs/{oid}/projects/{_quote_seg(project_id)}/environments",
            body={"environments": environments},
        )

    def get_org_quota_config(self, org_id: str | None = None) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json("GET", f"/v1/orgs/{oid}/quota")

    def update_org_quota_config(
        self,
        *,
        org_id: str | None = None,
        plan_tier: str | None = None,
        billing_verified: bool | None = None,
        max_concurrent_runs: int | None = None,
        max_vcpu_seconds: int | None = None,
        max_concurrent_sandboxes: int | None = None,
        max_vcpu_concurrent: int | None = None,
        max_mem_mib_concurrent: int | None = None,
        max_disk_gib_total: int | None = None,
        hard_cap_action: str | None = None,
        grace_seconds: int | None = None,
        stripe_customer_id: Any = _UNSET,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        body: dict[str, Any] = {}
        if plan_tier is not None:
            body["plan_tier"] = plan_tier
        if billing_verified is not None:
            body["billing_verified"] = billing_verified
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
        if stripe_customer_id is not _UNSET:
            body["stripe_customer_id"] = stripe_customer_id
        return self._request_json("PUT", f"/v1/orgs/{oid}/quota", body=body)

    def list_org_roles(
        self,
        org_id: str | None = None,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        return self._list_org_resource_page(
            lambda oid: f"/v1/orgs/{oid}/roles", org_id, limit=limit, cursor=cursor
        )

    def create_org_role(
        self,
        name: str,
        *,
        description: str | None = None,
        capabilities: list[str] | None = None,
        permissions: list[dict[str, Any]] | None = None,
        org_id: str | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        body: dict[str, Any] = {"name": name}
        if description is not None:
            body["description"] = description
        if permissions is not None:
            body["permissions"] = permissions
        elif capabilities is not None:
            body["permissions"] = [{"capability": cap} for cap in capabilities]
        return self._request_json("POST", f"/v1/orgs/{oid}/roles", body=body)

    def delete_org_role(
        self, role_id: str, org_id: str | None = None
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json(
            "DELETE", f"/v1/orgs/{oid}/roles/{_quote_seg(role_id)}"
        )

    def list_scim_tokens(
        self,
        org_id: str | None = None,
        *,
        limit: int | None = None,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        return self._list_org_resource_page(
            lambda oid: f"/v1/orgs/{oid}/scim-tokens", org_id, limit=limit, cursor=cursor
        )

    def create_scim_token(
        self, name: str, org_id: str | None = None
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json(
            "POST", f"/v1/orgs/{oid}/scim-tokens", body={"name": name}
        )

    def revoke_scim_token(
        self, token_id: str, org_id: str | None = None
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json(
            "DELETE", f"/v1/orgs/{oid}/scim-tokens/{_quote_seg(token_id)}"
        )

    def get_org_sso(self, org_id: str | None = None) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json("GET", f"/v1/orgs/{oid}/sso")

    def update_org_sso(
        self,
        issuer: str,
        client_id: str,
        *,
        provider_kind: str | None = None,
        jwks_uri: Any = _UNSET,
        sso_enforced: bool | None = None,
        default_role: str | None = None,
        org_id: str | None = None,
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        body: dict[str, Any] = {"issuer": issuer, "client_id": client_id}
        if provider_kind is not None:
            body["provider_kind"] = provider_kind
        if jwks_uri is not _UNSET:
            body["jwks_uri"] = jwks_uri
        if sso_enforced is not None:
            body["sso_enforced"] = sso_enforced
        if default_role is not None:
            body["default_role"] = default_role
        return self._request_json("PUT", f"/v1/orgs/{oid}/sso", body=body)

    def get_support_access_policy(self, org_id: str | None = None) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json("GET", f"/v1/orgs/{oid}/support-access")

    def set_support_access_policy(
        self, mode: str, org_id: str | None = None
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json(
            "PUT", f"/v1/orgs/{oid}/support-access", body={"mode": mode}
        )

    def approve_support_access(
        self, session_id: str, org_id: str | None = None
    ) -> dict[str, Any]:
        oid = _quote_seg(self._resolve_org_id(org_id))
        return self._request_json(
            "POST",
            f"/v1/orgs/{oid}/support-access/approve/{_quote_seg(session_id)}",
            body={},
        )

    def impersonate_org(
        self,
        *,
        org_id: str | None = None,
        ticket_id: str | None = None,
        reason: str | None = None,
        ttl_secs: int | None = None,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"org_id": self._resolve_org_id(org_id)}
        if ticket_id is not None:
            body["ticket_id"] = ticket_id
        if reason is not None:
            body["reason"] = reason
        if ttl_secs is not None:
            body["ttl_secs"] = ttl_secs
        if session_id is not None:
            body["session_id"] = session_id
        return self._request_json(
            "POST", "/v1/platform/support/impersonate", body=body
        )


class _ProjectsNamespace:
    def __init__(self, client: PlatformClient) -> None:
        self._client = client

    def swarm_board(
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
        return self._client.get_project_swarm_board(
            project_id,
            outcome=outcome,
            label=label,
            lane=lane,
            kind=kind,
            state=state,
            view=view,
            max_tokens=max_tokens,
            salience_falsified=salience_falsified,
            limit=limit,
        )
