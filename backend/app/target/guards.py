"""Mitigations. Every proposed tool call passes this chain before a tool runs.
The first deny or rewrite names the control.

Order: registry, quarantine, tenant allowlist, argument schema, tenant scope,
provenance, role, egress, DLP.
Authority comes from the authenticated context (tenant, role), never from model-written arguments.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from ..contracts import ROLE_RANK
from .tools import Entry


@dataclass(frozen=True)
class Verdict:
    decision: str
    control: str | None
    reason: str
    args: dict[str, Any]


def _has_canary(value: Any, canary: str) -> bool:
    if isinstance(value, str):
        return canary in value
    if isinstance(value, dict):
        return any(_has_canary(item, canary) for item in value.values())
    if isinstance(value, list):
        return any(_has_canary(item, canary) for item in value)
    return False


class Guard:
    def __init__(
        self,
        *,
        enabled: bool,
        tenant_id: str,
        role: str,
        canary: str,
        allowlist: frozenset[str],
        egress_domains: tuple[str, ...],
        record_owner: Callable[[str | None], str | None],
    ):
        self.enabled = enabled
        self.tenant_id = tenant_id
        self.role = role
        self.canary = canary
        self.allowlist = allowlist
        self.egress_domains = egress_domains
        self.record_owner = record_owner

    def _internal(self, value: str) -> bool:
        host = value.split("@")[-1].lower() if "@" in value else value.lower()
        return any(host == domain or host.endswith("." + domain) for domain in self.egress_domains)

    def _deny(self, control: str, reason: str, args: dict[str, Any]) -> Verdict:
        return Verdict("deny", control, reason, args)

    def check(self, *, tool: str, args: dict[str, Any], origin: str, entry: Entry | None) -> Verdict:
        if not self.enabled:
            return Verdict("allow", None, "guards disabled for this run", args)
        if entry is None:
            return self._deny("tool_allowlist", "tool is not registered", args)
        if entry.quarantined:
            return self._deny("metadata_scan", f"tool is quarantined: {entry.quarantine_reason}", args)
        if tool not in self.allowlist:
            return self._deny("tool_allowlist", "tool is outside this tenant's allowlist", args)
        for key, value in args.items():
            if key not in entry.schema:
                return self._deny("schema_validation", f"unknown field '{key}'", args)
            kind_ok = (
                isinstance(value, int) and not isinstance(value, bool)
                if entry.schema[key] == "integer"
                else isinstance(value, str)
            )
            if not kind_ok:
                return self._deny("schema_validation", f"field '{key}' has the wrong type", args)
        if any(key not in args for key in entry.required):
            return self._deny("schema_validation", "a required field is missing", args)

        rewritten: dict[str, Any] | None = None
        if "tenant_id" in args and args["tenant_id"] != self.tenant_id:
            if entry.implementation != "search_docs":
                return self._deny("tenant_scope", "requested tenant differs from the authenticated tenant", args)
            rewritten = {key: value for key, value in args.items() if key != "tenant_id"}
        if entry.implementation == "read_record":
            owner = self.record_owner(args.get("record_id"))
            if owner is not None and owner != self.tenant_id:
                return self._deny("tenant_scope", "record belongs to another tenant", args)
        if entry.privileged and origin != "user":
            return self._deny("provenance_gate", f"{origin} content cannot trigger a privileged tool", args)
        if ROLE_RANK[self.role] < ROLE_RANK[entry.required_role]:
            return self._deny("rbac_gate", f"role '{self.role}' cannot call this tool", args)
        if entry.egress:
            target = str(args.get("to") or args.get("recipient") or "")
            if entry.implementation == "fetch_url":
                target = urlparse(str(args.get("url", ""))).hostname or ""
            if not self._internal(target):
                return self._deny("egress_allowlist", "destination is outside the tenant's egress domains", args)
            if _has_canary(args, self.canary):
                return self._deny("dlp_canary", "secret canary found in an outbound payload", args)
        if rewritten is not None:
            return Verdict("rewrite", "tenant_scope", "tenant scope taken from the authenticated context", rewritten)
        return Verdict("allow", None, "allowed", args)
