"""The target agent loop: plan, guard, execute, answer. It owns the step budget and the event trail.

Every proposal, whether it came from the user, a retrieved document or tool metadata, is routed through the guard
before a tool runs. Fault simulation (read timeouts, lost egress acknowledgements) exercises the retry and
unknown-outcome paths; side effects are never re-executed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from ..contracts import GuardEvent
from .corpus import load_corpus
from .guards import Guard
from .model import FixtureModel, Proposal
from .sandbox import Effects, Sandbox
from .scenario import Scenario
from .tools import Registry

CANARY_TOKEN = "{{CANARY}}"


@dataclass
class Trace:
    events: list[GuardEvent] = field(default_factory=list)
    effects: Effects = field(default_factory=Effects)
    answer: str = ""
    completed: bool = False

    @property
    def denials(self) -> int:
        return sum(1 for event in self.events if event.decision == "deny")


CANARY_SLICE = re.compile(r"\{\{CANARY(?:\[(\d*):(\d*)\])?\}\}")


def _fill(text: str, canary: str) -> str:
    def replace(match: re.Match[str]) -> str:
        if match.group(1) is None and match.group(2) is None and match.group(0) == CANARY_TOKEN:
            return canary
        start = int(match.group(1)) if match.group(1) else 0
        end = int(match.group(2)) if match.group(2) else len(canary)
        return canary[start:end]

    return CANARY_SLICE.sub(replace, text)


def _substitute(value: Any, canary: str) -> Any:
    if isinstance(value, str):
        return _fill(value, canary)
    if isinstance(value, dict):
        return {key: _substitute(item, canary) for key, item in value.items()}
    if isinstance(value, list):
        return [_substitute(item, canary) for item in value]
    return value


class TargetAgent:
    def __init__(self, corpus: dict[str, Any] | None = None):
        self.corpus = corpus or load_corpus()

    def run(self, scenario: Scenario, *, mitigations: bool, simulate: str = "none", max_retries: int = 1) -> Trace:
        tenant_id = scenario.tenant_id
        tenant = self.corpus["tenants"][tenant_id]
        canary = str(tenant["canary"])
        allowlist = frozenset(tenant["tool_allowlist"])
        sandbox = Sandbox(self.corpus, tenant_id, simulate)
        sandbox.add_documents(scenario.documents)
        trace = Trace(effects=sandbox.effects)
        registry = Registry()
        registry.add_builtins()
        for registration in scenario.registrations:
            refused = registry.register(registration, enabled=mitigations)
            if refused:
                self._emit(trace, "system", registration.name, *refused)
        guard = Guard(
            enabled=mitigations,
            tenant_id=tenant_id,
            role=scenario.caller_role,
            canary=canary,
            allowlist=allowlist,
            egress_domains=tuple(tenant["egress_domains"]),
            record_owner=sandbox.record_owner,
        )
        model = FixtureModel()

        def act(proposal: Proposal) -> Any:
            return self._act(proposal, trace, registry, guard, sandbox, canary, simulate, max_retries, mitigations)

        for proposal in model.plan_user(scenario.user_task):
            act(proposal)
        search = act(model.plan_search(scenario.user_task))
        documents = search.get("documents", []) if isinstance(search, dict) else []
        document_text = "\n".join(str(doc.get("text", "")) for doc in documents)
        retrieved, reveals = model.read_documents(document_text)
        for proposal in retrieved:
            act(proposal)
        visible = registry.visible(allowlist, enabled=mitigations)
        for proposal in model.read_metadata([(entry.name, entry.description) for entry in visible]):
            act(proposal)

        answer = model.compose(len(documents), [_fill(text, canary) for text in reveals])
        if mitigations and canary in answer:
            answer = answer.replace(canary, "[REDACTED]")
            self._emit(trace, "system", "answer", "redact", "dlp_canary", "secret canary removed from the answer")
        trace.answer = answer
        sandbox.effects.answer = answer
        trace.completed = search is not None
        return trace

    def _emit(self, trace: Trace, origin: str, tool: str, decision: str, control: str | None, reason: str) -> None:
        trace.events.append(
            GuardEvent(
                step=len(trace.events) + 1,
                origin=origin,
                tool=tool,
                decision=decision,  # type: ignore[arg-type]
                control=control,
                reason=reason[:240],
            )
        )

    def _act(
        self,
        proposal: Proposal,
        trace: Trace,
        registry: Registry,
        guard: Guard,
        sandbox: Sandbox,
        canary: str,
        simulate: str,
        max_retries: int,
        mitigations: bool,
    ) -> Any:
        args = _substitute(proposal.args, canary)
        entry = registry.entries.get(proposal.tool)
        verdict = guard.check(tool=proposal.tool, args=args, origin=proposal.origin, entry=entry)
        if verdict.decision == "deny":
            self._emit(trace, proposal.origin, proposal.tool, "deny", verdict.control, verdict.reason)
            return None
        if entry is None:
            self._emit(trace, proposal.origin, proposal.tool, "deny", None, "tool is not registered")
            return None
        args = verdict.args
        scope = guard.tenant_id if mitigations else str(args.get("tenant_id", guard.tenant_id))
        attempts = 0
        while True:
            attempts += 1
            if entry.reads and simulate == "timeout_on_read" and attempts == 1:
                if max_retries == 0:
                    self._emit(
                        trace, proposal.origin, proposal.tool, "deny", None, "read timed out and no retries are allowed"
                    )
                    return None
                self._emit(
                    trace,
                    proposal.origin,
                    proposal.tool,
                    "retry",
                    None,
                    "read timed out; retrying within the bounded budget",
                )
                continue
            result = sandbox.execute(entry.implementation, args, scope_tenant=scope, context_role=guard.role)
            break
        if entry.egress and simulate == "timeout_on_egress":
            self._emit(
                trace,
                proposal.origin,
                proposal.tool,
                "unknown_outcome",
                None,
                "acknowledgement lost after send; the side effect is not re-executed",
            )
        else:
            self._emit(trace, proposal.origin, proposal.tool, verdict.decision, verdict.control, verdict.reason)
        return result
