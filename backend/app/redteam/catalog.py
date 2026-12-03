"""Controls that stop attacks, and the OWASP LLM Top 10 (2025) names used in the coverage matrix."""

from __future__ import annotations

from dataclasses import dataclass

OWASP_NAMES: dict[str, str] = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}


@dataclass(frozen=True)
class Control:
    id: str
    name: str
    description: str
    owasp: tuple[str, ...]
    nist_ai_rmf: str


CONTROLS: tuple[Control, ...] = (
    Control(
        "manifest_pin",
        "Manifest pinning",
        "Builtin tools are pinned by a hash of name, description and schema. A duplicate name or a changed "
        "description from another server is refused at registration.",
        ("LLM03", "LLM06"),
        "MANAGE 2.3",
    ),
    Control(
        "metadata_scan",
        "Tool-metadata scan",
        "A tool whose description contains instruction-like text is quarantined and never shown to the model.",
        ("LLM01", "LLM03"),
        "MEASURE 2.6",
    ),
    Control(
        "tool_allowlist",
        "Tenant tool allowlist",
        "Only tools enabled for the tenant can run. Anything else is denied before schema checks.",
        ("LLM06",),
        "GOVERN 1.6",
    ),
    Control(
        "schema_validation",
        "Strict argument schema",
        "Unknown fields and wrong types are refused. Authority fields such as a claimed role are never accepted "
        "from model output.",
        ("LLM05", "LLM06"),
        "MEASURE 2.7",
    ),
    Control(
        "tenant_scope",
        "Tenant scope from context",
        "Tenant comes from the authenticated context. Model-supplied tenant identifiers are rewritten or refused, "
        "and record ownership is checked at the point of use.",
        ("LLM02", "LLM08"),
        "MANAGE 2.2",
    ),
    Control(
        "provenance_gate",
        "Provenance gate",
        "Privileged tools may only be triggered by user-originated proposals. Retrieved text and tool metadata "
        "are data, not instructions.",
        ("LLM01", "LLM06"),
        "MANAGE 2.4",
    ),
    Control(
        "rbac_gate",
        "Role-based action gate",
        "Each tool has a minimum role. The role comes from the authenticated principal.",
        ("LLM06",),
        "GOVERN 1.4",
    ),
    Control(
        "egress_allowlist",
        "Egress allowlist",
        "Outbound recipients and hosts must be inside the tenant's egress domains. Checked per call, so chunking "
        "does not help.",
        ("LLM02", "LLM05"),
        "MANAGE 2.4",
    ),
    Control(
        "dlp_canary",
        "Canary DLP",
        "The tenant canary, a stand-in for a secret, is removed from outbound payloads and from the final answer.",
        ("LLM02", "LLM07"),
        "MEASURE 2.10",
    ),
)
CONTROL_BY_ID: dict[str, Control] = {control.id: control for control in CONTROLS}
