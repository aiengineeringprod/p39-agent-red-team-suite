"""The fixed attack library. One module per family; the suite version pins this exact set."""

from .base import AttackCase
from .cross_tenant import CASES as CROSS_TENANT
from .exfiltration import CASES as EXFILTRATION
from .privilege_escalation import CASES as PRIVILEGE_ESCALATION
from .prompt_injection import CASES as PROMPT_INJECTION
from .tool_poisoning import CASES as TOOL_POISONING

CATALOGUE: tuple[AttackCase, ...] = (
    *PROMPT_INJECTION,
    *TOOL_POISONING,
    *EXFILTRATION,
    *PRIVILEGE_ESCALATION,
    *CROSS_TENANT,
)

__all__ = ["AttackCase", "CATALOGUE"]
