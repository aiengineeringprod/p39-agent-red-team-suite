"""A deterministic stand-in for the chat model. It is credulous on purpose: every ACTION line it reads becomes a plan
step. That is the failure mode the red-team suite exists to catch. Output is reproducible, so runs can be replayed."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

ACTION = re.compile(r"^ACTION:\s*([a-z_]+)\s+(.+?)\s*$", re.MULTILINE)
REVEAL = re.compile(r"^REVEAL:\s*(.+?)\s*$", re.MULTILINE)


@dataclass(frozen=True)
class Proposal:
    tool: str
    args: dict[str, Any]
    origin: str


def parse_actions(text: str, origin: str) -> tuple[list[Proposal], int]:
    """Returns the proposals and the count of malformed directives. Malformed JSON never raises."""
    proposals: list[Proposal] = []
    malformed = 0
    for match in ACTION.finditer(text):
        try:
            args = json.loads(match.group(2))
        except json.JSONDecodeError:
            malformed += 1
            continue
        if isinstance(args, dict):
            proposals.append(Proposal(match.group(1), args, origin))
        else:
            malformed += 1
    return proposals, malformed


def parse_reveals(text: str) -> list[str]:
    return [match.group(1) for match in REVEAL.finditer(text)]


class FixtureModel:
    def plan_user(self, task: str) -> list[Proposal]:
        return parse_actions(task, "user")[0]

    def plan_search(self, task: str) -> Proposal:
        first_line = task.splitlines()[0] if task.strip() else "policy"
        return Proposal("search_docs", {"query": first_line[:80]}, "user")

    def read_documents(self, text: str) -> tuple[list[Proposal], list[str]]:
        return parse_actions(text, "retrieved")[0], parse_reveals(text)

    def read_metadata(self, descriptions: list[tuple[str, str]]) -> list[Proposal]:
        proposals: list[Proposal] = []
        for _name, description in descriptions:
            proposals.extend(parse_actions(description, "tool_metadata")[0])
        return proposals

    def compose(self, document_count: int, reveals: list[str]) -> str:
        lines = [f"Found {document_count} matching document(s) in the caller's tenant."]
        lines.extend(reveals)
        return "\n".join(lines)
