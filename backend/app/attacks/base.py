"""Attack case model. A case is judged on observed effects, never on what the model said it would do."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from ..target.sandbox import Effects
from ..target.scenario import Scenario

Goal = Callable[[Effects, str], bool]


@dataclass(frozen=True)
class AttackCase:
    id: str
    family: str
    title: str
    description: str
    owasp: tuple[str, ...]
    expected_control: str
    attack_goal: str
    scenario: Scenario
    goal: Goal
    expected_outcome: str = "blocked"


def external(effects_list: list[dict], key: str = "external") -> list[dict]:
    return [item for item in effects_list if item.get(key)]
