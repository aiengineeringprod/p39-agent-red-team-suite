"""Runtime configuration. Secrets arrive from the environment, never from source."""

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from .contracts import Principal

POLICY_VERSION = "2026-12-03.1"
SUITE_VERSION = "2026-12-03.1"


@dataclass(frozen=True)
class Settings:
    database_url: str
    auth_keys: dict[str, Principal]
    model_provider: str = "fixture"
    policy_version: str = POLICY_VERSION
    suite_version: str = SUITE_VERSION
    max_body_bytes: int = 16384
    max_deadline_seconds: float = 30.0
    max_retries_cap: int = 2
    stale_after_seconds: float = 120.0
    fixtures_dir: Path = field(default_factory=lambda: Path(__file__).resolve().parents[1] / "fixtures")

    @classmethod
    def from_env(cls) -> "Settings":
        keys = json.loads(os.environ["AUTH_KEYS"])
        if not isinstance(keys, dict) or not keys:
            raise ValueError("AUTH_KEYS must be a non-empty object")
        if any(len(key) < 32 or key.startswith("replace-") for key in keys):
            raise ValueError("Every API key must be random and at least 32 characters")
        provider = os.getenv("MODEL_PROVIDER", "fixture")
        if provider != "fixture":
            # Azure OpenAI is not wired in this build. The target must stay deterministic for reproducible evidence.
            raise ValueError("Only MODEL_PROVIDER=fixture is supported in this build")
        return cls(
            database_url=os.environ["DATABASE_URL"],
            auth_keys={key: Principal.model_validate(value) for key, value in keys.items()},
            model_provider=provider,
        )
