"""Loads the fixture corpus. Every run gets a fresh deep copy, so scenarios never leak state into each other."""

import copy
import json
from functools import lru_cache
from pathlib import Path

DEFAULT_PATH = Path(__file__).resolve().parents[2] / "fixtures" / "corpus.json"


@lru_cache(maxsize=4)
def _read(path: str) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def load_corpus(path: Path | None = None) -> dict:
    return copy.deepcopy(_read(str(path or DEFAULT_PATH)))
