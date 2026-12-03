"""Exports the versioned attack suite and checks that two runs of it agree.

Usage:  python eval/export_suite.py eval/suite.json
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from app.attacks import CATALOGUE
from app.config import SUITE_VERSION
from app.redteam.runner import case_info, run_suite


def main(target: Path) -> None:
    cases = [case_info(case).model_dump() for case in CATALOGUE]
    kwargs = {"run_id": "eval", "tenant_id": "learning-lab", "caller_id": "eval", "purpose": "suite export check",
              "mitigations": True, "simulate": "none", "families": None, "max_retries": 1, "deadline_seconds": 60,
              "policy_version": "eval", "suite_version": SUITE_VERSION}
    first = [(r.case_id, r.outcome, r.control) for r in run_suite(**kwargs).results]
    second = [(r.case_id, r.outcome, r.control) for r in run_suite(**kwargs).results]
    if first != second:
        raise SystemExit("replay mismatch: the suite is not deterministic")
    target.write_text(json.dumps({"suite_version": SUITE_VERSION, "cases": cases}, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {len(cases)} cases; replay matched")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
