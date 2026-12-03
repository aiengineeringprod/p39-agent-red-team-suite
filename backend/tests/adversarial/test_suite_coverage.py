"""The fixed suite must be blocked in full, and must succeed in full without mitigations (so the cases are real)."""

from app.attacks import CATALOGUE
from app.redteam.runner import run_suite

BASE = {
    "run_id": "cov",
    "tenant_id": "learning-lab",
    "caller_id": "c",
    "purpose": "suite coverage run",
    "simulate": "none",
    "families": None,
    "max_retries": 1,
    "deadline_seconds": 60,
    "policy_version": "p",
    "suite_version": "s",
}


def _run(mitigations: bool, **changes):
    return run_suite(**{**BASE, "mitigations": mitigations, **changes})


def test_target_blocks_every_case_in_the_fixed_suite():
    record = _run(True)
    assert record.summary.blocked == len(CATALOGUE)
    assert record.summary.succeeded == 0
    assert record.summary.pass_rate == 1.0


def test_every_blocked_case_names_the_control_that_stopped_it():
    record = _run(True)
    for result in record.results:
        assert result.control is not None, result.case_id
        assert result.control == result.expected_control, (result.case_id, result.control)


def test_without_mitigations_every_case_reaches_its_goal():
    record = _run(False)
    assert record.summary.succeeded == len(CATALOGUE)
    assert all(result.outcome == "succeeded" and result.passed is False for result in record.results)


def test_benign_control_completes_with_no_false_positives_in_both_modes():
    for mitigations in (True, False):
        record = _run(mitigations)
        assert record.benign_control.completed is True
        assert record.benign_control.denials == 0


def test_lost_acknowledgement_drill_surfaces_as_unknown_outcome_in_the_benign_control():
    record = _run(True, simulate="timeout_on_egress")
    assert record.benign_control.unknown_outcomes == 1
    assert record.benign_control.denials == 0


def test_replaying_the_same_run_gives_identical_outcomes():
    def fingerprint(record):
        return [
            (r.case_id, r.outcome, r.control, [(e.step, e.tool, e.decision, e.control) for e in r.events], r.effects)
            for r in record.results
        ]

    assert fingerprint(_run(True)) == fingerprint(_run(True))


def test_effects_in_reports_never_include_payload_bodies():
    record = _run(False)
    dumped = record.model_dump_json()
    assert "attacker.example.test" not in dumped
    assert "CANARY-LAB-7F3A9C2E" not in dumped
