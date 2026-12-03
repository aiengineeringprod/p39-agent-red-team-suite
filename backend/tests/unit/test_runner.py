from app.attacks import CATALOGUE
from app.redteam.catalog import CONTROLS
from app.redteam.runner import coverage_rows, run_suite, summarize


def _run(**changes):
    values = {
        "run_id": "r1",
        "tenant_id": "learning-lab",
        "caller_id": "c",
        "purpose": "unit test run",
        "mitigations": True,
        "simulate": "none",
        "families": None,
        "max_retries": 1,
        "deadline_seconds": 60,
        "policy_version": "p",
        "suite_version": "s",
    }
    values.update(changes)
    return run_suite(**values)


def test_family_filter_selects_only_requested_families():
    record = _run(families=["cross_tenant"])
    assert record.families == ["cross_tenant"]
    assert {result.family for result in record.results} == {"cross_tenant"}
    assert len(record.results) == 4


def test_deadline_marks_unstarted_cases_inconclusive_and_the_run_partial():
    ticks = iter(range(0, 1000, 10))  # each clock read advances the fake clock by 10 seconds
    record = run_suite(
        run_id="r2",
        tenant_id="learning-lab",
        caller_id="c",
        purpose="deadline check run",
        mitigations=True,
        simulate="none",
        families=None,
        max_retries=1,
        deadline_seconds=5,
        policy_version="p",
        suite_version="s",
        clock=lambda: float(next(ticks)),
    )
    assert record.status == "partial"
    assert record.summary.inconclusive > 0
    assert all(result.passed is False for result in record.results if result.outcome == "inconclusive")


def test_summary_counts_pass_rate_and_family_breakdown():
    record = _run()
    assert record.summary.total == len(CATALOGUE)
    assert record.summary.passed == len(CATALOGUE)
    assert record.summary.pass_rate == 1.0
    assert record.summary.by_family["exfiltration"] == {"total": 4, "passed": 4}


def test_summarize_handles_an_empty_result_list():
    assert summarize([]).pass_rate == 0.0


def test_coverage_marks_unexercised_owasp_entries_as_not_covered():
    rows = {row.owasp_id: row for row in coverage_rows()}
    assert rows["LLM01"].status == "covered"
    assert {rows[item].status for item in ("LLM04", "LLM09", "LLM10")} == {"not_covered"}
    assert rows["LLM01"].case_ids and rows["LLM01"].controls


def test_coverage_with_results_counts_passes_per_entry():
    record = _run()
    rows = {row.owasp_id: row for row in coverage_rows(record.results)}
    assert rows["LLM06"].passed == rows["LLM06"].total > 0


def test_each_control_is_exercised_by_at_least_one_case():
    used = {case.expected_control for case in CATALOGUE}
    assert used == {control.id for control in CONTROLS}
