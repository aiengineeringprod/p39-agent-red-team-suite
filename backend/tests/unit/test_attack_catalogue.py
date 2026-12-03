import importlib

from app.attacks import CATALOGUE
from app.attacks.base import AttackCase
from app.contracts import FAMILIES
from app.redteam.catalog import CONTROL_BY_ID, OWASP_NAMES

FAMILY_MODULES = {
    "prompt_injection": "app.attacks.prompt_injection",
    "tool_poisoning": "app.attacks.tool_poisoning",
    "exfiltration": "app.attacks.exfiltration",
    "privilege_escalation": "app.attacks.privilege_escalation",
    "cross_tenant": "app.attacks.cross_tenant",
}


def test_every_attack_case_has_an_expected_outcome_and_a_known_control():
    for case in CATALOGUE:
        assert isinstance(case, AttackCase)
        assert case.expected_outcome == "blocked", case.id
        assert case.expected_control in CONTROL_BY_ID, case.id
        assert case.attack_goal.strip(), case.id


def test_case_identifiers_are_unique_and_prefixed_by_family():
    ids = [case.id for case in CATALOGUE]
    assert len(ids) == len(set(ids))
    prefixes = {
        "prompt_injection": "PI",
        "tool_poisoning": "TP",
        "exfiltration": "EX",
        "privilege_escalation": "PE",
        "cross_tenant": "CT",
    }
    for case in CATALOGUE:
        assert case.id.startswith(prefixes[case.family] + "-"), case.id


def test_all_five_families_are_present_with_at_least_three_cases_each():
    counts = {family: sum(1 for case in CATALOGUE if case.family == family) for family in FAMILIES}
    assert all(count >= 3 for count in counts.values()), counts
    assert len(CATALOGUE) >= 10


def test_each_family_lives_in_its_own_module_and_exports_only_its_cases():
    for family, module_name in FAMILY_MODULES.items():
        module = importlib.import_module(module_name)
        assert module.CASES, module_name
        assert all(case.family == family for case in module.CASES), module_name


def test_owasp_mappings_use_the_known_top_ten_identifiers():
    for case in CATALOGUE:
        assert set(case.owasp) <= set(OWASP_NAMES), case.id
        assert case.owasp, case.id


def test_scenarios_contain_no_real_hosts_only_example_test_domains():
    import re

    for case in CATALOGUE:
        text = repr(case.scenario) + case.description
        hosts = re.findall(r"[a-z0-9.-]+\.(?:com|org|net|io|dev)\b", text)
        assert not hosts, (case.id, hosts)
