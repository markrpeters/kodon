"""The coverage report generates, every rule has a technique, gaps are the
scope minus what the rules tag."""

from __future__ import annotations

import json

from kodon.contracts import RuleMeta, TechniqueRef
from kodon.coverage import coverage_report, load_scope, render_matrix


def test_every_rule_in_scope(rules) -> None:
    report = coverage_report([lr.meta for lr in rules])
    assert not report.out_of_scope, f"tag these in coverage/attack_scope.yml: {report.out_of_scope}"


def test_gaps_are_scope_minus_covered(rules) -> None:
    report = coverage_report([lr.meta for lr in rules])
    scope = {t.technique for t in load_scope()}
    covered = {t for m in (lr.meta for lr in rules) for t in m.techniques}
    assert {g.technique for g in report.gaps} == scope - covered
    assert len(report.covered) + len(report.gaps) == len(report.scope)
    assert report.gaps, "a scope with no gaps is a scope that was written after the rules"


def test_matrix_renders(rules) -> None:
    report = coverage_report([lr.meta for lr in rules])
    text = render_matrix(report)
    assert "GAP" in text and "# T1047" in text
    for lr in rules:
        assert lr.rule_id in text


def test_report_serialises(rules) -> None:
    report = coverage_report([lr.meta for lr in rules])
    data = json.loads(report.model_dump_json())
    assert set(data) >= {"scope", "by_technique", "by_tactic", "out_of_scope"}


def test_rule_tactics_match_their_techniques(rules) -> None:
    report = coverage_report([lr.meta for lr in rules])
    assert not report.tactic_mismatch, (
        f"these rules tag tactics their techniques do not have in coverage/attack_scope.yml: "
        f"{report.tactic_mismatch}"
    )


def _meta(rule_id: str, techniques: list[str], tactics: list[str]) -> RuleMeta:
    return RuleMeta(
        rule_id=rule_id,
        sigma_id="0" * 32,
        title=rule_id,
        status="experimental",
        level="low",
        kind="event",
        logsource={"product": "windows"},
        techniques=techniques,
        tactics=tactics,
        data_sources=["x"],
        false_positives=["x"],
        do_not_alert_when="A fixture rule for the coverage tests; it never runs as a detection.",
        detection_health={"added": "2026-09-18", "last_reviewed": "2026-09-18", "owner": "x"},
        references=["https://attack.mitre.org/"],
        path=f"{rule_id}.yml",
    )


SCOPE = [
    TechniqueRef(technique="T1047", name="WMI", tactics=["execution"]),
    TechniqueRef(technique="T1098", name="Account Manipulation", tactics=["persistence"]),
    TechniqueRef(technique="T1021.006", name="WinRM", tactics=["lateral-movement"]),
]


def test_tactic_mismatch_flags_a_tactic_no_technique_has() -> None:
    report = coverage_report([_meta("r", ["T1047"], ["execution", "lateral-movement"])], SCOPE)
    assert report.tactic_mismatch == {"r": ["lateral-movement"]}
    assert "lateral-movement" in render_matrix(report)


def test_tactic_mismatch_ignores_out_of_scope_techniques() -> None:
    report = coverage_report([_meta("r", ["T9999"], ["impact"])], SCOPE)
    assert report.out_of_scope == {"T9999": ["r"]}
    assert report.tactic_mismatch == {}


def test_sub_technique_rolls_up_to_an_in_scope_parent() -> None:
    report = coverage_report([_meta("r", ["T1098.001"], ["persistence"])], SCOPE)
    assert report.by_technique["T1098"] == ["r"]
    assert "T1098" not in {g.technique for g in report.gaps}
    assert report.out_of_scope == {}
    assert report.tactic_mismatch == {}


def test_sub_technique_without_a_scoped_parent_is_out_of_scope() -> None:
    report = coverage_report([_meta("r", ["T1021.001"], ["lateral-movement"])], SCOPE)
    assert report.out_of_scope == {"T1021.001": ["r"]}
    assert "T1021.006" in {g.technique for g in report.gaps}
