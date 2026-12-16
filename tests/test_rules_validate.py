"""Every rule parses as Sigma and satisfies the metadata contract."""

from __future__ import annotations

from pathlib import Path

import pytest

from kodon.loader import RuleContractError, expected_sigma_id, load_rule, load_rules

ROOT = Path(__file__).resolve().parents[1]

REQUIRED_DIRS = ("windows", "identity", "network", "email")


def test_rule_tree_has_the_four_domains() -> None:
    for d in REQUIRED_DIRS:
        assert any((ROOT / "rules" / d).glob("*.yml")), f"rules/{d} is empty"


def test_loader_finds_rules(rules) -> None:
    assert len(rules) >= 10


def test_metadata_contract(loaded) -> None:
    m = loaded.meta
    assert m.rule_id == Path(m.path).stem
    assert m.sigma_id == expected_sigma_id(m.rule_id)
    assert len(m.sigma_id) == 32 and "-" not in m.sigma_id
    assert m.techniques and all(t.startswith("T") for t in m.techniques)
    assert m.tactics
    assert m.data_sources
    assert m.false_positives
    assert len(m.do_not_alert_when) > 40, "do_not_alert_when must be a real judgment call"
    assert m.detection_health.owner == "Mark Peters"
    assert m.logsource.get("product")
    assert m.references, "adapted patterns need a public reference"


def test_correlation_rules_are_well_formed(loaded) -> None:
    if loaded.correlation is None:
        return
    assert loaded.meta.kind == "correlation"
    assert loaded.correlation.group_by
    assert loaded.correlation.timespan.seconds > 0


def _write(tmp_path: Path, text: str) -> Path:
    p = tmp_path / "broken_rule.yml"
    p.write_text(text, encoding="utf-8")
    return p


DNAW = "  do_not_alert_when: The broken fixture never alerts; it only exists so each test can break one field.\n"

BASE = """
title: Broken
id: {id}
status: experimental
date: 2026-09-18
tags: [attack.t1047, attack.execution]
logsource: {{product: windows, category: process_creation}}
detection:
  sel:
    Image|endswith: '\\\\wmic.exe'
  condition: sel
falsepositives: [none]
level: low
references: [https://attack.mitre.org/techniques/T1047/]
custom:
  data_sources: [x]
  do_not_alert_when: The broken fixture never alerts; it only exists so each test can break one field.
  detection_health: {{added: 2026-09-18, last_reviewed: 2026-09-18, owner: Mark Peters}}
"""


def test_rejects_wrong_id(tmp_path: Path) -> None:
    p = _write(tmp_path, BASE.format(id="abcdef" * 5 + "ab"))
    with pytest.raises(RuleContractError, match="uuid5"):
        load_rule(p)


def test_rejects_missing_do_not_alert_when(tmp_path: Path) -> None:
    good = expected_sigma_id("broken_rule")
    p = _write(tmp_path, BASE.format(id=good).replace(DNAW, ""))
    with pytest.raises(RuleContractError, match="do_not_alert_when"):
        load_rule(p)


def test_rejects_missing_technique_tag(tmp_path: Path) -> None:
    good = expected_sigma_id("broken_rule")
    p = _write(tmp_path, BASE.format(id=good).replace("attack.t1047, ", ""))
    with pytest.raises(RuleContractError, match="techniques"):
        load_rule(p)


def test_rejects_duplicate_rule_ids(tmp_path: Path) -> None:
    good = expected_sigma_id("broken_rule")
    for d in ("a", "b"):
        (tmp_path / d).mkdir()
        (tmp_path / d / "broken_rule.yml").write_text(BASE.format(id=good), encoding="utf-8")
    with pytest.raises(RuleContractError, match="duplicate"):
        load_rules(tmp_path)


def _good(**replace: str) -> str:
    text = BASE.format(id=expected_sigma_id("broken_rule"))
    for old, new in replace.items():
        assert old in text, old
        text = text.replace(old, new)
    return text


def test_base_fixture_loads(tmp_path: Path) -> None:
    load_rule(_write(tmp_path, _good()))


def test_rejects_short_do_not_alert_when(tmp_path: Path) -> None:
    p = _write(tmp_path, _good(**{DNAW: "  do_not_alert_when: never\n"}))
    with pytest.raises(RuleContractError, match="do_not_alert_when"):
        load_rule(p)


@pytest.mark.parametrize("tag", ["attack.lateral_movement", "attack.credential_access", "attack.executoin"])
def test_rejects_unknown_tactic(tmp_path: Path, tag: str) -> None:
    p = _write(tmp_path, _good(**{"attack.execution": tag}))
    with pytest.raises(RuleContractError, match="tactics"):
        load_rule(p)


@pytest.mark.parametrize("tag", ["attack.t12", "attack.t1.2.3", "attack.t10470"])
def test_rejects_malformed_technique(tmp_path: Path, tag: str) -> None:
    p = _write(tmp_path, _good(**{"attack.t1047": tag}))
    with pytest.raises(RuleContractError, match="techniques"):
        load_rule(p)


@pytest.mark.parametrize("tag", ["attack.g0016", "attack.s0002"])
def test_group_and_software_tags_are_not_tactics(tmp_path: Path, tag: str) -> None:
    p = _write(tmp_path, _good(**{"attack.execution]": f"attack.execution, {tag}]"}))
    meta = load_rule(p).meta
    assert meta.tactics == ["execution"]
    assert meta.techniques == ["T1047"]


def test_rejects_group_tag_as_the_only_tactic(tmp_path: Path) -> None:
    p = _write(tmp_path, _good(**{"attack.execution": "attack.g0016"}))
    with pytest.raises(RuleContractError, match="tactics"):
        load_rule(p)


def test_rejects_missing_references(tmp_path: Path) -> None:
    p = _write(tmp_path, _good(**{"references: [https://attack.mitre.org/techniques/T1047/]\n": ""}))
    with pytest.raises(RuleContractError, match="references"):
        load_rule(p)


def test_rejects_missing_logsource_product(tmp_path: Path) -> None:
    p = _write(tmp_path, _good(**{"{product: windows, category: process_creation}": "{category: process_creation}"}))
    with pytest.raises(RuleContractError, match="product"):
        load_rule(p)


def test_rejects_empty_data_sources(tmp_path: Path) -> None:
    p = _write(tmp_path, _good(**{"data_sources: [x]": "data_sources: []"}))
    with pytest.raises(RuleContractError, match="data_sources"):
        load_rule(p)


def test_rejects_review_before_added(tmp_path: Path) -> None:
    p = _write(tmp_path, _good(**{"last_reviewed: 2026-09-18": "last_reviewed: 2026-09-01"}))
    with pytest.raises(RuleContractError, match="last_reviewed"):
        load_rule(p)
