"""The public consumption contract: what a downstream consumer receives.

Everything a consumer needs is a plain pydantic model. pySigma objects never
cross this boundary, so a consumer does not need to know pySigma to use the
hits, and the models can be serialised straight into a finding store.
"""

from __future__ import annotations

from datetime import date
from typing import Annotated, Any, Literal

from pydantic import BaseModel, Field, StringConstraints, field_validator

Status = Literal["experimental", "test", "stable", "deprecated", "unsupported"]
Level = Literal["informational", "low", "medium", "high", "critical"]
RuleKind = Literal["event", "correlation"]
# The 14 ATT&CK Enterprise tactics, as Sigma writes them in attack.<tactic> tags.
Tactic = Literal[
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
]
TechniqueId = Annotated[str, StringConstraints(pattern=r"^T\d{4}(\.\d{3})?$")]
# do_not_alert_when has to be a judgment call, not a placeholder like "never".
DO_NOT_ALERT_WHEN_MIN = 41


class DetectionHealth(BaseModel):
    """When the rule was added, when a human last looked at it, and who owns it."""

    added: date
    last_reviewed: date
    owner: str

    @field_validator("last_reviewed")
    @classmethod
    def _reviewed_after_added(cls, v: date, info: Any) -> date:
        added = info.data.get("added")
        if added is not None and v < added:
            raise ValueError("last_reviewed precedes added")
        return v


class RuleMeta(BaseModel):
    """Metadata contract enforced by the loader for every rule file.

    This model is the contract: every field-level rule lives here, so the
    loader, `kodon validate`, the tests and a downstream consumer all enforce
    the same thing. Checks that span the whole file (the derived id, one rule
    per file, the correlation's shape) stay in the loader.
    """

    rule_id: str = Field(description="File stem; stable, human-readable identifier")
    sigma_id: str = Field(description="Sigma id: uuid5 of the rule_id, 32 hex chars")
    title: str
    status: Status
    level: Level
    kind: RuleKind
    logsource: dict[str, str]
    techniques: list[TechniqueId] = Field(
        min_length=1, description="ATT&CK technique ids, e.g. T1127.001"
    )
    tactics: list[Tactic] = Field(
        min_length=1, description="ATT&CK tactic slugs, e.g. defense-evasion"
    )
    data_sources: list[str] = Field(min_length=1)
    false_positives: list[str] = Field(min_length=1)
    do_not_alert_when: str = Field(
        min_length=DO_NOT_ALERT_WHEN_MIN,
        description="The judgment call: when this rule should stay a hunt, not an alert",
    )
    detection_health: DetectionHealth
    references: list[str] = Field(
        min_length=1, description="Public references; adapted patterns carry attribution"
    )
    path: str

    @field_validator("logsource")
    @classmethod
    def _logsource_has_product(cls, v: dict[str, str]) -> dict[str, str]:
        if not v.get("product"):
            raise ValueError("logsource needs a product")
        return v


class DetectionHit(BaseModel):
    """One row that a compiled rule matched. For an event rule this is the
    event; for a correlation rule it is one aggregated group (bucket,
    group-by values, count)."""

    rule_id: str
    sigma_id: str
    title: str
    level: Level
    kind: RuleKind
    techniques: list[str]
    tactics: list[str]
    matched: dict[str, Any]


class TechniqueRef(BaseModel):
    technique: str
    name: str
    tactics: list[str]


class CoverageReport(BaseModel):
    """ATT&CK coverage of the rule set against a declared scope.

    Gaps are computed against the scope, not against all of ATT&CK: a matrix
    that is red everywhere says nothing about what the rule set was meant to
    cover.
    """

    scope: list[TechniqueRef]
    by_technique: dict[str, list[str]] = Field(description="technique id -> rule ids")
    by_tactic: dict[str, list[str]] = Field(description="tactic -> rule ids")
    out_of_scope: dict[str, list[str]] = Field(
        description="techniques tagged by a rule but absent from the scope"
    )
    tactic_mismatch: dict[str, list[str]] = Field(
        default_factory=dict,
        description="rule id -> tactics it tags that none of its in-scope techniques have",
    )

    @property
    def gaps(self) -> list[TechniqueRef]:
        return [t for t in self.scope if not self.by_technique.get(t.technique)]

    @property
    def covered(self) -> list[TechniqueRef]:
        return [t for t in self.scope if self.by_technique.get(t.technique)]
