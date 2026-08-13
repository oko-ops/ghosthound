"""
Security finding model for GhostHound analyzer output.
"""

from dataclasses import dataclass, field
from typing import List, Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from ghosthound.models.core import AttackPath


SEVERITY_ORDER = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}


@dataclass
class MitreReference:
    """MITRE ATT&CK technique reference."""

    technique: str
    url: str


@dataclass
class Finding:
    """Represents a security finding from an analyzer."""

    title: str
    severity: str
    category: str
    description: str
    impact: str
    remediation: str
    affected_objects: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)
    mitre: List[MitreReference] = field(default_factory=list)
    source: str = ""
    details: List[str] = field(default_factory=list)
    risk_score: int = 0
    attack_path: Optional["AttackPath"] = None

    def sort_key(self) -> tuple:
        return (
            SEVERITY_ORDER.get(self.severity.upper(), 99),
            self.category,
            self.title,
        )

    @property
    def mitre_dicts(self) -> List[dict]:
        return [{"technique": m.technique, "url": m.url} for m in self.mitre]
