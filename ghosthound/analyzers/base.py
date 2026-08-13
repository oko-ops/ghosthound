"""
Base analyzer class, context, and shared utilities.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from ghosthound.models import (
    Finding,
    MitreReference,
    User,
    Computer,
    Group,
    Domain,
    Relationship,
    AttackPath,
)
from ghosthound.mitre import lookup_mitre


@dataclass
class AnalysisContext:
    """Context passed to analyzers containing all normalized objects."""

    domains: Dict[str, Domain]
    users: List[User] = field(default_factory=list)
    computers: List[Computer] = field(default_factory=list)
    groups: List[Group] = field(default_factory=list)
    relationships: List[Relationship] = field(default_factory=list)

    @classmethod
    def from_domains(
        cls,
        domains: Dict[str, Domain],
        relationships: Optional[List[Relationship]] = None,
    ) -> "AnalysisContext":
        users: List[User] = []
        computers: List[Computer] = []
        groups: List[Group] = []

        for domain in domains.values():
            users.extend(domain.users)
            computers.extend(domain.computers)
            groups.extend(domain.groups)

        return cls(
            domains=domains,
            users=users,
            computers=computers,
            groups=groups,
            relationships=relationships or [],
        )


class BaseAnalyzer(ABC):
    """Base class for all security analyzers."""

    category: str = "general"

    @property
    @abstractmethod
    def name(self) -> str:
        """Human-readable analyzer name."""

    @property
    def description(self) -> str:
        """Short description of what this analyzer detects."""
        return ""

    def create_finding(
        self,
        title: str,
        severity: str,
        description: str,
        impact: str,
        remediation: str,
        affected_objects: Optional[List[str]] = None,
        references: Optional[List[str]] = None,
        mitre: Optional[List[MitreReference]] = None,
        details: Optional[List[str]] = None,
        attack_path: Optional[AttackPath] = None,
        risk_score: int = 0,
    ) -> Finding:
        mitre_refs = mitre if mitre is not None else lookup_mitre(title)
        refs = references or []
        for m in mitre_refs:
            if m.url not in refs:
                refs.append(m.url)

        return Finding(
            title=title,
            severity=severity.upper(),
            category=self.category,
            description=description,
            impact=impact,
            remediation=remediation,
            affected_objects=affected_objects or [],
            references=refs,
            mitre=list(mitre_refs),
            source=self.name,
            details=details or [],
            attack_path=attack_path,
            risk_score=risk_score or (attack_path.risk_score if attack_path else 0),
        )

    @abstractmethod
    def run(self, context: AnalysisContext) -> List[Finding]:
        """Run the analyzer against normalized AD data."""


# Backward-compatible alias
Analyzer = BaseAnalyzer
