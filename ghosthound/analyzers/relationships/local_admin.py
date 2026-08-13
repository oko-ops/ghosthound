"""Local Admin Relationship Analyzer."""

from typing import List, Set

from ghosthound.analyzers.base import BaseAnalyzer, AnalysisContext
from ghosthound.models import Finding, RelationshipType


class LocalAdminAnalyzer(BaseAnalyzer):
    category = "relationships"

    @property
    def name(self) -> str:
        return "Local Admin Relationships"

    @property
    def description(self) -> str:
        return "Detect User -> AdminTo -> Computer lateral movement paths."

    def run(self, context: AnalysisContext) -> List[Finding]:
        findings = []
        seen: Set[tuple] = set()

        for rel in context.relationships:
            if rel.relationship_type != RelationshipType.ADMIN_TO:
                continue
            key = (rel.source_name, rel.target_name)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                self.create_finding(
                    title="Local Admin Access",
                    severity="HIGH",
                    description=(
                        f"{rel.source_name} has local administrator rights on "
                        f"{rel.target_name}."
                    ),
                    impact=(
                        "Possible lateral movement path — local admin access enables "
                        "credential theft and further pivoting."
                    ),
                    remediation=(
                        "Reduce local admin sprawl, implement LAPS, and enforce "
                        "tiered administration."
                    ),
                    affected_objects=[f"{rel.source_name} -> {rel.target_name}"],
                    details=[f"Relationship: {rel.source_name} -[AdminTo]-> {rel.target_name}"],
                )
            )

        return findings
