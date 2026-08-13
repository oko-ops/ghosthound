"""Excessive Privilege Analyzer."""

from typing import Dict, List, Set

from ghosthound.analyzers.base import BaseAnalyzer, AnalysisContext
from ghosthound.analyzers.constants import PRIVILEGED_GROUPS
from ghosthound.analyzers.utils import user_in_privileged_group
from ghosthound.models import Finding, RelationshipType


class ExcessivePrivilegeAnalyzer(BaseAnalyzer):
    category = "relationships"

    @property
    def name(self) -> str:
        return "Excessive Privilege"

    @property
    def description(self) -> str:
        return "Detect principals with multiple privileged relationships."

    def run(self, context: AnalysisContext) -> List[Finding]:
        findings = []
        privileged_names: Set[str] = set(PRIVILEGED_GROUPS.keys())
        admin_targets: Dict[str, Set[str]] = {}

        for rel in context.relationships:
            if rel.relationship_type != RelationshipType.ADMIN_TO:
                continue
            admin_targets.setdefault(rel.source_name, set()).add(rel.target_name)

        for user in context.users:
            privileged_groups = user_in_privileged_group(user, privileged_names)
            admin_count = len(admin_targets.get(user.name, set()))
            total = len(privileged_groups) + admin_count

            if total < 2:
                continue

            details = []
            if privileged_groups:
                details.append(f"Privileged groups: {', '.join(privileged_groups)}")
            if admin_count:
                details.append(f"Local admin on {admin_count} system(s)")

            findings.append(
                self.create_finding(
                    title="Excessive Privilege Exposure",
                    severity="HIGH",
                    description=(
                        f"User {user.name} has multiple privileged relationships "
                        f"({total} total)."
                    ),
                    impact=(
                        "Accounts with broad privilege increase blast radius and "
                        "lateral movement opportunities."
                    ),
                    remediation=(
                        "Reduce privilege accumulation, separate admin roles, and "
                        "apply least-privilege access models."
                    ),
                    affected_objects=[user.name],
                    details=details,
                )
            )

        return findings
