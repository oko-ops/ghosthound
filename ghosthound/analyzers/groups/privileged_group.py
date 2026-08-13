"""Privileged Group Analyzer."""

from typing import Dict, List, Set

from ghosthound.analyzers.base import BaseAnalyzer, AnalysisContext
from ghosthound.analyzers.constants import PRIVILEGED_GROUPS
from ghosthound.analyzers.utils import resolve_object_id
from ghosthound.models import Finding


class PrivilegedGroupAnalyzer(BaseAnalyzer):
    category = "groups"

    @property
    def name(self) -> str:
        return "Privileged Group Membership"

    @property
    def description(self) -> str:
        return "Detect members of high-privilege AD groups."

    def run(self, context: AnalysisContext) -> List[Finding]:
        findings = []
        id_to_name: Dict[str, str] = {}
        for user in context.users:
            id_to_name[user.object_id] = user.name
        for computer in context.computers:
            id_to_name[computer.object_id] = computer.name
        for group in context.groups:
            id_to_name[group.object_id] = group.name

        reported: Set[tuple] = set()

        for group in context.groups:
            meta = PRIVILEGED_GROUPS.get(group.short_name)
            if not meta:
                continue
            if group.short_name == "DOMAIN ADMINS":
                continue

            for member in group.members:
                member_id = member if isinstance(member, str) else member.get("ObjectIdentifier", "")
                member_name = resolve_object_id(member, id_to_name)
                if not member_name:
                    continue
                key = (member_name, group.short_name)
                if key in reported:
                    continue
                reported.add(key)
                findings.append(
                    self.create_finding(
                        title=f"{meta['label']} Member",
                        severity=meta["severity"],
                        description=(
                            f"{member_name} is a member of the privileged group "
                            f"{meta['label']}."
                        ),
                        impact=(
                            f"Membership in {meta['label']} grants elevated "
                            "domain privileges."
                        ),
                        remediation=(
                            "Apply least privilege, review group membership regularly, "
                            "and enforce tiered administration."
                        ),
                        affected_objects=[member_name],
                        details=[f"Group: {group.name}"],
                    )
                )

        return findings
