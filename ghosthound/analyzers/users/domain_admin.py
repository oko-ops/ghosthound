"""Domain Admin Membership Analyzer."""

from typing import List

from ghosthound.analyzers.base import BaseAnalyzer, AnalysisContext
from ghosthound.analyzers.utils import is_domain_admin_member_obj
from ghosthound.models import Finding


class DomainAdminMembershipAnalyzer(BaseAnalyzer):
    category = "users"

    @property
    def name(self) -> str:
        return "Domain Admin Membership"

    @property
    def description(self) -> str:
        return "Find users, groups, and computers that are members of Domain Admins."

    def run(self, context: AnalysisContext) -> List[Finding]:
        findings = []
        seen = set()

        for user in context.users:
            if not is_domain_admin_member_obj(user, context.groups):
                continue
            if user.name in seen:
                continue
            seen.add(user.name)
            findings.append(self._make_finding(user.name))

        for computer in context.computers:
            if not is_domain_admin_member_obj(computer, context.groups):
                continue
            if computer.name in seen:
                continue
            seen.add(computer.name)
            findings.append(self._make_finding(computer.name))

        for group in context.groups:
            if group.short_name == "DOMAIN ADMINS":
                continue
            if not is_domain_admin_member_obj(group, context.groups):
                continue
            if group.name in seen:
                continue
            seen.add(group.name)
            findings.append(self._make_finding(group.name))

        return findings

    def _make_finding(self, object_name: str) -> Finding:
        return self.create_finding(
            title="Domain Admin Member",
            severity="CRITICAL",
            description=(
                "Object is a member of the Domain Admins group and holds full "
                "domain administrative privileges."
            ),
            impact="Object has full domain privileges.",
            remediation=(
                "Reduce privileged memberships, enforce tiered administration, "
                "and monitor privileged account usage."
            ),
            affected_objects=[object_name],
            references=[
                "https://attack.mitre.org/tactics/TA0004/",
            ],
        )
