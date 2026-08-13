"""Disabled Privileged Accounts Analyzer."""

from typing import List, Set

from ghosthound.analyzers.base import BaseAnalyzer, AnalysisContext
from ghosthound.analyzers.constants import PRIVILEGED_GROUPS
from ghosthound.analyzers.utils import user_in_privileged_group
from ghosthound.models import Finding


class DisabledPrivilegedAnalyzer(BaseAnalyzer):
    category = "users"

    @property
    def name(self) -> str:
        return "Disabled Privileged Accounts"

    @property
    def description(self) -> str:
        return "Find disabled accounts that retain privileged group memberships."

    def run(self, context: AnalysisContext) -> List[Finding]:
        findings = []
        privileged_names: Set[str] = set(PRIVILEGED_GROUPS.keys())

        for user in context.users:
            if user.enabled:
                continue
            privileged_groups = user_in_privileged_group(user, privileged_names)
            if not privileged_groups:
                continue
            findings.append(
                self.create_finding(
                    title="Disabled Privileged Account",
                    severity="MEDIUM",
                    description=(
                        "Disabled account retains membership in privileged groups, "
                        "increasing stale attack surface."
                    ),
                    impact=(
                        "Old privileged accounts may be re-enabled or abused if "
                        "group memberships are not cleaned up."
                    ),
                    remediation=(
                        "Remove privileged group memberships from disabled accounts "
                        "and audit stale privileged objects regularly."
                    ),
                    affected_objects=[user.name],
                    details=[f"Groups: {', '.join(privileged_groups)}"],
                )
            )
        return findings
