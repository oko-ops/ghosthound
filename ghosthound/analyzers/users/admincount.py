"""AdminCount User Analyzer."""

from typing import List

from ghosthound.analyzers.base import BaseAnalyzer, AnalysisContext
from ghosthound.models import Finding


class AdminCountAnalyzer(BaseAnalyzer):
    category = "users"

    @property
    def name(self) -> str:
        return "Privileged Account (AdminCount)"

    @property
    def description(self) -> str:
        return "Detect protected privileged accounts via AdminCount."

    def run(self, context: AnalysisContext) -> List[Finding]:
        findings = []
        for user in context.users:
            if user.admin_count <= 0:
                continue
            findings.append(
                self.create_finding(
                    title="Privileged Account Detected",
                    severity="HIGH",
                    description=(
                        "Account has AdminCount set, indicating membership in a "
                        "protected privileged group."
                    ),
                    impact=(
                        "Account has elevated privileges and should be closely monitored."
                    ),
                    remediation=(
                        "Apply tiered administration, enforce MFA, and restrict "
                        "interactive logon for privileged accounts."
                    ),
                    affected_objects=[user.name],
                )
            )
        return findings
