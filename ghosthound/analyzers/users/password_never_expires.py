"""Password Never Expires Analyzer."""

from typing import List

from ghosthound.analyzers.base import BaseAnalyzer, AnalysisContext
from ghosthound.models import Finding


class PasswordNeverExpiresAnalyzer(BaseAnalyzer):
    category = "users"

    @property
    def name(self) -> str:
        return "Password Never Expires"

    @property
    def description(self) -> str:
        return "Detect accounts with non-expiring passwords."

    def run(self, context: AnalysisContext) -> List[Finding]:
        findings = []
        for user in context.users:
            if not user.password_never_expires:
                continue
            severity = "HIGH" if user.is_privileged or user.has_spn else "MEDIUM"
            findings.append(
                self.create_finding(
                    title="Password Never Expires",
                    severity=severity,
                    description=(
                        "Account has the password-never-expires flag set, allowing "
                        "credentials to remain valid indefinitely."
                    ),
                    impact="Long-lived credentials increase compromise risk and dwell time.",
                    remediation=(
                        "Enforce password rotation policies or migrate to managed "
                        "service accounts where appropriate."
                    ),
                    affected_objects=[user.name],
                )
            )
        return findings
