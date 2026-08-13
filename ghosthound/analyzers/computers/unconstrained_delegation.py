"""Unconstrained Delegation Analyzer."""

from typing import List

from ghosthound.analyzers.base import BaseAnalyzer, AnalysisContext
from ghosthound.models import Finding


class UnconstrainedDelegationAnalyzer(BaseAnalyzer):
    category = "delegation"

    @property
    def name(self) -> str:
        return "Unconstrained Delegation"

    @property
    def description(self) -> str:
        return "Detect computers and users with unconstrained Kerberos delegation."

    def run(self, context: AnalysisContext) -> List[Finding]:
        findings = []

        for computer in context.computers:
            if not computer.has_unconstrained_delegation:
                continue
            findings.append(
                self.create_finding(
                    title="Unconstrained Delegation Enabled",
                    severity="CRITICAL",
                    description=(
                        f"Computer {computer.name} has unconstrained Kerberos delegation "
                        "enabled and can impersonate any domain user."
                    ),
                    impact=(
                        "Compromise of this system may expose domain credentials "
                        "through delegation abuse (e.g., printer bug / coercion)."
                    ),
                    remediation=(
                        "Disable unconstrained delegation and use constrained or "
                        "resource-based constrained delegation instead."
                    ),
                    affected_objects=[computer.name],
                    references=[
                        "https://attack.mitre.org/techniques/T1550/003/",
                    ],
                )
            )

        for user in context.users:
            if not user.has_unconstrained_delegation:
                continue
            findings.append(
                self.create_finding(
                    title="Unconstrained Delegation Enabled",
                    severity="CRITICAL",
                    description=(
                        f"User account {user.name} has unconstrained Kerberos "
                        "delegation enabled."
                    ),
                    impact=(
                        "Compromise of this account enables impersonation of any "
                        "domain user when delegation is abused."
                    ),
                    remediation="Disable unconstrained delegation on user accounts.",
                    affected_objects=[user.name],
                    references=[
                        "https://attack.mitre.org/techniques/T1550/003/",
                    ],
                )
            )

        return findings
