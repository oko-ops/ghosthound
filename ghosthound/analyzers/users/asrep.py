"""AS-REP Roastable Users Analyzer."""

from typing import List

from ghosthound.analyzers.base import BaseAnalyzer, AnalysisContext
from ghosthound.models import Finding


class ASREPAnalyzer(BaseAnalyzer):
    category = "users"

    @property
    def name(self) -> str:
        return "AS-REP Roastable Users"

    @property
    def description(self) -> str:
        return "Detect users without Kerberos pre-authentication."

    def run(self, context: AnalysisContext) -> List[Finding]:
        findings = []
        for user in context.users:
            if not user.dont_require_preauth:
                continue
            findings.append(
                self.create_finding(
                    title="AS-REP Roastable Account",
                    severity="HIGH",
                    description=(
                        "Account allows Kerberos AS-REP responses without "
                        "pre-authentication."
                    ),
                    impact="Offline password cracking is possible without valid credentials.",
                    remediation="Enable Kerberos pre-authentication for this account.",
                    affected_objects=[user.name],
                    references=[
                        "https://attack.mitre.org/techniques/T1558/004/",
                    ],
                )
            )
        return findings
