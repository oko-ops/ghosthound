"""Kerberoastable Users Analyzer."""

from typing import List

from ghosthound.analyzers.base import BaseAnalyzer, AnalysisContext
from ghosthound.models import Finding


class KerberoastableAnalyzer(BaseAnalyzer):
    category = "users"

    @property
    def name(self) -> str:
        return "Kerberoastable Users"

    @property
    def description(self) -> str:
        return "Detect accounts with Service Principal Names vulnerable to Kerberoasting."

    def run(self, context: AnalysisContext) -> List[Finding]:
        findings = []
        for user in context.users:
            if not user.enabled:
                continue
            if not user.service_principal_names:
                continue
            findings.append(
                self.create_finding(
                    title="Kerberoastable User",
                    severity="HIGH",
                    description=(
                        "Account has SPNs and may be vulnerable to offline password "
                        "cracking through Kerberos service ticket extraction."
                    ),
                    impact=(
                        "Attackers may request TGS tickets and attempt password cracking."
                    ),
                    remediation=(
                        "Use strong passwords, remove unnecessary SPNs, and prefer "
                        "managed service accounts (gMSA/sMSA)."
                    ),
                    affected_objects=[user.name],
                    references=[
                        "https://attack.mitre.org/techniques/T1558/003/",
                    ],
                    details=[f"SPNs: {', '.join(user.service_principal_names[:5])}"],
                )
            )
        return findings
