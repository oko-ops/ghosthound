"""Password Not Required Analyzer."""

from typing import List

from ghosthound.analyzers.base import BaseAnalyzer, AnalysisContext
from ghosthound.models import Finding


class PasswordNotRequiredAnalyzer(BaseAnalyzer):
    category = "users"

    @property
    def name(self) -> str:
        return "Password Not Required"

    @property
    def description(self) -> str:
        return "Detect accounts that do not require a password."

    def run(self, context: AnalysisContext) -> List[Finding]:
        findings = []
        for user in context.users:
            if not user.password_not_required:
                continue
            findings.append(
                self.create_finding(
                    title="Password Not Required",
                    severity="HIGH",
                    description=(
                        "Account has the PASSWD_NOTREQD flag set and may authenticate "
                        "without a password."
                    ),
                    impact="Weak authentication protection enables trivial account abuse.",
                    remediation=(
                        "Require passwords for all accounts and remove the "
                        "password-not-required flag."
                    ),
                    affected_objects=[user.name],
                )
            )
        return findings
