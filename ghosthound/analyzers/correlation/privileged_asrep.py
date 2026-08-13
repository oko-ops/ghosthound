"""Privileged AS-REP — AS-REP roastable + privileged membership."""

from typing import List

from ghosthound.analyzers.base import BaseAnalyzer, AnalysisContext
from ghosthound.analyzers.correlation.utils import describe_privilege, is_asrep_roastable
from ghosthound.analyzers.utils import is_user_privileged
from ghosthound.models import Finding


class PrivilegedASREPAnalyzer(BaseAnalyzer):
    category = "correlation"

    @property
    def name(self) -> str:
        return "Privileged AS-REP Exposure"

    @property
    def description(self) -> str:
        return "AS-REP roastable accounts with privileged group or AdminCount exposure."

    def run(self, context: AnalysisContext) -> List[Finding]:
        findings = []

        for user in context.users:
            if not is_asrep_roastable(user):
                continue
            if not is_user_privileged(user, context.groups):
                continue

            priv = describe_privilege(user, context)
            groups_text = ", ".join(priv["groups"]) if priv["groups"] else "AdminCount"
            details = [f"Privileged role(s): {groups_text}"]
            if user.admin_count:
                details.append("AdminCount=1")
            if priv["admin_to_count"]:
                details.append(f"Local admin on {priv['admin_to_count']} system(s)")

            findings.append(
                self.create_finding(
                    title="Privileged AS-REP Exposure",
                    severity="CRITICAL",
                    description=(
                        f"{user.name} is AS-REP roastable and privileged ({groups_text}). "
                        "Pre-auth disabled on a tier-0-capable account."
                    ),
                    impact=(
                        "Unauthenticated AS-REP harvesting plus offline cracking can "
                        "compromise privileged domain accounts without initial access."
                    ),
                    remediation=(
                        "Enable Kerberos pre-authentication, enforce strong passwords, "
                        "and remove privileged access where not required."
                    ),
                    affected_objects=[user.name],
                    details=details,
                    risk_score=95,
                )
            )

        return findings
