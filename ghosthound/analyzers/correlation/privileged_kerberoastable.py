"""Privileged Kerberoastable — Kerberoastable + privileged membership."""

from typing import List, Set

from ghosthound.analyzers.base import BaseAnalyzer, AnalysisContext
from ghosthound.analyzers.correlation.utils import describe_privilege, is_kerberoastable
from ghosthound.analyzers.utils import is_user_privileged
from ghosthound.models import Finding


class PrivilegedKerberoastableAnalyzer(BaseAnalyzer):
    category = "correlation"

    @property
    def name(self) -> str:
        return "Privileged Kerberoastable"

    @property
    def description(self) -> str:
        return "Kerberoastable accounts with privileged group or AdminCount exposure."

    def run(self, context: AnalysisContext) -> List[Finding]:
        findings = []
        for user in context.users:
            if not is_kerberoastable(user):
                continue
            if not is_user_privileged(user, context.groups):
                continue

            priv = describe_privilege(user, context)
            groups_text = ", ".join(priv["groups"]) if priv["groups"] else "AdminCount"
            details = [
                f"Privileged role(s): {groups_text}",
                f"SPNs: {', '.join(user.service_principal_names[:5])}",
            ]
            if priv["admin_to_count"]:
                details.append(f"Local admin on {priv['admin_to_count']} system(s)")

            findings.append(
                self.create_finding(
                    title="Privileged Kerberoastable Account",
                    severity="CRITICAL",
                    description=(
                        f"{user.name} is Kerberoastable and holds privileged access "
                        f"({groups_text}). Offline cracking could yield tier-0 compromise."
                    ),
                    impact=(
                        "Kerberoasting a privileged account enables direct escalation "
                        "to domain-wide administrative control."
                    ),
                    remediation=(
                        "Remove unnecessary SPNs, enforce gMSA, rotate credentials, "
                        "and remove excessive privileged group membership."
                    ),
                    affected_objects=[user.name],
                    details=details,
                    risk_score=95,
                )
            )

        return findings
