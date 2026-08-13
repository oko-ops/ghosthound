"""Privileged Account Sprawl — multi-role privilege accumulation."""

from typing import List

from ghosthound.analyzers.base import BaseAnalyzer, AnalysisContext
from ghosthound.analyzers.correlation.utils import describe_privilege
from ghosthound.models import Finding


class PrivilegedSprawlAnalyzer(BaseAnalyzer):
    category = "correlation"

    @property
    def name(self) -> str:
        return "Privileged Account Sprawl"

    @property
    def description(self) -> str:
        return "Detect accounts accumulating multiple privileged roles and local admin rights."

    def run(self, context: AnalysisContext) -> List[Finding]:
        findings = []

        for user in context.users:
            priv = describe_privilege(user, context)
            group_count = len(priv["groups"])
            admin_count = priv["admin_to_count"]

            if group_count + (1 if admin_count else 0) < 2 and not (
                group_count >= 1 and admin_count >= 2
            ):
                continue
            if group_count == 0 and admin_count < 2:
                continue

            severity = "CRITICAL" if (
                "Domain Admins" in priv["groups"]
                or "Enterprise Admins" in priv["groups"]
                or (group_count >= 2 and admin_count >= 1)
                or admin_count >= 3
            ) else "HIGH"

            detail_lines = []
            if priv["groups"]:
                detail_lines.append(f"Member of: {', '.join(priv['groups'])}")
            if admin_count:
                detail_lines.append(f"AdminTo: {admin_count} system(s)")
                for target in priv["admin_to_targets"][:5]:
                    detail_lines.append(f"  → {target}")
                if admin_count > 5:
                    detail_lines.append(f"  → ... and {admin_count - 5} more")

            role_summary = ", ".join(priv["groups"]) if priv["groups"] else "Privileged (AdminCount)"
            findings.append(
                self.create_finding(
                    title="Privileged Account Sprawl",
                    severity=severity,
                    description=(
                        f"{user.name} accumulates multiple privilege dimensions: "
                        f"{role_summary}"
                        + (f" and local admin on {admin_count} system(s)." if admin_count else ".")
                    ),
                    impact=(
                        "Sprawled privileged accounts dramatically increase blast radius "
                        "and simplify lateral movement to domain compromise."
                    ),
                    remediation=(
                        "Apply tiered administration, remove overlapping privileged "
                        "group membership, and reduce local admin assignments."
                    ),
                    affected_objects=[user.name],
                    details=detail_lines,
                    risk_score=90 if severity == "CRITICAL" else 70,
                )
            )

        return findings
