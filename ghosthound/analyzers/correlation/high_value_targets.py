"""High Value Targets — ranked tier-0 infrastructure identification."""

import re
from typing import List, Optional, Tuple

from ghosthound.analyzers.base import AnalysisContext, BaseAnalyzer
from ghosthound.models import Finding


RoleRule = Tuple[str, str, int, re.Pattern]


class HighValueTargetAnalyzer(BaseAnalyzer):
    category = "correlation"

    ROLE_RULES: List[RoleRule] = [
        ("Domain Controller", "CRITICAL", 0, re.compile(r".", re.I)),
        ("Certificate Authority", "CRITICAL", 1, re.compile(r"(CA-|CERT|PKI|ADCS|CA\d)", re.I)),
        ("AAD Connect", "CRITICAL", 2, re.compile(r"(AADCONNECT|AZUREADCONNECT|ADCONNECT)", re.I)),
        ("Exchange Server", "HIGH", 3, re.compile(r"(EXCHANGE|EXCH-|MBX|CAS-|MAIL)", re.I)),
    ]

    @property
    def name(self) -> str:
        return "High Value Targets"

    @property
    def description(self) -> str:
        return "Identify and rank domain controllers, CA, Exchange, and AAD Connect servers."

    def run(self, context: AnalysisContext) -> List[Finding]:
        findings = []

        for computer in context.computers:
            role = self._classify(computer)
            if not role:
                continue

            role_name, severity, tier = role
            admin_count = self._count_inbound_admin(computer.name, context)
            details = [
                f"Role: {role_name}",
                f"Tier: {tier}",
                f"Priority: {severity}",
            ]
            if computer.operating_system:
                details.append(f"OS: {computer.operating_system}")
            if admin_count:
                details.append(f"AdminTo inbound: {admin_count} principal(s)")
            if computer.has_unconstrained_delegation:
                details.append("Unconstrained delegation: enabled")

            findings.append(
                self.create_finding(
                    title="High Value Target",
                    severity=severity,
                    description=(
                        f"{computer.name} is classified as {role_name} — "
                        f"tier-{tier} infrastructure requiring maximum protection."
                    ),
                    impact=(
                        f"Compromise of {role_name} assets enables domain-wide or "
                        "identity-tier attacks."
                    ),
                    remediation=(
                        "Isolate tier-0 systems, enforce strict access controls, "
                        "monitor closely, and patch aggressively."
                    ),
                    affected_objects=[computer.name],
                    details=details,
                    risk_score={"CRITICAL": 85, "HIGH": 70, "MEDIUM": 50}.get(severity, 50),
                )
            )

        findings.sort(key=lambda f: (-f.risk_score, f.affected_objects[0] if f.affected_objects else ""))
        return findings

    def _classify(self, computer) -> Optional[Tuple[str, str, int]]:
        name = computer.name
        host = name.split("@")[0] if "@" in name else name
        host_upper = host.upper()

        if computer.is_domain_controller:
            return ("Domain Controller", "CRITICAL", 0)

        if computer.has_unconstrained_delegation:
            return ("Unconstrained Delegation Host", "CRITICAL", 1)

        for role_name, severity, tier, pattern in self.ROLE_RULES[1:]:
            if pattern.search(host_upper) or pattern.search(computer.operating_system or ""):
                return (role_name, severity, tier)

        if "domain controller" in (computer.operating_system or "").lower():
            return ("Domain Controller", "CRITICAL", 0)

        return None

    @staticmethod
    def _count_inbound_admin(computer_name: str, context: AnalysisContext) -> int:
        from ghosthound.models import RelationshipType
        count = 0
        for rel in context.relationships:
            if rel.relationship_type != RelationshipType.ADMIN_TO:
                continue
            if rel.target_name == computer_name:
                count += 1
        return count
