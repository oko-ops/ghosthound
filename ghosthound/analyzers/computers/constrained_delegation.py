"""Constrained Delegation Analyzer."""

from typing import List

from ghosthound.analyzers.base import BaseAnalyzer, AnalysisContext
from ghosthound.models import Finding


class ConstrainedDelegationAnalyzer(BaseAnalyzer):
    category = "delegation"

    @property
    def name(self) -> str:
        return "Constrained Delegation"

    @property
    def description(self) -> str:
        return "Detect computers with constrained delegation configured."

    def run(self, context: AnalysisContext) -> List[Finding]:
        findings = []
        for computer in context.computers:
            if not computer.constrained_delegation_targets:
                continue
            targets = ", ".join(computer.constrained_delegation_targets[:5])
            extra = ""
            if len(computer.constrained_delegation_targets) > 5:
                extra = f" (+{len(computer.constrained_delegation_targets) - 5} more)"
            findings.append(
                self.create_finding(
                    title="Constrained Delegation Configured",
                    severity="HIGH",
                    description=(
                        f"Computer {computer.name} is configured for constrained "
                        f"delegation to: {targets}{extra}."
                    ),
                    impact=(
                        "Delegation abuse may allow privilege escalation to targeted "
                        "services if the computer account is compromised."
                    ),
                    remediation=(
                        "Review delegation targets, restrict to required SPNs only, "
                        "and protect the computer account."
                    ),
                    affected_objects=[computer.name],
                    details=computer.constrained_delegation_targets,
                )
            )
        return findings
