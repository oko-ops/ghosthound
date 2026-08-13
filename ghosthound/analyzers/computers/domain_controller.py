"""Domain Controller Detection Analyzer."""

from typing import List

from ghosthound.analyzers.base import BaseAnalyzer, AnalysisContext
from ghosthound.models import Finding


class DomainControllerAnalyzer(BaseAnalyzer):
    category = "domain"

    @property
    def name(self) -> str:
        return "Domain Controller Detection"

    @property
    def description(self) -> str:
        return "Identify domain controller infrastructure for prioritization."

    def run(self, context: AnalysisContext) -> List[Finding]:
        findings = []
        for computer in context.computers:
            if not computer.is_domain_controller:
                continue
            findings.append(
                self.create_finding(
                    title="Domain Controller",
                    severity="INFO",
                    description=(
                        f"{computer.name} is identified as a domain controller — "
                        "critical domain infrastructure."
                    ),
                    impact=(
                        "Domain controllers are high-value targets; compromise leads "
                        "to full domain control."
                    ),
                    remediation=(
                        "Ensure DCs are patched, monitored, and protected with "
                        "tier-0 security controls."
                    ),
                    affected_objects=[computer.name],
                    details=[f"OS: {computer.operating_system}" if computer.operating_system else ""],
                )
            )
        return findings
