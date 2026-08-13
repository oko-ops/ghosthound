"""Old Operating System Analyzer."""

from typing import List

from ghosthound.analyzers.base import BaseAnalyzer, AnalysisContext
from ghosthound.analyzers.constants import EOL_OS_PATTERNS
from ghosthound.models import Finding


class OldOperatingSystemAnalyzer(BaseAnalyzer):
    category = "computers"

    @property
    def name(self) -> str:
        return "Old Operating System"

    @property
    def description(self) -> str:
        return "Detect systems running unsupported or end-of-life Windows versions."

    def run(self, context: AnalysisContext) -> List[Finding]:
        findings = []
        for computer in context.computers:
            os_name = (computer.operating_system or "").lower()
            if not os_name:
                continue
            if not any(pattern in os_name for pattern in EOL_OS_PATTERNS):
                continue
            findings.append(
                self.create_finding(
                    title="Unsupported Operating System",
                    severity="MEDIUM",
                    description=(
                        f"Computer {computer.name} runs an outdated OS: "
                        f"{computer.operating_system}."
                    ),
                    impact=(
                        "Missing security patches and vendor support increase "
                        "exploitation risk."
                    ),
                    remediation=(
                        "Upgrade or decommission end-of-life systems and apply "
                        "current security baselines."
                    ),
                    affected_objects=[computer.name],
                )
            )
        return findings
