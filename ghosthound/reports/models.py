"""Report data models."""

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from ghosthound.aggregation import AggregatedFinding
from ghosthound.analyzers.manager import AnalysisReport
from ghosthound.scoring import RiskAssessment


@dataclass
class DomainSummary:
    """Summary statistics for loaded AD data."""

    domains: List[str] = field(default_factory=list)
    total_users: int = 0
    total_computers: int = 0
    total_groups: int = 0


@dataclass
class GhostHoundReport:
    """Complete analysis output for reporting layers."""

    domain_summary: DomainSummary
    raw_report: AnalysisReport
    aggregated_findings: List[AggregatedFinding] = field(default_factory=list)
    risk: RiskAssessment = field(default_factory=RiskAssessment)
    attack_paths: List = field(default_factory=list)
    relationships: List = field(default_factory=list)
    principal_index: Dict = field(default_factory=dict)
    insights: Optional[object] = None

    @property
    def errors(self) -> List[str]:
        return self.raw_report.errors

    def attack_path_findings(self) -> List[AggregatedFinding]:
        return [
            f for f in self.aggregated_findings
            if f.attack_paths or f.category == "relationships" and "Attack Path" in f.title
        ]
