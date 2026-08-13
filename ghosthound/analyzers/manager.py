"""
Analyzer registry and execution engine.
"""

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Type

from ghosthound.models import Finding, SEVERITY_ORDER
from ghosthound.analyzers.base import BaseAnalyzer, AnalysisContext
from ghosthound.cli.progress import ProgressReporter


@dataclass
class AnalysisReport:
    """Aggregated output from all analyzers."""

    findings: List[Finding] = field(default_factory=list)
    analyzer_count: int = 0
    errors: List[str] = field(default_factory=list)

    @property
    def finding_count(self) -> int:
        return len(self.findings)

    def by_severity(self) -> Dict[str, List[Finding]]:
        grouped: Dict[str, List[Finding]] = defaultdict(list)
        for finding in self.findings:
            grouped[finding.severity.upper()].append(finding)
        return dict(grouped)

    def by_category(self) -> Dict[str, List[Finding]]:
        grouped: Dict[str, List[Finding]] = defaultdict(list)
        for finding in self.findings:
            grouped[finding.category].append(finding)
        return dict(grouped)


class AnalyzerManager:
    """Loads, executes, and aggregates analyzer results."""

    def __init__(self, analyzers: Optional[List[BaseAnalyzer]] = None):
        self._analyzers: List[BaseAnalyzer] = analyzers or []

    def register(self, analyzer: BaseAnalyzer) -> None:
        self._analyzers.append(analyzer)

    def register_all(self, analyzers: List[BaseAnalyzer]) -> None:
        for analyzer in analyzers:
            self.register(analyzer)

    @property
    def analyzers(self) -> List[BaseAnalyzer]:
        return list(self._analyzers)

    def run(
        self,
        context: AnalysisContext,
        progress: Optional[ProgressReporter] = None,
    ) -> AnalysisReport:
        report = AnalysisReport(analyzer_count=len(self._analyzers))
        all_findings: List[Finding] = []

        for analyzer in self._analyzers:
            if progress:
                progress.item(analyzer.name)
            try:
                findings = analyzer.run(context)
                all_findings.extend(findings)
            except Exception as exc:
                report.errors.append(f"{analyzer.name}: {exc}")
                if progress:
                    progress.step(f"Warning: {analyzer.name} failed — {exc}")

        report.findings = self.sort_findings(all_findings)
        return report

    @staticmethod
    def sort_findings(findings: List[Finding]) -> List[Finding]:
        return sorted(findings, key=lambda f: f.sort_key())

    @classmethod
    def with_defaults(cls) -> "AnalyzerManager":
        from ghosthound.analyzers.registry import DEFAULT_ANALYZERS

        manager = cls()
        manager.register_all(DEFAULT_ANALYZERS)
        return manager
