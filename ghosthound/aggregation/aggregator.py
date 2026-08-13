"""Finding aggregation engine."""

from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, TYPE_CHECKING

from ghosthound.mitre.mappings import lookup_mitre, plural_title
from ghosthound.models import Finding, AttackPath, MitreReference, SEVERITY_ORDER

if TYPE_CHECKING:
    from ghosthound.aggregation.correlation import ExposureBreakdown


@dataclass
class AggregatedFinding:
    """A finding merged across multiple affected objects."""

    title: str
    severity: str
    category: str
    description: str
    impact: str
    remediation: str
    affected_objects: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)
    mitre: List[MitreReference] = field(default_factory=list)
    source: str = ""
    details: List[str] = field(default_factory=list)
    risk_score: int = 0
    count: int = 0
    attack_paths: List[AttackPath] = field(default_factory=list)
    exposure: Optional["ExposureBreakdown"] = None

    def sort_key(self) -> tuple:
        return (
            SEVERITY_ORDER.get(self.severity.upper(), 99),
            self.category,
            self.title,
        )


class FindingAggregator:
    """Groups raw findings by title, severity, and category."""

    def aggregate(self, findings: List[Finding]) -> List[AggregatedFinding]:
        groups: Dict[tuple, AggregatedFinding] = OrderedDict()

        for finding in findings:
            key = (
                finding.title,
                finding.severity.upper(),
                finding.category,
            )
            if key not in groups:
                mitre = finding.mitre or lookup_mitre(finding.title)
                groups[key] = AggregatedFinding(
                    title=finding.title,
                    severity=finding.severity.upper(),
                    category=finding.category,
                    description=finding.description,
                    impact=finding.impact,
                    remediation=finding.remediation,
                    references=list(finding.references),
                    mitre=list(mitre),
                    source=finding.source,
                    details=[],
                    risk_score=0,
                    count=0,
                    attack_paths=[],
                )

            agg = groups[key]
            agg.count += 1
            agg.risk_score += finding.risk_score

            for obj in finding.affected_objects:
                if obj and obj not in agg.affected_objects:
                    agg.affected_objects.append(obj)

            for detail in finding.details:
                if detail and detail not in agg.details:
                    agg.details.append(detail)

            for ref in finding.references:
                if ref and ref not in agg.references:
                    agg.references.append(ref)

            for m in finding.mitre:
                if m not in agg.mitre:
                    agg.mitre.append(m)

            if finding.attack_path:
                chain = finding.attack_path.format_chain()
                existing = {p.format_chain() for p in agg.attack_paths}
                if chain not in existing:
                    agg.attack_paths.append(finding.attack_path)

        result = []
        for agg in groups.values():
            agg.title = plural_title(agg.title, len(agg.affected_objects) or agg.count)
            agg.affected_objects.sort()
            result.append(agg)

        result.sort(key=lambda f: f.sort_key())
        return result
