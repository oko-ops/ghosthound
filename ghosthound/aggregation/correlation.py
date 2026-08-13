"""Finding correlation — privileged vs normal exposure breakdown."""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from ghosthound.analyzers.base import AnalysisContext
from ghosthound.analyzers.utils import is_user_privileged
from ghosthound.aggregation.aggregator import AggregatedFinding
from ghosthound.mitre.mappings import PLURAL_TITLES
from ghosthound.models import Finding, SEVERITY_ORDER


@dataclass
class ExposureBreakdown:
    """Correlated exposure stats for an aggregated finding."""

    total: int = 0
    privileged: int = 0
    normal: int = 0
    extra: Dict[str, int] = field(default_factory=dict)

    @property
    def has_detail(self) -> bool:
        return (
            self.privileged > 0
            or self.normal > 0
            or bool(self.extra)
        )


USER_CORRELATABLE = {
    "AS-REP Roastable Account",
    "Kerberoastable User",
    "Password Never Expires",
    "Password Not Required",
    "Privileged Account Detected",
    "Disabled Privileged Account",
}

# Labels for false-positive-aware breakdown in reports.
EXPOSURE_LABELS: Dict[str, Dict[str, str]] = {
    "Kerberoastable User": {
        "total": "Kerberoastable",
        "privileged": "Privileged Kerberoastable",
        "standard": "Standard Accounts",
    },
    "AS-REP Roastable Account": {
        "total": "AS-REP Roastable",
        "privileged": "Privileged AS-REP Roastable",
        "standard": "Standard Accounts",
    },
    "Password Never Expires": {
        "total": "Password Never Expires",
        "privileged": "Privileged (Never Expires)",
        "standard": "Standard Accounts",
    },
    "Password Not Required": {
        "total": "Password Not Required",
        "privileged": "Privileged (No Password Required)",
        "standard": "Standard Accounts",
    },
    "Privileged Account Detected": {
        "total": "Privileged (AdminCount)",
        "privileged": "Confirmed Privileged",
        "standard": "Standard Accounts",
    },
    "Disabled Privileged Account": {
        "total": "Disabled Privileged",
        "privileged": "Disabled Privileged",
        "standard": "Other Disabled",
    },
}


class FindingCorrelator:
    """Enriches aggregated findings with cross-analyzer correlation."""

    def __init__(self, context: AnalysisContext):
        self.context = context
        self._user_map = {u.name: u for u in context.users}

    def enrich(
        self,
        aggregated: List[AggregatedFinding],
        raw_findings: Optional[List[Finding]] = None,
    ) -> List[AggregatedFinding]:
        for agg in aggregated:
            base_title = self._singular_title(agg.title)
            if base_title in USER_CORRELATABLE:
                agg.exposure = self._user_exposure(agg.affected_objects)
            elif base_title in ("Privileged Kerberoastable Account", "Privileged AS-REP Exposure"):
                agg.exposure = ExposureBreakdown(
                    total=len(agg.affected_objects) or agg.count,
                    privileged=len(agg.affected_objects) or agg.count,
                    normal=0,
                )
            elif base_title == "Attack Path":
                agg.exposure = self._attack_path_exposure(agg, raw_findings or [])
            elif base_title == "Tier-0 Exposure":
                agg.exposure = self._attack_path_exposure(agg, raw_findings or [])
        return aggregated

    def top_findings(self, aggregated: List[AggregatedFinding], limit: int = 12) -> List[AggregatedFinding]:
        """Return findings sorted by real-world impact."""
        return sorted(
            aggregated,
            key=lambda f: (
                SEVERITY_ORDER.get(f.severity.upper(), 99),
                -(f.exposure.privileged if f.exposure else 0),
                -(len(f.affected_objects) or f.count),
                f.title,
            ),
        )[:limit]

    def _user_exposure(self, affected_objects: List[str]) -> ExposureBreakdown:
        privileged = 0
        normal = 0
        for name in affected_objects:
            user = self._user_map.get(name)
            if user and is_user_privileged(user, self.context.groups):
                privileged += 1
            else:
                normal += 1
        return ExposureBreakdown(
            total=len(affected_objects),
            privileged=privileged,
            normal=normal,
        )

    def _attack_path_exposure(
        self,
        agg: AggregatedFinding,
        raw_findings: List[Finding],
    ) -> ExposureBreakdown:
        base_title = self._singular_title(agg.title)
        critical = high = medium = low = 0

        paths = list(agg.attack_paths)
        if not paths:
            for f in raw_findings:
                if f.title == base_title and f.attack_path:
                    paths.append(f.attack_path)

        for path in paths:
            sev = path.severity.upper()
            if sev == "CRITICAL":
                critical += 1
            elif sev == "HIGH":
                high += 1
            elif sev == "MEDIUM":
                medium += 1
            else:
                low += 1

        return ExposureBreakdown(
            total=len(paths) or len(agg.affected_objects) or agg.count,
            privileged=critical,
            normal=medium + low + high,
            extra={
                "critical": critical,
                "high": high,
                "medium": medium,
            },
        )

    @staticmethod
    def _singular_title(title: str) -> str:
        for singular, plural in PLURAL_TITLES.items():
            if title == plural:
                return singular
        return title


def get_exposure_breakdown(agg: AggregatedFinding) -> Optional[dict]:
    """Structured privileged vs standard breakdown for credential-style findings."""
    exp = agg.exposure
    if not exp:
        return None

    base = FindingCorrelator._singular_title(agg.title)
    total = exp.total or len(agg.affected_objects) or agg.count

    if base == "Attack Path":
        return {
            "kind": "attack_path",
            "total": total,
            "lines": [
                {"count": exp.extra.get("critical", 0), "label": "Critical paths", "tier": "critical"},
                {"count": exp.extra.get("high", 0), "label": "High paths", "tier": "high"},
                {"count": exp.extra.get("medium", 0), "label": "Medium paths", "tier": "medium"},
            ],
        }

    labels = EXPOSURE_LABELS.get(base)
    if not labels or total <= 0:
        return None

    return {
        "kind": "credential",
        "total": total,
        "privileged": exp.privileged,
        "standard": exp.normal,
        "labels": labels,
        "lines": [
            {"count": exp.privileged, "label": labels["privileged"], "tier": "privileged"},
            {"count": exp.normal, "label": labels["standard"], "tier": "standard"},
        ],
    }


def format_exposure_summary(agg: AggregatedFinding) -> str:
    """Human-readable exposure breakdown for reports."""
    breakdown = get_exposure_breakdown(agg)
    if not breakdown:
        return ""

    if breakdown["kind"] == "attack_path":
        parts = [
            f"{line['count']} {line['label'].lower()}"
            for line in breakdown["lines"]
            if line["count"] > 0
        ]
        return "Severity mix: " + ", ".join(parts) if parts else ""

    labels = breakdown["labels"]
    lines = [f"{breakdown['total']} {labels['total']}"]
    if breakdown["privileged"] > 0:
        lines.append(f"{breakdown['privileged']} {labels['privileged']}")
    if breakdown["standard"] > 0:
        lines.append(f"{breakdown['standard']} {labels['standard']}")
    return " · ".join(lines) if len(lines) == 1 else "\n".join(lines)


def format_exposure_lines(agg: AggregatedFinding) -> List[str]:
    """Multi-line exposure text for console/PDF."""
    breakdown = get_exposure_breakdown(agg)
    if not breakdown:
        return []

    if breakdown["kind"] == "attack_path":
        return [
            f"{line['count']} {line['label']}"
            for line in breakdown["lines"]
            if line["count"] > 0
        ]

    labels = breakdown["labels"]
    result = [f"{breakdown['total']} {labels['total']}"]
    for line in breakdown["lines"]:
        if line["count"] > 0:
            result.append(f"{line['count']} {line['label']}")
    return result
