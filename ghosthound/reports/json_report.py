"""JSON report renderer."""

import json
from datetime import datetime, timezone
from typing import Any, Dict

from ghosthound.reports.models import GhostHoundReport


def _finding_to_dict(finding) -> Dict[str, Any]:
    data = {
        "title": finding.title,
        "severity": finding.severity,
        "category": finding.category,
        "description": finding.description,
        "impact": finding.impact,
        "remediation": finding.remediation,
        "count": len(finding.affected_objects) or finding.count,
        "risk_score": finding.risk_score,
        "affected_objects": finding.affected_objects,
        "references": finding.references,
        "mitre": [{"technique": m.technique, "url": m.url} for m in finding.mitre],
        "source": finding.source,
        "details": finding.details,
    }
    if finding.attack_paths:
        data["attack_paths"] = [p.to_dict() for p in finding.attack_paths]
    if finding.exposure:
        data["exposure"] = {
            "total": finding.exposure.total,
            "privileged": finding.exposure.privileged,
            "normal": finding.exposure.normal,
            "standard": finding.exposure.normal,
            "extra": finding.exposure.extra,
        }
        from ghosthound.aggregation.correlation import get_exposure_breakdown
        breakdown = get_exposure_breakdown(finding)
        if breakdown:
            data["exposure"]["breakdown"] = breakdown.get("lines", [])
    return data


def render(report: GhostHoundReport) -> str:
    """Serialize report to JSON string."""
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "domain": {
            "names": report.domain_summary.domains,
            "total_users": report.domain_summary.total_users,
            "total_computers": report.domain_summary.total_computers,
            "total_groups": report.domain_summary.total_groups,
        },
        "risk": {
            "score": report.risk.score,
            "max_score": report.risk.max_score,
            "level": report.risk.level,
            "breakdown": report.risk.breakdown,
            "factors": [
                {"name": f.name, "score": f.score, "detail": f.detail}
                for f in report.risk.factors
            ],
        },
        "findings": [_finding_to_dict(f) for f in report.aggregated_findings],
        "attack_paths": [p.to_dict() for p in report.attack_paths],
        "errors": report.errors,
        "stats": {
            "raw_finding_count": report.raw_report.finding_count,
            "aggregated_group_count": len(report.aggregated_findings),
        },
    }
    if report.insights and report.insights.quick_wins:
        payload["quick_wins"] = [
            {
                "action": w.action,
                "count": w.count,
                "severity": w.severity,
                "category": w.category,
            }
            for w in report.insights.quick_wins
        ]
    if report.insights and report.insights.attack_narrative:
        n = report.insights.attack_narrative
        payload["attack_narrative"] = {
            "title": n.title,
            "steps": n.steps,
            "likelihood": n.likelihood,
            "impact": n.impact,
            "summary": n.summary,
        }
    return json.dumps(payload, indent=2)


def write(report: GhostHoundReport, output_path: str) -> None:
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(render(report))
