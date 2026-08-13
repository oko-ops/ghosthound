"""Actionable quick-win recommendations from analysis results."""

from dataclasses import dataclass
from typing import List, Optional, Set

from ghosthound.analyzers.constants import PRIVILEGED_GROUPS
from ghosthound.aggregation.correlation import get_exposure_breakdown
from ghosthound.aggregation.aggregator import AggregatedFinding
from ghosthound.mitre.mappings import PLURAL_TITLES
from ghosthound.models import SEVERITY_ORDER
from ghosthound.reports.models import GhostHoundReport


@dataclass
class QuickWin:
    """A prioritized, actionable remediation item."""

    action: str
    count: int
    severity: str
    category: str
    priority: int = 50
    key: str = ""


def build_quick_wins(report: GhostHoundReport, limit: int = 5) -> List[QuickWin]:
    """Derive top actionable quick wins from aggregated findings."""
    candidates: List[QuickWin] = []

    for agg in report.aggregated_findings:
        base = _singular(agg.title)
        total = len(agg.affected_objects) or agg.count
        if total <= 0:
            continue

        breakdown = get_exposure_breakdown(agg)
        privileged = breakdown["privileged"] if breakdown and breakdown["kind"] == "credential" else 0

        if base == "Privileged Kerberoastable Account":
            candidates.append(QuickWin(
                action=f"Harden {total} privileged Kerberoastable account(s)",
                count=total,
                severity="CRITICAL",
                category="kerberos",
                priority=8,
                key="privileged_kerberoast",
            ))

        if base == "Privileged AS-REP Exposure":
            candidates.append(QuickWin(
                action=f"Remove AS-REP pre-auth exemption from {total} privileged user(s)",
                count=total,
                severity="CRITICAL",
                category="kerberos",
                priority=9,
                key="privileged_asrep",
            ))

        if base == "Potential Domain Compromise":
            candidates.append(QuickWin(
                action=f"Break {total} ACL escalation path(s) leading to domain compromise",
                count=total,
                severity="CRITICAL",
                category="acl",
                priority=6,
                key="acl_domain_compromise",
            ))

        if base == "ForceChangePassword Escalation Path":
            candidates.append(QuickWin(
                action=f"Remove ForceChangePassword rights on {total} escalation path(s)",
                count=total,
                severity=agg.severity,
                category="acl",
                priority=7,
                key="force_change_password",
            ))

        if base == "AddMember Escalation Path":
            candidates.append(QuickWin(
                action=f"Remove AddMember rights on {total} privileged group path(s)",
                count=total,
                severity=agg.severity,
                category="acl",
                priority=8,
                key="add_member",
            ))

        if base == "GenericAll Escalation Path":
            candidates.append(QuickWin(
                action=f"Remove GenericAll rights on {total} object control path(s)",
                count=total,
                severity=agg.severity,
                category="acl",
                priority=10,
                key="generic_all",
            ))

        if base == "GenericWrite Escalation Path":
            candidates.append(QuickWin(
                action=f"Remove GenericWrite rights on {total} SPN injection path(s)",
                count=total,
                severity=agg.severity,
                category="acl",
                priority=11,
                key="generic_write",
            ))

        if base == "Tier-0 Exposure":
            candidates.append(QuickWin(
                action=f"Break {total} tier-0 exposure path(s) to domain controllers",
                count=total,
                severity="CRITICAL",
                category="tier0",
                priority=11,
                key="tier0_exposure",
            ))

        if base == "Privileged Account Sprawl":
            candidates.append(QuickWin(
                action=f"Reduce privilege sprawl on {total} over-privileged account(s)",
                count=total,
                severity=agg.severity,
                category="privileged",
                priority=18,
                key="privilege_sprawl",
            ))

        if base == "AS-REP Roastable Account" and privileged > 0:
            candidates.append(QuickWin(
                action=f"Remove AS-REP pre-auth exemption from {privileged} privileged user(s)",
                count=privileged,
                severity="CRITICAL",
                category="kerberos",
                priority=13,
                key="asrep_privileged",
            ))

        if base == "Kerberoastable User" and privileged > 0:
            candidates.append(QuickWin(
                action=f"Remove SPNs or harden {privileged} privileged Kerberoastable account(s)",
                count=privileged,
                severity="CRITICAL",
                category="kerberos",
                priority=14,
                key="kerberoast_privileged",
            ))

        if base == "Unconstrained Delegation Enabled":
            candidates.append(QuickWin(
                action=f"Disable unconstrained delegation on {total} host(s)",
                count=total,
                severity=agg.severity,
                category="delegation",
                priority=12,
                key="unconstrained_delegation",
            ))

        if base == "Domain Admin Member":
            candidates.append(QuickWin(
                action=f"Review {total} Domain Admin account(s)",
                count=total,
                severity="CRITICAL",
                category="privileged",
                priority=20,
                key="domain_admins",
            ))

        if base == "Enterprise Admins Member":
            candidates.append(QuickWin(
                action=f"Review Enterprise Admin membership ({total} member(s))",
                count=total,
                severity="CRITICAL",
                category="privileged",
                priority=24,
                key="enterprise_admins",
            ))

        if base == "Schema Admins Member":
            candidates.append(QuickWin(
                action=f"Review Schema Admin membership ({total} member(s))",
                count=total,
                severity="CRITICAL",
                category="privileged",
                priority=25,
                key="schema_admins",
            ))

        if base == "Local Admin Access":
            user_count = _count_local_admin_users(agg)
            if user_count > 0:
                candidates.append(QuickWin(
                    action=f"Remove Local Admin rights from {user_count} user(s)",
                    count=user_count,
                    severity="HIGH",
                    category="lateral",
                    priority=23,
                    key="local_admin",
                ))

        if base == "Password Never Expires":
            if privileged > 0:
                candidates.append(QuickWin(
                    action=f"Disable Password Never Expires on {privileged} privileged account(s)",
                    count=privileged,
                    severity=agg.severity,
                    category="credentials",
                    priority=35,
                    key="password_never_expires_privileged",
                ))
            elif total > 0:
                candidates.append(QuickWin(
                    action=f"Disable Password Never Expires on {total} account(s)",
                    count=total,
                    severity=agg.severity,
                    category="credentials",
                    priority=40,
                    key="password_never_expires",
                ))

        if base == "Password Not Required":
            target = privileged if privileged > 0 else total
            candidates.append(QuickWin(
                action=f"Enforce password requirement on {target} account(s)",
                count=target,
                severity=agg.severity,
                category="credentials",
                priority=36 if privileged else 45,
                key="password_not_required",
            ))

        if base == "Disabled Privileged Account":
            candidates.append(QuickWin(
                action=f"Remove or audit {total} disabled privileged account(s)",
                count=total,
                severity=agg.severity,
                category="privileged",
                priority=42,
                key="disabled_privileged",
            ))

        if base == "Excessive Privilege Exposure":
            candidates.append(QuickWin(
                action=f"Reduce excessive privilege on {total} principal(s)",
                count=total,
                severity=agg.severity,
                category="privileged",
                priority=38,
                key="excessive_privilege",
            ))

    candidates.sort(
        key=lambda w: (
            w.priority,
            SEVERITY_ORDER.get(w.severity.upper(), 99),
            -w.count,
        )
    )
    return _dedupe_actions(candidates)[:limit]


def _count_local_admin_users(agg: AggregatedFinding) -> int:
    """Count distinct user principals with local admin (exclude groups)."""
    principals: Set[str] = set()
    for obj in agg.affected_objects:
        source = obj.split(" -> ")[0].strip() if " -> " in obj else obj.strip()
        if not source or _is_group_principal(source):
            continue
        principals.add(source)
    return len(principals)


def _is_group_principal(name: str) -> bool:
    short = name.upper().split("@")[0].split(".")[0]
    return short in PRIVILEGED_GROUPS or " ADMINS" in short or " OPERATORS" in short


def _dedupe_actions(wins: List[QuickWin]) -> List[QuickWin]:
    seen: Set[str] = set()
    unique: List[QuickWin] = []
    for win in wins:
        dedupe_key = win.key or win.category
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)
        unique.append(win)
    return unique


def _singular(title: str) -> str:
    for singular, plural in PLURAL_TITLES.items():
        if title == plural:
            return singular
    return title
