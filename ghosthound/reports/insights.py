"""Report insights builder — executive summary, attack surface, privileged profiles."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Set, Optional

from ghosthound import __version__
from ghosthound.analyzers.base import AnalysisContext
from ghosthound.analyzers.constants import PRIVILEGED_GROUPS
from ghosthound.analyzers.utils import is_user_privileged, is_domain_admin_member_obj
from ghosthound.aggregation.aggregator import AggregatedFinding
from ghosthound.mitre.mappings import PLURAL_TITLES
from ghosthound.aggregation.correlation import EXPOSURE_LABELS, get_exposure_breakdown
from ghosthound.models import SEVERITY_ORDER
from ghosthound.reports.models import GhostHoundReport, DomainSummary
from ghosthound.reports.quick_wins import QuickWin, build_quick_wins
from ghosthound.reports.attack_narrative import AttackNarrative, build_attack_narrative

MITRE_TECHNIQUE_NAMES = {
    "T1558.003": "Kerberoasting",
    "T1558.004": "AS-REP Roast",
    "T1558": "Steal or Forge Kerberos Tickets",
    "T1078": "Valid Accounts",
    "T1078.002": "Valid Accounts: Domain Accounts",
    "T1134.001": "Token Impersonation/Theft",
    "T1068": "Exploitation for Privilege Escalation",
}

FINDING_LABEL_MAP = {
    "Domain Admin Member": "Domain Admins",
    "Kerberoastable User": "Kerberoastable",
    "AS-REP Roastable Account": "AS-REP roastable",
    "Password Never Expires": "Password never expires",
    "Password Not Required": "Password not required",
    "Local Admin Access": "Local admin on servers",
    "Unconstrained Delegation Enabled": "Unconstrained delegation",
    "Privileged Account Detected": "Privileged (AdminCount)",
    "Excessive Privilege Exposure": "Excessive privilege",
    "Privileged Kerberoastable Account": "Privileged Kerberoastable",
    "Privileged AS-REP Exposure": "Privileged AS-REP",
    "Tier-0 Exposure": "Tier-0 path",
    "Privileged Account Sprawl": "Privilege sprawl",
    "High Value Target": "High value target",
    "Potential Domain Compromise": "ACL → Domain Compromise",
    "ForceChangePassword Escalation Path": "ForceChangePassword path",
    "AddMember Escalation Path": "AddMember path",
    "GenericAll Escalation Path": "GenericAll path",
    "GenericWrite Escalation Path": "GenericWrite path",
    "Attack Path": "Attack path",
    "Enterprise Admins Member": "Enterprise Admins",
    "Schema Admins Member": "Schema Admins",
}


@dataclass
class CollectionInfo:
    source: str = "BloodHound"
    object_count: int = 0
    generated_at: str = ""
    version: str = ""


@dataclass
class ExecutiveSummary:
    domain: str = ""
    posture: str = "LOW"
    bullets: List[str] = field(default_factory=list)
    primary_risk: str = ""


@dataclass
class AttackSurfaceMetric:
    label: str
    value: int
    bar_units: int = 0


@dataclass
class PrivilegedAccountProfile:
    name: str
    display_name: str
    groups: List[str] = field(default_factory=list)
    severity: str = "CRITICAL"
    findings: List[str] = field(default_factory=list)


@dataclass
class MitreMatrixRow:
    name: str
    technique: str
    count: int
    severity: str
    url: str = ""


@dataclass
class ReportInsights:
    collection: CollectionInfo = field(default_factory=CollectionInfo)
    executive: ExecutiveSummary = field(default_factory=ExecutiveSummary)
    attack_surface: List[AttackSurfaceMetric] = field(default_factory=list)
    privileged_accounts: List[PrivilegedAccountProfile] = field(default_factory=list)
    mitre_matrix: List[MitreMatrixRow] = field(default_factory=list)
    quick_wins: List[QuickWin] = field(default_factory=list)
    attack_narrative: Optional[AttackNarrative] = None
    exposed_count: int = 0
    privileged_count: int = 0


class InsightsBuilder:
    """Builds enriched report metadata for HTML/executive views."""

    def __init__(self, context: AnalysisContext):
        self.context = context
        self._user_map = {u.name: u for u in context.users}
        self._principal_findings: Dict[str, Set[str]] = {}

    def build(self, report: GhostHoundReport) -> ReportInsights:
        self._index_principal_findings(report)
        ds = report.domain_summary
        exposed = self._count_exposed(report)
        privileged_users = self._collect_privileged_users()

        return ReportInsights(
            collection=self._build_collection(ds),
            executive=self._build_executive(report, ds),
            attack_surface=self._build_attack_surface(ds, len(privileged_users), exposed),
            privileged_accounts=self._build_privileged_profiles(privileged_users, report),
            mitre_matrix=self._build_mitre_matrix(report),
            quick_wins=build_quick_wins(report),
            attack_narrative=build_attack_narrative(report),
            exposed_count=exposed,
            privileged_count=len(privileged_users),
        )

    def _build_collection(self, ds: DomainSummary) -> CollectionInfo:
        total = ds.total_users + ds.total_computers + ds.total_groups + len(ds.domains)
        return CollectionInfo(
            source="BloodHound",
            object_count=total,
            generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            version=__version__,
        )

    def _build_executive(self, report: GhostHoundReport, ds: DomainSummary) -> ExecutiveSummary:
        counts = self._finding_counts(report.aggregated_findings)
        bullets = []

        if counts.get("domain_admins"):
            n = counts["domain_admins"]
            bullets.append(f"{n} Domain Admin account{'s' if n != 1 else ''}")
        if counts.get("kerberoastable"):
            bullets.append(self._credential_bullet(report, "Kerberoastable User", counts["kerberoastable"]))
        if counts.get("asrep"):
            bullets.append(self._credential_bullet(report, "AS-REP Roastable Account", counts["asrep"]))
        if counts.get("lateral"):
            n = counts["lateral"]
            bullets.append(f"{n} lateral movement path{'s' if n != 1 else ''}")
        if counts.get("unconstrained"):
            n = counts["unconstrained"]
            bullets.append(f"{n} unconstrained delegation host{'s' if n != 1 else ''}")

        primary = self._primary_risk(report, counts)

        return ExecutiveSummary(
            domain=ds.domains[0] if ds.domains else "Unknown",
            posture=report.risk.level,
            bullets=bullets,
            primary_risk=primary,
        )

    def _credential_bullet(self, report: GhostHoundReport, base_title: str, total: int) -> str:
        labels = EXPOSURE_LABELS.get(base_title, {})
        label = labels.get("total", base_title)
        agg = next(
            (f for f in report.aggregated_findings if self._singular(f.title) == base_title),
            None,
        )
        breakdown = get_exposure_breakdown(agg) if agg else None
        if breakdown and breakdown["kind"] == "credential":
            priv = breakdown["privileged"]
            std = breakdown["standard"]
            if priv > 0:
                return (
                    f"{total} {label} — {priv} privileged, {std} standard"
                )
            return f"{total} {label} — {std} standard account{'s' if std != 1 else ''}"
        noun = "account" if total == 1 else "accounts"
        return f"{total} {label} {noun}"

    def _primary_risk(self, report: GhostHoundReport, counts: dict) -> str:
        factors = {f.name: f.score for f in report.risk.factors}
        if factors.get("Privileged Accounts", 0) >= 200:
            return "Privilege escalation through excessive permissions"
        if factors.get("Kerberos Weaknesses", 0) >= 150:
            return "Credential theft through Kerberos weaknesses (Kerberoasting / AS-REP)"
        if factors.get("Attack Paths", 0) >= 150:
            return "Chained attack paths enabling domain compromise"
        if factors.get("Lateral Movement", 0) >= 100:
            return "Lateral movement through local admin sprawl"
        if counts.get("domain_admins"):
            return "Domain administrative accounts increase blast radius"
        return "Accumulated misconfigurations across Active Directory"

    def _finding_counts(self, aggregated: List[AggregatedFinding]) -> dict:
        counts = {}
        for agg in aggregated:
            base = self._singular(agg.title)
            n = len(agg.affected_objects) or agg.count
            if base == "Domain Admin Member":
                counts["domain_admins"] = n
            elif base == "Kerberoastable User":
                counts["kerberoastable"] = n
            elif base == "AS-REP Roastable Account":
                counts["asrep"] = n
            elif base == "Local Admin Access":
                counts["lateral"] = n
            elif base == "Unconstrained Delegation Enabled":
                counts["unconstrained"] = n
        return counts

    def _build_attack_surface(
        self,
        ds: DomainSummary,
        privileged: int,
        exposed: int,
    ) -> List[AttackSurfaceMetric]:
        metrics = [
            AttackSurfaceMetric("Users", ds.total_users),
            AttackSurfaceMetric("Computers", ds.total_computers),
            AttackSurfaceMetric("Groups", ds.total_groups),
            AttackSurfaceMetric("Privileged", privileged),
            AttackSurfaceMetric("Exposed", exposed),
        ]
        max_val = max(m.value for m in metrics) or 1
        bar_max = 11
        for m in metrics:
            m.bar_units = max(1, round((m.value / max_val) * bar_max)) if m.value else 0
        return metrics

    def _count_exposed(self, report: GhostHoundReport) -> int:
        exposed: Set[str] = set()
        high_risk_titles = {
            "Kerberoastable User", "AS-REP Roastable Account",
            "Local Admin Access", "Unconstrained Delegation Enabled",
            "Domain Admin Member", "Password Not Required",
        }
        for agg in report.aggregated_findings:
            if self._singular(agg.title) in high_risk_titles:
                exposed.update(agg.affected_objects)
        return len(exposed)

    def _collect_privileged_users(self) -> List:
        seen = set()
        users = []
        for user in self.context.users:
            if not is_user_privileged(user, self.context.groups):
                continue
            if user.name in seen:
                continue
            seen.add(user.name)
            users.append(user)
        users.sort(key=lambda u: u.name)
        return users

    def _build_privileged_profiles(
        self,
        privileged_users: list,
        report: GhostHoundReport,
    ) -> List[PrivilegedAccountProfile]:
        profiles = []
        for user in privileged_users:
            groups = self._user_groups(user)
            findings = sorted(self._principal_findings.get(user.name, set()))
            if not findings:
                findings = ["Privileged group membership"]
            severity = "CRITICAL" if is_domain_admin_member_obj(user, self.context.groups) else "HIGH"
            short = user.name.split("@")[0] if "@" in user.name else user.name
            profiles.append(PrivilegedAccountProfile(
                name=user.name,
                display_name=short,
                groups=groups,
                severity=severity,
                findings=findings,
            ))
        profiles.sort(key=lambda p: (SEVERITY_ORDER.get(p.severity, 99), p.display_name))
        return profiles[:50]

    def _user_groups(self, user) -> List[str]:
        groups = []
        for g in user.member_of_groups:
            short = g.split("@")[0].split(".")[0] if g else g
            if short and short.upper() in PRIVILEGED_GROUPS:
                groups.append(short)
        if is_domain_admin_member_obj(user, self.context.groups) and "Domain Admins" not in groups:
            groups.insert(0, "Domain Admins")
        return groups[:6]

    def _index_principal_findings(self, report: GhostHoundReport) -> None:
        for agg in report.aggregated_findings:
            label = FINDING_LABEL_MAP.get(self._singular(agg.title), agg.title)
            for obj in agg.affected_objects:
                if obj in self._user_map:
                    self._principal_findings.setdefault(obj, set()).add(label)

    def _build_mitre_matrix(self, report: GhostHoundReport) -> List[MitreMatrixRow]:
        matrix: Dict[str, dict] = {}
        for agg in report.aggregated_findings:
            for m in agg.mitre:
                if m.technique not in matrix:
                    name = MITRE_TECHNIQUE_NAMES.get(m.technique, m.technique)
                    matrix[m.technique] = {
                        "name": name,
                        "technique": m.technique,
                        "count": 0,
                        "severity": agg.severity,
                        "url": m.url,
                        "order": SEVERITY_ORDER.get(agg.severity.upper(), 99),
                    }
                matrix[m.technique]["count"] += len(agg.affected_objects) or agg.count
                sev_order = SEVERITY_ORDER.get(agg.severity.upper(), 99)
                if sev_order < matrix[m.technique]["order"]:
                    matrix[m.technique]["severity"] = agg.severity
                    matrix[m.technique]["order"] = sev_order

        rows = [
            MitreMatrixRow(
                name=v["name"],
                technique=v["technique"],
                count=v["count"],
                severity=v["severity"],
                url=v["url"],
            )
            for v in matrix.values()
        ]
        rows.sort(key=lambda r: (-r.count, SEVERITY_ORDER.get(r.severity.upper(), 99)))
        return rows

    @staticmethod
    def _singular(title: str) -> str:
        for singular, plural in PLURAL_TITLES.items():
            if title == plural:
                return singular
        return title
