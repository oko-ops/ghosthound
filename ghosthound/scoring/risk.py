"""Risk scoring engine for GhostHound findings."""

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from ghosthound.aggregation.aggregator import AggregatedFinding
from ghosthound.analyzers.base import AnalysisContext
from ghosthound.analyzers.utils import is_user_privileged
from ghosthound.models import Finding, AttackPath

SEVERITY_BASE_SCORES = {
    "CRITICAL": 100,
    "HIGH": 50,
    "MEDIUM": 25,
    "LOW": 10,
    "INFO": 0,
}

ACL_ESCALATION_TITLES = {
    "Potential Domain Compromise",
    "ForceChangePassword Escalation Path",
    "AddMember Escalation Path",
    "GenericAll Escalation Path",
    "GenericWrite Escalation Path",
}

TITLE_SCORES = {
    "Domain Admin Member": 40,
    "Enterprise Admins Member": 35,
    "Schema Admins Member": 35,
    "Unconstrained Delegation Enabled": 30,
    "Kerberoastable User": 8,
    "AS-REP Roastable Account": 6,
    "Local Admin Access": 10,
    "Password Never Expires": 4,
    "Attack Path": 12,
    "Excessive Privilege Exposure": 15,
    "Privileged Account Detected": 8,
    "Constrained Delegation Configured": 12,
    "Password Not Required": 15,
    "Disabled Privileged Account": 5,
    "High Value Target": 20,
    "Potential Domain Compromise": 35,
    "ForceChangePassword Escalation Path": 30,
    "AddMember Escalation Path": 32,
    "GenericAll Escalation Path": 28,
    "GenericWrite Escalation Path": 22,
    "Unsupported Operating System": 5,
}

KERBEROASTABLE_PRIVILEGED_SCORE = 25
MAX_DOMAIN_SCORE = 1000

FACTOR_CAPS = {
    "Privileged Accounts": 300,
    "Attack Paths": 250,
    "Kerberos Weaknesses": 200,
    "Lateral Movement": 200,
}

PRIVILEGED_FACTOR_WEIGHTS = {
    "Domain Admin Member": 40,
    "Enterprise Admins Member": 35,
    "Schema Admins Member": 35,
    "Account Operators Member": 22,
    "Backup Operators Member": 20,
    "Server Operators Member": 18,
    "DNS Admins Member": 15,
    "Privileged Account Detected": 8,
    "Excessive Privilege Exposure": 20,
    "Unconstrained Delegation Enabled": 30,
    "Disabled Privileged Account": 6,
}


@dataclass
class RiskFactor:
    """A contributing factor to the domain risk score."""

    name: str
    score: int
    detail: str = ""


@dataclass
class RiskAssessment:
    """Overall domain risk assessment."""

    score: int = 0
    max_score: int = MAX_DOMAIN_SCORE
    level: str = "LOW"
    breakdown: Dict[str, int] = field(default_factory=dict)
    factors: List[RiskFactor] = field(default_factory=list)

    @property
    def score_display(self) -> str:
        return f"{self.score}/{self.max_score}"


class RiskScoreEngine:
    """Assigns risk scores to findings and computes overall domain risk."""

    def __init__(self, context: Optional[AnalysisContext] = None):
        self.context = context
        self._user_map: Dict[str, object] = {}
        if context:
            for user in context.users:
                self._user_map[user.name] = user

    def score_finding(self, finding: Finding) -> int:
        title = finding.title
        severity = finding.severity.upper()

        if finding.attack_path and finding.attack_path.risk_score:
            sev_scores = {"CRITICAL": 15, "HIGH": 10, "MEDIUM": 4, "LOW": 2}
            return sev_scores.get(finding.attack_path.severity.upper(), 8)

        if title in TITLE_SCORES:
            score = TITLE_SCORES[title]
            if title == "Kerberoastable User":
                score = self._kerberoastable_score(finding)
            return score

        return SEVERITY_BASE_SCORES.get(severity, 10)

    def _kerberoastable_score(self, finding: Finding) -> int:
        groups = self.context.groups if self.context else []
        for obj in finding.affected_objects:
            user = self._user_map.get(obj)
            if user and is_user_privileged(user, groups):
                return KERBEROASTABLE_PRIVILEGED_SCORE
        return TITLE_SCORES["Kerberoastable User"]

    def apply_scores(self, findings: List[Finding]) -> None:
        for finding in findings:
            if finding.risk_score <= 0:
                finding.risk_score = self.score_finding(finding)

    def assess(
        self,
        aggregated: List[AggregatedFinding],
        raw_findings: Optional[List[Finding]] = None,
        attack_paths: Optional[List[AttackPath]] = None,
    ) -> RiskAssessment:
        findings = raw_findings or []
        if findings:
            self.apply_scores(findings)
            score_map: Dict[tuple, int] = {}
            for f in findings:
                key = (f.title, f.severity.upper(), f.category)
                score_map[key] = score_map.get(key, 0) + f.risk_score
            for agg in aggregated:
                base_title = self._singular_title(agg.title)
                raw_key = (base_title, agg.severity, agg.category)
                agg.risk_score = min(score_map.get(raw_key, 0), 500)

        factors = self._compute_factors(findings, attack_paths or [])
        total = min(sum(f.score for f in factors), MAX_DOMAIN_SCORE)

        breakdown: Dict[str, int] = {}
        for agg in aggregated:
            sev = agg.severity.upper()
            breakdown[sev] = breakdown.get(sev, 0) + 1

        return RiskAssessment(
            score=total,
            level=self._risk_level(total),
            breakdown=breakdown,
            factors=factors,
        )

    def _compute_factors(
        self,
        findings: List[Finding],
        attack_paths: List[AttackPath],
    ) -> List[RiskFactor]:
        privileged_pts = 0
        kerberos_pts = 0
        lateral_pts = 0
        attack_pts = 0
        groups = self.context.groups if self.context else []

        for f in findings:
            title = f.title
            if title in PRIVILEGED_FACTOR_WEIGHTS:
                privileged_pts += PRIVILEGED_FACTOR_WEIGHTS[title]
            elif title == "Kerberoastable User":
                for obj in f.affected_objects:
                    user = self._user_map.get(obj)
                    if user and is_user_privileged(user, groups):
                        kerberos_pts += 22
                    else:
                        kerberos_pts += 4
            elif title == "AS-REP Roastable Account":
                for obj in f.affected_objects:
                    user = self._user_map.get(obj)
                    if user and is_user_privileged(user, groups):
                        kerberos_pts += 18
                    else:
                        kerberos_pts += 3
            elif title == "Password Never Expires":
                for obj in f.affected_objects:
                    user = self._user_map.get(obj)
                    if user and is_user_privileged(user, groups):
                        kerberos_pts += 5
                    else:
                        kerberos_pts += 1
            elif title == "Local Admin Access":
                lateral_pts += 7
            elif title == "Constrained Delegation Configured":
                lateral_pts += 12
            elif title == "Attack Path" or title in ACL_ESCALATION_TITLES:
                if f.attack_path:
                    sev = f.attack_path.severity.upper()
                    if sev == "CRITICAL":
                        attack_pts += 12
                    elif sev == "HIGH":
                        attack_pts += 8
                    else:
                        attack_pts += 3
                else:
                    attack_pts += 4

        if not attack_pts and attack_paths:
            for path in attack_paths:
                sev = path.severity.upper()
                if sev == "CRITICAL":
                    attack_pts += 12
                elif sev == "HIGH":
                    attack_pts += 8
                else:
                    attack_pts += 3

        factors = []
        if privileged_pts:
            score = min(privileged_pts, FACTOR_CAPS["Privileged Accounts"])
            factors.append(RiskFactor(
                "Privileged Accounts",
                score,
                self._factor_detail(findings, PRIVILEGED_FACTOR_WEIGHTS.keys()),
            ))
        if attack_pts:
            score = min(attack_pts, FACTOR_CAPS["Attack Paths"])
            count = sum(
                1 for f in findings
                if f.title == "Attack Path" or f.title in ACL_ESCALATION_TITLES
            )
            factors.append(RiskFactor(
                "Attack Paths",
                score,
                f"{count or len(attack_paths)} identified chains",
            ))
        if kerberos_pts:
            score = min(kerberos_pts, FACTOR_CAPS["Kerberos Weaknesses"])
            krb = sum(1 for f in findings if f.title == "Kerberoastable User")
            asrep = sum(1 for f in findings if f.title == "AS-REP Roastable Account")
            factors.append(RiskFactor(
                "Kerberos Weaknesses",
                score,
                f"{krb} kerberoastable, {asrep} AS-REP roastable",
            ))
        if lateral_pts:
            score = min(lateral_pts, FACTOR_CAPS["Lateral Movement"])
            admin = sum(1 for f in findings if f.title == "Local Admin Access")
            factors.append(RiskFactor(
                "Lateral Movement",
                score,
                f"{admin} local admin paths",
            ))

        return factors

    @staticmethod
    def _factor_detail(findings: List[Finding], titles) -> str:
        parts = []
        title_set = set(titles)
        for f in findings:
            if f.title in title_set:
                parts.append(f"{len(f.affected_objects)} {f.title.lower()}")
        return ", ".join(parts[:4]) if parts else "privileged memberships"

    @staticmethod
    def _singular_title(title: str) -> str:
        from ghosthound.mitre.mappings import PLURAL_TITLES
        for singular, plural in PLURAL_TITLES.items():
            if title == plural:
                return singular
        return title

    @staticmethod
    def _risk_level(score: int) -> str:
        if score >= 750:
            return "CRITICAL"
        if score >= 500:
            return "HIGH"
        if score >= 250:
            return "MEDIUM"
        if score >= 100:
            return "LOW"
        return "MINIMAL"
