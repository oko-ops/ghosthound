"""Attack Path Analyzer — structured attack chains from AD relationships."""

from typing import Dict, List, Set

from ghosthound.analyzers.base import BaseAnalyzer, AnalysisContext
from ghosthound.analyzers.constants import PRIVILEGED_GROUPS
from ghosthound.analyzers.utils import is_domain_admin_member_obj, user_in_privileged_group
from ghosthound.models import Finding, AttackPath, RelationshipType


class AttackPathAnalyzer(BaseAnalyzer):
    category = "relationships"

    @property
    def name(self) -> str:
        return "Attack Path"

    @property
    def description(self) -> str:
        return "Identify structured attack chains from credential abuse to privilege."

    def run(self, context: AnalysisContext) -> List[Finding]:
        findings = []
        privileged_names: Set[str] = set(PRIVILEGED_GROUPS.keys())
        admin_targets: Dict[str, Set[str]] = {}

        for rel in context.relationships:
            if rel.relationship_type != RelationshipType.ADMIN_TO:
                continue
            admin_targets.setdefault(rel.source_name, set()).add(rel.target_name)

        reported: Set[str] = set()

        for user in context.users:
            paths = self._build_paths(user, context, privileged_names, admin_targets)
            for path in paths:
                key = path.format_chain()
                if key in reported:
                    continue
                reported.add(key)
                findings.append(
                    self.create_finding(
                        title="Attack Path",
                        severity=path.severity,
                        description=path.description,
                        impact=path.impact,
                        remediation=(
                            "Break the chain: harden credentials, remove excessive "
                            "privilege, and monitor for abuse."
                        ),
                        affected_objects=[user.name],
                        attack_path=path,
                    )
                )

        return findings

    def _build_paths(self, user, context, privileged_names, admin_targets) -> List[AttackPath]:
        paths = []
        name = user.name
        short_name = name.split("@")[0] if "@" in name else name

        privileged_groups = user_in_privileged_group(user, privileged_names)
        is_da = is_domain_admin_member_obj(user, context.groups)
        targets = sorted(admin_targets.get(name, set()))

        if is_da and targets:
            for target in targets[:3]:
                short_target = target.split(".")[0] if "." in target else target
                paths.append(AttackPath(
                    source=short_name,
                    target=short_target,
                    nodes=[short_name, "DOMAIN ADMINS", short_target],
                    edges=["MemberOf", "AdminTo"],
                    severity="CRITICAL",
                    description=(
                        f"{name} is a Domain Admin with local admin rights on "
                        f"{target}, enabling lateral movement from a privileged account."
                    ),
                    impact=(
                        "Compromise of this workstation could expose Domain Admin "
                        "credentials or enable privilege abuse across the domain."
                    ),
                    risk_score=95,
                ))

        if is_da and not targets:
            paths.append(AttackPath(
                source=short_name,
                target="DOMAIN ADMINS",
                nodes=[short_name, "DOMAIN ADMINS"],
                edges=["MemberOf"],
                severity="CRITICAL",
                description=f"{name} is a member of Domain Admins with full domain control.",
                impact="Full domain administrative privileges.",
                risk_score=100,
            ))

        if user.kerberoastable or user.asrep_roastable:
            cred_label = "Kerberoastable" if user.kerberoastable else "AS-REP Roastable"
            cred_edge = "Kerberoast" if user.kerberoastable else "AS-REP Roast"

            if is_da:
                paths.append(AttackPath(
                    source=short_name,
                    target="DOMAIN ADMINS",
                    nodes=[short_name, cred_label, "Cracked Password", "DOMAIN ADMINS"],
                    edges=[cred_edge, "Obtain", "MemberOf"],
                    severity="CRITICAL",
                    description=(
                        f"{name} is {cred_label.lower()} and a Domain Admin — "
                        "offline cracking yields full domain control."
                    ),
                    impact="Offline password cracking leads directly to domain admin access.",
                    risk_score=100,
                ))
            elif privileged_groups:
                group_short = privileged_groups[0].split("@")[0].split(".")[0]
                paths.append(AttackPath(
                    source=short_name,
                    target=group_short,
                    nodes=[short_name, cred_label, "Cracked Password", group_short],
                    edges=[cred_edge, "Obtain", "MemberOf"],
                    severity="HIGH",
                    description=(
                        f"{name} is {cred_label.lower()} and a member of "
                        f"{privileged_groups[0]}."
                    ),
                    impact="Credential cracking enables privileged group access.",
                    risk_score=85,
                ))
            elif targets:
                short_target = targets[0].split(".")[0] if "." in targets[0] else targets[0]
                paths.append(AttackPath(
                    source=short_name,
                    target=short_target,
                    nodes=[short_name, cred_label, "Cracked Password", short_target],
                    edges=[cred_edge, "Obtain", "AdminTo"],
                    severity="HIGH",
                    description=(
                        f"{name} is {cred_label.lower()} with a path to local admin "
                        f"on {targets[0]} via cracked credentials."
                    ),
                    impact="Credential theft enables lateral movement to local admin.",
                    risk_score=75,
                ))
            else:
                paths.append(AttackPath(
                    source=short_name,
                    target=short_name,
                    nodes=[short_name, cred_label, "Cracked Password", "User Compromise"],
                    edges=[cred_edge, "Obtain", "Access"],
                    severity="MEDIUM",
                    description=(
                        f"{name} is {cred_label.lower()} — offline cracking enables "
                        "account compromise."
                    ),
                    impact="Offline password cracking enables account takeover.",
                    risk_score=50,
                ))

        return paths
