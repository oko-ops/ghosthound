"""Tier-0 Exposure — paths to Domain Admins, EA, Schema Admins, and DCs."""

from typing import List, Set

from ghosthound.analyzers.base import BaseAnalyzer, AnalysisContext
from ghosthound.analyzers.constants import PRIVILEGED_GROUPS
from ghosthound.analyzers.correlation.utils import (
    TIER0_GROUP_NAMES,
    admin_to_targets,
    describe_privilege,
    short_principal,
)
from ghosthound.analyzers.utils import is_domain_admin_member_obj, user_in_privileged_group
from ghosthound.models import AttackPath, Finding, RelationshipType


class Tier0ExposureAnalyzer(BaseAnalyzer):
    category = "correlation"

    @property
    def name(self) -> str:
        return "Tier-0 Exposure"

    @property
    def description(self) -> str:
        return "Detect AdminTo and privilege paths touching tier-0 assets."

    def run(self, context: AnalysisContext) -> List[Finding]:
        findings = []
        seen: Set[str] = set()
        tier0_dcs = self._tier0_computers(context)
        tier0_members = self._tier0_members(context)

        for rel in context.relationships:
            if rel.relationship_type != RelationshipType.ADMIN_TO:
                continue

            source = rel.source_name
            target = rel.target_name
            target_short = short_principal(target)
            source_short = short_principal(source)

            if target in tier0_dcs or self._is_dc_name(target, context):
                key = f"adminto-dc:{source}:{target}"
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    self._exposure_finding(
                        source=source,
                        target=target,
                        chain=f"{source_short} → AdminTo → {target_short}",
                        asset_label="Domain Controller",
                        severity="CRITICAL",
                        description=(
                            f"{source} has local administrator rights on domain "
                            f"controller {target}."
                        ),
                        impact=(
                            "Compromise of this path enables credential theft and "
                            "full domain control via tier-0 infrastructure."
                        ),
                    )
                )
                continue

            if source in tier0_members or self._is_tier0_group(source):
                key = f"tier0-lateral:{source}:{target}"
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    self._exposure_finding(
                        source=source,
                        target=target,
                        chain=f"{source_short} → AdminTo → {target_short}",
                        asset_label="Tier-0 member lateral movement",
                        severity="CRITICAL",
                        description=(
                            f"Tier-0 privileged principal {source} has local admin "
                            f"on {target}."
                        ),
                        impact=(
                            "Tier-0 accounts with broad local admin expand blast "
                            "radius across the environment."
                        ),
                    )
                )

        for user in context.users:
            priv = describe_privilege(user, context)
            if not priv["is_tier0_member"]:
                continue
            targets = admin_to_targets(user.name, context)
            if not targets:
                continue
            for target in sorted(targets):
                if target in tier0_dcs or self._is_dc_name(target, context):
                    continue
                key = f"tier0-user:{user.name}:{target}"
                if key in seen:
                    continue
                seen.add(key)
                groups_text = ", ".join(priv["groups"])
                findings.append(
                    self._exposure_finding(
                        source=user.name,
                        target=target,
                        chain=f"{short_principal(user.name)} → AdminTo → {short_principal(target)}",
                        asset_label=f"Tier-0 ({groups_text})",
                        severity="CRITICAL",
                        description=(
                            f"{user.name} is a tier-0 member ({groups_text}) with "
                            f"local admin on {target}."
                        ),
                        impact="Tier-0 sprawl enables rapid domain compromise after initial access.",
                    )
                )

        return findings

    def _exposure_finding(
        self,
        source: str,
        target: str,
        chain: str,
        asset_label: str,
        severity: str,
        description: str,
        impact: str,
    ) -> Finding:
        path = AttackPath(
            source=short_principal(source),
            target=short_principal(target),
            nodes=[short_principal(source), short_principal(target)],
            edges=["AdminTo"],
            severity=severity,
            description=description,
            impact=impact,
            risk_score=90 if severity == "CRITICAL" else 75,
        )
        return self.create_finding(
            title="Tier-0 Exposure",
            severity=severity,
            description=description,
            impact=impact,
            remediation=(
                "Remove tier-0 accounts from local admin groups, enforce tiered "
                "administration, and protect domain controllers."
            ),
            affected_objects=[f"{source} -> {target}"],
            details=[f"Chain: {chain}", f"Exposure: {asset_label}"],
            attack_path=path,
            risk_score=path.risk_score,
        )

    @staticmethod
    def _tier0_computers(context: AnalysisContext) -> Set[str]:
        return {c.name for c in context.computers if c.is_domain_controller}

    @staticmethod
    def _is_dc_name(name: str, context: AnalysisContext) -> bool:
        for computer in context.computers:
            if computer.name == name and computer.is_domain_controller:
                return True
        upper = name.upper()
        return upper.startswith("DC") and "." in name

    @staticmethod
    def _is_tier0_group(name: str) -> bool:
        short = name.upper().split("@")[0].split(".")[0]
        return short in TIER0_GROUP_NAMES

    def _tier0_members(self, context: AnalysisContext) -> Set[str]:
        members: Set[str] = set()
        privileged_names = set(PRIVILEGED_GROUPS.keys())

        for user in context.users:
            if is_domain_admin_member_obj(user, context.groups):
                members.add(user.name)
            for group_ref in user_in_privileged_group(user, privileged_names):
                short = group_ref.upper().split("@")[0].split(".")[0]
                if short in TIER0_GROUP_NAMES:
                    members.add(user.name)

        for group in context.groups:
            if group.short_name not in TIER0_GROUP_NAMES:
                continue
            members.add(group.name)

        return members
