"""ACL-based privilege escalation path analyzers."""

from typing import Callable, List, Set

from ghosthound.analyzers.base import BaseAnalyzer, AnalysisContext
from ghosthound.analyzers.relationships.acl_utils import (
    build_add_member_path,
    build_force_change_password_path,
    build_generic_all_path,
    build_generic_write_path,
    collect_acl_relationships,
    finding_title,
)
from ghosthound.models import AttackPath, Finding, Relationship, RelationshipType


class _ACLPathAnalyzer(BaseAnalyzer):
    """Base class for ACL privilege escalation analyzers."""

    category = "relationships"
    right_label: str = ""
    rel_types: Set[RelationshipType] = set()
    target_types: Set[str] = None  # type: ignore
    path_builder: Callable = None  # type: ignore

    @property
    def name(self) -> str:
        return self.right_label

    @property
    def description(self) -> str:
        return f"Detect {self.right_label} privilege escalation paths via AD ACL abuse."

    def run(self, context: AnalysisContext) -> List[Finding]:
        findings: List[Finding] = []
        reported: Set[str] = set()

        rels = collect_acl_relationships(
            context,
            self.rel_types,
            target_types=self.target_types,
        )

        for rel in rels:
            path = self._build_path(context, rel)
            key = path.format_chain()
            if key in reported:
                continue
            reported.add(key)

            title = finding_title(context, rel, self.right_label)
            findings.append(
                self.create_finding(
                    title=title,
                    severity=path.severity,
                    description=path.description,
                    impact=path.impact,
                    remediation=self._remediation(rel),
                    affected_objects=[rel.source_name, rel.target_name],
                    attack_path=path,
                )
            )

        return findings

    def _build_path(self, context: AnalysisContext, rel: Relationship) -> AttackPath:
        return self.path_builder(context, rel)

    def _remediation(self, rel: Relationship) -> str:
        return (
            f"Remove {self.right_label} rights from {rel.source_name} on "
            f"{rel.target_name}. Audit ACL inheritance and apply least privilege."
        )


class ForceChangePasswordAnalyzer(_ACLPathAnalyzer):
    right_label = "ForceChangePassword"
    rel_types = {
        RelationshipType.FORCE_CHANGE_PASSWORD,
        RelationshipType.ALL_EXTENDED_RIGHTS,
    }
    target_types = {"user"}
    path_builder = staticmethod(build_force_change_password_path)


class AddMemberAnalyzer(_ACLPathAnalyzer):
    right_label = "AddMember"
    rel_types = {
        RelationshipType.ADD_MEMBER,
        RelationshipType.ALL_EXTENDED_RIGHTS,
        RelationshipType.GENERIC_ALL,
    }
    target_types = {"group"}
    path_builder = staticmethod(build_add_member_path)

    def run(self, context: AnalysisContext) -> List[Finding]:
        from ghosthound.analyzers.relationships.acl_utils import is_privileged_group_name

        findings: List[Finding] = []
        reported: Set[str] = set()

        for rel in collect_acl_relationships(
            context,
            self.rel_types,
            target_types=self.target_types,
        ):
            if not is_privileged_group_name(rel.target_name):
                continue
            if rel.relationship_type == RelationshipType.GENERIC_ALL:
                pass  # GenericAll on privileged group = AddMember equivalent
            elif rel.relationship_type == RelationshipType.ALL_EXTENDED_RIGHTS:
                pass
            elif rel.relationship_type != RelationshipType.ADD_MEMBER:
                continue

            path = build_add_member_path(context, rel)
            key = path.format_chain()
            if key in reported:
                continue
            reported.add(key)

            title = finding_title(context, rel, self.right_label)
            findings.append(
                self.create_finding(
                    title=title,
                    severity=path.severity,
                    description=path.description,
                    impact=path.impact,
                    remediation=self._remediation(rel),
                    affected_objects=[rel.source_name, rel.target_name],
                    attack_path=path,
                )
            )

        return findings


class GenericAllAnalyzer(_ACLPathAnalyzer):
    right_label = "GenericAll"
    rel_types = {RelationshipType.GENERIC_ALL}
    target_types = {"user", "computer"}
    path_builder = staticmethod(build_generic_all_path)


class GenericWriteAnalyzer(_ACLPathAnalyzer):
    right_label = "GenericWrite"
    rel_types = {RelationshipType.GENERIC_WRITE}
    target_types = {"user"}
    path_builder = staticmethod(build_generic_write_path)
