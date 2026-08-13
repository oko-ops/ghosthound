"""Shared helpers for correlation analyzers."""

from typing import Dict, List, Set

from ghosthound.analyzers.base import AnalysisContext
from ghosthound.analyzers.constants import PRIVILEGED_GROUPS
from ghosthound.analyzers.utils import (
    is_domain_admin_member_obj,
    is_user_privileged,
    user_in_privileged_group,
)
from ghosthound.models import RelationshipType, User


TIER0_GROUP_NAMES = {"DOMAIN ADMINS", "ENTERPRISE ADMINS", "SCHEMA ADMINS"}


def privileged_group_labels(user: User, context: AnalysisContext) -> List[str]:
    """Return short privileged group names for a user."""
    privileged_names = set(PRIVILEGED_GROUPS.keys())
    labels = []
    for group_ref in user_in_privileged_group(user, privileged_names):
        short = group_ref.upper().split("@")[0].split(".")[0]
        meta = PRIVILEGED_GROUPS.get(short)
        labels.append(meta["label"] if meta else short.title())
    if is_domain_admin_member_obj(user, context.groups):
        if "Domain Admins" not in labels:
            labels.insert(0, "Domain Admins")
    return sorted(set(labels))


def describe_privilege(user: User, context: AnalysisContext) -> Dict:
    """Summarize privilege dimensions for correlation."""
    privileged_names = set(PRIVILEGED_GROUPS.keys())
    groups = user_in_privileged_group(user, privileged_names)
    group_labels = []
    for group_ref in groups:
        short = group_ref.upper().split("@")[0].split(".")[0]
        meta = PRIVILEGED_GROUPS.get(short)
        group_labels.append(meta["label"] if meta else short.title())

    if is_domain_admin_member_obj(user, context.groups):
        if "Domain Admins" not in group_labels:
            group_labels.insert(0, "Domain Admins")

    admin_targets = admin_to_targets(user.name, context)
    return {
        "groups": group_labels,
        "admin_to_count": len(admin_targets),
        "admin_to_targets": sorted(admin_targets),
        "is_privileged": bool(group_labels) or user.admin_count > 0,
        "is_tier0_member": any(
            g.upper().split("@")[0].split(".")[0] in TIER0_GROUP_NAMES
            for g in groups
        ) or is_domain_admin_member_obj(user, context.groups),
    }


def admin_to_targets(principal_name: str, context: AnalysisContext) -> Set[str]:
    targets = set()
    for rel in context.relationships:
        if rel.relationship_type != RelationshipType.ADMIN_TO:
            continue
        if rel.source_name == principal_name:
            targets.add(rel.target_name)
    return targets


def is_kerberoastable(user: User) -> bool:
    return user.enabled and user.kerberoastable


def is_asrep_roastable(user: User) -> bool:
    return user.enabled and user.dont_require_preauth


def short_principal(name: str) -> str:
    if "@" in name:
        return name.split("@")[0]
    if "." in name:
        return name.split(".")[0]
    return name
