"""Shared utilities for ACL-based privilege escalation path analysis."""

from typing import Dict, List, Optional, Set, Tuple

from ghosthound.analyzers.base import AnalysisContext
from ghosthound.analyzers.constants import PRIVILEGED_GROUPS
from ghosthound.analyzers.utils import is_domain_admin_member_obj, is_user_privileged
from ghosthound.models import AttackPath, Group, Relationship, RelationshipType, User

# Principals that naturally hold broad ACL rights — not interesting escalation sources.
BORING_SOURCE_NAMES = {
    "DOMAIN ADMINS",
    "ENTERPRISE ADMINS",
    "SCHEMA ADMINS",
    "ACCOUNT OPERATORS",
    "BACKUP OPERATORS",
    "SERVER OPERATORS",
    "DNS ADMINS",
    "ADMINISTRATORS",
    "DOMAIN USERS",
    "AUTHENTICATED USERS",
    "EVERYONE",
    "SYSTEM",
    "BUILTIN\\ADMINISTRATORS",
    "BUILTIN\\ACCOUNT OPERATORS",
    "BUILTIN\\SERVER OPERATORS",
    "BUILTIN\\BACKUP OPERATORS",
}

SKIP_TARGETS = {
    "KRBTGT",
}

PRIVILEGED_GROUP_SHORTS = set(PRIVILEGED_GROUPS.keys())


def short_name(name: str) -> str:
    """Extract short uppercase principal name."""
    if not name:
        return ""
    base = name.split("@")[0] if "@" in name else name
    if "\\" in base:
        base = base.split("\\")[-1]
    return base.upper()


def display_short(name: str) -> str:
    """Short display label for attack path nodes."""
    return short_name(name) or name


def is_boring_source(source_name: str) -> bool:
    return short_name(source_name) in BORING_SOURCE_NAMES


def is_privileged_group_name(name: str) -> bool:
    return short_name(name) in PRIVILEGED_GROUP_SHORTS


def is_skip_target(name: str) -> bool:
    return short_name(name) in SKIP_TARGETS


def get_user_by_name(context: AnalysisContext, name: str) -> Optional[User]:
    for user in context.users:
        if user.name == name:
            return user
    return None


def get_group_by_name(context: AnalysisContext, name: str) -> Optional[Group]:
    for group in context.groups:
        if group.name == name:
            return group
    return None


def is_privileged_user(context: AnalysisContext, name: str) -> bool:
    user = get_user_by_name(context, name)
    if not user:
        return False
    return is_user_privileged(user, context.groups)


def is_domain_admin_user(context: AnalysisContext, name: str) -> bool:
    user = get_user_by_name(context, name)
    if not user:
        return False
    return is_domain_admin_member_obj(user, context.groups)


def target_privilege_level(context: AnalysisContext, target_name: str, target_type: str) -> str:
    """Return privilege tier of an ACL target: tier0, high, or none."""
    if is_skip_target(target_name):
        return "none"
    if target_type == "group" and is_privileged_group_name(target_name):
        return "tier0"
    if target_type == "user":
        if is_domain_admin_user(context, target_name):
            return "tier0"
        if is_privileged_user(context, target_name):
            return "high"
    if target_type == "computer":
        for computer in context.computers:
            if computer.name == target_name and computer.is_domain_controller:
                return "tier0"
    return "none"


def is_escalation_path(
    context: AnalysisContext,
    rel: Relationship,
    *,
    require_non_boring_source: bool = True,
) -> bool:
    """True when ACL abuse yields meaningful privilege gain."""
    if require_non_boring_source and is_boring_source(rel.source_name):
        return False
    if is_skip_target(rel.target_name):
        return False

    tier = target_privilege_level(context, rel.target_name, rel.target_type)
    if tier == "tier0":
        return True
    if tier == "high":
        return True

    # User → user escalation (non-privileged source controlling another user)
    if rel.target_type == "user" and rel.source_type == "user":
        if not is_privileged_user(context, rel.source_name):
            return True

    return False


def path_severity(context: AnalysisContext, rel: Relationship) -> Tuple[str, int]:
    """Return (severity, risk_score) for an ACL escalation path."""
    tier = target_privilege_level(context, rel.target_name, rel.target_type)
    if tier == "tier0" or is_domain_admin_user(context, rel.target_name):
        return "CRITICAL", 98
    if tier == "high" or is_privileged_user(context, rel.target_name):
        return "CRITICAL", 90
    if rel.target_type == "group" and is_privileged_group_name(rel.target_name):
        return "CRITICAL", 95
    return "HIGH", 75


def leads_to_domain_compromise(context: AnalysisContext, rel: Relationship) -> bool:
    if rel.target_type == "group" and is_privileged_group_name(rel.target_name):
        short = short_name(rel.target_name)
        return short in {"DOMAIN ADMINS", "ENTERPRISE ADMINS", "SCHEMA ADMINS"}
    if rel.target_type == "user" and is_domain_admin_user(context, rel.target_name):
        return True
    return False


def likelihood_for_path(context: AnalysisContext, rel: Relationship) -> str:
    if is_boring_source(rel.source_name):
        return "LOW"
    if rel.source_type == "user":
        return "HIGH"
    if leads_to_domain_compromise(context, rel):
        return "HIGH"
    return "MEDIUM"


def impact_for_severity(severity: str) -> str:
    return severity if severity in {"CRITICAL", "HIGH"} else "HIGH"


def finding_title(context: AnalysisContext, rel: Relationship, right_label: str) -> str:
    if leads_to_domain_compromise(context, rel):
        return "Potential Domain Compromise"
    return f"{right_label} Escalation Path"


def build_force_change_password_path(
    context: AnalysisContext,
    rel: Relationship,
) -> AttackPath:
    src = display_short(rel.source_name)
    tgt = display_short(rel.target_name)
    severity, risk = path_severity(context, rel)
    likelihood = likelihood_for_path(context, rel)
    impact = impact_for_severity(severity)

    if is_domain_admin_user(context, rel.target_name):
        nodes = [src, tgt, "Password Reset", "Login", "Domain Admin"]
        edges = ["ForceChangePassword", "Set Password", "Authenticate", "Escalate"]
        desc = (
            f"{rel.source_name} can force-reset the password of {rel.target_name} "
            f"(Domain Admin) without knowing the current password."
        )
        impact = "CRITICAL"
    else:
        nodes = [src, tgt, "Password Reset", "Login"]
        edges = ["ForceChangePassword", "Set Password", "Authenticate"]
        desc = (
            f"{rel.source_name} can force-reset the password of {rel.target_name} "
            "without knowing the current password."
        )

    return AttackPath(
        source=src,
        target=tgt,
        nodes=nodes,
        edges=edges,
        severity=severity,
        description=desc,
        impact=impact,
        likelihood=likelihood,
        risk_score=risk,
    )


def build_add_member_path(
    context: AnalysisContext,
    rel: Relationship,
) -> AttackPath:
    src = display_short(rel.source_name)
    tgt = display_short(rel.target_name)
    severity, risk = path_severity(context, rel)
    likelihood = likelihood_for_path(context, rel)
    group_short = tgt

    if short_name(rel.target_name) == "DOMAIN ADMINS":
        nodes = [src, group_short, "Add Self", "Domain Admin"]
        edges = ["AddMember", "Join Group", "Escalate"]
        impact = "CRITICAL"
        desc = (
            f"{rel.source_name} can add members to {rel.target_name}, "
            "enabling direct Domain Admin escalation."
        )
    else:
        nodes = [src, group_short, "Add Self", "Privileged Access"]
        edges = ["AddMember", "Join Group", "Escalate"]
        impact = impact_for_severity(severity)
        desc = (
            f"{rel.source_name} can add members to privileged group "
            f"{rel.target_name}."
        )

    return AttackPath(
        source=src,
        target=group_short,
        nodes=nodes,
        edges=edges,
        severity=severity,
        description=desc,
        impact=impact,
        likelihood=likelihood,
        risk_score=risk,
    )


def build_generic_all_path(
    context: AnalysisContext,
    rel: Relationship,
) -> AttackPath:
    src = display_short(rel.source_name)
    tgt = display_short(rel.target_name)
    severity, risk = path_severity(context, rel)
    likelihood = likelihood_for_path(context, rel)

    if rel.target_type == "group":
        nodes = [src, tgt, "Add Member", "Privileged Access"]
        edges = ["GenericAll", "Control Group", "Escalate"]
        desc = (
            f"{rel.source_name} has GenericAll over group {rel.target_name}, "
            "allowing full group membership control."
        )
    elif rel.target_type == "computer":
        nodes = [src, tgt, "Modify Attributes", "Resource Abuse"]
        edges = ["GenericAll", "Control", "Escalate"]
        desc = (
            f"{rel.source_name} has GenericAll over computer {rel.target_name}, "
            "enabling RBCD or attribute abuse."
        )
    elif is_domain_admin_user(context, rel.target_name):
        nodes = [src, tgt, "Password Reset", "Login", "Domain Admin"]
        edges = ["GenericAll", "Reset Password", "Authenticate", "Escalate"]
        desc = (
            f"{rel.source_name} has GenericAll over Domain Admin account "
            f"{rel.target_name} — full account takeover."
        )
        severity = "CRITICAL"
        risk = 100
    else:
        nodes = [src, tgt, "Password Reset", "Account Takeover"]
        edges = ["GenericAll", "Reset Password", "Login"]
        desc = (
            f"{rel.source_name} has GenericAll over {rel.target_name}, "
            "enabling password reset and full object control."
        )

    return AttackPath(
        source=src,
        target=tgt,
        nodes=nodes,
        edges=edges,
        severity=severity,
        description=desc,
        impact=impact_for_severity(severity),
        likelihood=likelihood,
        risk_score=risk,
    )


def build_generic_write_path(
    context: AnalysisContext,
    rel: Relationship,
) -> AttackPath:
    src = display_short(rel.source_name)
    tgt = display_short(rel.target_name)
    severity, risk = path_severity(context, rel)
    if is_privileged_user(context, rel.target_name) or is_domain_admin_user(context, rel.target_name):
        severity = "CRITICAL"
        risk = max(risk, 92)

    nodes = [src, tgt, "SPN Injection", "Kerberoast", "Cracked Password"]
    edges = ["GenericWrite", "Add SPN", "Extract Ticket", "Offline Crack"]
    likelihood = likelihood_for_path(context, rel)

    desc = (
        f"{rel.source_name} can modify attributes on {rel.target_name} via GenericWrite, "
        "enabling SPN injection and Kerberoasting."
    )
    if is_domain_admin_user(context, rel.target_name):
        desc += " Target is a Domain Admin — offline crack yields domain compromise."

    return AttackPath(
        source=src,
        target=tgt,
        nodes=nodes,
        edges=edges,
        severity=severity,
        description=desc,
        impact=impact_for_severity(severity),
        likelihood=likelihood,
        risk_score=risk,
    )


def collect_acl_relationships(
    context: AnalysisContext,
    rel_types: Set[RelationshipType],
    *,
    target_types: Optional[Set[str]] = None,
) -> List[Relationship]:
    """Filter parsed ACL relationships by type and optional target object type."""
    results = []
    for rel in context.relationships:
        if rel.relationship_type not in rel_types:
            continue
        if target_types and rel.target_type not in target_types:
            continue
        if is_escalation_path(context, rel):
            results.append(rel)
    return results
