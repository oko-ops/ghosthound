"""Shared analyzer utilities."""

from typing import Dict, List, Set

from ghosthound.analyzers.constants import PRIVILEGED_GROUPS
from ghosthound.models import Group, User, Computer


def resolve_object_id(member, id_map: Dict[str, str]) -> str:
    if isinstance(member, dict):
        obj_id = member.get("ObjectIdentifier", "")
        return id_map.get(obj_id, obj_id)
    return id_map.get(member, member)


def get_privileged_group_names(groups: List[Group]) -> Dict[str, Group]:
    return {g.short_name: g for g in groups if g.is_privileged()}


def user_in_privileged_group(user: User, privileged_names: Set[str]) -> List[str]:
    matched = []
    for group_ref in user.member_of_groups:
        name = group_ref.upper()
        short = name.split("@")[0] if "@" in name else name.split(".")[0]
        if short in privileged_names:
            matched.append(group_ref)
    return matched


def is_domain_admin_member(user: User, groups: List[Group], id_to_name: Dict[str, str]) -> bool:
    for group in groups:
        if group.short_name != "DOMAIN ADMINS":
            continue
        for member in group.members:
            member_id = member if isinstance(member, str) else member.get("ObjectIdentifier", "")
            if member_id == user.object_id or id_to_name.get(member_id) == user.name:
                return True
    for group_ref in user.member_of_groups:
        short = group_ref.upper().split("@")[0].split(".")[0]
        if short == "DOMAIN ADMINS":
            return True
    return False


def is_domain_admin_member_obj(obj, groups: List[Group]) -> bool:
    object_id = getattr(obj, "object_id", "")
    for group in groups:
        if group.short_name != "DOMAIN ADMINS":
            continue
        for member in group.members:
            member_id = member if isinstance(member, str) else member.get("ObjectIdentifier", "")
            if member_id == object_id:
                return True
    member_of = getattr(obj, "member_of_groups", [])
    for group_ref in member_of:
        short = group_ref.upper().split("@")[0].split(".")[0]
        if short == "DOMAIN ADMINS":
            return True
    return False


def is_user_privileged(user: User, groups: List[Group] = None) -> bool:
    """Return True if the user has elevated AD privileges."""
    if user.admin_count > 0:
        return True
    privileged_names = set(PRIVILEGED_GROUPS.keys())
    if user_in_privileged_group(user, privileged_names):
        return True
    if groups and is_domain_admin_member_obj(user, groups):
        return True
    return False
