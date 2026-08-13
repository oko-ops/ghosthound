"""
Normalized relationship models for AD object graph edges.
"""

from dataclasses import dataclass
from enum import Enum


class RelationshipType(str, Enum):
    MEMBER_OF = "MemberOf"
    ADMIN_TO = "AdminTo"
    HAS_SESSION = "HasSession"
    GENERIC_ALL = "GenericAll"
    GENERIC_WRITE = "GenericWrite"
    FORCE_CHANGE_PASSWORD = "ForceChangePassword"
    ADD_MEMBER = "AddMember"
    ALL_EXTENDED_RIGHTS = "AllExtendedRights"
    WRITE_DACL = "WriteDacl"
    OWNS = "Owns"
    CAN_PSREMOTE = "CanPSRemote"
    CAN_RDP = "CanRDP"


@dataclass
class Relationship:
    """A directed edge between two AD objects."""

    source_name: str
    source_id: str
    target_name: str
    target_id: str
    relationship_type: RelationshipType
    source_type: str = ""
    target_type: str = ""
