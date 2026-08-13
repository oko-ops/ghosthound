"""
Analyzer registry — all default analyzers in priority execution order.
"""

from typing import List

from ghosthound.analyzers.base import BaseAnalyzer

from ghosthound.analyzers.users.kerberoastable import KerberoastableAnalyzer
from ghosthound.analyzers.users.asrep import ASREPAnalyzer
from ghosthound.analyzers.users.domain_admin import DomainAdminMembershipAnalyzer
from ghosthound.analyzers.users.admincount import AdminCountAnalyzer
from ghosthound.analyzers.users.password_never_expires import PasswordNeverExpiresAnalyzer
from ghosthound.analyzers.users.password_not_required import PasswordNotRequiredAnalyzer
from ghosthound.analyzers.users.disabled_privileged import DisabledPrivilegedAnalyzer

from ghosthound.analyzers.computers.unconstrained_delegation import UnconstrainedDelegationAnalyzer
from ghosthound.analyzers.computers.constrained_delegation import ConstrainedDelegationAnalyzer
from ghosthound.analyzers.computers.domain_controller import DomainControllerAnalyzer
from ghosthound.analyzers.computers.old_os import OldOperatingSystemAnalyzer

from ghosthound.analyzers.groups.privileged_group import PrivilegedGroupAnalyzer

from ghosthound.analyzers.relationships.local_admin import LocalAdminAnalyzer
from ghosthound.analyzers.relationships.attack_path import AttackPathAnalyzer
from ghosthound.analyzers.relationships.acl_analyzers import (
    ForceChangePasswordAnalyzer,
    AddMemberAnalyzer,
    GenericAllAnalyzer,
    GenericWriteAnalyzer,
)

from ghosthound.analyzers.correlation import (
    PrivilegedKerberoastableAnalyzer,
    PrivilegedASREPAnalyzer,
    Tier0ExposureAnalyzer,
    PrivilegedSprawlAnalyzer,
    HighValueTargetAnalyzer,
)


DEFAULT_ANALYZERS: List[BaseAnalyzer] = [
    # Users — highest value credential & privilege detections
    DomainAdminMembershipAnalyzer(),
    KerberoastableAnalyzer(),
    ASREPAnalyzer(),
    AdminCountAnalyzer(),
    PasswordNotRequiredAnalyzer(),
    PasswordNeverExpiresAnalyzer(),
    DisabledPrivilegedAnalyzer(),
    # Delegation & computers
    UnconstrainedDelegationAnalyzer(),
    ConstrainedDelegationAnalyzer(),
    DomainControllerAnalyzer(),
    OldOperatingSystemAnalyzer(),
    # Groups
    PrivilegedGroupAnalyzer(),
    # Correlation engine
    PrivilegedKerberoastableAnalyzer(),
    PrivilegedASREPAnalyzer(),
    Tier0ExposureAnalyzer(),
    PrivilegedSprawlAnalyzer(),
    HighValueTargetAnalyzer(),
    # ACL privilege escalation paths
    ForceChangePasswordAnalyzer(),
    AddMemberAnalyzer(),
    GenericAllAnalyzer(),
    GenericWriteAnalyzer(),
    # Relationships & attack paths
    LocalAdminAnalyzer(),
    AttackPathAnalyzer(),
]
