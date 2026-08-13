"""
Core normalized data models for GhostHound.

These models represent normalized Active Directory objects,
independent of the data source (BloodHound, NetExec, LDAP, etc).
"""

from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional


@dataclass
class User:
    """Represents an Active Directory user."""

    name: str
    domain: str
    object_id: str
    enabled: bool = True
    kerberoastable: bool = False
    asrep_roastable: bool = False
    dont_require_preauth: bool = False
    admin_count: int = 0
    sensitive_to_delegation: bool = False
    password_not_required: bool = False
    password_never_expires: bool = False
    has_spn: bool = False
    has_unconstrained_delegation: bool = False
    service_principal_names: List[str] = field(default_factory=list)
    member_of_groups: List[str] = field(default_factory=list)
    properties: Dict[str, Any] = field(default_factory=dict)

    @property
    def is_privileged(self) -> bool:
        return self.admin_count > 0

    @property
    def is_risky(self) -> bool:
        return (
            self.kerberoastable
            or self.asrep_roastable
            or self.admin_count > 0
            or self.password_not_required
            or self.has_unconstrained_delegation
        )


@dataclass
class Computer:
    """Represents an Active Directory computer."""

    name: str
    domain: str
    object_id: str
    enabled: bool = True
    operating_system: str = ""
    dns_hostname: str = ""
    is_domain_controller: bool = False
    has_unconstrained_delegation: bool = False
    has_constrained_delegation: bool = False
    constrained_delegation_targets: List[str] = field(default_factory=list)
    local_admins: List[str] = field(default_factory=list)
    member_of_groups: List[str] = field(default_factory=list)
    properties: Dict[str, Any] = field(default_factory=dict)

    @property
    def unconstrained_delegation(self) -> bool:
        return self.has_unconstrained_delegation

    @property
    def constrained_delegation(self) -> bool:
        return self.has_constrained_delegation


@dataclass
class Group:
    """Represents an Active Directory group."""

    name: str
    domain: str
    object_id: str
    members: List[str] = field(default_factory=list)
    member_count: int = 0
    properties: Dict[str, Any] = field(default_factory=dict)

    @property
    def short_name(self) -> str:
        if "@" in self.name:
            return self.name.split("@")[0].upper()
        if "." in self.name:
            return self.name.split(".")[0].upper()
        return self.name.upper()

    def is_privileged(self) -> bool:
        from ghosthound.analyzers.constants import PRIVILEGED_GROUPS
        return self.short_name in PRIVILEGED_GROUPS


@dataclass
class Domain:
    """Represents an Active Directory domain."""

    name: str
    domain_sid: str
    object_id: str
    users: List[User] = field(default_factory=list)
    computers: List[Computer] = field(default_factory=list)
    groups: List[Group] = field(default_factory=list)
    properties: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AttackPath:
    """Represents a structured potential attack path."""

    source: str
    target: str
    nodes: List[str] = field(default_factory=list)
    edges: List[str] = field(default_factory=list)
    severity: str = "MEDIUM"
    description: str = ""
    impact: str = ""
    likelihood: str = ""
    risk_score: int = 0

    def format_chain(self) -> str:
        """Render path as a vertical chain diagram."""
        if not self.nodes:
            return f"{self.source} -> {self.target}"

        lines = []
        for i, node in enumerate(self.nodes):
            lines.append(node)
            if i < len(self.edges):
                lines.append(" |")
                lines.append(self.edges[i])
                lines.append(" |")
        return "\n".join(lines)

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "target": self.target,
            "nodes": self.nodes,
            "edges": self.edges,
            "severity": self.severity,
            "description": self.description,
            "impact": self.impact,
            "likelihood": self.likelihood,
            "risk_score": self.risk_score,
            "chain": self.format_chain(),
        }
