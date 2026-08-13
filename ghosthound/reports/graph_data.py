"""BloodHound-style network graph from real AD relationships."""

from collections import defaultdict
from typing import Dict, List, Set

from ghosthound.analyzers.base import AnalysisContext
from ghosthound.analyzers.constants import PRIVILEGED_GROUPS
from ghosthound.analyzers.utils import is_domain_admin_member_obj
from ghosthound.models import Relationship, RelationshipType, SEVERITY_ORDER


def build_principal_index(context: AnalysisContext) -> Dict[str, dict]:
    """Map object display names to type and security flags."""
    index: Dict[str, dict] = {}

    for user in context.users:
        index[user.name] = {
            "type": "user",
            "kerberoastable": user.kerberoastable,
            "asrep_roastable": user.asrep_roastable,
            "privileged": user.is_privileged,
            "is_da": is_domain_admin_member_obj(user, context.groups),
            "unconstrained_delegation": user.has_unconstrained_delegation,
        }

    for computer in context.computers:
        index[computer.name] = {
            "type": "computer",
            "is_dc": computer.is_domain_controller,
            "unconstrained_delegation": computer.has_unconstrained_delegation,
        }

    for group in context.groups:
        index[group.name] = {
            "type": "group",
            "privileged": group.is_privileged(),
        }

    return index


def _short_name(name: str) -> str:
    if "@" in name:
        return name.split("@")[0].upper()
    if "." in name:
        return name.split(".")[0].upper()
    return name.upper()


def _is_privileged_group(name: str) -> bool:
    return _short_name(name) in PRIVILEGED_GROUPS


def _privileged_severity(group_name: str) -> str:
    return PRIVILEGED_GROUPS.get(_short_name(group_name), {}).get("severity", "HIGH")


def _source_info(rel: Relationship, index: Dict[str, dict]) -> dict:
    return index.get(rel.source_name, {"type": rel.source_type or "user"})


def _target_info(rel: Relationship, index: Dict[str, dict]) -> dict:
    return index.get(rel.target_name, {"type": rel.target_type or "computer"})


def is_security_relevant(rel: Relationship, index: Dict[str, dict]) -> bool:
    """Keep only edges useful for attack-surface visualization."""
    src = _source_info(rel, index)
    tgt = _target_info(rel, index)

    if rel.relationship_type == RelationshipType.ADMIN_TO:
        return True

    if rel.relationship_type == RelationshipType.MEMBER_OF:
        if _is_privileged_group(rel.target_name):
            return True
        if src.get("kerberoastable") or src.get("asrep_roastable"):
            return True
        if src.get("privileged") or src.get("is_da"):
            return True
        if rel.source_type == "group" and _is_privileged_group(rel.source_name):
            return True
        return False

    if rel.relationship_type in (
        RelationshipType.HAS_SESSION,
        RelationshipType.CAN_PSREMOTE,
        RelationshipType.CAN_RDP,
    ):
        return (
            src.get("privileged")
            or src.get("is_da")
            or tgt.get("is_dc")
            or tgt.get("unconstrained_delegation")
        )

    return False


def classify_edge_severity(rel: Relationship, index: Dict[str, dict]) -> str:
    """Assign severity to a real BloodHound edge."""
    src = _source_info(rel, index)
    tgt = _target_info(rel, index)
    rel_type = rel.relationship_type

    if rel_type == RelationshipType.MEMBER_OF:
        if _is_privileged_group(rel.target_name):
            return _privileged_severity(rel.target_name)
        if src.get("kerberoastable") or src.get("asrep_roastable"):
            return "HIGH"
        if src.get("is_da") or src.get("privileged"):
            return "HIGH"
        return "MEDIUM"

    if rel_type == RelationshipType.ADMIN_TO:
        if _is_privileged_group(rel.source_name) or src.get("is_da"):
            return "CRITICAL"
        if src.get("privileged"):
            return "CRITICAL"
        if src.get("kerberoastable") or src.get("asrep_roastable"):
            return "HIGH"
        if tgt.get("is_dc") or tgt.get("unconstrained_delegation"):
            return "CRITICAL"
        return "HIGH"

    if rel_type == RelationshipType.HAS_SESSION:
        if src.get("is_da") or src.get("privileged"):
            return "CRITICAL"
        return "HIGH"

    if rel_type in (RelationshipType.CAN_PSREMOTE, RelationshipType.CAN_RDP):
        return "HIGH"

    return "MEDIUM"


def _node_label(name: str) -> str:
    short = _short_name(name)
    return short if len(short) <= 28 else short[:25] + "..."


def _node_from_name(name: str, index: Dict[str, dict], rel_hint: str = "") -> dict:
    info = index.get(name, {})
    node_type = info.get("type") or rel_hint or "user"
    return {
        "id": name,
        "label": _node_label(name),
        "type": node_type,
    }


def build_network_graph(
    relationships: List[Relationship],
    principal_index: Dict[str, dict],
) -> dict:
    """Build graph payload from real AD relationships."""
    if not relationships:
        return {
            "nodes": [],
            "edges": [],
            "stats": {"total_edges": 0, "edges_by_severity": {}},
        }

    nodes: Dict[str, dict] = {}
    edge_map: Dict[tuple, dict] = {}
    edges_by_severity: Dict[str, int] = defaultdict(int)

    for rel in relationships:
        if not is_security_relevant(rel, principal_index):
            continue

        sev = classify_edge_severity(rel, principal_index)
        key = (rel.source_name, rel.target_name, rel.relationship_type.value)

        if key in edge_map:
            existing = edge_map[key]["severity"]
            if SEVERITY_ORDER.get(sev, 99) < SEVERITY_ORDER.get(existing, 99):
                edge_map[key]["severity"] = sev
            continue

        if rel.source_name not in nodes:
            nodes[rel.source_name] = _node_from_name(
                rel.source_name, principal_index, rel.source_type
            )
        if rel.target_name not in nodes:
            nodes[rel.target_name] = _node_from_name(
                rel.target_name, principal_index, rel.target_type
            )

        edge_map[key] = {
            "from": rel.source_name,
            "to": rel.target_name,
            "label": rel.relationship_type.value,
            "severity": sev,
        }

    edges = list(edge_map.values())
    for edge in edges:
        edges_by_severity[edge["severity"]] += 1

    return {
        "nodes": list(nodes.values()),
        "edges": edges,
        "stats": {
            "total_edges": len(edges),
            "total_relationships": len(relationships),
            "edges_by_severity": dict(edges_by_severity),
        },
    }


def count_graph_nodes(graph_data: dict, severities: set) -> int:
    if not graph_data.get("edges"):
        return 0
    node_ids: Set[str] = set()
    for edge in graph_data["edges"]:
        if edge["severity"] in severities:
            node_ids.add(edge["from"])
            node_ids.add(edge["to"])
    return len(node_ids)
