"""Executive attack narrative — story-style compromise scenarios."""

from dataclasses import dataclass, field
from typing import List, Optional

from ghosthound.models import AttackPath, SEVERITY_ORDER
from ghosthound.mitre.mappings import PLURAL_TITLES
from ghosthound.reports.models import GhostHoundReport


@dataclass
class AttackNarrative:
    """Executive-readable attack story derived from analysis."""

    title: str
    steps: List[str] = field(default_factory=list)
    likelihood: str = "MEDIUM"
    impact: str = "HIGH"
    summary: str = ""


def build_attack_narrative(report: GhostHoundReport) -> Optional[AttackNarrative]:
    """Build the strongest domain-compromise narrative from report data."""
    paths = _collect_paths(report)
    if not paths and not report.aggregated_findings:
        return None

    counts = _environment_counts(report)

    composite = _composite_domain_compromise(counts)
    if (
        composite
        and counts["domain_admins"] > 0
        and (counts["asrep"] or counts["kerberoastable"])
        and (counts["lateral_target"] or counts["local_admin_users"] > 0)
    ):
        return composite

    cred_paths = [
        p for p in paths
        if "KERBEROAST" in joined_upper(p.nodes or []) or "AS-REP" in joined_upper(p.nodes or [])
    ]
    for path in _sorted_paths(cred_paths):
        if not _is_strong_credential_path(path, counts):
            continue
        narrative = _narrative_from_path(path, counts)
        if narrative:
            return narrative

    if composite and counts["domain_admins"] > 0 and (counts["asrep"] or counts["kerberoastable"]):
        return composite

    for path in _sorted_paths(paths):
        narrative = _narrative_from_path(path, counts)
        if narrative:
            return narrative

    if paths:
        return _generic_path_narrative(_sorted_paths(paths)[0])

    return composite if composite else None


def _collect_paths(report: GhostHoundReport) -> List[AttackPath]:
    paths = list(report.attack_paths)
    seen = {p.format_chain() for p in paths}
    for finding in report.aggregated_findings:
        for path in finding.attack_paths:
            key = path.format_chain()
            if key not in seen:
                seen.add(key)
                paths.append(path)
    return paths


def _sorted_paths(paths: List[AttackPath]) -> List[AttackPath]:
    return sorted(
        paths,
        key=lambda p: (
            -p.risk_score,
            SEVERITY_ORDER.get(p.severity.upper(), 99),
        ),
    )


def _environment_counts(report: GhostHoundReport) -> dict:
    counts = {
        "kerberoastable": 0,
        "asrep": 0,
        "kerberoastable_privileged": 0,
        "asrep_privileged": 0,
        "domain_admins": 0,
        "local_admin_users": 0,
        "lateral_target": "",
        "unconstrained": 0,
    }
    for agg in report.aggregated_findings:
        base = _singular(agg.title)
        total = len(agg.affected_objects) or agg.count
        priv = agg.exposure.privileged if agg.exposure else 0

        if base == "Kerberoastable User":
            counts["kerberoastable"] = total
            counts["kerberoastable_privileged"] = priv
        elif base == "AS-REP Roastable Account":
            counts["asrep"] = total
            counts["asrep_privileged"] = priv
        elif base == "Domain Admin Member":
            counts["domain_admins"] = total
        elif base == "Local Admin Access":
            counts["local_admin_users"] = _count_local_admin_users(agg)
            counts["lateral_target"] = _pick_lateral_target(agg) or counts["lateral_target"]
        elif base == "Unconstrained Delegation Enabled":
            counts["unconstrained"] = total

    return counts


def _narrative_from_path(path: AttackPath, counts: dict) -> Optional[AttackNarrative]:
    nodes = path.nodes or [path.source, path.target]
    nodes_upper = [n.upper() for n in nodes]
    joined = " ".join(nodes_upper)

    if "KERBEROAST" in joined or "AS-REP" in joined:
        return _credential_chain_narrative(path, counts)

    if "DOMAIN ADMIN" in joined and any(
        n for n in nodes if _looks_like_computer(n)
    ):
        return _da_lateral_narrative(path)

    if path.risk_score >= 95 and "DOMAIN ADMIN" in joined:
        return _direct_da_narrative(path)

    return None


def _credential_chain_narrative(path: AttackPath, counts: dict) -> AttackNarrative:
    nodes = path.nodes or []
    user = _short_name(nodes[0]) if nodes else path.source
    is_kerberoast = any("KERBEROAST" in n.upper() for n in nodes)
    cred_action = (
        f"Kerberoasts {'privileged ' if _path_is_privileged(path, counts) else ''}"
        f"{'service account' if is_kerberoast else 'AS-REP roastable account'}"
        f" ({user})"
    )

    steps = ["Attacker obtains low-privileged access", cred_action, "Cracks password offline"]

    computer = next((n for n in nodes if _looks_like_computer(n)), "")
    if computer:
        steps.append(f"Gains local admin on {_short_name(computer)}")

    nodes_upper_joined = joined_upper(nodes)
    if any("DOMAIN ADMIN" in n.upper() for n in nodes):
        steps.append("Escalates to Domain Admin")
        impact = "CRITICAL"
    elif any(g in nodes_upper_joined for g in ("ENTERPRISE ADMIN", "SCHEMA ADMIN")):
        steps.append(f"Escalates to {_short_name(next(n for n in nodes if 'ADMIN' in n.upper()))}")
        impact = "CRITICAL"
    elif counts["domain_admins"] > 0 and computer:
        steps.append(
            f"Uses lateral movement toward Domain Admin access "
            f"({counts['domain_admins']} Domain Admin account(s) in environment)"
        )
        impact = "CRITICAL"
    else:
        steps.append("Achieves account compromise and prepares further pivoting")
        impact = "HIGH" if path.severity.upper() == "HIGH" else "MEDIUM"

    likelihood = _likelihood(path, counts)
    return AttackNarrative(
        title="Potential Domain Compromise",
        steps=steps,
        likelihood=likelihood,
        impact=impact,
        summary=path.description,
    )


def _da_lateral_narrative(path: AttackPath) -> AttackNarrative:
    nodes = path.nodes or []
    user = _short_name(nodes[0]) if nodes else path.source
    computer = next((n for n in nodes if _looks_like_computer(n)), path.target)

    steps = [
        "Attacker obtains Domain Admin credentials or workstation access",
        f"Domain Admin ({user}) has local admin rights on {_short_name(computer)}",
        f"Compromises {_short_name(computer)} to harvest domain credentials",
        "Achieves persistent Domain Admin control across the environment",
    ]

    return AttackNarrative(
        title="Domain Admin Lateral Movement",
        steps=steps,
        likelihood="HIGH",
        impact="CRITICAL",
        summary=path.description,
    )


def _direct_da_narrative(path: AttackPath) -> AttackNarrative:
    user = _short_name(path.nodes[0]) if path.nodes else path.source
    steps = [
        "Attacker obtains initial access via phishing or credential reuse",
        f"Compromises privileged account ({user})",
        "Escalates to Domain Admin membership",
        "Gains full control of the Active Directory domain",
    ]
    return AttackNarrative(
        title="Potential Domain Compromise",
        steps=steps,
        likelihood=_likelihood(path, {}),
        impact="CRITICAL",
        summary=path.description,
    )


def _composite_domain_compromise(counts: dict) -> AttackNarrative:
    steps = ["Attacker obtains low-privileged access"]

    if counts["kerberoastable_privileged"] > 0:
        label = "privileged service account"
        if counts["kerberoastable_privileged"] > 1:
            label = f"{counts['kerberoastable_privileged']} privileged service accounts"
        steps.append(f"Kerberoasts {label}")
    elif counts["asrep_privileged"] > 0:
        label = "privileged account"
        if counts["asrep_privileged"] > 1:
            label = f"{counts['asrep_privileged']} privileged accounts"
        steps.append(f"Exploits AS-REP roastable {label}")
    elif counts["kerberoastable"] > 0:
        steps.append("Kerberoasts crackable service accounts")
    elif counts["asrep"] > 0:
        steps.append("Exploits AS-REP roastable accounts")
    else:
        steps.append("Exploits weak authentication configurations")

    steps.append("Cracks password offline")

    if counts["lateral_target"]:
        steps.append(f"Gains local admin on {counts['lateral_target']}")
    elif counts["local_admin_users"] > 0:
        steps.append("Gains local admin through excessive AdminTo paths")

    if counts["domain_admins"] > 0:
        steps.append("Escalates to Domain Admin")
        impact = "CRITICAL"
    else:
        steps.append("Prepares privilege escalation toward tier-0 assets")
        impact = "HIGH"

    likelihood = "HIGH" if (
        counts["domain_admins"] > 0
        and (counts["asrep"] or counts["kerberoastable"])
        and (counts["lateral_target"] or counts["local_admin_users"])
    ) else "MEDIUM"

    if counts["unconstrained"] > 0:
        likelihood = "HIGH"
        impact = "CRITICAL"

    return AttackNarrative(
        title="Potential Domain Compromise",
        steps=steps,
        likelihood=likelihood,
        impact=impact,
        summary=(
            "Chained weaknesses across credentials, lateral movement, and "
            "privileged accounts enable domain-level compromise."
        ),
    )


def _generic_path_narrative(path: AttackPath) -> AttackNarrative:
    steps = []
    for i, node in enumerate(path.nodes or [path.source, path.target]):
        if i == 0:
            steps.append(f"Attacker targets {_short_name(node)}")
        elif "CRACKED" in node.upper():
            steps.append("Cracks password offline")
        elif "DOMAIN ADMIN" in node.upper():
            steps.append("Escalates to Domain Admin")
        elif _looks_like_computer(node):
            steps.append(f"Moves laterally to {_short_name(node)}")
        else:
            steps.append(f"Progresses through {_short_name(node)}")

    return AttackNarrative(
        title="Attack Path Scenario",
        steps=steps or [path.description],
        likelihood=path.severity.upper() if path.severity.upper() in ("HIGH", "MEDIUM", "LOW") else "MEDIUM",
        impact="CRITICAL" if path.severity.upper() == "CRITICAL" else "HIGH",
        summary=path.description,
    )


def _likelihood(path: AttackPath, counts: dict) -> str:
    if path.severity.upper() == "CRITICAL" or path.risk_score >= 90:
        return "HIGH"
    if counts.get("asrep", 0) + counts.get("kerberoastable", 0) > 50:
        return "HIGH"
    if path.severity.upper() == "HIGH":
        return "HIGH"
    return "MEDIUM"


def _is_strong_credential_path(path: AttackPath, counts: dict) -> bool:
    nodes = path.nodes or []
    nodes_text = joined_upper(nodes)
    if path.risk_score >= 75 or path.severity.upper() in ("CRITICAL", "HIGH"):
        return True
    if "DOMAIN ADMIN" in nodes_text or any(_looks_like_computer(n) for n in nodes):
        return True
    return False


def _path_is_privileged(path: AttackPath, counts: dict) -> bool:
    if path.severity.upper() == "CRITICAL" or path.risk_score >= 85:
        return True
    nodes_text = joined_upper(path.nodes or [])
    if "DOMAIN ADMIN" in nodes_text or "ENTERPRISE ADMIN" in nodes_text:
        return True
    return False


def joined_upper(nodes: List[str]) -> str:
    return " ".join(n.upper() for n in nodes)


def _looks_like_computer(name: str) -> bool:
    upper = name.upper()
    if "DOMAIN ADMIN" in upper or "KERBEROAST" in upper or "AS-REP" in upper:
        return False
    if "CRACKED" in upper or "COMPROMISE" in upper or "OBTAIN" in upper:
        return False
    if "@" not in name and "." in name:
        return True
    return name.upper().startswith("SRV") or name.upper().startswith("DC")


def _short_name(name: str) -> str:
    if "@" in name:
        return name.split("@")[0]
    if "." in name and not name.upper().startswith("CN="):
        return name.split(".")[0]
    return name


def _count_local_admin_users(agg) -> int:
    principals = set()
    for obj in agg.affected_objects:
        source = obj.split(" -> ")[0].strip() if " -> " in obj else obj.strip()
        if source and not _is_group_principal(source):
            principals.add(source)
    return len(principals)


def _pick_lateral_target(agg) -> str:
    for obj in agg.affected_objects:
        if " -> " not in obj:
            continue
        target = obj.split(" -> ", 1)[1].strip()
        if _looks_like_computer(target):
            return _short_name(target)
    return ""


def _is_group_principal(name: str) -> bool:
    from ghosthound.analyzers.constants import PRIVILEGED_GROUPS
    short = name.upper().split("@")[0].split(".")[0]
    return short in PRIVILEGED_GROUPS or " ADMINS" in short or " OPERATORS" in short


def _singular(title: str) -> str:
    for singular, plural in PLURAL_TITLES.items():
        if title == plural:
            return singular
    return title
