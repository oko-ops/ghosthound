"""MITRE ATT&CK technique mappings for GhostHound findings."""

from typing import List, Optional

from ghosthound.models import MitreReference

MITRE_BASE = "https://attack.mitre.org/techniques"

MITRE_BY_TITLE = {
    "Kerberoastable User": MitreReference(
        technique="T1558.003",
        url=f"{MITRE_BASE}/T1558/003/",
    ),
    "AS-REP Roastable Account": MitreReference(
        technique="T1558.004",
        url=f"{MITRE_BASE}/T1558/004/",
    ),
    "Domain Admin Member": MitreReference(
        technique="T1078.002",
        url="https://attack.mitre.org/techniques/T1078/002/",
    ),
    "Enterprise Admins Member": MitreReference(
        technique="T1078.002",
        url="https://attack.mitre.org/techniques/T1078/002/",
    ),
    "Schema Admins Member": MitreReference(
        technique="T1078.002",
        url="https://attack.mitre.org/techniques/T1078/002/",
    ),
    "Account Operators Member": MitreReference(
        technique="T1078.002",
        url="https://attack.mitre.org/techniques/T1078/002/",
    ),
    "Backup Operators Member": MitreReference(
        technique="T1078.002",
        url="https://attack.mitre.org/techniques/T1078/002/",
    ),
    "Server Operators Member": MitreReference(
        technique="T1078.002",
        url="https://attack.mitre.org/techniques/T1078/002/",
    ),
    "DNS Admins Member": MitreReference(
        technique="T1078.002",
        url="https://attack.mitre.org/techniques/T1078/002/",
    ),
    "Privileged Account Detected": MitreReference(
        technique="T1078.002",
        url="https://attack.mitre.org/techniques/T1078/002/",
    ),
    "Unconstrained Delegation Enabled": MitreReference(
        technique="T1134.001",
        url="https://attack.mitre.org/techniques/T1134/001/",
    ),
    "Constrained Delegation Configured": MitreReference(
        technique="T1558",
        url=f"{MITRE_BASE}/T1558/",
    ),
    "Local Admin Access": MitreReference(
        technique="T1078",
        url="https://attack.mitre.org/techniques/T1078/",
    ),
    "Excessive Privilege Exposure": MitreReference(
        technique="T1078",
        url="https://attack.mitre.org/techniques/T1078/",
    ),
    "Possible Attack Path": MitreReference(
        technique="T1078",
        url="https://attack.mitre.org/techniques/T1078/",
    ),
    "Attack Path": MitreReference(
        technique="T1078",
        url="https://attack.mitre.org/techniques/T1078/",
    ),
    "Password Never Expires": MitreReference(
        technique="T1078.002",
        url="https://attack.mitre.org/techniques/T1078/002/",
    ),
    "Password Not Required": MitreReference(
        technique="T1078.002",
        url="https://attack.mitre.org/techniques/T1078/002/",
    ),
    "Disabled Privileged Account": MitreReference(
        technique="T1078.002",
        url="https://attack.mitre.org/techniques/T1078/002/",
    ),
    "Privileged Kerberoastable Account": MitreReference(
        technique="T1558.003",
        url=f"{MITRE_BASE}/T1558/003/",
    ),
    "Privileged AS-REP Exposure": MitreReference(
        technique="T1558.004",
        url=f"{MITRE_BASE}/T1558/004/",
    ),
    "Tier-0 Exposure": MitreReference(
        technique="T1078.002",
        url="https://attack.mitre.org/techniques/T1078/002/",
    ),
    "Privileged Account Sprawl": MitreReference(
        technique="T1078.002",
        url="https://attack.mitre.org/techniques/T1078/002/",
    ),
    "High Value Target": MitreReference(
        technique="T1078",
        url="https://attack.mitre.org/techniques/T1078/",
    ),
    "Potential Domain Compromise": MitreReference(
        technique="T1078.002",
        url="https://attack.mitre.org/techniques/T1078/002/",
    ),
    "ForceChangePassword Escalation Path": MitreReference(
        technique="T1098",
        url="https://attack.mitre.org/techniques/T1098/",
    ),
    "AddMember Escalation Path": MitreReference(
        technique="T1098",
        url="https://attack.mitre.org/techniques/T1098/",
    ),
    "GenericAll Escalation Path": MitreReference(
        technique="T1098",
        url="https://attack.mitre.org/techniques/T1098/",
    ),
    "GenericWrite Escalation Path": MitreReference(
        technique="T1098",
        url="https://attack.mitre.org/techniques/T1098/",
    ),
    "Unsupported Operating System": MitreReference(
        technique="T1068",
        url="https://attack.mitre.org/techniques/T1068/",
    ),
}

PLURAL_TITLES = {
    "AS-REP Roastable Account": "AS-REP Roastable Accounts",
    "Kerberoastable User": "Kerberoastable Users",
    "Domain Admin Member": "Domain Admin Members",
    "Privileged Account Detected": "Privileged Accounts Detected",
    "Unconstrained Delegation Enabled": "Unconstrained Delegation Enabled",
    "Constrained Delegation Configured": "Constrained Delegation Configured",
    "Local Admin Access": "Local Admin Access Paths",
    "Possible Attack Path": "Possible Attack Paths",
    "Attack Path": "Attack Paths",
    "Password Never Expires": "Passwords Never Expire",
    "Password Not Required": "Passwords Not Required",
    "Disabled Privileged Account": "Disabled Privileged Accounts",
    "Excessive Privilege Exposure": "Excessive Privilege Exposures",
    "Privileged Kerberoastable Account": "Privileged Kerberoastable Accounts",
    "Privileged AS-REP Exposure": "Privileged AS-REP Exposures",
    "Tier-0 Exposure": "Tier-0 Exposures",
    "Privileged Account Sprawl": "Privileged Account Sprawl Cases",
    "High Value Target": "High Value Targets",
    "Potential Domain Compromise": "Potential Domain Compromise Paths",
    "ForceChangePassword Escalation Path": "ForceChangePassword Escalation Paths",
    "AddMember Escalation Path": "AddMember Escalation Paths",
    "GenericAll Escalation Path": "GenericAll Escalation Paths",
    "GenericWrite Escalation Path": "GenericWrite Escalation Paths",
    "Unsupported Operating System": "Unsupported Operating Systems",
    "Domain Controller": "Domain Controllers",
    "Enterprise Admins Member": "Enterprise Admins Members",
    "Schema Admins Member": "Schema Admins Members",
    "Account Operators Member": "Account Operators Members",
    "Backup Operators Member": "Backup Operators Members",
    "Server Operators Member": "Server Operators Members",
    "DNS Admins Member": "DNS Admins Members",
}


def lookup_mitre(title: str) -> List[MitreReference]:
    ref = MITRE_BY_TITLE.get(title)
    return [ref] if ref else []


def plural_title(title: str, count: int) -> str:
    if count <= 1:
        return title
    return PLURAL_TITLES.get(title, title)
