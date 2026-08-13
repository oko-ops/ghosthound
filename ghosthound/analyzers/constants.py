"""
Shared constants for AD security analyzers.
"""

PRIVILEGED_GROUPS = {
    "DOMAIN ADMINS": {"severity": "CRITICAL", "label": "Domain Admins"},
    "ENTERPRISE ADMINS": {"severity": "CRITICAL", "label": "Enterprise Admins"},
    "SCHEMA ADMINS": {"severity": "CRITICAL", "label": "Schema Admins"},
    "ACCOUNT OPERATORS": {"severity": "HIGH", "label": "Account Operators"},
    "BACKUP OPERATORS": {"severity": "HIGH", "label": "Backup Operators"},
    "DNS ADMINS": {"severity": "HIGH", "label": "DNS Admins"},
    "SERVER OPERATORS": {"severity": "HIGH", "label": "Server Operators"},
}

# Windows versions below this baseline are considered end-of-life / unsupported.
EOL_OS_PATTERNS = [
    "windows server 2003",
    "windows server 2008",
    "windows server 2012",
    "windows 7",
    "windows 8",
    "windows vista",
    "windows xp",
    "windows 2000",
]

DOMAIN_CONTROLLER_OS_MARKERS = [
    "windows server",
]
