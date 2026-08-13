![Python](https://img.shields.io/badge/python-3.10+-blue)
![Version](https://img.shields.io/badge/version-0.2.0-green)
![License](https://img.shields.io/badge/license-GPLv3-red)
![Status](https://img.shields.io/badge/status-active-green)

# 🐺 GhostHound

> Lightweight Active Directory attack surface analyzer — no Neo4j required.

<p align="center">
  <img src="banner.png" alt="GhostHound Banner" />
</p>

<p align="center">
  <img src="demo.gif" alt="GhostHound Demo" />
</p>

---

## ⚡ TL;DR

GhostHound turns BloodHound JSON/ZIP exports into **prioritized, actionable security findings** in seconds.

> BloodHound shows relationships.  
> GhostHound shows attack surface.

It runs **23 analyzers** (14 base + 5 correlation + 4 ACL paths), scores domain risk, maps findings to MITRE ATT&CK, and produces console, JSON, HTML, and PDF reports — including executive narratives, quick wins, and interactive attack-path graphs.

---

## ⚡ Why This Exists

Traditional AD analysis tools are powerful but:

- Require Neo4j and heavy setup
- Produce large, complex graph datasets
- Force manual interpretation of attack paths
- Slow down real-world red team workflows

👉 Result: **too much data, not enough decisions**

GhostHound removes graph complexity and focuses on **security impact** — what is exploitable, who is at risk, and what to fix first.

---

## 💡 What GhostHound Does

| Capability | Description |
|------------|-------------|
| **Parse** | BloodHound ZIP or JSON directory → normalized AD model |
| **Analyze** | 23 modular analyzers across users, computers, groups, ACL paths, relationships |
| **Correlate** | Cross-signal engine: Kerberoast + DA = CRITICAL, Tier-0 paths, sprawl |
| **Aggregate** | Group findings by type with privileged vs standard breakdown |
| **Score** | Factor-based domain risk score (0–1000) |
| **Report** | Console, JSON, HTML dashboard, PDF executive summary |

---

## ⚖️ GhostHound vs BloodHound

| Feature | BloodHound | GhostHound |
|---------|------------|------------|
| Core Output | Relationship Graphs | Security Findings |
| Setup | Neo4j required | No database required |
| Focus | Visualization | Exploitation insight |
| Correlation | Manual (Cypher queries) | Built-in correlation engine |
| Prioritization | Analyst-driven | Automated risk scoring |
| Reporting | Graph UI | CLI + HTML dashboard + PDF |
| Speed | Heavy | Lightweight & fast |

---

## 🏗 Architecture

```text
BloodHound Data (ZIP / JSON)
            ↓
         Parsers
            ↓
    Normalized AD Models
            ↓
    Analyzer Engine (23)
     ├── Users (7)
     ├── Computers (4)
     ├── Groups (1)
     ├── Correlation (5)  ← cross-signal analysis
     ├── ACL Paths (4)    ← privilege escalation via AD ACLs
     └── Relationships (2)
            ↓
         Findings
            ↓
    Finding Aggregator
            ↓
    Finding Correlator   ← privileged vs standard breakdown
            ↓
    Risk Score Engine    ← factor-based 0–1000
            ↓
    Insights Builder     ← quick wins, attack narrative, MITRE
            ↓
    Reports (console / json / html / pdf)
```

---

## 🔬 Analyzers

### Base Analyzers (14)

| Category | Analyzer | Finding |
|----------|----------|---------|
| **Users** | Domain Admin Membership | Domain Admin Member |
| | Kerberoastable | Kerberoastable User |
| | AS-REP | AS-REP Roastable Account |
| | AdminCount | Privileged Account Detected |
| | Password Not Required | Password Not Required |
| | Password Never Expires | Password Never Expires |
| | Disabled Privileged | Disabled Privileged Account |
| **Computers** | Unconstrained Delegation | Unconstrained Delegation Enabled |
| | Constrained Delegation | Constrained Delegation Configured |
| | Domain Controller | Domain Controller |
| | Old OS | Unsupported Operating System |
| **Groups** | Privileged Group | EA / Schema / Backup / Server / Account Operators |
| **Relationships** | Local Admin | Local Admin Access |
| | Attack Path | Attack Path (credential → lateral → DA) |

### Correlation Engine (5)

These analyzers combine multiple signals to surface **critical exposures** that base analyzers miss:

| Analyzer | Logic | Severity |
|----------|-------|----------|
| **Privileged Kerberoastable** | Kerberoastable + Domain Admin / EA / AdminCount | CRITICAL |
| **Privileged AS-REP** | AS-REP Roastable + privileged account | CRITICAL |
| **Tier-0 Exposure** | User → AdminTo → DC / EA / Schema Admin | CRITICAL |
| **Privileged Account Sprawl** | Multi-role accounts (DA + Server Op + AdminTo N systems) | CRITICAL |
| **High Value Targets** | DCs, CA, Exchange, AAD Connect, unconstrained delegation hosts | CRITICAL/HIGH |

**Example:** 50 Kerberoastable users is HIGH. But **3 Privileged Kerberoastable** (Kerberoastable + DA) is CRITICAL — that's correlation.

### ACL Attack Path Engine (4)

These analyzers detect **privilege escalation paths** via dangerous AD ACL permissions — the core of BloodHound-style attack path analysis:

| Priority | Analyzer | Attack Chain | Severity |
|----------|----------|--------------|----------|
| 1 | **ForceChangePassword** | Reset password → Login → Domain Admin | CRITICAL |
| 2 | **AddMember** | Add self to Domain Admins → Domain Compromise | CRITICAL |
| 3 | **GenericAll** | Full object control → Password reset → Takeover | CRITICAL |
| 4 | **GenericWrite** | SPN injection → Kerberoast → Offline crack | HIGH/CRITICAL |

Paths leading to Domain Admin are reported as **Potential Domain Compromise** with full attack chains:

```text
[CRITICAL] Potential Domain Compromise

HELPDESK01
      ↓ GenericAll
ADMINISTRATOR
      ↓ Reset Password
Domain Admin

Likelihood: HIGH  |  Impact: CRITICAL
```

BloodHound `Aces` data is parsed from users, groups, computers, and domains. Inherited ACEs (default admin rights) are filtered to reduce noise.

---

## 📊 Risk Scoring

Domain risk is scored **0–1000** using capped factor buckets:

| Factor | Cap | Examples |
|--------|-----|----------|
| Privileged Accounts | 300 | Domain Admins, EA, Schema Admins, delegation |
| Attack Paths | 250 | Credential → lateral → DA chains |
| Kerberos Weaknesses | 200 | Kerberoastable, AS-REP (weighted higher if privileged) |
| Lateral Movement | 200 | Local admin sprawl, AdminTo paths |

Risk levels: **CRITICAL** (≥700) · **HIGH** (≥400) · **MEDIUM** (≥200) · **LOW**

---

## 📋 Reports

### Console

Fast terminal output with risk score, severity groups, top findings, quick wins, and attack narrative.

```bash
ghosthound analyze input/ --summary
```

### JSON

Machine-readable full report for CI/CD, SIEM, or custom integrations.

```bash
ghosthound analyze input/ --format json -o report.json
```

### HTML Dashboard

Interactive report with six tabs:

| Tab | Content |
|-----|---------|
| **Overview** | Risk score, executive summary, attack narrative, quick wins, attack surface |
| **Findings** | Expandable findings with privileged vs standard breakdown |
| **Attack Paths** | Grouped, collapsible attack path chains |
| **Path Graph** | Interactive vis-network graph for a selected attack path |
| **Privileged** | Privileged account and group analysis |
| **MITRE ATT&CK** | Findings mapped to techniques |

```bash
ghosthound analyze input/ --format html -o report.html
```

The HTML report includes **Export PDF**, **Print**, **Download HTML**, and **Export JSON** buttons in the header.

### PDF

**Full report** — HTML dashboard printed via Chromium (same engine as Chrome Print → Save as PDF):

```bash
pip install -e ".[pdf]"
playwright install chromium
ghosthound analyze input/ --format pdf -o report.pdf
```

If Chrome or Edge is installed, Playwright is optional — GhostHound falls back to the system browser.

**Text summary** — lightweight executive PDF (requires `fpdf2`):

```bash
pip install -e ".[pdf-text]"
ghosthound analyze input/ --format pdf --pdf-style text -o summary.pdf
```

The full PDF includes all tabs (Overview, Findings, Attack Paths, Path Graph, Privileged, MITRE) with print styling and background colors preserved.

---

## 🎯 Report Intelligence

Beyond raw findings, GhostHound generates:

- **Exposure Breakdown** — splits Kerberoastable / AS-REP into privileged vs standard accounts to reduce false-positive noise
- **Top 5 Quick Wins** — prioritized, actionable remediation list from real findings
- **Executive Attack Narrative** — story-style domain compromise scenario with Likelihood / Impact ratings
- **MITRE ATT&CK Mapping** — technique IDs linked to each finding type

---

## ⚡ Example Output

```text
============================================================
GhostHound Risk Score
============================================================
Score:      834/1000
Risk Level: CRITICAL

Risk Factors:
  +300 Privileged Accounts
  +250 Attack Paths
  +200 Kerberos Weaknesses
  +84 Lateral Movement

Severity Groups:
  CRITICAL: 9
  HIGH: 9
  MEDIUM: 2
============================================================

CRITICAL:
  - High Value Targets (2)
  - Privileged AS-REP Exposure
  - Privileged Account Sprawl
  - Tier-0 Exposures (6)
  - Unconstrained Delegation Enabled (2)
  - Attack Paths (3)
  - Domain Admin Members (3)

HIGH:
  - AS-REP Roastable Accounts (165)
  - Kerberoastable Users (50)
  - Local Admin Access Paths (12)
  ...

============================================================
Top 5 Quick Wins
============================================================
  1. Remove AS-REP pre-auth exemption from 1 privileged user(s)
  2. Break 6 tier-0 exposure path(s) to domain controllers
  3. Disable unconstrained delegation on 2 host(s)
  ...

============================================================
Potential Domain Compromise
============================================================
  1. Attacker obtains low-privileged access
  2. Exploits AS-REP roastable privileged account
  3. Cracks password offline
  4. Gains local admin on SRV2019
  5. Escalates to Domain Admin

  Likelihood: HIGH  |  Impact: CRITICAL
```

---

## 📦 Installation

```bash
git clone https://github.com/oko-ops/ghosthound
cd ghosthound
pip install -e .
```

Optional PDF support:

```bash
pip install -e ".[pdf]"
```

Requirements: Python 3.10+

---

## 🧪 Usage

```bash
# Full console report
ghosthound analyze input/

# Summary only (risk score + top findings)
ghosthound analyze input/ --summary

# HTML dashboard
ghosthound analyze input/ --format html -o report.html

# JSON export
ghosthound analyze input/ --format json -o report.json

# PDF executive summary
ghosthound analyze input/ --format pdf -o report.pdf

# ZIP or directory
ghosthound analyze input/bloodhound.zip
ghosthound analyze input/
```

You can also run directly:

```bash
python main.py analyze input/ --format html
```

---

## 📁 Project Structure

```text
ghosthound/
├── parsers/              # BloodHound JSON/ZIP parser
├── models/               # AD objects, findings, attack paths
├── analyzers/
│   ├── users/            # Kerberoast, AS-REP, DA, passwords
│   ├── computers/        # Delegation, DC, old OS
│   ├── groups/           # Privileged group membership
│   ├── relationships/    # Local admin, attack paths
│   ├── correlation/      # Cross-signal correlation engine
│   └── registry.py       # Analyzer execution order
├── aggregation/          # Finding aggregator + correlator
├── scoring/              # Risk score engine
├── mitre/                # ATT&CK technique mappings
├── reports/              # Console, JSON, HTML, PDF, insights
└── pipeline.py           # End-to-end analysis pipeline
```

---

## 🎯 Use Cases

- Active Directory security assessments
- Red team reconnaissance and prioritization
- Internal penetration testing scoping
- Attack surface review before engagement
- Executive reporting for AD risk posture
- Pre-remediation quick-win planning

---

## ⚠️ Scope

GhostHound is **not**:

- ❌ A BloodHound replacement
- ❌ A full AD graph visualization tool (Path Graph shows selected attack paths only)
- ❌ A live attack simulation framework

GhostHound **is** a focused analysis engine that turns BloodHound exports into prioritized, correlated, actionable AD security findings.

---

## 🚀 Roadmap

### v0.2 (Current)

- [x] 14 base analyzers
- [x] 5 correlation analyzers
- [x] 4 ACL attack path analyzers (ForceChangePassword, AddMember, GenericAll, GenericWrite)
- [x] Factor-based risk scoring
- [x] HTML dashboard (6 tabs + path graph)
- [x] PDF executive summary
- [x] Quick wins + attack narrative
- [x] MITRE ATT&CK mapping
- [x] Privileged vs standard exposure breakdown

### v0.3 (Planned)

- [ ] NetExec integration
- [ ] Session correlation
- [ ] Enhanced DC / HVT detection heuristics
- [ ] Automated test suite

---

## 🤝 Contributing

Pull requests are welcome:

- New analyzers or correlation rules
- BloodHound parser improvements
- Report and visualization enhancements
- Risk scoring refinements

---

## 📄 License

GPLv3 © 2026 oko-ops
