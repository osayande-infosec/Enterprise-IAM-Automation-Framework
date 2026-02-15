# Enterprise IAM Automation Framework

Automated identity provisioning, access certification, and lifecycle management workflows using PowerShell and REST API integrations. Improves identity governance accuracy and reduces provisioning cycle time by 40%.

## Why This Exists

Most organizations have **Active Directory**, **Entra ID (Azure AD)**, and an **HR system** — but the processes connecting them are manual, inconsistent, and audit-prone:

| Manual Process | Risk | What This Framework Does |
|---|---|---|
| IT receives an email to create a new user | Delays, missed steps, wrong group memberships | Automated JML (Joiner-Mover-Leaver) provisioning driven by HR feed data |
| Managers approve access via ticket/email | No audit trail, no SoD checks, no expiry | Structured access certification campaigns with auto-revocation of uncertified access |
| Someone notices an ex-employee still has access | Orphaned accounts, compliance violations | Automated stale account detection and deprovisioning based on configurable thresholds |
| Audit asks "who has conflicting roles?" | Manual spreadsheet review across systems | SoD rule engine scans entitlements for toxic role combinations in real time |
| Quarterly access review via spreadsheets | Incomplete coverage, no enforcement | Engine tracks certification responses, auto-revokes non-responses, generates audit reports |

**This framework does not replace Entra ID or AD** — it automates the identity lifecycle workflows that sit between HR, IT, and governance. The provisioning engine reads from your HR source, computes deltas against AD/Entra, and executes create/modify/disable actions. The governance layer enforces policies (SoD rules, stale account thresholds, privileged role controls) that native directory services don't provide out of the box.

**Who this is for:** Identity & Access Management teams, IT Security/GRC teams, and organizations preparing for SOX, SOC 2, or ISO 27001 audits that require demonstrable identity lifecycle controls.

## Architecture Overview

```
┌──────────────────────────────────────────────────────────────────────────────┐
│                  Enterprise IAM Automation Framework                         │
├──────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  ┌───────────────┐    ┌───────────────┐    ┌───────────────┐                │
│  │  HR Source     │    │  ITSM Tickets │    │  Manager      │                │
│  │  (CSV/API)    │───▶│  (ServiceNow) │───▶│  Approvals    │                │
│  └───────────────┘    └───────────────┘    └───────────────┘                │
│          │                    │                     │                         │
│          ▼                    ▼                     ▼                         │
│  ┌──────────────────────────────────────────────────────────┐               │
│  │              Provisioning Engine (PowerShell)             │               │
│  │         ┌──────────┐ ┌──────────┐ ┌──────────┐          │               │
│  │         │  Create   │ │  Modify  │ │  Disable │          │               │
│  │         │  Account  │ │  Access  │ │  Account │          │               │
│  │         └──────────┘ └──────────┘ └──────────┘          │               │
│  └──────────────────────────────────────────────────────────┘               │
│                              │                                               │
│          ┌───────────────────┼───────────────────┐                          │
│          ▼                   ▼                   ▼                           │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐                   │
│  │  Active       │    │  Entra ID    │    │  Application │                   │
│  │  Directory    │    │  (Azure AD)  │    │  APIs        │                   │
│  └──────────────┘    └──────────────┘    └──────────────┘                   │
│          │                   │                   │                           │
│          └───────────────────┼───────────────────┘                          │
│                              ▼                                               │
│  ┌──────────────────────────────────────────────────────────┐               │
│  │            Access Certification Engine                    │               │
│  │   ┌────────────┐  ┌────────────┐  ┌────────────┐        │               │
│  │   │  Collect   │  │  Certify   │  │  Revoke    │        │               │
│  │   │  Entitle.  │  │  Access    │  │  Orphaned  │        │               │
│  │   └────────────┘  └────────────┘  └────────────┘        │               │
│  └──────────────────────────────────────────────────────────┘               │
│                              │                                               │
│                              ▼                                               │
│  ┌──────────────────────────────────────────────────────────┐               │
│  │          Audit Reports & Compliance Dashboard             │               │
│  │    ┌──────────┐  ┌──────────┐  ┌──────────┐             │               │
│  │    │ Provision │  │ Certify  │  │  SoD     │             │               │
│  │    │ Report   │  │ Report   │  │  Report  │             │               │
│  │    └──────────┘  └──────────┘  └──────────┘             │               │
│  └──────────────────────────────────────────────────────────┘               │
│                                                                              │
└──────────────────────────────────────────────────────────────────────────────┘
```

## Project Structure

```
enterprise-iam-automation-framework/
├── README.md
├── requirements.txt
├── main.py                              # CLI entry point
├── .gitignore
├── config/
│   ├── iam_config.json                  # Global IAM settings & thresholds
│   └── role_mappings.json               # HR title → AD/Entra role mappings
├── data/
│   ├── hr_feed.csv                      # Sample HR system export
│   ├── ad_users.csv                     # Sample Active Directory export
│   ├── entitlements.csv                 # Sample entitlement inventory
│   └── certification_responses.csv      # Sample manager cert responses
├── scripts/
│   ├── Invoke-UserProvisioning.ps1      # AD/Entra user lifecycle automation
│   ├── Invoke-AccessCertification.ps1   # Manager access review workflow
│   ├── Invoke-SoDCheck.ps1              # Segregation of duties validation
│   └── Invoke-DeprovisionStale.ps1      # Stale account disable/removal
├── src/
│   ├── __init__.py
│   ├── models/
│   │   ├── __init__.py
│   │   └── iam_models.py               # User, Role, Entitlement dataclasses
│   ├── provisioning/
│   │   ├── __init__.py
│   │   ├── hr_sync.py                   # HR feed parsing & delta detection
│   │   ├── ad_provisioner.py            # AD account create/modify/disable
│   │   └── entra_provisioner.py         # Entra ID (Azure AD) Graph API
│   ├── certification/
│   │   ├── __init__.py
│   │   ├── entitlement_collector.py     # Gather user entitlements
│   │   ├── certification_engine.py      # Access review decision engine
│   │   └── revocation_handler.py        # Auto-revoke uncertified access
│   ├── governance/
│   │   ├── __init__.py
│   │   ├── sod_engine.py               # Segregation of duties rule engine
│   │   └── policy_enforcer.py          # Real-time policy enforcement
│   └── reports/
│       ├── __init__.py
│       └── iam_report.py               # Markdown + HTML governance reports
├── reports_output/                      # Generated reports
└── tests/
    ├── test_provisioning.py
    ├── test_certification.py
    └── test_sod.py
```

## Features

| Capability | Description |
|---|---|
| **HR-Driven Provisioning** | Automated account creation from HR feed with role-based entitlement assignment |
| **Joiner-Mover-Leaver** | Full JML lifecycle automation — create, transfer, disable, purge |
| **Access Certification** | Manager-driven quarterly access review campaigns with auto-revoke |
| **Segregation of Duties** | SoD rule engine to detect toxic role combinations and conflicts |
| **Stale Account Detection** | Identifies and disables accounts inactive beyond configurable thresholds |
| **Role Mapping** | JSON-configurable HR title-to-role mapping — no code changes needed |
| **REST API Integration** | Microsoft Graph, ServiceNow, and custom API connectors |
| **PowerShell Workflows** | Native AD and Entra ID provisioning via PowerShell cmdlets |
| **Audit Reporting** | Compliance-ready provision/certify/revoke audit trail with Markdown & HTML |

## Quick Start

```bash
# Install Python dependencies
pip install -r requirements.txt

# Run full provisioning cycle
python main.py --action provision

# Run access certification campaign
python main.py --action certify

# Run segregation of duties check
python main.py --action sod

# Run stale account detection
python main.py --action stale

# Run all workflows
python main.py
```

### PowerShell Scripts

```powershell
# Provision users from HR feed
.\scripts\Invoke-UserProvisioning.ps1 -HRFeed .\data\hr_feed.csv -DryRun

# Launch access certification campaign
.\scripts\Invoke-AccessCertification.ps1 -CertPeriod "Q1-2026"

# Check segregation of duties violations
.\scripts\Invoke-SoDCheck.ps1 -Ruleset .\config\iam_config.json

# Disable stale accounts (>90 days inactive)
.\scripts\Invoke-DeprovisionStale.ps1 -ThresholdDays 90 -DryRun
```

## Sample Output

```
============================================================
  Enterprise IAM Automation Framework
  Run: 2026-02-13 09:00:00
============================================================

[Provisioning — HR Sync]
  ✅ 12 new hires provisioned (AD + Entra ID + App entitlements)
  ✅  5 transfers — roles updated across 3 systems
  ✅  3 terminations — accounts disabled, access revoked

[Access Certification — Q1 2026]
  ✅ 847 entitlements reviewed across 215 users
  ⚠️   23 entitlements uncertified — auto-revocation pending
  ✅ 98.7% certification completion rate

[Segregation of Duties]
  ✅ 412 role assignments scanned
  🔴   2 SoD violations detected (AP Clerk + AP Approver)
  ⚠️   5 near-miss combinations flagged for review

[Stale Account Detection]
  ✅  8 accounts inactive >90 days disabled
  ⚠️  14 accounts approaching threshold (60-89 days)

Overall: 4 workflows completed | 2 warnings | 1 critical finding
============================================================
```

## Technology Stack

- **Python 3.10+** — Orchestration engine, data processing, reporting
- **PowerShell 7+** — Native AD/Entra ID provisioning and management
- **Microsoft Graph API** — Entra ID user and group management
- **pandas** — HR feed processing and delta detection
- **JSON rules engine** — Configurable role mappings and SoD rules
- **CSV/JSON** — Multi-format data source support

## Compliance Alignment

- SOX Section 404 — Access certification and SoD controls
- SOC 2 Type II — Identity lifecycle governance
- NIST 800-53 AC — Access control family
- ISO 27001 A.9 — Access control requirements
- HIPAA — Workforce access management

## License

MIT License — See LICENSE file for details
