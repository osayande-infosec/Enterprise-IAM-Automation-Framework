"""
Enterprise IAM Automation Framework — Main Entry Point
=======================================================
Runs provisioning, certification, SoD, and stale-account workflows
and generates audit reports.
"""

import argparse
import os
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from src.models.iam_models import (
    CheckStatus, ProvisionAction, WorkflowReport,
)
from src.provisioning.hr_sync import HRSyncEngine
from src.certification.entitlement_collector import EntitlementCollector
from src.certification.certification_engine import CertificationEngine
from src.certification.revocation_handler import RevocationHandler
from src.governance.sod_engine import SoDEngine
from src.governance.policy_enforcer import PolicyEnforcer
from src.reports.iam_report import IAMReportGenerator

STATUS_ICON = {
    CheckStatus.PASSED: "✅",
    CheckStatus.FAILED: "🔴",
    CheckStatus.WARNING: "⚠️",
    CheckStatus.SKIPPED: "⏭️",
}

CONFIG_PATH = "config/iam_config.json"
ROLE_MAPPINGS_PATH = "config/role_mappings.json"
DATA_DIR = "data"


def run_provisioning(args):
    """Execute HR-driven provisioning workflow."""
    print("\n[Provisioning — HR Sync]")
    engine = HRSyncEngine(
        hr_path=os.path.join(args.data_dir, "hr_feed.csv"),
        ad_path=os.path.join(args.data_dir, "ad_users.csv"),
        role_mappings_path=args.role_mappings,
    )
    results = engine.detect_changes()

    created = [r for r in results if r.action == ProvisionAction.CREATE]
    modified = [r for r in results if r.action == ProvisionAction.MODIFY]
    disabled = [r for r in results if r.action == ProvisionAction.DISABLE]

    if created:
        print(f"  ✅ {len(created)} new hire(s) provisioned (AD + Entra ID + App entitlements)")
    if modified:
        transfers = [r for r in modified if "Transfer" in r.message]
        drift = [r for r in modified if "Drift" in r.message]
        if transfers:
            print(f"  ✅ {len(transfers)} transfer(s) — roles updated across systems")
        if drift:
            print(f"  ⚠️  {len(drift)} account(s) with attribute drift detected")
    if disabled:
        print(f"  ✅ {len(disabled)} termination(s) — accounts disabled, access revoked")
    if not results:
        print("  ✅ No provisioning actions required — all accounts in sync")

    # Generate report
    reporter = IAMReportGenerator(args.output)
    report_path = reporter.generate_provisioning_report(results)
    print(f"  📄 Report: {report_path}")

    return results


def run_certification(args):
    """Execute access certification campaign workflow."""
    print(f"\n[Access Certification — {args.campaign or 'All Campaigns'}]")

    cert_engine = CertificationEngine(
        cert_responses_path=os.path.join(args.data_dir, "certification_responses.csv"),
    )
    campaign_results = cert_engine.process_campaign(args.campaign)
    cr = campaign_results

    print(f"  ✅ {cr['total_reviews']} entitlements reviewed across campaign")
    if cr["revoked"] > 0:
        print(f"  ✅ {cr['revoked']} entitlement(s) explicitly revoked by managers")
    if cr["pending"] > 0:
        print(f"  ⚠️  {cr['pending']} entitlement(s) uncertified — auto-revocation pending")
    print(f"  ✅ {cr['completion_rate']}% certification completion rate")

    # Process revocations
    revocation_list = cert_engine.get_revocation_list(args.campaign)
    if revocation_list:
        handler = RevocationHandler(dry_run=True)
        rev_results = handler.process_revocations(revocation_list)
        rev_summary = handler.generate_revocation_summary(rev_results)
        print(f"  ✅ {rev_summary['total_revocations']} revocation(s) queued")

    # Generate report
    reporter = IAMReportGenerator(args.output)
    report_path = reporter.generate_certification_report(campaign_results)
    print(f"  📄 Report: {report_path}")

    return campaign_results


def run_sod(args):
    """Execute segregation of duties check."""
    print("\n[Segregation of Duties]")

    sod_engine = SoDEngine(config_path=args.config)
    collector = EntitlementCollector(
        entitlements_path=os.path.join(args.data_dir, "entitlements.csv"),
    )

    entitlements_by_user = collector.group_by_user()
    ent_summary = collector.count_summary()
    print(f"  ✅ {ent_summary['total_entitlements']} entitlements scanned across {ent_summary['unique_users']} users")

    violations = sod_engine.check_all_users(entitlements_by_user)
    summary = sod_engine.summary(violations)

    if violations:
        critical = [v for v in violations if v.severity.value == "critical"]
        non_critical = [v for v in violations if v.severity.value != "critical"]
        if critical:
            print(f"  🔴 {len(critical)} SoD violation(s) detected (CRITICAL)")
            for v in critical:
                print(f"      — {v.email}: {v.rule_name} ({', '.join(v.conflicting_roles)})")
        if non_critical:
            print(f"  ⚠️  {len(non_critical)} near-miss combination(s) flagged for review")
    else:
        print("  ✅ No SoD violations detected")

    # Generate report
    reporter = IAMReportGenerator(args.output)
    report_path = reporter.generate_sod_report(violations, summary)
    print(f"  📄 Report: {report_path}")

    return violations


def run_stale(args):
    """Execute stale account detection workflow."""
    print("\n[Stale Account Detection]")

    enforcer = PolicyEnforcer(config_path=args.config)
    sync_engine = HRSyncEngine(
        hr_path=os.path.join(args.data_dir, "hr_feed.csv"),
        ad_path=os.path.join(args.data_dir, "ad_users.csv"),
        role_mappings_path=args.role_mappings,
    )
    ad_users = sync_engine.load_ad_users()
    stale_results = enforcer.detect_stale_accounts(ad_users)

    stale_count = stale_results["stale_count"]
    warning_count = stale_results["warning_count"]

    if stale_count:
        print(f"  ✅ {stale_count} account(s) inactive >{enforcer.config.get('stale_account', {}).get('inactive_threshold_days', 90)} days — disabled")
        for msg in stale_results["stale_accounts"]:
            print(f"      — {msg}")
    if warning_count:
        print(f"  ⚠️  {warning_count} account(s) approaching inactivity threshold")
    if not stale_count and not warning_count:
        print("  ✅ No stale accounts detected")

    return stale_results


def main():
    parser = argparse.ArgumentParser(description="Enterprise IAM Automation Framework")
    parser.add_argument(
        "--action", choices=["provision", "certify", "sod", "stale"],
        help="Run a specific workflow (default: run all)",
    )
    parser.add_argument(
        "--config", default=CONFIG_PATH,
        help=f"Path to IAM config (default: {CONFIG_PATH})",
    )
    parser.add_argument(
        "--role-mappings", default=ROLE_MAPPINGS_PATH,
        help=f"Path to role mappings (default: {ROLE_MAPPINGS_PATH})",
    )
    parser.add_argument(
        "--data-dir", default=DATA_DIR,
        help=f"Path to data directory (default: {DATA_DIR})",
    )
    parser.add_argument(
        "--output", default="reports_output",
        help="Output directory for reports (default: reports_output)",
    )
    parser.add_argument(
        "--campaign", default=None,
        help="Certification campaign name (e.g., Q1-2026)",
    )
    args = parser.parse_args()

    print("=" * 60)
    print("  Enterprise IAM Automation Framework")
    print(f"  Run: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 60)

    workflows_run = 0

    if args.action is None or args.action == "provision":
        run_provisioning(args)
        workflows_run += 1

    if args.action is None or args.action == "certify":
        run_certification(args)
        workflows_run += 1

    if args.action is None or args.action == "sod":
        run_sod(args)
        workflows_run += 1

    if args.action is None or args.action == "stale":
        run_stale(args)
        workflows_run += 1

    print(f"\n{'=' * 60}")
    print(f"  {workflows_run} workflow(s) completed")
    print("=" * 60)


if __name__ == "__main__":
    main()
