"""
Tests — Provisioning (HR Sync & AD Provisioner)
================================================
"""

import os
import sys
import pytest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.provisioning.hr_sync import HRSyncEngine
from src.provisioning.ad_provisioner import ADProvisioner
from src.models.iam_models import (
    ProvisionAction, CheckStatus, HRRecord, RoleMapping, UserStatus,
)

DATA_DIR = os.path.join(os.path.dirname(__file__), "..", "data")
CONFIG_DIR = os.path.join(os.path.dirname(__file__), "..", "config")


@pytest.fixture
def sync_engine():
    return HRSyncEngine(
        hr_path=os.path.join(DATA_DIR, "hr_feed.csv"),
        ad_path=os.path.join(DATA_DIR, "ad_users.csv"),
        role_mappings_path=os.path.join(CONFIG_DIR, "role_mappings.json"),
    )


@pytest.fixture
def ad_provisioner():
    return ADProvisioner(dry_run=True)


class TestHRSync:

    def test_load_hr_records(self, sync_engine):
        records = sync_engine.load_hr_records()
        assert len(records) > 0
        assert all(r.employee_id for r in records)
        assert all(r.email for r in records)

    def test_load_ad_users(self, sync_engine):
        users = sync_engine.load_ad_users()
        assert len(users) > 0
        assert all("@" in email for email in users.keys())

    def test_load_role_mappings(self, sync_engine):
        assert len(sync_engine.role_mappings) > 1  # At least one mapping + default
        assert "__default__" in sync_engine.role_mappings

    def test_detect_changes_returns_results(self, sync_engine):
        results = sync_engine.detect_changes()
        assert isinstance(results, list)
        assert len(results) > 0

    def test_detect_joiner(self, sync_engine):
        results = sync_engine.detect_changes()
        joiners = [r for r in results if r.action == ProvisionAction.CREATE]
        assert len(joiners) > 0, "Expected at least one new hire in sample data"

    def test_detect_leaver(self, sync_engine):
        results = sync_engine.detect_changes()
        leavers = [r for r in results if r.action == ProvisionAction.DISABLE]
        assert len(leavers) > 0, "Expected at least one terminated user in sample data"

    def test_detect_mover(self, sync_engine):
        results = sync_engine.detect_changes()
        movers = [r for r in results if r.action == ProvisionAction.MODIFY]
        assert len(movers) > 0, "Expected at least one transfer in sample data"


class TestADProvisioner:

    def test_create_account_dry_run(self, ad_provisioner):
        hr = HRRecord(
            employee_id="EMP-TEST",
            first_name="Test",
            last_name="User",
            email="test.user@contoso.com",
            department="Engineering",
            title="Software Engineer",
            manager_email="manager@contoso.com",
            start_date="2026-02-13",
            status="Active",
            location="New York",
        )
        mapping = RoleMapping(
            hr_title="Software Engineer",
            department="Engineering",
            ad_groups=["GRP-Engineering", "GRP-DevTools"],
        )
        result = ad_provisioner.create_account(hr, mapping)
        assert result.action == ProvisionAction.CREATE
        assert result.status == CheckStatus.PASSED
        assert "DRY RUN" in result.details[0]

    def test_disable_account_dry_run(self, ad_provisioner):
        hr = HRRecord(
            employee_id="EMP-TERM",
            first_name="Term",
            last_name="User",
            email="term.user@contoso.com",
            department="IT",
            title="IT Support Specialist",
            manager_email="manager@contoso.com",
            start_date="2025-01-01",
            status="Terminated",
            location="Chicago",
        )
        result = ad_provisioner.disable_account(hr, ["GRP-IT", "GRP-HelpDesk"])
        assert result.action == ProvisionAction.DISABLE
        assert result.status == CheckStatus.PASSED

    def test_generate_sam(self):
        assert ADProvisioner._generate_sam("Alice", "Johnson") == "ajohnson"
        assert ADProvisioner._generate_sam("Bob", "Smith") == "bsmith"
