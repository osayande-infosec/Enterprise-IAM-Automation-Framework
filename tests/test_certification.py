"""
Tests — Access Certification
==============================
"""

import os
import sys
import pytest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.certification.entitlement_collector import EntitlementCollector
from src.certification.certification_engine import CertificationEngine
from src.certification.revocation_handler import RevocationHandler
from src.models.iam_models import CertDecision, CheckStatus

DATA_DIR = os.path.join(os.path.dirname(__file__), "..", "data")


@pytest.fixture
def collector():
    return EntitlementCollector(os.path.join(DATA_DIR, "entitlements.csv"))


@pytest.fixture
def cert_engine():
    return CertificationEngine(os.path.join(DATA_DIR, "certification_responses.csv"))


@pytest.fixture
def revocation_handler():
    return RevocationHandler(dry_run=True)


class TestEntitlementCollector:

    def test_load_entitlements(self, collector):
        entitlements = collector.load_entitlements()
        assert len(entitlements) > 0
        assert all(e.employee_id for e in entitlements)

    def test_group_by_user(self, collector):
        grouped = collector.group_by_user()
        assert len(grouped) > 0
        for email, ents in grouped.items():
            assert "@" in email
            assert len(ents) > 0

    def test_group_by_system(self, collector):
        grouped = collector.group_by_system()
        assert "Active Directory" in grouped

    def test_count_summary(self, collector):
        summary = collector.count_summary()
        assert summary["total_entitlements"] > 0
        assert summary["unique_users"] > 0


class TestCertificationEngine:

    def test_load_responses(self, cert_engine):
        responses = cert_engine.load_responses()
        assert len(responses) > 0

    def test_process_campaign(self, cert_engine):
        result = cert_engine.process_campaign("Q1-2026")
        assert result["total_reviews"] > 0
        assert result["certified"] >= 0
        assert result["revoked"] >= 0
        assert result["completion_rate"] >= 0

    def test_revocation_list_includes_pending(self, cert_engine):
        revocations = cert_engine.get_revocation_list("Q1-2026")
        assert len(revocations) > 0
        # Should include both explicit revocations and pending auto-revocations
        decisions = [r.decision for r in revocations]
        assert CertDecision.REVOKE in decisions

    def test_group_by_reviewer(self, cert_engine):
        grouped = cert_engine.group_by_reviewer()
        assert len(grouped) > 0


class TestRevocationHandler:

    def test_process_revocations(self, cert_engine, revocation_handler):
        revocations = cert_engine.get_revocation_list("Q1-2026")
        results = revocation_handler.process_revocations(revocations)
        assert len(results) == len(revocations)
        assert all(r.status == CheckStatus.PASSED for r in results)

    def test_revocation_summary(self, cert_engine, revocation_handler):
        revocations = cert_engine.get_revocation_list("Q1-2026")
        results = revocation_handler.process_revocations(revocations)
        summary = revocation_handler.generate_revocation_summary(results)
        assert summary["total_revocations"] == len(results)
        assert summary["successful"] >= 0
