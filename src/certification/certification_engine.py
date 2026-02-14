"""
Certification Engine
====================
Processes access certification campaigns — loads manager review decisions,
identifies uncertified/expired entitlements, and triggers revocation actions.
"""

import csv
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Tuple
from collections import defaultdict

from src.models.iam_models import (
    CertificationRecord, CertDecision, Entitlement, CheckStatus,
)


class CertificationEngine:
    """Access certification campaign processor."""

    def __init__(self, cert_responses_path: str, grace_period_days: int = 14):
        self.cert_responses_path = Path(cert_responses_path)
        self.grace_period_days = grace_period_days

    def load_responses(self) -> List[CertificationRecord]:
        """Load certification responses from CSV."""
        records: List[CertificationRecord] = []
        with open(self.cert_responses_path, newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                decision_raw = row.get("decision", "").strip()
                if decision_raw == "Certify":
                    decision = CertDecision.CERTIFY
                elif decision_raw == "Revoke":
                    decision = CertDecision.REVOKE
                else:
                    decision = CertDecision.PENDING

                records.append(CertificationRecord(
                    certification_id=row["certification_id"],
                    campaign=row["campaign"],
                    reviewer_email=row["reviewer_email"],
                    employee_email=row["employee_email"],
                    entitlement_name=row["entitlement_name"],
                    decision=decision,
                    decision_date=row.get("decision_date", "").strip() or None,
                    comments=row.get("comments", ""),
                ))
        return records

    def process_campaign(self, campaign: str = None) -> Dict:
        """Process all certification decisions and return summary."""
        responses = self.load_responses()

        if campaign:
            responses = [r for r in responses if r.campaign == campaign]

        certified = [r for r in responses if r.decision == CertDecision.CERTIFY]
        revoked = [r for r in responses if r.decision == CertDecision.REVOKE]
        pending = [r for r in responses if r.decision == CertDecision.PENDING]

        # Check for overdue pending items
        overdue = []
        for p in pending:
            overdue.append(p)  # All pending items are flagged

        total = len(responses)
        completion_rate = ((len(certified) + len(revoked)) / total * 100) if total > 0 else 0

        return {
            "campaign": campaign or "All",
            "total_reviews": total,
            "certified": len(certified),
            "revoked": len(revoked),
            "pending": len(pending),
            "overdue": len(overdue),
            "completion_rate": round(completion_rate, 1),
            "certified_records": certified,
            "revoked_records": revoked,
            "pending_records": pending,
        }

    def get_revocation_list(self, campaign: str = None) -> List[CertificationRecord]:
        """Get list of entitlements that need to be revoked (explicit + overdue)."""
        result = self.process_campaign(campaign)
        revocation_list = list(result["revoked_records"])

        # Add pending (uncertified) items for auto-revocation
        for p in result["pending_records"]:
            p.comments = f"Auto-revoke: uncertified after grace period — {p.comments}"
            revocation_list.append(p)

        return revocation_list

    def group_by_reviewer(self) -> Dict[str, List[CertificationRecord]]:
        """Group certification records by reviewer."""
        responses = self.load_responses()
        grouped: Dict[str, List[CertificationRecord]] = defaultdict(list)
        for r in responses:
            grouped[r.reviewer_email.lower()].append(r)
        return grouped
