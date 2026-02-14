"""
Entitlement Collector
=====================
Gathers all entitlements for users across AD, Entra ID, and application systems
to build a complete access inventory for certification campaigns.
"""

import csv
from pathlib import Path
from typing import Dict, List
from collections import defaultdict

from src.models.iam_models import Entitlement


class EntitlementCollector:
    """Collects and organises user entitlements from multiple sources."""

    def __init__(self, entitlements_path: str):
        self.entitlements_path = Path(entitlements_path)

    def load_entitlements(self) -> List[Entitlement]:
        """Load entitlement records from CSV export."""
        entitlements: List[Entitlement] = []
        with open(self.entitlements_path, newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                entitlements.append(Entitlement(
                    employee_id=row["employee_id"],
                    email=row["email"],
                    entitlement_type=row["entitlement_type"],
                    entitlement_name=row["entitlement_name"],
                    granted_date=row["granted_date"],
                    granted_by=row["granted_by"],
                    last_used=row["last_used"],
                    system=row["system"],
                ))
        return entitlements

    def group_by_user(self) -> Dict[str, List[Entitlement]]:
        """Group entitlements by employee email."""
        entitlements = self.load_entitlements()
        grouped: Dict[str, List[Entitlement]] = defaultdict(list)
        for ent in entitlements:
            grouped[ent.email.lower()].append(ent)
        return grouped

    def group_by_system(self) -> Dict[str, List[Entitlement]]:
        """Group entitlements by target system."""
        entitlements = self.load_entitlements()
        grouped: Dict[str, List[Entitlement]] = defaultdict(list)
        for ent in entitlements:
            grouped[ent.system].append(ent)
        return grouped

    def get_user_entitlements(self, email: str) -> List[Entitlement]:
        """Get all entitlements for a specific user."""
        all_by_user = self.group_by_user()
        return all_by_user.get(email.lower(), [])

    def count_summary(self) -> Dict[str, int]:
        """Return summary counts of entitlements by type and system."""
        entitlements = self.load_entitlements()
        unique_users = set(e.email.lower() for e in entitlements)
        by_type = defaultdict(int)
        by_system = defaultdict(int)
        for e in entitlements:
            by_type[e.entitlement_type] += 1
            by_system[e.system] += 1

        return {
            "total_entitlements": len(entitlements),
            "unique_users": len(unique_users),
            "by_type": dict(by_type),
            "by_system": dict(by_system),
        }
