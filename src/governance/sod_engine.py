"""
Segregation of Duties Engine
==============================
Detects toxic role combinations and SoD violations by comparing user entitlements
against configurable conflict rules.
"""

import json
from pathlib import Path
from typing import Dict, List
from collections import defaultdict

from src.models.iam_models import (
    SoDViolation, SoDSeverity, Entitlement, CheckStatus,
)


class SoDEngine:
    """Evaluates user entitlements against segregation of duties rules."""

    def __init__(self, config_path: str):
        self.config_path = Path(config_path)
        self.rules = self._load_rules()

    def _load_rules(self) -> List[Dict]:
        """Load SoD rules from config file."""
        with open(self.config_path, "r") as f:
            config = json.load(f)
        return config.get("sod_rules", [])

    def check_user(self, employee_id: str, email: str,
                   entitlements: List[Entitlement]) -> List[SoDViolation]:
        """Check a single user's entitlements against all SoD rules."""
        violations: List[SoDViolation] = []

        # Build set of user's entitlement names (groups + app roles)
        user_roles = set()
        for ent in entitlements:
            user_roles.add(ent.entitlement_name)
            # Also add the group name without prefix for matching
            if ent.entitlement_name.startswith("GRP-"):
                user_roles.add(ent.entitlement_name.replace("GRP-", "").replace("-", "_"))

        for rule in self.rules:
            conflicting = set(rule.get("conflicting_roles", []))
            matches = conflicting.intersection(user_roles)

            if len(matches) >= 2:
                severity_str = rule.get("severity", "medium")
                try:
                    severity = SoDSeverity(severity_str)
                except ValueError:
                    severity = SoDSeverity.MEDIUM

                violations.append(SoDViolation(
                    rule_id=rule["rule_id"],
                    rule_name=rule["name"],
                    employee_id=employee_id,
                    email=email,
                    conflicting_roles=list(matches),
                    severity=severity,
                    compensating_control=rule.get("compensating_control", ""),
                ))

        return violations

    def check_all_users(self, entitlements_by_user: Dict[str, List[Entitlement]],
                        user_id_map: Dict[str, str] = None) -> List[SoDViolation]:
        """Check all users against SoD rules.

        Args:
            entitlements_by_user: Dict mapping email → list of Entitlement objects.
            user_id_map: Optional dict mapping email → employee_id.
        """
        all_violations: List[SoDViolation] = []
        user_id_map = user_id_map or {}

        for email, entitlements in entitlements_by_user.items():
            emp_id = user_id_map.get(email, entitlements[0].employee_id if entitlements else "")
            violations = self.check_user(emp_id, email, entitlements)
            all_violations.extend(violations)

        return all_violations

    def summary(self, violations: List[SoDViolation]) -> Dict:
        """Generate a summary of SoD check results."""
        by_severity = defaultdict(int)
        for v in violations:
            by_severity[v.severity.value] += 1

        return {
            "total_violations": len(violations),
            "by_severity": dict(by_severity),
            "critical": by_severity.get("critical", 0),
            "high": by_severity.get("high", 0),
            "medium": by_severity.get("medium", 0),
            "low": by_severity.get("low", 0),
            "affected_users": len(set(v.email for v in violations)),
        }
