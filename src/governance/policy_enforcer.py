"""
Policy Enforcer
================
Real-time policy enforcement for IAM provisioning requests.
Validates that proposed access changes comply with governance policies
before they are applied.
"""

import json
from pathlib import Path
from typing import Dict, List, Optional
from datetime import datetime

from src.models.iam_models import (
    HRRecord, RoleMapping, ProvisioningResult, ProvisionAction,
    CheckStatus, UserStatus,
)


class PolicyEnforcer:
    """Enforces IAM governance policies on provisioning actions."""

    def __init__(self, config_path: str):
        self.config_path = Path(config_path)
        self.config = self._load_config()

    def _load_config(self) -> Dict:
        with open(self.config_path, "r") as f:
            return json.load(f)

    def validate_provisioning(self, hr: HRRecord, mapping: RoleMapping,
                               action: ProvisionAction) -> List[str]:
        """Validate a provisioning action against governance policies.

        Returns:
            List of policy violation messages. Empty list means compliant.
        """
        violations: List[str] = []

        # Policy 1: MFA must be enabled for all new accounts
        if action == ProvisionAction.CREATE:
            if not self.config.get("provisioning", {}).get("enable_mfa", True):
                violations.append("POLICY-001: MFA must be enabled for all new accounts")

        # Policy 2: Service accounts cannot be provisioned via HR feed
        svc_prefixes = self.config.get("stale_account", {}).get("service_account_prefix", [])
        for prefix in svc_prefixes:
            if hr.email.lower().startswith(prefix):
                violations.append(
                    f"POLICY-002: Service account detected ({hr.email}) — "
                    f"cannot provision via HR feed"
                )

        # Policy 3: Terminated users must be disabled, not deleted
        if hr.user_status == UserStatus.TERMINATED and action == ProvisionAction.DELETE:
            violations.append(
                "POLICY-003: Terminated accounts must be disabled (not deleted) "
                "for audit retention"
            )

        # Policy 4: Privileged roles require manager approval
        privileged_roles = {"IT_Admin", "Security_Auditor", "Cloud Application Developer",
                            "User Administrator", "Global Administrator"}
        requested_roles = set(mapping.entra_roles) if mapping else set()
        priv_requested = requested_roles.intersection(privileged_roles)
        if priv_requested:
            violations.append(
                f"POLICY-004: Privileged role(s) requested ({', '.join(priv_requested)}) — "
                f"manager approval required"
            )

        return violations

    def validate_stale_account(self, email: str, last_logon: str,
                                is_service_account: bool = False) -> Optional[str]:
        """Check if an account is stale based on inactivity threshold."""
        stale_cfg = self.config.get("stale_account", {})
        threshold_days = stale_cfg.get("inactive_threshold_days", 90)
        exclude_svc = stale_cfg.get("exclude_service_accounts", True)

        if is_service_account and exclude_svc:
            return None

        try:
            last_login_dt = datetime.strptime(last_logon, "%Y-%m-%d")
            days_inactive = (datetime.now() - last_login_dt).days
        except (ValueError, TypeError):
            return f"Unable to parse last logon date for {email}"

        if days_inactive > threshold_days:
            return (
                f"STALE: {email} — {days_inactive} days inactive "
                f"(threshold: {threshold_days} days)"
            )

        warning_days = stale_cfg.get("warning_threshold_days", 60)
        if days_inactive > warning_days:
            return (
                f"WARNING: {email} — {days_inactive} days inactive "
                f"(approaching {threshold_days}-day threshold)"
            )

        return None

    def detect_stale_accounts(self, ad_users: Dict) -> Dict[str, List]:
        """Scan all AD users for stale accounts."""
        stale_cfg = self.config.get("stale_account", {})
        svc_prefixes = stale_cfg.get("service_account_prefix", [])

        stale = []
        warning = []

        for email, user in ad_users.items():
            is_svc = any(user.samaccountname.startswith(p) for p in svc_prefixes)
            result = self.validate_stale_account(email, user.last_logon, is_svc)
            if result:
                if result.startswith("STALE"):
                    stale.append(result)
                elif result.startswith("WARNING"):
                    warning.append(result)

        return {
            "stale_accounts": stale,
            "warning_accounts": warning,
            "stale_count": len(stale),
            "warning_count": len(warning),
        }
