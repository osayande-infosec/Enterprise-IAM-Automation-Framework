"""
Active Directory Provisioner
=============================
Simulates AD account provisioning actions (create, modify, disable).
In production, replace simulation calls with actual AD PowerShell or LDAP commands.
"""

import subprocess
import json
from typing import List, Optional

from src.models.iam_models import (
    HRRecord, RoleMapping, ProvisioningResult, ProvisionAction, CheckStatus,
)


class ADProvisioner:
    """Manages Active Directory account lifecycle actions."""

    def __init__(self, ou_base: str = "OU=Users,DC=contoso,DC=com", dry_run: bool = True):
        self.ou_base = ou_base
        self.dry_run = dry_run

    def create_account(self, hr: HRRecord, mapping: RoleMapping) -> ProvisioningResult:
        """Create a new AD account from HR record."""
        sam = self._generate_sam(hr.first_name, hr.last_name)
        upn = hr.email

        details = [
            f"SAMAccountName: {sam}",
            f"UPN: {upn}",
            f"OU: {self.ou_base}",
            f"Department: {hr.department}",
            f"Title: {hr.title}",
            f"Manager: {hr.manager_email}",
            f"Groups: {', '.join(mapping.ad_groups)}",
        ]

        if self.dry_run:
            details.insert(0, "[DRY RUN] — no changes applied")
            return ProvisioningResult(
                employee_id=hr.employee_id,
                email=hr.email,
                action=ProvisionAction.CREATE,
                status=CheckStatus.PASSED,
                message=f"Would create AD account: {sam}",
                details=details,
            )

        # In production: invoke PowerShell New-ADUser or LDAP create
        ps_command = self._build_create_command(hr, sam, mapping)
        success = self._invoke_powershell(ps_command)

        return ProvisioningResult(
            employee_id=hr.employee_id,
            email=hr.email,
            action=ProvisionAction.CREATE,
            status=CheckStatus.PASSED if success else CheckStatus.FAILED,
            message=f"AD account {'created' if success else 'FAILED to create'}: {sam}",
            details=details,
        )

    def modify_account(self, hr: HRRecord, changes: List[str]) -> ProvisioningResult:
        """Modify an existing AD account (groups, attributes)."""
        details = [f"Modifying account for {hr.display_name}"] + changes

        if self.dry_run:
            details.insert(0, "[DRY RUN] — no changes applied")

        return ProvisioningResult(
            employee_id=hr.employee_id,
            email=hr.email,
            action=ProvisionAction.MODIFY,
            status=CheckStatus.PASSED,
            message=f"AD account updated: {hr.email}",
            details=details,
        )

    def disable_account(self, hr: HRRecord, groups_to_remove: List[str]) -> ProvisioningResult:
        """Disable an AD account and remove group memberships."""
        details = [
            f"Disabling account for {hr.display_name}",
            f"Removing from groups: {', '.join(groups_to_remove) if groups_to_remove else 'N/A'}",
            "Moving to Disabled OU",
            "Setting description: Terminated on " + hr.start_date,
        ]

        if self.dry_run:
            details.insert(0, "[DRY RUN] — no changes applied")

        return ProvisioningResult(
            employee_id=hr.employee_id,
            email=hr.email,
            action=ProvisionAction.DISABLE,
            status=CheckStatus.PASSED,
            message=f"AD account disabled: {hr.email}",
            details=details,
        )

    # ── Helpers ──

    @staticmethod
    def _generate_sam(first_name: str, last_name: str) -> str:
        """Generate SAMAccountName from first initial + last name."""
        return (first_name[0] + last_name).lower()[:20]

    def _build_create_command(self, hr: HRRecord, sam: str, mapping: RoleMapping) -> str:
        """Build PowerShell New-ADUser command string."""
        return (
            f"New-ADUser -Name '{hr.display_name}' "
            f"-SamAccountName '{sam}' "
            f"-UserPrincipalName '{hr.email}' "
            f"-GivenName '{hr.first_name}' "
            f"-Surname '{hr.last_name}' "
            f"-Department '{hr.department}' "
            f"-Title '{hr.title}' "
            f"-Path '{self.ou_base}' "
            f"-Enabled $true "
            f"-AccountPassword (ConvertTo-SecureString 'TempP@ss123!' -AsPlainText -Force) "
            f"-ChangePasswordAtLogon $true"
        )

    def _invoke_powershell(self, command: str) -> bool:
        """Execute a PowerShell command. Returns True on success."""
        try:
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", command],
                capture_output=True, text=True, timeout=60,
            )
            return result.returncode == 0
        except Exception:
            return False
