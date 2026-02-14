"""
HR Feed Sync
=============
Parses HR system exports, detects deltas against Active Directory,
and determines Joiner / Mover / Leaver actions.
"""

import csv
import json
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Tuple

from src.models.iam_models import (
    HRRecord, ADUser, RoleMapping, ProvisionAction,
    ProvisioningResult, CheckStatus, UserStatus,
)


class HRSyncEngine:
    """Compare HR feed against AD to detect provisioning actions."""

    def __init__(self, hr_path: str, ad_path: str, role_mappings_path: str):
        self.hr_path = Path(hr_path)
        self.ad_path = Path(ad_path)
        self.role_mappings = self._load_role_mappings(role_mappings_path)

    # ── Data Loading ──

    def _load_role_mappings(self, path: str) -> Dict[str, RoleMapping]:
        with open(path, "r") as f:
            data = json.load(f)
        mappings = {}
        for m in data.get("mappings", []):
            mappings[m["hr_title"]] = RoleMapping(
                hr_title=m["hr_title"],
                department=m["department"],
                ad_groups=m.get("ad_groups", []),
                entra_roles=m.get("entra_roles", []),
                app_entitlements=m.get("app_entitlements", []),
                license=m.get("license", "ENTERPRISEPACK"),
            )
        default = data.get("default_mapping", {})
        mappings["__default__"] = RoleMapping(
            hr_title="Default",
            department="",
            ad_groups=default.get("ad_groups", []),
            entra_roles=default.get("entra_roles", []),
            app_entitlements=default.get("app_entitlements", []),
            license=default.get("license", "ENTERPRISEPACK"),
        )
        return mappings

    def load_hr_records(self) -> List[HRRecord]:
        records = []
        with open(self.hr_path, newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                records.append(HRRecord(
                    employee_id=row["employee_id"],
                    first_name=row["first_name"],
                    last_name=row["last_name"],
                    email=row["email"],
                    department=row["department"],
                    title=row["title"],
                    manager_email=row["manager_email"],
                    start_date=row["start_date"],
                    status=row["status"],
                    location=row["location"],
                ))
        return records

    def load_ad_users(self) -> Dict[str, ADUser]:
        users: Dict[str, ADUser] = {}
        with open(self.ad_path, newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                groups = [g.strip() for g in row.get("groups", "").split(";") if g.strip()]
                user = ADUser(
                    samaccountname=row["samaccountname"],
                    display_name=row["display_name"],
                    email=row["email"],
                    department=row["department"],
                    title=row["title"],
                    enabled=row["enabled"].strip().lower() == "true",
                    last_logon=row["last_logon"],
                    created_date=row["created_date"],
                    groups=groups,
                )
                users[user.email.lower()] = user
        return users

    # ── Delta Detection ──

    def detect_changes(self) -> List[ProvisioningResult]:
        """Compare HR feed against AD and return required provisioning actions."""
        hr_records = self.load_hr_records()
        ad_users = self.load_ad_users()
        results: List[ProvisioningResult] = []

        for hr in hr_records:
            email_key = hr.email.lower()
            ad_user = ad_users.get(email_key)
            mapping = self.role_mappings.get(hr.title, self.role_mappings["__default__"])

            if hr.user_status == UserStatus.TERMINATED:
                results.append(self._handle_leaver(hr, ad_user))
            elif hr.user_status == UserStatus.TRANSFER:
                results.append(self._handle_mover(hr, ad_user, mapping))
            elif ad_user is None:
                results.append(self._handle_joiner(hr, mapping))
            else:
                result = self._handle_existing(hr, ad_user, mapping)
                if result:
                    results.append(result)

        return results

    # ── Action Handlers ──

    def _handle_joiner(self, hr: HRRecord, mapping: RoleMapping) -> ProvisioningResult:
        details = [
            f"Create AD account for {hr.display_name}",
            f"Department: {hr.department}",
            f"Title: {hr.title}",
            f"Assign AD groups: {', '.join(mapping.ad_groups)}",
            f"Assign Entra roles: {', '.join(mapping.entra_roles) or 'None'}",
            f"Assign app entitlements: {', '.join(mapping.app_entitlements)}",
            f"License: {mapping.license}",
        ]
        return ProvisioningResult(
            employee_id=hr.employee_id,
            email=hr.email,
            action=ProvisionAction.CREATE,
            status=CheckStatus.PASSED,
            message=f"New hire — {hr.display_name} ({hr.title})",
            details=details,
        )

    def _handle_leaver(self, hr: HRRecord, ad_user) -> ProvisioningResult:
        details = [f"Disable account for {hr.display_name}"]
        if ad_user:
            details.append(f"Remove from groups: {', '.join(ad_user.groups)}")
            details.append("Revoke all application entitlements")
            details.append("Convert mailbox to shared")
        else:
            details.append("No AD account found — may already be removed")
        return ProvisioningResult(
            employee_id=hr.employee_id,
            email=hr.email,
            action=ProvisionAction.DISABLE,
            status=CheckStatus.PASSED,
            message=f"Terminated — {hr.display_name}",
            details=details,
        )

    def _handle_mover(self, hr: HRRecord, ad_user, mapping: RoleMapping) -> ProvisioningResult:
        details = [f"Transfer detected for {hr.display_name}"]
        if ad_user:
            old_groups = set(ad_user.groups)
            new_groups = set(mapping.ad_groups)
            to_add = new_groups - old_groups
            to_remove = old_groups - new_groups
            if to_add:
                details.append(f"Add groups: {', '.join(to_add)}")
            if to_remove:
                details.append(f"Remove groups: {', '.join(to_remove)}")
            details.append(f"Update title: {ad_user.title} → {hr.title}")
            details.append(f"Update department: {ad_user.department} → {hr.department}")
        else:
            details.append("No AD account — creating new account")

        return ProvisioningResult(
            employee_id=hr.employee_id,
            email=hr.email,
            action=ProvisionAction.MODIFY,
            status=CheckStatus.PASSED,
            message=f"Transfer — {hr.display_name} → {hr.department}/{hr.title}",
            details=details,
        )

    def _handle_existing(self, hr: HRRecord, ad_user: ADUser, mapping: RoleMapping):
        """Check if an existing user needs role/group updates."""
        expected_groups = set(mapping.ad_groups)
        current_groups = set(ad_user.groups)
        missing_groups = expected_groups - current_groups

        if missing_groups or ad_user.title != hr.title or ad_user.department != hr.department:
            details = []
            if missing_groups:
                details.append(f"Missing groups: {', '.join(missing_groups)}")
            if ad_user.title != hr.title:
                details.append(f"Title mismatch: AD='{ad_user.title}' HR='{hr.title}'")
            if ad_user.department != hr.department:
                details.append(f"Department mismatch: AD='{ad_user.department}' HR='{hr.department}'")
            return ProvisioningResult(
                employee_id=hr.employee_id,
                email=hr.email,
                action=ProvisionAction.MODIFY,
                status=CheckStatus.WARNING,
                message=f"Drift detected — {hr.display_name}",
                details=details,
            )
        return None
