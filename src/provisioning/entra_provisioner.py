"""
Entra ID (Azure AD) Provisioner
================================
REST API integration with Microsoft Graph for Entra ID user lifecycle management.
Uses MSAL for authentication and requests for Graph API calls.
"""

import json
from typing import Dict, List, Optional

from src.models.iam_models import (
    HRRecord, RoleMapping, ProvisioningResult, ProvisionAction, CheckStatus,
)

# In production, uncomment and configure MSAL + requests:
# import msal
# import requests

GRAPH_BASE = "https://graph.microsoft.com/v1.0"


class EntraProvisioner:
    """Manages Entra ID (Azure AD) user lifecycle via Microsoft Graph API."""

    def __init__(self, tenant_id: str, client_id: str, client_secret: str = "",
                 dry_run: bool = True):
        self.tenant_id = tenant_id
        self.client_id = client_id
        self.client_secret = client_secret
        self.dry_run = dry_run
        self._token: Optional[str] = None

    # ── Authentication ──

    def _get_access_token(self) -> str:
        """Acquire an OAuth2 token using MSAL client credentials flow."""
        if self._token:
            return self._token

        # In production:
        # app = msal.ConfidentialClientApplication(
        #     self.client_id,
        #     authority=f"https://login.microsoftonline.com/{self.tenant_id}",
        #     client_credential=self.client_secret,
        # )
        # result = app.acquire_token_for_client(scopes=["https://graph.microsoft.com/.default"])
        # self._token = result.get("access_token", "")

        self._token = "SIMULATED_TOKEN"
        return self._token

    def _headers(self) -> Dict[str, str]:
        return {
            "Authorization": f"Bearer {self._get_access_token()}",
            "Content-Type": "application/json",
        }

    # ── User Lifecycle ──

    def create_user(self, hr: HRRecord, mapping: RoleMapping) -> ProvisioningResult:
        """Create a new user in Entra ID via Graph API."""
        payload = {
            "accountEnabled": True,
            "displayName": hr.display_name,
            "mailNickname": hr.email.split("@")[0],
            "userPrincipalName": hr.email,
            "givenName": hr.first_name,
            "surname": hr.last_name,
            "department": hr.department,
            "jobTitle": hr.title,
            "passwordProfile": {
                "forceChangePasswordNextSignIn": True,
                "password": "TempP@ss123!",
            },
        }

        details = [
            f"Entra ID user: {hr.email}",
            f"Display name: {hr.display_name}",
            f"Department: {hr.department}",
            f"Roles to assign: {', '.join(mapping.entra_roles) or 'None'}",
            f"License: {mapping.license}",
        ]

        if self.dry_run:
            details.insert(0, "[DRY RUN] — Graph API call simulated")
            return ProvisioningResult(
                employee_id=hr.employee_id,
                email=hr.email,
                action=ProvisionAction.CREATE,
                status=CheckStatus.PASSED,
                message=f"Would create Entra ID user: {hr.email}",
                details=details,
            )

        # In production:
        # response = requests.post(f"{GRAPH_BASE}/users", headers=self._headers(), json=payload)
        # success = response.status_code == 201

        return ProvisioningResult(
            employee_id=hr.employee_id,
            email=hr.email,
            action=ProvisionAction.CREATE,
            status=CheckStatus.PASSED,
            message=f"Entra ID user created: {hr.email}",
            details=details,
        )

    def disable_user(self, hr: HRRecord) -> ProvisioningResult:
        """Disable a user in Entra ID (set accountEnabled=false)."""
        payload = {"accountEnabled": False}

        details = [
            f"Disabling Entra ID user: {hr.email}",
            "Revoking all sign-in sessions",
            "Removing directory role assignments",
        ]

        if self.dry_run:
            details.insert(0, "[DRY RUN] — Graph API call simulated")

        return ProvisioningResult(
            employee_id=hr.employee_id,
            email=hr.email,
            action=ProvisionAction.DISABLE,
            status=CheckStatus.PASSED,
            message=f"Entra ID user {'would be ' if self.dry_run else ''}disabled: {hr.email}",
            details=details,
        )

    def update_user(self, hr: HRRecord, updates: Dict[str, str]) -> ProvisioningResult:
        """Update user attributes in Entra ID."""
        details = [f"Updating Entra ID user: {hr.email}"]
        for key, value in updates.items():
            details.append(f"  {key}: {value}")

        if self.dry_run:
            details.insert(0, "[DRY RUN] — Graph API call simulated")

        return ProvisioningResult(
            employee_id=hr.employee_id,
            email=hr.email,
            action=ProvisionAction.MODIFY,
            status=CheckStatus.PASSED,
            message=f"Entra ID user updated: {hr.email}",
            details=details,
        )

    def assign_license(self, email: str, sku: str) -> bool:
        """Assign a license SKU to a user."""
        if self.dry_run:
            return True
        # In production:
        # payload = {"addLicenses": [{"skuId": sku}], "removeLicenses": []}
        # response = requests.post(
        #     f"{GRAPH_BASE}/users/{email}/assignLicense",
        #     headers=self._headers(), json=payload,
        # )
        # return response.status_code == 200
        return True

    def revoke_sessions(self, email: str) -> bool:
        """Revoke all active sign-in sessions for a user."""
        if self.dry_run:
            return True
        # In production:
        # response = requests.post(
        #     f"{GRAPH_BASE}/users/{email}/revokeSignInSessions",
        #     headers=self._headers(),
        # )
        # return response.status_code == 200
        return True
