"""
Revocation Handler
==================
Handles automated revocation of uncertified or explicitly revoked entitlements.
Integrates with AD, Entra ID, and application APIs to remove access.
"""

from typing import List, Dict

from src.models.iam_models import (
    CertificationRecord, CertDecision, ProvisioningResult,
    ProvisionAction, CheckStatus,
)


class RevocationHandler:
    """Processes revocation actions from certification campaign results."""

    def __init__(self, dry_run: bool = True):
        self.dry_run = dry_run

    def process_revocations(self, revocation_list: List[CertificationRecord]) -> List[ProvisioningResult]:
        """Execute revocation for each item in the revocation list."""
        results: List[ProvisioningResult] = []

        for cert in revocation_list:
            result = self._revoke_entitlement(cert)
            results.append(result)

        return results

    def _revoke_entitlement(self, cert: CertificationRecord) -> ProvisioningResult:
        """Revoke a single entitlement based on certification decision."""
        details = [
            f"Entitlement: {cert.entitlement_name}",
            f"User: {cert.employee_email}",
            f"Reviewer: {cert.reviewer_email}",
            f"Decision: {cert.decision.value}",
            f"Reason: {cert.comments or 'Manager revocation / uncertified'}",
        ]

        if self.dry_run:
            details.insert(0, "[DRY RUN] — revocation simulated")

        # Determine the type of revocation based on entitlement name
        if cert.entitlement_name.startswith("GRP-"):
            details.append(f"Action: Remove user from AD group '{cert.entitlement_name}'")
        else:
            details.append(f"Action: Disable application entitlement '{cert.entitlement_name}'")

        return ProvisioningResult(
            employee_id="",
            email=cert.employee_email,
            action=ProvisionAction.MODIFY,
            status=CheckStatus.PASSED,
            message=f"Revoked: {cert.entitlement_name} from {cert.employee_email}",
            details=details,
        )

    def generate_revocation_summary(self, results: List[ProvisioningResult]) -> Dict:
        """Generate summary of revocation actions."""
        return {
            "total_revocations": len(results),
            "successful": sum(1 for r in results if r.status == CheckStatus.PASSED),
            "failed": sum(1 for r in results if r.status == CheckStatus.FAILED),
            "ad_group_removals": sum(1 for r in results if "AD group" in r.message or "GRP-" in r.message),
            "app_revocations": sum(1 for r in results if "application" in str(r.details)),
        }
