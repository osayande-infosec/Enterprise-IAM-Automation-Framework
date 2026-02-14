"""
IAM Data Models
===============
Core dataclasses for identity, entitlement, and certification objects.
"""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import List, Optional


class UserStatus(Enum):
    ACTIVE = "Active"
    TERMINATED = "Terminated"
    TRANSFER = "Transfer"
    SUSPENDED = "Suspended"


class ProvisionAction(Enum):
    CREATE = "create"
    MODIFY = "modify"
    DISABLE = "disable"
    DELETE = "delete"
    SKIP = "skip"


class CertDecision(Enum):
    CERTIFY = "Certify"
    REVOKE = "Revoke"
    PENDING = "Pending"


class SoDSeverity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class CheckStatus(Enum):
    PASSED = "passed"
    FAILED = "failed"
    WARNING = "warning"
    SKIPPED = "skipped"


@dataclass
class HRRecord:
    """Represents a single HR system employee record."""
    employee_id: str
    first_name: str
    last_name: str
    email: str
    department: str
    title: str
    manager_email: str
    start_date: str
    status: str
    location: str

    @property
    def display_name(self) -> str:
        return f"{self.first_name} {self.last_name}"

    @property
    def user_status(self) -> UserStatus:
        try:
            return UserStatus(self.status)
        except ValueError:
            return UserStatus.ACTIVE


@dataclass
class ADUser:
    """Represents an Active Directory user account."""
    samaccountname: str
    display_name: str
    email: str
    department: str
    title: str
    enabled: bool
    last_logon: str
    created_date: str
    groups: List[str] = field(default_factory=list)


@dataclass
class Entitlement:
    """Represents a single access entitlement assigned to a user."""
    employee_id: str
    email: str
    entitlement_type: str
    entitlement_name: str
    granted_date: str
    granted_by: str
    last_used: str
    system: str


@dataclass
class RoleMapping:
    """Maps an HR title to target system roles and entitlements."""
    hr_title: str
    department: str
    ad_groups: List[str] = field(default_factory=list)
    entra_roles: List[str] = field(default_factory=list)
    app_entitlements: List[str] = field(default_factory=list)
    license: str = "ENTERPRISEPACK"


@dataclass
class ProvisioningResult:
    """Result of a single provisioning action."""
    employee_id: str
    email: str
    action: ProvisionAction
    status: CheckStatus
    message: str
    details: List[str] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())


@dataclass
class CertificationRecord:
    """Represents a single access certification decision."""
    certification_id: str
    campaign: str
    reviewer_email: str
    employee_email: str
    entitlement_name: str
    decision: CertDecision
    decision_date: Optional[str] = None
    comments: str = ""


@dataclass
class SoDViolation:
    """Represents a segregation of duties violation."""
    rule_id: str
    rule_name: str
    employee_id: str
    email: str
    conflicting_roles: List[str] = field(default_factory=list)
    severity: SoDSeverity = SoDSeverity.MEDIUM
    compensating_control: str = ""


@dataclass
class WorkflowReport:
    """Aggregated report for an IAM automation workflow run."""
    workflow_name: str
    start_time: str
    end_time: Optional[str] = None
    results: List[ProvisioningResult] = field(default_factory=list)
    certifications: List[CertificationRecord] = field(default_factory=list)
    sod_violations: List[SoDViolation] = field(default_factory=list)
    summary: dict = field(default_factory=dict)

    def add_result(self, result: ProvisioningResult):
        self.results.append(result)

    def add_certification(self, cert: CertificationRecord):
        self.certifications.append(cert)

    def add_sod_violation(self, violation: SoDViolation):
        self.sod_violations.append(violation)

    def compute_summary(self) -> dict:
        self.summary = {
            "total_actions": len(self.results),
            "created": sum(1 for r in self.results if r.action == ProvisionAction.CREATE),
            "modified": sum(1 for r in self.results if r.action == ProvisionAction.MODIFY),
            "disabled": sum(1 for r in self.results if r.action == ProvisionAction.DISABLE),
            "skipped": sum(1 for r in self.results if r.action == ProvisionAction.SKIP),
            "passed": sum(1 for r in self.results if r.status == CheckStatus.PASSED),
            "failed": sum(1 for r in self.results if r.status == CheckStatus.FAILED),
            "warnings": sum(1 for r in self.results if r.status == CheckStatus.WARNING),
            "certifications_total": len(self.certifications),
            "certified": sum(1 for c in self.certifications if c.decision == CertDecision.CERTIFY),
            "revoked": sum(1 for c in self.certifications if c.decision == CertDecision.REVOKE),
            "pending": sum(1 for c in self.certifications if c.decision == CertDecision.PENDING),
            "sod_violations": len(self.sod_violations),
            "sod_critical": sum(1 for s in self.sod_violations if s.severity == SoDSeverity.CRITICAL),
        }
        self.end_time = datetime.now().isoformat()
        return self.summary
