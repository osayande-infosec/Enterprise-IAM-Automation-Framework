"""
IAM Governance Report Generator
================================
Generates Markdown and HTML audit reports for provisioning, certification,
and SoD workflows.
"""

import os
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from src.models.iam_models import (
    WorkflowReport, ProvisioningResult, CertificationRecord, SoDViolation,
    ProvisionAction, CheckStatus, CertDecision, SoDSeverity,
)

STATUS_ICON = {
    CheckStatus.PASSED: "✅",
    CheckStatus.FAILED: "🔴",
    CheckStatus.WARNING: "⚠️",
    CheckStatus.SKIPPED: "⏭️",
}


class IAMReportGenerator:
    """Generates governance audit reports in Markdown and HTML formats."""

    def __init__(self, output_dir: str = "reports_output"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate_provisioning_report(self, results: List[ProvisioningResult],
                                      title: str = "Provisioning Report") -> str:
        """Generate a Markdown provisioning audit report."""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        lines = [
            f"# {title}",
            f"**Generated:** {timestamp}",
            "",
            "## Summary",
            "",
            f"| Metric | Count |",
            f"|---|---|",
            f"| Total Actions | {len(results)} |",
            f"| Created | {sum(1 for r in results if r.action == ProvisionAction.CREATE)} |",
            f"| Modified | {sum(1 for r in results if r.action == ProvisionAction.MODIFY)} |",
            f"| Disabled | {sum(1 for r in results if r.action == ProvisionAction.DISABLE)} |",
            f"| Passed | {sum(1 for r in results if r.status == CheckStatus.PASSED)} |",
            f"| Warnings | {sum(1 for r in results if r.status == CheckStatus.WARNING)} |",
            f"| Failed | {sum(1 for r in results if r.status == CheckStatus.FAILED)} |",
            "",
            "## Details",
            "",
        ]

        for r in results:
            icon = STATUS_ICON.get(r.status, "❓")
            lines.append(f"### {icon} {r.email} — {r.action.value.upper()}")
            lines.append(f"- **Employee ID:** {r.employee_id}")
            lines.append(f"- **Message:** {r.message}")
            lines.append(f"- **Timestamp:** {r.timestamp}")
            if r.details:
                lines.append("- **Details:**")
                for d in r.details:
                    lines.append(f"  - {d}")
            lines.append("")

        content = "\n".join(lines)
        filepath = self.output_dir / f"provisioning_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
        filepath.write_text(content, encoding="utf-8")
        return str(filepath)

    def generate_certification_report(self, campaign_results: Dict,
                                       revocation_results: List[ProvisioningResult] = None) -> str:
        """Generate a Markdown access certification report."""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cr = campaign_results

        lines = [
            f"# Access Certification Report — {cr.get('campaign', 'Unknown')}",
            f"**Generated:** {timestamp}",
            "",
            "## Campaign Summary",
            "",
            f"| Metric | Count |",
            f"|---|---|",
            f"| Total Reviews | {cr['total_reviews']} |",
            f"| Certified | {cr['certified']} |",
            f"| Revoked | {cr['revoked']} |",
            f"| Pending | {cr['pending']} |",
            f"| Completion Rate | {cr['completion_rate']}% |",
            "",
        ]

        if cr.get("revoked_records"):
            lines.append("## Revocations")
            lines.append("")
            for rec in cr["revoked_records"]:
                lines.append(f"- **{rec.employee_email}** — {rec.entitlement_name}")
                lines.append(f"  - Reviewer: {rec.reviewer_email}")
                lines.append(f"  - Reason: {rec.comments}")
            lines.append("")

        if cr.get("pending_records"):
            lines.append("## Pending (Overdue)")
            lines.append("")
            for rec in cr["pending_records"]:
                lines.append(f"- ⚠️ **{rec.employee_email}** — {rec.entitlement_name}")
                lines.append(f"  - Reviewer: {rec.reviewer_email}")
                lines.append(f"  - Status: Awaiting response — auto-revoke pending")
            lines.append("")

        if revocation_results:
            lines.append("## Revocation Execution")
            lines.append("")
            for r in revocation_results:
                icon = STATUS_ICON.get(r.status, "❓")
                lines.append(f"- {icon} {r.message}")
            lines.append("")

        content = "\n".join(lines)
        filepath = self.output_dir / f"certification_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
        filepath.write_text(content, encoding="utf-8")
        return str(filepath)

    def generate_sod_report(self, violations: List[SoDViolation],
                             summary: Dict) -> str:
        """Generate a Markdown SoD violations report."""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        sev_icon = {
            SoDSeverity.CRITICAL: "🔴",
            SoDSeverity.HIGH: "🟠",
            SoDSeverity.MEDIUM: "🟡",
            SoDSeverity.LOW: "🟢",
        }

        lines = [
            "# Segregation of Duties Report",
            f"**Generated:** {timestamp}",
            "",
            "## Summary",
            "",
            f"| Metric | Count |",
            f"|---|---|",
            f"| Total Violations | {summary['total_violations']} |",
            f"| Critical | {summary['critical']} |",
            f"| High | {summary['high']} |",
            f"| Medium | {summary['medium']} |",
            f"| Low | {summary['low']} |",
            f"| Affected Users | {summary['affected_users']} |",
            "",
        ]

        if violations:
            lines.append("## Violations")
            lines.append("")
            for v in violations:
                icon = sev_icon.get(v.severity, "❓")
                lines.append(f"### {icon} {v.rule_id}: {v.rule_name}")
                lines.append(f"- **User:** {v.email} ({v.employee_id})")
                lines.append(f"- **Conflicting Roles:** {', '.join(v.conflicting_roles)}")
                lines.append(f"- **Severity:** {v.severity.value}")
                lines.append(f"- **Compensating Control:** {v.compensating_control or 'None defined'}")
                lines.append("")

        content = "\n".join(lines)
        filepath = self.output_dir / f"sod_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
        filepath.write_text(content, encoding="utf-8")
        return str(filepath)

    def generate_html_report(self, markdown_path: str) -> str:
        """Convert Markdown report to basic HTML."""
        md_content = Path(markdown_path).read_text(encoding="utf-8")

        html_lines = [
            "<!DOCTYPE html>",
            "<html><head>",
            "<meta charset='utf-8'>",
            "<title>IAM Governance Report</title>",
            "<style>",
            "  body { font-family: 'Segoe UI', Arial, sans-serif; margin: 40px; background: #f9f9f9; }",
            "  h1 { color: #1a3a5c; border-bottom: 2px solid #1a3a5c; padding-bottom: 10px; }",
            "  h2 { color: #2d5986; margin-top: 30px; }",
            "  h3 { color: #3d7ab5; }",
            "  table { border-collapse: collapse; margin: 10px 0; }",
            "  th, td { border: 1px solid #ddd; padding: 8px 12px; text-align: left; }",
            "  th { background: #1a3a5c; color: white; }",
            "  tr:nth-child(even) { background: #f2f2f2; }",
            "  ul { line-height: 1.8; }",
            "  .pass { color: #28a745; }  .fail { color: #dc3545; }  .warn { color: #ffc107; }",
            "</style>",
            "</head><body>",
        ]

        # Simple Markdown-to-HTML conversion
        for line in md_content.split("\n"):
            if line.startswith("### "):
                html_lines.append(f"<h3>{line[4:]}</h3>")
            elif line.startswith("## "):
                html_lines.append(f"<h2>{line[3:]}</h2>")
            elif line.startswith("# "):
                html_lines.append(f"<h1>{line[2:]}</h1>")
            elif line.startswith("| ") and "---|" not in line:
                cells = [c.strip() for c in line.split("|")[1:-1]]
                tag = "th" if line == md_content.split("\n")[5] else "td"  # rough heuristic
                row = "".join(f"<{tag}>{c}</{tag}>" for c in cells)
                html_lines.append(f"<tr>{row}</tr>")
            elif line.startswith("- "):
                html_lines.append(f"<li>{line[2:]}</li>")
            elif line.startswith("**"):
                html_lines.append(f"<p><strong>{line}</strong></p>")
            elif line.strip():
                html_lines.append(f"<p>{line}</p>")

        html_lines.append("</body></html>")
        html_path = markdown_path.replace(".md", ".html")
        Path(html_path).write_text("\n".join(html_lines), encoding="utf-8")
        return html_path
