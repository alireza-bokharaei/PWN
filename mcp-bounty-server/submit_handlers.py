"""Report submission handlers for each platform.

Handles the platform-specific API calls for creating reports.
Each handler takes a ReportSubmission and returns a SubmissionResult.
"""

import json
from base64 import b64encode
from pathlib import Path
from typing import Optional
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from urllib.parse import quote

from models import Platform, Severity
from submissions import (
    ReportSubmission, SubmissionResult,
    H1_WEAKNESS_MAP, BC_VRT_MAP, SEVERITY_TO_H1,
    format_h1_report_body, format_bc_report_body, format_generic_report_body,
)


def _post_json(url: str, headers: dict, body: dict, timeout: int = 30) -> dict:
    data = json.dumps(body).encode()
    req = Request(url, data=data, headers={**headers, "Content-Type": "application/json"}, method="POST")
    try:
        with urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode())
    except HTTPError as e:
        error_body = e.read().decode() if e.fp else ""
        return {"error": True, "status": e.code, "message": error_body}


# --- HackerOne ---

def submit_hackerone(
    report: ReportSubmission,
    program_handle: str,
    username: str,
    token: str,
) -> SubmissionResult:
    """Submit a report to HackerOne via their API.

    POST https://api.hackerone.com/v1/hackers/reports
    """
    creds = b64encode(f"{username}:{token}".encode()).decode()

    # Map vulnerability type to H1 weakness ID
    weakness_id = H1_WEAKNESS_MAP.get(report.vulnerability_type, "18")  # Default: Info Disclosure

    body = {
        "data": {
            "type": "report",
            "attributes": {
                "team_handle": program_handle,
                "title": report.title,
                "vulnerability_information": format_h1_report_body(report),
                "severity_rating": SEVERITY_TO_H1.get(report.severity, "medium"),
                "weakness_id": int(weakness_id),
                "structured_scope_id": None,  # Would need scope ID lookup
                "impact": report.impact,
            },
        }
    }

    result = _post_json(
        "https://api.hackerone.com/v1/hackers/reports",
        {"Authorization": f"Basic {creds}", "Accept": "application/json"},
        body,
    )

    if result.get("error"):
        return SubmissionResult(
            success=False,
            status="error",
            message=f"HackerOne API error {result.get('status')}: {result.get('message', '')}",
            platform=Platform.HACKERONE,
        )

    report_data = result.get("data", {})
    report_id = report_data.get("id", "")
    return SubmissionResult(
        success=True,
        report_id=report_id,
        report_url=f"https://hackerone.com/reports/{report_id}",
        status="submitted",
        message="Report submitted successfully to HackerOne",
        platform=Platform.HACKERONE,
    )


# --- Bugcrowd ---

def submit_bugcrowd(
    report: ReportSubmission,
    program_handle: str,
    token: str,
) -> SubmissionResult:
    """Submit a report to Bugcrowd via their API.

    POST https://api.bugcrowd.com/programs/{handle}/submissions
    """
    vrt_id = BC_VRT_MAP.get(report.vulnerability_type, "other")

    body = {
        "data": {
            "type": "submission",
            "attributes": {
                "title": report.title,
                "description": format_bc_report_body(report),
                "severity": report.severity.value if report.severity != Severity.INFO else "informational",
                "vrt_id": vrt_id,
                "bug_url": report.asset,
            },
        }
    }

    result = _post_json(
        f"https://api.bugcrowd.com/programs/{quote(program_handle)}/submissions",
        {"Authorization": f"Token {token}", "Accept": "application/vnd.bugcrowd+json"},
        body,
    )

    if result.get("error"):
        return SubmissionResult(
            success=False,
            status="error",
            message=f"Bugcrowd API error {result.get('status')}: {result.get('message', '')}",
            platform=Platform.BUGCROWD,
        )

    sub_data = result.get("data", {})
    sub_id = sub_data.get("id", "")
    return SubmissionResult(
        success=True,
        report_id=sub_id,
        report_url=f"https://bugcrowd.com/{program_handle}/submissions/{sub_id}",
        status="submitted",
        message="Report submitted successfully to Bugcrowd",
        platform=Platform.BUGCROWD,
    )


# --- Intigriti ---

def submit_intigriti(
    report: ReportSubmission,
    program_handle: str,
    token: str,
) -> SubmissionResult:
    """Submit a report to Intigriti."""
    body = {
        "title": report.title,
        "severity": {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(report.severity.value, 2),
        "description": format_generic_report_body(report),
        "endpoint": report.asset,
        "type": report.vulnerability_type,
    }

    result = _post_json(
        f"https://app.intigriti.com/api/core/researcher/programs/{quote(program_handle)}/submissions",
        {"Authorization": f"Bearer {token}", "Accept": "application/json"},
        body,
    )

    if result.get("error"):
        return SubmissionResult(
            success=False, status="error",
            message=f"Intigriti API error: {result.get('message', '')}",
            platform=Platform.INTIGRITI,
        )

    sub_id = result.get("submissionId", result.get("id", ""))
    return SubmissionResult(
        success=True, report_id=str(sub_id), status="submitted",
        message="Report submitted to Intigriti",
        platform=Platform.INTIGRITI,
    )


# --- YesWeHack ---

def submit_yeswehack(
    report: ReportSubmission,
    program_handle: str,
    token: str,
) -> SubmissionResult:
    """Submit a report to YesWeHack."""
    body = {
        "title": report.title,
        "description": format_generic_report_body(report),
        "scope": report.asset,
        "cvss_vector": report.cvss_vector,
        "severity": report.severity.value,
        "vulnerability_type": report.vulnerability_type,
    }

    result = _post_json(
        f"https://api.yeswehack.com/programs/{quote(program_handle)}/reports",
        {"Authorization": f"Bearer {token}", "Accept": "application/json"},
        body,
    )

    if result.get("error"):
        return SubmissionResult(
            success=False, status="error",
            message=f"YesWeHack API error: {result.get('message', '')}",
            platform=Platform.YESWEHACK,
        )

    report_id = result.get("id", "")
    return SubmissionResult(
        success=True, report_id=str(report_id), status="submitted",
        message="Report submitted to YesWeHack",
        platform=Platform.YESWEHACK,
    )


# --- Dispatcher ---

SUBMIT_HANDLERS = {
    "hackerone": submit_hackerone,
    "bugcrowd": submit_bugcrowd,
    "intigriti": submit_intigriti,
    "yeswehack": submit_yeswehack,
}


def save_draft(report: ReportSubmission, platform: str, program: str, target_dir: str = ".") -> str:
    """Save a report as a local draft file for review before submission."""
    draft_dir = Path(target_dir) / "reports" / "drafts"
    draft_dir.mkdir(parents=True, exist_ok=True)

    slug = report.title.lower().replace(" ", "-")[:50]
    draft_path = draft_dir / f"{platform}-{program}-{slug}.md"

    content = format_generic_report_body(report)
    meta = f"""---
platform: {platform}
program: {program}
severity: {report.severity.value}
vulnerability_type: {report.vulnerability_type}
asset: {report.asset}
cvss_vector: {report.cvss_vector}
status: draft
---

"""
    draft_path.write_text(meta + content)
    return str(draft_path)
