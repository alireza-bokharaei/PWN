"""HackerOne API provider.

API docs: https://api.hackerone.com/hacker-resources/
Auth: API token identifier + value as HTTP Basic auth

Key endpoints (Hacker API v1):
  GET  /v1/hackers/programs/{handle}                    → program info + policy
  GET  /v1/hackers/programs/{handle}/structured_scopes  → in-scope / out-of-scope assets
  GET  /v1/hackers/hacktivity?filter[program][]={handle} → disclosed reports
  POST /v1/hackers/reports                               → submit report
"""

import json
from base64 import b64encode
from typing import Optional
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from urllib.parse import quote, urlencode

from models import (
    AssetType, BountyRange, HacktivityEntry, Platform, ProgramPolicy,
    ProgramScope, ScopeAsset, Severity,
)
from providers.base import PlatformProvider

API_BASE = "https://api.hackerone.com/v1"

ASSET_TYPE_MAP = {
    "URL": AssetType.URL,
    "WILDCARD": AssetType.WILDCARD,
    "DOMAIN": AssetType.URL,
    "IP_ADDRESS": AssetType.IP_RANGE,
    "CIDR": AssetType.IP_RANGE,
    "APPLE_STORE_APP_ID": AssetType.MOBILE_APP,
    "GOOGLE_PLAY_APP_ID": AssetType.MOBILE_APP,
    "TESTFLIGHT": AssetType.MOBILE_APP,
    "OTHER_APK": AssetType.MOBILE_APP,
    "WINDOWS_APP_STORE_APP_ID": AssetType.MOBILE_APP,
    "SOURCE_CODE": AssetType.SOURCE_CODE,
    "DOWNLOADABLE_EXECUTABLES": AssetType.OTHER,
    "HARDWARE": AssetType.HARDWARE,
    "SMART_CONTRACT": AssetType.SMART_CONTRACT,
    "OTHER": AssetType.OTHER,
}

SEVERITY_MAP = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "none": Severity.NONE,
}


class HackerOneProvider(PlatformProvider):

    platform_name = "HackerOne"
    platform_id = "hackerone"

    def __init__(self, api_username: Optional[str] = None, api_token: Optional[str] = None):
        super().__init__(api_key=api_token)
        self.api_username = api_username
        self.api_token = api_token

    @property
    def is_configured(self) -> bool:
        return bool(self.api_username and self.api_token)

    def _auth_header(self) -> str:
        creds = b64encode(f"{self.api_username}:{self.api_token}".encode()).decode()
        return f"Basic {creds}"

    def _get(self, path: str) -> dict:
        """Make authenticated GET request to HackerOne API."""
        url = f"{API_BASE}{path}"
        req = Request(url, headers={
            "Authorization": self._auth_header(),
            "Accept": "application/json",
        })
        try:
            with urlopen(req, timeout=30) as resp:
                return json.loads(resp.read().decode())
        except HTTPError as e:
            if e.code == 401:
                raise PermissionError("HackerOne: invalid credentials. Check HACKERONE_USERNAME and HACKERONE_TOKEN.")
            elif e.code == 403:
                raise PermissionError("HackerOne: forbidden. Your API token may lack permissions for this program.")
            elif e.code == 404:
                return {}
            raise

    def _get_paginated(self, path: str, max_pages: int = 10) -> list[dict]:
        """Fetch all pages from a paginated endpoint."""
        all_items = []
        current_path = path
        for _ in range(max_pages):
            data = self._get(current_path)
            items = data.get("data", [])
            if not items:
                break
            all_items.extend(items)
            # Follow pagination
            next_url = data.get("links", {}).get("next")
            if not next_url:
                break
            # next_url is full URL, extract path
            if next_url.startswith("http"):
                current_path = next_url.replace(API_BASE, "")
            else:
                current_path = next_url
        return all_items

    async def get_scope(self, program_handle: str) -> Optional[ProgramScope]:
        # Step 1: Get program info
        prog_data = self._get(f"/hackers/programs/{quote(program_handle)}")
        if not prog_data:
            return None
        prog_attrs = prog_data.get("data", {}).get("attributes", {})

        # Step 2: Get structured scopes from SEPARATE endpoint
        scope_items = self._get_paginated(
            f"/hackers/programs/{quote(program_handle)}/structured_scopes?page%5Bsize%5D=100"
        )

        in_scope = []
        out_of_scope = []
        for item in scope_items:
            attrs = item.get("attributes", {})
            asset = ScopeAsset(
                asset=attrs.get("asset_identifier", ""),
                asset_type=ASSET_TYPE_MAP.get(attrs.get("asset_type", "OTHER"), AssetType.OTHER),
                eligible=attrs.get("eligible_for_bounty", False),
                max_severity=SEVERITY_MAP.get(attrs.get("max_severity", ""), None),
                notes=attrs.get("instruction", ""),
            )
            if attrs.get("eligible_for_submission", True):
                in_scope.append(asset)
            else:
                out_of_scope.append(asset)

        return ProgramScope(
            platform=Platform.HACKERONE,
            program_handle=program_handle,
            program_name=prog_attrs.get("name", program_handle),
            program_url=f"https://hackerone.com/{program_handle}",
            in_scope=in_scope,
            out_of_scope=out_of_scope,
            last_updated=prog_attrs.get("updated_at", ""),
        )

    async def get_policy(self, program_handle: str) -> Optional[ProgramPolicy]:
        data = self._get(f"/hackers/programs/{quote(program_handle)}")
        if not data:
            return None

        attrs = data.get("data", {}).get("attributes", {})

        restrictions = []
        if attrs.get("submission_state") != "open":
            restrictions.append(f"Submission state: {attrs.get('submission_state', 'unknown')}")

        return ProgramPolicy(
            platform=Platform.HACKERONE,
            program_handle=program_handle,
            policy_text=attrs.get("policy", ""),
            safe_harbor=attrs.get("gold_standard_safe_harbor", False),
            testing_restrictions=restrictions,
        )

    async def search_hacktivity(
        self, program_handle: str, query: str = "", limit: int = 50
    ) -> list[HacktivityEntry]:
        # Hacktivity endpoint with program filter
        params = {
            "filter[program][]": program_handle,
            "page[size]": str(min(limit, 100)),
        }
        if query:
            params["filter[keyword]"] = query

        path = f"/hackers/hacktivity?{urlencode(params, doseq=True)}"
        data = self._get(path)
        entries = []

        for item in data.get("data", []):
            attrs = item.get("attributes", {})
            severity_rating = attrs.get("severity_rating", "none")

            # Extract vulnerability type from weakness relationship
            vuln_type = ""
            weakness = attrs.get("weakness")
            if isinstance(weakness, dict):
                vuln_type = weakness.get("name", "")
            elif isinstance(attrs.get("relationships", {}).get("weakness", {}).get("data"), dict):
                vuln_type = attrs["relationships"]["weakness"]["data"].get("attributes", {}).get("name", "")

            # Extract asset from structured_scope
            asset = ""
            scope = attrs.get("structured_scope")
            if isinstance(scope, dict):
                asset = scope.get("asset_identifier", "")

            entries.append(HacktivityEntry(
                report_id=item.get("id", ""),
                title=attrs.get("title", attrs.get("report_title", "Untitled")),
                severity=SEVERITY_MAP.get(severity_rating, Severity.NONE),
                state=attrs.get("state", attrs.get("substate", "")),
                bounty_amount=attrs.get("total_awarded_amount"),
                disclosed_at=attrs.get("disclosed_at", attrs.get("latest_disclosable_activity_at", "")),
                vulnerability_type=vuln_type,
                asset=asset,
                summary=attrs.get("report_title", attrs.get("title", "")),
                platform=Platform.HACKERONE,
            ))

        return entries[:limit]
