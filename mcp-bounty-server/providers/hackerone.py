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
import re
import sys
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

        policy_text = attrs.get("policy") or ""

        # API sometimes returns empty policy for programs using structured
        # policy sections. Fall back to scraping the public program page.
        if not policy_text:
            for inc in data.get("included", []):
                inc_type = inc.get("type", "")
                if "policy" in inc_type:
                    content = inc.get("attributes", {}).get("content", "")
                    if content:
                        policy_text += f"\n\n{content}"
            policy_text = policy_text.strip()

        if not policy_text:
            policy_text = self._fetch_policy_from_page(program_handle)

        restrictions = []
        submission_state = attrs.get("submission_state")
        if submission_state and submission_state != "open":
            restrictions.append(f"Submission state: {submission_state}")

        return ProgramPolicy(
            platform=Platform.HACKERONE,
            program_handle=program_handle,
            policy_text=policy_text,
            safe_harbor=attrs.get("gold_standard_safe_harbor", False),
            testing_restrictions=restrictions,
        )

    def _fetch_policy_from_page(self, program_handle: str) -> str:
        """Fallback: extract policy from HackerOne's public program page.

        H1 is a Next.js app that embeds initial page data in a
        <script id="__NEXT_DATA__"> JSON blob. We parse that first,
        then fall back to a regex scan of inline JSON.
        """
        url = f"https://hackerone.com/{quote(program_handle, safe='')}"
        req = Request(url, headers={
            "User-Agent": (
                "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) "
                "Gecko/20100101 Firefox/128.0"
            ),
            "Accept": "text/html,application/xhtml+xml",
        })
        try:
            with urlopen(req, timeout=30) as resp:
                html = resp.read().decode("utf-8", errors="replace")
        except Exception as exc:
            print(
                f"HackerOne page fallback failed for {program_handle}: {exc}",
                file=sys.stderr,
            )
            return ""

        # Try 1: __NEXT_DATA__ JSON blob
        match = re.search(
            r'<script\s+id="__NEXT_DATA__"[^>]*>\s*(.*?)\s*</script>',
            html,
            re.DOTALL,
        )
        if match:
            try:
                next_data = json.loads(match.group(1))
                result = self._find_policy_in_json(next_data)
                if result:
                    return result
            except (json.JSONDecodeError, ValueError):
                pass

        # Try 2: scan for a "policy":"<long text>" in any inline JSON
        for m in re.finditer(
            r'"policy"\s*:\s*"((?:[^"\\]|\\.){200,})"', html
        ):
            try:
                return json.loads(f'"{m.group(1)}"')
            except (json.JSONDecodeError, ValueError):
                continue

        return ""

    def _find_policy_in_json(self, data, depth: int = 0) -> str:
        """Recursively search nested JSON for a policy string >200 chars."""
        if depth > 15:
            return ""
        if isinstance(data, dict):
            val = data.get("policy")
            if isinstance(val, str) and len(val) > 200:
                return val

            # Structured policy sections (multiple key conventions)
            sp = data.get(
                "structured_policy", data.get("structuredPolicy")
            )
            if isinstance(sp, dict):
                sections = sp.get("sections", sp.get("nodes", []))
                if isinstance(sections, list) and sections:
                    return self._format_structured_sections(sections)

            for v in data.values():
                if isinstance(v, (dict, list)):
                    result = self._find_policy_in_json(v, depth + 1)
                    if result:
                        return result
        elif isinstance(data, list):
            for item in data:
                if isinstance(item, (dict, list)):
                    result = self._find_policy_in_json(item, depth + 1)
                    if result:
                        return result
        return ""

    @staticmethod
    def _format_structured_sections(sections: list[dict]) -> str:
        """Join structured policy sections into markdown."""
        parts: list[str] = []
        ordered = sorted(
            sections,
            key=lambda s: s.get("order", s.get("position", 0)),
        )
        for section in ordered:
            title = section.get("title", section.get("name", ""))
            content = section.get("content", section.get("body", ""))
            if title and content:
                parts.append(f"## {title}\n\n{content}")
            elif content:
                parts.append(content)
        return "\n\n".join(parts)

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
