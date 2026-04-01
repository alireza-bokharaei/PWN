"""Bugcrowd API provider.

API docs: https://docs.bugcrowd.com/
Auth: Bearer token
"""

import json
from typing import Optional
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from urllib.parse import quote

from models import (
    AssetType, HacktivityEntry, Platform, ProgramPolicy, ProgramScope,
    ScopeAsset, Severity,
)
from providers.base import PlatformProvider

API_BASE = "https://api.bugcrowd.com"

SEVERITY_MAP = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW, "informational": Severity.INFO}
TARGET_TYPE_MAP = {"website": AssetType.URL, "api": AssetType.URL, "android": AssetType.MOBILE_APP, "ios": AssetType.MOBILE_APP, "hardware": AssetType.HARDWARE, "other": AssetType.OTHER}


class BugcrowdProvider(PlatformProvider):

    platform_name = "Bugcrowd"
    platform_id = "bugcrowd"

    def _request(self, path: str) -> dict:
        url = f"{API_BASE}{path}"
        req = Request(url, headers={
            "Authorization": f"Token {self.api_key}",
            "Accept": "application/vnd.bugcrowd+json",
        })
        try:
            with urlopen(req, timeout=30) as resp:
                return json.loads(resp.read().decode())
        except HTTPError as e:
            if e.code in (401, 403):
                raise PermissionError("Bugcrowd: invalid credentials")
            elif e.code == 404:
                return {}
            raise

    async def get_scope(self, program_handle: str) -> Optional[ProgramScope]:
        data = self._request(f"/programs/{quote(program_handle)}")
        if not data:
            return None

        program = data.get("data", {})
        attrs = program.get("attributes", {})

        # Fetch targets
        targets_data = self._request(f"/programs/{quote(program_handle)}/targets")
        in_scope, out_of_scope = [], []

        for target in targets_data.get("data", []):
            ta = target.get("attributes", {})
            asset = ScopeAsset(
                asset=ta.get("uri", ta.get("name", "")),
                asset_type=TARGET_TYPE_MAP.get(ta.get("category", "other"), AssetType.OTHER),
                eligible=ta.get("in_scope", True),
                notes=ta.get("description", ""),
            )
            if ta.get("in_scope", True):
                in_scope.append(asset)
            else:
                out_of_scope.append(asset)

        return ProgramScope(
            platform=Platform.BUGCROWD,
            program_handle=program_handle,
            program_name=attrs.get("name", program_handle),
            program_url=f"https://bugcrowd.com/{program_handle}",
            in_scope=in_scope,
            out_of_scope=out_of_scope,
            last_updated=attrs.get("updated_at", ""),
        )

    async def get_policy(self, program_handle: str) -> Optional[ProgramPolicy]:
        data = self._request(f"/programs/{quote(program_handle)}")
        if not data:
            return None
        attrs = data.get("data", {}).get("attributes", {})
        return ProgramPolicy(
            platform=Platform.BUGCROWD,
            program_handle=program_handle,
            policy_text=attrs.get("brief_url", "") or attrs.get("description", ""),
            safe_harbor=attrs.get("safe_harbor_enabled", False),
            testing_restrictions=[],
        )

    async def search_hacktivity(self, program_handle: str, query: str = "", limit: int = 50) -> list[HacktivityEntry]:
        data = self._request(f"/programs/{quote(program_handle)}/submissions?page[limit]={min(limit, 25)}&sort=-submitted_at")
        entries = []
        for item in data.get("data", []):
            attrs = item.get("attributes", {})
            entries.append(HacktivityEntry(
                report_id=item.get("id", ""),
                title=attrs.get("title", ""),
                severity=SEVERITY_MAP.get(attrs.get("severity", "").lower(), Severity.NONE),
                state=attrs.get("state", ""),
                bounty_amount=attrs.get("amount_awarded"),
                vulnerability_type=attrs.get("vrt_id", ""),
                platform=Platform.BUGCROWD,
            ))
        return entries[:limit]
