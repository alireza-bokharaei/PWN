"""Additional bug bounty platform providers.

Intigriti: https://app.intigriti.com/api/
Immunefi: https://immunefi.com (web3-focused, public program data)
YesWeHack: https://api.yeswehack.com/
"""

import json
from typing import Optional
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from urllib.parse import quote

from models import (
    AssetType, BountyRange, HacktivityEntry, Platform, ProgramPolicy,
    ProgramScope, ScopeAsset, Severity,
)
from providers.base import PlatformProvider

SEVERITY_MAP = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW, "none": Severity.NONE, "informational": Severity.INFO}


def _fetch_json(url: str, headers: dict, timeout: int = 30) -> dict:
    req = Request(url, headers=headers)
    try:
        with urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode())
    except HTTPError as e:
        if e.code in (401, 403):
            raise PermissionError(f"Auth failed ({e.code}) for {url}")
        elif e.code == 404:
            return {}
        raise


# --- Intigriti ---

class IntigritiProvider(PlatformProvider):
    platform_name = "Intigriti"
    platform_id = "intigriti"

    def _headers(self):
        return {"Authorization": f"Bearer {self.api_key}", "Accept": "application/json"}

    async def get_scope(self, program_handle: str) -> Optional[ProgramScope]:
        data = _fetch_json(
            f"https://app.intigriti.com/api/core/researcher/programs/{quote(program_handle)}",
            self._headers(),
        )
        if not data:
            return None

        in_scope, out_of_scope = [], []
        for domain in data.get("domains", []):
            asset = ScopeAsset(
                asset=domain.get("endpoint", ""),
                asset_type=AssetType.URL if domain.get("type") == 1 else AssetType.OTHER,
                eligible=domain.get("inScope", True),
                notes=domain.get("description", ""),
            )
            (in_scope if asset.eligible else out_of_scope).append(asset)

        return ProgramScope(
            platform=Platform.INTIGRITI,
            program_handle=program_handle,
            program_name=data.get("name", program_handle),
            program_url=f"https://app.intigriti.com/researcher/programs/{program_handle}/detail",
            in_scope=in_scope,
            out_of_scope=out_of_scope,
            last_updated=data.get("lastUpdated", ""),
        )

    async def get_policy(self, program_handle: str) -> Optional[ProgramPolicy]:
        data = _fetch_json(
            f"https://app.intigriti.com/api/core/researcher/programs/{quote(program_handle)}",
            self._headers(),
        )
        if not data:
            return None
        return ProgramPolicy(
            platform=Platform.INTIGRITI,
            program_handle=program_handle,
            policy_text=data.get("description", ""),
            safe_harbor=data.get("legalSafeHarbor", False),
            testing_restrictions=data.get("outOfScopeRules", []),
        )

    async def search_hacktivity(self, program_handle: str, query: str = "", limit: int = 50) -> list[HacktivityEntry]:
        data = _fetch_json(
            f"https://app.intigriti.com/api/core/researcher/programs/{quote(program_handle)}/submissions?limit={limit}",
            self._headers(),
        )
        return [
            HacktivityEntry(
                report_id=str(s.get("id", "")),
                title=s.get("title", ""),
                severity=SEVERITY_MAP.get(str(s.get("severity", "")).lower(), Severity.NONE),
                state=s.get("state", ""),
                platform=Platform.INTIGRITI,
            )
            for s in data.get("records", data if isinstance(data, list) else [])
        ][:limit]


# --- Immunefi (web3 — public program listing, no auth needed for basic data) ---

class ImmunefiProvider(PlatformProvider):
    platform_name = "Immunefi"
    platform_id = "immunefi"

    @property
    def is_configured(self) -> bool:
        return True  # Public API for program data

    async def get_scope(self, program_handle: str) -> Optional[ProgramScope]:
        data = _fetch_json(
            f"https://immunefi.com/api/bounty/{quote(program_handle)}/",
            {"Accept": "application/json"},
        )
        if not data:
            return None

        in_scope = []
        for asset in data.get("assets", []):
            in_scope.append(ScopeAsset(
                asset=asset.get("target", ""),
                asset_type=AssetType.SMART_CONTRACT if "contract" in asset.get("type", "").lower() else AssetType.URL,
                eligible=True,
                notes=asset.get("type", ""),
            ))

        bounty_ranges = []
        for sev, amount in data.get("maximumPayout", {}).items():
            s = SEVERITY_MAP.get(sev.lower())
            if s and amount:
                bounty_ranges.append(
                    __import__("models").BountyRange(severity=s, max_amount=float(str(amount).replace(",", "")))
                )

        return ProgramScope(
            platform=Platform.IMMUNEFI,
            program_handle=program_handle,
            program_name=data.get("project", program_handle),
            program_url=f"https://immunefi.com/bug-bounty/{program_handle}/",
            in_scope=in_scope,
            bounty_ranges=bounty_ranges,
            last_updated=data.get("updatedDate", ""),
        )

    async def get_policy(self, program_handle: str) -> Optional[ProgramPolicy]:
        data = _fetch_json(f"https://immunefi.com/api/bounty/{quote(program_handle)}/", {"Accept": "application/json"})
        if not data:
            return None
        return ProgramPolicy(
            platform=Platform.IMMUNEFI,
            program_handle=program_handle,
            policy_text=data.get("description", ""),
            testing_restrictions=data.get("outOfScope", []) if isinstance(data.get("outOfScope"), list) else [],
        )

    async def search_hacktivity(self, program_handle: str, query: str = "", limit: int = 50) -> list[HacktivityEntry]:
        return []  # Immunefi doesn't publicly expose individual report data


# --- YesWeHack ---
#
# Public programs expose scope, rules, and hacktivity without authentication
# at api.yeswehack.com. Sending a Bearer header with no/invalid token triggers
# 401, so we only attach Authorization when an api_key is actually set. A
# token only becomes necessary for report submission and private programs.

class YesWeHackProvider(PlatformProvider):
    platform_name = "YesWeHack"
    platform_id = "yeswehack"

    @property
    def is_configured(self) -> bool:
        # Public program data works without credentials.
        return True

    def _headers(self) -> dict:
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    async def get_scope(self, program_handle: str) -> Optional[ProgramScope]:
        data = _fetch_json(
            f"https://api.yeswehack.com/programs/{quote(program_handle)}",
            self._headers(),
        )
        if not data:
            return None

        in_scope = []
        for scope_item in data.get("scopes", []):
            # `scope` holds the target string (URL / regex / app id).
            # `asset_value` holds the max severity tier, not the asset itself.
            # `scope_type` is YWH's internal slug (web-application,
            # mobile-application-ios, etc.); `scope_type_name` is human-readable.
            scope_type = (scope_item.get("scope_type") or "").lower()
            if "mobile" in scope_type:
                asset_type = AssetType.MOBILE_APP
            elif "wildcard" in scope_type:
                asset_type = AssetType.WILDCARD
            elif "source" in scope_type or "code" in scope_type:
                asset_type = AssetType.SOURCE_CODE
            elif "ip" in scope_type:
                asset_type = AssetType.IP_RANGE
            else:
                asset_type = AssetType.URL

            in_scope.append(ScopeAsset(
                asset=scope_item.get("scope", ""),
                asset_type=asset_type,
                eligible=True,
                max_severity=SEVERITY_MAP.get(
                    str(scope_item.get("asset_value", "")).lower()
                ),
                notes=scope_item.get("scope_type_name") or scope_item.get("scope_type", ""),
            ))

        out_of_scope = []
        for entry in data.get("out_of_scope", []):
            # YWH ships out_of_scope as a list of free-form strings (one per
            # line on the public page). We surface each as a non-eligible
            # asset so downstream scope checks have something to compare.
            if isinstance(entry, str):
                out_of_scope.append(ScopeAsset(
                    asset=entry,
                    asset_type=AssetType.OTHER,
                    eligible=False,
                ))
            elif isinstance(entry, dict):
                out_of_scope.append(ScopeAsset(
                    asset=entry.get("asset_value") or entry.get("scope", ""),
                    asset_type=AssetType.OTHER,
                    eligible=False,
                    notes=entry.get("scope_type_name") or entry.get("scope_type", ""),
                ))

        # Reward grid: YWH exposes a `reward_grid_default` dict with
        # bounty_low/medium/high/critical amounts. Surface it so downstream
        # tools know the per-severity pay range without re-parsing the
        # policy markdown. Currency is inferred from country; Doctolib
        # (and most YWH EU programs) pay in EUR.
        bounty_ranges = []
        grid = data.get("reward_grid_default") or {}
        grid_map = {
            "bounty_low": Severity.LOW,
            "bounty_medium": Severity.MEDIUM,
            "bounty_high": Severity.HIGH,
            "bounty_critical": Severity.CRITICAL,
        }
        for key, sev in grid_map.items():
            amount = grid.get(key)
            if amount:
                bounty_ranges.append(BountyRange(
                    severity=sev,
                    max_amount=float(amount),
                    currency="EUR",
                ))

        return ProgramScope(
            platform=Platform.YESWEHACK,
            program_handle=program_handle,
            program_name=data.get("title", program_handle),
            program_url=f"https://yeswehack.com/programs/{program_handle}",
            in_scope=in_scope,
            out_of_scope=out_of_scope,
            bounty_ranges=bounty_ranges,
            last_updated=data.get("updated_at", ""),
        )

    async def get_policy(self, program_handle: str) -> Optional[ProgramPolicy]:
        data = _fetch_json(
            f"https://api.yeswehack.com/programs/{quote(program_handle)}",
            self._headers(),
        )
        if not data:
            return None

        # YWH exposes qualifying / non-qualifying vulnerability lists as
        # dedicated fields (`qualifying_vulnerability`, `non_qualifying_vulnerability`),
        # not inside `rules`. Programs rely on these — e.g. Doctolib lists 15
        # qualifying and 37 non-qualifying — so we append them to policy_text
        # and also expose the non-qualifying list through testing_restrictions
        # for scope_check / triage consumers.
        sections = [data.get("rules", "") or data.get("description", "")]

        qualifying = [str(v) for v in data.get("qualifying_vulnerability", []) if v]
        if qualifying:
            sections.append("\n\n## Qualifying vulnerabilities\n")
            sections.extend(f"- {item}" for item in qualifying)

        non_qualifying = [str(v) for v in data.get("non_qualifying_vulnerability", []) if v]
        if non_qualifying:
            sections.append("\n\n## Non-qualifying vulnerabilities\n")
            sections.extend(f"- {item}" for item in non_qualifying)

        return ProgramPolicy(
            platform=Platform.YESWEHACK,
            program_handle=program_handle,
            policy_text="\n".join(sections),
            testing_restrictions=non_qualifying,
        )

    async def search_hacktivity(self, program_handle: str, query: str = "", limit: int = 50) -> list[HacktivityEntry]:
        # /programs/<slug>/reports requires auth. /hacktivity is public but
        # only exposes hunter + bug_type + status + date — no titles or
        # severity. We surface the CWE name as the title so downstream
        # dup-check / intel still has something to match on.
        data = _fetch_json(
            f"https://api.yeswehack.com/hacktivity?programs[]={quote(program_handle)}&nb_results={limit}",
            self._headers(),
        )
        entries = []
        for it in data.get("items", [])[:limit]:
            report = it.get("report") or {}
            bug_type = report.get("bug_type") or {}
            status = it.get("status") or {}
            state = status.get("workflow_state", "") if isinstance(status, dict) else str(status)
            entries.append(HacktivityEntry(
                report_id=str(report.get("local_id") or ""),
                title=bug_type.get("name") or bug_type.get("short_name", ""),
                severity=SEVERITY_MAP.get(str(report.get("severity", "")).lower(), Severity.NONE),
                state=state,
                platform=Platform.YESWEHACK,
            ))
        return entries


# --- Stub provider for platforms without well-documented APIs ---

class StubProvider(PlatformProvider):
    """Placeholder for platforms whose APIs are undocumented or require scraping."""

    def __init__(self, platform_name_: str, platform_id_: str, base_url: str = "", **kwargs):
        super().__init__(**kwargs)
        self._name = platform_name_
        self._id = platform_id_
        self._base_url = base_url

    @property
    def platform_name(self) -> str:
        return self._name

    @property
    def platform_id(self) -> str:
        return self._id

    async def get_scope(self, program_handle: str) -> Optional[ProgramScope]:
        return None  # Not implemented — add scope manually or contribute an API integration

    async def get_policy(self, program_handle: str) -> Optional[ProgramPolicy]:
        return None

    async def search_hacktivity(self, program_handle: str, query: str = "", limit: int = 50) -> list[HacktivityEntry]:
        return []


# --- Provider registry ---

STUB_PLATFORMS = [
    ("Bugbase", "bugbase", "https://bugbase.in"),
    ("BugRap", "bugrap", "https://bugrap.io"),
    ("Cantina", "cantina", "https://cantina.xyz"),
    ("Code4rena", "code4rena", "https://code4rena.com"),
    ("Compass Security", "compass", "https://compass-security.com"),
    ("GObugfree", "gobugfree", "https://gobugfree.com"),
    ("HackenProof", "hackenproof", "https://hackenproof.com"),
    ("IssueHunt", "issuehunt", "https://issuehunt.io"),
    ("PatchDay", "patchday", "https://patchday.io"),
    ("Remedy", "remedy", "https://remedy.security"),
    ("Standoff365", "standoff365", "https://standoff365.com"),
]
