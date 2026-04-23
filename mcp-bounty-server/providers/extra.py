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


_YWH_GRID_TIERS = [
    ("very_low", "Very low"),
    ("low", "Low"),
    ("medium", "Medium"),
    ("high", "High"),
    ("critical", "Critical"),
]
_YWH_GRID_KEYS = [
    ("bounty_low", "Low finding"),
    ("bounty_medium", "Medium finding"),
    ("bounty_high", "High finding"),
    ("bounty_critical", "Critical finding"),
]


def _format_reward_matrix(data: dict) -> str:
    """Render YWH's 2D reward grid (scope tier x finding severity) as Markdown.

    Rows are scope-severity tiers (the `asset_value` on each scope entry);
    columns are finding-severity payouts. Empty (all-null) rows are skipped
    so we don't clutter the output with tiers the program doesn't use.
    """
    rows: list[tuple[str, dict]] = []
    for key, label in _YWH_GRID_TIERS:
        grid = data.get(f"reward_grid_{key}") or {}
        if any(grid.get(k) for k, _ in _YWH_GRID_KEYS):
            rows.append((label, grid))
    if not rows:
        return ""

    header = "| Scope tier \\ finding | " + " | ".join(label for _, label in _YWH_GRID_KEYS) + " |"
    divider = "|" + "|".join(["---"] * (len(_YWH_GRID_KEYS) + 1)) + "|"
    body = []
    for label, grid in rows:
        cells = [f"€{grid[k]:,}" if grid.get(k) else "—" for k, _ in _YWH_GRID_KEYS]
        body.append(f"| {label} | " + " | ".join(cells) + " |")
    return "## Reward matrix (EUR)\n\n" + "\n".join([header, divider] + body)


def _format_systemic_rule(data: dict) -> str:
    """Render YWH's systemic-issue reward grid as Markdown, if enabled."""
    if not data.get("systemic_issue_rule_enabled"):
        return ""
    grid = data.get("systemic_issue_rule_grid") or {}
    if not grid:
        return ""
    lines = [
        "## Systemic issue reward",
        "",
        "Percentage of the base bounty paid when a vulnerability appears across multiple assets:",
        "",
    ]
    for level in sorted(grid):
        lines.append(f"- **{level}**: {grid[level]}%")
    return "\n".join(lines)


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

        # YWH reward grids are 2D: the per-severity dict is repeated for each
        # scope-severity tier (reward_grid_low/medium/high/critical). Highest
        # payout lives in reward_grid_critical, which represents what a given
        # finding-severity pays on a critical-tier scope asset. We expose that
        # as bounty_ranges (the max hunters can earn) and stash the lower
        # tiers as informational context in response_targets.
        grid_map = {
            "bounty_low": Severity.LOW,
            "bounty_medium": Severity.MEDIUM,
            "bounty_high": Severity.HIGH,
            "bounty_critical": Severity.CRITICAL,
        }
        bounty_ranges = []
        best_grid = (
            data.get("reward_grid_critical")
            or data.get("reward_grid_high")
            or data.get("reward_grid_medium")
            or data.get("reward_grid_low")
            or data.get("reward_grid_default")
            or {}
        )
        for key, sev in grid_map.items():
            amount = best_grid.get(key)
            if amount:
                bounty_ranges.append(BountyRange(
                    severity=sev,
                    max_amount=float(amount),
                    currency="EUR",
                ))

        # Carry operationally-important YWH metadata through response_targets
        # (a free-form dict on ProgramScope). These are strings because the
        # field's contract is str→str; hunters read them from scope.yaml.
        response_targets: dict[str, str] = {}
        if data.get("user_agent"):
            response_targets["required_user_agent"] = data["user_agent"]
        stats = data.get("stats") or {}
        if stats.get("average_first_time_response") is not None:
            response_targets["avg_first_response_days"] = str(stats["average_first_time_response"])
        if stats.get("total_reports") is not None:
            response_targets["total_reports"] = str(stats["total_reports"])
        if stats.get("total_reports_last7_days") is not None:
            response_targets["reports_last_7d"] = str(stats["total_reports_last7_days"])
        if data.get("type"):
            response_targets["program_type"] = str(data["type"])
        if data.get("vpn_active") is not None:
            response_targets["vpn_required"] = "yes" if data["vpn_active"] else "no"

        return ProgramScope(
            platform=Platform.YESWEHACK,
            program_handle=program_handle,
            program_name=data.get("title", program_handle),
            program_url=f"https://yeswehack.com/programs/{program_handle}",
            in_scope=in_scope,
            out_of_scope=out_of_scope,
            bounty_ranges=bounty_ranges,
            response_targets=response_targets,
            last_updated=data.get("updated_at", ""),
        )

    async def get_policy(self, program_handle: str) -> Optional[ProgramPolicy]:
        data = _fetch_json(
            f"https://api.yeswehack.com/programs/{quote(program_handle)}",
            self._headers(),
        )
        if not data:
            return None

        # YWH surfaces several program rules outside the `rules` markdown:
        # - user_agent: every request must include this UA string so the
        #   target can identify legitimate bounty traffic. Missing it can
        #   get the hunter blocked or flagged by WAF/SIEM.
        # - account_access: free-text instructions on how to create a test
        #   account. Without this, auth-testing is impossible.
        # - qualifying_vulnerability / non_qualifying_vulnerability: dedicated
        #   lists that programs curate independently of the rules markdown.
        # - reward grids: 2D severity matrix (finding severity × scope tier).
        # - systemic_issue_rule_grid: payouts for repeated findings across
        #   assets. Relevant for chain-building and dup considerations.
        #
        # We prepend a "Testing setup" block at the top so the required UA
        # and account-access instructions are impossible to miss, then the
        # original rules, then the vuln lists, then the reward matrices.
        parts: list[str] = []

        setup_lines: list[str] = []
        required_ua = data.get("user_agent")
        if required_ua:
            setup_lines.append(
                f"**Required User-Agent**: every request must include "
                f"`User-Agent: {required_ua}`. Failing to set this risks "
                f"being treated as hostile traffic by the target."
            )
        account_access = data.get("account_access")
        if account_access:
            setup_lines.append("**Test account setup**:\n\n" + account_access)
        if data.get("vpn_active"):
            setup_lines.append(
                "**VPN required** for this program. Check vpn_ips in scope metadata."
            )
        if setup_lines:
            parts.append("## Testing setup\n\n" + "\n\n".join(setup_lines))

        base_rules = data.get("rules", "") or data.get("description", "")
        if base_rules:
            parts.append(base_rules)

        qualifying = [str(v) for v in data.get("qualifying_vulnerability", []) if v]
        if qualifying:
            parts.append(
                "## Qualifying vulnerabilities\n\n"
                + "\n".join(f"- {item}" for item in qualifying)
            )

        non_qualifying = [str(v) for v in data.get("non_qualifying_vulnerability", []) if v]
        if non_qualifying:
            parts.append(
                "## Non-qualifying vulnerabilities\n\n"
                + "\n".join(f"- {item}" for item in non_qualifying)
            )

        reward_matrix_md = _format_reward_matrix(data)
        if reward_matrix_md:
            parts.append(reward_matrix_md)

        systemic_md = _format_systemic_rule(data)
        if systemic_md:
            parts.append(systemic_md)

        return ProgramPolicy(
            platform=Platform.YESWEHACK,
            program_handle=program_handle,
            policy_text="\n\n".join(parts),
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
