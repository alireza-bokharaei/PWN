"""Tests for tools.intel_engine parsers and deep-hunt matrix helpers."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import intel_engine  # noqa: E402


# --- bounty parsing ---------------------------------------------------------


def test_parse_bounty_supports_k_suffix() -> None:
    assert intel_engine._parse_bounty("$7.5k") == 7500


def test_parse_bounty_supports_m_suffix() -> None:
    assert intel_engine._parse_bounty("1.5M USD") == 1_500_000


def test_parse_bounty_supports_euro_and_gbp() -> None:
    assert intel_engine._parse_bounty("€1,200") == 1200
    assert intel_engine._parse_bounty("£2k") == 2000


def test_parse_bounty_returns_zero_for_noise() -> None:
    assert intel_engine._parse_bounty("unknown") == 0
    assert intel_engine._parse_bounty(None) == 0
    assert intel_engine._parse_bounty("") == 0


# --- vuln classification ----------------------------------------------------


def test_extract_vuln_detects_bola_as_idor() -> None:
    title = "Broken Object Level Authorization on invoice export endpoint"
    assert intel_engine._extract_vuln_type(title) == "IDOR"


def test_extract_vuln_detects_ssti() -> None:
    assert intel_engine._extract_vuln_type("Jinja2 template injection via comment") == "SSTI"


def test_extract_vuln_is_none_for_unrelated_titles() -> None:
    assert intel_engine._extract_vuln_type("Typo in documentation") is None


def test_extract_vuln_distinguishes_word_boundary() -> None:
    # The old substring-based implementation matched "rce" inside "forcefully".
    assert intel_engine._extract_vuln_type("Forcefully logged out on password reset") == "Auth Bypass"


# --- path extraction --------------------------------------------------------


def test_extract_paths_finds_multiple_candidates() -> None:
    paths = intel_engine._extract_paths(
        "XSS on /app/search and IDOR at /api/v2/users/123/profile"
    )
    assert "/app/search" in paths
    assert "/api/v2/users/123/profile" in paths


def test_extract_paths_ignores_protocol_double_slash() -> None:
    # URLs like https://example.com/foo should not surface "//example.com/foo".
    paths = intel_engine._extract_paths("see https://example.com/foo for details")
    assert not any(p.startswith("//") for p in paths)


# --- attack matrix ---------------------------------------------------------


def test_build_attack_matrix_cartesian_product_for_xss() -> None:
    profile = intel_engine._default_attack_matrix()["xss"]
    expected = len(profile["vectors"]) * len(profile["encodings"]) * len(profile["bypasses"])
    combos = intel_engine.build_attack_matrix("xss", limit=expected + 100)
    assert len(combos) == expected


def test_build_attack_matrix_includes_stacked_encodings() -> None:
    """Every web class must offer at least one stacked-encoding entry so
    hunters attempt multi-layered payloads (e.g. html-entity then URL)
    that defeat WAFs whose decoder only runs once."""
    for cls in ("xss", "sqli", "ssrf", "idor"):
        encs = intel_engine._default_attack_matrix()[cls]["encodings"]
        stacked = [e for e in encs if "+" in e or e == "double-url"]
        assert stacked, f"{cls} has no stacked encodings: {encs}"


def test_build_attack_matrix_respects_limit() -> None:
    combos = intel_engine.build_attack_matrix("ssrf", limit=10)
    assert len(combos) == 10


def test_build_attack_matrix_returns_empty_for_unknown_class() -> None:
    assert intel_engine.build_attack_matrix("nonexistent", limit=20) == []


def test_build_attack_matrix_covers_ssti_and_oauth() -> None:
    # SSTI and OAuth were added on top of PR #13's original 4 classes.
    assert intel_engine.build_attack_matrix("ssti", limit=1)
    assert intel_engine.build_attack_matrix("oauth", limit=1)


# --- suggest_for_tech -------------------------------------------------------


def test_suggest_for_tech_deduplicates(capsys) -> None:
    intel_engine.suggest_for_tech("Rails with GraphQL and rails")
    out = capsys.readouterr().out
    assert out.count("[rails] → IDOR") == 1


# --- analyze_hacktivity ----------------------------------------------------


def test_analyze_hacktivity_extracts_roi_and_paths(tmp_path: Path, monkeypatch) -> None:
    data = "\n".join(
        [
            "- [HIGH] ($5,000) IDOR on /api/users",
            "- [CRIT] ($12k) SSRF in /import/fetch",
            "- [MED] ($1,000) CORS misconfiguration on /auth/callback",
        ]
    )
    hacktivity = tmp_path / "hacktivity.md"
    hacktivity.write_text(data)
    monkeypatch.chdir(tmp_path)
    intel = intel_engine.analyze_hacktivity(hacktivity)
    assert intel["total_reports"] == 3
    assert intel["vuln_roi"], "expected ROI entries for paid reports"
    assert "/api/users" in intel["top_paths"]


# --- show_matrix CLI -------------------------------------------------------


def test_show_matrix_reports_unknown_class(capsys) -> None:
    code = intel_engine.show_matrix("jwt", limit=10)
    out = capsys.readouterr().out
    assert code == 1
    assert "No matrix profile" in out
