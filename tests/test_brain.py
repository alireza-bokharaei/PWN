"""Tests for tools.brain record_result — status expansion + frontmatter fix."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

_spec = importlib.util.spec_from_file_location(
    "brain", REPO_ROOT / "tools" / "brain.py"
)
assert _spec and _spec.loader
brain = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(brain)


def _init_brain(tmp_path: Path) -> Path:
    root = tmp_path / "brain"
    brain.init_brain(root)
    return root


def test_record_accepts_autopilot_emitted_statuses(tmp_path):
    """Every status the autopilot/hunt skills emit must be accepted."""
    root = _init_brain(tmp_path)

    for status, technique, details in [
        ("recon", "coverage-idor", "80% matrix"),
        ("waf-map", "edge", "cf on app"),
        ("waf-bypass", "L2+L4", "partial bypass"),
        ("browser-rejected", "dom-xss", "no sink"),
        ("da-killed", "idor", "public data"),
        ("chain", "idor->ssrf", "next hop"),
        ("duplicate", "open-redirect", "already filed"),
        ("policy", "dos", "oos"),
    ]:
        brain.record_result(root, "app.example.com", status, technique, details)

    content = (root / "targets" / "app-example-com.md").read_text()
    assert "[RECON] coverage-idor" in content
    assert "[WAF-MAP] edge" in content
    assert "[WAF-BYPASS] L2+L4" in content
    assert "[BROWSER REJECTED] dom-xss" in content
    assert "[DA KILLED] idor" in content
    assert "[CHAIN] idor->ssrf" in content
    assert "[DUPLICATE] open-redirect" in content
    assert "[POLICY] dos" in content


def test_record_updates_last_updated_correctly(tmp_path):
    """Frontmatter last_updated refresh: stale → today, only first match."""
    root = _init_brain(tmp_path)
    target_file = brain.ensure_target_file(root, "api.example.com")

    content = target_file.read_text()
    # Corrupt the frontmatter date so we can verify refresh.
    stale = content.replace(
        f"last_updated: {brain.today()}",
        "last_updated: 2001-01-01",
        1,
    )
    # Inject a second "last_updated:" line inside the body to confirm only
    # the frontmatter line is touched (the old implementation would break here).
    stale += "\n- note: fake last_updated: 2010-01-01\n"
    target_file.write_text(stale)

    brain.record_result(root, "api.example.com", "confirmed", "idor", "cross-tenant read")

    refreshed = target_file.read_text()
    assert f"last_updated: {brain.today()}" in refreshed
    # Body line unchanged:
    assert "- note: fake last_updated: 2010-01-01" in refreshed
    assert "[CONFIRMED] idor" in refreshed


def test_record_rejects_unknown_status(tmp_path, capsys):
    """Invalid statuses must sys.exit(1), not crash or silently accept."""
    _init_brain(tmp_path)
    import pytest

    with pytest.raises(SystemExit) as exc:
        brain.record_result(tmp_path / "brain", "x.example.com", "bogus", "t", "d")
    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert "status must be one of" in err


def test_touch_last_updated_appends_when_missing(tmp_path):
    """If frontmatter lacks last_updated, the helper should add it once."""
    f = tmp_path / "target.md"
    f.write_text("---\ntarget: x\n---\nbody\n")
    brain._touch_last_updated(f)
    assert f"last_updated: {brain.today()}" in f.read_text()
