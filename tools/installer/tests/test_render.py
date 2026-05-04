"""Render-mode tests — pre-render providers/<id>/ for inspection + commit."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]


def _run(args: list[str], cwd: Path, env: dict[str, str] | None = None) -> tuple[int, str]:
    env = {**os.environ, **(env or {}), "PYTHONPATH": str(REPO)}
    proc = subprocess.run(
        [sys.executable, "-m", "tools.installer", *args],
        cwd=cwd, env=env, check=False, capture_output=True, text=True,
    )
    return proc.returncode, proc.stdout + proc.stderr


def test_render_codex_creates_providers_dir(tmp_path: Path):
    """`render --target codex --render-root tmp` writes to <tmp>/providers/codex/."""
    rc, log = _run(
        ["render", "--targets", "codex", "--render-root", str(tmp_path)],
        cwd=REPO,
    )
    assert rc == 0, log
    out = tmp_path / "providers" / "codex"
    assert (out / "AGENTS.md").exists()
    assert (out / ".codex" / "agents").exists()
    assert (out / ".codex" / "prompts").exists()
    assert (out / ".codex" / "config.toml").exists()


def test_render_codex_omits_model_in_subagents(tmp_path: Path):
    """No agent.toml should set the model field — Codex picks default."""
    rc, _ = _run(
        ["render", "--targets", "codex", "--render-root", str(tmp_path)],
        cwd=REPO,
    )
    assert rc == 0
    agents_dir = tmp_path / "providers" / "codex" / ".codex" / "agents"
    bad = []
    for f in agents_dir.glob("*.toml"):
        text = f.read_text(encoding="utf-8")
        # Lines starting with "model = " are forbidden (we omit unconditionally).
        # model_reasoning_effort is allowed and tested elsewhere.
        for line in text.splitlines():
            if line.startswith("model = "):
                bad.append(f.name)
                break
    assert not bad, f"these agents leaked a model field: {bad}"


def test_render_codex_strips_claude_prose(tmp_path: Path):
    rc, _ = _run(
        ["render", "--targets", "codex", "--render-root", str(tmp_path)],
        cwd=REPO,
    )
    assert rc == 0
    agents_dir = tmp_path / "providers" / "codex" / ".codex" / "agents"
    forbidden = [
        "Claude Code",
        "the Agent tool",
        "the Task tool",
        "$CLAUDE_PROJECT_DIR",
    ]
    leaks: list[tuple[str, str]] = []
    for f in agents_dir.glob("*.toml"):
        text = f.read_text(encoding="utf-8")
        for pat in forbidden:
            if pat in text:
                leaks.append((f.name, pat))
    assert not leaks, f"prose leaks: {leaks}"


def test_render_is_idempotent(tmp_path: Path):
    """Running render twice produces byte-identical output."""
    rc1, _ = _run(
        ["render", "--targets", "codex", "--render-root", str(tmp_path)],
        cwd=REPO,
    )
    assert rc1 == 0
    snap1 = sorted(
        (str(p.relative_to(tmp_path)), p.read_bytes())
        for p in (tmp_path / "providers").rglob("*") if p.is_file()
    )
    rc2, _ = _run(
        ["render", "--targets", "codex", "--render-root", str(tmp_path)],
        cwd=REPO,
    )
    assert rc2 == 0
    snap2 = sorted(
        (str(p.relative_to(tmp_path)), p.read_bytes())
        for p in (tmp_path / "providers").rglob("*") if p.is_file()
    )
    assert snap1 == snap2, "render is not idempotent"


def test_committed_providers_match_render():
    """The committed providers/ tree must match what `render` produces.

    If this fails, run: `python3 -m tools.installer render --targets all`
    and commit the result.
    """
    rc, log = _run(["render", "--check"], cwd=REPO)
    assert rc == 0, log
