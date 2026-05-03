"""Unit tests for tools/installer/translators.py."""
from __future__ import annotations

from pathlib import Path

from tools.installer.translators import PathMode, rewrite_paths


def test_rewrite_paths_render_mode():
    body = "Run: $CLAUDE_PROJECT_DIR/tools/brain.py brief target.com"
    out = rewrite_paths(body, PathMode.RENDER, repo_root=Path("/repo"))
    assert "$CLAUDE_PROJECT_DIR" not in out
    assert "../tools/brain.py" in out


def test_rewrite_paths_install_project():
    body = "Run: $CLAUDE_PROJECT_DIR/tools/brain.py brief x"
    out = rewrite_paths(body, PathMode.INSTALL_PROJECT, repo_root=Path("/abs/repo"))
    assert "$CLAUDE_PROJECT_DIR" not in out
    assert "/abs/repo/tools/brain.py" in out


def test_rewrite_paths_install_global():
    body = "Run: $CLAUDE_PROJECT_DIR/rules/hunting.md"
    out = rewrite_paths(body, PathMode.INSTALL_GLOBAL, repo_root=Path("/abs/repo"))
    assert "/abs/repo/rules/hunting.md" in out


def test_rewrite_paths_no_op_when_no_placeholder():
    body = "Plain text with no placeholder."
    out = rewrite_paths(body, PathMode.RENDER, repo_root=Path("/repo"))
    assert out == body
