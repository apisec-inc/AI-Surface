"""Tests for `ai-surface init --agent` and `ai-surface doctor`."""
from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from ai_surface.cli import app

runner = CliRunner()


def test_init_agent_claude_code_matches_legacy_flag(tmp_path: Path) -> None:
    result = runner.invoke(app, ["init", str(tmp_path), "--agent", "claude-code"])
    assert result.exit_code == 0, result.output
    settings = json.loads((tmp_path / ".claude" / "settings.json").read_text())
    assert "PostToolUse" in settings["hooks"]
    mcp = json.loads((tmp_path / ".mcp.json").read_text())
    assert mcp["mcpServers"]["ai-surface"] == {"command": "ai-surface", "args": ["mcp"]}


def test_init_agent_cursor_writes_project_mcp(tmp_path: Path) -> None:
    result = runner.invoke(app, ["init", str(tmp_path), "--agent", "cursor"])
    assert result.exit_code == 0, result.output
    cfg = json.loads((tmp_path / ".cursor" / "mcp.json").read_text())
    assert cfg["mcpServers"]["ai-surface"]["args"] == ["mcp"]
    # Re-run keeps the file and reports the existing entry.
    again = runner.invoke(app, ["init", str(tmp_path), "--agent", "cursor"])
    assert again.exit_code == 0
    assert "already present" in again.output


def test_init_agent_merges_existing_config(tmp_path: Path) -> None:
    vscode = tmp_path / ".vscode"
    vscode.mkdir()
    (vscode / "mcp.json").write_text(json.dumps({"servers": {"other": {"command": "x"}}}))
    result = runner.invoke(app, ["init", str(tmp_path), "--agent", "vscode"])
    assert result.exit_code == 0, result.output
    cfg = json.loads((vscode / "mcp.json").read_text())
    assert set(cfg["servers"]) == {"other", "ai-surface"}
    assert cfg["servers"]["ai-surface"]["type"] == "stdio"


def test_init_agent_opencode(tmp_path: Path) -> None:
    result = runner.invoke(app, ["init", str(tmp_path), "--agent", "opencode"])
    assert result.exit_code == 0, result.output
    cfg = json.loads((tmp_path / "opencode.json").read_text())
    assert cfg["mcp"]["ai-surface"]["command"] == ["ai-surface", "mcp"]


def test_init_agent_codex_prints_snippet_only(tmp_path: Path) -> None:
    result = runner.invoke(app, ["init", str(tmp_path), "--agent", "codex"])
    assert result.exit_code == 0, result.output
    assert "[mcp_servers.ai-surface]" in result.output
    assert not list(tmp_path.iterdir())  # nothing written into the repo


def test_init_agent_unknown(tmp_path: Path) -> None:
    result = runner.invoke(app, ["init", str(tmp_path), "--agent", "emacs"])
    assert result.exit_code == 2


def test_init_conflicting_flags(tmp_path: Path) -> None:
    result = runner.invoke(app, ["init", str(tmp_path), "--claude-code", "--agent", "cursor"])
    assert result.exit_code == 2


def test_doctor_reports_agent_configs(tmp_path: Path) -> None:
    runner.invoke(app, ["init", str(tmp_path), "--agent", "cursor"])
    result = runner.invoke(app, ["doctor", str(tmp_path)])
    assert "Cursor MCP" in result.output
    assert "Python" in result.output


def test_doctor_without_configs_points_to_init(tmp_path: Path) -> None:
    result = runner.invoke(app, ["doctor", str(tmp_path)])
    assert "init --agent" in result.output


def test_skill_file_ships_with_repo_and_package() -> None:
    repo_skill = Path(__file__).resolve().parents[1] / "skills" / "ai-surface" / "SKILL.md"
    text = repo_skill.read_text(encoding="utf-8")
    assert text.startswith("---\nname: ai-surface\n")
    assert text.splitlines()[2].startswith("description:")
    # Every command the skill tells an agent to run exists.
    for cmd in ("scan", "compare", "init", "doctor", "share", "version"):
        assert runner.invoke(app, [cmd, "--help"]).exit_code == 0, cmd
