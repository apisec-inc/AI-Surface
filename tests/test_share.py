"""Tests for ``ai-surface share``: state handling, payload hygiene, and the upload call."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from ai_surface import share
from ai_surface.cli import app


@pytest.fixture(autouse=True)
def _isolated_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AI_SURFACE_STATE_DIR", str(tmp_path / "state"))


def test_state_roundtrip_and_forget() -> None:
    assert share.load_state() == {}
    share.save_state({"email": "a@b.co", "token": "t1"})
    assert share.load_state()["token"] == "t1"
    assert share.forget() is True
    assert share.load_state() == {}
    assert share.forget() is False


def test_hint_shown_once() -> None:
    assert share.hint_shown() is False
    share.mark_hint_shown()
    assert share.hint_shown() is True


def test_sanitize_report_drops_local_path() -> None:
    out = share.sanitize_report({"scan_root": "/Users/someone/code/myapp", "findings": []})
    assert out["scan_root"] == "myapp"


@pytest.mark.parametrize("value,ok", [("dev@example.com", True), ("nope", False), ("a@b", False)])
def test_valid_email(value: str, ok: bool) -> None:
    assert share.valid_email(value) is ok


def test_upload_posts_json_and_returns_reply(monkeypatch: pytest.MonkeyPatch) -> None:
    captured = {}

    class _Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return json.dumps({"ok": True, "url": "https://x/r/abc/", "token": "tok"}).encode()

    def fake_urlopen(req, timeout=0):
        captured["url"] = req.full_url
        captured["body"] = json.loads(req.data.decode())
        return _Resp()

    monkeypatch.setenv("AI_SURFACE_SHARE_URL", "https://share.test")
    monkeypatch.setattr(share.urllib.request, "urlopen", fake_urlopen)
    reply = share.upload({"tool_version": "1.2.0", "findings": []}, email="dev@example.com",
                         token=None, repository="myapp")
    assert reply["url"].startswith("https://x/")
    assert captured["url"] == "https://share.test/share"
    assert captured["body"]["email"] == "dev@example.com"
    assert captured["body"]["repository"] == "myapp"
    assert "token" not in captured["body"]


def test_upload_requires_email_or_token() -> None:
    with pytest.raises(share.ShareError):
        share.upload({"findings": []}, email=None, token=None, repository="x")


def test_cli_share_forget_and_bad_email(tmp_path: Path) -> None:
    runner = CliRunner()
    res = runner.invoke(app, ["share", "--forget"])
    assert res.exit_code == 0 and "nothing stored" in res.output
    res = runner.invoke(app, ["share", str(tmp_path), "--email", "not-an-email", "--yes"])
    assert res.exit_code == 2


def test_cli_share_end_to_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "app.py").write_text("import openai\nclient = openai.OpenAI()\n", encoding="utf-8")
    seen = {}

    def fake_upload(report, *, email, token, repository, private=False, timeout=30.0):
        seen["email"] = email
        seen["repository"] = repository
        seen["scan_root"] = report["scan_root"]
        return {"ok": True, "url": "https://share.test/r/abc123/", "token": "tok-1"}

    monkeypatch.setattr(share, "upload", fake_upload)
    runner = CliRunner()
    res = runner.invoke(app, ["share", str(tmp_path), "--email", "dev@example.com", "--yes"])
    assert res.exit_code == 0, res.output
    assert "https://share.test/r/abc123/" in res.output
    assert seen["email"] == "dev@example.com"
    assert seen["scan_root"] == tmp_path.name  # local path not sent
    assert share.load_state()["token"] == "tok-1"
    # second run uses the stored token and does not need an email
    seen.clear()
    res = runner.invoke(app, ["share", str(tmp_path), "--yes"])
    assert res.exit_code == 0, res.output
    assert seen["email"] is None
