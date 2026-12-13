"""`ai-surface share --private` sends the private flag and says so in the output."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from ai_surface import share
from ai_surface.cli import app

runner = CliRunner()


def test_upload_sends_private_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict = {}

    class _Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return json.dumps({"ok": True, "url": "https://share.test/r/abc/", "private": True}).encode()

    def fake_urlopen(req, timeout=0):
        seen["body"] = json.loads(req.data.decode())
        return _Resp()

    monkeypatch.setenv("AI_SURFACE_SHARE_URL", "https://share.test")
    monkeypatch.setattr(share.urllib.request, "urlopen", fake_urlopen)
    share.upload({"findings": [], "tool_version": "t"}, email="a@b.co", token=None, repository="r",
                 private=True)
    assert seen["body"]["private"] is True
    share.upload({"findings": [], "tool_version": "t"}, email="a@b.co", token=None, repository="r")
    assert seen["body"]["private"] is False


def test_upload_falls_back_when_default_host_does_not_resolve(monkeypatch: pytest.MonkeyPatch) -> None:
    import socket
    import urllib.error

    calls: list = []

    class _Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return json.dumps({"ok": True, "url": "https://fallback/r/x/"}).encode()

    def fake_urlopen(req, timeout=0):
        calls.append(req.full_url)
        if "share.ai-surface.apisec.ai" in req.full_url:
            raise urllib.error.URLError(socket.gaierror(8, "nodename nor servname provided"))
        return _Resp()

    monkeypatch.delenv("AI_SURFACE_SHARE_URL", raising=False)
    monkeypatch.setattr(share.urllib.request, "urlopen", fake_urlopen)
    reply = share.upload({"findings": [], "tool_version": "t"}, email="a@b.co", token=None, repository="r")
    assert reply["ok"] is True
    assert calls == [share.DEFAULT_SHARE_URL + "/share", share.FALLBACK_SHARE_URL + "/share"]

    # A user-set endpoint never falls back.
    calls.clear()
    monkeypatch.setenv("AI_SURFACE_SHARE_URL", "https://share.ai-surface.apisec.ai")
    monkeypatch.setattr(share, "DEFAULT_SHARE_URL", "https://other.example")
    with pytest.raises(share.ShareError):
        share.upload({"findings": [], "tool_version": "t"}, email="a@b.co", token=None, repository="r")
    assert len(calls) == 1


def test_upload_refuses_non_https_endpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AI_SURFACE_SHARE_URL", "http://share.example.com")
    with pytest.raises(share.ShareError, match="https"):
        share.upload({"findings": [], "tool_version": "t"}, email="a@b.co", token=None, repository="r")
    assert share._allowed_endpoint("http://127.0.0.1:8000/share")
    assert share._allowed_endpoint("https://share.ai-surface.apisec.ai/share")
    assert not share._allowed_endpoint("file:///etc/passwd")


def test_cli_private_flag_reaches_upload(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AI_SURFACE_STATE_DIR", str(tmp_path / "state"))
    (tmp_path / "repo").mkdir()
    (tmp_path / "repo" / "app.py").write_text("print('hi')\n")
    seen: dict = {}

    def fake_upload(report, *, email, token, repository, private=False, timeout=30.0):
        seen.update(private=private, repository=repository)
        return {"ok": True, "url": "https://share.test/r/xyz/", "token": "tok", "private": private}

    monkeypatch.setattr(share, "upload", fake_upload)
    args = ["share", str(tmp_path / "repo"), "--email", "dev@bank.com", "--yes", "--private"]
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    assert seen["private"] is True
    assert "Private link" in result.output
    assert "https://share.test/r/xyz/" in result.output
