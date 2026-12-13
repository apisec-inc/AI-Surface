"""``ai-surface share``: upload a scan's findings summary and get a link.

The free tool stays offline. Sharing is an explicit, per-run choice: the user
runs ``ai-surface share``, confirms, and the findings summary (the same JSON
the ``--output json`` reporter emits: surfaces, risk flags, file paths, framework
mappings) is sent to the share service, which returns a link to the hosted
viewer. Source code is never read by this module and never sent. Secret values
are not in the report (the secrets detector records name and type only).

A work email is asked for once; the service answers with a token that is kept
in the state directory so later shares do not ask again. ``share --forget``
removes it. No other command sends anything.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .integrations.core import state_dir

DEFAULT_SHARE_URL = "https://share.ai-surface.apisec.ai"
# The service's direct address. Used only when the default hostname does not
# resolve (for example before its DNS is in place), never when the user set
# AI_SURFACE_SHARE_URL themselves.
FALLBACK_SHARE_URL = "https://3rtisuymy5zszekp2mfi3jmqs40rznlg.lambda-url.us-east-1.on.aws"
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def share_url() -> str:
    return os.environ.get("AI_SURFACE_SHARE_URL", DEFAULT_SHARE_URL).rstrip("/")


def _is_name_resolution_error(exc: urllib.error.URLError) -> bool:
    reason = getattr(exc, "reason", None)
    return isinstance(reason, socket.gaierror) or "nodename nor servname" in str(reason) \
        or "Name or service not known" in str(reason) or "getaddrinfo" in str(reason)


def state_path() -> Path:
    return state_dir() / "share.json"


def load_state() -> dict[str, Any]:
    p = state_path()
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(data: dict[str, Any]) -> None:
    p = state_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, indent=2), encoding="utf-8")
    with contextlib.suppress(OSError):
        os.chmod(p, 0o600)


def forget() -> bool:
    """Remove the stored email and token. Returns True if something was removed."""
    p = state_path()
    if p.exists():
        p.unlink()
        return True
    return False


def valid_email(value: str) -> bool:
    return bool(_EMAIL_RE.match(value.strip()))


def hint_shown() -> bool:
    return bool(load_state().get("hint_shown"))


def mark_hint_shown() -> None:
    st = load_state()
    st["hint_shown"] = True
    save_state(st)


class ShareError(RuntimeError):
    pass


def upload(report: dict[str, Any], *, email: str | None, token: str | None,
           repository: str | None, private: bool = False, timeout: float = 30.0) -> dict[str, Any]:
    """POST the report to the share service. Returns the service's JSON reply.

    ``private`` asks for a link whose viewers must verify a work email with a
    one-time code before the report is served; the default link opens for
    anyone who has it.
    """
    body: dict[str, Any] = {"report": report, "repository": repository,
                            "tool_version": report.get("tool_version"), "private": bool(private)}
    if token:
        body["token"] = token
    elif email:
        body["email"] = email.strip()
    else:
        raise ShareError("an email or a token is required")
    data = json.dumps(body).encode("utf-8")
    headers = {"Content-Type": "application/json",
               "User-Agent": f"ai-surface/{report.get('tool_version', '?')}"}
    base = share_url()
    try:
        reply = _post(base + "/share", data, headers, timeout)
    except urllib.error.URLError as exc:
        if base != DEFAULT_SHARE_URL or not _is_name_resolution_error(exc):
            raise ShareError(f"could not reach the share service: {exc.reason}") from exc
        try:
            reply = _post(FALLBACK_SHARE_URL + "/share", data, headers, timeout)
        except urllib.error.URLError as exc2:
            raise ShareError(f"could not reach the share service: {exc2.reason}") from exc2
    if not isinstance(reply, dict) or not reply.get("ok"):
        raise ShareError(f"unexpected reply from the share service: {reply!r}")
    return reply


def _allowed_endpoint(url: str) -> bool:
    """Only https, or plain http to the local machine for development."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "https":
        return True
    return parts.scheme == "http" and parts.hostname in {"127.0.0.1", "localhost", "::1"}


def _post(url: str, data: bytes, headers: dict[str, str], timeout: float) -> Any:
    """One POST. HTTP errors become ShareError; connection errors propagate as URLError."""
    if not _allowed_endpoint(url):
        raise ShareError(f"share endpoint must be https (got {url!r}); check AI_SURFACE_SHARE_URL")
    req = urllib.request.Request(url, data=data, method="POST", headers=headers)
    try:
        # Scheme is checked above: https, or http to localhost only.
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310  # nosec B310
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            detail = json.loads(exc.read().decode("utf-8")).get("error", "")
        except Exception:  # noqa: BLE001
            detail = ""
        raise ShareError(f"share service answered {exc.code}: {detail or exc.reason}") from exc


def sanitize_report(report: dict[str, Any]) -> dict[str, Any]:
    """Drop the absolute local path; keep the directory name only."""
    out = dict(report)
    root = out.get("scan_root")
    if isinstance(root, str) and root:
        out["scan_root"] = Path(root).name or root
    return out
