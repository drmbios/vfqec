"""Notifications: always a local JSONL feed, optionally a signed webhook.

Webhook bodies carry check names, statuses and counts only, never paths' contents or
keys. Set ``VFQEC_AI_WEBHOOK_SECRET`` to have each request signed with HMAC-SHA256
(``X-VFQEC-Signature: sha256=<hex>`` over ``timestamp + "." + body``) so the receiver
can reject forgeries and replays. Only HTTPS is used, except to a loopback address.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import ipaddress
import json
import os
from urllib.parse import urlsplit

from vfqec.ai import audit, state
from vfqec.ai.safety import scrub

SECRET_ENV = "VFQEC_AI_WEBHOOK_SECRET"


def check_url(url: str) -> str:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if parts.username or parts.password:
        raise ValueError("webhook URLs must not contain credentials; use the secret instead")
    loopback = host == "localhost"
    try:
        loopback = loopback or ipaddress.ip_address(host).is_loopback
    except ValueError:
        pass
    if parts.scheme == "https" and host:
        return url
    if parts.scheme == "http" and loopback:
        return url
    raise ValueError("webhooks must use https (http only to localhost)")


def _feed():
    return state.home() / "notifications.jsonl"


def notify(
    settings: state.Settings, title: str, level: str, events: list[dict], *, post=None
) -> dict:
    payload = scrub(
        {
            "source": "vfqec",
            "ts": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
            "level": level,
            "title": title,
            "events": events[:100],
        }
    )
    state.append_private(_feed(), json.dumps(payload, sort_keys=True, ensure_ascii=True))
    delivered = {"feed": True}
    if settings.webhook_url:
        try:
            delivered["webhook"] = (post or _post)(check_url(settings.webhook_url), payload)
        except Exception as exc:  # noqa: BLE001 - never let alerting crash monitoring
            delivered["webhook"] = f"failed: {type(exc).__name__}"
    audit.record("notified", level=level, title=payload["title"], delivered=delivered)
    return delivered


def sign_body(secret: bytes, timestamp: str, body: bytes) -> str:
    mac = hmac.new(secret, timestamp.encode() + b"." + body, hashlib.sha256)
    return "sha256=" + mac.hexdigest()


def _post(url: str, payload: dict) -> int:
    import httpx

    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    timestamp = str(int(dt.datetime.now(dt.UTC).timestamp()))
    headers = {"Content-Type": "application/json", "X-VFQEC-Timestamp": timestamp}
    secret = os.getenv(SECRET_ENV)
    if secret:
        headers["X-VFQEC-Signature"] = sign_body(secret.encode(), timestamp, body)
    with httpx.Client(timeout=10, follow_redirects=False) as client:
        response = client.post(url, content=body, headers=headers)
    return response.status_code


def recent(limit: int = 20) -> list[dict]:
    try:
        lines = _feed().read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    out = []
    for line in lines[-max(0, limit) :]:
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out
