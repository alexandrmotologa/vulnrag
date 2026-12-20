"""Anti-SSRF outbound SecOps webhook dispatcher with HMAC-SHA256 signing."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import socket
from datetime import UTC, datetime
from urllib.parse import urlparse

import httpx


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_webhook_url(raw_url: str) -> str:
    """Validate that an outbound webhook URL is public HTTPS with no SSRF vectors."""
    url = (raw_url or "").strip()
    if not url:
        raise ValueError("Webhook URL is required.")
    parsed = urlparse(url)
    if parsed.scheme.lower() != "https":
        raise ValueError("Webhook URL must use https://.")
    if parsed.username or parsed.password:
        raise ValueError("Webhook URL must not embed credentials.")
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise ValueError("Webhook URL is missing a hostname.")
    if hostname in {"localhost", "localhost.localdomain", "metadata.google.internal"}:
        raise ValueError("Webhook hostname is blocked by SSRF policy.")

    # Direct IP literal check
    try:
        ip_lit = ipaddress.ip_address(hostname)
        if _is_forbidden_ip(ip_lit):
            raise ValueError("Webhook target IP address is blocked by SSRF policy.")
        return url
    except ValueError as exc:
        if "SSRF policy" in str(exc):
            raise

    # DNS resolution check
    try:
        addr_info = socket.getaddrinfo(hostname, parsed.port or 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve webhook hostname '{hostname}'.") from exc

    if not addr_info:
        raise ValueError("Webhook hostname resolved to no addresses.")

    for entry in addr_info:
        resolved_ip = entry[4][0]
        try:
            ip_obj = ipaddress.ip_address(resolved_ip)
        except ValueError:
            continue
        if _is_forbidden_ip(ip_obj):
            raise ValueError("Webhook hostname resolved to a blocked private/internal IP address.")

    return url


def sign_payload(body_bytes: bytes, secret: str) -> str:
    """Compute HMAC-SHA256 signature header value."""
    digest = hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def dispatch_webhook(
    raw_url: str,
    payload: dict,
    *,
    hmac_secret: str = "",
) -> dict:
    """Validate URL against SSRF rules and POST signed JSON payload without redirects."""
    safe_url = validate_webhook_url(raw_url)
    timestamp = datetime.now(UTC).isoformat()
    envelope = {
        "event": "vulnrag.finding.approved",
        "timestamp": timestamp,
        "data": payload,
    }
    body_bytes = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "vulnrag-webhook/0.1",
        "X-VulnRAG-Timestamp": timestamp,
    }
    if hmac_secret:
        headers["X-VulnRAG-Signature"] = sign_payload(body_bytes, hmac_secret)

    with httpx.Client(timeout=6.0, follow_redirects=False) as client:
        resp = client.post(safe_url, content=body_bytes, headers=headers)

    if 300 <= resp.status_code < 400:
        raise RuntimeError("Webhook endpoint attempted a redirect, which is disallowed by SSRF policy.")
    if resp.status_code >= 400:
        raise RuntimeError(f"Webhook endpoint rejected payload with HTTP {resp.status_code}.")

    return {
        "status_code": resp.status_code,
        "signed": bool(hmac_secret),
        "dispatched_at": timestamp,
    }
