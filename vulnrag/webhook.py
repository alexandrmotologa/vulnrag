"""Anti-SSRF outbound SecOps webhook dispatcher with DNS pinning and HMAC-SHA256 signing."""

from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import socket
import ssl
from datetime import UTC, datetime
from urllib.parse import urlparse

_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    # Unwrap IPv6-mapped IPv4 (e.g. ::ffff:127.0.0.1, ::ffff:169.254.169.254)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NETWORK:
        return True
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def resolve_and_validate_webhook_url(raw_url: str) -> tuple[str, str, int, str, str]:
    """Validate URL against SSRF policy and return (url, hostname, port, path, pinned_ip)."""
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
    port = parsed.port or 443
    if port not in {443, 8443}:
        raise ValueError("Webhook port must be 443 or 8443.")
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    # Direct IP literal check
    try:
        ip_lit = ipaddress.ip_address(hostname)
        if _is_forbidden_ip(ip_lit):
            raise ValueError("Webhook target IP address is blocked by SSRF policy.")
        return url, hostname, port, path, str(ip_lit)
    except ValueError as exc:
        if "SSRF policy" in str(exc):
            raise

    try:
        addr_info = socket.getaddrinfo(hostname, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve webhook hostname '{hostname}'.") from exc

    if not addr_info:
        raise ValueError("Webhook hostname resolved to no addresses.")

    pinned_ip = ""
    for entry in addr_info:
        resolved_ip = entry[4][0]
        try:
            ip_obj = ipaddress.ip_address(resolved_ip)
        except ValueError:
            continue
        if _is_forbidden_ip(ip_obj):
            raise ValueError("Webhook hostname resolved to a blocked private/internal IP address.")
        if not pinned_ip:
            pinned_ip = str(ip_obj)

    if not pinned_ip:
        raise ValueError("Webhook hostname resolved to no valid public IP addresses.")

    return url, hostname, port, path, pinned_ip


def validate_webhook_url(raw_url: str) -> str:
    """Validate that an outbound webhook URL is public HTTPS with no SSRF vectors."""
    url, _hostname, _port, _path, _pinned_ip = resolve_and_validate_webhook_url(raw_url)
    return url


def sign_payload(body_bytes: bytes, secret: str) -> str:
    """Compute HMAC-SHA256 signature header value."""
    digest = hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection pinned to a pre-validated IP to prevent DNS rebinding (TOCTOU)."""

    def __init__(self, hostname: str, pinned_ip: str, port: int, timeout: float = 6.0) -> None:
        super().__init__(hostname, port=port, timeout=timeout, context=ssl.create_default_context())
        self._pinned_ip = pinned_ip
        self._tls_hostname = hostname

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout, self.source_address)
        try:
            peer_ip = ipaddress.ip_address(raw_sock.getpeername()[0])
            if _is_forbidden_ip(peer_ip):
                raw_sock.close()
                raise ValueError("Connected peer IP address is blocked by SSRF policy.")
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._tls_hostname)
        except Exception:
            raw_sock.close()
            raise


def dispatch_webhook(
    raw_url: str,
    payload: dict,
    *,
    hmac_secret: str = "",
) -> dict:
    """Validate URL, pin DNS resolution, and POST signed JSON payload without redirects."""
    _safe_url, hostname, port, path, pinned_ip = resolve_and_validate_webhook_url(raw_url)
    timestamp = datetime.now(UTC).isoformat()
    envelope = {
        "event": "vulnrag.finding.approved",
        "timestamp": timestamp,
        "data": payload,
    }
    body_bytes = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
    headers = {
        "Host": hostname if port == 443 else f"{hostname}:{port}",
        "Content-Type": "application/json",
        "Content-Length": str(len(body_bytes)),
        "User-Agent": "vulnrag-webhook/0.1",
        "X-VulnRAG-Timestamp": timestamp,
        "Connection": "close",
    }
    if hmac_secret:
        headers["X-VulnRAG-Signature"] = sign_payload(body_bytes, hmac_secret)

    conn = _PinnedHTTPSConnection(hostname, pinned_ip, port, timeout=6.0)
    try:
        conn.request("POST", path, body=body_bytes, headers=headers)
        resp = conn.getresponse()
        status_code = resp.status
        resp.read(4096)
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        raise RuntimeError(f"Webhook delivery failed: {exc}") from exc
    finally:
        conn.close()

    if 300 <= status_code < 400:
        raise RuntimeError("Webhook endpoint attempted a redirect, which is disallowed by SSRF policy.")
    if status_code >= 400:
        raise RuntimeError(f"Webhook endpoint rejected payload with HTTP {status_code}.")

    return {
        "status_code": status_code,
        "signed": bool(hmac_secret),
        "dispatched_at": timestamp,
    }
