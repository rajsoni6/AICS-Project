"""Target normalization shared by the scan API and reconnaissance engine."""

import ipaddress
import re
from urllib.parse import urlsplit


def normalize_target(value: str) -> str:
    """Return a normalized hostname/IP; reject URL paths and malformed targets."""
    raw = str(value or "").strip()
    if not raw or len(raw) > 2048:
        raise ValueError("Enter a valid domain or IP address.")

    parsed = urlsplit(raw if "://" in raw else f"//{raw}")
    if parsed.scheme and parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only HTTP or HTTPS target URLs are supported.")
    if parsed.username or parsed.password or parsed.port:
        raise ValueError("Enter only a hostname or IP address, without credentials or a port.")
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ValueError("Enter only a hostname or IP address, without a path or query.")

    host = (parsed.hostname or "").rstrip(".").lower()
    if not host:
        raise ValueError("Enter a valid domain or IP address.")

    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        pass

    if host == "localhost":
        return host
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("The target hostname is not valid.") from exc

    if len(host) > 253:
        raise ValueError("The target hostname is too long.")
    labels = host.split(".")
    label_pattern = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    if any(not label_pattern.fullmatch(label) for label in labels):
        raise ValueError("Enter a valid domain or IP address.")
    return host
