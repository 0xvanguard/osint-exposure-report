"""
utils/helpers.py
Shared utility functions.
"""
import re
import socket


def is_valid_domain(domain: str) -> bool:
    pattern = re.compile(
        r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
    )
    return bool(pattern.match(domain))


def resolve_ip(domain: str) -> str | None:
    try:
        return socket.gethostbyname(domain)
    except Exception:
        return None


def safe_str(value, max_len: int = 100) -> str:
    return str(value)[:max_len] if value else ""
