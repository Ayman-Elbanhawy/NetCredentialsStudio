"""
Credential extraction heuristics for NetCredentials Studio.

Copyright (c) Ayman Elbanhawy / Softwaremile.com
Code updates by OpenAI Codex for repository modernization and documentation.
"""

from __future__ import annotations

import base64
import re
from datetime import datetime
from typing import Iterable
from urllib.parse import parse_qs, unquote_plus

from scapy.all import IP, IPv6, Raw, TCP, UDP

from .models import CredentialEvent


# Common form field names that indicate username-like and password-like values.
USER_KEYS = {"user", "username", "login", "email", "userid", "account", "name"}
PASS_KEYS = {"pass", "password", "passwd", "pwd", "secret", "token"}


def packet_endpoints(pkt) -> tuple[str, str, str]:
    """Extract source, destination, and timestamp strings from a Scapy packet."""

    src = ""
    dst = ""
    if pkt.haslayer(IP):
        src = pkt[IP].src
        dst = pkt[IP].dst
    elif pkt.haslayer(IPv6):
        src = pkt[IPv6].src
        dst = pkt[IPv6].dst

    if pkt.haslayer(TCP):
        src = f"{src}:{pkt[TCP].sport}" if src else str(pkt[TCP].sport)
        dst = f"{dst}:{pkt[TCP].dport}" if dst else str(pkt[TCP].dport)
    elif pkt.haslayer(UDP):
        src = f"{src}:{pkt[UDP].sport}" if src else str(pkt[UDP].sport)
        dst = f"{dst}:{pkt[UDP].dport}" if dst else str(pkt[UDP].dport)
    return src, dst, datetime.fromtimestamp(float(getattr(pkt, "time", 0))).isoformat(sep=" ", timespec="seconds")


def parse_packet(pkt) -> tuple[list[CredentialEvent], str]:
    """Parse a single packet into zero or more credential events plus a log line."""

    if not pkt.haslayer(Raw):
        return [], ""
    raw = bytes(pkt[Raw].load)
    text = raw.decode("utf-8", errors="ignore")
    src, dst, timestamp = packet_endpoints(pkt)
    events: list[CredentialEvent] = []
    logs: list[str] = []

    # HTTP often contains mixed headers, cookies, and forms in the same payload.
    # When it matches, we let the HTTP parser handle the full request body.
    is_http = _looks_like_http(text)
    http_events = list(parse_http(text, timestamp, src, dst)) if is_http else []
    events.extend(http_events)

    # Non-HTTP traffic is checked against smaller protocol-specific heuristics.
    if not is_http:
        ftp_events = list(parse_ftp(text, timestamp, src, dst))
        events.extend(ftp_events)
        if not ftp_events:
            events.extend(parse_mail(text, timestamp, src, dst))
            events.extend(parse_telnet_or_irc(text, timestamp, src, dst))

    summary = " | ".join(f"{item.protocol} credential from {item.source} to {item.destination}" for item in events)
    if summary:
        logs.append(summary)
    return events, "\n".join(logs)


def parse_http(text: str, timestamp: str, src: str, dst: str) -> Iterable[CredentialEvent]:
    """Extract HTTP Basic auth, form credentials, and suspicious cookies."""

    lower = text.lower()
    if "http/" not in lower and not lower.startswith(("get ", "post ", "put ")):
        return []

    events: list[CredentialEvent] = []
    host = _header(text, "Host") or ""
    auth = _header(text, "Authorization")
    if auth and auth.lower().startswith("basic "):
        token = auth.split(" ", 1)[1].strip()
        try:
            decoded = base64.b64decode(token + "=" * (-len(token) % 4)).decode("utf-8", errors="ignore")
            username, password = decoded.split(":", 1) if ":" in decoded else (decoded, "")
            events.append(CredentialEvent(timestamp, "HTTP Basic", username, password, src, dst, f"Host: {host}"))
        except Exception:
            # Packets may be truncated or malformed; invalid auth blobs are ignored.
            pass

    body = text.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in text else ""
    if body:
        form = parse_qs(body, keep_blank_values=True)
        username = _first_matching(form, USER_KEYS)
        password = _first_matching(form, PASS_KEYS)
        if username or password:
            events.append(
                CredentialEvent(
                    timestamp,
                    "HTTP Form",
                    username,
                    password,
                    src,
                    dst,
                    f"Host: {host}; keys: {', '.join(sorted(form.keys()))[:160]}",
                )
            )

    cookie = _header(text, "Cookie")
    if cookie and any(name in cookie.lower() for name in ("session", "token", "auth", "sid")):
        events.append(CredentialEvent(timestamp, "HTTP Cookie", "", cookie, src, dst, f"Host: {host}"))
    return events


def parse_ftp(text: str, timestamp: str, src: str, dst: str) -> Iterable[CredentialEvent]:
    """Extract cleartext FTP login commands."""

    events: list[CredentialEvent] = []
    user = _regex(text, r"USER\s+(.+)")
    password = _regex(text, r"PASS\s+(.+)")
    if user:
        events.append(CredentialEvent(timestamp, "FTP", user, "", src, dst, "FTP USER command"))
    if password:
        events.append(CredentialEvent(timestamp, "FTP", "", password, src, dst, "FTP PASS command"))
    return events


def parse_mail(text: str, timestamp: str, src: str, dst: str) -> Iterable[CredentialEvent]:
    """Extract cleartext and AUTH PLAIN style mail login material."""

    events: list[CredentialEvent] = []
    auth_plain = _regex(text, r"AUTH\s+PLAIN\s+([A-Za-z0-9+/=]+)", re.I)
    if auth_plain:
        try:
            decoded = base64.b64decode(auth_plain).decode("utf-8", errors="ignore").strip("\x00")
            parts = [part for part in decoded.split("\x00") if part]
            username = parts[-2] if len(parts) >= 2 else ""
            password = parts[-1] if parts else decoded
            events.append(CredentialEvent(timestamp, "MAIL AUTH", username, password, src, dst, "AUTH PLAIN"))
        except Exception:
            pass
    user = _regex(text, r"(USER|LOGIN)\s+(.+)", re.I, group=2)
    password = _regex(text, r"(PASS|PASSWORD)\s+(.+)", re.I, group=2)
    if user or password:
        events.append(CredentialEvent(timestamp, "MAIL", user, password, src, dst, "Cleartext mail login marker"))
    return events


def parse_telnet_or_irc(text: str, timestamp: str, src: str, dst: str) -> Iterable[CredentialEvent]:
    """Extract simple IRC identify traffic and terminal login prompts."""

    events: list[CredentialEvent] = []
    nick = _regex(text, r"NICK\s+(.+)", re.I)
    identify = _regex(text, r"(NS\s+IDENTIFY|nickserv\s+:identify)\s+(.+)", re.I, group=2)
    if nick or identify:
        events.append(CredentialEvent(timestamp, "IRC", nick, identify, src, dst, "IRC nickserv credential marker"))
    login = _regex(text, r"(login|username)[: ]+([^\r\n]+)", re.I, group=2)
    password = _regex(text, r"password[: ]+([^\r\n]+)", re.I)
    if login or password:
        events.append(CredentialEvent(timestamp, "Telnet", login, password, src, dst, "Terminal login prompt marker"))
    return events


def _header(text: str, name: str) -> str | None:
    """Return a single HTTP-style header value from a raw payload."""

    match = re.search(rf"^{re.escape(name)}:\s*(.+)$", text, re.I | re.M)
    return match.group(1).strip() if match else None


def _looks_like_http(text: str) -> bool:
    """Fast pre-check used to avoid running every parser on every payload."""

    lower = text.lower()
    return "http/" in lower or lower.startswith(("get ", "post ", "put ", "delete ", "patch ", "head "))


def _regex(text: str, pattern: str, flags: int = 0, group: int = 1) -> str:
    """Run a search and URL-decode the captured result for display."""

    match = re.search(pattern, text, flags)
    return unquote_plus(match.group(group).strip()) if match else ""


def _first_matching(form: dict[str, list[str]], keys: set[str]) -> str:
    """Return the first form value whose field name resembles a target key."""

    for key, values in form.items():
        lower = key.lower()
        if lower in keys or any(token in lower for token in keys):
            return values[0] if values else ""
    return ""
