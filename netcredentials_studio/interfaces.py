"""
Interface discovery helpers for NetCredentials Studio.

Copyright (c) Ayman Elbanhawy / Softwaremile.com
Code updates by OpenAI Codex for repository modernization and documentation.
"""

from __future__ import annotations

from scapy.all import conf


def interface_choices() -> list[dict[str, str]]:
    """Return capture interfaces formatted for a user-facing combo box.

    Scapy exposes different metadata on different platforms and driver versions,
    so this routine defensively normalizes the fields the UI depends on.
    """

    choices: list[dict[str, str]] = []
    for iface in conf.ifaces.values():
        name = str(getattr(iface, "name", "") or "")
        description = str(getattr(iface, "description", "") or "")
        device = str(getattr(iface, "network_name", "") or name)
        mac = str(getattr(iface, "mac", "") or "")
        ips_obj = getattr(iface, "ips", {}) or {}
        ips: list[str] = []
        try:
            for values in ips_obj.values():
                ips.extend(str(value) for value in values)
        except Exception:
            # Some adapters expose non-standard IP collections; missing IPs should
            # not block the rest of the interface list from rendering.
            pass

        label_parts = [part for part in [name, description] if part]
        label = " - ".join(label_parts) if label_parts else device
        detail = ", ".join([value for value in [mac, " ".join(ips)] if value])
        if detail:
            label = f"{label} [{detail}]"
        choices.append(
            {
                "label": label,
                "device": device,
                "name": name,
                "description": description,
                "mac": mac,
                "ips": " ".join(ips),
            }
        )
    choices.sort(key=_sort_key)
    return choices


def _sort_key(choice: dict[str, str]) -> tuple[int, str]:
    """Promote common live-capture adapters to the top of the interface list."""

    text = f"{choice.get('name', '')} {choice.get('description', '')}".lower()
    name = choice.get("name", "").lower()
    has_mac = bool(choice.get("mac"))
    has_ip = bool(choice.get("ips"))
    if name in {"wi-fi", "wifi"}:
        priority = 0
    elif "ethernet" in text:
        priority = 1
    elif ("wi-fi" in text or "wireless" in text) and "direct" not in text and "virtual" not in text:
        priority = 2
    elif has_mac and has_ip and "bluetooth" not in text:
        priority = 3
    elif "wi-fi direct" in text or "virtual adapter" in text:
        priority = 4
    elif "bluetooth" in text:
        priority = 5
    elif "loopback" in text:
        priority = 8
    elif "wan miniport" in text:
        priority = 9
    else:
        priority = 6
    return priority, choice.get("name", "")
