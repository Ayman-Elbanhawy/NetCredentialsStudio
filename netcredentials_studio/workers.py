"""
Background capture and import workers for NetCredentials Studio.

Copyright (c) Ayman Elbanhawy / Softwaremile.com
Code updates by OpenAI Codex for repository modernization and documentation.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from PySide6.QtCore import QObject, Signal, Slot
from scapy.all import AsyncSniffer, PcapReader, sniff

from .parser import parse_packet


class PcapWorker(QObject):
    """Read packets from disk on a worker thread and emit parsed credential events."""

    event = Signal(object)
    log = Signal(str)
    finished = Signal(int, int)
    failed = Signal(str)

    def __init__(self, path: Path) -> None:
        super().__init__()
        self.path = path

    @Slot()
    def run(self) -> None:
        """Process a PCAP file sequentially so the UI stays responsive."""

        packets = 0
        creds = 0
        try:
            for pkt in PcapReader(str(self.path)):
                packets += 1
                events, log = parse_packet(pkt)
                for event in events:
                    creds += 1
                    self.event.emit(event)
                if log:
                    self.log.emit(log)
            self.finished.emit(packets, creds)
        except Exception as exc:
            self.failed.emit(str(exc))


class LiveWorker(QObject):
    """Drive an asynchronous Scapy sniffer and forward parsed results to the UI."""

    event = Signal(object)
    log = Signal(str)
    packet_seen = Signal(int)
    status = Signal(str)
    failed = Signal(str)

    def __init__(self) -> None:
        super().__init__()
        self.sniffer: AsyncSniffer | None = None
        self.packet_count = 0
        self.credential_count = 0

    def start(self, iface: str, bpf_filter: str = "") -> None:
        """Start a live packet capture for the selected interface and filter."""

        if self.sniffer and self.sniffer.running:
            self.status.emit("Capture is already running.")
            return
        try:
            self.packet_count = 0
            self.credential_count = 0
            kwargs: dict[str, Any] = {"iface": iface, "prn": self._packet, "store": False}
            if bpf_filter.strip():
                kwargs["filter"] = bpf_filter.strip()
            self.sniffer = AsyncSniffer(**kwargs)
            self.sniffer.start()
            if not self.sniffer.running:
                self.failed.emit("Live capture did not start. Try running as Administrator and confirm Npcap is installed.")
                return
            self.status.emit("Live capture started.")
        except Exception as exc:
            self.failed.emit(str(exc))

    def stop(self) -> None:
        """Stop the live sniffer without tearing down the rest of the session state."""

        try:
            if self.sniffer and self.sniffer.running:
                self.sniffer.stop()
            self.status.emit("Live capture stopped.")
        except Exception as exc:
            self.failed.emit(str(exc))

    def _packet(self, pkt: Any) -> None:
        """Update counters and emit any credential markers found in a packet."""

        self.packet_count += 1
        self.packet_seen.emit(self.packet_count)
        events, log = parse_packet(pkt)
        for event in events:
            self.credential_count += 1
            self.event.emit(event)
        if log:
            self.log.emit(log)


def probe_interface(iface: str, bpf_filter: str = "", timeout: int = 5) -> tuple[int, str]:
    """Run a short synchronous sniff used to validate the selected adapter."""

    try:
        kwargs: dict[str, Any] = {"iface": iface, "timeout": timeout, "store": True}
        if bpf_filter.strip():
            kwargs["filter"] = bpf_filter.strip()
        return len(sniff(**kwargs)), ""
    except Exception as exc:
        return 0, str(exc)
