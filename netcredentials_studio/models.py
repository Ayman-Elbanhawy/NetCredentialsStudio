"""
Shared data models for NetCredentials Studio.

Copyright (c) Ayman Elbanhawy / Softwaremile.com
Code updates by OpenAI Codex for repository modernization and documentation.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass
class CredentialEvent:
    """Normalized credential marker shown in the UI and exported to disk."""

    timestamp: str
    protocol: str
    username: str
    password: str
    source: str
    destination: str
    detail: str

    def masked(self) -> "CredentialEvent":
        """Return a copy with the secret field obscured for safer on-screen display."""

        value = self.password
        if value:
            value = "*" * min(max(len(value), 4), 12)
        return CredentialEvent(
            self.timestamp,
            self.protocol,
            self.username,
            value,
            self.source,
            self.destination,
            self.detail,
        )

    def to_dict(self) -> dict[str, str]:
        """Serialize the dataclass into the column order used by the table and exporters."""

        return asdict(self)
