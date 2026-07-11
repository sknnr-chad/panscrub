"""The reversible mapping produced by Level 2 anonymization.

The mapping records every real -> fake substitution plus the keys used for the
prefix-preserving IP transform. It is written as a JSON sidecar and is
**sensitive**: it reconstructs your real network from the anonymized config.
panscrub never commits it (see .gitignore) and treats it as private.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

FORMAT_VERSION = 1


@dataclass
class Mapping:
    """Reversible real<->fake mapping for a Level 2 run."""

    ipv4_key: bytes
    ipv6_key: bytes
    ip: dict[str, str] = field(default_factory=dict)
    ipv6: dict[str, str] = field(default_factory=dict)
    fqdn: dict[str, str] = field(default_factory=dict)
    domain: dict[str, str] = field(default_factory=dict)
    hostname: dict[str, str] = field(default_factory=dict)

    @classmethod
    def new(cls) -> Mapping:
        return cls(ipv4_key=os.urandom(32), ipv6_key=os.urandom(32))

    # --- persistence ---------------------------------------------------------

    def to_dict(self) -> dict:
        return {
            "version": FORMAT_VERSION,
            "ipv4_key": self.ipv4_key.hex(),
            "ipv6_key": self.ipv6_key.hex(),
            "ip": self.ip,
            "ipv6": self.ipv6,
            "fqdn": self.fqdn,
            "domain": self.domain,
            "hostname": self.hostname,
        }

    @classmethod
    def from_dict(cls, d: dict) -> Mapping:
        version = d.get("version")
        if version != FORMAT_VERSION:
            raise ValueError(f"unsupported mapping version: {version!r}")
        return cls(
            ipv4_key=bytes.fromhex(d["ipv4_key"]),
            ipv6_key=bytes.fromhex(d["ipv6_key"]),
            ip=dict(d.get("ip", {})),
            ipv6=dict(d.get("ipv6", {})),
            fqdn=dict(d.get("fqdn", {})),
            domain=dict(d.get("domain", {})),
            hostname=dict(d.get("hostname", {})),
        )

    def save(self, path: Path) -> None:
        path.write_text(json.dumps(self.to_dict(), indent=2, sort_keys=True))
        # Owner-only permissions where the OS supports it (no-op on Windows):
        # this file reverses the anonymization and must stay private.
        try:
            os.chmod(path, 0o600)
        except OSError:  # pragma: no cover - platform dependent
            pass

    @classmethod
    def load(cls, path: Path) -> Mapping:
        return cls.from_dict(json.loads(path.read_text()))

    # --- restore -------------------------------------------------------------

    def reverse_pairs(self) -> list[tuple[str, str]]:
        """All (fake, real) pairs, longest fake first for safe substring replace."""
        pairs: list[tuple[str, str]] = []
        for section in (self.ip, self.ipv6, self.fqdn, self.domain, self.hostname):
            pairs.extend((fake, real) for real, fake in section.items())
        pairs.sort(key=lambda p: len(p[0]), reverse=True)
        return pairs

    @property
    def total(self) -> int:
        return sum(
            len(s) for s in (self.ip, self.ipv6, self.fqdn, self.domain, self.hostname)
        )
