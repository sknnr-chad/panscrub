"""Sanitization ruleset for PAN-OS XML configs.

Rules are keyed by the *leaf element tag name*. PAN-OS uses stable, consistent
tag names for secret-bearing leaves (e.g. ``phash``, ``pre-shared-key``)
regardless of how deeply they're nested, which makes tag-based matching both
robust and auditable.

Design principles:
- **Fail-closed:** the Level 1 set targets every element known to carry
  cryptographic material or credentials. When in doubt, a tag belongs here.
- **Levels are cumulative:** Level 2 includes everything in Level 1.
- Level 1 actions are always ``strip`` (irreversible, no mapping). These values
  have no analytical value to a human or an LLM reading the config.

Level 2 (structural anonymization of IPs/hostnames with a reversible mapping)
is handled by the anonymizer, not this table, and lands in a later commit.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

#: Token substituted for stripped (Level 1) secret values.
REDACTION_TOKEN = "__PANSCRUB_REDACTED__"

#: PAN-OS field-encrypted values carry a distinctive ``-AQ==`` / ``AQ==`` marker.
#: Level 1 strips these by *content* wherever they appear, so a field-encrypted
#: secret in a tag the ruleset doesn't know about still can't leak. The marker
#: is specific enough that matching it won't touch ordinary config data.
PANOS_ENCRYPTED_RE = re.compile(r"-AQ==|^AQ==")

#: Credentials embedded in a URL (``scheme://user:password@host``), as seen in
#: EDL sources, syslog/HTTP server profiles, and similar. The userinfo portion
#: is a secret; the host is structural data handled by Level 2.
URL_USERINFO_RE = re.compile(r"(://)([^/\s@:]+):([^/\s@]+)@")


@dataclass(frozen=True)
class Rule:
    """A sanitization rule bound to a leaf element tag name."""

    tag: str
    reason: str


# Level 1 — cryptographic material and credentials. Strip, never map.
# Tag names verified against PAN-OS config schema / LIVEcommunity references;
# refine against a real snapshot before trusting in production.
LEVEL1_RULES: tuple[Rule, ...] = (
    # Local users, admins, mgmt-config
    Rule("phash", "local user / admin password hash"),
    Rule("passwd", "password"),
    Rule("password", "password"),
    # IPSec / IKE VPN
    Rule("pre-shared-key", "IKE/IPSec pre-shared key"),
    Rule("psk", "pre-shared key"),
    # Certificates / keystore.
    # NOTE: only the *private* key is a secret. `<certificate>` and `<public-key>`
    # are frequently references-by-name or public material, so stripping them
    # would break analyzability without improving safety. Leave them in.
    Rule("private-key", "certificate private key"),
    # SNMP / AAA (RADIUS, TACACS+, LDAP), service routes
    Rule("auth-key", "auth key (SNMP/keyed digest)"),
    Rule("priv-key", "SNMPv3 privacy key"),
    Rule("secret", "shared secret (RADIUS/TACACS+/service)"),
    Rule("bind-password", "LDAP bind password"),
    Rule("passphrase", "key passphrase"),
    Rule("api-key", "API key"),
    Rule("client-secret", "OAuth/IdP client secret"),
    Rule("community", "SNMP community string"),
    # User-ID / GlobalProtect agent credentials
    Rule("wmi-password", "User-ID WMI account password"),
    Rule("uninstall-password", "GlobalProtect uninstall password"),
    Rule("agent-user-override-key", "GlobalProtect user-override key"),
)

#: Fast lookup: tag name -> Rule (Level 1).
LEVEL1_BY_TAG: dict[str, Rule] = {r.tag: r for r in LEVEL1_RULES}


def rule_for_tag(tag: str, level: int) -> Rule | None:
    """Return the strip Rule for ``tag`` at the given level, or None."""
    if level >= 1 and tag in LEVEL1_BY_TAG:
        return LEVEL1_BY_TAG[tag]
    return None
