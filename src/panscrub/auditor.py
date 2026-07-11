"""Content-based residual-secret auditor.

The sanitizer is tag-driven: it removes secrets in elements it *knows about*.
The auditor is the safety net for everything else — it scans element text in
the (already-sanitized) XML for values that *look like* secrets regardless of
the tag they sit in, so a secret hidden in an innocuously-named element can't
slip through silently.

This is heuristic by design. It errs toward flagging: a false positive costs
the user a glance, a false negative costs them a leak.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

from lxml import etree

from .rules import PANOS_ENCRYPTED_RE, REDACTION_TOKEN, URL_USERINFO_RE

# --- Signature patterns: high-confidence secret shapes -----------------------

_PEM_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
# Unix-style password hashes: $1$, $5$, $6$, $apr1$, bcrypt $2b$ ...
_HASH_RE = re.compile(r"\$[0-9a-z]{1,6}\$[./A-Za-z0-9$]{8,}")

_SIGNATURES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PEM private key", _PEM_RE),
    ("unix password hash", _HASH_RE),
    # These two share the sanitizer's patterns so the layers can't drift apart.
    ("PAN-OS encrypted value", PANOS_ENCRYPTED_RE),
    ("URL-embedded credentials", URL_USERINFO_RE),
)

# --- Entropy heuristic for opaque blobs --------------------------------------

# An opaque encoded blob is unbroken base64/hex: no hyphens or underscores
# (those signal a hyphenated *identifier* like a URL category, not a secret).
_BLOBISH_RE = re.compile(r"[A-Za-z0-9+/=]{24,}")
_ENTROPY_BITS_THRESHOLD = 3.6  # bits/char; random base64 ~6, English ~2-3

# Tags that legitimately hold public, high-entropy material (public certs/keys).
# Exempt from the entropy heuristic only — signature checks (PEM private key,
# hashes, PAN-OS encrypted markers) still run, so a *misplaced* secret here is
# still caught.
_PUBLIC_BLOB_TAGS = frozenset({"public-key", "certificate"})


def _looks_encoded(token: str) -> bool:
    """True if the token has the character mix of a real encoded blob."""
    if any(c in token for c in "+/="):
        return True
    # Otherwise require mixed case AND a digit — rules out long lowercase words.
    return (
        any(c.islower() for c in token)
        and any(c.isupper() for c in token)
        and any(c.isdigit() for c in token)
    )


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _local_tag(el: etree._Element) -> str:
    tag = el.tag
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1]


@dataclass
class Suspicion:
    """A value in the output that looks like it might still be a secret."""

    reason: str
    path: str
    snippet: str


def _redact_snippet(value: str, limit: int = 24) -> str:
    v = value.strip()
    return v if len(v) <= limit else v[:limit] + "..."


def _scan_value(
    value: str | None,
    path: str,
    label: str,
    suspicions: list[Suspicion],
    skip_entropy: bool = False,
) -> None:
    """Run signature (and optionally entropy) checks over one text value."""
    text = (value or "").strip()
    if not text or text == REDACTION_TOKEN:
        return
    for reason, pattern in _SIGNATURES:
        if pattern.search(text):
            suspicions.append(Suspicion(f"{reason}{label}", path, _redact_snippet(text)))
            return
    if skip_entropy:
        return
    # Entropy check only on opaque, blob-like tokens to limit noise.
    for token in _BLOBISH_RE.findall(text):
        if _looks_encoded(token) and _shannon_entropy(token) >= _ENTROPY_BITS_THRESHOLD:
            suspicions.append(
                Suspicion(f"high-entropy blob{label}", path, _redact_snippet(token))
            )
            return


def audit_bytes(data: bytes) -> list[Suspicion]:
    """Scan XML bytes for values that look like residual secrets.

    Covers element text, tail text, attribute values, and comment/PI content —
    everywhere character data can live in an XML document — so a secret can't
    hide in a location the element-oriented sanitizer doesn't model.
    """
    root = etree.fromstring(data)
    roottree = root.getroottree()
    suspicions: list[Suspicion] = []

    for el in root.iter():
        path = roottree.getpath(el)
        if not isinstance(el.tag, str):
            # Comments / PIs: not config, but can still hide secrets (defense
            # in depth — the sanitizer drops these, but audit may run on
            # arbitrary input). Signatures only: comment prose is too noisy
            # for the entropy heuristic.
            _scan_value(el.text, path, " (in comment)", suspicions, skip_entropy=True)
            _scan_value(el.tail, path, " (tail text)", suspicions)
            continue
        tag = _local_tag(el)
        _scan_value(
            el.text,
            path,
            f" in <{tag}>",
            suspicions,
            skip_entropy=tag in _PUBLIC_BLOB_TAGS,
        )
        _scan_value(el.tail, path, f" (tail of <{tag}>)", suspicions)
        for attr, value in el.attrib.items():
            _scan_value(value, path, f" (in @{attr})", suspicions)

    return suspicions
