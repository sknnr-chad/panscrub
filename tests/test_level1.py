"""Level 1 (secret-stripping) tests."""

from __future__ import annotations

from pathlib import Path

from lxml import etree

from panscrub.rules import REDACTION_TOKEN
from panscrub.sanitizer import sanitize_bytes

FIXTURE = Path(__file__).parent / "fixtures" / "sample_config.xml"

# Real secret values present in the fixture that must NOT survive sanitization.
SECRET_VALUES = (
    "$5$abcd1234$",
    "SuperSecretPSK!2026",
    "BEGIN PRIVATE KEY",
    "public-but-secret",
)


def _result():
    return sanitize_bytes(FIXTURE.read_bytes(), level=1)


def test_no_secret_values_survive():
    out = _result().xml.decode()
    for secret in SECRET_VALUES:
        assert secret not in out, f"leaked secret: {secret!r}"


def test_structural_values_preserved():
    """Level 1 must leave non-secret structure (IPs, names) untouched."""
    out = _result().xml.decode()
    assert "203.0.113.42" in out
    assert "10.1.1.10/32" in out
    assert 'name="web-server"' in out


def test_redaction_token_present():
    out = _result().xml.decode()
    assert REDACTION_TOKEN in out


def test_findings_reported():
    result = _result()
    tags = {f.tag for f in result.findings}
    assert {"phash", "pre-shared-key", "private-key", "community"} <= tags
    assert result.count >= 4


def test_output_is_valid_xml():
    out = _result().xml
    # Should re-parse without error.
    etree.fromstring(out)


def test_idempotent():
    first = _result().xml
    second = sanitize_bytes(first, level=1).xml
    assert first == second
