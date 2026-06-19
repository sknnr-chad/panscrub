"""Tests for content-based stripping, uniform token, and idempotency."""

from __future__ import annotations

from panscrub.auditor import audit_bytes
from panscrub.rules import REDACTION_TOKEN
from panscrub.sanitizer import sanitize_bytes


def _xml(body: str) -> bytes:
    return f"<config>{body}</config>".encode()


def test_panos_encrypted_value_stripped_in_unknown_tag():
    # Field-encrypted value in a tag the ruleset does NOT know about.
    body = "<weird-custom-field>-AQ==abcdEFGH1234base64encryptedblob==</weird-custom-field>"
    result = sanitize_bytes(_xml(body), level=1)
    out = result.xml.decode()
    assert "-AQ==abcdEFGH" not in out
    assert REDACTION_TOKEN in out
    assert any("field-encrypted" in f.reason for f in result.findings)
    # And --check agrees nothing leaked.
    assert audit_bytes(result.xml) == []


def test_token_set_when_secret_was_in_children():
    # pre-shared-key holds its secret in a <key> child, not direct text.
    body = "<pre-shared-key><key>SuperSecretPSK</key></pre-shared-key>"
    out = sanitize_bytes(_xml(body), level=1).xml.decode()
    assert "SuperSecretPSK" not in out
    # Uniform token now present even though the secret lived in a child.
    assert REDACTION_TOKEN in out


def test_no_double_count_when_parent_and_child_both_match():
    # Parent matches by tag; encrypted child matches by content. One finding.
    body = "<pre-shared-key><key>-AQ==encryptedPSKvalue==</key></pre-shared-key>"
    result = sanitize_bytes(_xml(body), level=1)
    assert result.count == 1
    assert "encryptedPSK" not in result.xml.decode()


def test_idempotent_findings_do_not_inflate():
    body = "<phash>$5$abcd$0tm9SixJwwOkFkDnEqVw/</phash>"
    first = sanitize_bytes(_xml(body), level=1)
    second = sanitize_bytes(first.xml, level=1)
    assert first.xml == second.xml
    assert second.count == 0  # nothing new to redact on a clean file


def test_comment_with_secret_is_removed():
    # An XML comment carrying a secret must not survive sanitization.
    data = b"<config><!-- admin hash $5$abcd$0tm9SixJwwOkFkDnEqVw/ --><a>x</a></config>"
    out = sanitize_bytes(data, level=1).xml.decode()
    assert "$5$abcd$" not in out
    assert "admin hash" not in out
    # And --check confirms nothing leaked.
    assert audit_bytes(sanitize_bytes(data, level=1).xml) == []


def test_audit_flags_secret_in_raw_comment():
    # Defense in depth: auditing arbitrary input still catches comment secrets.
    data = b"<config><!-- psk $1$xy$abcdefgh12345678 --></config>"
    sus = audit_bytes(data)
    assert any("comment" in s.reason for s in sus)


def test_clean_config_reports_zero():
    body = "<entry name='web'><ip-netmask>10.1.1.10/32</ip-netmask></entry>"
    assert sanitize_bytes(_xml(body), level=1).count == 0
