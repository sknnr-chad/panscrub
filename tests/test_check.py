"""Tests for the content-based residual-secret auditor (--check)."""

from __future__ import annotations

from panscrub.auditor import audit_bytes
from panscrub.sanitizer import sanitize_bytes


def _xml(body: str) -> bytes:
    return f"<config>{body}</config>".encode()


def test_clean_config_has_no_suspicions():
    data = _xml("<entry name='web'><ip-netmask>10.1.1.10/32</ip-netmask></entry>")
    assert audit_bytes(data) == []


def test_catches_pem_key_in_innocuous_tag():
    # Secret hidden in a tag the sanitizer ruleset does NOT know about.
    body = (
        "<custom-blob>-----BEGIN PRIVATE KEY-----"
        "MIIEvQIBADAN-----END PRIVATE KEY-----</custom-blob>"
    )
    sus = audit_bytes(_xml(body))
    assert any("PEM" in s.reason for s in sus)


def test_catches_password_hash_anywhere():
    body = "<some-field>$5$abcd1234$0tm9SixJwwOkFkDnEqVwabcdEFGH/</some-field>"
    sus = audit_bytes(_xml(body))
    assert any("hash" in s.reason for s in sus)


def test_catches_high_entropy_blob():
    body = "<note>aGVsbG8gd29ybGQ k7Qm9XzP4vL2nR8tY1wA6bC3dE5fG0hJ</note>"
    sus = audit_bytes(_xml(body))
    assert any("entropy" in s.reason for s in sus)


def test_does_not_flag_normal_prose():
    body = "<description>This firewall protects the data center subnet</description>"
    assert audit_bytes(_xml(body)) == []


def test_snippet_is_truncated_not_full_secret():
    body = "<x>$5$abcd1234$0tm9SixJwwOkFkDnEqVwabcdEFGHijklmnopqrstuvwxyz/</x>"
    sus = audit_bytes(_xml(body))
    assert sus and sus[0].snippet.endswith("...")


def test_url_category_identifiers_not_flagged():
    # Regression: hyphenated PAN-OS identifiers tripped the entropy heuristic.
    body = (
        "<member>panw-bulletproof-ip-list</member>"
        "<member>personal-sites-and-blogs</member>"
        "<member>computer-and-internet-info</member>"
    )
    assert audit_bytes(_xml(body)) == []


def test_public_cert_body_not_flagged():
    # Public cert material is deliberately retained and must not trip --check.
    body = "<public-key>MIICwTCCAamgAwIBAgIELOnPLACEHOLDERbase64==</public-key>"
    assert audit_bytes(_xml(body)) == []


def test_private_key_in_public_tag_still_flagged():
    # ...but a *private* key misplaced in an exempt tag is still caught.
    body = "<public-key>-----BEGIN PRIVATE KEY-----MIIE-----END PRIVATE KEY-----</public-key>"
    assert any("PEM" in s.reason for s in audit_bytes(_xml(body)))


def test_sanitized_known_secrets_do_not_trip_check():
    # After sanitize, redaction tokens must not be flagged as suspicious.
    body = "<phash>$5$abcd1234$0tm9SixJwwOkFkDnEqVwabcdEFGH/</phash>"
    sanitized = sanitize_bytes(_xml(body), level=1).xml
    assert audit_bytes(sanitized) == []
