"""Tests for the leak paths found in the full review: tails, attributes,
URL-embedded credentials, and tree-level comment handling."""

from __future__ import annotations

from lxml import etree

from panscrub.anonymizer import anonymize_bytes
from panscrub.auditor import audit_bytes
from panscrub.mapping import Mapping
from panscrub.rules import REDACTION_TOKEN
from panscrub.sanitizer import sanitize_bytes, sanitize_tree


def _xml(body: str) -> bytes:
    return f"<config>{body}</config>".encode()


# --- tail text ----------------------------------------------------------------


def test_encrypted_value_in_tail_stripped():
    data = _xml("<a><b/>-AQ==secretblob123456==</a>")
    result = sanitize_bytes(data, level=1)
    assert b"-AQ==secretblob" not in result.xml
    assert any("tail" in f.reason for f in result.findings)


def test_hash_in_tail_flagged_by_audit():
    # A unix hash in tail text isn't PAN-OS-shaped, so the sanitizer leaves it;
    # --check must flag it so it can't ship silently.
    data = _xml("<a><b/>$5$abcd$0tm9SixJwwOkFkDnEqVw12/</a>")
    sus = audit_bytes(data)
    assert any("tail" in s.reason for s in sus)


def test_anonymizer_covers_tails():
    body = "<a><b/>10.9.8.7</a>"
    out = anonymize_bytes(_xml(body), Mapping.new())
    assert "10.9.8.7" not in out.xml.decode()


# --- attributes -----------------------------------------------------------------


def test_encrypted_value_in_attribute_stripped():
    data = _xml('<entry name="ok" blob="-AQ==abcdef123456=="/>')
    result = sanitize_bytes(data, level=1)
    assert b"-AQ==abcdef" not in result.xml
    assert b'name="ok"' in result.xml  # unrelated attr untouched


def test_rule_named_attribute_stripped():
    data = _xml('<agent password="hunter2secret"/>')
    result = sanitize_bytes(data, level=1)
    assert b"hunter2secret" not in result.xml
    assert REDACTION_TOKEN.encode() in result.xml


def test_hash_in_attribute_flagged_by_audit():
    data = _xml('<entry name="$1$xy$abcdefgh12345678"/>')
    sus = audit_bytes(data)
    assert any("@name" in s.reason for s in sus)


# --- URL-embedded credentials ---------------------------------------------------


def test_url_userinfo_redacted_host_kept():
    data = _xml("<url>https://svc-acct:S3cretPW@feeds.acme.com/list.txt</url>")
    result = sanitize_bytes(data, level=1)
    out = result.xml.decode()
    assert "S3cretPW" not in out and "svc-acct" not in out
    assert "feeds.acme.com/list.txt" in out  # host + path survive for analysis
    assert f"://{REDACTION_TOKEN}@" in out


def test_url_userinfo_in_attribute_redacted():
    data = _xml('<entry source="http://u:pw@edl.acme.com/ips"/>')
    result = sanitize_bytes(data, level=1)
    out = result.xml.decode()
    assert ":pw@" not in out
    assert "edl.acme.com" in out


def test_url_creds_flagged_by_audit_on_raw_input():
    sus = audit_bytes(_xml("<url>https://u:pw@x.acme.com/f</url>"))
    assert any("URL-embedded" in s.reason for s in sus)


def test_sanitized_url_creds_pass_audit():
    data = _xml("<url>https://u:pw@x.acme.com/f</url>")
    assert audit_bytes(sanitize_bytes(data, level=1).xml) == []


def test_plain_urls_untouched():
    data = _xml("<url>https://feeds.acme.com/list.txt</url>")
    result = sanitize_bytes(data, level=1)
    assert b"https://feeds.acme.com/list.txt" in result.xml


# --- comments via the tree-level API --------------------------------------------


def test_sanitize_tree_drops_comments_directly():
    # sanitize_bytes strips comments at parse; the tree API must match.
    tree = etree.ElementTree(
        etree.fromstring(b"<config><!-- psk hunter2 --><a>x</a>tail</config>")
    )
    out = sanitize_tree(tree, level=1).xml.decode()
    assert "hunter2" not in out
    assert "tail" in out  # comment removal must not eat sibling tail text


# --- idempotency with the new passes ---------------------------------------------


def test_full_pipeline_idempotent():
    data = _xml(
        '<entry name="x" blob="-AQ==abc123456789=="/>'
        "<url>https://u:pw@x.acme.com/f</url>"
        "<a><b/>-AQ==tailsecret12345==</a>"
    )
    first = sanitize_bytes(data, level=1)
    second = sanitize_bytes(first.xml, level=1)
    assert first.xml == second.xml
    assert second.count == 0


# --- fake-value collision guard ---------------------------------------------------


def test_fake_domain_collision_guard():
    # A real 'example1.com' in the config must not collide with generated fakes.
    body = "<a>example1.com</a><b>other-real.net</b>"
    out = anonymize_bytes(_xml(body), Mapping.new())
    fakes = list(out.mapping.domain.values())
    assert len(set(fakes)) == len(fakes)  # all fakes distinct
    assert out.mapping.domain["other-real.net"] != "example1.com"
