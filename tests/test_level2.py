"""Level 2 anonymization tests."""

from __future__ import annotations

import ipaddress

from panscrub.anonymizer import anonymize_bytes, restore_text
from panscrub.mapping import Mapping
from panscrub.prefixpreserve import PrefixPreserving


def _xml(body: str) -> bytes:
    return f"<config>{body}</config>".encode()


# --- prefix-preserving core --------------------------------------------------


def test_prefix_preserving_roundtrip():
    pp = PrefixPreserving(b"k" * 32, 32)
    for ip in ("10.1.1.10", "192.168.0.1", "203.0.113.42"):
        n = int(ipaddress.IPv4Address(ip))
        assert pp.deanonymize(pp.anonymize(n)) == n


def test_shared_subnet_preserved():
    pp = PrefixPreserving(b"key-material-32-bytes-long!!!!!!", 32)

    def anon(ip):
        return ipaddress.IPv4Address(pp.anonymize(int(ipaddress.IPv4Address(ip))))

    a, b = anon("10.1.1.10"), anon("10.1.1.99")
    # Same real /24 -> same anonymized /24.
    assert ipaddress.ip_network(f"{a}/24", strict=False) == ipaddress.ip_network(
        f"{b}/24", strict=False
    )
    # A different real /24 -> different anonymized /24 (overwhelmingly likely).
    c = anon("10.2.1.10")
    assert ipaddress.ip_network(f"{a}/24", strict=False) != ipaddress.ip_network(
        f"{c}/24", strict=False
    )


# --- end-to-end over XML -----------------------------------------------------


def test_ipv4_anonymized_and_consistent():
    body = "<a>10.1.1.10</a><b>10.1.1.10/32</b><c>10.1.1.99</c>"
    out = anonymize_bytes(_xml(body), Mapping.new())
    text = out.xml.decode()
    assert "10.1.1.10" not in text
    # Same real IP maps to the same fake in both places.
    fake = out.mapping.ip["10.1.1.10"]
    assert text.count(fake) == 2  # bare + the /32 form
    assert "/32" in text  # prefix length preserved


def test_special_addresses_preserved():
    body = "<a>0.0.0.0</a><b>0.0.0.0/0</b><c>127.0.0.1</c><d>255.255.255.255</d>"
    out = anonymize_bytes(_xml(body), Mapping.new())
    text = out.xml.decode()
    for special in ("0.0.0.0", "0.0.0.0/0", "127.0.0.1", "255.255.255.255"):
        assert special in text


def test_version_string_not_touched():
    body = "<sw-version>10.1.4.12</sw-version>"
    out = anonymize_bytes(_xml(body), Mapping.new())
    assert "10.1.4.12" in out.xml.decode()


def test_fqdn_domain_grouping_preserved():
    body = "<a>fw1.corp.example-real.com</a><b>fw2.corp.example-real.com</b><c>other.acme.net</c>"
    out = anonymize_bytes(_xml(body), Mapping.new())
    text = out.xml.decode()
    assert "example-real.com" not in text and "acme.net" not in text
    # Two hosts in the same real domain share the same fake domain.
    d1 = out.mapping.fqdn["fw1.corp.example-real.com"].split(".", 1)[1]
    d2 = out.mapping.fqdn["fw2.corp.example-real.com"].split(".", 1)[1]
    assert d1 == d2


def test_wildcard_fqdn_anonymized():
    body = "<common-name>*.corp.acme-real.com</common-name>"
    out = anonymize_bytes(_xml(body), Mapping.new())
    text = out.xml.decode()
    assert "acme-real.com" not in text
    assert text.count("*.") == 1  # wildcard preserved


def test_attribute_values_anonymized_and_consistent():
    # Object name in an attribute and a reference to it in text must map alike.
    body = (
        "<address><entry name='dc1.acme-real.com'>"
        "<fqdn>dc1.acme-real.com</fqdn></entry></address>"
        "<member>dc1.acme-real.com</member>"
    )
    out = anonymize_bytes(_xml(body), Mapping.new())
    text = out.xml.decode()
    assert "acme-real.com" not in text  # gone from attribute AND text
    fake = out.mapping.fqdn["dc1.acme-real.com"]
    assert text.count(fake) == 3  # entry@name, <fqdn>, <member> all consistent


def test_ip_in_attribute_anonymized():
    body = "<entry name='10.1.1.10'><ip-netmask>10.1.1.10/32</ip-netmask></entry>"
    out = anonymize_bytes(_xml(body), Mapping.new())
    assert "10.1.1.10" not in out.xml.decode()


def test_filename_not_treated_as_fqdn():
    body = "<file>GlobalProtect.pem</file>"
    out = anonymize_bytes(_xml(body), Mapping.new())
    assert "GlobalProtect.pem" in out.xml.decode()


def test_embedded_domain_in_object_name_scrubbed():
    # Cert object name with a trailing year label hides a real domain.
    body = (
        "<a>dc1.acme-real.com</a>"
        "<certificate>star.acme-real.com.2026</certificate>"
    )
    out = anonymize_bytes(_xml(body), Mapping.new())
    assert "acme-real.com" not in out.xml.decode()


def test_domain_with_hyphen_ip_suffix_scrubbed():
    # PAN-OS object naming: fqdn-ip. The trailing hyphen must not shield the domain.
    body = (
        "<a>portal.acme-real.gov</a>"
        "<member>portal.acme-real.gov-63.225.23.7</member>"
    )
    out = anonymize_bytes(_xml(body), Mapping.new())
    assert "acme-real.gov" not in out.xml.decode()


def test_embedded_domain_not_seeded_elsewhere():
    # The domain appears ONLY in a hyphen-IP object name (Codex medium finding):
    # it must still be anonymized without being discovered via a clean FQDN.
    body = "<member>portal.acme-real.gov-16.37.1.63</member>"
    out = anonymize_bytes(_xml(body), Mapping.new())
    assert "acme-real.gov" not in out.xml.decode()


def test_embedded_domain_trailing_numeric_label_not_seeded():
    body = "<certificate>star.acme-real.com.2026</certificate>"
    out = anonymize_bytes(_xml(body), Mapping.new())
    assert "acme-real.com" not in out.xml.decode()


def test_multi_label_tld_preserved_as_one_domain():
    # co.uk style must not be clipped to '.co'.
    body = "<a>www.acme-real.co.uk</a>"
    out = anonymize_bytes(_xml(body), Mapping.new())
    text = out.xml.decode()
    assert "acme-real.co.uk" not in text
    # Registrable grouping uses the last two labels; the point is no leak.
    assert "acme-real" not in text


def test_hostname_element_anonymized():
    body = "<deviceconfig><system><hostname>PA-FW-NYC-01</hostname></system></deviceconfig>"
    out = anonymize_bytes(_xml(body), Mapping.new())
    text = out.xml.decode()
    assert "PA-FW-NYC-01" not in text
    assert "device-1" in text


def test_ipv6_anonymized():
    body = "<a>2001:db8::1</a>"
    out = anonymize_bytes(_xml(body), Mapping.new())
    assert "2001:db8::1" not in out.xml.decode()
    assert out.mapping.ipv6


# --- restore round-trip ------------------------------------------------------


def test_restore_inverts_anonymization():
    mapping = Mapping.new()
    body = "<a>10.1.1.10</a><b>fw1.corp.acme-corp.com</b><hostname>PA-FW-01</hostname>"
    out = anonymize_bytes(_xml(body), mapping)
    anon_text = out.xml.decode()
    restored = restore_text(anon_text, mapping)
    assert "10.1.1.10" in restored
    assert "fw1.corp.acme-corp.com" in restored
    assert "PA-FW-01" in restored


def test_restore_handles_ip_substring_safely():
    mapping = Mapping.new()
    body = "<a>10.0.0.5</a><b>10.0.0.55</b>"
    out = anonymize_bytes(_xml(body), mapping)
    restored = restore_text(out.xml.decode(), mapping)
    assert "<a>10.0.0.5</a>" in restored
    assert "<b>10.0.0.55</b>" in restored


# --- mapping persistence -----------------------------------------------------


def test_mapping_roundtrips_through_json(tmp_path):
    mapping = Mapping.new()
    anonymize_bytes(_xml("<a>10.1.1.10</a><hostname>FW1</hostname>"), mapping)
    path = tmp_path / "m.panscrub-map.json"
    mapping.save(path)
    loaded = Mapping.load(path)
    assert loaded.ip == mapping.ip
    assert loaded.hostname == mapping.hostname
    assert loaded.ipv4_key == mapping.ipv4_key


def test_same_key_gives_stable_mapping_across_runs():
    m1 = Mapping.new()
    out1 = anonymize_bytes(_xml("<a>10.1.1.10</a>"), m1)
    # Reuse the same keys in a fresh mapping (e.g. a later run): same fake.
    m2 = Mapping(ipv4_key=m1.ipv4_key, ipv6_key=m1.ipv6_key)
    out2 = anonymize_bytes(_xml("<a>10.1.1.10</a>"), m2)
    assert out1.xml == out2.xml
