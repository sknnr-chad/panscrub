"""Level 2: consistent, structure-preserving anonymization of IPs and names.

Runs over a config that has already had its secrets stripped (Level 1). It
rewrites IPv4/IPv6 addresses (prefix-preserving), FQDNs, and the device
hostname into stable fakes, recording every substitution in a reversible
:class:`~panscrub.mapping.Mapping`.

Replacement is value-based (regex over element text), not tag-based, so an IP
is caught wherever it appears. A small set of tags (version/build strings) and
TLDs (file extensions) are skipped to avoid corrupting non-address data.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from lxml import etree

from .mapping import Mapping
from .prefixpreserve import PrefixPreserving
from .rules import REDACTION_TOKEN

# Tags whose text holds dotted version/build numbers that look like IPv4.
_SKIP_TAGS = frozenset(
    {
        "version",
        "build",
        "sw-version",
        "app-version",
        "av-version",
        "threat-version",
        "wildfire-version",
        "content-version",
        "base-version",
        "release",
    }
)

# Elements whose entire text is the device identity.
_HOSTNAME_TAGS = frozenset({"hostname", "devicename"})

# Public/vendor domains that are not sensitive and aid readability if kept.
_SKIP_DOMAINS = frozenset({"paloaltonetworks.com"})

# Final labels that mean "this isn't a hostname" (filenames, not FQDNs).
_SKIP_TLDS = frozenset(
    {"xml", "pem", "crt", "cer", "key", "p12", "pfx", "txt", "html",
     "htm", "log", "gz", "tgz", "csv", "cfg", "conf", "json"}
)

_IPV4_BROADCAST = ipaddress.IPv4Address("255.255.255.255")

_IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])")
_IPV6_RE = re.compile(r"(?<![\w:.])[0-9A-Fa-f:]{2,}(?![\w.])")
_FQDN_RE = re.compile(
    r"(?<![\w.-])"
    r"(?:\*\.)?"  # optional wildcard prefix (e.g. *.example.com)
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}"
    # End boundary: the TLD cannot be extended by an alphanumeric, and a real
    # domain never continues past its TLD. So a following '-' (the PAN-OS
    # 'fqdn-1.2.3.4' object-name convention) or '.<digit>' (a trailing label
    # like '.2026') is a separator, and we stop there -- catching domains
    # embedded in object names. '.<letter>' IS a continuation (e.g. co.uk).
    r"(?![A-Za-z0-9])(?!\.[A-Za-z])"
)


@dataclass
class AnonResult:
    xml: bytes
    mapping: Mapping
    replacements: int


class _Engine:
    def __init__(self, mapping: Mapping) -> None:
        self.m = mapping
        self.pp4 = PrefixPreserving(mapping.ipv4_key, 32)
        self.pp6 = PrefixPreserving(mapping.ipv6_key, 128)
        self.count = 0

    # --- individual value mappers -------------------------------------------

    def map_ipv4(self, value: str) -> str:
        cached = self.m.ip.get(value)
        if cached is not None:
            return cached
        fake = str(ipaddress.IPv4Address(self.pp4.anonymize(int(ipaddress.IPv4Address(value)))))
        self.m.ip[value] = fake
        return fake

    def map_ipv6(self, value: str) -> str:
        canon = str(ipaddress.IPv6Address(value))
        cached = self.m.ipv6.get(canon)
        if cached is not None:
            return cached
        fake = str(ipaddress.IPv6Address(self.pp6.anonymize(int(ipaddress.IPv6Address(value)))))
        self.m.ipv6[canon] = fake
        return fake

    def map_fqdn(self, value: str) -> str:
        cached = self.m.fqdn.get(value)
        if cached is not None:
            return cached
        labels = value.split(".")
        registrable = ".".join(labels[-2:]).lower()
        fake_domain = self.m.domain.get(registrable)
        if fake_domain is None:
            # Collision guard: never issue a fake that equals a real domain
            # seen in the config, or --restore would be ambiguous.
            n = len(self.m.domain) + 1
            fake_domain = f"example{n}.com"
            while fake_domain in self.m.domain:
                n += 1
                fake_domain = f"example{n}.com"
            self.m.domain[registrable] = fake_domain
        if len(labels) > 2:
            fake = f"host{len(self.m.fqdn) + 1}.{fake_domain}"
        else:
            fake = fake_domain
        self.m.fqdn[value] = fake
        return fake

    def map_hostname(self, value: str) -> str:
        cached = self.m.hostname.get(value)
        if cached is not None:
            return cached
        n = len(self.m.hostname) + 1
        fake = f"device-{n}"
        while fake in self.m.hostname:  # same collision guard as domains
            n += 1
            fake = f"device-{n}"
        self.m.hostname[value] = fake
        return fake

    # --- regex substitution callbacks ---------------------------------------

    def _sub_ipv4(self, m: re.Match[str]) -> str:
        if any(int(g) > 255 for g in m.groups()):
            return m.group(0)
        # Preserve special-use addresses: they are not identifying and carry
        # meaning (0.0.0.0/0 = any/default route, loopback, broadcast).
        ip = ipaddress.IPv4Address(m.group(0))
        if ip.is_loopback or ip.is_unspecified or ip == _IPV4_BROADCAST:
            return m.group(0)
        self.count += 1
        return self.map_ipv4(m.group(0))

    def _sub_ipv6(self, m: re.Match[str]) -> str:
        tok = m.group(0)
        if tok.count(":") < 2:
            return tok
        try:
            ip = ipaddress.IPv6Address(tok)
        except ValueError:
            return tok
        if ip.is_loopback or ip.is_unspecified:
            return tok
        self.count += 1
        return self.map_ipv6(tok)

    def _sub_fqdn(self, m: re.Match[str]) -> str:
        fq = m.group(0)
        wildcard = fq.startswith("*.")
        core = fq[2:] if wildcard else fq
        last = core.rsplit(".", 1)[-1].lower()
        if last in _SKIP_TLDS:
            return fq
        if ".".join(core.lower().split(".")[-2:]) in _SKIP_DOMAINS:
            return fq
        self.count += 1
        mapped = self.map_fqdn(core)
        return f"*.{mapped}" if wildcard else mapped

    def transform_text(self, text: str) -> str:
        text = _IPV4_RE.sub(self._sub_ipv4, text)
        text = _IPV6_RE.sub(self._sub_ipv6, text)
        text = _FQDN_RE.sub(self._sub_fqdn, text)
        return text

    def scrub_known_domains(self, root: etree._Element) -> None:
        """Replace already-known real domains wherever they remain (text/attrs)."""
        if not self.m.domain:
            return
        alternation = "|".join(
            re.escape(d) for d in sorted(self.m.domain, key=len, reverse=True)
        )
        # Boundaries exclude letters/digits (so we don't clip a longer label like
        # 'gov' inside 'government') but allow '-' and '.', which appear as
        # separators in PAN-OS object names such as 'fqdn.example.com-1.2.3.4'.
        dom_re = re.compile(
            rf"(?<![A-Za-z0-9])({alternation})(?![A-Za-z0-9])", re.IGNORECASE
        )

        def repl(m: re.Match[str]) -> str:
            self.count += 1
            return self.m.domain[m.group(1).lower()]

        for el in root.iter():
            if not isinstance(el.tag, str) or _local_tag(el) in _SKIP_TAGS:
                continue
            for attr, value in el.attrib.items():
                if value:
                    el.set(attr, dom_re.sub(repl, value))
            if el.text:
                el.text = dom_re.sub(repl, el.text)
            if el.tail:
                el.tail = dom_re.sub(repl, el.tail)


def _local_tag(el: etree._Element) -> str:
    tag = el.tag
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def anonymize_tree(tree: etree._ElementTree, mapping: Mapping) -> AnonResult:
    engine = _Engine(mapping)
    root = tree.getroot()

    for el in root.iter():
        if not isinstance(el.tag, str):
            continue
        tag = _local_tag(el)
        if tag in _SKIP_TAGS:
            continue

        # Attribute values (PAN-OS object names live in @name) carry IPs/FQDNs
        # too. Transforming them with the same consistent mapping keeps object
        # references intact while removing the real values.
        for attr, value in el.attrib.items():
            if value and value.strip() and value.strip() != REDACTION_TOKEN:
                el.set(attr, engine.transform_text(value))

        # Tail text can carry values too (rare in PAN-OS, cheap to cover).
        if el.tail and el.tail.strip():
            el.tail = engine.transform_text(el.tail)

        text = el.text
        if not text or not text.strip() or text.strip() == REDACTION_TOKEN:
            continue
        if tag in _HOSTNAME_TAGS:
            engine.count += 1
            el.text = engine.map_hostname(text.strip())
            continue
        el.text = engine.transform_text(text)

    # Second pass: scrub real registrable domains that the FQDN regex skips
    # because they're embedded in an object name with a non-standard trailing
    # label (e.g. a cert object 'star.tville.work.2026'). Safe because we only
    # replace domains already confirmed real in pass one.
    engine.scrub_known_domains(root)

    serialized = etree.tostring(tree, pretty_print=False, xml_declaration=False)
    return AnonResult(xml=serialized, mapping=mapping, replacements=engine.count)


def anonymize_bytes(data: bytes, mapping: Mapping) -> AnonResult:
    parser = etree.XMLParser(
        remove_blank_text=False,
        resolve_entities=False,
        remove_comments=True,
        remove_pis=True,
    )
    tree = etree.ElementTree(etree.fromstring(data, parser))
    return anonymize_tree(tree, mapping)


def restore_text(text: str, mapping: Mapping) -> str:
    """Translate anonymized (fake) values in ``text`` back to real ones."""
    for fake, real in mapping.reverse_pairs():
        text = text.replace(fake, real)
    return text
