"""Core sanitization engine for PAN-OS XML configs."""

from __future__ import annotations

from dataclasses import dataclass, field

from lxml import etree

from .rules import PANOS_ENCRYPTED_RE, REDACTION_TOKEN, rule_for_tag


@dataclass
class Finding:
    """A single redaction that was applied."""

    tag: str
    reason: str
    path: str


@dataclass
class Result:
    """Outcome of a sanitize pass."""

    xml: bytes
    findings: list[Finding] = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.findings)


def _local_tag(el: etree._Element) -> str:
    """Tag name without any namespace prefix."""
    tag = el.tag
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1]


def _is_attached(el: etree._Element, root: etree._Element) -> bool:
    """True if ``el`` is still within ``root`` (not detached by an earlier strip)."""
    cur: etree._Element | None = el
    while cur is not None:
        if cur is root:
            return True
        cur = cur.getparent()
    return False


def _already_redacted(el: etree._Element) -> bool:
    """True if the element is already just the redaction token (idempotency)."""
    return len(el) == 0 and (el.text or "").strip() == REDACTION_TOKEN


def _redact_in_place(el: etree._Element) -> None:
    """Remove all secret material and leave a single, uniform token marker."""
    for child in list(el):
        el.remove(child)
    el.text = REDACTION_TOKEN


def _match_reason(el: etree._Element, level: int) -> tuple[str, str] | None:
    """Return (tag, reason) if this element should be stripped, else None.

    Two independent triggers:
    1. Tag-name rule (the known-secret ruleset).
    2. A PAN-OS field-encrypted value anywhere in the element's direct text,
       regardless of tag — the fail-closed net for unknown tags.
    """
    tag = _local_tag(el)
    rule = rule_for_tag(tag, level)
    if rule is not None:
        return rule.tag, rule.reason
    if level >= 1 and PANOS_ENCRYPTED_RE.search(el.text or ""):
        return tag, "PAN-OS field-encrypted value (by content)"
    return None


def sanitize_tree(tree: etree._ElementTree, level: int = 1) -> Result:
    """Strip secret-bearing leaf elements in place and report findings."""
    root = tree.getroot()
    findings: list[Finding] = []
    roottree = root.getroottree()

    # Collect matches first; mutating the tree during iter() skips siblings.
    matched: list[tuple[etree._Element, str, str]] = []
    for el in root.iter():
        if not isinstance(el.tag, str):  # comments / PIs
            continue
        if _already_redacted(el):  # idempotent: don't re-report cleared elements
            continue
        hit = _match_reason(el, level)
        if hit is not None:
            matched.append((el, hit[0], hit[1]))

    for el, tag, reason in matched:
        # An earlier hit may have stripped this element's ancestor, detaching it.
        if not _is_attached(el, root):
            continue
        path = roottree.getpath(el)
        # Uniform token on every hit, whether the secret was in text or children.
        _redact_in_place(el)
        findings.append(Finding(tag=tag, reason=reason, path=path))

    serialized = etree.tostring(tree, pretty_print=False, xml_declaration=False)
    return Result(xml=serialized, findings=findings)


def sanitize_bytes(data: bytes, level: int = 1) -> Result:
    """Sanitize raw XML bytes.

    Comments and processing instructions are dropped during parse: they are not
    config data and can themselves carry secrets (e.g. an admin note containing
    a password), which the tag-driven strip would otherwise never see.
    """
    parser = etree.XMLParser(
        remove_blank_text=False,
        resolve_entities=False,
        remove_comments=True,
        remove_pis=True,
    )
    tree = etree.ElementTree(etree.fromstring(data, parser))
    return sanitize_tree(tree, level=level)
