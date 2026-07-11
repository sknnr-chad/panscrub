"""Core sanitization engine for PAN-OS XML configs."""

from __future__ import annotations

from dataclasses import dataclass, field

from lxml import etree

from .rules import (
    PANOS_ENCRYPTED_RE,
    REDACTION_TOKEN,
    URL_USERINFO_RE,
    rule_for_tag,
)

_URL_CREDS_REASON = "URL-embedded credentials (user:password@)"
_ENCRYPTED_REASON = "PAN-OS field-encrypted value (by content)"


def _redact_userinfo(text: str) -> str:
    """Replace ``://user:password@`` with ``://<token>@``, keeping the host."""
    return URL_USERINFO_RE.sub(lambda m: f"{m.group(1)}{REDACTION_TOKEN}@", text)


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
        return tag, _ENCRYPTED_REASON
    return None


def _drop_node(node: etree._Element) -> None:
    """Remove a comment/PI, preserving any tail text in the document."""
    parent = node.getparent()
    if parent is None:
        return
    tail = node.tail or ""
    prev = node.getprevious()
    if prev is not None:
        prev.tail = (prev.tail or "") + tail
    else:
        parent.text = (parent.text or "") + tail
    parent.remove(node)


def _scrub_content(
    root: etree._Element,
    roottree: etree._ElementTree,
    findings: list[Finding],
    level: int,
) -> None:
    """Content pass over places the tag-driven strip can't see.

    Secrets can hide outside element text: in attribute values, in tail text
    (after a child element), or inline as URL userinfo. This pass covers all
    three fail-closed.
    """
    for el in root.iter():
        if not isinstance(el.tag, str):
            continue

        # Attribute values: rule-named attrs and encrypted content are
        # redacted whole; URLs get their userinfo stripped, keeping the host.
        for attr, value in el.attrib.items():
            if not value or value == REDACTION_TOKEN:
                continue
            rule = rule_for_tag(attr, level)
            if rule is not None or PANOS_ENCRYPTED_RE.search(value):
                el.set(attr, REDACTION_TOKEN)
                reason = rule.reason if rule is not None else _ENCRYPTED_REASON
                findings.append(
                    Finding(tag=f"@{attr}", reason=reason, path=roottree.getpath(el))
                )
                continue
            new = _redact_userinfo(value)
            if new != value:
                el.set(attr, new)
                findings.append(
                    Finding(
                        tag=f"@{attr}",
                        reason=_URL_CREDS_REASON,
                        path=roottree.getpath(el),
                    )
                )

        # Tail text (belongs to this node, renders inside the parent element).
        tail = el.tail
        if tail and tail.strip() and tail.strip() != REDACTION_TOKEN:
            if PANOS_ENCRYPTED_RE.search(tail):
                el.tail = REDACTION_TOKEN
                findings.append(
                    Finding(
                        tag=_local_tag(el),
                        reason=f"{_ENCRYPTED_REASON} [tail text]",
                        path=roottree.getpath(el),
                    )
                )
            else:
                new = _redact_userinfo(tail)
                if new != tail:
                    el.tail = new
                    findings.append(
                        Finding(
                            tag=_local_tag(el),
                            reason=_URL_CREDS_REASON,
                            path=roottree.getpath(el),
                        )
                    )

        # Element text: URL userinfo only (whole-value secrets were handled
        # by the tag/content element pass above).
        text = el.text
        if text and text.strip() and text.strip() != REDACTION_TOKEN:
            new = _redact_userinfo(text)
            if new != text:
                el.text = new
                findings.append(
                    Finding(
                        tag=_local_tag(el),
                        reason=_URL_CREDS_REASON,
                        path=roottree.getpath(el),
                    )
                )


def sanitize_tree(tree: etree._ElementTree, level: int = 1) -> Result:
    """Strip secret-bearing leaf elements in place and report findings."""
    root = tree.getroot()
    findings: list[Finding] = []
    roottree = root.getroottree()

    # Collect matches first; mutating the tree during iter() skips siblings.
    matched: list[tuple[etree._Element, str, str]] = []
    droppable: list[etree._Element] = []
    for el in root.iter():
        if not isinstance(el.tag, str):  # comments / PIs: not config, can hide
            droppable.append(el)  # secrets — drop them (fail-closed)
            continue
        if _already_redacted(el):  # idempotent: don't re-report cleared elements
            continue
        hit = _match_reason(el, level)
        if hit is not None:
            matched.append((el, hit[0], hit[1]))

    for node in droppable:
        _drop_node(node)

    for el, tag, reason in matched:
        # An earlier hit may have stripped this element's ancestor, detaching it.
        if not _is_attached(el, root):
            continue
        path = roottree.getpath(el)
        # Uniform token on every hit, whether the secret was in text or children.
        _redact_in_place(el)
        findings.append(Finding(tag=tag, reason=reason, path=path))

    # Content pass: attributes, tail text, and inline URL credentials.
    _scrub_content(root, roottree, findings, level)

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
