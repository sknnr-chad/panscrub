"""Core sanitization engine for PAN-OS XML configs."""

from __future__ import annotations

from dataclasses import dataclass, field

from lxml import etree

from .rules import REDACTION_TOKEN, rule_for_tag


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


def sanitize_tree(tree: etree._ElementTree, level: int = 1) -> Result:
    """Strip secret-bearing leaf elements in place and report findings."""
    root = tree.getroot()
    findings: list[Finding] = []
    roottree = root.getroottree()

    # Collect matches first; mutating the tree during iter() skips siblings.
    matches = [
        el
        for el in root.iter()
        if isinstance(el.tag, str) and rule_for_tag(_local_tag(el), level) is not None
    ]
    for el in matches:
        rule = rule_for_tag(_local_tag(el), level)
        assert rule is not None  # guaranteed by the filter above
        # Replace content but preserve the element so config structure is intact.
        if el.text and el.text.strip():
            el.text = REDACTION_TOKEN
        for child in list(el):
            el.remove(child)
        findings.append(
            Finding(tag=rule.tag, reason=rule.reason, path=roottree.getpath(el))
        )

    serialized = etree.tostring(tree, pretty_print=False, xml_declaration=False)
    return Result(xml=serialized, findings=findings)


def sanitize_bytes(data: bytes, level: int = 1) -> Result:
    """Sanitize raw XML bytes."""
    parser = etree.XMLParser(remove_blank_text=False, resolve_entities=False)
    tree = etree.ElementTree(etree.fromstring(data, parser))
    return sanitize_tree(tree, level=level)
