"""Parser de hierarquia UI XML do Android (UIAutomator)."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import List, Optional, Tuple

from ...domain.models import UINode

_BOUNDS_RE = re.compile(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]")


def _parse_bounds(raw: str) -> Tuple[int, int, int, int]:
    match = _BOUNDS_RE.search(raw or "")
    if not match:
        return (0, 0, 0, 0)
    return (
        int(match.group(1)),
        int(match.group(2)),
        int(match.group(3)),
        int(match.group(4)),
    )


def _parse_optional_bool(raw: Optional[str]) -> Optional[bool]:
    if raw is None:
        return None
    low = raw.strip().lower()
    if low == "true":
        return True
    if low == "false":
        return False
    return None


def parse_ui_nodes(xml_content: str) -> List[UINode]:
    """Converte o XML retornado por uiautomator dump em lista de UINode."""
    if not xml_content or not xml_content.strip():
        return []
    try:
        root = ET.fromstring(xml_content)
    except ET.ParseError:
        return []

    nodes: List[UINode] = []
    for elem in root.iter():
        if elem.tag == "hierarchy":
            continue
        attrib = elem.attrib
        if not attrib:
            continue
        # Suporta tanto `uiautomator dump` (<node ...>) quanto Appium GET /source (<android.widget.* ...>)
        if not any(k in attrib for k in ("text", "content-desc", "resource-id", "bounds", "class")):
            continue
        nodes.append(
            UINode(
                text=attrib.get("text", ""),
                content_desc=attrib.get("content-desc", ""),
                resource_id=attrib.get("resource-id", ""),
                class_name=attrib.get("class", elem.tag),
                package=attrib.get("package", ""),
                checked=_parse_optional_bool(attrib.get("checked")),
                enabled=attrib.get("enabled", "true").lower() == "true",
                clickable=attrib.get("clickable", "false").lower() == "true",
                bounds=_parse_bounds(attrib.get("bounds", "")),
            )
        )
    return nodes
