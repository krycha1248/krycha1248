#!/usr/bin/env python3
"""Strict structural, security, and content validator for gh-ascii SVG cards."""

from __future__ import annotations

import re
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

SVG_NS = "http://www.w3.org/2000/svg"
XML_SPACE = "{http://www.w3.org/XML/1998/namespace}space"

MIN_BYTES = 2_000
MAX_BYTES = 102_400

ALLOWED_TAGS = {
    f"{{{SVG_NS}}}svg",
    f"{{{SVG_NS}}}rect",
    f"{{{SVG_NS}}}text",
    f"{{{SVG_NS}}}tspan",
}

ALLOWED_ATTRS = {
    f"{{{SVG_NS}}}svg": {"width", "height", "viewBox", "role", "aria-label"},
    f"{{{SVG_NS}}}rect": {"x", "y", "width", "height", "rx", "fill", "stroke"},
    f"{{{SVG_NS}}}text": {"x", "y", "fill", "font-family", XML_SPACE, "font-size"},
    f"{{{SVG_NS}}}tspan": {"fill"},
}

HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
FONT_FAMILY_RE = re.compile(r"^[A-Za-z0-9 ,'\-]+$")
EXTRA_XMLNS_RE = re.compile(r"\bxmlns:[A-Za-z0-9_\-]+\s*=")
FORBIDDEN_XML_CONSTRUCTS = ("<!", "<?", "<!--", "<![CDATA[")

# Bidi overrides and invisible zero-width spoofing characters
FORBIDDEN_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
URL_SCHEME_RE = re.compile(r"(?i)\b(?:https?|ftp|file|javascript|data|vbscript):[^\s\"'<>]*")
WWW_RE = re.compile(r"(?i)\bwww\.[^\s\"'<>]+")

ALLOWED_URLS = {
    "https://wlodek.net",
    "https://github.com/krycha1248",
}

REQUIRED_HANDLE = "krycha1248"
REQUIRED_INFO_MARKERS = (
    "krycha1248@github",
    "github.com/krycha1248",
    "GitHub Stats",
    "Last 12 Months",
    "Uptime:",
    "Repos:",
    "Commits:",
    "Contributions:",
)


class ValidationError(Exception):
    pass


@dataclass
class ParsedCard:
    width: float
    height: float
    bg_luminance: float
    ascii_lines: list[str]
    info_lines: list[str]


def parse_number(value: str, name: str) -> float:
    try:
        num = float(value)
    except ValueError as exc:
        raise ValidationError(f"Invalid numeric value for {name}: {value!r}") from exc
    if num != num or num in (float("inf"), float("-inf")):
        raise ValidationError(f"Non-finite numeric value for {name}: {value!r}")
    return num


def hex_luminance(color: str) -> float:
    r = int(color[1:3], 16) / 255.0
    g = int(color[3:5], 16) / 255.0
    b = int(color[5:7], 16) / 255.0
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def validate_color(value: str, context: str) -> str:
    if not HEX_COLOR_RE.fullmatch(value):
        raise ValidationError(f"Invalid hex color in {context}: {value!r}")
    return value.lower()


def validate_raw_bytes(path: Path) -> str:
    raw = path.read_bytes()
    size = len(raw)
    if size < MIN_BYTES or size > MAX_BYTES:
        raise ValidationError(
            f"{path.name}: suspicious file size ({size} bytes; expected {MIN_BYTES}..{MAX_BYTES})"
        )

    if b"\x00" in raw:
        raise ValidationError(f"{path.name}: contains null bytes")

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationError(f"{path.name}: invalid UTF-8") from exc

    stripped = text.strip()
    if not stripped.startswith("<svg ") or not stripped.endswith("</svg>"):
        raise ValidationError(f"{path.name}: must start with '<svg ' and end with '</svg>'")

    for token in FORBIDDEN_XML_CONSTRUCTS:
        if token in text:
            raise ValidationError(f"{path.name}: forbidden XML construct {token!r} found")

    if EXTRA_XMLNS_RE.search(text):
        raise ValidationError(f"{path.name}: unexpected XML namespace prefix declaration")

    if FORBIDDEN_UNICODE_RE.search(text):
        raise ValidationError(f"{path.name}: forbidden bidi or zero-width Unicode characters found")

    for ch in text:
        code = ord(ch)
        if (code < 0x20 and ch not in ("\n", "\r", "\t")) or code == 0x7F:
            raise ValidationError(f"{path.name}: forbidden control character U+{code:04X}")

    return text


def validate_urls_in_text(text: str, filename: str) -> None:
    if WWW_RE.search(text):
        raise ValidationError(f"{filename}: unexpected www.* reference in text")
    for match in URL_SCHEME_RE.finditer(text):
        url = match.group(0).rstrip(".,);:")
        if url not in ALLOWED_URLS:
            raise ValidationError(f"{filename}: disallowed URL/scheme in text: {url!r}")


def validate_svg_file(path: Path, expected_theme: str) -> ParsedCard:
    text = validate_raw_bytes(path)

    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValidationError(f"{path.name}: XML parse error: {exc}") from exc

    if root.tag != f"{{{SVG_NS}}}svg":
        raise ValidationError(f"{path.name}: unexpected root tag {root.tag!r}")

    # Validate tag and attribute allowlists across the entire DOM
    for elem in root.iter():
        if elem.tag not in ALLOWED_TAGS:
            raise ValidationError(f"{path.name}: disallowed SVG/XML element {elem.tag!r}")
        unknown_attrs = set(elem.attrib) - ALLOWED_ATTRS[elem.tag]
        if unknown_attrs:
            raise ValidationError(
                f"{path.name}: disallowed attributes on {elem.tag}: {sorted(unknown_attrs)}"
            )

    # Validate <svg> attributes
    for req_attr in ("width", "height", "viewBox", "role", "aria-label"):
        if req_attr not in root.attrib:
            raise ValidationError(f"{path.name}: missing required <svg> attribute {req_attr!r}")

    svg_width = parse_number(root.attrib["width"], "svg.width")
    svg_height = parse_number(root.attrib["height"], "svg.height")
    if not (600 <= svg_width <= 1400):
        raise ValidationError(f"{path.name}: unexpected SVG width {svg_width}")
    if not (250 <= svg_height <= 700):
        raise ValidationError(f"{path.name}: unexpected SVG height {svg_height}")

    vb_parts = root.attrib["viewBox"].split()
    if len(vb_parts) != 4:
        raise ValidationError(f"{path.name}: invalid viewBox {root.attrib['viewBox']!r}")
    vb_nums = [parse_number(p, "svg.viewBox") for p in vb_parts]
    if vb_nums[0] != 0 or vb_nums[1] != 0 or abs(vb_nums[2] - svg_width) > 0.01 or abs(vb_nums[3] - svg_height) > 0.01:
        raise ValidationError(f"{path.name}: viewBox {vb_nums} does not match width/height")

    if root.attrib["role"] != "img":
        raise ValidationError(f"{path.name}: unexpected role {root.attrib['role']!r}")

    aria_label = root.attrib["aria-label"]
    if REQUIRED_HANDLE not in aria_label or len(aria_label) > 120:
        raise ValidationError(f"{path.name}: unexpected aria-label {aria_label!r}")

    if (root.text or "").strip():
        raise ValidationError(f"{path.name}: unexpected direct text inside <svg>")

    children = list(root)
    if len(children) < 2:
        raise ValidationError(f"{path.name}: too few child elements in <svg>")

    # Child 0 must be the single background <rect>
    rect = children[0]
    if rect.tag != f"{{{SVG_NS}}}rect":
        raise ValidationError(f"{path.name}: first child of <svg> must be <rect>")
    if len(rect) != 0 or (rect.text or "").strip() or (rect.tail or "").strip():
        raise ValidationError(f"{path.name}: <rect> must be empty")

    rx = parse_number(rect.attrib.get("rx", "-1"), "rect.rx")
    rect_x = parse_number(rect.attrib.get("x", "-1"), "rect.x")
    rect_y = parse_number(rect.attrib.get("y", "-1"), "rect.y")
    rect_w = parse_number(rect.attrib.get("width", "-1"), "rect.width")
    rect_h = parse_number(rect.attrib.get("height", "-1"), "rect.height")
    if not (0 <= rect_x <= 10 and 0 <= rect_y <= 10):
        raise ValidationError(f"{path.name}: unexpected <rect> origin ({rect_x}, {rect_y})")
    if abs(rect_w - svg_width) > 5 or abs(rect_h - svg_height) > 5:
        raise ValidationError(f"{path.name}: <rect> dimensions ({rect_w}x{rect_h}) mismatch <svg>")
    if not (0 <= rx <= 32):
        raise ValidationError(f"{path.name}: unexpected <rect> rx={rx}")

    bg_color = validate_color(rect.attrib.get("fill", ""), f"{path.name} rect.fill")
    validate_color(rect.attrib.get("stroke", ""), f"{path.name} rect.stroke")
    bg_lum = hex_luminance(bg_color)

    if expected_theme == "dark" and bg_lum >= 0.25:
        raise ValidationError(f"{path.name}: dark theme background is too light ({bg_color}, lum={bg_lum:.2f})")
    if expected_theme == "light" and bg_lum <= 0.75:
        raise ValidationError(f"{path.name}: light theme background is too dark ({bg_color}, lum={bg_lum:.2f})")

    # Remaining children must all be <text> elements split into ASCII art (left) and info panel (right)
    ascii_lines: list[str] = []
    info_lines: list[str] = []
    last_ascii_y = -1.0
    last_info_y = -1.0

    for elem in children[1:]:
        if elem.tag != f"{{{SVG_NS}}}text":
            raise ValidationError(f"{path.name}: unexpected sibling element {elem.tag!r} (expected <text>)")
        if (elem.tail or "").strip():
            raise ValidationError(f"{path.name}: unexpected tail text after <text>")

        x = parse_number(elem.attrib.get("x", "-1"), "text.x")
        y = parse_number(elem.attrib.get("y", "-1"), "text.y")
        font_size = parse_number(elem.attrib.get("font-size", "-1"), "text.font-size")
        font_family = elem.attrib.get("font-family", "")
        xml_space = elem.attrib.get(XML_SPACE, "")

        if not (0 <= x < svg_width and 0 < y < svg_height):
            raise ValidationError(f"{path.name}: <text> coordinates ({x}, {y}) out of viewport bounds")
        if not FONT_FAMILY_RE.fullmatch(font_family):
            raise ValidationError(f"{path.name}: suspicious font-family {font_family!r}")
        if xml_space != "preserve":
            raise ValidationError(f"{path.name}: unexpected xml:space {xml_space!r}")

        if "fill" in elem.attrib:
            fill = validate_color(elem.attrib["fill"], f"{path.name} text.fill")
            if fill == bg_color:
                raise ValidationError(f"{path.name}: invisible <text> with fill matching background {bg_color}")

        if len(elem) == 0:
            # Left column: ASCII art line
            if not (0 <= x <= 100 and 6 <= font_size <= 12):
                raise ValidationError(
                    f"{path.name}: unexpected ASCII <text> geometry x={x}, font-size={font_size}"
                )
            if y <= last_ascii_y:
                raise ValidationError(f"{path.name}: ASCII <text> y coordinates not strictly increasing")
            last_ascii_y = y

            line = elem.text or ""
            if len(line) > 100:
                raise ValidationError(f"{path.name}: ASCII art line too long ({len(line)} chars)")
            if any(not (0x20 <= ord(ch) <= 0x7E) for ch in line):
                raise ValidationError(f"{path.name}: non-ASCII character in ASCII art line: {line!r}")
            ascii_lines.append(line)
        else:
            # Right column: stats/info line composed strictly of <tspan> children
            if not (200 <= x < svg_width and 12 <= font_size <= 24):
                raise ValidationError(
                    f"{path.name}: unexpected info <text> geometry x={x}, font-size={font_size}"
                )
            if y <= last_info_y:
                raise ValidationError(f"{path.name}: info <text> y coordinates not strictly increasing")
            last_info_y = y

            if elem.text:
                raise ValidationError(f"{path.name}: unexpected direct text on <text> containing <tspan>")

            parts: list[str] = []
            for child in elem:
                if child.tag != f"{{{SVG_NS}}}tspan":
                    raise ValidationError(f"{path.name}: unexpected child {child.tag!r} inside <text>")
                if len(child) != 0 or child.tail:
                    raise ValidationError(f"{path.name}: nested elements or tail text inside <tspan>")
                tspan_fill = validate_color(child.attrib.get("fill", ""), f"{path.name} tspan.fill")
                if tspan_fill == bg_color:
                    raise ValidationError(f"{path.name}: invisible <tspan> with fill matching background {bg_color}")
                parts.append(child.text or "")

            line = "".join(parts)
            if len(line) > 120:
                raise ValidationError(f"{path.name}: info line too long ({len(line)} chars)")
            info_lines.append(line)

    if not (25 <= len(ascii_lines) <= 60):
        raise ValidationError(f"{path.name}: unexpected ASCII art line count ({len(ascii_lines)})")
    if not (8 <= len(info_lines) <= 30):
        raise ValidationError(f"{path.name}: unexpected info panel line count ({len(info_lines)})")

    full_info_text = "\n".join(info_lines)
    for marker in REQUIRED_INFO_MARKERS:
        if marker not in full_info_text:
            raise ValidationError(f"{path.name}: missing expected profile marker {marker!r}")

    validate_urls_in_text(full_info_text, path.name)
    validate_urls_in_text("\n".join(ascii_lines), path.name)

    return ParsedCard(
        width=svg_width,
        height=svg_height,
        bg_luminance=bg_lum,
        ascii_lines=ascii_lines,
        info_lines=info_lines,
    )


def info_line_signature(line: str) -> str:
    """Normalize an info panel line so cache skew in dynamic stats does not cause false positives."""
    stripped = line.strip()
    if stripped and all(ch == " " or ("\u2581" <= ch <= "\u2588") for ch in stripped):
        return "<sparkline>"

    if stripped.startswith("─"):
        title = stripped.strip("─ ").strip()
        return f"HEADER:{title}"

    if "|" in stripped:
        cols = [part.strip().split(":", 1)[0].strip() for part in stripped.split("|")]
        return "METRICS:" + "|".join(cols)

    if ":" in stripped:
        label, value = stripped.split(":", 1)
        label = label.strip()
        if label in (". Website", ". GitHub"):
            clean_val = value.lstrip(". ").strip()
            return f"STATIC:{label}={clean_val}"
        return f"FIELD:{label}"

    return f"RAW:{stripped}"


def validate_pair(dark_path: Path, light_path: Path) -> None:
    dark = validate_svg_file(dark_path, expected_theme="dark")
    light = validate_svg_file(light_path, expected_theme="light")

    if abs(dark.height - light.height) > 2.0:
        raise ValidationError(f"Height mismatch between dark ({dark.height}) and light ({light.height}) SVGs")
    if abs(dark.width - light.width) > 50.0:
        raise ValidationError(f"Width mismatch between dark ({dark.width}) and light ({light.width}) SVGs")
    if len(dark.ascii_lines) != len(light.ascii_lines):
        raise ValidationError(
            f"ASCII line count mismatch: dark={len(dark.ascii_lines)}, light={len(light.ascii_lines)}"
        )

    dark_sig = [info_line_signature(line) for line in dark.info_lines]
    light_sig = [info_line_signature(line) for line in light.info_lines]
    if dark_sig != light_sig:
        raise ValidationError(
            f"Info panel structure differs between dark and light SVG cards:\n"
            f"  dark:  {dark_sig}\n"
            f"  light: {light_sig}"
        )


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(f"Usage: {argv[0]} <dark_mode.svg> <light_mode.svg>", file=sys.stderr)
        return 2

    dark_path = Path(argv[1])
    light_path = Path(argv[2])

    try:
        validate_pair(dark_path, light_path)
    except ValidationError as exc:
        print(f"SVG validation failed: {exc}", file=sys.stderr)
        return 1

    print(f"Both SVG files ({dark_path.name}, {light_path.name}) passed strict validation.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
