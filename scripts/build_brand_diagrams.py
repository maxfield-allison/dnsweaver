#!/usr/bin/env python3
"""Build the outlined source and provider diagrams and their social PNG exports offline."""

import argparse
import ctypes as ct
import ctypes.util
import json
import os
import re
import struct
import subprocess
import sys
from collections.abc import Callable
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
BRAND = ROOT / "docs/assets/brand"
SOURCE = BRAND / "source"
FONT = ROOT / "docs/stylesheets/fonts/jetbrains-mono-400.woff2"
SVG = "{http://www.w3.org/2000/svg}"
MARKER = "dnsw-provider-labels"
LIGHT_COLORS = {
    "#0A1422": "#FFFFFF",
    "#F6F9FB": "#0A1422",
    "#56D9F2": "#0E93B0",
    "#2EC8A6": "#0F9C7F",
}
ET.register_namespace("", SVG[1:-1])

# HarfBuzz callbacks receive the draw functions, draw data, and current draw
# state before the command's coordinates, and callback data after them.
PTR = ct.c_void_p
FLOAT = ct.c_float
UINT = ct.c_uint


def bind(lib: ct.CDLL, name: str, result: type | None, *args: type) -> Callable:
    """Bind the native function with an explicit ABI."""
    function = getattr(lib, name)
    function.restype = result
    function.argtypes = args
    return function


def library(name: str) -> ct.CDLL:
    """Load an existing system library by its platform name."""
    path = ctypes.util.find_library(name)
    if path is None:
        raise ValueError(f"Install {name} to regenerate diagram outlines")
    return ct.CDLL(path)


def load_glyphs(font_path: Path, characters: set[str]) -> tuple[int, dict]:
    """Read unhinted font-unit commands and advances from the local WOFF2."""
    ft = library("freetype")
    hb = library("harfbuzz")
    init_ft = bind(ft, "FT_Init_FreeType", ct.c_int, ct.POINTER(PTR))
    open_face = bind(
        ft, "FT_New_Face", ct.c_int, PTR, ct.c_char_p, ct.c_long, ct.POINTER(PTR)
    )
    ft_library = PTR()
    ft_face = PTR()
    with ExitStack() as cleanup:
        if init_ft(ct.byref(ft_library)):
            raise ValueError("FreeType initialization failed")
        cleanup.callback(bind(ft, "FT_Done_FreeType", ct.c_int, PTR), ft_library)
        if open_face(ft_library, os.fsencode(font_path), 0, ct.byref(ft_face)):
            raise ValueError(f"FreeType could not read {font_path} as WOFF2")
        cleanup.callback(bind(ft, "FT_Done_Face", ct.c_int, PTR), ft_face)

        # FreeType supplies the decompressed font tables. The HarfBuzz
        # OpenType font functions read outlines without rasterizer hinting.
        face = bind(hb, "hb_ft_face_create_referenced", PTR, PTR)(ft_face)
        cleanup.callback(bind(hb, "hb_face_destroy", None, PTR), face)
        font = bind(hb, "hb_font_create", PTR, PTR)(face)
        cleanup.callback(bind(hb, "hb_font_destroy", None, PTR), font)
        bind(hb, "hb_ot_font_set_funcs", None, PTR)(font)
        units = bind(hb, "hb_face_get_upem", UINT, PTR)(face)
        nominal = bind(
            hb, "hb_font_get_nominal_glyph", ct.c_int, PTR, UINT, ct.POINTER(UINT)
        )
        advance = bind(hb, "hb_font_get_glyph_h_advance", ct.c_int, PTR, UINT)
        draw_glyph = bind(hb, "hb_font_get_glyph_shape", None, PTR, UINT, PTR, PTR)
        draw = bind(hb, "hb_draw_funcs_create", PTR)()
        cleanup.callback(bind(hb, "hb_draw_funcs_destroy", None, PTR), draw)

        commands = []
        callbacks = []
        for name, command, points in (
            ("move_to", "M", 2),
            ("line_to", "L", 2),
            ("quadratic_to", "Q", 4),
            ("cubic_to", "C", 6),
            ("close_path", "Z", 0),
        ):
            callback_type = ct.CFUNCTYPE(None, PTR, PTR, PTR, *([FLOAT] * points), PTR)

            def record(*args: object, opcode: str = command) -> None:
                commands.append((opcode, args[3:-1]))

            callback = callback_type(record)
            bind(
                hb, f"hb_draw_funcs_set_{name}_func", None, PTR, callback_type, PTR, PTR
            )(draw, callback, None, None)
            callbacks.append(callback)  # Keep callback references until draw returns.

        glyphs = {}
        for char in sorted(characters):
            glyph = UINT()
            if not nominal(font, ord(char), ct.byref(glyph)):
                raise ValueError(f"Diagram font lacks {char!r}")
            commands.clear()
            draw_glyph(font, glyph, draw, None)
            if not commands:
                raise ValueError(f"Diagram font returned an empty outline for {char!r}")
            glyphs[char] = advance(font, glyph), tuple(commands)
    return units, glyphs


def provider_labels() -> tuple[list[str], list[str]]:
    """Read the layout order and fail if it diverges from the Go registry."""
    labels = json.loads((SOURCE / "providers.json").read_text(encoding="utf-8"))
    if not isinstance(labels, dict) or set(labels) != {"left", "right"}:
        raise ValueError("providers.json must define left and right columns")
    left, right = labels["left"], labels["right"]
    if any(
        not isinstance(column, list)
        or not column
        or not all(isinstance(label, str) for label in column)
        for column in (left, right)
    ):
        raise ValueError("Both provider columns must be nonempty lists of identifiers")
    listed = left + right
    setup = (ROOT / "cmd/dnsweaver/setup.go").read_text(encoding="utf-8")
    registry = set(
        re.findall(
            r'^\s*registry\.RegisterFactory\("([a-z0-9-]+)"\s*,', setup, re.MULTILINE
        )
    )
    check_identifiers("providers.json", listed, registry)
    return left, right


def source_labels() -> list[str]:
    """Read the source order and compare it to the source registration switch."""
    labels = json.loads((SOURCE / "sources.json").read_text(encoding="utf-8"))
    if not isinstance(labels, list) or not all(
        isinstance(label, str) for label in labels
    ):
        raise ValueError("sources.json must list source identifiers")
    setup = (ROOT / "cmd/dnsweaver/setup.go").read_text(encoding="utf-8")
    registration = re.search(
        r"\bswitch name \{(?P<cases>.*?)^\s*default:", setup, re.DOTALL | re.MULTILINE
    )
    if registration is None:
        raise ValueError("Could not find the source registration switch in setup.go")
    registry = set(
        re.findall(r'^\s*case "([a-z0-9-]+)":', registration["cases"], re.MULTILINE)
    )
    check_identifiers("sources.json", labels, registry)
    return labels


def check_identifiers(filename: str, labels: list[str], registry: set[str]) -> None:
    """Require exactly one entry for each identifier in the registry."""
    if not registry or set(labels) != registry or len(labels) != len(registry):
        raise ValueError(
            f"{filename} must list every registry identifier once "
            f"(missing: {sorted(registry - set(labels))}; extra: {sorted(set(labels) - registry)})"
        )


def outline(text: str, x: float, y: float, scale: float, glyphs: dict) -> str:
    """Place the font's glyph paths on a common baseline."""
    path = []
    for char in text:
        advance, commands = glyphs[char]
        for opcode, coords in commands:
            points = (
                f"{x + gx * scale:.2f} {y - gy * scale:.2f}"
                for gx, gy in zip(coords[::2], coords[1::2])
            )
            path.append(opcode + " ".join(points))
        x += advance * scale
    return "".join(path)


def apply_light_palette(root: ET.Element) -> None:
    """Use the original deep inks and brighter connector opacity on white."""
    for element in root.iter():
        if element.get("opacity") == "0.3":
            element.set("opacity", "0.45")
        for attr in ("fill", "stroke"):
            color = element.get(attr)
            if color == "#56D9F2" and attr == "fill" and element.tag == SVG + "path":
                element.set(attr, "#0B7A93")
            elif color in LIGHT_COLORS:
                element.set(attr, LIGHT_COLORS[color])


def build_svg(
    template: str,
    output_name: str,
    labels: tuple[list[str], list[str]],
    sources: list[str],
    units: int,
    glyphs: dict,
) -> bytes:
    """Populate the provider block of an otherwise preserved template."""
    root = ET.parse(SOURCE / "templates" / template).getroot()
    blocks = root.findall(f".//{SVG}g[@id='{MARKER}']")
    if len(blocks) != 1 or len(blocks[0]):
        raise ValueError(f"{template} needs exactly one empty provider placeholder")
    block = blocks[0]
    light = output_name.startswith("flow-light")
    if light:
        apply_light_palette(root)
        for element in root.iter():
            if element.tag == SVG + "mask":
                element.set("id", element.attrib["id"].removesuffix("d") + "l")
            if "mask" in element.attrib:
                element.set("mask", element.attrib["mask"].removesuffix("d)") + "l)")
    stem = Path(output_name).stem
    block.set("id", f"dnsw-{stem}-providers")
    size = float(block.attrib.pop("data-font-size"))
    build_source_block(root, stem, sources, size, units, glyphs, light)
    columns = [float(x) for x in block.attrib.pop("data-column-x").split()]
    first_row = float(block.attrib.pop("data-first-row"))
    row_step = float(block.attrib.pop("data-row-step"))
    fan = block.attrib.pop("data-fan", "")
    if fan:
        start_x, start_y, end_x = fan.split()
        for row in range(len(labels[0])):
            ET.SubElement(
                block,
                SVG + "line",
                {
                    "x1": start_x,
                    "y1": start_y,
                    "x2": end_x,
                    "y2": f"{first_row + row * row_step:g}",
                    "stroke": "#0F9C7F" if light else "#2EC8A6",
                    "stroke-width": "1.5",
                    "opacity": "0.45" if light else "0.3",
                },
            )
    for x, names in zip(columns, labels, strict=True):
        for row, name in enumerate(names):
            y = first_row + row * row_step + size * 0.35
            ET.SubElement(
                block,
                SVG + "path",
                {
                    "d": outline(name, x, y, size / units, glyphs),
                    "fill": "#0A1422" if light else "#F6F9FB",
                    "aria-label": name,
                },
            )
    ET.indent(root, space="  ")
    result = ET.tostring(root, encoding="utf-8")
    return b"<!-- Generated by scripts/build_brand_diagrams.py -->\n" + result + b"\n"


def build_source_block(
    root: ET.Element,
    stem: str,
    sources: list[str],
    size: float,
    units: int,
    glyphs: dict,
    light: bool,
) -> None:
    """Lay out the source names and preserve the horizontal fan convention."""
    blocks = root.findall(f".//{SVG}g[@id='dnsw-source-labels']")
    if len(blocks) != 1 or len(blocks[0]):
        raise ValueError(f"{stem} needs exactly one empty source placeholder")
    block = blocks[0]
    block.set("id", f"dnsw-{stem}-sources")
    anchor = float(block.attrib.pop("data-label-x"))
    first = float(block.attrib.pop("data-first-row"))
    step = float(block.attrib.pop("data-row-step"))
    fan = block.attrib.pop("data-fan", "").split()
    scale = size / units
    for row, name in enumerate(sources):
        y = first + row * step
        width = sum(glyphs[char][0] for char in name) * scale
        if fan:
            start_x, end_x, end_y = fan
            ET.SubElement(
                block,
                SVG + "line",
                {
                    "x1": start_x,
                    "y1": f"{y:g}",
                    "x2": end_x,
                    "y2": end_y,
                    "stroke": "#0E93B0" if light else "#56D9F2",
                    "stroke-width": "1.5",
                    "opacity": "0.45" if light else "0.3",
                },
            )
        offset = width if fan else width / 2
        ET.SubElement(
            block,
            SVG + "path",
            {
                "d": outline(name, anchor - offset, y + size * 0.35, scale, glyphs),
                "fill": "#0A1422" if light else "#F6F9FB",
                "aria-label": name,
            },
        )


def rasterize(svg: bytes, width: int, height: int) -> bytes:
    """Render a flattened RGB PNG directly from the matching SVG."""
    with TemporaryDirectory(prefix="dnsweaver-brand-") as temp:
        path = Path(temp, "diagram.svg")
        path.write_bytes(svg)
        result = subprocess.run(
            [
                "ffmpeg",
                "-hide_banner",
                "-loglevel",
                "error",
                "-c:v",
                "librsvg",
                "-i",
                "diagram.svg",
                "-frames:v",
                "1",
                "-pix_fmt",
                "rgb24",
                "-threads",
                "1",
                "-c:v",
                "png",
                "-f",
                "image2pipe",
                "pipe:1",
            ],
            cwd=temp,
            capture_output=True,
            check=False,
            timeout=30,
        )

    if result.returncode:
        raise ValueError(
            f"ffmpeg could not render the diagram: {result.stderr.decode().strip()}"
        )
    png = result.stdout
    if not png.startswith(b"\x89PNG\r\n\x1a\n") or len(png) >= 1_000_000:
        raise ValueError("Expected a PNG export below 1 MB")
    if struct.unpack(">IIBB", png[16:26]) != (width, height, 8, 2):
        raise ValueError(f"Expected an opaque RGB export at {width} × {height}")
    return png


def build() -> dict[Path, bytes]:
    """Generate every output before writing any file."""
    labels = provider_labels()
    sources = source_labels()
    units, glyphs = load_glyphs(FONT, set("".join(labels[0] + labels[1] + sources)))
    outputs = {}
    for name in ("flow", "flow-stacked"):
        for theme in ("dark", "light"):
            filename = name.replace("flow", f"flow-{theme}", 1) + ".svg"
            outputs[BRAND / filename] = build_svg(
                name + ".svg", filename, labels, sources, units, glyphs
            )
    for name, width, height in (("social-banner", 1280, 640), ("og-image", 1200, 630)):
        filename = name + ".svg"
        svg = build_svg(filename, filename, labels, sources, units, glyphs)
        outputs[SOURCE / filename] = svg
        png = rasterize(svg, width, height)
        outputs[BRAND / (name + ".png")] = png
        if name == "og-image":
            outputs[ROOT / "website/assets/og-image.png"] = png
    return outputs


def main() -> int:
    """Regenerate assets or check that the checked-in copies match."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check", action="store_true", help="Report stale output without writing files"
    )
    args = parser.parse_args()
    try:
        outputs = build()
    except (
        AttributeError,
        OSError,
        ValueError,
        subprocess.TimeoutExpired,
        ET.ParseError,
    ) as error:
        print(f"Brand diagram build failed: {error}", file=sys.stderr)
        return 1
    stale = [
        path
        for path, data in outputs.items()
        if not path.is_file() or path.read_bytes() != data
    ]
    if args.check:
        for path in stale:
            print(f"Stale output: {path.relative_to(ROOT)}", file=sys.stderr)
        return int(bool(stale))
    for path in stale:
        path.write_bytes(outputs[path])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
