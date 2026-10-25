#!/usr/bin/env python3
"""
build_report.py — render a DFIR report spec (JSON) to PDF with ReportLab.

Reproduces the house style of the reference reports:
  * template "report": 악성코드/침해사고 정밀 분석 보고서 (dark-brown cover, orange stripe,
    TLP header, MD5 footer, 12-chapter skeleton + 부록)
  * template "guide":  초보자 실습 가이드 (green cover, yellow stripe, callout boxes)

Usage:
  python build_report.py report.json -o report.pdf
  python build_report.py report.json -o report.pdf --fonts /path/to/fonts

Spec format: see ../references/report_spec.md
"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
from pathlib import Path

from reportlab.graphics.shapes import (Circle, Drawing, Ellipse, Line, PolyLine, Polygon, Rect,
                                       String, Group)
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.lib.utils import ImageReader, simpleSplit
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.cidfonts import UnicodeCIDFont
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (BaseDocTemplate, CondPageBreak, Flowable, Frame, Image,
                                KeepTogether, NextPageTemplate, PageBreak, PageTemplate,
                                Paragraph, Spacer, Table, TableStyle)
from reportlab.platypus.tableofcontents import TableOfContents

# ----------------------------------------------------------------------------- palette
NAVY = colors.HexColor("#1F3B63")
INK = colors.HexColor("#1A1A1A")
GRAY = colors.HexColor("#6B7280")
LIGHT_GRAY = colors.HexColor("#9CA3AF")
RULE = colors.HexColor("#C9CED6")
TH_BG = colors.HexColor("#DCE3EF")
GRID = colors.HexColor("#A8B3C4")
ZEBRA = colors.HexColor("#F6F8FB")
CODE_BG = colors.HexColor("#F3F4F6")
CODE_BORDER = colors.HexColor("#D1D5DB")
RED = colors.HexColor("#C0392B")

THEMES = {
    "report": {"band": colors.HexColor("#3D2724"), "stripe": colors.HexColor("#F28C00"),
               "kicker": "MALWARE ANALYSIS REPORT", "header_right": "TLP:AMBER · 내부 배포용"},
    "guide": {"band": colors.HexColor("#1E6B2B"), "stripe": colors.HexColor("#F5C518"),
              "kicker": "BEGINNER HANDS-ON GUIDE", "header_right": "교육·방어 목적 전용"},
}

CALLOUTS = {  # kind: (label, accent, background)
    "warn": ("[주의]", colors.HexColor("#C0392B"), colors.HexColor("#FDECEC")),
    "note": ("[알아두기]", colors.HexColor("#1F5FA8"), colors.HexColor("#E8F1FB")),
    "check": ("[확인 포인트]", colors.HexColor("#E08A00"), colors.HexColor("#FFF6E5")),
    "verdict": ("[판정]", colors.HexColor("#1E6B2B"), colors.HexColor("#EAF5EC")),
    "tip": ("[팁]", colors.HexColor("#6B46C1"), colors.HexColor("#F3EEFC")),
}

FLOW_COLORS = {  # fill, stroke
    "yellow": ("#FFF4CC", "#1F3B63"), "blue": ("#E6EEF8", "#1F3B63"),
    "green": ("#E3F1DF", "#1F3B63"), "red": ("#FDE3D9", "#1F3B63"),
    "gray": ("#EEF0F3", "#1F3B63"), "purple": ("#EEE7FA", "#1F3B63"),
}

HANGUL_LETTERS = "가나다라마바사아자차카타파하"
PAGE_W, PAGE_H = A4
M_LEFT, M_RIGHT, M_TOP, M_BOTTOM = 20 * mm, 20 * mm, 22 * mm, 20 * mm
FRAME_W = PAGE_W - M_LEFT - M_RIGHT
FRAME_H = PAGE_H - M_TOP - M_BOTTOM

# ----------------------------------------------------------------------------- fonts
FONT, FONT_B, MONO = "KR", "KR-Bold", "KRMono"


def _try_ttf(name: str, path: Path, sub: int | None = None) -> bool:
    try:
        if sub is None:
            pdfmetrics.registerFont(TTFont(name, str(path)))
        else:
            pdfmetrics.registerFont(TTFont(name, str(path), subfontIndex=sub))
        return True
    except Exception:
        return False


def register_fonts(extra_dir: str | None = None) -> dict:
    """Malgun Gothic (Windows) → bundled/installed Nanum → CID fallback."""
    here = Path(__file__).resolve().parent
    dirs = [Path(d) for d in (extra_dir, os.environ.get("DFIR_REPORT_FONT_DIR")) if d]
    dirs += [here.parent / "fonts", Path("C:/Windows/Fonts"), Path.home() / ".fonts",
             Path.home() / "Library/Fonts", Path("/Library/Fonts"),
             Path("/usr/share/fonts/truetype/nanum"), Path("/usr/share/fonts/truetype"),
             Path("/usr/share/fonts")]
    regular = ["malgun.ttf", "NanumGothic-Regular.ttf", "NanumGothic.ttf", "AppleGothic.ttf"]
    bold = ["malgunbd.ttf", "NanumGothic-Bold.ttf", "NanumGothicBold.ttf"]
    mono = [("gulim.ttc", 1), ("D2Coding.ttf", None), ("NanumGothicCoding-Regular.ttf", None),
            ("NanumGothicCoding.ttf", None)]

    def find(fname):
        for d in dirs:
            if not d.exists():
                continue
            p = d / fname
            if p.exists():
                return p
            hits = list(d.rglob(fname)) if d.is_dir() and len(str(d)) > 3 else []
            if hits:
                return hits[0]
        return None

    used = {}
    for fname in regular:
        p = find(fname)
        if p and _try_ttf(FONT, p):
            used["regular"] = str(p)
            break
    for fname in bold:
        p = find(fname)
        if p and _try_ttf(FONT_B, p):
            used["bold"] = str(p)
            break
    for fname, sub in mono:
        p = find(fname)
        if p and _try_ttf(MONO, p, sub):
            used["mono"] = str(p)
            break
    if "regular" not in used:  # last resort: built-in Korean CID font (no embedding)
        pdfmetrics.registerFont(UnicodeCIDFont("HYGothic-Medium"))
        pdfmetrics.registerFontFamily("HYGothic-Medium")
        globals().update(FONT="HYGothic-Medium")
        used["regular"] = "CID:HYGothic-Medium"
    if "bold" not in used:
        globals().update(FONT_B=FONT)
        used["bold"] = used["regular"]
    if "mono" not in used:
        globals().update(MONO=FONT)
        used["mono"] = used["regular"]
    pdfmetrics.registerFontFamily(FONT, normal=FONT, bold=FONT_B, italic=FONT, boldItalic=FONT_B)
    return used


# glyphs often missing from non-Malgun fonts → readable substitutes
_SUBST = {**{chr(0x2460 + i): f"({i + 1})" for i in range(20)},      # ① .. ⑳
          **{chr(0x2776 + i): f"({i + 1})" for i in range(10)},      # ❶ .. ❿
          "※": "*", "↳": ">", "✓": "v", "✔": "v", "✗": "x", "✘": "x", "★": "*", "☆": "*",
          "⚠": "!", "●": "•", "○": "o", "■": "▪", "□": "▫"}


def _covered(font_name: str):
    try:
        face = pdfmetrics.getFont(font_name).face
        return set(face.charToGlyph.keys())
    except Exception:
        return None  # CID fonts: assume coverage


def glyph_safe(obj, cmap):
    """Replace characters the body font cannot render (applied once to the whole spec)."""
    if cmap is None:
        return obj
    if isinstance(obj, str):
        return "".join(_SUBST[ch] if ch in _SUBST and ord(ch) not in cmap else ch for ch in obj)
    if isinstance(obj, list):
        return [glyph_safe(x, cmap) for x in obj]
    if isinstance(obj, dict):
        return {k: glyph_safe(v, cmap) for k, v in obj.items()}
    return obj


# ----------------------------------------------------------------------------- styles
def make_styles():
    s = {}
    s["body"] = ParagraphStyle("body", fontName=FONT, fontSize=9.6, leading=15.2, textColor=INK,
                               spaceAfter=5)
    s["h1"] = ParagraphStyle("h1", fontName=FONT_B, fontSize=19, leading=25, textColor=NAVY,
                             spaceBefore=2, spaceAfter=8)
    s["h2"] = ParagraphStyle("h2", fontName=FONT_B, fontSize=13.5, leading=19, textColor=NAVY,
                             spaceBefore=8, spaceAfter=5)
    s["h3"] = ParagraphStyle("h3", fontName=FONT_B, fontSize=11, leading=16, textColor=INK,
                             spaceBefore=7, spaceAfter=4)
    s["cell"] = ParagraphStyle("cell", fontName=FONT, fontSize=8.2, leading=11.2, textColor=INK,
                               wordWrap="CJK")
    s["cell_mono"] = ParagraphStyle("cell_mono", parent=s["cell"], fontName=MONO, fontSize=7.6)
    s["th"] = ParagraphStyle("th", parent=s["cell"], fontName=FONT_B)
    s["caption"] = ParagraphStyle("caption", fontName=FONT_B, fontSize=8.6, leading=12,
                                  alignment=TA_CENTER, textColor=INK, spaceBefore=3, spaceAfter=9)
    s["bullet"] = ParagraphStyle("bullet", parent=s["body"], leftIndent=13, bulletIndent=3,
                                 spaceAfter=3)
    s["step"] = ParagraphStyle("step", parent=s["body"], leftIndent=19, bulletIndent=0,
                               spaceAfter=3, bulletFontName=FONT_B)
    s["code"] = ParagraphStyle("code", fontName=MONO, fontSize=7.3, leading=9.6, textColor=INK)
    s["callout"] = ParagraphStyle("callout", parent=s["body"], fontSize=9, leading=14, spaceAfter=0)
    s["toc_title"] = ParagraphStyle("toc_title", fontName=FONT_B, fontSize=19, leading=26,
                                    alignment=TA_CENTER, textColor=NAVY, spaceAfter=14)
    s["small"] = ParagraphStyle("small", fontName=FONT, fontSize=7.6, leading=10, textColor=GRAY)
    return s


# ----------------------------------------------------------------------------- markup
_ALLOWED = re.compile(r"&lt;(/?(?:b|i|u|br/?|sub|super|strike|font[^&]*?|a[^&]*?|span[^&]*?))&gt;")


def rich(text: str) -> str:
    """Escape, then re-allow a small tag whitelist, then **bold** and `code` shorthands."""
    if text is None:
        return ""
    t = str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    t = _ALLOWED.sub(lambda m: "<" + m.group(1).replace("&quot;", '"') + ">", t)
    t = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", t)
    t = re.sub(r"`([^`]+?)`", lambda m: f'<font name="{MONO}">{m.group(1)}</font>', t)
    return t.replace("\n", "<br/>")


# ----------------------------------------------------------------------------- doc template
class ReportDoc(BaseDocTemplate):
    def __init__(self, filename, meta, theme, **kw):
        super().__init__(filename, pagesize=A4, leftMargin=M_LEFT, rightMargin=M_RIGHT,
                         topMargin=M_TOP, bottomMargin=M_BOTTOM,
                         title=meta.get("pdf_title") or meta.get("subtitle") or meta.get("title", ""),
                         author=meta.get("author", ""), subject=meta.get("subject", ""), **kw)
        self.meta, self.theme = meta, theme
        frame = Frame(M_LEFT, M_BOTTOM, FRAME_W, FRAME_H, id="body", leftPadding=0,
                      rightPadding=0, topPadding=0, bottomPadding=0)
        self.addPageTemplates([
            PageTemplate(id="cover", frames=[Frame(0, 0, PAGE_W, PAGE_H, id="c", leftPadding=0,
                                                   rightPadding=0, topPadding=0, bottomPadding=0)],
                         onPage=self._cover),
            PageTemplate(id="body", frames=[frame], onPage=self._decorate),
        ])

    # cover band is drawn on canvas; the cover table etc. are flowables
    def _cover(self, c, doc):
        m, th = self.meta, self.theme
        band_h = 330
        c.saveState()
        c.setFillColor(th["band"])
        c.rect(0, PAGE_H - band_h, PAGE_W, band_h, stroke=0, fill=1)
        c.setFillColor(th["stripe"])
        c.rect(0, PAGE_H - band_h - 7, PAGE_W, 7, stroke=0, fill=1)
        x = M_LEFT + 4 * mm
        y = PAGE_H - 92
        c.setFillColor(colors.white)
        c.setFont(FONT, 11)
        c.drawString(x, y, m.get("kicker") or th["kicker"])
        y -= 50
        c.setFont(FONT_B, 29)
        for line in simpleSplit(m.get("title", ""), FONT_B, 29, PAGE_W - 2 * x):
            c.drawString(x, y, line)
            y -= 36
        y -= 4
        c.setFont(FONT_B, 14.5)
        for line in simpleSplit(m.get("subtitle", ""), FONT_B, 14.5, PAGE_W - 2 * x):
            c.drawString(x, y, line)
            y -= 21
        y -= 10
        c.setFont(FONT, 10.8)
        for tl in m.get("tagline", []) or []:
            for line in simpleSplit(tl, FONT, 10.8, PAGE_W - 2 * x):
                c.drawString(x, y, line)
                y -= 24
        if m.get("disclaimer"):
            c.setFillColor(GRAY)
            c.setFont(FONT, 7.4)
            c.drawString(x, 40, m["disclaimer"])
        c.restoreState()

    def _decorate(self, c, doc):
        m = self.meta
        c.saveState()
        c.setFont(FONT, 7.4)
        c.setFillColor(GRAY)
        top = PAGE_H - 14 * mm
        c.drawString(M_LEFT, top, m.get("header_left", ""))
        c.drawRightString(PAGE_W - M_RIGHT, top, m.get("header_right") or self.theme["header_right"])
        c.setStrokeColor(RULE)
        c.setLineWidth(0.6)
        c.line(M_LEFT, top - 4, PAGE_W - M_RIGHT, top - 4)
        bot = 12 * mm
        c.line(M_LEFT, bot + 9, PAGE_W - M_RIGHT, bot + 9)
        c.drawString(M_LEFT, bot, m.get("footer_left", ""))
        c.drawRightString(PAGE_W - M_RIGHT, bot, f"- {doc.page} -")
        c.restoreState()

    def afterFlowable(self, f):
        lvl = getattr(f, "_toc_level", None)
        if lvl is not None:
            key = f"h{id(f)}"
            self.canv.bookmarkPage(key)
            plain = f._toc_text.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
            self.canv.addOutlineEntry(plain, key, level=lvl, closed=lvl > 0)
            self.notify("TOCEntry", (lvl, f._toc_text, self.page, key))


def toc_flowable(styles):
    toc = TableOfContents(dotsMinLevel=1)
    toc.levelStyles = [
        ParagraphStyle("t0", fontName=FONT_B, fontSize=10.8, leading=15, leftIndent=4,
                       firstLineIndent=0, spaceBefore=7, spaceAfter=3, textColor=INK),
        ParagraphStyle("t1", fontName=FONT, fontSize=8.8, leading=13, leftIndent=18,
                       firstLineIndent=0, spaceBefore=2, spaceAfter=2, textColor=INK),
    ]
    return toc


# ----------------------------------------------------------------------------- flowables
_HAS_HOOK = True


class CodeBlock(Flowable):
    """Monospace block with background that wraps long lines and splits across pages."""

    def __init__(self, text: str, font_size: float = 7.3, leading: float = 9.6, pad: float = 5):
        super().__init__()
        self.raw = text.rstrip("\n").expandtabs(4)
        self.fs, self.ld, self.pad = font_size, leading, pad
        self.lines: list[tuple[str, bool]] = []
        self._w = None

    def _wrap_lines(self, avail):
        if self._w == avail:
            return
        self._w = avail
        maxw = avail - 2 * self.pad
        out: list[tuple[str, bool]] = []
        for line in self.raw.split("\n"):
            cont = False
            while pdfmetrics.stringWidth(line, MONO, self.fs) > maxw:
                # binary search the cut point
                lo, hi = 1, len(line)
                while lo < hi:
                    mid = (lo + hi + 1) // 2
                    if pdfmetrics.stringWidth(line[:mid], MONO, self.fs) <= maxw - 8:
                        lo = mid
                    else:
                        hi = mid - 1
                out.append((line[:lo], cont))
                line, cont = line[lo:], True
            out.append((line, cont))
        self.lines = out

    def wrap(self, aw, ah):
        self._wrap_lines(aw)
        self.width = aw
        self.height = len(self.lines) * self.ld + 2 * self.pad
        return aw, self.height

    def split(self, aw, ah):
        self._wrap_lines(aw)
        fit = int((ah - 2 * self.pad) // self.ld)
        if fit >= len(self.lines) or fit < 3:
            return [] if fit < 3 else [self]
        a, b = CodeBlock("", self.fs, self.ld, self.pad), CodeBlock("", self.fs, self.ld, self.pad)
        for part, chunk in ((a, self.lines[:fit]), (b, self.lines[fit:])):
            part.lines, part._w = chunk, aw
        return [a, b]

    def draw(self):
        c = self.canv
        c.saveState()
        c.setFillColor(CODE_BG)
        c.setStrokeColor(CODE_BORDER)
        c.setLineWidth(0.5)
        c.rect(0, 0, self.width, self.height, stroke=1, fill=1)
        y = self.height - self.pad - self.fs
        for text, cont in self.lines:
            if cont:
                c.setFillColor(LIGHT_GRAY)
                c.setFont(FONT, self.fs)
                c.drawString(self.pad - 0.5, y, "↳" if _HAS_HOOK else ">")
            c.setFillColor(INK)
            c.setFont(MONO, self.fs)
            c.drawString(self.pad + (6 if cont else 0), y, text)
            y -= self.ld
        c.restoreState()


class Heading(Paragraph):
    def __init__(self, text, style, toc_level=None, toc_text=None):
        super().__init__(rich(text), style)
        plain = toc_text or re.sub(r"<[^>]+>|\*\*|`", "", text)
        self._toc_level = toc_level
        self._toc_text = plain.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


# ----------------------------------------------------------------------------- diagrams
def _icon(g: Group, kind: str, cx: float, cy: float, s: float = 20, color=NAVY):
    """Small line icons drawn with primitives (no external assets)."""
    h = s / 2
    st = dict(strokeColor=color, strokeWidth=1.3, fillColor=None)
    if kind in ("mail", "delivery"):
        g.add(Rect(cx - h, cy - h * 0.7, s, s * 0.7, **st))
        g.add(PolyLine([cx - h, cy + h * 0.0, cx, cy - h * 0.35, cx + h, cy + h * 0.0], **st))
    elif kind in ("attacker", "person", "actor"):
        g.add(Rect(cx - h, cy - h * 0.55, s, s * 0.8, rx=2, ry=2, **st))
        g.add(Circle(cx, cy + h * 0.15, h * 0.28, **st))
        g.add(PolyLine([cx - h * 0.5, cy - h * 0.45, cx - h * 0.3, cy - h * 0.15,
                        cx + h * 0.3, cy - h * 0.15, cx + h * 0.5, cy - h * 0.45], **st))
        g.add(Line(cx - h * 0.4, cy - h * 0.8, cx + h * 0.4, cy - h * 0.8, **st))
    elif kind in ("server", "c2"):
        for i in range(3):
            yy = cy + h * 0.55 - i * h * 0.6
            g.add(Rect(cx - h * 0.8, yy - h * 0.25, s * 0.8, h * 0.5, rx=2, ry=2, **st))
            g.add(Circle(cx - h * 0.5, yy, 0.9, strokeColor=color, fillColor=color))
    elif kind in ("victim", "host", "monitor"):
        g.add(Rect(cx - h, cy - h * 0.3, s, s * 0.7, rx=2, ry=2, **st))
        g.add(Line(cx, cy - h * 0.3, cx, cy - h * 0.7, **st))
        g.add(Line(cx - h * 0.45, cy - h * 0.7, cx + h * 0.45, cy - h * 0.7, **st))
        for dx in (-1, 1):
            for dy in (-1, 1):
                g.add(Rect(cx + dx * 2.2 - 1.6, cy + h * 0.05 + dy * 2.2 - 1.6, 3.2, 3.2,
                           strokeColor=None, fillColor=color))
    elif kind in ("file", "doc", "document"):
        g.add(Polygon([cx - h * 0.65, cy - h, cx + h * 0.65, cy - h, cx + h * 0.65, cy + h * 0.55,
                       cx + h * 0.2, cy + h, cx - h * 0.65, cy + h], **st))
        for i in range(3):
            yy = cy + h * 0.25 - i * h * 0.4
            g.add(Line(cx - h * 0.35, yy, cx + h * 0.35, yy, strokeColor=color, strokeWidth=1))
    elif kind in ("db", "folder", "storage"):
        g.add(Ellipse(cx, cy + h * 0.6, h * 0.75, h * 0.25, **st))
        g.add(Line(cx - h * 0.75, cy + h * 0.6, cx - h * 0.75, cy - h * 0.6, **st))
        g.add(Line(cx + h * 0.75, cy + h * 0.6, cx + h * 0.75, cy - h * 0.6, **st))
        g.add(Ellipse(cx, cy - h * 0.6, h * 0.75, h * 0.25, **st))
        g.add(Ellipse(cx, cy, h * 0.75, h * 0.25, **st))
    elif kind in ("chip", "payload", "malware"):
        g.add(Rect(cx - h * 0.6, cy - h * 0.6, s * 0.6, s * 0.6, **st))
        g.add(Rect(cx - h * 0.25, cy - h * 0.25, s * 0.25, s * 0.25, **st))
        for i in (-1, 0, 1):
            for a, b, c2, d in ((cx + i * h * 0.3, cy + h * 0.6, cx + i * h * 0.3, cy + h * 0.9),
                                (cx + i * h * 0.3, cy - h * 0.6, cx + i * h * 0.3, cy - h * 0.9),
                                (cx + h * 0.6, cy + i * h * 0.3, cx + h * 0.9, cy + i * h * 0.3),
                                (cx - h * 0.6, cy + i * h * 0.3, cx - h * 0.9, cy + i * h * 0.3)):
                g.add(Line(a, b, c2, d, strokeColor=color, strokeWidth=1))
    elif kind in ("globe", "network"):
        g.add(Circle(cx, cy, h * 0.85, **st))
        g.add(Ellipse(cx, cy, h * 0.38, h * 0.85, **st))
        g.add(Line(cx - h * 0.85, cy, cx + h * 0.85, cy, **st))
    elif kind in ("search", "hunt"):
        g.add(Circle(cx - h * 0.15, cy + h * 0.15, h * 0.5, strokeColor=colors.HexColor("#3BA55C"),
                     strokeWidth=2, fillColor=None))
        g.add(Line(cx + h * 0.2, cy - h * 0.2, cx + h * 0.75, cy - h * 0.75,
                   strokeColor=colors.HexColor("#3BA55C"), strokeWidth=2.4))
    elif kind in ("refresh", "loop", "exec"):
        pts = []
        for a in range(30, 330, 15):
            r = math.radians(a)
            pts += [cx + h * 0.65 * math.cos(r), cy + h * 0.65 * math.sin(r)]
        g.add(PolyLine(pts, **st))
        g.add(Polygon([pts[-2] + 3, pts[-1] + 1, pts[-2] - 2, pts[-1] + 3, pts[-2], pts[-1] - 3],
                      strokeColor=color, fillColor=color))
    elif kind in ("export", "write", "carve"):
        g.add(PolyLine([cx + h * 0.1, cy + h * 0.7, cx - h * 0.7, cy + h * 0.7, cx - h * 0.7,
                        cy - h * 0.7, cx + h * 0.7, cy - h * 0.7, cx + h * 0.7, cy - h * 0.1], **st))
        g.add(Line(cx - h * 0.1, cy - h * 0.1, cx + h * 0.75, cy + h * 0.75, **st))
        g.add(PolyLine([cx + h * 0.25, cy + h * 0.75, cx + h * 0.75, cy + h * 0.75, cx + h * 0.75,
                        cy + h * 0.25], **st))
    elif kind in ("key", "crypto"):
        g.add(Circle(cx - h * 0.4, cy, h * 0.35, **st))
        g.add(Line(cx - h * 0.05, cy, cx + h * 0.8, cy, **st))
        g.add(Line(cx + h * 0.55, cy, cx + h * 0.55, cy - h * 0.35, **st))
        g.add(Line(cx + h * 0.8, cy, cx + h * 0.8, cy - h * 0.35, **st))
    elif kind in ("shield", "defense"):
        g.add(Polygon([cx, cy + h * 0.9, cx + h * 0.75, cy + h * 0.55, cx + h * 0.6, cy - h * 0.3,
                       cx, cy - h * 0.9, cx - h * 0.6, cy - h * 0.3, cx - h * 0.75, cy + h * 0.55], **st))
    else:  # generic box
        g.add(Rect(cx - h * 0.7, cy - h * 0.7, s * 0.7, s * 0.7, rx=2, ry=2, **st))


def _arrow_head(g, x1, y1, x2, y2, color, size=5):
    ang = math.atan2(y2 - y1, x2 - x1)
    a1, a2 = ang + math.radians(155), ang - math.radians(155)
    g.add(Polygon([x2, y2, x2 + size * math.cos(a1), y2 + size * math.sin(a1),
                   x2 + size * math.cos(a2), y2 + size * math.sin(a2)],
                  strokeColor=color, fillColor=color, strokeWidth=0.5))


def _wrap_text(g, text, x, y, width, font, size, color=INK, anchor="middle", leading=None):
    leading = leading or size * 1.3
    lines = []
    for para in str(text).split("\n"):
        lines += simpleSplit(para, font, size, width) or [""]
    for i, ln in enumerate(lines):
        g.add(String(x, y - i * leading, ln, fontName=font, fontSize=size, fillColor=color,
                     textAnchor=anchor))
    return len(lines) * leading


def flow_drawing(spec: dict, width: float) -> Drawing:
    """Vertical process flow (as in '[그림 2] 전체 실행 흐름') with an optional side panel."""
    nodes = spec["nodes"]
    side = spec.get("side")
    main_w = width * (0.62 if side else 0.78)
    x0 = 8 if side else (width - main_w) / 2
    fs = 7.6
    heights = []
    for n in nodes:
        lines = sum(len(simpleSplit(p, FONT, fs, main_w - 16) or [""]) for p in n["text"].split("\n"))
        heights.append(max(32, lines * fs * 1.35 + 14))
    gap = 18
    total = sum(heights) + gap * (len(nodes) - 1) + 8
    side_h = 0
    if side:
        side_h = 26 + len(side.get("items", [])) * 13.5 + 8
    H = max(total, side_h + 8)
    d = Drawing(width, H)
    g = Group()
    y = H - 4
    centers = []
    for n, h in zip(nodes, heights):
        fill, stroke = FLOW_COLORS.get(n.get("color", "blue"), FLOW_COLORS["blue"])
        g.add(Rect(x0, y - h, main_w, h, rx=4, ry=4, fillColor=colors.HexColor(fill),
                   strokeColor=colors.HexColor(stroke), strokeWidth=0.9))
        n_lines = sum(len(simpleSplit(p, FONT, fs, main_w - 16) or [""]) for p in n["text"].split("\n"))
        ty = y - h / 2 + (n_lines - 1) * fs * 1.35 / 2 - fs * 0.35
        _wrap_text(g, n["text"], x0 + main_w / 2, ty, main_w - 16, FONT, fs, leading=fs * 1.35)
        centers.append((x0 + main_w / 2, y, y - h))
        y -= h + gap
    for (cx, top, bot), (cx2, top2, _) in zip(centers, centers[1:]):
        g.add(Line(cx, bot, cx2, top2 + 4, strokeColor=NAVY, strokeWidth=1.1))
        _arrow_head(g, cx, bot, cx2, top2, NAVY)
    if side:
        sx, sw = x0 + main_w + 22, width - (x0 + main_w + 22) - 6
        sy = H - 4
        g.add(Rect(sx, sy - side_h, sw, side_h, rx=4, ry=4, fillColor=colors.HexColor("#FBFBFC"),
                   strokeColor=RED, strokeWidth=1))
        g.add(String(sx + sw / 2, sy - 16, side.get("title", ""), fontName=FONT_B, fontSize=8.2,
                     fillColor=RED, textAnchor="middle"))
        for i, item in enumerate(side.get("items", [])):
            g.add(String(sx + 9, sy - 34 - i * 13.5, simpleSplit(item, FONT, 7.2, sw - 14)[0] if item else "",
                         fontName=FONT, fontSize=7.2, fillColor=INK))
        src = side.get("from")
        if src is not None and 0 <= src < len(centers):
            cx, top, bot = centers[src]
            ax, ay = x0 + main_w, (top + bot) / 2
            g.add(Line(ax, ay, sx + 10, sy - side_h, strokeColor=RED, strokeWidth=1))
            _arrow_head(g, ax, ay, sx + 10, sy - side_h, RED)
    d.add(g)
    return d


def overview_drawing(spec: dict, width: float) -> Drawing:
    """'Malware Operations Flow' one-page overview: positioned node graph + numbered step cards.

    nodes: {id, icon, label, lines[], col(0-2), row(0-3), accent: red|navy}
    edges: {from, to, style: exec|c2|remote, label, route: straight|ortho}
    steps: {icon, text}
    """
    H = spec.get("height", 520)
    d = Drawing(width, H)
    g = Group()
    g.add(Rect(0, 0, width, H, fillColor=colors.white, strokeColor=GRID, strokeWidth=0.8))
    g.add(String(width / 2, H - 22, spec.get("title", ""), fontName=FONT_B, fontSize=13,
                 fillColor=INK, textAnchor="middle"))
    steps = spec.get("steps", [])
    panel_w = width * 0.26 if steps else 0
    left_w = width - panel_w - 18
    # legend
    ly = H - 42
    legend = [("exec", "실행 흐름 (Operation Flow)"), ("c2", "C2 통신 (C2 Communication)"),
              ("remote", "원격 연결 / 다운로드 (Remote)")]
    for i, (sty, label) in enumerate(legend):
        yy = ly - i * 12
        _edge(g, 12, yy, 46, yy, sty)
        g.add(String(52, yy - 2.5, label, fontName=FONT, fontSize=6.4, fillColor=GRAY))
    if spec.get("note"):
        g.add(String(12, ly - 38, spec["note"], fontName=FONT, fontSize=6.4, fillColor=RED))
    # grid
    cols, rows = spec.get("cols", 3), spec.get("rows", 4)
    top_area, bottom_area = H - 95, 34
    cell_w = left_w / cols
    cell_h = (top_area - bottom_area) / rows
    pos = {}
    for n in spec.get("nodes", []):
        cx = 6 + cell_w * (n.get("col", 0) + 0.5)
        cy = top_area - cell_h * (n.get("row", 0) + 0.25)
        pos[n["id"]] = (cx, cy)
    labels = []
    for e in spec.get("edges", []):
        if e["from"] not in pos or e["to"] not in pos:
            continue
        (x1, y1), (x2, y2) = pos[e["from"]], pos[e["to"]]
        if e.get("route") == "ortho":
            midy = (y1 + y2) / 2 + 14
            _edge(g, x1, y1 - 12, x1, midy, e.get("style", "exec"), head=False)
            _edge(g, x1, midy, x2, midy, e.get("style", "exec"), head=False)
            _edge(g, x2, midy, x2, y2 + 14, e.get("style", "exec"))
        else:
            ang = math.atan2(y2 - y1, x2 - x1)
            r = 16
            _edge(g, x1 + r * math.cos(ang), y1 + r * math.sin(ang),
                  x2 - r * math.cos(ang), y2 - r * math.sin(ang), e.get("style", "exec"),
                  both=e.get("style") == "c2")
        if e.get("label"):
            labels.append((e, (x1 + x2) / 2, (y1 + y2) / 2))
    for n in spec.get("nodes", []):
        cx, cy = pos[n["id"]]
        accent = RED if n.get("accent") == "red" else NAVY
        g.add(Rect(cx - 15, cy - 13, 30, 26, fillColor=colors.white, strokeColor=None))
        _icon(g, n.get("icon", "box"), cx, cy, 20, accent if n.get("accent") == "red" else NAVY)
        lab = n.get("label", "")
        lw = pdfmetrics.stringWidth(lab, FONT_B, 7.4) + 6
        g.add(Rect(cx - lw / 2, cy - 29, lw, 11, fillColor=colors.white, strokeColor=None))
        g.add(String(cx, cy - 26, lab, fontName=FONT_B, fontSize=7.4,
                     fillColor=accent, textAnchor="middle"))
        lines = n.get("lines", [])
        if lines:
            bw = min(cell_w - 10, 128)
            wrapped = []
            for ln in lines:
                wrapped += simpleSplit(ln, FONT, 6.1, bw - 8) or [""]
            bh = len(wrapped) * 8 + 6
            g.add(Rect(cx - bw / 2, cy - 33 - bh, bw, bh, fillColor=colors.HexColor("#E4E6EA"),
                       strokeColor=None))
            for i, ln in enumerate(wrapped):
                g.add(String(cx - bw / 2 + 4, cy - 41 - i * 8, ln, fontName=FONT, fontSize=6.1,
                             fillColor=INK))
    for e, mx, my in labels:  # edge labels on top of nodes, on a white chip
        mx += e.get("label_dx", 0)
        my += e.get("label_dy", 0)
        lines = simpleSplit(e["label"], FONT, 6, 70) or [""]
        lw = max(pdfmetrics.stringWidth(l, FONT, 6) for l in lines) + 4
        g.add(Rect(mx - lw / 2, my + 7 - len(lines) * 7.8, lw, len(lines) * 7.8,
                   fillColor=colors.white, strokeColor=None))
        _wrap_text(g, e["label"], mx, my + 1.5, 70, FONT, 6, color=GRAY)
    if spec.get("source"):
        g.add(String(left_w / 2, 10, spec["source"], fontName=FONT, fontSize=6, fillColor=NAVY,
                     textAnchor="middle"))
    # step cards
    if steps:
        px = width - panel_w - 8
        avail = H - 40 - 10
        ch = min(78, (avail - 6 * (len(steps) - 1)) / len(steps))
        for i, st in enumerate(steps):
            top = H - 40 - i * (ch + 6)
            g.add(Rect(px, top - ch, panel_w, ch, fillColor=colors.HexColor("#E9EAEC"),
                       strokeColor=None))
            g.add(Circle(px + 9, top - 9, 6.5, fillColor=INK, strokeColor=None))
            g.add(String(px + 9, top - 11.5, str(i + 1), fontName=FONT_B, fontSize=7.5,
                         fillColor=colors.white, textAnchor="middle"))
            _icon(g, st.get("icon", "box"), px + panel_w / 2, top - 17, 16)
            _wrap_text(g, st.get("text", ""), px + panel_w / 2, top - 36, panel_w - 12, FONT, 5.9,
                       leading=7.4)
    d.add(g)
    return d


def _edge(g, x1, y1, x2, y2, style, head=True, both=False):
    if style == "c2":
        col, w, dash = NAVY, 1.8, [1.5, 2.5]
    elif style == "remote":
        col, w, dash = GRAY, 0.9, [3, 2.5]
    else:
        col, w, dash = colors.HexColor("#808489"), 1.1, None
    ln = Line(x1, y1, x2, y2, strokeColor=col, strokeWidth=w)
    if dash:
        ln.strokeDashArray = dash
    g.add(ln)
    if head:
        _arrow_head(g, x1, y1, x2, y2, col, 5 if style != "c2" else 6)
    if both:
        _arrow_head(g, x2, y2, x1, y1, col, 6)


# ----------------------------------------------------------------------------- builder
class Builder:
    def __init__(self, spec: dict, spec_dir: Path):
        self.spec, self.dir = spec, spec_dir
        self.meta = spec.get("meta", {})
        self.template = spec.get("template", "report")
        self.theme = THEMES.get(self.template, THEMES["report"])
        self.st = make_styles()
        self.n_table = 0
        self.n_fig = 0
        self.h2_idx = 0

    # -- helpers
    def caption(self, kind: str, text: str):
        if kind == "표":
            self.n_table += 1
            n = self.n_table
        else:
            self.n_fig += 1
            n = self.n_fig
        return Paragraph(rich(f"[{kind} {n}] {text}"), self.st["caption"])

    def path(self, p: str) -> Path:
        q = Path(p).expanduser()
        return q if q.is_absolute() else (self.dir / q)

    # -- cover
    def cover(self):
        out = [Spacer(1, 400)]
        rows = self.meta.get("cover_table", [])
        if rows:
            header = self.meta.get("cover_table_header", ["항목", "내용"])
            out.append(self._table(header, rows, widths=[0.2, 0.8], indent=True, cover=True))
        notice = self.meta.get("cover_notice")
        if notice:
            out.append(Spacer(1, 18))
            out.append(self._indent(self.callout(notice)))
        outline = self.meta.get("report_outline")
        if outline is None and self.template == "report":
            outline = self._auto_outline()
        if outline:
            out.append(Spacer(1, 22))
            st = ParagraphStyle("oh", parent=self.st["h3"], fontSize=10.5)
            out.append(self._indent(Paragraph(rich(self.meta.get("outline_title", "보고서 구성")), st)))
            out.append(self._indent(Paragraph(rich(outline), ParagraphStyle(
                "ob", parent=self.st["body"], fontSize=8.4, leading=13))))
        out += [NextPageTemplate("body"), PageBreak()]
        return out

    def _auto_outline(self):
        parts, n, app = [], self.meta.get("number_start", 1), 0
        for ch in self.spec.get("chapters", []):
            if ch.get("appendix"):
                app += 1
                if app == 1:
                    parts.append("부록")
                continue
            if ch.get("number") is False:
                continue
            short = ch.get("short") or ch["title"].split(" — ")[0].split(" (")[0]
            parts.append(f"{n}장 {short}")
            n += 1
        return " · ".join(parts)

    def _indent(self, flow):
        """Cover page uses a full-bleed frame; pad content back to the body margins."""
        t = Table([[flow]], colWidths=[PAGE_W])
        t.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), M_LEFT),
                               ("RIGHTPADDING", (0, 0), (-1, -1), M_RIGHT),
                               ("TOPPADDING", (0, 0), (-1, -1), 0),
                               ("BOTTOMPADDING", (0, 0), (-1, -1), 0)]))
        return t

    # -- blocks
    def _table(self, header, rows, widths=None, mono_cols=(), font_size=None, indent=False,
               cover=False, align_top=True, zebra=True):
        st_cell = self.st["cell"]
        st_mono = self.st["cell_mono"]
        if font_size:
            st_cell = ParagraphStyle("c2", parent=st_cell, fontSize=font_size, leading=font_size * 1.37)
            st_mono = ParagraphStyle("m2", parent=st_mono, fontSize=font_size - 0.5,
                                     leading=font_size * 1.37)
        ncol = len(header) if header else max(len(r) for r in rows)
        data = []
        if header:
            data.append([Paragraph(rich(h), self.st["th"]) for h in header])
        for r in rows:
            r = list(r) + [""] * (ncol - len(r))
            data.append([Paragraph(rich(v), st_mono if i in mono_cols else st_cell)
                         for i, v in enumerate(r)])
        if not widths:
            widths = self._auto_widths(header, rows, ncol)
        total = sum(widths)
        cw = [FRAME_W * w / total for w in widths]
        t = Table(data, colWidths=cw, repeatRows=1 if header else 0, hAlign="LEFT" if not indent else "CENTER")
        style = [
            ("GRID", (0, 0), (-1, -1), 0.5, GRID),
            ("VALIGN", (0, 0), (-1, -1), "TOP" if align_top else "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 2.6), ("BOTTOMPADDING", (0, 0), (-1, -1), 3.2),
        ]
        if header:
            style.append(("BACKGROUND", (0, 0), (-1, 0), TH_BG))
        if zebra:
            start = 1 if header else 0
            for i in range(start, len(data)):
                if (i - start) % 2 == 1:
                    style.append(("BACKGROUND", (0, i), (-1, i), ZEBRA))
        t.setStyle(TableStyle(style))
        return self._indent(t) if indent else t

    @staticmethod
    def _auto_widths(header, rows, ncol):
        lens = [0.0] * ncol
        for r in ([header] if header else []) + list(rows)[:60]:
            for i, v in enumerate(list(r)[:ncol]):
                plain = re.sub(r"<[^>]+>|\*\*|`", "", str(v))
                lens[i] = max(lens[i], min(len(plain), 60) + 4)
        return [max(l, 7) for l in lens]

    def callout(self, b):
        kind = b.get("kind", "note")
        label, accent, bg = CALLOUTS.get(kind, CALLOUTS["note"])
        label = b.get("label", label)
        title = b.get("title", "")
        head = f'<font color="{accent.hexval().replace("0x", "#")}"><b>{rich(label)}</b></font>'
        if title:
            head += f" <b>{rich(title)}</b>"
        body = [Paragraph(head, self.st["callout"])]
        for ln in b.get("lines", []):
            body.append(Paragraph(rich(ln), self.st["callout"]))
        t = Table([[body]], colWidths=[FRAME_W - 4])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), bg),
            ("BOX", (0, 0), (-1, -1), 0.6, accent),
            ("LINEBEFORE", (0, 0), (0, -1), 3.2, accent),
            ("LEFTPADDING", (0, 0), (-1, -1), 9), ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ]))
        return t

    def image(self, b):
        p = self.path(b["path"])
        if not p.exists():
            return [self.callout({"kind": "warn", "label": "[그림 누락]", "title": str(p),
                                  "lines": [b.get("caption", "")]})]
        frac = b.get("width", 0.92)
        max_w = FRAME_W * frac
        max_h = FRAME_H - 60
        ir = ImageReader(str(p))
        iw, ih = ir.getSize()
        scale = min(max_w / iw, 1.0 if b.get("no_upscale") else max_w / iw)
        w, h = iw * scale, ih * scale
        out = []
        if h <= max_h or not b.get("split", True):
            if h > max_h:
                w, h = w * max_h / h, max_h
            out.append(KeepTogether([Image(str(p), width=w, height=h),
                                     self.caption("그림", b.get("caption", ""))]))
            return out
        # tall screenshot → slice into pages: '(1/3)'
        try:
            from PIL import Image as PILImage
        except ImportError:
            w, h = w * max_h / h, max_h
            return [KeepTogether([Image(str(p), width=w, height=h),
                                  self.caption("그림", b.get("caption", ""))])]
        im = PILImage.open(p)
        slice_px = int(min(max_h, b.get("slice_height", FRAME_H * 0.6)) / scale)
        n = math.ceil(ih / slice_px)
        cache = Path(os.environ.get("DFIR_REPORT_CACHE", self.dir / ".report_cache"))
        cache.mkdir(parents=True, exist_ok=True)
        cap = b.get("caption", "")
        for i in range(n):
            part = im.crop((0, i * slice_px, iw, min(ih, (i + 1) * slice_px)))
            pp = cache / f"{p.stem}_part{i + 1}.png"
            part.save(pp)
            ph = part.size[1] * scale
            out.append(KeepTogether([Image(str(pp), width=w, height=ph),
                                     self.caption("그림", f"{cap} ({i + 1}/{n})")]))
        return out

    def block(self, b) -> list:
        t = b.get("type", "p")
        st = self.st
        if t == "p":
            return [Paragraph(rich(b["text"]), st["body"])]
        if t == "h2":
            letter = HANGUL_LETTERS[self.h2_idx % len(HANGUL_LETTERS)]
            self.h2_idx += 1
            text = b["text"] if b.get("number") is False else f"{letter}. {b['text']}"
            return [CondPageBreak(60), Heading(text, st["h2"], toc_level=1)]
        if t == "h3":
            return [CondPageBreak(40), Heading(b["text"], st["h3"], toc_level=1 if b.get("toc") else None)]
        if t == "table":
            items = [self._table(b.get("header"), b.get("rows", []), b.get("widths"),
                                 tuple(b.get("mono_cols", [])), b.get("font_size"),
                                 zebra=b.get("zebra", True))]
            if b.get("caption"):
                items.append(self.caption("표", b["caption"]))
            return items
        if t == "code":
            items = [Spacer(1, 2), CodeBlock(b["text"], b.get("font_size", 7.3),
                                             b.get("font_size", 7.3) * 1.32)]
            if b.get("caption"):
                items.append(self.caption("그림" if b.get("as_figure") else "표", b["caption"]))
            else:
                items.append(Spacer(1, 5))
            return items
        if t == "bullets":
            return [Paragraph(rich(x), st["bullet"], bulletText="•") for x in b["items"]]
        if t == "steps":
            return [Paragraph(rich(x), st["step"], bulletText=f"{i})")
                    for i, x in enumerate(b["items"], start=b.get("start", 1))]
        if t == "callout":
            return [Spacer(1, 3), self.callout(b), Spacer(1, 7)]
        if t == "image":
            return self.image(b)
        if t == "flow":
            d = flow_drawing(b, FRAME_W)
            return [Spacer(1, 4), KeepTogether([d, self.caption("그림", b.get("caption", ""))])]
        if t == "overview":
            d = overview_drawing(b, FRAME_W)
            return [Spacer(1, 2), KeepTogether([d, self.caption("그림", b.get("caption", ""))])]
        if t == "spacer":
            return [Spacer(1, b.get("height", 10))]
        if t == "pagebreak":
            return [PageBreak()]
        if t == "small":
            return [Paragraph(rich(b["text"]), st["small"])]
        raise ValueError(f"unknown block type: {t}")

    # -- document
    def story(self):
        out = self.cover()
        out.append(Paragraph(self.meta.get("toc_title", "목 차"), self.st["toc_title"]))
        out.append(toc_flowable(self.st))
        n = self.meta.get("number_start", 1)
        app = 0
        for ch in self.spec.get("chapters", []):
            out.append(PageBreak())
            self.h2_idx = 0
            if ch.get("appendix"):
                label = f"부록 {chr(ord('A') + app)}. {ch['title']}"
                app += 1
            elif ch.get("number") is False:
                label = ch["title"]
            else:
                label = f"{n}. {ch['title']}"
                n += 1
            out.append(Heading(label, self.st["h1"], toc_level=0))
            for b in ch.get("blocks", []):
                out += self.block(b)
        # appendix chapters: merge page breaks so A and B can share a page
        return self._merge_appendix_breaks(out)

    def _merge_appendix_breaks(self, story):
        merged, i = [], 0
        while i < len(story):
            f = story[i]
            if isinstance(f, PageBreak) and i + 1 < len(story):
                nxt = story[i + 1]
                if isinstance(nxt, Heading) and nxt._toc_text.startswith("부록 ") \
                        and not nxt._toc_text.startswith("부록 A"):  # noqa
                    merged.append(CondPageBreak(160))
                    i += 1
                    continue
            merged.append(f)
            i += 1
        return merged

    def build(self, out_path: str):
        doc = ReportDoc(out_path, self.meta, self.theme)
        doc.multiBuild(self.story())
        return out_path


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("spec", help="report spec JSON")
    ap.add_argument("-o", "--out", help="output PDF (default: spec name .pdf)")
    ap.add_argument("--fonts", help="directory with malgun.ttf / NanumGothic etc.")
    ap.add_argument("--allow-todo", action="store_true",
                    help="render even if [TODO] markers from bundle_to_spec.py remain (drafts only)")
    a = ap.parse_args(argv)
    used = register_fonts(a.fonts)
    cm = _covered(FONT)
    globals()["_HAS_HOOK"] = cm is None or ord("↳") in cm
    spec_path = Path(a.spec).resolve()
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    n_todo = json.dumps(spec, ensure_ascii=False).count("[TODO]")
    if n_todo and not a.allow_todo:
        sys.exit(f"refusing to render: {n_todo} [TODO] marker(s) left in {spec_path.name} "
                 "(fill them in, or pass --allow-todo for a draft)")
    spec = glyph_safe(spec, _covered(FONT))
    out = a.out or str(spec_path.with_suffix(".pdf"))
    Builder(spec, spec_path.parent).build(out)
    print(json.dumps({"pdf": out, "fonts": used}, ensure_ascii=False))


if __name__ == "__main__":
    sys.exit(main())
