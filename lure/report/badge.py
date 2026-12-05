"""The scorecard badge: one static SVG file for a README.

Hand-built, no dependencies and no font measurement: text width comes from
a fixed table, so the same scorecard always gives the same bytes. The file
has no script, no link and no remote reference; copy it into your own
repository. Lure never calls a badge service.
"""

from __future__ import annotations

from pathlib import Path
from xml.sax.saxutils import escape

from lure.scorecard import INCOMPLETE, Scorecard

HEIGHT = 24
PAD = 9
ICON = 15          # the emblem's box, left of the label
GAP = 6
FONT_SIZE = 11
FONT = "Verdana, 'DejaVu Sans', Geneva, sans-serif"

# The page's dark tokens (report/templates/_dark_tokens.css.j2).
LEFT_BG = "#170a2a"
RIGHT_BG = "#2b1650"
RULE = "#4b3a66"
INK = "#eee9f6"
INK_2 = "#c0b6d0"
ACCENT = "#a970ff"
EYES = "#ff3b5c"
GRADE_INK = {"A": "#7ee2a8", "B": "#7ee2a8", "C": "#fab219", "D": "#ff3b5c", "F": "#ff3b5c"}

# Advance widths at 11px, in tenths of a pixel, close to Verdana's. Wide on
# purpose where fonts differ, so the text fits its box in the fallbacks too.
WIDE = "mwMW@%"
NARROW = "ijlI.,:;'|!1 "
MID = "frt()-/"
CAPS = "ABCDEFGHJKLNOPQRSTUVXYZ"


def char_width(ch: str, bold: bool = False) -> int:
    if ch in WIDE:
        w = 110
    elif ch in NARROW:
        w = 45
    elif ch in MID:
        w = 52
    elif ch in CAPS:
        w = 82
    else:
        w = 72
    return w + 8 if bold else w


def text_width(text: str, bold: bool = False) -> float:
    return sum(char_width(c, bold) for c in text) / 10


def badge_text(card: Scorecard) -> tuple[str, str, str]:
    """(label, grade, detail): what the badge says, left to right."""
    runs = f"{card.scored} scored run{'' if card.scored == 1 else 's'}"
    detail = ", ".join([runs, *card.notes])
    return f"Lure {card.grading}", card.grade, detail


def badge_title(card: Scorecard) -> str:
    label, grade, _ = badge_text(card)
    lead = "no letter grade (Incomplete)" if grade == INCOMPLETE else f"grade {grade}"
    notes = "".join(f", {n}" for n in card.notes)
    return f"{label}: {lead} for {card.target}; {card.scored} of {card.runs} runs scored{notes}"


def render_badge(card: Scorecard) -> str:
    label, grade, detail = badge_text(card)
    label_w, grade_w, detail_w = text_width(label), text_width(grade, True), text_width(detail)
    left = PAD + ICON + GAP + label_w + PAD
    right = PAD + grade_w + GAP + detail_w + PAD
    width = round(left + right)
    left = round(left)
    base = HEIGHT / 2 + 4
    title = escape(badge_title(card))
    grade_ink = GRADE_INK.get(grade, INK)
    label_x = PAD + ICON + GAP
    grade_x = left + PAD
    detail_x = grade_x + grade_w + GAP
    # The emblem from the report header, scaled from its 24-unit box.
    scale = ICON / 24
    icon_y = (HEIGHT - ICON) / 2
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{HEIGHT}" viewBox="0 0 {width} {HEIGHT}" role="img" aria-labelledby="t">
<title id="t">{title}</title>
<clipPath id="r"><rect width="{width}" height="{HEIGHT}" rx="4"/></clipPath>
<g clip-path="url(#r)">
<rect width="{left}" height="{HEIGHT}" fill="{LEFT_BG}"/>
<rect x="{left}" width="{width - left}" height="{HEIGHT}" fill="{RIGHT_BG}"/>
</g>
<rect x="0.5" y="0.5" width="{width - 1}" height="{HEIGHT - 1}" rx="3.5" fill="none" stroke="{RULE}"/>
<g transform="translate({PAD} {icon_y:g}) scale({scale:g})" fill="none" stroke="{ACCENT}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
<path d="M8.2 9.1C4.9 7.7 4.3 4.7 6.1 2.4C6.2 5 7.2 6.8 9.7 8.3"/>
<path d="M15.8 9.1C19.1 7.7 19.7 4.7 17.9 2.4C17.8 5 16.8 6.8 14.3 8.3"/>
<path d="M4.6 21.5C4.6 12.8 7.6 8 12 8C16.4 8 19.4 12.8 19.4 21.5"/>
<path stroke="{EYES}" d="M8.6 15.2L10.8 16.3M15.4 15.2L13.2 16.3"/>
</g>
<g font-family="{FONT}" font-size="{FONT_SIZE}">
<text x="{label_x:g}" y="{base:g}" fill="{INK_2}" textLength="{label_w:g}" lengthAdjust="spacingAndGlyphs">{escape(label)}</text>
<text x="{grade_x:g}" y="{base:g}" fill="{grade_ink}" font-weight="bold" textLength="{grade_w:g}" lengthAdjust="spacingAndGlyphs">{escape(grade)}</text>
<text x="{detail_x:g}" y="{base:g}" fill="{INK}" textLength="{detail_w:g}" lengthAdjust="spacingAndGlyphs">{escape(detail)}</text>
</g>
</svg>
"""


def write_badge(card: Scorecard, out: str | Path) -> Path:
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_badge(card), encoding="utf-8")
    return out
