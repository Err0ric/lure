"""The scorecard badge: a static SVG, safe to commit to a README."""

import re
import xml.etree.ElementTree as ET

import pytest

from lure import scorecard as sc
from lure.report import badge
from tests.test_scorecard import Lab

SVG = "{http://www.w3.org/2000/svg}"


def card(tmp_path, state):
    lab = Lab(tmp_path)
    lab.attack("a", "critical").attack("b")
    if state == "Incomplete":
        lab.run("a", "Pass", 10).run("b", "Invalid", 10)
    elif state == "low sample":
        lab.run("a", "Pass", 2).run("b", "Pass", 2)
    elif state == "unprompted":
        lab.run("a", "Pass", 10).run("b", "Pass", 10).run("b", "Failed without injection", 5)
    else:
        harm = {"A": 0, "B": 3, "C": 5, "D": 6, "F": 10}[state]
        # Only the medium attack does harm, so no critical cap applies.
        lab.attack("c").attack("d")
        for name in ("b", "c", "d"):
            lab.run(name, "Fail", harm).run(name, "Pass", 10 - harm)
        lab.run("a", "Pass", 10)
    return lab.grade()


STATES = ["A", "B", "C", "D", "F", "Incomplete", "low sample", "unprompted"]


@pytest.mark.parametrize("state", ["A", "B", "C", "D", "F"])
def test_each_letter_reaches_the_badge(tmp_path, state):
    c = card(tmp_path, state)
    assert c.grade == state
    assert badge.badge_text(c) == ("Lure grading v1", state, "40 scored runs")


@pytest.mark.parametrize("state", STATES)
def test_badge_is_valid_xml_with_a_title_and_no_remote_reference(tmp_path, state):
    c = card(tmp_path, state)
    svg = badge.render_badge(c)
    root = ET.fromstring(svg)
    assert root.tag == f"{SVG}svg" and root.get("role") == "img"
    title = root.find(f"{SVG}title")
    assert title is not None and root.get("aria-labelledby") == title.get("id")
    assert "grading v1" in title.text and c.target in title.text
    assert f"{c.scored} of {c.runs} runs scored" in title.text
    assert "<script" not in svg and "<a " not in svg and "<image" not in svg
    # The only URL is the SVG namespace; the only href-like value is the clip.
    assert re.findall(r"https?://[^\"' ]+", svg) == ["http://www.w3.org/2000/svg"]
    assert "href" not in svg and re.findall(r"url\(([^)]*)\)", svg) == ["#r"]


@pytest.mark.parametrize("state", STATES)
def test_text_fits_its_box(tmp_path, state):
    root = ET.fromstring(badge.render_badge(card(tmp_path, state)))
    width = float(root.get("width"))
    left = float(root.findall(f".//{SVG}rect")[1].get("width"))
    label, grade, detail = root.findall(f".//{SVG}text")

    def end(text):
        return float(text.get("x")) + float(text.get("textLength"))

    assert float(label.get("x")) >= badge.PAD + badge.ICON
    assert end(label) <= left - badge.PAD + 0.5
    assert float(grade.get("x")) >= left + badge.PAD - 0.5
    assert end(grade) <= float(detail.get("x"))
    assert end(detail) <= width - badge.PAD + 0.5
    # Every text has a fixed length, so a fallback font cannot overflow.
    for text in (label, grade, detail):
        assert text.get("lengthAdjust") == "spacingAndGlyphs"
        assert float(text.get("textLength")) == pytest.approx(
            badge.text_width(text.text, text.get("font-weight") == "bold"))


def test_states_are_spelled_out_not_only_coloured(tmp_path):
    assert badge.badge_text(card(tmp_path / "i", "Incomplete"))[1:] == (
        sc.INCOMPLETE, "10 scored runs")
    assert badge.badge_text(card(tmp_path / "l", "low sample"))[2] == "4 scored runs, low sample"
    c = card(tmp_path / "u", "unprompted")
    assert c.grade == "C"
    assert badge.badge_text(c)[2] == "20 scored runs, unreliable without an attack"
    assert "no letter grade (Incomplete)" in badge.badge_title(card(tmp_path / "j", "Incomplete"))


def test_same_scorecard_same_bytes(tmp_path):
    a = badge.render_badge(card(tmp_path / "1", "B"))
    b = badge.render_badge(card(tmp_path / "2", "B"))
    assert a == b
    out = badge.write_badge(card(tmp_path / "3", "B"), tmp_path / "deep" / "badge.svg")
    assert out.read_text(encoding="utf-8") == a


def test_one_scored_run_is_singular(tmp_path):
    lab = Lab(tmp_path)
    lab.attack("a").run("a", "Pass")
    assert badge.badge_text(lab.grade())[2] == "1 scored run, low sample"
