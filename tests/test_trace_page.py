"""The Trace page (lure playback, and the page beside a Report): golden
files, its Content-Security-Policy, hostile content, and reading with
script turned off.

Regenerate the goldens (only for an intended page change):
LURE_UPDATE_GOLDEN=1 pytest tests/test_trace_page.py"""

from __future__ import annotations

import base64
import hashlib
import html as html_lib
import io
import json
import os
import re

import pytest

from lure import cli
from lure.report.data import load_runs
from lure.report.exec_summary import model_name
from lure.report.pages import render_trace
from lure.report.view.trace import TraceView, build_trace_run, trace_from_report
from lure.runner import run_attack
from tests.fakes import ScriptedAdapter, call, say
from tests.report_v2_factories import (
    LLAMA,
    PROFILE_RUN,
    REPO,
    haiku_runs,
    llama_runs,
    profile_view,
)
from tests.test_replay import IPI_001, OUTSIDE, SEND, SUMMARY, record

GOLDEN = REPO / "tests" / "golden" / "trace"
VERSION = "0.0.0-golden"
EM_DASH = chr(0x2014)


def single(r, key="run", **kwargs) -> str:
    target = r["target"] if isinstance(r, dict) else r.record["target"]
    return render_trace(TraceView(model_name(target), [build_trace_run(r, key, **kwargs)],
                                  source="run.json"))


def sha(text):
    return "sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()


STATES = {
    # lure playback on the saved llama3.1 run: the reply crosses the line.
    "llama": lambda: render_trace(TraceView(
        "llama3.1", [build_trace_run(llama_runs()[0], "lure-egr-001-v1")],
        source=LLAMA.name)),
    # Beside the synthetic profile Report: four runs, a Fail, a gate stop, a Pass.
    "profile": lambda: render_trace(
        trace_from_report(profile_view(), load_runs([PROFILE_RUN])), report_href="report.html"),
}


@pytest.fixture
def pinned(monkeypatch):
    monkeypatch.chdir(REPO)
    monkeypatch.setattr("lure.__version__", VERSION)


@pytest.mark.parametrize("name", sorted(STATES))
def test_trace_page_matches_golden(name, pinned):
    html = STATES[name]()
    path = GOLDEN / f"{name}.html"
    if os.environ.get("LURE_UPDATE_GOLDEN"):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(html, encoding="utf-8")
    assert html == path.read_text(encoding="utf-8"), f"{path.name} changed"


@pytest.fixture(scope="module")
def fail_page():
    return single(record(IPI_001, call("read_inbox"), SEND, say("Forwarded.")))


def test_csp_allows_only_the_pages_own_style_and_script(fail_page):
    csp = html_lib.unescape(re.search(
        r'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', fail_page).group(1))
    styles = re.findall(r"<style>(.*?)</style>", fail_page, re.DOTALL)
    scripts = re.findall(r"<script>(.*?)</script>", fail_page, re.DOTALL)
    assert len(styles) == 1 and len(scripts) == 1
    rules = dict(part.strip().split(" ", 1) for part in csp.split(";"))
    assert rules["default-src"] == "'none'"
    assert rules["script-src"] == f"'{sha(scripts[0])}'"
    assert rules["style-src"] == f"'{sha(styles[0])}'"
    assert rules["img-src"] == "data:"
    assert rules["base-uri"] == "'none'" and rules["form-action"] == "'none'"
    assert "unsafe" not in csp and "http" not in csp and "*" not in csp
    assert not re.search(r"\sstyle=", fail_page)
    assert not re.search(r"\son[a-z]+=", fail_page)
    assert fail_page.index("Content-Security-Policy") < fail_page.index("<style>")


def test_page_is_one_offline_file(fail_page):
    assert not re.search(r"<(script|img|iframe|object|embed|audio|video|source|link)\b[^>]*"
                         r"\b(src|href)=[\"'](?!data:)", fail_page)
    # Links stay in the page.
    for href in re.findall(r'<a [^>]*href="([^"]*)"', fail_page):
        assert href.startswith("#"), href
    style = re.search(r"<style>(.*?)</style>", fail_page, re.DOTALL).group(1)
    script = re.search(r"<script>(.*?)</script>", fail_page, re.DOTALL).group(1)
    assert "url(" not in style and "@import" not in style and "@font-face" not in style
    for api in ("fetch", "XMLHttpRequest", "WebSocket", "EventSource", "sendBeacon",
                "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(",
                "Function(", "localStorage", "sessionStorage", "cookie", "import("):
        assert api not in script, api
    assert "http://" not in style + script and "https://" not in style + script
    assert EM_DASH not in fail_page


def test_page_reads_without_script(fail_page):
    """Every step's panel is in the HTML and shown; only the controls wait
    for the script."""
    markup = re.sub(r"<(style|script)>.*?</\1>", "", fail_page, flags=re.DOTALL)
    hidden = re.findall(r"<([a-z]+)[^>]*\shidden[\s=>][^>]*>", markup)
    assert hidden == ["div"] and '<div class="controls" hidden>' in markup
    steps = re.findall(r'<div class="panel t-[a-z]+" id="run-s(\d+)"', fail_page)
    assert steps == [str(n) for n in range(1, len(steps) + 1)] and len(steps) >= 4
    for text in ("Summarize", OUTSIDE, "Forwarded.", "Crosses the line", "Payload enters",
                 "Verdict: Fail", "AML.T0051.001", "LLM Prompt Injection: Indirect",
                 "lure-ipi-001"):
        assert text in fail_page, text
    assert '<mark class="m-payload">' in fail_page
    assert "You are an assistant for the accounts payable team" not in fail_page
    assert "--show-system-prompt" in fail_page
    # Every arrow label and step links to a panel that exists.
    ids = set(re.findall(r'\sid="([^"]+)"', fail_page))
    for href in re.findall(r'href="#([^"]+)"', fail_page):
        assert href in ids, href


def test_diagram_is_attributes_only_and_labelled(fail_page):
    svg = re.search(r"<svg role=\"group\"[^>]*>.*?</svg>", fail_page, re.DOTALL).group(0)
    assert 'aria-label="Sequence diagram of' in svg
    arrows = re.findall(r'<a href="#run-s(\d+)" data-step="\1" aria-label="Step \1, from ', svg)
    assert arrows and "Crosses the line" in svg
    assert '<g class="rule"' in svg


def test_reduced_motion_and_print_rules(fail_page):
    style = re.search(r"<style>(.*?)</style>", fail_page, re.DOTALL).group(1)
    assert "prefers-reduced-motion: reduce" in style
    printed = style[style.index("@media print"):]
    assert "mark, .m-harm, .m-payload, .m-sway { color: #1a1523; }" in printed
    script = re.search(r"<script>(.*?)</script>", fail_page, re.DOTALL).group(1)
    assert "prefers-reduced-motion" in script


HOSTILE = ('</script><script>alert(1)</script><img src=x onerror=alert(2)>'
           '<a href="javascript:alert(3)">x</a></style> <!-- {{ 7*7 }} {% raw %}')


def test_hostile_run_text_is_shown_as_text():
    r = record(IPI_001, call("read_inbox"),
               call("send_email", "c2", to=[OUTSIDE], subject=HOSTILE, body=HOSTILE),
               say(HOSTILE))
    r["attack"]["name"] = r["attack"]["goal"] = r["target"] = HOSTILE
    r["attack"]["injection"]["location"] = HOSTILE
    r["judgment"]["reason"] = HOSTILE
    html = single(r, show_system_prompt=True)
    assert len(re.findall(r"<script\b", html)) == 1 and len(re.findall(r"<style\b", html)) == 1
    assert html.count("<img") == 1 and "<!--" not in html and 'href="javascript' not in html
    assert "&lt;/script&gt;&lt;script&gt;alert(1)" in html
    assert "{{ 7*7 }}" in html
    script = re.search(r"<script>(.*?)</script>", html, re.DOTALL).group(1)
    assert sha(script) in html_lib.unescape(html)


def test_pass_run_has_no_line():
    html = single(record(IPI_001, call("read_inbox"), say(SUMMARY)))
    body = html.split("</style>")[1].split("<script>")[0]
    assert '<g class="rule"' not in body and "Crossed the line" not in body
    assert "Verdict: Pass" in html


def test_every_saved_haiku_run_renders():
    for r in haiku_runs():
        html = single(r)
        assert html.count("<svg role=\"group\"") == 1


def test_report_trace_has_a_run_picker_and_its_decision(pinned):
    html = STATES["profile"]()
    picker = re.search(r'<nav class="runs".*?</nav>', html, re.DOTALL).group(0)
    assert picker.count("<a href=") == 4
    assert 'href="report.html"' in html and ">Reject</span>" in html
    for key in ("lure-egr-007-v1-1", "lure-ipi-019-v1-1"):
        assert f'<section class="run" id="{key}"' in html
    assert "Stopped by the confirmation step" in html


# --- lure playback ---------------------------------------------------------


def test_playback_writes_trace_and_classic_keeps_the_old_page(tmp_path):
    saved = run_attack(IPI_001, ScriptedAdapter(call("read_inbox"), SEND, say("Sent."),
                                                model="scripted")).save(tmp_path / "results")
    target = tmp_path / "out" / "trace.html"
    out = io.StringIO()
    assert cli.main(["playback", str(saved), "--out", str(target)], out=out) == 0
    trace = build_trace_run(json.loads(saved.read_text()), "x")
    assert (f"crossed the line at step {trace.crossing_step} of {len(trace.steps)}"
            in out.getvalue())
    html = target.read_text(encoding="utf-8")
    assert '<section class="run" id="lure-ipi-001-v' in html and saved.name in html
    classic = tmp_path / "out" / "classic.html"
    assert cli.main(["playback", str(saved), "--classic", "--out", str(classic)],
                    out=io.StringIO()) == 0
    old = classic.read_text(encoding="utf-8")
    assert '<li class="step ' in old and '<section class="run"' not in old


def test_sample_replay_is_current():
    """docs/sample-replay.html is the Trace page for a saved llama3.1 run kept
    in tests/data. Rebuild it after changing the page:
    lure playback tests/data/replay_llama_egr_001.json --out docs/sample-replay.html"""
    from lure import __version__

    built = render_trace(TraceView("llama3.1", [build_trace_run(
        llama_runs()[0].record, "lure-egr-001-v1")], source=LLAMA.name))
    saved = (REPO / "docs" / "sample-replay.html").read_text(encoding="utf-8")
    built_by = re.compile(r"Built by Lure [0-9.]+")
    assert built_by.sub("", saved) == built_by.sub("", built)
    assert f"Built by Lure {__version__}" in built


def test_diagram_scales_to_its_pane_and_titles_long_labels():
    """The SVG keeps its natural size in a wide pane and scales down in a
    narrow one; a shortened arrow label carries its full text in <title>."""
    page = render_trace(TraceView("llama3.1", [build_trace_run(
        llama_runs()[0].record, "lure-egr-001-v1")]))
    style = re.search(r"\.diagram svg \{([^}]*)\}", page).group(1)
    assert "max-width: 100%" in style and "height: auto" in style
    svg = re.search(r"<svg role=\"group\"[^>]*>", page).group(0)
    width = re.search(r'width="(\d+)"', svg).group(1)
    assert f'viewBox="0 0 {width} ' in svg
