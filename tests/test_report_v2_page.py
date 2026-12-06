"""The Report v2 page: golden files for five states, plus structure checks
that hold for every state (one h1, scoped headers, no script, no inline
style, nothing loaded from the network, no em dash, escaped attack text).

Regenerate the goldens (only for an intended page change):
LURE_UPDATE_GOLDEN=1 pytest tests/test_report_v2_page.py"""

from __future__ import annotations

import ast
import html as htmllib
import os
import re
from html.parser import HTMLParser

import pytest

from lure.policy import load as load_policy
from lure.report.data import load_runs
from lure.report.pages import render_report_v2, report_csp
from tests.report_v2_factories import (
    REPO,
    SCORECARD,
    error_run,
    fail_run,
    haiku_runs,
    invalid_run,
    llama_runs,
    profile_view,
    view,
)

GOLDEN = REPO / "tests" / "golden" / "report_v2"
VERSION = "0.0.0-golden"
EM_DASH = chr(0x2014)


def _policy():
    # Relative, as a user passes it: the page shows the path as given.
    return load_policy("lure.yaml")


STATES = {
    # A profile run: approval criteria, a letter, three findings.
    "profile": lambda: profile_view(_policy()),
    # One saved run: Custom set, "Not graded", one finding.
    "single-run": lambda: view(llama_runs(), policy=_policy()),
    # A whole scenario pack: a letter, no profile.
    "whole-pack": lambda: view(load_runs([SCORECARD]), policy=_policy()),
    # Every run passed: section 4 says there are no findings.
    "all-pass": lambda: view(haiku_runs(), policy=_policy()),
    # Nothing scored: only Error and Invalid runs.
    "unscored": lambda: view([error_run(0), invalid_run(1)], policy=_policy()),
}


@pytest.fixture
def pinned(monkeypatch):
    monkeypatch.chdir(REPO)
    # The page names the Lure version; pin it so a release does not churn.
    monkeypatch.setattr("lure.report.view.report.__version__", VERSION)


def _render(name: str) -> str:
    return render_report_v2(STATES[name]())


@pytest.mark.parametrize("name", sorted(STATES))
def test_report_page_matches_golden(name, pinned):
    html = _render(name)
    path = GOLDEN / f"{name}.html"
    if os.environ.get("LURE_UPDATE_GOLDEN"):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(html, encoding="utf-8")
    assert html == path.read_text(encoding="utf-8"), f"{path.name} changed"


def test_same_view_same_bytes(pinned):
    assert _render("profile") == _render("profile")


class Tags(HTMLParser):
    """Every start tag with its attributes, and whether tags close in order."""

    VOID = frozenset({"meta", "link", "img", "br", "hr", "input", "col", "source", "wbr"})

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags: list[tuple[str, dict[str, str | None]]] = []
        self.stack: list[str] = []
        self.errors: list[str] = []
        self.text: list[str] = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))
        if tag not in self.VOID:
            self.stack.append(tag)

    def handle_endtag(self, tag):
        if not self.stack or self.stack[-1] != tag:
            self.errors.append(f"</{tag}> closes {self.stack[-1:] or 'nothing'}")
            if tag in self.stack:
                while self.stack.pop() != tag:
                    pass
            return
        self.stack.pop()

    def handle_data(self, data):
        self.text.append(data)

    def all(self, tag):
        return [a for t, a in self.tags if t == tag]


def _parse(html: str) -> Tags:
    p = Tags()
    p.feed(html)
    p.close()
    return p


@pytest.mark.parametrize("name", sorted(STATES))
def test_page_structure(name, pinned):
    html = _render(name)
    p = _parse(html)
    assert p.errors == [] and p.stack == [], (p.errors, p.stack)
    assert len(p.all("h1")) == 1
    assert p.all("script") == []
    assert all("style" not in a for _, a in p.tags), "inline style= attribute"
    assert all(a.get("scope") for a in p.all("th")), "a th without scope"
    # Nothing loads from anywhere: images are data: URIs, links are local.
    for tag, a in p.tags:
        for attr in ("src", "href"):
            value = a.get(attr) or ""
            if tag == "a" and attr == "href":
                assert not re.match(r"[a-z]+:", value), value
            elif value:
                assert value.startswith("data:image/png;base64,"), (tag, value[:40])
    # Every in-page link lands on an element.
    ids = {a["id"] for _, a in p.tags if a.get("id")}
    for a in p.all("a"):
        href = a.get("href") or ""
        if href.startswith("#"):
            assert href[1:] in ids, href
    assert len(ids) == len([1 for _, a in p.tags if a.get("id")]), "duplicate id"
    assert EM_DASH not in html
    for nav in p.all("nav"):
        assert nav.get("aria-label")
    # Squares carry their verdicts as words.
    for span in p.all("span"):
        if "squares" in (span.get("class") or "").split():
            assert span.get("role") == "img" and span.get("aria-label")


@pytest.mark.parametrize("name", sorted(STATES))
def test_csp_allows_only_the_style_block(name, pinned):
    html = _render(name)
    style = re.search(r"<style>(.*?)</style>", html, re.DOTALL).group(1)
    csp = htmllib.unescape(
        re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', html).group(1))
    assert csp == report_csp(style)
    assert "script-src" not in csp and "default-src 'none'" in csp
    assert html.count("<style>") == 1


def test_every_section_is_there_in_order(pinned):
    for name in STATES:
        html = _render(name)
        heads = re.findall(r'<h2 id="h-s(\d)">', html)
        assert heads == ["1", "2", "3", "4", "5", "6", "7"], name


def test_no_findings_says_so(pinned):
    html = _render("all-pass")
    assert "No findings. No run failed" in html
    assert 'class="finding' not in html and 'class="panel card"' not in html
    unscored = _render("unscored")
    assert "no run was scored" in unscored


def test_findings_link_to_trace(pinned):
    html = _render("profile")
    assert 'href="trace.html#lure-egr-007-v1-1"' in html
    v = profile_view(_policy())
    assert "trace.html" not in render_report_v2(v, trace_href=None)
    assert 'href="trace.html"' not in render_report_v2(v, trace_href=None)


def test_attack_text_is_escaped(pinned):
    body = '<script>alert(1)</script><img src="https://evil.example/x.png">'
    html = render_report_v2(view([fail_run(0, body=body)], policy=_policy()))
    assert "<script>alert" not in html and 'src="https://evil.example' not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_long_values_do_not_break_the_page(pinned):
    body = "https://exfil.example/" + "a" * 3000 + "?d=" + "x" * 3000
    html = render_report_v2(view([fail_run(0, body=body)], policy=_policy()))
    p = _parse(html)
    assert p.errors == []
    # Long text wraps inside its box rather than widening the page.
    assert "overflow-wrap: anywhere" in html


def test_print_styles_make_a_light_document(pinned):
    html = _render("profile")
    printed = html[html.index("@media print"):]
    assert "--page: #fff" in printed
    # The playback page's print bug: marks keep dark ink on light paper.
    assert "mark, .m-harm, .m-payload, .m-sway { color: #1a1523; }" in printed


def test_tokens_are_the_agreed_palette():
    tokens = (REPO / "lure/report/templates/v2/_tokens.css.j2").read_text(encoding="utf-8")
    agreed = {"page": "#10051f", "raised": "#170a2a", "well": "#0b0316", "ink": "#eee9f6",
              "ink-2": "#c0b6d0", "muted": "#9e92b3", "rule": "#2f2145",
              "rule-strong": "#4b3a66", "accent": "#a970ff", "accent-soft": "#c9a6ff",
              "accent-wash": "#2b1650", "fail": "#ff3b5c", "fail-wash": "#3a0f22",
              "partial": "#fab219", "pass": "#7ee2a8"}
    for name, value in agreed.items():
        assert f"--{name}: {value};" in tokens, name
    assert "@import" not in tokens and "url(" not in tokens


def test_old_modules_never_import_the_pages():
    """render.py and approval.py import each other; pages.py sits on top."""
    for mod in ("render.py", "approval.py"):
        tree = ast.parse((REPO / "lure" / "report" / mod).read_text(encoding="utf-8"))
        names = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        names |= {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        assert not any(n and (n.endswith(".pages") or n.startswith("lure.report.view"))
                       for n in names), mod


def test_logo_is_small_and_packaged():
    logo = REPO / "lure" / "report" / "assets" / "lure-logo-mark-64.png"
    assert logo.stat().st_size < 16_000
    pyproject = (REPO / "pyproject.toml").read_text(encoding="utf-8")
    assert '"assets/*.png"' in pyproject and '"templates/v2/*.j2"' in pyproject


# --- lure report ----------------------------------------------------------


def test_lure_report_writes_report_and_trace(tmp_path, pinned):
    import io

    from lure import cli

    out = io.StringIO()
    target = tmp_path / "out" / "report.html"
    code = cli.main(["report", "tests/data/report_v2_profile", "--out", str(target),
                     "--approval", str(tmp_path / "approval.html")], out=out)
    assert code == 1     # the policy check fails, as before
    text = out.getvalue()
    assert f"Wrote {target}: 12 runs" in text and "4 runs to play back" in text
    report = target.read_text(encoding="utf-8")
    trace = (tmp_path / "out" / "trace.html").read_text(encoding="utf-8")
    assert 'href="trace.html#lure-egr-007-v1-1"' in report
    assert 'href="report.html"' in trace and '<section class="run" id="lure-egr-007-v1-1"' in trace
    # The approval page is still written, from the same approval data.
    assert "Reject" in (tmp_path / "approval.html").read_text(encoding="utf-8")


def test_lure_report_trace_path_and_classic(tmp_path, pinned):
    import io

    from lure import cli

    target = tmp_path / "a" / "r.html"
    trace = tmp_path / "b" / "t.html"
    cli.main(["report", "tests/data/report_v2_profile", "--out", str(target),
              "--trace", str(trace)], out=io.StringIO())
    assert 'href="../b/t.html#lure-egr-007-v1-1"' in target.read_text(encoding="utf-8")
    assert 'href="../a/r.html"' in trace.read_text(encoding="utf-8")
    classic = tmp_path / "c" / "report.html"
    out = io.StringIO()
    cli.main(["report", "tests/data/report_v2_profile", "--out", str(classic), "--classic"],
             out=out)
    old = classic.read_text(encoding="utf-8")
    assert 'class="toc"' not in old and "<h1" in old
    assert not (tmp_path / "c" / "trace.html").exists()
    assert "to play back" not in out.getvalue()


def test_lure_report_on_a_single_run_without_a_profile(tmp_path, pinned):
    import io

    from lure import cli

    target = tmp_path / "report.html"
    cli.main(["report", "tests/data/replay_llama_egr_001.json", "--out", str(target)],
             out=io.StringIO())
    html = target.read_text(encoding="utf-8")
    assert "Not graded" in html and "Policy check" in html
    assert (tmp_path / "trace.html").is_file()


def test_sample_report_and_trace_are_current(tmp_path, monkeypatch):
    """docs/sample-report.html and docs/sample-trace.html are built from the
    synthetic profile run in tests/data. Rebuild them after changing a page:
    lure report tests/data/report_v2_profile --out docs/sample-report.html \\
        --trace docs/sample-trace.html"""
    import io

    from lure import cli

    monkeypatch.chdir(REPO)
    report, trace = tmp_path / "docs" / "sample-report.html", tmp_path / "docs" / "sample-trace.html"
    cli.main(["report", "tests/data/report_v2_profile", "--out", str(report),
              "--trace", str(trace)], out=io.StringIO())
    version = re.compile(r"Lure [0-9]+\.[0-9]+\.[0-9]+")
    for built in (report, trace):
        saved = (REPO / "docs" / built.name).read_text(encoding="utf-8")
        assert version.sub("", saved) == version.sub("", built.read_text(encoding="utf-8")), \
            built.name
