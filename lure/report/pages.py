"""Render Report v2 and Trace, the two linked offline pages.

Each page is one HTML file with everything inline. The Report has no
script at all; its Content-Security-Policy allows only its one style block,
by SHA-256 hash. Trace (phase 3) adds one script, allowed the same way.
Nothing on either page loads from the network: the logo and favicon are a
data: image.

The pages take a view (lure.report.view) and print it. Every number and
every check is already in the view; templates only lay it out.
render.py and approval.py never import this module.
"""

from __future__ import annotations

import base64
from functools import cache
from importlib import resources
from pathlib import Path

from lure.report.render import _env, _sha256, _source, _write, replay_csp
from lure.report.view.report import ReportView
from lure.report.view.trace import BOX_H, BOX_W, TraceView

LOGO = "lure-logo-mark-64.png"
REPORT_FILE = "report.html"
TRACE_FILE = "trace.html"


@cache
def logo_uri() -> str:
    data = resources.files("lure.report").joinpath("assets", LOGO).read_bytes()
    return "data:image/png;base64," + base64.b64encode(data).decode("ascii")


def report_csp(style: str) -> str:
    """No script; one hashed style block; images only as data: URIs."""
    return (f"default-src 'none'; style-src '{_sha256(style)}'; "
            "img-src data:; base-uri 'none'; form-action 'none'")


def trace_csp(style: str, script: str) -> str:
    """The playback page's policy: one hashed script, one hashed style,
    no inline style attribute, no network."""
    return replay_csp(style, script)


def _style(env, *names: str) -> str:
    style = "\n".join(_source(env, n) for n in names)
    if "</style" in style.lower():
        raise ValueError("a page's inline style must not contain </style>")
    return style


def render_report_v2(view: ReportView, trace_href: str | None = TRACE_FILE) -> str:
    """The Report page. trace_href: the Trace page to link each finding to,
    or None when there is none. No generated-at time: the same view gives
    the same bytes."""
    env = _env()
    style = _style(env, "v2/_tokens.css.j2", "v2/report.css.j2")
    return env.get_template("v2/report.html.j2").render(
        v=view,
        logo=logo_uri(),
        style=style,
        csp=report_csp(style),
        trace_href=trace_href,
    )


def write_report_v2(view: ReportView, out: str | Path,
                    trace_href: str | None = TRACE_FILE) -> Path:
    return _write(render_report_v2(view, trace_href), out)


def render_trace(view: TraceView, report_href: str | None = None) -> str:
    """The Trace page. report_href: the Report it sits beside, or None for
    a run played back on its own. No generated-at time."""
    from lure import __version__

    env = _env()
    style = _style(env, "v2/_tokens.css.j2", "v2/trace.css.j2")
    script = _source(env, "v2/trace.js.j2")
    if "</script" in script.lower():
        raise ValueError("the Trace page's script must not contain </script>")
    return env.get_template("v2/trace.html.j2").render(
        t=view,
        logo=logo_uri(),
        style=style,
        script=script,
        csp=trace_csp(style, script),
        report_href=report_href,
        box_w=BOX_W,
        box_h=BOX_H,
        version=__version__,
    )


def write_trace(view: TraceView, out: str | Path, report_href: str | None = None) -> Path:
    return _write(render_trace(view, report_href), out)
