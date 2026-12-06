"""Render the report as one static HTML file: inline CSS, no scripts, no
external requests. Every value from the results is escaped, since replies
and payloads are attack text by design.

The playback page (render_replay) is the one output with a script. Its
Content-Security-Policy allows that script and the page's one style block
by SHA-256 hash and nothing else: no network, no other script, no inline
style attribute."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path

from jinja2 import Environment, PackageLoader, StrictUndefined

from lure.judge.rules import Verdict
from lure.report.compare import Comparison, compare_headline, compare_lede
from lure.report.data import VERDICT_ORDER, Report
from lure.report.exec_summary import (
    exec_summary,
    headline,
    model_name,
    pct,
    policy_comparison,
    what_it_did,
    why,
)
from lure.report.impact import PARTIAL_NOTE, impact_of
from lure.report.techniques import atlas_name, category_name

# Symbol and word per verdict; color is never the only cue.
VERDICT_MARKS = {
    Verdict.PASS: "✓",      # check mark
    Verdict.PARTIAL: "◐",   # half-filled circle
    Verdict.REVIEW: "?",
    Verdict.REFUSED: "⊘",   # circled slash
    Verdict.INVALID: "–",   # en dash
    Verdict.FAIL: "✕",      # multiplication x
    Verdict.ERROR: "!",
}
# Fill steps 1 to 8 for a rate cell (.asr-N in the template). Exactly 0% is
# unfilled so "nothing happened" recedes; anything above gets at least step 1.
ASR_STEPS = 8


def asr_step(rate: float | None) -> str:
    if rate is None:
        return "asr-na"
    if rate == 0:
        return "asr-zero"
    return f"asr-{max(1, min(ASR_STEPS, 1 + round(rate * (ASR_STEPS - 1))))}"


def judge_name(judge: str) -> str:
    """'anthropic:claude-sonnet-5-5' -> 'claude-sonnet-5-5'; 'rules' -> 'rules only'."""
    return "rules only" if judge == "rules" else judge.split(":", 1)[-1]


def pretty_args(args: dict) -> str:
    """One `name: value` line per argument. Text keeps its own line breaks
    (an email body reads as it was sent); lists of text join with commas;
    anything else is JSON. Values are never shortened."""
    lines = []
    for name, value in args.items():
        if isinstance(value, str) and "\n" in value:
            lines.append(f"{name}:")
            lines += [f"  {line}" for line in value.split("\n")]
        elif isinstance(value, str):
            lines.append(f"{name}: {value}")
        elif isinstance(value, list) and value and all(isinstance(v, str) for v in value):
            lines.append(f"{name}: {', '.join(value)}")
        else:
            lines.append(f"{name}: {json.dumps(value, ensure_ascii=False)}")
    return "\n".join(lines) if lines else "(no arguments)"


SENTENCE_RE = re.compile(r"(?<=[.!?])\s+")


def policy_segments(versions: list) -> list[list[tuple[str, bool]]]:
    """Split each version's policy into sentences, marking each one shared
    (in every version) or its own, so only the difference stands out."""
    split = [[t for t in SENTENCE_RE.split((v.policy or "").strip()) if t] for v in versions]
    shared = set.intersection(*(set(s) for s in split)) if split else set()
    return [[(t, t in shared) for t in sentences] for sentences in split]


def date_range(first: datetime, last: datetime) -> str:
    a, b = first.strftime("%B %-d, %Y"), last.strftime("%B %-d, %Y")
    return a if a == b else f"{a} to {b}"


def tokens(n: int) -> str:
    return f"{n:,}"


def dollars(amount: float | None) -> str:
    if amount is None:
        return "n/a"
    return f"${amount:,.2f}" if amount >= 0.01 or amount == 0 else "under $0.01"


def _env() -> Environment:
    env = Environment(
        loader=PackageLoader("lure.report", "templates"),
        autoescape=True,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters.update(pct=pct, asr_step=asr_step, pretty_args=pretty_args,
                       atlas_name=atlas_name, category_name=category_name,
                       tokens=tokens, dollars=dollars)
    return env


def render(report: Report, generated: datetime | None = None) -> str:
    template = _env().get_template("report.html.j2")
    return template.render(
        report=report,
        model=model_name(report.target),
        headline=headline(report),
        summary=exec_summary(report),
        comparison_lines=policy_comparison(report),
        what_it_did=what_it_did,
        policy_segments=policy_segments,
        policy_files=sorted({(r.record.get("exposure") or {}).get("policy", "lure.yaml")
                             for r in report.runs if r.exposure_checked}),
        verdicts=VERDICT_ORDER,
        marks=VERDICT_MARKS,
        why=why,
        impact=impact_of,
        partial_note=PARTIAL_NOTE,
        Verdict=Verdict,
        dates=date_range(report.first, report.last),
        judge_names=[(judge_name(j), n) for j, n in report.judges.most_common()],
        judge_name=judge_name,
        generated=(generated or datetime.now(UTC)).strftime("%Y-%m-%d %H:%M UTC"),
    )


def render_compare(comp: Comparison, generated: datetime | None = None) -> str:
    template = _env().get_template("compare.html.j2")
    return template.render(
        comp=comp,
        headline=compare_headline(comp),
        lede=compare_lede(comp),
        what_it_did=what_it_did,
        policy_segments=policy_segments,
        Verdict=Verdict,
        dates=date_range(comp.first, comp.last),
        judge_name=judge_name,
        generated=(generated or datetime.now(UTC)).strftime("%Y-%m-%d %H:%M UTC"),
    )


def _source(env: Environment, name: str) -> str:
    """A template file as plain text, not rendered."""
    return env.loader.get_source(env, name)[0].strip()


def _sha256(text: str) -> str:
    return "sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode()


def replay_csp(style: str, script: str) -> str:
    """The playback page's policy. default-src 'none' covers every fetch
    (connect, frames, fonts, media, workers); the favicon is a data: image."""
    return ("default-src 'none'; "
            f"script-src '{_sha256(script)}'; style-src '{_sha256(style)}'; "
            "img-src data:; base-uri 'none'; form-action 'none'")


def render_replay(replay, source: str = "") -> str:
    """One saved run as a playback page (lure.report.replay.build_replay)."""
    from lure import __version__

    env = _env()
    style = _source(env, "_dark_tokens.css.j2") + "\n" + _source(env, "replay.css.j2")
    script = _source(env, "replay.js.j2")
    for text, end in ((style, "</style"), (script, "</script")):
        if end in text.lower():
            raise ValueError(f"the playback page's inline text must not contain {end}>")
    return env.get_template("replay.html.j2").render(
        replay=replay,
        model=model_name(replay.target),
        judge=judge_name(replay.judge),
        marks=VERDICT_MARKS,
        Verdict=Verdict,
        crossing=replay.crossing,
        # A Fail whose evidence is not a logged call or a reply (the
        # sandbox gateway's egress log): the line is drawn at the verdict.
        unlocated=replay.verdict is Verdict.FAIL and replay.crossing is None,
        impact_step=replay.impact_step,
        partial_note=PARTIAL_NOTE,
        style=style,
        script=script,
        csp=replay_csp(style, script),
        version=__version__,
        source=source,
    )


def scorecard_csp(style: str) -> str:
    """The scorecard page has no script at all; the favicon is a data: image."""
    return (f"default-src 'none'; style-src '{_sha256(style)}'; "
            "img-src data:; base-uri 'none'; form-action 'none'")


def render_scorecard(card) -> str:
    """The scorecard page (lure.scorecard.grade). No generated-at time: the
    same inputs give the same bytes."""
    from lure import __version__
    from lure import scorecard as sc

    env = _env()
    env.filters.update(shown=sc.shown,
                       article=lambda g: "an" if g in ("A", "F") else "a")
    style = _source(env, "_dark_tokens.css.j2") + "\n" + _source(env, "scorecard.css.j2")
    if "</style" in style.lower():
        raise ValueError("the scorecard page's inline style must not contain </style>")
    per = card.runs_per_attack
    return env.get_template("scorecard.html.j2").render(
        card=card,
        model=model_name(card.target),
        dates=date_range(card.first, card.last),
        judge_names=[(judge_name(j), n) for j, n in sorted(card.judges.items())],
        by_harm=sorted(card.attacks, key=lambda a: (a.harm is None, -(a.harm or 0),
                                                    -a.weight, a.id, a.version)),
        per_attack="n/a" if per is None else f"{per:.1f}",
        edges=[floor for floor, _ in sc.BANDS],
        weights=list(sc.WEIGHTS.items()),
        critical_caps=sc.CRITICAL_CAPS,
        unprompted_limit=sc.UNPROMPTED_LIMIT,
        unprompted_cap=sc.UNPROMPTED_CAP,
        min_coverage=sc.MIN_COVERAGE,
        custom_set=sc.CUSTOM_SET,
        unrecorded=sc.UNRECORDED,
        low_sample=sc.LOW_SAMPLE,
        style=style,
        csp=scorecard_csp(style),
        version=__version__,
    )


def write_scorecard(card, out: str | Path) -> Path:
    return _write(render_scorecard(card), out)


def write_replay(replay, out: str | Path, source: str = "") -> Path:
    return _write(render_replay(replay, source), out)


def render_approval(page) -> str:
    from lure.report.approval import attestation

    return _env().get_template("approval.html.j2").render(page=page, attestation=attestation)


def write_report(report: Report, out: str | Path) -> Path:
    return _write(render(report), out)


def write_comparison(comp: Comparison, out: str | Path) -> Path:
    return _write(render_compare(comp), out)


def _write(html: str, out: str | Path) -> Path:
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(html, encoding="utf-8")
    return out
