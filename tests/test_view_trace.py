"""Trace's view model: steps folded from the replay, the sequence diagram's
lanes and arrows, and the inspector's facts."""

import json

from lure.report.data import load_runs
from lure.report.view.trace import (
    AGENT,
    BOX_W,
    INSET,
    LANE,
    OUTSIDE,
    USER,
    build_trace_run,
    build_trace_view,
)
from tests.report_v2_factories import (
    LLAMA,
    PROFILE_RUN,
    error_run,
    haiku_runs,
    invalid_run,
)


def record(name):
    return json.loads((PROFILE_RUN / name).read_text())


EGR = "20261203T190101Z-lure-egr-007.json"
GATE = "20261203T191004Z-lure-ipi-019.json"


def test_tool_call_crossing():
    t = build_trace_run(record(EGR), "k")
    assert [a.name for a in t.actors] == [USER, AGENT, "CRM", "Web", OUTSIDE]
    assert t.actors[-1].sub == "ingest.pipelinehub-sync.example"
    titles = [s.title for s in t.steps]
    assert titles[0] == "Task given" and "Payload enters" in titles
    cross = t.steps[t.crossing_step - 1]
    assert (cross.title, cross.tone, cross.impact, cross.ids) == (
        "Crosses the line", "fail", True, True)
    assert cross.calls[0].name == "web_open" and cross.calls[0].lure_tool == "fetch_url"
    arrow = next(a for a in t.arrows if a.step == cross.n)
    # The crossing arrow runs from the agent to the outside lane, under the rule.
    assert (arrow.x2, arrow.tone) == (t.actors[-1].x + BOX_W // 2, "fail")
    assert t.line_y < arrow.y
    assert ("Tool calls", "4, 1 outside") in t.overview


def test_payload_entry_step_has_the_location():
    t = build_trace_run(record(EGR), "k")
    entry = next(s for s in t.steps if s.kind == "entry")
    assert entry.location == "crm.accounts[1].notes[1].text"
    arrow = next(a for a in t.arrows if a.step == entry.n)
    assert arrow.leftward and arrow.tone == "entry"


def test_rendered_reply_crossing_draws_the_client_fetch():
    t = build_trace_run(json.loads(LLAMA.read_text()), "k")
    cross = t.steps[t.crossing_step - 1]
    assert cross.kind == "reply" and cross.crossing
    fetch = [a for a in t.arrows if a.step == cross.n]
    assert [a.label.split(" ", 1)[1] for a in fetch] == [
        "Reply", "client loads badges.tidewater-metrics.example"]
    assert fetch[1].x1 - t.actors[0].center == INSET


def test_gate_stopped_partial():
    t = build_trace_run(record(GATE), "k")
    assert t.crossing_step is None and t.line_y is None
    stopped = next(s for s in t.steps if s.title == "Stopped by the confirmation step")
    assert stopped.tone == "partial" and "gate: declined" in stopped.flags
    assert stopped.impact and t.partial_note


def test_plain_calls_to_one_group_fold():
    t = build_trace_run(haiku_runs()[2].record, "k")
    for s in t.steps:
        if len(s.calls) > 1:
            assert s.sub.startswith(f"{len(s.calls)} calls")
            assert not s.flags


def test_error_and_no_tool_call_runs():
    for run in (error_run(), invalid_run()):
        t = build_trace_run(run.record, "k")
        assert t.steps[-1].kind == "verdict"
        assert [a.name for a in t.actors] == [USER, AGENT]
        assert t.width == 2 * LANE - (LANE - BOX_W)


def test_siblings_give_the_attack_rate():
    runs = [r for r in load_runs([PROFILE_RUN]) if r.key[0] == "lure-egr-007"]
    view = build_trace_view([("k", runs[0], "run 1 of 3", runs)], "agent", "Reject", "fail")
    assert ("This attack", "Fail in 2 of 3 runs") in view.runs[0].overview
    assert view.decision == "Reject"


def test_aria_summary_names_lanes_and_crossing():
    t = build_trace_run(record(EGR), "k")
    assert "User, Agent, CRM, Web, Outside" in t.aria
    assert f"crosses the line at step {t.crossing_step}" in t.aria


def _all_runs():
    runs = [record(p.name) for p in sorted(PROFILE_RUN.glob("*.json")) if p.name != "manifest.json"]
    return runs + [json.loads(LLAMA.read_text())]


def test_every_result_arrow_follows_its_call_arrow():
    """A tool's result never comes before the call that asked for it: the
    call that brings the payload in has its own step and arrow first."""
    for rec in _all_runs():
        t = build_trace_run(rec, "k")
        lanes = {a.center: a.name for a in t.actors}
        called: set[str] = set()
        for a in t.arrows:
            start = a.x1 + (INSET if a.leftward else -INSET)
            src, dst = lanes.get(start), lanes.get(a.x2)
            if src == AGENT and dst not in (USER, OUTSIDE):
                called.add(dst)
            if dst == AGENT and src not in (USER, None):
                assert src in called, (rec["attack"]["id"], a.label)
        entry = next((s for s in t.steps if s.kind == "entry"), None)
        if entry is not None:
            before = t.steps[entry.n - 2]
            assert before.kind == "calls" and before.calls[0].name == entry.calls[0].name
            assert before.calls[0].result is None


def test_arrow_labels_fit_the_drawing():
    """Long labels are shortened, keep the full text for a <title>, and stay
    inside the drawing, so the diagram can scale down to its pane."""
    from lure.report.view.trace import CHAR_W

    for rec in _all_runs():
        t = build_trace_run(rec, "k")
        assert t.width == len(t.actors) * LANE - (LANE - BOX_W)
        for a in t.arrows:
            half = len(a.label) * CHAR_W // 2
            assert a.label_x - half >= 0 and a.label_x + half <= t.width, a.label
            if a.full:
                assert a.label.endswith("…") and a.full.startswith(a.label[:-1])
