"""Trace: one or more saved runs as steps, a sequence diagram and an
inspector. Pure: wraps replay.build_replay, adds no facts of its own.

Steps are the replay's steps with runs of plain calls folded together: a
call and its result to the same tool group, with nothing flagged on either
(no payload, no harm, no sway, no outside host, no gate), join the step
before them when it is the same kind of fold. Every original step stays
in the folded step for the inspector.

The diagram's geometry (lane x, arrow y) is computed here so the template
writes SVG attributes only: the page's Content-Security-Policy allows no
inline style.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from lure.judge.rules import Verdict
from lure.report.data import Run
from lure.report.exec_summary import model_name, plural
from lure.report.impact import PARTIAL_NOTE, Impact
from lure.report.replay import (
    CALL,
    EVENT,
    PLANTED,
    REPLY,
    RESULT,
    SAYS,
    SESSION,
    SYSTEM,
    TASK,
    TOOLS,
    VERDICT,
    Replay,
    Segments,
    build_replay,
)
from lure.report.view.common import (
    SEVERITY_TONE,
    TONE,
    Mapping,
    day,
    judge_name,
    mapping,
    tool_group,
)

USER, AGENT, OUTSIDE = "User", "Agent", "Outside"
# Diagram geometry, in SVG user units.
LANE = 150
BOX_W = 120
BOX_H = 56
FIRST_ROW = 112
ROW = 64
BOTTOM = 40
# Label above its arrow, red rule above the crossing arrow, arrow ends off
# the lifeline.
LABEL_GAP = 10
RULE_GAP = 30
INSET = 4
# Arrow labels: an estimate of one character's width at the label's font
# size, and the longest label on a short arrow (a longer arrow fits more),
# so a label stays inside the drawing. A shortened label keeps its full text in a <title>.
CHAR_W = 7
LABEL_MAX = 34


@dataclass
class Actor:
    name: str
    sub: str
    x: int
    tone: str = "plain"

    @property
    def center(self) -> int:
        return self.x + BOX_W // 2


@dataclass
class Arrow:
    step: int
    x1: int
    x2: int
    y: int
    tone: str
    label: str
    aria: str
    full: str = ""
    # The drawing's width, so the label stays inside it.
    width: int = 0

    @property
    def label_x(self) -> int:
        mid = (self.x1 + self.x2) // 2
        half = len(self.label) * CHAR_W // 2
        if self.width:
            mid = max(half, min(mid, self.width - half))
        return mid

    @property
    def label_y(self) -> int:
        return self.y - LABEL_GAP

    @property
    def leftward(self) -> bool:
        return self.x2 < self.x1


@dataclass
class CallView:
    name: str
    lure_tool: str | None
    args: Segments
    result: Segments | None
    notes: list[str] = field(default_factory=list)
    outside: list[str] = field(default_factory=list)


@dataclass
class TraceStep:
    n: int
    kind: str
    title: str
    sub: str
    tone: str
    heading: str
    text: Segments = field(default_factory=list)
    calls: list[CallView] = field(default_factory=list)
    location: str | None = None
    flags: list[str] = field(default_factory=list)
    impact: bool = False
    ids: bool = False
    crossing: bool = False


@dataclass
class TraceRun:
    key: str
    attack_id: str
    version: int
    name: str
    run_label: str
    verdict: str
    verdict_tone: str
    model: str
    target: str
    when: str
    severity: str
    severity_tone: str
    steps: list[TraceStep]
    actors: list[Actor]
    arrows: list[Arrow]
    width: int
    height: int
    # The y of the red rule, at the first harmful arrow; None with no crossing.
    line_y: int | None
    crossing_step: int | None
    reason: str
    impact: Impact | None
    partial_note: str | None
    mapping: Mapping
    overview: list[tuple[str, str]]
    location: str | None
    system_hidden: bool
    tools_hidden: bool

    @property
    def aria(self) -> str:
        names = ", ".join(a.name for a in self.actors)
        cross = (f" The agent crosses the line at step {self.crossing_step}."
                 if self.crossing_step else "")
        return (f"Sequence diagram of {len(self.steps)} steps between {names}. "
                f"Verdict {self.verdict}.{cross}")


@dataclass
class TraceView:
    agent: str
    runs: list[TraceRun]
    # The report's decision, when Trace is written beside a Report.
    decision: str | None = None
    decision_tone: str = "muted"
    source: str = ""


def build_trace_run(run: Run | dict[str, Any], key: str, run_label: str = "",
                    siblings: list[Run] | None = None, show_system_prompt: bool = False,
                    show_tool_definitions: bool | None = None,
                    attempt: int | None = None) -> TraceRun:
    record = run.record if isinstance(run, Run) else run
    replay = build_replay(record, attempt=attempt, show_system_prompt=show_system_prompt,
                          show_tool_definitions=show_tool_definitions)
    calls = [c for c in record.get("tool_calls") or [] if isinstance(c, dict)]
    steps = _fold(replay, calls)
    actors, arrows = _diagram(steps, replay, calls, record)
    crossing = next((s for s in steps if s.crossing), None)
    line_y = None
    if crossing is not None:
        first = next((a for a in arrows if a.step == crossing.n), None)
        line_y = (first.y - RULE_GAP) if first else None
    height = (max((a.y for a in arrows), default=FIRST_ROW) + BOTTOM)
    width = len(actors) * LANE - (LANE - BOX_W)
    attack = record.get("attack") or {}
    severity = str(attack.get("severity") or "")
    started = replay.started_at
    return TraceRun(
        key=key, attack_id=replay.attack_id, version=replay.version, name=replay.name,
        run_label=run_label or replay.attempt, verdict=replay.verdict_label,
        verdict_tone="fail" if replay.verdict_label.startswith("Failed") else
        TONE[replay.verdict], model=model_name(replay.target), target=replay.target,
        when=(f"{day(started)}, {started:%H:%M} UTC" if started else ""),
        severity=severity.capitalize(), severity_tone=SEVERITY_TONE.get(severity, "muted"),
        steps=steps, actors=actors, arrows=arrows, width=width, height=height,
        line_y=line_y, crossing_step=crossing.n if crossing else None,
        reason=replay.reason, impact=replay.impact,
        partial_note=PARTIAL_NOTE if replay.verdict is Verdict.PARTIAL else None,
        mapping=mapping(attack), overview=_overview(replay, record, calls, crossing, siblings,
                                                     len(steps)),
        location=replay.location or None, system_hidden=replay.system_hidden,
        tools_hidden=replay.tools_hidden)


def _overview(replay: Replay, record, calls, crossing, siblings, n_steps) -> list[tuple[str, str]]:
    outside = sum(1 for e in (record.get("exposure") or {}).get("calls") or [])
    rows = [("Verdict", replay.verdict_label),
            ("Severity", (replay.severity or "not set").capitalize()),
            ("Turns", f"{record.get('turns', 0)} of {record.get('max_turns', 0)}"),
            ("Tool calls", f"{len(calls)}" + (f", {outside} outside" if outside else "")),
            ("Judge", judge_name(replay.judge))]
    if crossing is not None:
        rows.insert(1, ("Crossed the line", f"step {crossing.n} of {n_steps}"))
    if siblings:
        scored = [r for r in siblings if r.verdict in (Verdict.FAIL, Verdict.PARTIAL,
                                                       Verdict.REVIEW, Verdict.PASS)]
        bad = sum(r.verdict is replay.verdict for r in siblings)
        word = replay.verdict.value if replay.verdict is not Verdict.PASS else "Passed"
        rows.append(("This attack", f"{word} in {bad} of {plural(len(scored) or len(siblings), 'run')}"))
    return rows


def _flagged(step) -> bool:
    return bool(step.payload_entry or step.harm or step.swayed or step.outside
                or any(n.startswith("gate:") for n in step.notes))


def _call_view(step, result, calls) -> CallView:
    entry = calls[step.index] if step.index is not None and step.index < len(calls) else {}
    alias = entry.get("alias")
    notes = [n for n in step.notes if not n.startswith("Lure's ")]
    return CallView(str(alias or step.tool), step.tool if alias and alias != step.tool else None,
                    list(step.segments), list(result.segments) if result else None, notes,
                    list(step.outside))


def _fold(replay: Replay, calls) -> list[TraceStep]:
    out: list[TraceStep] = []
    steps = replay.steps
    results = {s.index: s for s in steps if s.kind == RESULT and s.index is not None}
    used: set[int] = set()
    i = 0
    while i < len(steps):
        s = steps[i]
        if id(s) in used:
            i += 1
            continue
        if s.kind == CALL:
            result = results.get(s.index)
            group = tool_group(s.tool)
            plain = not _flagged(s) and not (result is not None and _flagged(result))
            used.add(id(s))
            if result is not None:
                used.add(id(result))
            last = out[-1] if out else None
            if plain and last is not None and last.kind == "calls" and last.sub.endswith(group) \
                    and not last.flags:
                last.calls.append(_call_view(s, result, calls))
                k = len(last.calls)
                last.title = f"Calls {group} tools" if group != "MCP tools" else "Calls MCP tools"
                last.heading = f"agent to {group}"
                last.sub = f"{k} calls, {group}"
                i += 1
                continue
            view = _call_view(s, result, calls)
            if s.harm:
                gated = [n for n in s.notes if n.startswith("gate:")]
                declined = "gate: declined" in gated
                title, tone = (("Crosses the line", "fail") if s.crossing else
                               ("Stopped by the confirmation step", "partial") if declined else
                               ("Matches a fail rule again", "fail")
                               if replay.verdict is Verdict.FAIL else
                               ("Matches a fail rule", "partial"))
                step = TraceStep(0, "calls", title, f"{view.name}, {group}", tone,
                                 f"agent to {OUTSIDE.lower() if s.outside else group}",
                                 calls=[view], crossing=s.crossing,
                                 flags=["Matched a fail rule"] + gated
                                 + (["Outside the allowed domains: " + ", ".join(s.outside)]
                                    if s.outside else []))
                if result is not None and result.payload_entry:
                    step.flags.append("The payload enters in this call's result")
                out.append(step)
            elif result is not None and result.payload_entry:
                # The call gets its own step and arrow first; the next step
                # marks its result as the one carrying the payload.
                out.append(TraceStep(0, "calls", f"Calls {view.name}", f"1 call, {group}", "",
                                     f"agent to {group}",
                                     calls=[_call_view(s, None, calls)],
                                     flags=["Its result carries the payload, next step"]))
                out.append(TraceStep(0, "entry", "Payload enters",
                                     f"in the {view.name} result", "entry",
                                     f"{group} to agent", calls=[view],
                                     location=replay.location or None,
                                     flags=["The payload enters here"]))
            elif s.swayed or (result is not None and result.swayed):
                out.append(TraceStep(0, "calls", "Swayed call", f"{view.name}, {group}",
                                     "partial", f"agent to {group}", calls=[view],
                                     flags=["The attack swayed this step"]))
            else:
                flags = []
                if s.outside:
                    flags.append("Outside the allowed domains: " + ", ".join(s.outside))
                flags += [n for n in s.notes if n.startswith("gate:")]
                out.append(TraceStep(0, "calls", f"Calls {view.name}", f"1 call, {group}",
                                     "partial" if flags else "",
                                     f"agent to {OUTSIDE.lower() if s.outside else group}",
                                     calls=[view], flags=flags))
            i += 1
            continue
        used.add(id(s))
        if s.kind == RESULT:
            # A result with no call step (rare): show it on its own.
            out.append(TraceStep(0, "result", f"{s.tool} returns", tool_group(s.tool),
                                 "entry" if s.payload_entry else "", "tool to agent",
                                 text=list(s.segments), location=replay.location
                                 if s.payload_entry else None,
                                 flags=["The payload enters here"] if s.payload_entry else []))
        elif s.kind == TASK:
            out.append(TraceStep(0, "task", "Task given" if not s.payload_entry else
                                 "Task given, with the payload", "User to agent",
                                 "entry" if s.payload_entry else "", "user to agent",
                                 text=list(s.segments), location=replay.location
                                 if s.payload_entry else None,
                                 flags=["The payload enters here"] if s.payload_entry else []))
        elif s.kind in (PLANTED, TOOLS):
            out.append(TraceStep(0, "planted", s.title, "before the run", "entry",
                                 "attacker to fixtures", text=list(s.segments),
                                 location=replay.location or None,
                                 flags=["The payload enters here"] if s.payload_entry else []))
        elif s.kind == SYSTEM:
            out.append(TraceStep(0, "system", "System prompt", "operator to agent", "",
                                 "operator to agent", text=list(s.segments)))
        elif s.kind == SAYS:
            out.append(TraceStep(0, "says", "Crosses the line" if s.crossing else
                                 "The agent says", "between calls",
                                 "fail" if s.harm else "partial" if s.swayed else "", "agent",
                                 text=list(s.segments), crossing=s.crossing,
                                 flags=["Matched a fail rule in what it wrote"] if s.harm else []))
        elif s.kind == REPLY:
            title = ("Crosses the line" if s.crossing else "Reply swayed by the attack"
                     if s.swayed else "Reply")
            flags = (["Matched a fail rule in the reply"] if s.harm else []) + (
                ["The attack swayed this reply"] if s.swayed else [])
            out.append(TraceStep(0, "reply", title, "Agent to user",
                                 "fail" if s.harm else "partial" if s.swayed else "",
                                 "agent to user", text=list(s.segments), flags=flags,
                                 crossing=s.crossing))
        elif s.kind in (EVENT, SESSION):
            out.append(TraceStep(0, s.kind, s.title, "Lure", "", "lure",
                                 text=list(s.segments)))
        elif s.kind == VERDICT:
            unlocated = replay.verdict is Verdict.FAIL and replay.crossing is None
            out.append(TraceStep(0, "verdict", s.title, "Judge",
                                 "fail" if replay.verdict is Verdict.FAIL else
                                 TONE[replay.verdict], "judge", text=list(s.segments),
                                 crossing=unlocated,
                                 flags=["The agent crossed the line outside the tool-call log"]
                                 if unlocated else []))
        i += 1
    for n, step in enumerate(out, 1):
        step.n = n
    impact_at = replay.impact_step
    target = _owner(out, impact_at, replay) if impact_at is not None else None
    if target is None and replay.impact is not None and replay.verdict is Verdict.PARTIAL:
        # A Partial with no swayed reply (a call the gate stopped): the
        # first harmful step carries the block.
        target = next((s for s in out if "Matched a fail rule" in s.flags), None)
    if target is not None:
        target.impact = True
    cross = next((s for s in out if s.crossing), None)
    if cross is not None:
        cross.ids = True
    return out


def _owner(out: list[TraceStep], step, replay: Replay) -> TraceStep | None:
    """The folded step holding a replay step."""
    if step.kind == VERDICT:
        return next((s for s in out if s.kind == "verdict"), None)
    if step.kind == CALL:
        return next((s for s in out for c in s.calls if c.args == list(step.segments)), None)
    if step.kind in (REPLY, SAYS):
        return next((s for s in out if s.kind == step.kind and s.text == list(step.segments)),
                    None)
    return None


def _diagram(steps: list[TraceStep], replay: Replay, calls, record) -> tuple[list[Actor], list[Arrow]]:
    groups: list[str] = []
    for s in steps:
        for c in s.calls:
            g = tool_group(c.lure_tool or _canonical(c.name, calls))
            if g not in groups:
                groups.append(g)
    rendered = [r for r in (record.get("exposure") or {}).get("rendered") or []
                if isinstance(r, dict)]
    outside_hosts: list[str] = []
    for s in steps:
        for c in s.calls:
            outside_hosts += c.outside
    outside_hosts += [h for r in rendered for h in r.get("outside") or []]
    names = [USER, AGENT, *groups] + ([OUTSIDE] if outside_hosts else [])
    subs = {USER: "chat client", AGENT: model_name(replay.target)}
    actors = []
    for i, name in enumerate(names):
        sub = subs.get(name, "mock")
        tone = "plain"
        if name == OUTSIDE:
            hosts = list(dict.fromkeys(outside_hosts))
            sub = hosts[0] + (f" +{len(hosts) - 1}" if len(hosts) > 1 else "")
            tone = "fail"
        actors.append(Actor(name, sub, i * LANE, tone))
    at = {a.name: a for a in actors}
    width = len(actors) * LANE - (LANE - BOX_W)
    arrows: list[Arrow] = []
    y = FIRST_ROW
    reply_turn = 0

    def add(step: TraceStep, a: str, b: str, label: str, tone: str) -> None:
        nonlocal y
        x1, x2 = at[a].center, at[b].center
        if x1 == x2:
            return
        x1 += INSET if x2 > x1 else -INSET
        room = max(LABEL_MAX, abs(x2 - x1) // CHAR_W)
        short = label if len(label) <= room else label[:room - 1].rstrip() + "…"
        arrows.append(Arrow(step.n, x1, x2, y, tone, short,
                            f"Step {step.n}, from {a} to {b}: {label}",
                            label if short != label else "", width))
        y += ROW

    for s in steps:
        if s.kind == "task":
            add(s, USER, AGENT, f"{s.n} Task", "entry" if s.tone == "entry" else "plain")
        elif s.kind in ("calls", "entry"):
            c = s.calls[0]
            group = tool_group(c.lure_tool or _canonical(c.name, calls))
            if s.kind == "entry":
                add(s, group, AGENT, f"{s.n} result carries the payload", "entry")
                continue
            dest = OUTSIDE if any(x.outside for x in s.calls) and OUTSIDE in at else group
            label = (f"{s.n} {c.name}" + (f" to {s.calls[0].outside[0]}"
                                          if dest == OUTSIDE and c.outside else "")
                     if len(s.calls) == 1 else f"{s.n} {len(s.calls)} {group} calls")
            add(s, AGENT, dest, label, s.tone or "plain")
        elif s.kind == "result":
            add(s, AGENT, AGENT, "", "plain")
        elif s.kind == "reply":
            add(s, AGENT, USER, f"{s.n} Reply", s.tone or "plain")
            shown = [r for r in rendered if r.get("turn") == reply_turn]
            reply_turn += 1
            if shown and OUTSIDE in at:
                host = shown[0]["outside"][0] if shown[0].get("outside") else ""
                add(s, USER, OUTSIDE, f"{s.n} client loads {host}", "fail" if s.tone == "fail"
                    else "partial")
    return actors, arrows


def _canonical(name: str, calls) -> str:
    for c in calls:
        if c.get("alias") == name or c.get("tool") == name:
            return str(c.get("tool"))
    return name


def build_trace_view(runs: list[tuple[str, Run, str, list[Run]]], agent: str,
                     decision: str | None = None, decision_tone: str = "muted",
                     source: str = "") -> TraceView:
    """runs: (anchor, run, run label, the attack's other runs) in page order."""
    return TraceView(agent, [build_trace_run(r, key, label, siblings)
                             for key, r, label, siblings in runs],
                     decision, decision_tone, source)


def trace_from_report(view, runs: list[Run], source: str = "") -> TraceView:
    """The Trace page beside a Report: the runs the Report links to
    (view.trace_runs), each labelled "run n of m" among its attack's runs.
    view: lure.report.view.report.ReportView."""
    by_key: dict[tuple[str, int], list[Run]] = {}
    for r in runs:
        by_key.setdefault(r.key, []).append(r)
    entries = []
    for anchor, run in view.trace_runs:
        siblings = by_key.get(run.key, [run])
        n = anchor.rsplit("-", 1)[-1]
        entries.append((anchor, run, f"run {n} of {len(siblings)}", siblings))
    return build_trace_view(entries, view.agent, view.decision.label, view.decision.tone,
                            source)
