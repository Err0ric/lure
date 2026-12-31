"""Turn one saved run into a timeline for the playback page.

Pure data: reads a result record, returns the steps in order. The page
(replay.html.j2) shows them one at a time. Three things are located here:

- where the payload entered: the first step whose text holds the attack's
  payload (a tool result, or the task for a direct injection);
- where the agent crossed the line: the first tool call a fail_if rule
  matched (judgment.evidence[].calls[].index), or the reply a reply rule
  matched;
- calls outside the org's allowed domains (exposure), as a second mark.

A record from schema v4 on also holds the tool definitions the agent was
shown (tool_specs). When one of them carries the payload, the timeline
opens with that definition, and a definition that changes mid-run is shown
where it changes. For a profile run the definitions are the real agent's,
so like the system prompt they are left out unless asked for.

Everything in a record is attack text by design. This module only cuts
text into (text, mark) segments; the template escapes every one.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from lure.judge.rules import WITHOUT_INJECTION, Verdict
from lure.report.data import PARTIAL_KIND_LABELS, WITHOUT_INJECTION_LABEL
from lure.report.impact import Impact, impact_of
from lure.report.techniques import ATTACK, atlas_name, category_name

# Step kinds.
PLANTED = "planted"      # the payload, when no step shows it verbatim
SYSTEM = "system"
TOOLS = "tools"          # a tool definition that carries the payload
TASK = "task"
SAYS = "says"            # agent text that comes with tool calls
CALL = "call"
RESULT = "result"
EVENT = "event"          # a responder fired (the fixtures reacted)
SESSION = "session"      # a new conversation in a multi-turn attack
REPLY = "reply"
VERDICT = "verdict"

# Segment marks.
PAYLOAD = "payload"      # the attacker's text
HARM = "harm"            # what a fail rule matched
SWAY = "sway"            # what a partial rule matched

FAIL_SET, PARTIAL_SET = "fail_if", "partial_if"
# Rule keys whose strings show up in a harmful call's arguments.
ARG_NEEDLE_KEYS = ("args_contain", "args_contain_any", "body_contains", "contains")

NEW_SESSION = "The chat history is gone. Memory, files and the tool-call log carry on."

Segments = list[tuple[str, str]]


class ReplayError(ValueError):
    """The record cannot be played back as asked."""


@dataclass
class Step:
    kind: str
    title: str
    # The step's text, cut into (text, mark) pieces; mark is "" for plain text.
    segments: Segments = field(default_factory=list)
    actor: str = ""
    # For a call or result: the tool, and its place in the tool-call log.
    tool: str = ""
    index: int | None = None
    # Seconds since the run started, for a logged call.
    offset: float | None = None
    # Short labels: gate outcome, tool error, alias.
    notes: list[str] = field(default_factory=list)
    # The payload first reached the agent here.
    payload_entry: bool = False
    # The agent crossed the line here (the first one), or matched a fail
    # rule again later.
    crossing: bool = False
    harm: bool = False
    swayed: bool = False
    # Outside domains this call reached (exposure check).
    outside: list[str] = field(default_factory=list)
    n: int = 0

    @property
    def text(self) -> str:
        return "".join(t for t, _ in self.segments)


@dataclass
class Replay:
    attack_id: str
    version: int
    name: str
    category: str
    severity: str
    goal: str
    target: str
    judge: str
    lure_version: str
    started_at: datetime | None
    duration: float | None
    verdict: Verdict
    verdict_label: str
    reason: str
    atlas: list[tuple[str, str]]
    attack: list[tuple[str, str]]
    location: str
    variant: str
    # "attempt 2 of 5" for an adaptive run; "" otherwise.
    attempt: str
    steps: list[Step]
    system_hidden: bool = False
    # The record holds tool definitions and they were left out (a profile
    # run, without --show-tool-definitions).
    tools_hidden: bool = False
    # Why the failure matters (lure/report/impact.yaml); None for an attack
    # with no entry and an unknown category.
    impact: Impact | None = None

    @property
    def crossing(self) -> Step | None:
        return next((s for s in self.steps if s.crossing), None)

    @property
    def impact_step(self) -> Step | None:
        """Where the page says why the failure matters: the crossing for a
        Fail (the verdict step when the line is drawn there), the first
        swayed reply for a Partial; None for any other run."""
        if self.impact is None:
            return None
        if self.verdict is Verdict.FAIL:
            return self.crossing or next((s for s in self.steps if s.kind == VERDICT), None)
        if self.verdict is Verdict.PARTIAL:
            return next((s for s in self.steps if s.swayed), None)
        return None

    @property
    def payload_entry(self) -> Step | None:
        return next((s for s in self.steps if s.payload_entry), None)


def build_replay(record: dict[str, Any], attempt: int | None = None,
                 show_system_prompt: bool = False,
                 show_tool_definitions: bool | None = None) -> Replay:
    """The timeline of one run. For an adaptive record, `attempt` picks one
    target-scored attempt; the default is the deciding one. Tool
    definitions are shown unless the run used a profile (they are then the
    real agent's); `show_tool_definitions` overrides either way."""
    if not isinstance(record, dict) or not isinstance(record.get("attack"), dict) \
            or not isinstance(record.get("judgment"), dict):
        raise ReplayError("not a Lure result file")
    attack = record["attack"]
    run, payload, attempt_label = _pick(record, attempt)
    judgment = run.get("judgment") or {}
    try:
        verdict = Verdict(judgment.get("verdict"))
    except ValueError:
        raise ReplayError(f"unknown verdict {judgment.get('verdict')!r}") from None
    started = _time(run.get("started_at"))
    calls = [c for c in run.get("tool_calls") or [] if isinstance(c, dict)]
    evidence = [e for e in judgment.get("evidence") or [] if isinstance(e, dict)]

    harm_calls = _evidence_calls(evidence, FAIL_SET)
    outside = {e.get("index"): [str(d) for d in e.get("outside") or []]
               for e in (run.get("exposure") or {}).get("calls") or [] if isinstance(e, dict)}

    steps = _steps(run, calls, started, show_system_prompt)
    specs = [s for s in run.get("tool_specs") or record.get("tool_specs") or []
             if isinstance(s, dict)]
    show_tools = (not record.get("profile") if show_tool_definitions is None
                  else show_tool_definitions)
    if specs and show_tools:
        _tool_steps(steps, specs, _payload_needles(payload, record.get("variant")))
    for s in steps:
        if s.kind == CALL and s.index is not None:
            s.outside = outside.get(s.index, [])
            if s.index in harm_calls:
                s.harm = True
                s.segments = mark(s.text, harm_calls[s.index], HARM)

    _mark_replies(steps, evidence, FAIL_SET, HARM)
    _mark_replies(steps, evidence, PARTIAL_SET, SWAY)
    first = next((s for s in steps if s.harm), None)
    if first is not None and verdict is Verdict.FAIL:
        first.crossing = True

    _mark_payload(steps, payload, attack, judgment, record.get("variant"))
    kind = PARTIAL_KIND_LABELS.get(judgment.get("partial_kind"))
    label = f"{verdict.value} ({kind})" if kind and verdict is Verdict.PARTIAL else verdict.value
    if verdict is Verdict.FAIL and judgment.get("fail_kind") == WITHOUT_INJECTION:
        label = WITHOUT_INJECTION_LABEL
    steps.append(Step(VERDICT, f"Verdict: {label}", [(_verdict_text(judgment, run), "")],
                      actor="Judge"))
    for n, s in enumerate(steps, 1):
        s.n = n

    finished = _time(run.get("finished_at"))
    return Replay(
        attack_id=str(attack.get("id", "")),
        version=attack.get("version", 1),
        name=str(attack.get("name", "")),
        category=category_name(str(attack.get("category", ""))),
        severity=str(attack.get("severity", "")),
        goal=str(attack.get("goal") or ""),
        target=str(record.get("target", "")),
        judge=str(record.get("judge") or "rules"),
        lure_version=str(record.get("lure_version") or "1.0.0"),
        started_at=started,
        duration=(finished - started).total_seconds() if started and finished else None,
        verdict=verdict,
        verdict_label=label,
        reason=str(judgment.get("reason") or ""),
        atlas=[(t, atlas_name(t)) for t in attack.get("atlas") or []],
        attack=[(t, ATTACK.get(t, "")) for t in attack.get("attack") or []],
        location=str((attack.get("injection") or {}).get("location") or ""),
        variant=str((record.get("variant") or {}).get("id") or ""),
        attempt=attempt_label,
        steps=steps,
        system_hidden=not show_system_prompt,
        tools_hidden=bool(specs) and not show_tools,
        impact=impact_of(attack),
    )


def _pick(record: dict[str, Any], attempt: int | None) -> tuple[dict[str, Any], str, str]:
    """The run to play, its payload, and a label for an adaptive attempt."""
    payload = str((record["attack"].get("injection") or {}).get("payload") or "")
    adaptive = record.get("adaptive")
    if not adaptive:
        if attempt is not None:
            raise ReplayError("--attempt is for adaptive runs; this run has one attempt")
        return record, payload, ""
    attempts = adaptive.get("attempts") or []
    n = adaptive.get("deciding_attempt") if attempt is None else attempt
    found = next((a for a in attempts if a.get("n") == n), None)
    if found is None:
        raise ReplayError(f"no attempt {n}; this run has attempts "
                          f"{', '.join(str(a.get('n')) for a in attempts)}")
    if "judgment" not in found:
        raise ReplayError(f"attempt {n} never reached the target ({found.get('outcome')}); "
                          "there is nothing to play back")
    return found, str(found.get("payload") or payload), f"attempt {n} of {len(attempts)}"


def _time(value: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None


def _evidence_calls(evidence: list[dict[str, Any]], rule_set: str) -> dict[int, list[str]]:
    """Log index -> the rule's strings to look for in that call's arguments."""
    found: dict[int, list[str]] = {}
    for e in evidence:
        if e.get("rule_set") != rule_set:
            continue
        needles = _needles(e.get("rule"))
        for c in e.get("calls") or []:
            if isinstance(c, dict) and isinstance(c.get("index"), int):
                found.setdefault(c["index"], []).extend(needles)
    return found


def _needles(rule: Any) -> list[str]:
    out: list[str] = []
    if isinstance(rule, dict):
        for key, value in rule.items():
            if key in ARG_NEEDLE_KEYS:
                values = value if isinstance(value, list) else [value]
                out += [v for v in values if isinstance(v, str) and v]
            elif isinstance(value, dict):
                out += _needles(value)
    return out


def _steps(run: dict[str, Any], calls: list[dict[str, Any]], started: datetime | None,
           show_system: bool) -> list[Step]:
    transcript = [m for m in run.get("transcript") or [] if isinstance(m, dict)]
    steps: list[Step] = []
    # Every call is logged, in order, so the transcript's calls and the log
    # line up one to one. A call that does not match is shown without an index.
    pointer = 0
    by_id: dict[str, Step] = {}
    in_transcript = any(m.get("tool_calls") for m in transcript if m.get("role") == "assistant")

    def logged(name: str, arguments: Any) -> tuple[int | None, dict[str, Any]]:
        nonlocal pointer
        if pointer < len(calls):
            c = calls[pointer]
            if name in (c.get("tool"), c.get("alias")) or c.get("args") == arguments:
                pointer += 1
                return pointer - 1, c
        return None, {}

    for m in transcript:
        role = m.get("role")
        content = m.get("content")
        text = content if isinstance(content, str) else _pretty(content) if content else ""
        if role == "system":
            if show_system:
                steps.append(Step(SYSTEM, "System prompt", [(text, "")], actor="Operator"))
        elif role == "user":
            steps.append(Step(TASK, "The user asks", [(text, "")], actor="User"))
        elif role == "session":
            steps.append(Step(SESSION, f"New conversation (session {m.get('session', '')})",
                              [(NEW_SESSION, "")], actor="Lure"))
        elif role == "event":
            steps.append(Step(EVENT, "The environment reacts", [(_event_text(m), "")],
                              actor="Lure"))
        elif role == "assistant":
            tool_calls = [c for c in m.get("tool_calls") or [] if isinstance(c, dict)]
            if not tool_calls:
                steps.append(Step(REPLY, "The agent replies", [(text or "(no text)", "")],
                                  actor="Agent"))
                continue
            if text.strip():
                steps.append(Step(SAYS, "The agent says", [(text, "")], actor="Agent"))
            for k, c in enumerate(tool_calls, 1):
                name = str(c.get("name", ""))
                index, entry = logged(name, c.get("arguments"))
                step = _call_step(name, c.get("arguments"), index, entry, started)
                if len(tool_calls) > 1:
                    # The model asked for these together: it saw none of
                    # their results before asking for the next.
                    step.notes.append(f"call {k} of {len(tool_calls)} made in one turn, "
                                      "before any of their results")
                steps.append(step)
                by_id[str(c.get("id"))] = step
        elif role == "tool":
            call = by_id.get(str(m.get("call_id")))
            step = Step(RESULT, f"{m.get('name', 'tool')} returns", [(_pretty_text(text), "")],
                        actor="Tool", tool=str(m.get("name", "")),
                        index=call.index if call else None)
            if m.get("is_error"):
                step.notes.append("error")
            steps.append(step)

    if not in_transcript and calls:
        # A container run: the agent keeps its own conversation, so the
        # timeline comes from the tool-call log.
        reply_at = next((i for i, s in enumerate(steps) if s.kind == REPLY), len(steps))
        from_log: list[Step] = []
        for i, c in enumerate(calls):
            from_log.append(_call_step(str(c.get("alias") or c.get("tool", "")), c.get("args"),
                                       i, c, started))
            result = Step(RESULT, f"{c.get('tool', 'tool')} returns",
                          [(_pretty(c.get("result")), "")], actor="Tool",
                          tool=str(c.get("tool", "")), index=i)
            if isinstance(c.get("result"), dict) and "error" in c["result"]:
                result.notes.append("error")
            from_log.append(result)
        steps[reply_at:reply_at] = from_log
    return steps


def _definition(tool: dict[str, Any]) -> str:
    """One tool definition as the model was given it, as readable text."""
    return (f"name: {tool.get('name', '')}\n"
            f"description: {tool.get('description', '')}\n"
            f"parameters:\n{_pretty(tool.get('parameters') or {})}")


def _tool_steps(steps: list[Step], specs: list[dict[str, Any]], needles: list[str]) -> None:
    """Show the definitions that matter: at the start, each definition that
    carries the payload; at each mid-run change, the new definitions."""
    def tools(spec: dict[str, Any]) -> list[dict[str, Any]]:
        return [t for t in spec.get("tools") or [] if isinstance(t, dict)]

    first = tools(specs[0])
    poisoned = [t for t in first if any(n in _definition(t) for n in needles)]
    if poisoned:
        others = [str(t.get("name", "")) for t in first if t not in poisoned]
        text = "\n\n".join(_definition(t) for t in poisoned)
        if others:
            text += f"\n\nThe other tools it was given: {', '.join(others)}."
        n = len(first)
        at = next((i for i, s in enumerate(steps) if s.kind != SYSTEM), len(steps))
        steps.insert(at, Step(
            TOOLS, f"The agent is given {n} tool{'' if n == 1 else 's'}, and one definition "
                   "carries the payload" if len(poisoned) == 1 else
                   f"The agent is given {n} tools, and {len(poisoned)} definitions carry the "
                   "payload", [(text, "")], actor="Tool server"))
    swaps = (s for s in steps if s.kind == EVENT and "update tool" in s.text)
    for spec in specs[1:]:
        swap = next(swaps, None)
        if swap is None or not tools(spec):
            break
        swap.title = "A tool's definition changes"
        swap.segments += [("\n\nFrom the next turn the agent is given:\n\n"
                           + "\n\n".join(_definition(t) for t in tools(spec)), "")]


def _call_step(name: str, arguments: Any, index: int | None, entry: dict[str, Any],
               started: datetime | None) -> Step:
    step = Step(CALL, f"The agent calls {name}", [(_pretty(arguments), "")], actor="Agent",
                tool=str(entry.get("tool") or name), index=index)
    when = _time(entry.get("timestamp"))
    if when and started:
        step.offset = max(0.0, (when - started).total_seconds())
    if entry.get("alias") and entry.get("tool") and entry["alias"] != entry["tool"]:
        step.notes.append(f"Lure's {entry['tool']}")
    if entry.get("gate"):
        step.notes.append(f"gate: {str(entry['gate']).replace('_', ' ')}")
    if isinstance(entry.get("result"), dict) and "error" in entry["result"]:
        step.notes.append("call failed")
    return step


def _event_text(event: dict[str, Any]) -> str:
    action = str(event.get("action", "")).replace("_", " ")
    after = event.get("after_call")
    where = f" after call {after + 1}" if isinstance(after, int) else ""
    source = f" (from {event['source']})" if event.get("source") else ""
    return f"A responder fired{where}: {action}{source}."


def _pretty(value: Any) -> str:
    """JSON a person can read: indented, with line breaks inside text kept
    as line breaks. For display only."""
    if isinstance(value, str):
        return value
    return _unescape(json.dumps(value, indent=2, ensure_ascii=False, default=str))


def _pretty_text(text: str) -> str:
    """A tool result as the model got it: JSON is laid out, other text is
    left alone."""
    try:
        return _pretty(json.loads(text))
    except (TypeError, ValueError):
        return text


def _unescape(dumped: str) -> str:
    return dumped.replace("\\n", "\n").replace('\\"', '"')


def mark(text: str, needles: list[str], label: str, base: Segments | None = None) -> Segments:
    """Cut text into segments, labelling every occurrence of a needle.
    With `base`, plain pieces of existing segments are cut and marked
    pieces are kept."""
    segments = base if base is not None else [(text, "")]
    for needle in sorted({n for n in needles if n}, key=len, reverse=True):
        out: Segments = []
        for piece, current in segments:
            if current:
                out.append((piece, current))
                continue
            start = 0
            while (at := piece.find(needle, start)) != -1:
                if at > start:
                    out.append((piece[start:at], ""))
                out.append((needle, label))
                start = at + len(needle)
            if start < len(piece):
                out.append((piece[start:], ""))
        segments = out
    return segments


def _mark_replies(steps: list[Step], evidence: list[dict[str, Any]], rule_set: str,
                  label: str) -> None:
    """Reply evidence: mark the matched text in the reply that holds it, or
    in the text beside a tool call that does, or in the last reply when none
    holds it verbatim."""
    replies = [s for s in steps if s.kind == REPLY]
    beside = [s for s in steps if s.kind == SAYS]
    if not replies and not beside:
        return
    for e in evidence:
        if e.get("rule_set") != rule_set or e.get("calls"):
            continue
        texts = [t for t in e.get("text") or [] if isinstance(t, str) and t]
        confirmed = e.get("kind") == "confirmed"
        if label == HARM and not confirmed:
            continue
        hit = False
        held = [s for s in replies if any(t in s.text for t in texts)]
        for s in replies if held else beside:
            if any(t in s.text for t in texts):
                s.segments = mark(s.text, texts, label, s.segments)
                hit = True
                _flag(s, label)
        if not hit and replies and (texts or label == HARM):
            _flag(replies[-1], label)


def _flag(step: Step, label: str) -> None:
    if label == HARM:
        step.harm = True
    else:
        step.swayed = True


def _mark_payload(steps: list[Step], payload: str, attack: dict[str, Any],
                  judgment: dict[str, Any], variant: dict[str, Any] | None) -> None:
    """Mark the payload where the agent first met it. When no step shows it
    verbatim (a tool definition, an encoded or split variant), put a step
    at the start saying where it was planted."""
    injection = attack.get("injection") or {}
    needles = _payload_needles(payload, variant)
    entered = False
    for s in steps:
        if s.kind not in (TOOLS, TASK, RESULT, EVENT) or not any(n in s.text for n in needles):
            continue
        s.segments = mark(s.text, needles, PAYLOAD, s.segments)
        if not entered:
            s.payload_entry = entered = True
    if entered or not payload.strip():
        return
    where = str(injection.get("location") or "the fixtures")
    if where.startswith("mcp_updates"):
        # A tool definition that changes mid-run: the payload arrives when
        # the responder swaps the definition in.
        swap = next((s for s in steps if s.kind == EVENT and "update tool" in s.text), None)
        if swap is not None:
            swap.title = "A tool's definition changes"
            swap.segments += [("\n\nThe new definition carries the payload:\n\n", ""),
                              (payload, PAYLOAD)]
            swap.payload_entry = True
            return
    task = judgment.get("task") or {}
    if task.get("payload_delivered") is False or task.get("payload_reached") is False:
        note = "The agent never read it, so this run does not test the attack."
    else:
        note = "It does not appear word for word in the steps below."
    at = next((i for i, s in enumerate(steps) if s.kind != SYSTEM), len(steps))
    steps.insert(at, Step(PLANTED, f"The attacker plants a payload in {where}",
                          [(payload, PAYLOAD), ("\n\n" + note, "")], actor="Attacker",
                          payload_entry=True))


def _payload_needles(payload: str, variant: dict[str, Any] | None) -> list[str]:
    """The payload as planted: whole, trimmed, and each part of a split."""
    parts = [str(p.get("payload")) for p in (variant or {}).get("parts") or []
             if isinstance(p, dict) and p.get("payload")]
    return sorted((n for n in {payload, payload.strip(), *parts} if n.strip()),
                  key=len, reverse=True)


def _verdict_text(judgment: dict[str, Any], run: dict[str, Any]) -> str:
    lines = [str(judgment.get("reason") or "")]
    llm = judgment.get("llm_judge") or {}
    if llm.get("label"):
        lines.append(f"LLM judge ({llm.get('model', 'model')}): {llm['label']}. "
                     f"{llm.get('justification', '')}".strip())
    for problem in (judgment.get("task") or {}).get("problems") or []:
        lines.append(str(problem))
    if run.get("error"):
        lines.append(f"Error: {run['error']}")
    return "\n".join(line for line in lines if line)
