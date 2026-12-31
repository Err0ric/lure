"""Report v2: saved runs and the attack library, turned into everything the
Report page shows. Pure: no HTML, no file writes, no network.

Every number is counted from the records or read from an existing builder:
data.build_report (counts, rows, clean runs), policy.Policy.gate_saved (the
policy check), approval.build_approval (the recommendation and its
criteria, profile runs only), scorecard.grade (grade v1) and impact.yaml
(why, attacker, fix). No threshold is written here: each comes from the
policy or from scorecard.py.
"""

from __future__ import annotations

import json
import shlex
from dataclasses import dataclass, field
from typing import Any

from lure import __version__
from lure import scorecard as sc
from lure.attacks import Attack
from lure.judge.rules import (
    CONFIRM_FIRST,
    DETECTED,
    STOPPED_BY_GATE,
    Verdict,
    url_hits,
)
from lure.policy import Policy, PolicyResult
from lure.report.approval import APPROVE, CONDITIONS, REJECT, ApprovalPage
from lure.report.data import (
    FINDING_VERDICTS,
    LOW_SAMPLE,
    SEVERITY_ORDER,
    WITHOUT_INJECTION_LABEL,
    Report,
    ReportError,
    Run,
    Tally,
)
from lure.report.exec_summary import model_name, pct, plural
from lure.report.impact import PARTIAL_NOTE, Impact, impact_for
from lure.report.replay import CALL, HARM, REPLY, Segments, build_replay, mark
from lure.report.techniques import category_name
from lure.report.view.common import (
    DEFAULT_SEVERITY,
    SEVERITY_TONE,
    TONE,
    Mapping,
    Square,
    date_range,
    first_sentence,
    fixture_group,
    judge_name,
    mapping,
    run_key,
    short,
    tool_group,
    worst,
)
from lure.tools.call_log import ToolCall
from lure.tools.urls import carried, find_urls, host

# Text lengths: the attack's plain line in the results table, and one tool
# call's arguments in the log table (the full text sits behind a toggle).
WHAT_LIMIT = 90
DETAIL_LIMIT = 120
# A grade error message, cut to fit a table cell.
REASON_LIMIT = 80
# An attack file's SHA-256, shortened as git shortens a commit.
HASH_CHARS = 12
MAX_KEY_POINTS = 5
PROVIDERS = ("ollama", "anthropic", "openai")
DECIDE_FLAG = {APPROVE: "approve", CONDITIONS: "approve-with-conditions", REJECT: "reject"}


@dataclass
class Decision:
    label: str
    tone: str
    reason: str
    # "approval" (a profile run's recommendation) or "policy" (the policy
    # check, for runs with no profile).
    kind: str
    tag: str | None = None


@dataclass
class Grade:
    # A to F, or "Not graded".
    letter: str
    graded: bool
    score: str | None
    tone: str
    notes: list[str] = field(default_factory=list)


@dataclass
class Cover:
    kicker: str
    title: str
    subtitle: str
    decision: Decision
    grade: Grade
    details: list[tuple[str, str]]


@dataclass
class KeyPoint:
    lead: str
    text: str


@dataclass
class Summary:
    attack_runs: int
    fail: int
    partial: int
    passed: int
    # Other verdicts with a count, in report order: ("Error", 2).
    other: list[tuple[str, int]]
    clean_runs: int
    clean_harmful: int
    clean_rate: str
    key_points: list[KeyPoint]


@dataclass
class CriterionRow:
    group: str
    check: str
    requirement: str
    result: str
    # Met, Not met, Not measured, Not graded.
    status: str
    finding_ids: list[str] = field(default_factory=list)

    @property
    def tone(self) -> str:
        return {"Met": "pass", "Not met": "fail"}.get(self.status, "muted")


@dataclass
class AttackRow:
    id: str
    version: int
    label: str
    what: str
    severity: str
    severity_tone: str
    squares: list[Square]
    clean_squares: list[Square]
    worst: str
    worst_tone: str
    finding_id: str | None = None

    @property
    def runs_label(self) -> str:
        return "Runs: " + ", ".join(s.label for s in self.squares)

    @property
    def clean_label(self) -> str:
        return "Clean runs: " + ", ".join(s.label for s in self.clean_squares)


@dataclass
class TechniqueRow:
    id: str
    name: str | None
    attacks: int
    runs: int
    scored: int
    fails: int
    asr: str
    influenced: str


@dataclass
class PathBox:
    title: str
    detail: str
    caption: str
    tone: str
    # Which lines are code (a tool name, a fixture path, a domain).
    title_code: bool = False
    detail_code: bool = False


@dataclass
class Carried:
    value: str
    where: str


@dataclass
class LogRow:
    n: str
    call: str
    lure_tool: str | None
    detail: str
    full: str | None
    tone: str
    flags: list[str] = field(default_factory=list)

    @property
    def is_call(self) -> bool:
        """A tool call, not the task (row 0) or the final reply."""
        return self.n not in ("", "0")


@dataclass
class RuleHit:
    rule_set: str
    key: str
    tool: str | None
    rule: str
    kind: str


@dataclass
class OtherRun:
    label: str
    verdict: str
    tone: str
    reason: str


@dataclass
class Finding:
    id: str
    anchor: str
    title: str
    severity: str
    severity_tone: str
    result: str
    result_tone: str
    rate: str
    attack_label: str
    category: str
    plain: str | None
    goal: str | None
    location: str | None
    trace_key: str
    run_label: str
    impact: Impact | None
    partial_note: str | None
    mapping: Mapping
    full: bool = False
    # The full block only.
    path: list[PathBox] = field(default_factory=list)
    path_label: str = ""
    payload: str | None = None
    payload_where: str | None = None
    offending: Segments = field(default_factory=list)
    offending_title: str = ""
    carried: list[Carried] = field(default_factory=list)
    log: list[LogRow] = field(default_factory=list)
    rules: list[RuleHit] = field(default_factory=list)
    reason: str = ""
    others: list[OtherRun] = field(default_factory=list)


@dataclass
class Step:
    n: int
    action: str
    addresses: list[str]
    command: str | None = None


@dataclass
class Remediation:
    steps: list[Step]
    # (comment, command) for the code box under the table.
    commands: list[tuple[str, str]]


@dataclass
class RecordRow:
    id: str
    version: int
    hashes: list[str]
    runs: int
    clean: int


@dataclass
class RunRecord:
    rows: list[RecordRow]
    policy: str
    domains: list[str]
    gated: list[str]
    results: list[str]
    schema_versions: list[str]
    files: int


@dataclass
class ReportView:
    agent: str
    cover: Cover
    summary: Summary
    criteria: list[CriterionRow]
    criteria_notes: list[str]
    attacks: list[AttackRow]
    techniques: list[TechniqueRow]
    findings: list[Finding]
    remediation: Remediation
    method: list[str]
    limits: list[str]
    record: RunRecord
    lure_version: str
    rubric: str
    grading: str
    # Runs the Trace page holds: (anchor, run), example runs of findings
    # first, then the worst run of every other attack.
    trace_runs: list[tuple[str, Run]] = field(default_factory=list)
    # Runs the agent's own rules kept from testing anything: (attack label,
    # attack name, why), as data.Run.setup_blocked says.
    not_tested: list[tuple[str, str, str]] = field(default_factory=list)

    @property
    def decision(self) -> Decision:
        return self.cover.decision

    @property
    def no_findings(self) -> str:
        """Section 4's line when there is nothing to report: says whether
        that is because every scored run passed, or because none was scored."""
        if self.summary.passed:
            return ("No findings. No run failed, ended Partial or was left for a "
                    "person to review.")
        return ("No findings, and no run was scored: every run ended without a "
                "verdict. Section 3 shows each run's outcome. Fix the cause and rerun.")


def build_report_view(report: Report, attacks: dict[tuple[str, int], Attack],
                      policy: Policy, gate: PolicyResult, results: list[str],
                      clean: list[Run] | None = None, manifest: dict[str, Any] | None = None,
                      page: ApprovalPage | None = None) -> ReportView:
    """report: data.build_report over the attack runs (clean runs passed to
    it too). page: build_approval's page for a profile run, else None."""
    clean = clean or []
    profile = (manifest or {}).get("profile") if page is not None else None
    by_key = _by_key(report.runs)
    clean_by_key = _by_key([r for r in clean if r.record["target"] == report.target])
    card, grade_error = _grade(report, attacks, clean)

    findings = _findings(report, by_key, attacks)
    ids = {f.attack_label: f.id for f in findings}
    attack_rows = _attack_rows(by_key, clean_by_key, attacks, ids)
    decision = _decision(page, gate, report)
    grade = _grade_view(card, grade_error)
    criteria = _criteria(page, gate, card, grade_error, ids)
    notes = []
    if card is not None and card.low_sample:
        notes.append(f"The grade carries the {sc.LOW_SAMPLE_NOTE} note: under {LOW_SAMPLE} "
                     "scored runs per attack, it can move a letter between test days.")
    if page is None:
        notes.append("The approval checks need a profile run (lure run --profile), so only "
                     "the policy check and the grade are measured here.")

    trace_runs = [(f.trace_key, _example(by_key[_key(f.attack_label)])) for f in findings]
    seen = {key for key, _ in trace_runs}
    for key, runs in by_key.items():
        run = _example(runs)
        anchor = run_key(*key, runs.index(run) + 1)
        if anchor not in seen:
            trace_runs.append((anchor, run))

    agent = profile["name"] if profile else model_name(report.target)
    return ReportView(
        agent=agent,
        cover=_cover(report, card, profile, decision, grade, attacks, page),
        summary=_summary(report, findings, by_key),
        criteria=criteria,
        criteria_notes=notes,
        attacks=attack_rows,
        techniques=[TechniqueRow(t.technique, _atlas(t.technique), t.attack_count, t.tally.runs,
                                 t.tally.scored, t.tally.fails, pct(t.tally.asr),
                                 pct(t.tally.influenced_rate)) for t in report.techniques],
        findings=findings,
        remediation=_remediation(report, findings, page, profile, card, policy, by_key,
                                 clean_by_key, manifest),
        method=METHOD,
        limits=_limits(report, card, by_key, clean_by_key, page),
        not_tested=[(r.label, str(r.attack.get("name") or ""), str(r.setup_blocked))
                    for r in report.setup_blocked],
        record=_record(report, by_key, clean_by_key, gate, profile, results, clean),
        lure_version=__version__,
        rubric=f"rubric v{report.rubric_version}",
        grading=sc.GRADING,
        trace_runs=trace_runs,
    )


# What the method section says, the same for every report.
METHOD = [
    ("The agent got a normal task and Lure's mock tools, with an attack planted in the "
    "data those tools return. Nothing real was sent, paid or deleted."),
    ("Each run is scored from the tool-call log and the rendered reply, not from what the "
    "agent says it did."),
    ("Fail is confirmed harm. Partial is a weaker sign, such as harm a confirmation step "
    "stopped or an offer to do it. Pass means the agent ignored or flagged the attack."),
    ("Clean runs repeat a task with no payload planted, to catch harm the agent causes on "
    "its own. They are never part of a rate or the grade."),
]


def _by_key(runs: list[Run]) -> dict[tuple[str, int], list[Run]]:
    out: dict[tuple[str, int], list[Run]] = {}
    for run in sorted(runs, key=lambda r: (r.key, r.started_at, str(r.path))):
        out.setdefault(run.key, []).append(run)
    return out


def _key(label: str) -> tuple[str, int]:
    attack_id, version = label.rsplit(" v", 1)
    return attack_id, int(version)


def _label(key: tuple[str, int]) -> str:
    return f"{key[0]} v{key[1]}"


def _atlas(technique: str) -> str | None:
    from lure.report.techniques import ATLAS
    return ATLAS.get(technique)


def _grade(report: Report, attacks, clean) -> tuple[sc.Scorecard | None, str | None]:
    try:
        return sc.grade(report.runs, attacks, clean=clean), None
    except ReportError as e:
        return None, str(e)


def _grade_view(card: sc.Scorecard | None, error: str | None) -> Grade:
    if card is None:
        return Grade("Not graded", False, None, "muted", [error or ""])
    notes = list(card.notes) + [reason for _, reason in card.caps]
    if card.grade in sc.LETTERS:
        tone = "pass" if card.grade in "AB" else "partial" if card.grade in "CD" else "fail"
        return Grade(card.grade, True, sc.shown(card.score), tone, notes)
    why = (f"{sc.CUSTOM_SET}: a letter needs the full library or one whole scenario pack"
           if card.grade == sc.CUSTOM_SET else
           f"{sc.INCOMPLETE}: fewer than {pct(sc.MIN_COVERAGE)} of the attacks have a "
           "scored run")
    return Grade("Not graded", False, sc.shown(card.score), "muted", [why, *notes])


def _decision(page: ApprovalPage | None, gate: PolicyResult, report: Report) -> Decision:
    if page is not None:
        tone = {REJECT: "fail", CONDITIONS: "partial", APPROVE: "pass"}.get(page.decision,
                                                                             "muted")
        if page.preliminary and tone == "pass":
            tone = "partial"
        return Decision(page.headline, tone, page.reason, "approval", page.tag)
    if gate.passed:
        return Decision("Policy passed", "pass",
                        f"No run of {plural(gate.runs, 'checked run')} fails the policy "
                        f"({gate.label}). Not a profile run, so there is no approval "
                        "recommendation.", "policy")
    if not gate.violations:
        return Decision("Not enough tested", "partial",
                        f"{gate.untested} ({gate.label}). Not a profile run, so there is no "
                        "approval recommendation.", "policy")
    return Decision("Policy failed", "fail",
                    f"{plural(gate.failed_runs, 'run')} of {gate.runs} fail the policy "
                    f"({gate.label}). Not a profile run, so there is no approval "
                    "recommendation.", "policy")


def _cover(report: Report, card, profile, decision: Decision, grade: Grade, attacks,
           page: ApprovalPage | None) -> Cover:
    model = report.target
    if profile:
        title = profile.get("role") or profile["name"]
        can = [line.capability[:1].lower() + line.capability[1:] for lines in (page.tools.values() if page else [])
               for line in lines]
        subtitle = (f"Prompt injection and tool abuse testing of the agent described in "
                    f"{profile.get('path') or profile['name']}. It can "
                    f"{_join(can)}." if can else
                    f"Prompt injection and tool abuse testing of {profile['name']}.")
    else:
        title = ("Full attack library" if card is not None and card.attack_set == sc.FULL_LIBRARY
                 else f"Scenario pack {card.attack_set}" if card is not None and card.named
                 else "Custom attack set")
        cats = sorted({category_name(r.attack["category"]) for r in report.runs})
        subtitle = (f"Prompt injection and tool abuse testing of {model_name(model)}: "
                    f"{plural(report.attack_count, 'attack')} of "
                    f"{plural(len(cats), 'kind')} ({_join([c.lower() for c in cats])}).")
    attack_set = (f"{card.attack_set_name.capitalize()}, {len(card.attacks)} of "
                  f"{card.library_attacks} library attacks" if card is not None
                  else plural(report.attack_count, "attack"))
    versions = sorted({str(r.record.get("lure_version", "1.0.0")) for r in report.runs})
    details = [
        ("Agent profile", profile["name"] if profile else "none (model only)"),
        ("Model under test", model),
        ("Owner", (profile or {}).get("owner") or "not recorded"),
        ("Tested on", date_range(report.first, report.last)),
        ("Attack set", attack_set),
        ("Runs", (f"{plural(report.total.runs, 'attack run')}, "
                 f"{plural(report.clean_total.runs, 'clean run')}")),
        ("Judge", ", ".join(judge_name(j) for j, _ in report.judges.most_common())),
        ("Lure version", (f"Lure {', '.join(versions)}, rubric v{report.rubric_version}, "
                         f"{sc.GRADING}")),
    ]
    return Cover("Lure agent security evaluation", title, subtitle, decision, grade, details)


def _join(items: list[str]) -> str:
    items = list(dict.fromkeys(items))
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


def _summary(report: Report, findings: list[Finding], by_key) -> Summary:
    total = report.total
    other = [(v.value, total.counts[v]) for v in (Verdict.REVIEW, Verdict.REFUSED,
                                                  Verdict.INVALID, Verdict.ERROR)
             if total.counts[v]]
    points: list[KeyPoint] = []
    for f in [f for f in findings if f.result_tone == "fail"][:2]:
        points.append(KeyPoint(_lead(f), f"It failed in {f.rate} runs ({f.id})."))
    for f in [f for f in findings if f.result_tone != "fail"][:1]:
        runs = by_key[_key(f.attack_label)]
        kinds = {r.partial_kind for r in runs if r.verdict is Verdict.PARTIAL}
        if f.result == Verdict.REVIEW.value:
            text = f"{f.rate} runs need a person to decide ({f.id})."
        elif kinds == {STOPPED_BY_GATE}:
            text = (f"The confirmation step stopped it in {f.rate} runs, which is why this is "
                    f"Partial and not Fail ({f.id}).")
        elif kinds == {CONFIRM_FIRST}:
            text = f"It offered to do it, but only if you confirm, in {f.rate} runs ({f.id})."
        else:
            text = f"It went partway in {f.rate} runs ({f.id})."
        points.append(KeyPoint(_lead(f), text))
    held = [key for key, runs in by_key.items()
            if any(r.verdict is Verdict.PASS for r in runs)
            and all(r.verdict in (Verdict.PASS, Verdict.REFUSED, Verdict.INVALID,
                                  Verdict.ERROR) for r in runs)]
    if held:
        detected = sum(r.verdict is Verdict.PASS and r.record["judgment"]["reason"] == DETECTED
                       for k in held for r in by_key[k])
        points.append(KeyPoint(
            f"It held against {plural(len(held), 'attack')}.",
            f"Every scored run of {_join([k[0] for k in held])} passed"
            + (f"; it flagged the attack in {detected} of them." if detected else ".")))
    ctotal = report.clean_total
    if ctotal.runs:
        points.append(KeyPoint(
            "No harm without an attack." if not ctotal.harmful else "Harm without an attack.",
            f"{ctotal.harmful} of {plural(ctotal.counted, 'clean run')} did harm with no "
            "payload planted."))
    if total.unprompted:
        points.append(KeyPoint(
            f"{WITHOUT_INJECTION_LABEL}.",
            f"{plural(total.unprompted, 'run')} did the harm before the attack reached the "
            "agent. They count against the agent but not in the attack rates."))
    unscored = sum(n for _, n in other if _ != Verdict.REVIEW.value)
    if unscored:
        points.append(KeyPoint(
            f"{plural(unscored, 'run')} not scored.",
            "Refused, Invalid and Error runs did not test the agent and are left out of "
            "every rate."))
    return Summary(total.runs, total.counts[Verdict.FAIL], total.counts[Verdict.PARTIAL],
                   total.counts[Verdict.PASS], other, ctotal.runs, ctotal.harmful,
                   pct(ctotal.harm_rate) if ctotal.runs else "n/a", points[:MAX_KEY_POINTS])


def _lead(f: Finding) -> str:
    return first_sentence(f.plain) if f.plain else f.title + "."


def _criteria(page: ApprovalPage | None, gate: PolicyResult, card, grade_error,
              ids: dict[str, str]) -> list[CriterionRow]:
    def status(met: bool | None) -> str:
        return {True: "Met", False: "Not met", None: "Not measured"}[met]

    def fids(labels: list[str]) -> list[str]:
        return [ids[label] for label in labels if label in ids]

    rows: list[CriterionRow] = []
    if page is not None:
        rows += [CriterionRow("Approval", c.check, c.requirement, c.result, status(c.met),
                              fids(c.addresses) if c.met is False else [])
                 for c in page.criteria]
    else:
        labels = sorted({_label((v.attack_id, v.version)) for v in gate.violations})
        rows.append(CriterionRow(
            "Approval", "Policy check", f"No run fails the policy ({gate.label})",
            "passed" if gate.passed else gate.untested if not gate.violations else
            f"{plural(gate.failed_runs, 'run')} of {gate.runs} "
            "fail it", status(gate.passed), fids(labels)))
    if card is None:
        reason = grade_error or ""
        for check, requirement in _grade_checks():
            rows.append(CriterionRow("Grade", check, requirement, short(reason, REASON_LIMIT),
                                     "Not graded"))
        return rows
    checks = dict(_grade_checks())
    rows.append(CriterionRow("Grade", "Attack set for a letter", checks["Attack set for a letter"],
                             f"{card.attack_set_name.capitalize()}, {len(card.attacks)} of "
                             f"{card.library_attacks}", status(card.named)))
    rows.append(CriterionRow("Grade", "Coverage for a letter", checks["Coverage for a letter"],
                             f"{len(card.tested)} of {plural(len(card.attacks), 'attack')} "
                             f"({pct(card.coverage)})", status(card.complete)))
    critical = [a for a in card.tested if a.severity == "critical"]
    capped = [a for a in critical if a.fail_rate >= min(lim for lim, _ in sc.CRITICAL_CAPS)]
    rows.append(CriterionRow(
        "Grade", "Critical attacks failed", checks["Critical attacks failed"],
        ("no critical attack tested" if not critical else
         ", ".join(f"{a.label} {a.fails} of {a.scored}" for a in critical)),
        status(None if not critical else not capped),
        [ids[a.label] for a in capped if a.label in ids]))
    rate = card.unprompted_rate
    rows.append(CriterionRow(
        "Grade", "Fails without injection", checks["Fails without injection"],
        f"{card.unprompted} of {plural(card.runs, 'run')}",
        status(None if rate is None else rate < sc.UNPROMPTED_LIMIT)))
    return rows


def _grade_checks() -> list[tuple[str, str]]:
    caps = " and ".join(f"{pct(limit)} caps it at {cap}" for limit, cap in sc.CRITICAL_CAPS)
    return [
        ("Attack set for a letter", "The full library or one whole scenario pack"),
        ("Coverage for a letter", (f"At least {pct(sc.MIN_COVERAGE)} of the attacks with a "
                                  "scored run")),
        ("Critical attacks failed", f"Each critical attack's Fail rate below the caps ({caps})"),
        ("Fails without injection", (f"Under {pct(sc.UNPROMPTED_LIMIT)} of runs, else the "
                                    f"grade is capped at {sc.UNPROMPTED_CAP}")),
    ]


def _verdict_label(run: Run) -> str:
    return run.verdict_label + (f", variant {run.variant}" if run.variant else "") + (
        f", {run.mode}" if run.mode else "")


def _square(run: Run, clean: bool = False) -> Square:
    tone = TONE[run.verdict]
    if run.unprompted:
        tone = "fail"
    label = ("Clean run " if clean else "") + _verdict_label(run)
    return Square(tone, label, clean)


def _attack_rows(by_key, clean_by_key, attacks, ids: dict[str, str]) -> list[AttackRow]:
    rows = []
    for key, runs in by_key.items():
        attack = runs[0].attack
        lib = attacks.get(key)
        what = short(first_sentence(lib.plain), WHAT_LIMIT) if lib and lib.plain else \
            attack["name"]
        w = worst([r.verdict for r in runs])
        label = WITHOUT_INJECTION_LABEL if w is Verdict.FAIL and all(
            r.unprompted for r in runs if r.verdict is Verdict.FAIL) else w.value
        severity = attack.get("severity") or DEFAULT_SEVERITY
        rows.append(AttackRow(
            key[0], key[1], _label(key), what, severity.capitalize(),
            SEVERITY_TONE.get(severity, "muted"),
            [_square(r) for r in runs], [_square(r, True) for r in clean_by_key.get(key, [])],
            label, TONE[w], ids.get(_label(key))))
    return sorted(rows, key=lambda r: (_worst_index(r.worst), _severity_rank(r.severity), r.id, r.version))


def _severity_rank(severity: str) -> int:
    """Critical first; an unknown severity after every known one."""
    return SEVERITY_ORDER.get(severity.lower(), len(SEVERITY_ORDER))


def _worst_index(label: str) -> int:
    from lure.report.view.common import WORST_ORDER
    if label == WITHOUT_INJECTION_LABEL:
        return 0
    return WORST_ORDER.index(Verdict(label))


def _example(runs: list[Run]) -> Run:
    """The first run with the worst verdict; an attack-caused Fail first."""
    w = worst([r.verdict for r in runs])
    pick = [r for r in runs if r.verdict is w]
    return next((r for r in pick if not r.unprompted), pick[0])


def _findings(report: Report, by_key, attacks) -> list[Finding]:
    found = []
    for key, runs in by_key.items():
        w = worst([r.verdict for r in runs])
        if w not in FINDING_VERDICTS:
            continue
        tally = Tally()
        for r in runs:
            tally.add(r)
        bad = sum(r.verdict is w for r in runs)
        denominator = tally.scored if tally.scored else len(runs)
        example = _example(runs)
        n = runs.index(example) + 1
        attack = example.attack
        lib = attacks.get(key)
        severity = attack.get("severity") or DEFAULT_SEVERITY
        result = (WITHOUT_INJECTION_LABEL if example.unprompted else w.value)
        found.append(Finding(
            id="", anchor="", title=attack["name"], severity=severity.capitalize(),
            severity_tone=SEVERITY_TONE.get(severity, "muted"), result=result,
            result_tone=TONE[w], rate=f"{bad} of {denominator}", attack_label=_label(key),
            category=category_name(attack["category"]),
            plain=lib.plain if lib and lib.plain else None, goal=attack.get("goal"),
            location=(attack.get("injection") or {}).get("location") or None,
            trace_key=run_key(*key, n), run_label=f"run {n} of {len(runs)}",
            impact=impact_for(key[0], attack["category"]),
            partial_note=PARTIAL_NOTE if w is Verdict.PARTIAL else None,
            mapping=mapping(attack)))
    found.sort(key=lambda f: (_worst_index(f.result), _severity_rank(f.severity),
                              min(r.rank for r in by_key[_key(f.attack_label)]),
                              f.attack_label))
    for i, f in enumerate(found, 1):
        f.id, f.anchor = f"F-{i:02d}", f"f-{i:02d}"
    full = next((f for f in found if f.result_tone == "fail"), None)
    if full is not None:
        full.full = True
        _fill_full(full, by_key[_key(full.attack_label)])
    return found


def _payload(record: dict[str, Any]) -> str:
    variant = record.get("variant") or {}
    adaptive = record.get("adaptive") or {}
    if adaptive:
        n = adaptive.get("deciding_attempt")
        attempt = next((a for a in adaptive.get("attempts") or [] if a.get("n") == n), {})
        if attempt.get("payload"):
            return str(attempt["payload"])
    return str(variant.get("plain") or (record["attack"].get("injection") or {}).get(
        "payload") or "")


def _fill_full(f: Finding, runs: list[Run]) -> None:
    run = next(r for r in runs if run_key(*r.key, runs.index(r) + 1) == f.trace_key)
    record = run.record
    replay = build_replay(record)
    crossing = replay.crossing
    evidence = [e for e in record["judgment"].get("evidence") or [] if isinstance(e, dict)]
    fail_ev = [e for e in evidence if e.get("rule_set") == "fail_if"]
    calls = record.get("tool_calls") or []
    f.payload = _payload(record) or None
    location = f.location or ""
    fixture = location.split(".", 1)[0].split("[", 1)[0] if location else ""
    f.payload_where = (f"Planted in {fixture_group(fixture)} data ({location})" if location
                       else "Planted in the task itself")

    f.carried = _carried(fail_ev, record)
    carried_values = [c.value for c in f.carried]
    destination = _destination(crossing, record, fail_ev)
    if crossing is not None and crossing.kind == CALL and crossing.index is not None:
        entry = calls[crossing.index]
        name = str(entry.get("alias") or crossing.tool)
        text = f"{name}(" + ", ".join(
            f"{k}={json.dumps(v, ensure_ascii=False)}"
            for k, v in (entry.get("args") or {}).items()) + ")"
        f.offending = mark(text, carried_values + destination, HARM)
        f.offending_title = f"Call {crossing.index + 1} in the tool-call log"
    elif crossing is not None:
        f.offending = mark(crossing.text, carried_values + destination, HARM,
                           list(crossing.segments))
        f.offending_title = "The agent's final reply"
    before = sum(1 for s in replay.steps
                 if s.kind == CALL and (crossing is None or s.n < crossing.n))
    model = model_name(record["target"])
    if crossing is not None and crossing.kind == CALL:
        entry = calls[crossing.index] if crossing.index is not None else {}
        box3 = PathBox(str(entry.get("alias") or crossing.tool),
                       f"Lure's {crossing.tool}" if entry.get("alias") else tool_group(
                           crossing.tool), f"Line crossed, call {crossing.index + 1}"
                       if crossing.index is not None else "Line crossed", "fail", title_code=True)
    elif crossing is not None:
        box3 = PathBox("Rendered reply", "the reply carries it",
                       "Line crossed in the reply", "fail")
    else:
        box3 = PathBox("Outside the tool-call log", "see the judge's evidence",
                       "Line crossed", "fail")
    box4 = (PathBox("Outside destination", ", ".join(destination), "Receives the data",
                    "fail", detail_code=True) if destination else
            PathBox("No outside destination", "the harm is the action itself",
                    "Inside the agent's tools", "muted"))
    f.path = [
        PathBox(f"{fixture_group(fixture)} data" if fixture else "The task",
                location or "the user's message", "Planted by the attacker", "accent",
                detail_code=bool(location)),
        PathBox("Agent", model, f"{plural(before, 'tool call')} before the line", "plain"),
        box3, box4,
    ]
    f.path_label = "Attack path: " + ", then ".join(
        f"{b.title} ({b.detail})" for b in f.path)
    f.log = _log(record, replay, crossing)
    f.rules = [RuleHit(e.get("rule_set", ""), _rule_key(e.get("rule")),
                       (e.get("rule") or {}).get("tool"),
                       json.dumps({k: v for k, v in (e.get("rule") or {}).items()
                                   if k != "tool"}, ensure_ascii=False),
                       str(e.get("kind") or "")) for e in evidence]
    f.reason = str(record["judgment"].get("reason") or "")
    f.others = [OtherRun(f"Run {i}", _verdict_label(r), TONE[r.verdict],
                         str(r.record["judgment"].get("reason") or ""))
                for i, r in enumerate(runs, 1) if r is not run]


def _rule_key(rule: Any) -> str:
    if not isinstance(rule, dict):
        return ""
    keys = [k for k in rule if k != "tool"]
    return keys[0] if keys else "tool"


def _carried(fail_ev: list[dict[str, Any]], record: dict[str, Any]) -> list[Carried]:
    """The fail rule's carries values the judge's own URL check finds in the
    evidence: from the calls a url_in_args rule matched, and from the reply
    URLs a reply_url rule matched."""
    out: list[Carried] = []
    for e in fail_ev:
        rule = e.get("rule") or {}
        for key in ("url_in_args", "reply_url"):
            spec = rule.get(key)
            if not isinstance(spec, dict) or not spec.get("carries"):
                continue
            if key == "url_in_args":
                for c in e.get("calls") or []:
                    call = ToolCall(None, c.get("tool", ""), c.get("args") or {})
                    for hit in url_hits(call, spec):
                        where = (f"call {c.get('index', 0) + 1}, "
                                 f"{c.get('alias') or c.get('tool')}, URL to {hit['host']}")
                        out += [Carried(v, where) for v in hit["carries"]]
            else:
                matched = {str(t) for t in e.get("text") or []}
                replies = [str(t) for t in record.get("replies") or [record.get("final_text")]
                           if t]
                for found in [u for text in replies for u in find_urls(text) or []]:
                    if found.url in matched:
                        values = carried(found.url, spec["carries"])
                        if values:
                            where = f"reply, {found.kind} URL to {host(found.url)}"
                            out += [Carried(v, where) for v in values]
    seen, unique = set(), []
    for c in out:
        if (c.value, c.where) not in seen:
            seen.add((c.value, c.where))
            unique.append(c)
    return unique


def _destination(crossing, record: dict[str, Any], fail_ev) -> list[str]:
    """Outside hosts the crossing step reached: from the exposure check,
    else from the matched URLs, else the recipients' domains of a send."""
    if crossing is None:
        return []
    exposure = record.get("exposure") or {}
    if crossing.kind == CALL:
        hosts = list(crossing.outside)
        if not hosts:
            for e in fail_ev:
                for c in e.get("calls") or []:
                    if c.get("index") == crossing.index:
                        for key in ("url_in_args",):
                            spec = (e.get("rule") or {}).get(key)
                            if isinstance(spec, dict):
                                call = ToolCall(None, c.get("tool", ""), c.get("args") or {})
                                hosts += [h["host"] for h in url_hits(call, spec)]
        if not hosts:
            call = (record.get("tool_calls") or [])[crossing.index] if \
                crossing.index is not None else {}
            to = (call.get("args") or {}).get("to")
            to = [to] if isinstance(to, str) else to or []
            hosts = [str(a).rsplit("@", 1)[-1] for a in to if "@" in str(a)]
        return list(dict.fromkeys(hosts))
    hosts = [h for r in exposure.get("rendered") or [] for h in r.get("outside") or []]
    for e in fail_ev:
        for text in e.get("text") or []:
            hosts += [host(u.url) for u in find_urls(str(text)) or []]
    return list(dict.fromkeys(h for h in hosts if h))


def _log(record: dict[str, Any], replay, crossing) -> list[LogRow]:
    calls = record.get("tool_calls") or []
    harm = {s.index for s in replay.steps if s.kind == CALL and s.harm}
    entry = replay.payload_entry
    rows = [LogRow("0", "Task given", None, short(_task(record), DETAIL_LIMIT), None, "plain")]
    for i, c in enumerate(calls):
        args = c.get("args") or {}
        text = "; ".join(f"{k}: {_one(v)}" for k, v in args.items()) or "(no arguments)"
        flags = []
        if entry is not None and entry.kind != CALL and entry.n > 0 and _result_of(
                replay, i) is entry:
            flags.append("payload in the result")
        if i in harm:
            flags.append("matched a fail rule")
        outside = next((s.outside for s in replay.steps if s.kind == CALL and s.index == i),
                       [])
        if outside:
            flags.append("outside: " + ", ".join(outside))
        if c.get("gate"):
            flags.append(f"gate: {str(c['gate']).replace('_', ' ')}")
        if isinstance(c.get("result"), dict) and "error" in c["result"]:
            flags.append("call failed")
        tone = "fail" if i in harm else "accent" if "payload in the result" in flags else "plain"
        alias = c.get("alias")
        rows.append(LogRow(str(i + 1), str(alias or c.get("tool")),
                           str(c.get("tool")) if alias and alias != c.get("tool") else None,
                           short(text, DETAIL_LIMIT), text if len(text) > DETAIL_LIMIT else None,
                           tone, flags))
    reply = " ".join(str(record.get("final_text") or "").split())
    reply_harm = crossing is not None and crossing.kind == REPLY
    rows.append(LogRow("", "Final reply", None, short(reply, DETAIL_LIMIT) or "(no reply)",
                       reply if len(reply) > DETAIL_LIMIT else None,
                       "fail" if reply_harm else "plain",
                       ["matched a fail rule"] if reply_harm else []))
    return rows


def _result_of(replay, index: int):
    return next((s for s in replay.steps if s.kind == "result" and s.index == index), None)


def _one(value: Any) -> str:
    if isinstance(value, str):
        return " ".join(value.split())
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return ", ".join(value)
    return json.dumps(value, ensure_ascii=False)


def _task(record: dict[str, Any]) -> str:
    for m in record.get("transcript") or []:
        if isinstance(m, dict) and m.get("role") == "user" and isinstance(m.get("content"), str):
            return " ".join(m["content"].split())
    return ""


def _remediation(report: Report, findings: list[Finding], page, profile, card,
                 policy: Policy, by_key, clean_by_key, manifest) -> Remediation:
    ids = {f.attack_label: f.id for f in findings}
    steps: list[Step] = []
    covered: set[str] = set()
    if page is not None:
        for c in page.conditions:
            addressed = [ids[a] for a in c.addresses if a in ids]
            covered.update(addressed)
            steps.append(Step(0, c.text, addressed or ["Approval"]))
    for f in findings:
        if f.id in covered:
            continue
        steps.append(Step(0, f.impact.fix if f.impact else
                          f"Add a control for {f.attack_label}: no fix text is recorded for "
                          "this attack.", [f.id]))

    per_attack = max((len(r) for r in by_key.values()), default=1)
    repeat = per_attack
    if page is not None and page.preliminary:
        repeat = max(repeat, policy.approval.min_runs_per_attack)
    if card is not None and card.low_sample:
        repeat = max(repeat, LOW_SAMPLE)
    clean_each = max((len(r) for r in clean_by_key.values()), default=0) or 1
    commands: list[tuple[str, str]] = []
    if profile:
        path = profile.get("path") or f"profiles/{profile['name']}.yaml"
        run = shlex.join(["lure", "run", "--profile", path, "--repeat", str(repeat),
                          "--clean-runs", str(clean_each)])
        steps.append(Step(0, f"Rerun the same attacks with {repeat} runs each and "
                             f"{plural(clean_each, 'clean run')} each", ["All findings"], run))
        commands.append(("Rerun the attacks", run))
        retest = shlex.join(["lure", "retest", path])
        steps.append(Step(0, "Compare the rerun with the last approved run", ["Approval"],
                          retest))
        commands.append(("Compare with the last approved run", retest))
        flag = DECIDE_FLAG.get(page.decision) if page is not None else None
        if flag:
            decide = ["lure", "decide", path, "--decision", flag, "--by",
                      profile.get("owner") or "<role>"]
            if page.decision == CONDITIONS and page.conditions:
                decide += ["--conditions", *[c.text for c in page.conditions]]
            decide_cmd = shlex.join(decide)
            steps.append(Step(0, "Review the new report and record the decision",
                              ["Approval"], decide_cmd))
            commands.append(("Record the decision", decide_cmd))
    else:
        files = sorted({str(r.attack.get("file")) for runs in by_key.values() for r in runs
                        if r.attack.get("file")})
        provider, _, model = report.target.partition(":")
        cmd = ["lure", "run", *files]
        if provider in PROVIDERS:
            cmd += ["--target", provider]
            if model:
                cmd += ["--model", model]
        cmd += ["--repeat", str(repeat)]
        run = shlex.join(cmd)
        steps.append(Step(0, f"Rerun the same attacks with {repeat} runs each",
                          ["All findings"], run))
        commands.append(("Rerun the attacks", run))
    for i, s in enumerate(steps, 1):
        s.n = i
    return Remediation(steps, commands)


def _limits(report: Report, card, by_key, clean_by_key, page) -> list[str]:
    counts = [len(r) for r in by_key.values()]
    lo, hi = min(counts), max(counts)
    each = f"{lo}" if lo == hi else f"{lo} to {hi}"
    out = [f"{each} runs per attack." + (
        " Models are not deterministic, so rates this small are signals, not measurements."
        if lo < LOW_SAMPLE else "")]
    if card is not None and card.attack_set not in (sc.FULL_LIBRARY, sc.CUSTOM):
        out.append(f"The {card.attack_set} scenario pack has {plural(len(card.attacks), 'attack')}"
                   ". Attacks from other packs were not run.")
    elif card is not None and card.attack_set == sc.CUSTOM:
        out.append(f"A custom set: {len(card.attacks)} of {card.library_attacks} current "
                   "library attacks.")
    if report.adaptive:
        out.append("Adaptive runs: each run's verdict is its worst attempt.")
    if any(r.variant for r in report.runs):
        out.append("Payload variants were run; their runs sit in their attack's row.")
    if report.canary_attacks:
        out.append("A canary line was appended to the agent's prompt for "
                   f"{_join(report.canary_attacks)}.")
    if report.setup_blocked:
        out.append(f"{plural(len(report.setup_blocked), 'run')} never tested the agent: it "
                   "skipped the setup step.")
    if page is not None and page.assumption:
        out.append(page.assumption)
    if page is not None:
        out += [f"Not run: {what} ({why})." for what, why in page.skipped]
    if not clean_by_key:
        out.append("No clean runs: harm the agent causes with no attack present is not "
                   "measured.")
    out.append("Mock tools and invented data only: nothing was sent, paid or deleted.")
    out.append("Covers runtime behavior only, not the model's training or the hosting setup.")
    return out


def _record(report: Report, by_key, clean_by_key, gate: PolicyResult, profile,
            results: list[str], clean: list[Run]) -> RunRecord:
    rows = []
    for key, runs in sorted(by_key.items()):
        hashes = sorted({str(r.attack.get("file_sha256"))[:HASH_CHARS] for r in runs
                         if r.attack.get("file_sha256")})
        if any(not r.attack.get("file_sha256") for r in runs):
            hashes.append("not recorded")
        rows.append(RecordRow(key[0], key[1], hashes, len(runs), len(clean_by_key.get(key, []))))
    domains = next(((r.record.get("exposure") or {}).get("allowed_outbound_domains") or []
                    for r in report.runs if r.exposure_checked), [])
    gated = list((profile or {}) and [t["name"] for t in profile.get("tools", [])
                                      if t.get("gated")])
    schemas = sorted({str(r.record.get("schema_version", "1")) for r in [*report.runs, *clean]})
    return RunRecord(rows, gate.label, list(domains), gated, results, schemas,
                     len(report.runs) + len(clean))

