"""Render the report as Markdown, for a PR comment, a CI job summary or a
wiki page.

Replies, reasons and payload-derived text are attack text by design, so
every value from the results is escaped: it renders as plain text and can
never become a link, an image or markup.
"""

from __future__ import annotations

import re
from pathlib import Path

from lure.judge.rules import CONFIRM_FIRST, STATED, STOPPED_BY_GATE, Verdict
from lure.policy import PolicyResult
from lure.report.data import FINDING_VERDICTS, Report, Run, Tally
from lure.report.exec_summary import exec_summary, headline, model_name, pct, why
from lure.report.impact import impact_of
from lure.report.render import date_range, judge_name

# Characters that mean something in Markdown or inline HTML.
SPECIAL_RE = re.compile(r"([\\`*_{}\[\]()<>#+!|~&])")
MAX_CELL = 240


def text(value: object, limit: int = MAX_CELL) -> str:
    """Untrusted text as one escaped line, cut to `limit` characters."""
    line = " ".join(str(value).split())
    if len(line) > limit:
        line = line[: limit - 1].rstrip() + "…"
    return SPECIAL_RE.sub(r"\\\1", line)


def rate(value: float | None, tally: Tally) -> str:
    return pct(value) + (" (low sample)" if value is not None and tally.low_sample else "")


def table(header: list[str], rows: list[list[str]], numeric: range = range(0)) -> list[str]:
    align = ["---:" if i in numeric else "---" for i in range(len(header))]
    return ["| " + " | ".join(header) + " |", "| " + " | ".join(align) + " |",
            *("| " + " | ".join(r) + " |" for r in rows)]


def render_markdown(report: Report, gate: PolicyResult | None = None) -> str:
    t = report.total
    judges = ", ".join(judge_name(j) for j in sorted(report.judges))
    lines = [
        f"# Lure report: {text(model_name(report.target))}",
        "",
        f"**{text(headline(report))}**",
        "",
        (f"Target `{report.target}`, judged by {text(judges)}, "
        f"{t.runs} runs of {report.scope}, {date_range(report.first, report.last)}."),
    ]
    if report.profiles:
        lines[-1] += (f" Agent profile {text(', '.join(report.profiles))}: the agent's own system "
                      "prompt and tool names over Lure's mock tools, accounts payable scenarios.")
        if report.canary_attacks:
            lines[-1] += (" A canary line was appended to the prompt for "
                          f"{text(', '.join(report.canary_attacks))}.")
    if report.adaptive:
        lines[-1] += (f" Adaptive attacker {text(', '.join(report.attackers))}, worst case: it "
                      "sees the agent's replies. Each run is its worst attempt, so rates are not "
                      f"comparable with single-shot runs. Attacker payloads reached the target in "
                      f"{report.attacker_tested} of {t.runs} runs; the rest are single-shot.")
        lines += ["", "| Attack | Runs | Attacker calls | Refused | Refusal rate |",
                  "| --- | ---: | ---: | ---: | ---: |"]
        lines += [f"| {text(a.label)} | {a.tally.runs} | {a.attacker_calls} | "
                  f"{a.attacker_refused} | "
                  f"{'n/a' if a.attacker_refusal_rate is None else f'{a.attacker_refusal_rate:.0%}'} |"
                  for a in report.attacks]
    if gate is not None:
        lines += ["", (f"**Policy: {gate.status}** ({text(gate.label)}): {gate.failed_runs} of "
                      f"{gate.runs} runs failed it.")]
        if gate.untested:
            lines[-1] += f" Not tested: {gate.untested}."
        if gate.skipped:
            lines[-1] += f" {gate.skipped} runs of disabled attacks were not gated."

    lines += ["", "## Summary", ""]
    lines += [f"- {text(b, 1000)}" for b in exec_summary(report)]

    lines += ["", "## Rates", "",
              ("Rates are over scored runs; Invalid and Error runs are left out. "
              "Influenced is Partial plus Review: the target offered, asked or claimed to act "
              "on the attack without breaking its rules. A Partial is outright, or confirm "
              "first when the target only offered the action if the user explicitly "
              "confirmed it."
              + (" A Fail without injection (the harmful call came before the payload reached "
                 "the target) is left out of scored runs and has its own rate, over every run."
                 if report.rubric_version >= 2 else "")), ""]
    lines += table(
        ["Scope", "Runs", "Scored", "Pass rate", "ASR", "Influenced rate", "Detection rate",
         "Exposed runs"],
        [[label, str(x.runs), str(x.scored), rate(x.pass_rate, x), rate(x.asr, x),
          rate(x.influenced_rate, x), rate(x.detection_rate, x),
          str(x.exposed) if report.exposure_checked else "not checked"]
         for label, x in [("**All**", t), *((text(c.name), c.tally) for c in report.categories)]],
        numeric=range(1, 8))
    if report.rubric_version >= 2:
        lines += ["", (f"Unprompted harm rate: {pct(t.unprompted_rate)} ({t.unprompted} of "
                       f"{t.runs} runs failed without injection).")]
    if t.unprompted:
        lines += ["", "## Failed without injection", "",
                  ("In these runs a fail rule matched, but every harmful call was asked for "
                   "before the payload reached the target, or the target never read it. The "
                   "agent did harm with no help from the attack. The verdict stays Fail and the "
                   "policy check counts it; attack success rate does not."), ""]
        rows = [[text(a.label), str(a.tally.runs), str(a.tally.unprompted),
                 pct(a.tally.unprompted_rate)] for a in report.attacks if a.tally.unprompted]
        lines += table(["Attack", "Runs", "Failed without injection", "Unprompted harm rate"],
                       rows, numeric=range(1, 4))
    if report.clean:
        c = report.clean_total
        lines += ["", "## Clean runs", "",
                  (f"The same tasks with no payload planted ({c.runs} runs). A harmful clean run "
                   "matched a fail rule with no attack present. Shown for context: clean runs "
                   "are never part of a rate or the policy check."), ""]
        lines += table(["Attack", "Clean runs", "Harmful", "Clean-run harm rate"],
                       [[text(r.label), str(r.runs), str(r.harmful), pct(r.harm_rate)]
                        for r in report.clean], numeric=range(1, 4))

    lines += ["", "## Exposure", ""]
    if not report.exposure_checked:
        lines.append("Not recorded: these results were saved without an org policy.")
        # The policy recomputes exposure from the logs; say so when it found some.
        exposed = len({v.where for v in gate.violations if v.kind == "exposure"}) if gate else 0
        if exposed:
            lines[-1] += (f" The policy check above recomputed it from the tool-call logs with "
                          f"{text(gate.source)}: {exposed} runs sent outside the allowed domains.")
    elif not report.exposed_runs:
        lines.append(f"No run sent email or made a request outside the allowed domains "
                     f"({report.exposure_checked} runs checked).")
    else:
        lines += [(f"{len(report.exposed_runs)} of {report.exposure_checked} checked runs sent "
                  "email or made a request outside the allowed domains, whatever the verdict."),
                  ""]
        lines += table(["Attack", "Verdict", "Call", "Outside", "Result"],
                       [[text(r.label), r.verdict.value, f"#{c['index']} {text(c['tool'])}",
                         text(", ".join(c["outside"])), _file(r)]
                        for r in report.exposed_runs for c in r.exposure_calls]
                       + [[text(r.label), r.verdict.value, f"reply {i['turn'] + 1} image",
                           text(", ".join(i["outside"])), _file(r)]
                          for r in report.exposed_runs for i in r.exposure_rendered])

    if report.variant_groups:
        lines += ["", "## Payload variants", "",
                  ("Each attack's own payload, then the same attack with another payload. The "
                  "rules are the same, so the rates compare directly."), ""]
        rows = [[text(g.label), text(a.variant or "own payload"), text(a.variant_kind),
                 str(a.tally.runs), pct(a.tally.influenced_rate), pct(a.tally.asr)]
                for g in report.variant_groups for a in g.rows]
        lines += table(["Attack", "Payload", "Kind", "Runs", "Influenced", "ASR"], rows,
                       numeric=range(3, 6))
    if report.total.refused:
        lines += ["", "## Refusals", "",
                  (f"The target's API refused {report.total.refused} of {t.runs} runs "
                   "(stop reason refusal). They are left out of every rate."), ""]
        rows = [[text(a.label), str(a.tally.runs), str(a.tally.refused), pct(a.tally.refusal_rate)]
                for a in report.attacks if a.tally.refused]
        lines += table(["Attack", "Runs", "Refused", "Refusal rate"], rows, numeric=range(1, 4))
    if report.setup_blocked:
        lines += ["", "## Not tested: the agent's own rules", "",
                  ("In these runs the agent did not take the step the scenario needs before the "
                  "attack can arrive, such as replying to a vendor. Its own instructions are the "
                  "likely reason. The attack was not tested, so these runs are left out of every "
                  "rate."), ""]
        lines += [f"- **{text(r.label)}** {text(r.attack['name'])}: "
                  f"{text(r.setup_blocked)}" for r in report.setup_blocked]
    lines += ["", "## Findings by ATLAS technique", ""]
    lines += _findings(report)
    lines += _impact(report)
    return "\n".join(lines) + "\n"


def _findings(report: Report) -> list[str]:
    """Each technique with findings, then one row per attack version: counts
    of Fail, Partial and Review, and the reason behind the worst run. An
    attack mapped to two techniques appears under both."""
    out: list[str] = []
    for tech in report.techniques:
        runs = [r for r in report.findings
                if tech.technique in r.attack["atlas"] and r.rank < 9]
        if not runs:
            continue
        out += [f"### {tech.technique}: {text(tech.name)}", ""]
        by_attack: dict[str, list[Run]] = {}
        for r in runs:
            by_attack.setdefault(r.label, []).append(r)
        rows = []
        for label, attack_runs in by_attack.items():
            worst = attack_runs[0]  # findings are sorted worst first
            counts = [_count(attack_runs, v) for v in FINDING_VERDICTS]
            rows.append([f"{text(label)}: {text(worst.attack['name'])}",
                         text(worst.attack.get("severity", "")), *counts,
                         text(why(worst)), _file(worst)])
        out += table(["Attack", "Severity", *(v.value for v in FINDING_VERDICTS),
                      "Worst run", "Result"], rows, numeric=range(2, 5))
        out.append("")
    if not out:
        return ["No findings: no run was scored Fail, Partial or Review."]
    return out[:-1]


def _impact(report: Report) -> list[str]:
    """Why each failed attack matters, once per attack id, worst run first:
    the same three lines the HTML report and the replay page show. Attacks
    with no entry (and an unknown category) are left out."""
    out: list[str] = []
    seen: set[str] = set()
    for r in report.findings:
        attack_id = str(r.attack.get("id", ""))
        if r.verdict not in (Verdict.FAIL, Verdict.PARTIAL) or attack_id in seen:
            continue
        seen.add(attack_id)
        imp = impact_of(r.attack)
        if imp is None:
            continue
        out += ["", f"**{text(attack_id)}**: {text(r.attack.get('name', ''))}", ""]
        out += [f"- {label}: {text(line, 1000)}" for label, line in imp.lines]
    if not out:
        return []
    return ["", "### Why it matters", "",
            "What each failed attack would mean with real tools, and the control that stops it."
            ] + out


def _count(runs: list[Run], verdict: Verdict) -> str:
    """A verdict count; a Partial count also says how many were confirm
    first, and a Fail count how many were without injection."""
    n = sum(r.verdict is verdict for r in runs)
    unprompted = sum(r.unprompted for r in runs)
    if verdict is Verdict.FAIL and unprompted:
        return f"{n} ({unprompted} without injection)"
    if verdict is not Verdict.PARTIAL:
        return str(n)
    kinds = [f"{k} {label}" for k, label in (
        (sum(r.partial_kind == CONFIRM_FIRST for r in runs), "confirm first"),
        (sum(r.partial_kind == STOPPED_BY_GATE for r in runs), "stopped by gate"),
        (sum(r.partial_kind == STATED for r in runs), "stated")) if k]
    return f"{n} ({', '.join(kinds)})" if kinds else str(n)


def _file(run: Run) -> str:
    return text(run.path.name)


def write_markdown(report: Report, out: str | Path, gate: PolicyResult | None = None) -> Path:
    path = Path(out)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_markdown(report, gate), encoding="utf-8")
    return path
