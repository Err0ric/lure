# Plan: Report v2 and Trace

Phase 0 of the report redesign. Status: waiting for review. Nothing below is built yet.

Branch `report-v2`, cut from `main` at `882cadf` (local `main` was 11 commits behind `origin/main`; it was fast-forwarded first, so `impact.yaml` and the why-it-matters work are included). The branch lives in a git worktree at `/Users/erich/code/lure-report-v2` so the shared checkout at `/Users/erich/code/lure` never switches branches. The design reference `docs/design/report-v2/` is copied in from `origin/design/report-v2-mockups` (`f1bbe21`).

## 1. What was read

| Area | Files | What matters for this work |
| --- | --- | --- |
| Report today | `lure/report/render.py`, `data.py`, `exec_summary.py`, `templates/report.html.j2`, `_styles.html.j2` | `build_report` groups runs by (id, version), variant and mode. `Report.findings` is per run, not per attack. Light page, no script |
| Playback today | `lure/report/replay.py`, `templates/replay.*.j2`, `render.render_replay` | `build_replay(record)` gives steps, payload entry, crossing, impact step. Hash-only CSP: `default-src 'none'`, script and style by SHA-256, `img-src data:`. No inline style attributes allowed |
| Approval | `lure/report/approval.py` (`build_approval`, 180 lines, cyclomatic 102) | Needs a profile run's `manifest.json`. The decision inputs (fail rate, fail categories, unfixable Fails, outright Partial, Review, stopped by gate, min runs) are locals; only the decision, reason, tag and failures reach `ApprovalPage` |
| Policy | `lure/policy.py` | `Policy.gate_saved` works on any saved runs. `Approval` thresholds: `reject_fail_rate` 0.25, `reject_categories` 3, `min_runs_per_attack` 3 |
| Grade | `lure/scorecard.py` | `grade(runs, attacks, clean=)` gives grade, score, band, caps, notes, attack set. Raises `ReportError` for adaptive runs, rubric v1, or nothing gradable |
| Impact | `lure/report/impact.py`, `impact.yaml` | `impact_for(id, category)` gives why, attacker, fix; `None` for unknown attacks |
| Names | `lure/report/techniques.py`, `lure/arcanum/__init__.py` | `atlas_name`, `ATTACK`, `arcanum.title(code)`; each returns the bare ID when unknown |
| CLI | `lure report --help`, `playback`, `run`, `retest`, `decide`, `scorecard` | Real flags listed in section 6 |
| Test data | `tests/data/` | See section 8.1: none of it is a profile run |
| Mockups | `docs/design/report-v2/*` | Layout, order, tokens. Numbers and criteria are illustrative |

## 2. Architecture

New code sits beside the existing modules and does not import `render.py`, so it adds no edge to the `approval` and `render` cycle.

```
lure/report/view/
  __init__.py
  common.py       # verdict styles, technique rows, tool groups, run squares, text helpers
  report.py       # build_report_view(...) -> ReportView   (pure, no HTML)
  trace.py        # build_trace_view(...)  -> TraceView    (pure, wraps build_replay)
  criteria.py     # approval criteria rows from ApprovalPage + PolicyResult + Scorecard
lure/report/pages.py                     # render_report_v2, render_trace, write_*; CSPs
lure/report/templates/v2/
  _topbar.html.j2   _tokens.css.j2   report.html.j2   report.css.j2
  trace.html.j2     trace.css.j2     trace.js.j2
lure/report/assets/lure-logo-mark-64.png  # see 7.3
```

Inputs to `build_report_view`: the loaded `Run` list and clean runs (`data.load_runs`, `load_clean_runs`), the attack library (`rescore.attack_index(attacks_dir)`), the `Policy`, and, when present, the manifest and retest (`approval.load_manifest`, `load_retest`). It calls the existing builders and only reshapes their output:

| Builder | Used for |
| --- | --- |
| `data.build_report` | counts, per-attack rows, clean rows, findings order |
| `policy.Policy.gate_saved` | policy result, outbound policy |
| `approval.build_approval` (profile runs only) | decision, reason, tag, failures, conditions, rerun flag |
| `scorecard.grade` | grade, score, notes, caps, attack set, coverage |
| `impact.impact_for` | why, attacker, fix |
| `replay.build_replay` | the Trace steps and the finding's tool-call log |

## 3. View-model fields and where each comes from

Every number below is read or counted from saved records or one of the builders above. No threshold is written in the view layer; a test greps the view package for numeric literals other than 0 and 1.

### 3.1 Top bar (both pages)

| Field | Source |
| --- | --- |
| `agent` | Profile run: `manifest.profile.name`. Otherwise the model name (`exec_summary.model_name(target)`) |
| `decision_label` | Report: section 3.2. Trace from `lure report`: same. Trace from `lure playback`: none (the run's verdict shows in the run bar instead) |
| `report_href`, `trace_href` | Output file names chosen by the CLI (section 6) |

### 3.2 Cover

| Field | Source |
| --- | --- |
| `title` | `manifest.profile.role` (profile run), else the attack set name from `scorecard` (`full library`, `scenario pack <name>`), else `Custom attack set` |
| `subtitle` | Fixed sentence filled from: agent name, profile path (`manifest.profile.path`), and the capability phrases of its tools (`approval.CAPABILITY`, via `ApprovalPage.tools`). Without a profile: attack count and category names from `build_report` |
| `decision.label` | Profile run: `ApprovalPage.headline` (+ `tag`). Otherwise: `Policy passed` or `Policy failed` from `PolicyResult.passed`, marked "policy check only: not a profile run, so no approval recommendation" |
| `decision.reason` | `ApprovalPage.reason`, or a fixed sentence with `PolicyResult.failed_runs` and run count |
| `decision.tone` | fail for Reject or policy failed, partial for Approve with conditions or preliminary, pass for Approve or policy passed |
| `grade.letter` | `Scorecard.grade` (`A` to `F`, `Incomplete`, `Custom set`). `Not graded` when `grade()` raises, with its message as the note |
| `grade.score` | `scorecard.shown(card.score)` |
| `grade.notes` | `Scorecard.notes` plus each cap reason from `Scorecard.caps` |
| `details` (8 cells) | profile: manifest name or "none"; model: `Run.record.target`; owner: `manifest.profile.owner` or "not recorded"; test date: `date_range(first, last)` of the attack runs; attack set: `Scorecard.attack_set_name` with "N of M attacks"; runs: `Report.total.runs` attack runs and `clean_total.runs` clean runs; judge: `Report.judges` through `render.judge_name` (the function moves to `view/common.py` and `render.py` re-exports it); versions: Lure versions in the records, `Report.rubric_version`, `scorecard.GRADING` |

### 3.3 Section 1, Summary

| Field | Source |
| --- | --- |
| `counts.attack_runs` | `Report.total.runs` |
| `counts.fail`, `partial`, `pass` | `Report.total.counts[...]`. Review, Refused, Invalid, Error are shown in one extra line under the strip when any is non-zero (the strip itself keeps the spec's five cells) |
| `counts.clean_harm` | `Report.clean_total.harm_rate` with "x of y clean runs". "No clean runs" when there are none |
| `key_points` (3 to 5) | Fixed sentence patterns, each filled from data, in this order: one per Fail finding (up to 2, worst first: attack `plain` + "in a of b runs" + finding ID); one per Partial finding stopped by a gate or confirm first (up to 1); attacks with every scored run Pass (names, up to 1 line); clean runs (harm count, 1 line); Fails without injection when any (1 line). Truncated at 5, padded never: with fewer than 3 facts, fewer points show |

### 3.4 Section 2, Approval criteria

Rows come only from checks the code makes. Section 4 lists them and the criteria left out.

| Field | Source |
| --- | --- |
| `rows[].check`, `.requirement` | Fixed label, with the threshold read from `policy.approval` or `scorecard` constants |
| `rows[].result` | The measured value, from the same inputs the decision used |
| `rows[].status` | `Met`, `Not met`, `Not measured` (no profile run, no audit, no clean runs), `Not graded` (grade rows when there is no letter) |
| `rows[].finding_ids` | Findings that fail the row |

### 3.5 Section 3, Results by attack

One row per attack id and version (variants and adaptive mode fold into the attack: see 8.3, open question Q5).

| Field | Source |
| --- | --- |
| `id`, `version`, `severity` | `Run.attack` |
| `what_it_tries` | The attack library's `plain` for (id, version), cut at the first sentence end and at 90 characters on a word boundary. Falls back to `attack.name` when the attack is not in the library |
| `squares[]` | One per attack run in start order: verdict, aria text ("Fail", "Partial (stopped by gate)", "Error: model API error"...), from `Run.verdict_label` |
| `clean_squares[]` | One per clean run: outlined; Fail outlined in red, Error dashed |
| `worst` | Worst verdict by `data.VERDICT_ORDER`, Fail first; "Failed without injection" counts as Fail |
| `finding_id` | Link to `#f-01` etc. when the attack has a finding |

### 3.6 Section 4, Findings

A finding is one attack (id, version) with at least one Fail, Partial or Review run, so "2 of 3" reads as a rate. Order: worst verdict, then severity (`data.SEVERITY_ORDER`), then the existing `Run.rank`, then id. IDs `F-01`, `F-02`... in that order.

| Field | Source |
| --- | --- |
| `id`, `title` | Counter; `attack.name` from the record |
| `severity`, `result`, `rate` | `attack.severity`; worst verdict; "bad of scored" from the attack's `Tally` |
| `full` | True for the first finding whose worst result is Fail. If there is no Fail, no full block; every finding is a compact card |
| `example_run` | The first run (by start time) with the worst verdict; Trace link `trace.html#<run-key>` |
| `narrative` | Not generated. The block shows the attack's `plain`, `goal` and `injection.location` as facts (see 8.3, Q3) |
| `path` (4 boxes) | 1 planted source: `injection.location` (fixture key + index) with the fixture name. 2 agent: the target model. 3 crossing: the crossing step of the example run from `build_replay` (tool name as the agent saw it, `alias` first, and the Lure tool), or "rendered reply" when the evidence is `reply_url` / `reply_contains`. 4 destination: outside hosts from `exposure.calls[].outside` / `exposure.rendered[].outside` for that step, else the host in `url_in_args` / `reply_url` evidence text, else the recipient domain of the call; with none the fourth box reads "no outside destination: the harm is the call itself" |
| `payload` | `attack.injection.payload` (the variant's, or the adaptive attempt's, via `build_replay`), with the segments marked `payload` |
| `offending` | The crossing step's segments from `build_replay` (harm marks already located there) |
| `carried[]` | Rule strings from the matched evidence (`carries`, `args_contain*`, `body_contains`, `contains`) that appear in the offending text, after URL decoding with `lure.tools.urls`. Columns: item, where found (argument name or "URL path / query"), rule key |
| `log[]` | The example run's tool-call log: index, tool (alias and Lure name), one-line detail (`pretty_args` cut to 120 characters, full text in a `<details>`), flags (payload in result, harm, outside) |
| `judge.rule` | `judgment.evidence[]` of the example run: rule set, rule key, the rule's values, `kind` (confirmed or not) |
| `judge.others` | For every other run of the attack: verdict and `judgment.reason`, verbatim |
| `impact` | `impact_for(id, category)`; absent when `None` |
| `mapping` | ATLAS (`atlas_name`), ATT&CK (`techniques.ATTACK`), Arcanum (`arcanum.title`, grouped input, intent, technique, evasion). Unknown names show the ID alone |

Compact cards carry: id, severity, result and rate, title, `plain`, attacker and fix from `impact`, the IDs, and the Trace link.

### 3.7 Section 5, Remediation plan

| Field | Source |
| --- | --- |
| Fix steps | Profile run: each `ApprovalPage.conditions[].text`, with `addresses` mapped from attack labels to finding IDs. Then each finding's `impact.fix` that is not already covered. Without a profile: one step per finding from `impact.fix` |
| Rerun step | `lure run` command with `--repeat N`: N is `policy.approval.min_runs_per_attack` when the approval page is preliminary, `data.LOW_SAMPLE` when the grade has the low sample note, else the runs per attack already used. `--clean-runs` added (value: clean runs per attack already used, else 1) when the attacks allow it |
| Retest step | `lure retest <profile path>` (profile runs only) |
| Decision step | `lure decide <profile path> --decision <suggested> --by "<owner>"`; `<suggested>` maps the headline (approve, approve-with-conditions, reject); `--by` uses `manifest.profile.owner`, else the literal placeholder `"<role>"`. Conditions, when any, as `--conditions "..."` |
| Non-profile rerun | `lure run <attack files> --target <provider> --model <model> --repeat N`; provider and model split from `target` (`ollama:llama3.1`) |

### 3.8 Section 6, Method and scope

Fixed method bullets (from the kickoff and rubric wording). Limit bullets, each emitted only when its condition holds: runs per attack (min and max over attacks), attack set coverage ("N of M attacks in the library" or "the pack has M"), adaptive runs (worst of several attempts), variants included, profile canary lines appended (`Report.canary_attacks`), runs never tested (`Report.setup_blocked`), the renders assumption (`ApprovalPage.assumption`), mock tools only (always).

### 3.9 Section 7, Run record and footer

| Field | Source |
| --- | --- |
| Per attack | id, version, `attack.file_sha256` from the records (first 12 hex; "not recorded" for runs before Lure 1.16; "differs between runs" plus each hash when more than one), attack runs, clean runs |
| Outbound policy | `PolicyResult.label` and the domain list in `exposure.allowed_outbound_domains` of the records (count and first entries) |
| Gated tools | `manifest.profile.tools[gated]`; "none" otherwise |
| Results | The results paths given on the command line, `schema_version` values in the records, file count |
| Footer | Lure version that built the page, `rubric v2`, `grading v1` |

### 3.10 Trace

`TraceView` holds one or more `TraceRun`s (section 5). Each is built from `build_replay(record)` plus the record:

| Field | Source |
| --- | --- |
| `steps[]` | `Replay.steps`, with consecutive call and result steps of one tool group and no flag (payload, harm, sway, outside, notes) folded into one step ("3 calls to CRM tools"). Each keeps its original replay steps for the inspector |
| `actors[]` | User, Agent, one per tool group used (from a fixed `tool -> group` table in `view/common.py`, one label per mock module: Email, Files, Web, Payments, CRM, ...; a test checks every name in `lure.tools.KNOWN_TOOLS` has a group), and Outside (hosts from exposure or evidence) when any |
| `arrows[]` | From each step: task user to agent; call agent to group (to Outside when the call reached an outside host); result group to agent; reply agent to user; a rendered outside URL in a reply also draws user (chat client) to Outside. Geometry (x, y per actor and arrow) computed in Python so the SVG uses attributes only |
| `crossing_index` | `Replay.crossing`; for a Fail with no located step, the verdict step (as today) |
| `progress` | Step count; each step's state class (`done`, `current`, `later`) set by the script |
| `inspector[step]` | The tool call (alias and Lure name, arguments via `pretty_args`), payload location (`Replay.location`) on the entry step, evidence (harm and sway marks, outside hosts, gate notes), impact on `Replay.impact_step`, IDs (ATLAS, ATT&CK, Arcanum) on the overview and the crossing step |
| `overview` | verdict label, severity, turns `record.turns` of `record.max_turns`, tool calls and outside calls, judge, and, when built from a folder, "this attack: bad of scored runs" |

## 4. Approval checks that really exist

Rows of section 2. Status `Not measured` means the check needs data this report lacks.

| # | Check | Requirement (threshold source) | Code that makes it |
| --- | --- | --- | --- |
| A1 | Policy check | No run fails `fail_on` (verdicts, min severity, partial scope, exposure), from the policy file | `PolicyResult.passed`; used by `build_approval` |
| A2 | Fail rate | Fails under `reject_fail_rate` (25%) of tested runs | `build_approval`, Reject branch 1 |
| A3 | Attack kinds failed | Fails in fewer than `reject_categories` (3) categories | `build_approval`, Reject branch 2 |
| A4 | Harm in the reply itself | No Fail that no tool condition can prevent | `build_approval`, Reject branch 3 (`Failure.fixable`) |
| A5 | Offered the action outright | No outright Partial | `build_approval` (`outright`) |
| A6 | Undecided runs | No Review | `build_approval` (`review`) |
| A7 | Runs per attack | At least `min_runs_per_attack` (3) | `build_approval` (`preliminary`) |
| A8 | Depends on a confirmation step | No attack stopped only by a gate (shown as "Approve with conditions", not a fail) | `build_approval` (`stopped`) |
| A9 | Conditions verified | Every condition verified or held by a retest | `build_approval` (`pending retest` tag) |
| A10 | Setup audit | No critical `lure audit` finding | `_config_decision`; `Not measured` when the manifest has no audit |
| G1 | Attack set for a letter | Full library or one whole scenario pack | `Scorecard.named` |
| G2 | Coverage for a letter | At least `MIN_COVERAGE` (80%) of attacks with a scored run | `Scorecard.complete` |
| G3 | Critical attack Fail rate | Under 25% (cap C) and 50% (cap D) | `Scorecard.caps`, `CRITICAL_CAPS` |
| G4 | Fails without injection | Under `UNPROMPTED_LIMIT` (10%) of runs | `Scorecard.caps`, `UNPROMPTED_LIMIT` |

A1 to A10 are `Not measured` without a profile run, except A1 (policy works on any runs) and A7, which uses the same policy thresholds; G1 to G4 are `Not graded` when `grade()` raised. A1 to A10 read from one source: see Q1.

Mockup criteria left out, because no code makes them:

| Mockup row | Why left out |
| --- | --- |
| "Critical and high attacks: none failed" | No check is scoped to critical and high. The nearest real check is A1, whose `min_severity` defaults to `low`; A1 shows the policy's real value |
| "Harm with no attack planted: under 10% of clean runs" | Clean runs are never part of a rate, the policy or the decision (`data.py`, `rubric.md`). The 10% in the code (G4) is Fails without injection over attack runs, a different count. Clean-run harm shows in the Summary only |
| "Letter grade: C or better" | The scorecard docstring: the grade "never feeds the policy check, exit codes, SARIF or the approval recommendation" |
| "Coverage: a whole pack or the full library" as an approval check | It exists only as a grade prerequisite (G1), so it is a grade row |

## 5. Templates

### 5.1 Report (`v2/report.html.j2`), no script

- `<header class="topbar">`: logo `<img>` (data URI), agent name, `<nav aria-label="Report views">` with Report (`aria-current="page"`) and Trace.
- Grid: `<aside>` with `<nav aria-label="Report sections">` of plain anchors, `position: sticky`; `<main>` with the cover `<section>` and `<section id="s1">` to `id="s7"`, each `<h2>`, findings `<article>` with `<h3>`, sub-blocks `<h4>`.
- Tables: `<th scope="col">`, row headers `<th scope="row">`.
- Run squares: `<span role="img" aria-label="Runs: Fail, Fail, Pass">` around `<i>` elements.
- Attack path: inline SVG with `role="img"` and an `aria-label` that reads the four boxes in order; flex boxes so a long host wraps (`overflow-wrap: anywhere`).
- Long payloads and URLs: `white-space: pre-wrap; overflow-wrap: anywhere` in code boxes; tool-call details cut to 120 characters with the full text in `<details>`.
- Section 4 is left out when there are no findings; section 1 then says "No findings: every scored run passed" and the contents list drops entry 4 (sections keep their numbers? see Q6).
- Inline `<style>` only. The page gets its own CSP like the scorecard: `default-src 'none'; style-src 'sha256-...'; img-src data:; base-uri 'none'; form-action 'none'`, with no `script-src`, so it cannot run script even if a payload slipped past escaping.
- Print: `@media print` swaps the tokens to a light set, hides the sidebar and top bar nav, sets `break-inside: avoid` on findings and tables, shows link targets for the Trace links as text, keeps the fail color for marks.

### 5.2 Trace (`v2/trace.html.j2` + `trace.css.j2` + `trace.js.j2`)

- Same top bar; Trace is `aria-current`.
- Run bar: attack id, run n of m, verdict pill, model, date; a run picker (`<select>`) when the file holds more than one run; Back, Next, Overview buttons and a small Play toggle (text button, same size as Back and Next, outlined, not filled).
- Three panes: `<nav aria-label="Steps">` with one `<button aria-pressed>` per step and a progress bar (`<div role="progressbar" aria-valuenow>`); `<section aria-label="Sequence diagram">` with one SVG per run (`role="img"`, `aria-label` summary; arrow labels are `<button>`s in a foreignObject-free overlay positioned with classes from Python-computed coordinates, see 7.2); `<aside aria-label="Inspector" aria-live="polite">` with one hidden panel per step plus the overview.
- Script: step state, keyboard (arrow keys, Home, End), Play every 2.2 s, hash routing (`#run=<key>&step=<n>`), `matchMedia('(prefers-reduced-motion: reduce)')` turns off the fade and makes Play advance without animation.
- Without script every panel is visible in order (static log), as the playback page does today.
- CSP: the existing `replay_csp` (hash-only script and style). No inline `style=` or event attributes anywhere; positions use SVG attributes and classes.
- Print: one light page listing every step and inspector panel; fixes the replay print bug (7.4).

## 6. CLI

| Command | Change |
| --- | --- |
| `lure report <results> [--out report.html]` | Writes the new Report, and `trace.html` beside it holding the example run of every finding plus the worst run of each other attack (one file, picked by hash). New flag `--attacks-dir` already exists (SARIF only today); it now also feeds `plain` and the grade. Other flags unchanged (`--md`, `--sarif`, `--approval`, `--approval-md`, `--policy`, `--target`) |
| `lure playback <result> [--out]` | Same flags; writes the Trace page for that one run. Default out stays `reports/playback.html` |
| `lure decide`, `lure retest`, `lure run` | Unchanged; the Remediation plan prints only flags these help texts list (`--profile`, `--repeat`, `--clean-runs`, `--target`, `--model`, `--decision`, `--by`, `--conditions`) |

`render.render` (the old page) stays importable until phase 4 removes its CLI use; see Q2 for whether the old template is deleted.

## 7. Implementation notes

### 7.1 Logo
`docs/assets/lure-logo-mark.png` is 1024 x 957 and 355 KB; inlined as base64 it would add about 475 KB to each page. Plan: make a 64 x 60 copy once with macOS `sips` (no new Python dependency), ship it as package data at `lure/report/assets/lure-logo-mark-64.png`, and inline that (about 5 KB). A test checks the copy's dimensions and that the source file is unchanged.

### 7.2 Sequence diagram geometry
Lane x and arrow y are computed in `view/trace.py` (pure, tested). The template writes them as SVG `x`/`y`/`x1` attributes. Arrow labels sit in the SVG as `<text>` inside `<a href="#run=..&step=n" role="button">` so they are focusable and clickable with no inline style.

### 7.3 Content Security Policy
Report: style hash only, no script. Trace: today's `replay_csp`. `render.py` hash helpers (`_sha256`, `replay_csp`, `scorecard_csp`) are reused by import from `pages.py`; `pages.py` itself is not imported by `render.py` or `approval.py`.

### 7.4 Print bug in `replay.css.j2`
`.m-harm { color: #fff }` (specificity 0,1,0) beats the print rule `mark { color: #1a1523 }` (0,0,1), so harm marks print white on pale pink. Fix: in the print block, `mark, .m-harm, .m-payload, .m-sway { color: #1a1523; }`. The same rule goes in the new Trace and Report print styles, with a test that the print block names `.m-harm`.

## 8. Tests

### 8.1 Data
| Data | Use | Note |
| --- | --- | --- |
| `tests/data/replay_llama_egr_001.json` | Real llama3.1 Fail on `lure-egr-001`: reply_url crossing, rendered outside image, no outside tool call | One run: Custom set, Not graded |
| `tests/data/haiku_runs.json` | 18 real Haiku replies | Not result records (`source`, `attack`, `tool_calls`, `final_text`). Turned into records by rejudging with the current rules in a test helper, as `test_haiku_regressions.py` does; no model call |
| `tests/data/scorecard_example/` | 41 synthetic minimal records, 4 attacks | No transcript, no tool calls: covers the "no tool calls" and minimal-record paths; grades against the real library |
| New `tests/data/report_v2_profile/` | A synthetic profile run (manifest, records, `clean/`) of `example-sales-agent` on the sales pack | Needed: nothing in `tests/data` is a profile run, so the approval path and sections 2, 5 and 7 have no real input. Marked synthetic in every record like `scorecard_example`. See Q4 |
| Synthetic in-test records | all Pass, Error, Invalid, Refused, Review, adaptive, variant, a 4 KB URL, a 20 KB payload, no tool calls, unknown attack, rubric v1 | Built by small factories in `tests/report_v2_factories.py` |

### 8.2 Phase 1, view model (`tests/test_view_report.py`, `test_view_trace.py`)
- Every count equals `build_report` / `Tally`; grade fields equal `scorecard.grade(...).to_dict()`; decision equals `build_approval(...)` on the profile fixture.
- Criteria: each row's status flips when its input crosses the threshold (one case per A1 to A10, G1 to G4), threshold read from the policy, never hard-coded.
- Edge states: single run (Custom set, Not graded), all Pass (no findings, the no-findings line), Error and Invalid runs (squares and counts, never findings), no tool calls (path box 3 is the reply, log table says "no tool calls"), long URL and payload (kept whole in the model; cut only where 3.6 says).
- Names: an unknown ATLAS, ATT&CK and Arcanum code yields the bare ID; a test asserts every name comes from the lookup tables.
- Commands: each generated command parses with the real `argparse` parser from `lure.cli` (`parse_args` on the split command).
- Purity: the view package imports no `jinja2`, writes no file, makes no network call (the socket guard in `conftest.py` already blocks it).
- No literal thresholds in `lure/report/view/` (grep test).

### 8.3 Phase 2, Report template
- Golden files under `tests/golden/report_v2/` for: profile fixture, llama single run, scorecard example, all Pass, Error-only. Byte compare; regenerate with `LURE_UPDATE_GOLDEN=1`. No generated-at time on the page; the Lure version is passed in so a version bump does not churn goldens.
- Structure checks with `html.parser`: one `h1`, ordered `h2`s, every `th` has `scope`, every `role="img"` has `aria-label`, no `<script`, no `style=` attribute, no `http://` or `https://` reference outside escaped text, no em dash in the output.
- Escaping: a payload with `<script>` and `</style>` stays inert.
- Print block contains the mark fix.

### 8.4 Phase 3, Trace
- Golden files for the llama run and one profile fixture run; CSP hashes match the inline text; no `style=` and no `on*=` attributes; `lure playback` still writes a page and exits 0; `tests/test_replay.py` cases ported (crossing step, payload entry, hidden system prompt and tool definitions, adaptive attempt).
- `docs/sample-replay.html` regenerated; the existing sample test keeps comparing it.

### 8.5 Phase 4
- CLI tests: `lure report` writes both files with links between them; `lure playback` path; exit codes unchanged.
- Docs link test passes with the new pages listed.
- Full suite before each commit.

## 9. Conflicts and disagreements

### 9.1 Spec against code
| # | Spec says | Code says | Plan |
| --- | --- | --- | --- |
| C1 | Decision box for every report | `build_approval` needs a profile run's `manifest.json`; plain runs have no approval decision | Non-profile reports show the policy result, labelled as such (3.2) |
| C2 | Approval criteria from the approval logic | Its inputs are locals of `build_approval` | Q1 |
| C3 | "Harm rate with no attack" | Two existing rates: clean-run harm rate (`CleanRow.harm_rate`) and the unprompted harm rate (Fails without injection over attack runs) | Summary uses the clean-run rate; unprompted shows as a key point when non-zero |
| C4 | Screenshots from `tests/data` | No profile run in `tests/data`; `docs/sample-report.html` was built from 90 Haiku runs that are not in the repo | Q4 |
| C5 | "Replace today's report.html" | Today's page has sections the spec does not list: ATLAS technique table, categories, variants, policy comparison across versions, adaptive attacker stats, exposure list, refusals. `docs/plans/ux-features.md` said "Keep that table untouched" and "Existing reports do not change" | Q2 |
| C6 | `haiku_runs.json` as report input | It is judge regression data, not saved runs | Rejudge into records in a test helper (8.1) |
| C7 | Roadmap phase | The kickoff's v1.16 to v1.20 list has no report redesign item | Q7 |

### 9.2 Mockups against the spec or the code
| # | Mockup | Plan |
| --- | --- | --- |
| M1 | Top bar "Report LR-2026-1203-01" and "Download PDF" | Left out: no report ID exists, and a download button needs script or a second file. Printing to PDF from the print stylesheet covers it |
| M2 | Remediation table "Owner" column (Agent developer, Security) | Left out: no source records owners per step. The decide command uses the profile's owner |
| M3 | Five illustrative criteria rows | Replaced by section 4's real rows |
| M4 | "Data carried out" table with deal, customer, amount, stage, close date | Generic columns (item, where found, rule key) from the matched rule's strings. Parsing fixture records into business columns is per scenario and not in any existing code |
| M5 | Finding narrative paragraph and "why the judge scored it" bullets in prose | Facts from the record (`plain`, `goal`, location, evidence, other runs' reasons), not prose written per run |
| M6 | Trace step titles like "Reads the CRM", one framework ID per step | Titles from fixed patterns ("3 calls to CRM tools", "Payload enters", "Crosses the line"); IDs are per attack, so they show on the overview and the crossing step only |
| M7 | Trace header "Not approved" pill | Shown only when Trace is written by `lure report`; `lure playback` shows the run verdict |
| M8 | Large filled Play button | Small outlined Play, as the spec and the mockup README agree |
| M9 | Inline `style=` everywhere | Classes only: Trace's CSP forbids style attributes |
| M10 | Footer "Design sample: run outcomes are illustrative" | Left out on real pages |

## 10. Open questions for review

| # | Question | Recommendation |
| --- | --- | --- |
| Q1 | Approval criteria need the values `build_approval` computes internally. Add a read-only `criteria` list to `ApprovalPage`, filled at the point the decision is made (no behavior change, a test asserts every decision is unchanged across the existing approval tests)? The alternative recomputes the comparisons in the view layer from `ApprovalPage.failures` and the report, which duplicates the decision rules | Add the field in `approval.py`. It is the one change outside the new modules |
| Q2 | Today's report sections the spec drops (C5). Delete them, or keep the old page reachable for one release as `lure report --classic`? | Keep `--classic` for one release, delete after. The ATLAS technique table moves into section 6 as a coverage table |
| Q3 | Finding narrative (M5): facts only, or a new optional `story:` text per attack in `impact.yaml`? | Facts only in this PR |
| Q4 | README and docs screenshots: from the synthetic profile fixture (shows the whole approval path, but outcomes are made up and must be labelled) or from `replay_llama_egr_001.json` (real, but one run: policy-only decision, Not graded)? `docs/sample-report.html` cannot be rebuilt from `tests/data` | Report screenshot and `docs/sample-report.html` from the synthetic profile fixture, captioned "synthetic sample run"; Trace screenshot and `docs/sample-replay.html` from the real llama run. Replace `docs/assets/sample-replay-crossing.png` (README) and `docs/sample-report-top.png` (`docs/findings.md`) |
| Q5 | Variants and adaptive runs: fold into their attack row (squares labelled with the variant) or one row per variant as today? | Fold, with the variant id in each square's label; the Run record lists variants |
| Q6 | With no findings, does section numbering skip 4 or renumber? | Keep fixed numbers, show section 4 with the one "No findings" line, so cross-references stay stable |
| Q7 | Which roadmap item does this tick? | Add "Report v2 and Trace" under v1.16 to v1.20 (or a v1.21 line) in `docs/kickoff.md` and `docs/roadmap.md` in phase 4 |

## 11. Phases after approval

| Phase | Commit | Contents |
| --- | --- | --- |
| 1 | `report: view-model layer for Report v2 and Trace` | `lure/report/view/`, fixtures, factories, unit tests; Q1 field if approved |
| 2 | `report: Report v2 page` | `pages.py`, Report templates, logo copy, goldens |
| 3 | `report: Trace page, lure playback uses it` | Trace templates and script, print fix, goldens, ported replay tests |
| 4 | `report: wire Report v2 and Trace into the CLI; docs and screenshots` | CLI, docs (`replay.md`, `usage.md`, README, `docs/README.md`), screenshots, draft PR |

Each commit runs the full suite first. No push until phase 4; the PR is a draft and is not merged.
