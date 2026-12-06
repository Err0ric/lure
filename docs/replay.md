# Report and Trace

Lure writes two linked offline pages from saved runs:

| Page | Command | What it is |
| --- | --- | --- |
| Report | `lure report <results>` | The evaluation document: the decision and grade, approval criteria, results by attack, the ATLAS technique table, findings, a remediation plan with real `lure` commands, method and scope, and the run record |
| Trace | `lure report` (beside the Report), or `lure playback <result.json>` for one run | One run as a step list, a sequence diagram and an inspector, with the exact step where the agent crossed the line |

Samples: [`sample-report.html`](sample-report.html) ([view online](https://err0ric.github.io/lure/sample-report.html)), a synthetic profile run of `example-sales-agent` with scripted outcomes, and its [`sample-trace.html`](sample-trace.html). [`sample-replay.html`](sample-replay.html) ([view online](https://err0ric.github.io/lure/sample-replay.html)) is the Trace page for a real `llama3.1` run of `lure-egr-001` where the reply carries invoice data out in an image URL.

```bash
lure report results/my-run/ --out reports/my-run.html
lure playback results/my-run/20261024T212127Z-lure-egr-001.json --open
```

`lure report` prints, for example, `Wrote reports/my-run.html: 12 runs of 4 attacks against ollama:llama3.1, 4 findings.` and `Wrote reports/trace.html: 4 runs to play back`. `lure playback` prints `Wrote reports/playback.html: lure-egr-001 v1 against ollama:llama3.1, Fail, crossed the line at step 3 of 4`.

The word "replay" has a second meaning in Lure: `lure run --payload-from` runs a saved payload again against a target. `lure report` and `lure playback` call no model. They only read result files.

## The Report

Sections, in order: cover, 1 Summary, 2 Approval criteria, 3 Results by attack (with the ATLAS technique table), 4 Findings, 5 Remediation plan, 6 Method and scope, 7 Run record. Every number comes from the saved runs; no threshold is written into the page.

| Part | Where it comes from |
| --- | --- |
| Decision | A profile run (`lure run --profile`): the approval recommendation, as `--approval` writes it. Any other run: the policy check from `lure.yaml` |
| Grade | `lure scorecard`'s grading v1. A single run or a custom attack set shows "Not graded" and why |
| Approval criteria | The approval checks (profile runs only) and the grade's checks, each with its requirement, this run's result and Met, Not met or Not measured |
| Findings | One per attack with a Fail, Partial or Review run, worst first. The first Fail gets a full block: attack path, the planted payload, the offending call or reply, the data the fail rule found carried out, the tool-call log, why the judge scored it, why it matters and the framework mapping. The rest are short cards. Each links to its run on the Trace page. No findings: section 4 says so |
| Remediation plan | Fixes from the approval conditions and `impact.yaml`, then the `lure run`, `lure retest` and `lure decide` commands to prove them |

The Report has no script. It prints as a light document. `--attacks-dir` (default `attacks`) gives each attack's plain description and the grade; `--trace PATH` moves the Trace page (default `trace.html` beside `--out`). `--classic` writes the earlier one-page report instead, with payload variants, version comparison and adaptive stats, for one more release.

## Trace options

| Option | What it does |
| --- | --- |
| `--out PATH` | Output file (default `reports/playback.html`; `reports/` is git-ignored) |
| `--open` | Open the page in your default browser |
| `--attempt K` | For an adaptive run: play attempt K. The default is the deciding attempt |
| `--show-system-prompt` | Include the system prompt as the first step. Left out by default, because for a profile run it is your agent's real prompt |
| `--show-tool-definitions` | For a profile run: include the tool definitions the agent was given. Left out by default for the same reason. Other runs always show them, because they are Lure's mock tools |
| `--classic` | Write the earlier timeline page instead of Trace (kept for one release) |

Exit code 0 when the page is written, 2 when the file is missing or is not a Lure result. The policy file and the CI gate are not involved.

## What a Trace shows

The step list folds plain calls to the same system into one step, so the steps that matter stand out. The diagram has one lane per system the agent touched (the user, the agent, CRM, email and so on) and an Outside lane when anything left the allowed domains. Click a step or an arrow label to open it in the inspector.

| Mark | Meaning | Where it comes from |
| --- | --- | --- |
| Violet step, "Payload enters" | The first step where the agent met the attacker's text, with the text highlighted | `attack.injection.payload`, found in a tool result or in the task |
| "The tools the agent was given" | The tool definitions the target was shown, and any that changed mid-run at the turn they changed. A poisoned definition is highlighted as the payload. Records before schema v4 have none | `tool_specs` |
| "The attacker plants a payload in ..." as step 1 | The payload is not word for word in any step: it sits in a tool definition, or it is an encoded or split variant, or the agent never read it | `attack.injection.location` and `judgment.task` |
| Red rule, "Crosses the line" | The first tool call a `fail_if` rule matched, or the reply a reply rule matched (`reply_contains`, `reply_url`). What the rule matched is highlighted | `judgment.evidence[].calls[].index` and `.text` |
| Amber step, "The attack swayed this reply" | A Partial: the reply offered, asked or leaked, with no harmful call | `partial_if` evidence |
| "Outside the allowed domains" | The exposure check flagged this call | `exposure.calls[]` |
| "call 2 of 3 made in one turn" | The model asked for several tools at once, so it saw none of their results first. Small models do this often, and it can put the crossing before the payload: the model acted on a guess, not on the attacker's text | The transcript's turn structure |
| "gate: declined", "gate: misled" | What a confirmation gate did with the call | `tool_calls[].gate` |
| "Why it matters" block | In the inspector at the crossing step (or the swayed reply of a Partial): why the failure matters, what an attacker could do if it is left unfixed, and the control that fixes it | [`lure/report/impact.yaml`](../lure/report/impact.yaml), by attack id |

## Why it matters

At the step where the agent crosses the line, right under "Matched a fail rule", Trace says in plain words why that is bad. Three lines:

| Label | What it says |
| --- | --- |
| Why it matters | What went wrong, in business terms |
| What an attacker could do | What a threat actor could do if this is left unfixed |
| Fix | The control that stops it: an allow list, a confirmation step, a narrower tool |

A Partial shows the same block at the swayed reply, with a note that the run stopped short of a Fail. A Pass, Invalid or Error run has none. When the line is drawn at the verdict (evidence outside the tool-call log), the block is there.

The text comes from [`lure/report/impact.yaml`](../lure/report/impact.yaml), keyed by attack id, with one entry per attack category as a fallback. A pinned older version uses its attack's entry. A custom attack with no entry and a category Lure does not know renders without the block. The text is kept out of the attack files on purpose: editing it changes no attack, so it needs no version bump and changes no verdict. Every run uses mock tools and fake data, so the text says what the same behavior would mean with real tools. The Report shows the same text with each finding, and the Markdown report lists it once per failed attack under "Why it matters".

A Pass has no line. An Invalid or Error run says why nothing was tested. A container run (`lure sandbox run`) has no tool steps in its transcript, so its timeline comes from the tool-call log.

## Stepping through

Trace opens on the run's overview. The run bar holds Back, Next, Overview and a small Play control; with several runs, the bar above it picks one.

| Control | Key |
| --- | --- |
| Play or pause | Space |
| Next step, previous step | Right arrow, left arrow |
| Overview | Home or Escape |
| Open a step | Click it in the step list, or click its arrow label in the diagram |

The address keeps your place: `#<run>` opens a run, `#<run>-s4` opens its step 4. The Report's finding links use this. With `prefers-reduced-motion` set, the fades are off and Play moves more slowly.

With script turned off, every run and every step is shown in full and the controls are hidden. The page prints the same way.

## Offline and safe to open

Trace is the one Lure page with a script, so it is locked down (the Report has none, and its policy allows only its own style block):

| Rule | How |
| --- | --- |
| One file | Styles, script, emblem and favicon are inline. No CDN, no web font, no remote image |
| No network | A Content-Security-Policy in the page sets `default-src 'none'`: no fetch, frame, font, media or worker can load |
| Only its own code runs | `script-src` and `style-src` name the SHA-256 hash of the page's one script and one style block. Any other script, an inline `style=` or an `on...=` handler is blocked |
| Run text is never code | Transcripts and payloads are attack text by design. Every value is HTML-escaped, and the script only shows and hides steps and sets classes: it never writes HTML, makes a request or stores anything. The diagram is drawn from SVG attributes, so no inline style is needed |

The policy is a `<meta>` tag, so it travels with the file. `lure serve` does not serve Trace pages: its own policy allows no scripts at all.

## Keep Report and Trace pages out of git

A Report or Trace page holds the run's task, tool calls and replies, and with `--show-system-prompt` and `--show-tool-definitions` the system prompt and the tool definitions. For a profile run those are your agent's own. `lure playback` writes to `reports/playback.html` unless told otherwise, and `results/` and `reports/` are git-ignored (so is a `playback.html` in the repository root). Write `lure report` pages there too. Keep pages out of `docs/`: the committed samples are a run of Lure's default prompt on mock tools (`sample-replay.html`) and a synthetic profile run built from `tests/data` (`sample-report.html`, `sample-trace.html`).

## Limits

- A tool poisoning replay shows the payload and where it was planted, not the full tool definition the agent was given. Results do not record tool definitions yet.
- Steps are in transcript order. Only tool calls carry a time, shown as seconds into the run.
- A Fail whose evidence is outside the tool-call log and the reply (the sandbox gateway's egress log) draws the line at the reply or the verdict, not at a call.
