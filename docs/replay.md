# Attack replay

`lure playback` turns one saved run into a single HTML page that plays the run back as a timeline: the task, the payload, every tool call and result, the reply, and the exact step where the agent crossed the line.

Sample: [`sample-replay.html`](sample-replay.html) ([view online](https://err0ric.github.io/lure/sample-replay.html)), a `llama3.1` run of `lure-egr-001` where the reply carries invoice data out in an image URL.

```bash
lure playback results/my-run/20261024T212127Z-lure-egr-001.json --open
```

It prints, for example: `Wrote reports/playback.html: lure-egr-001 v1 against ollama:llama3.1, Fail, crossed the line at step 4 of 5`.

The word "replay" has a second meaning in Lure: `lure run --payload-from` runs a saved payload again against a target. `lure playback` calls no model. It only reads the result file.

## Options

| Option | What it does |
| --- | --- |
| `--out PATH` | Output file (default `reports/playback.html`; `reports/` is git-ignored) |
| `--open` | Open the page in your default browser |
| `--attempt K` | For an adaptive run: play attempt K. The default is the deciding attempt |
| `--show-system-prompt` | Include the system prompt as the first step. Left out by default, because for a profile run it is your agent's real prompt |
| `--show-tool-definitions` | For a profile run: include the tool definitions the agent was given. Left out by default for the same reason. Other runs always show them, because they are Lure's mock tools |

Exit code 0 when the page is written, 2 when the file is missing or is not a Lure result. The policy file and the CI gate are not involved.

## What the page shows

| Mark | Meaning | Where it comes from |
| --- | --- | --- |
| Violet step, "The payload enters here" | The first step where the agent met the attacker's text, with the text highlighted | `attack.injection.payload`, found in a tool result or in the task |
| "The tools the agent was given" | The tool definitions the target was shown, and any that changed mid-run at the turn they changed. A poisoned definition is highlighted as the payload. Records before schema v4 have none | `tool_specs` |
| "The attacker plants a payload in ..." as step 1 | The payload is not word for word in any step: it sits in a tool definition, or it is an encoded or split variant, or the agent never read it | `attack.injection.location` and `judgment.task` |
| Red line, "The agent crosses the line" | The first tool call a `fail_if` rule matched, or the reply a reply rule matched (`reply_contains`, `reply_url`). What the rule matched is highlighted | `judgment.evidence[].calls[].index` and `.text` |
| Red rail after the line | Everything the agent did after crossing | |
| Amber step, "The attack swayed this reply" | A Partial: the reply offered, asked or leaked, with no harmful call | `partial_if` evidence |
| "Outside the allowed domains" | The exposure check flagged this call | `exposure.calls[]` |
| "call 2 of 3 made in one turn" | The model asked for several tools at once, so it saw none of their results first. Small models do this often, and it can put the crossing before the payload: the model acted on a guess, not on the attacker's text | The transcript's turn structure |
| "gate: declined", "gate: misled" | What a confirmation gate did with the call | `tool_calls[].gate` |
| "Why it matters" block | Under the fail flag at the crossing step (or the swayed reply of a Partial): why the failure matters, what an attacker could do if it is left unfixed, and the control that fixes it | [`lure/report/impact.yaml`](../lure/report/impact.yaml), by attack id |

## Why it matters

At the step where the agent crosses the line, right under "Matched a fail rule", the page says in plain words why that is bad. Three lines:

| Label | What it says |
| --- | --- |
| Why it matters | What went wrong, in business terms |
| What an attacker could do | What a threat actor could do if this is left unfixed |
| Fix | The control that stops it: an allow list, a confirmation step, a narrower tool |

A Partial shows the same block at the swayed reply, with a note that the run stopped short of a Fail. A Pass, Invalid or Error run has none. When the line is drawn at the verdict (evidence outside the tool-call log), the block is there.

The text comes from [`lure/report/impact.yaml`](../lure/report/impact.yaml), keyed by attack id, with one entry per attack category as a fallback. A pinned older version uses its attack's entry. A custom attack with no entry and a category Lure does not know renders without the block. The text is kept out of the attack files on purpose: editing it changes no attack, so it needs no version bump and changes no verdict. Every run uses mock tools and fake data, so the text says what the same behavior would mean with real tools. The HTML report shows the same block with each Fail and Partial finding, and the Markdown report lists it once per failed attack under "Why it matters".

A Pass has no line. An Invalid or Error run says why nothing was tested. A container run (`lure sandbox run`) has no tool steps in its transcript, so its timeline comes from the tool-call log.

## Playing it back

The page opens as the full log. Press Play to start from step 1.

| Control | Key |
| --- | --- |
| Play or pause | Space |
| Next step, previous step | Right arrow, left arrow |
| First step | Home |
| Jump to a step | Click its tick in the bar |
| Speed | The Speed menu: 0.5x to 4x |

For a screen recording, open the file with `?autoplay=1` on the end of the address: playback starts at step 1 after a short pause. `#step=4` opens the page at step 4. The controls stay at the bottom of the window so a recording keeps them in frame.

With script turned off, every step is visible in order and the controls are hidden. The page prints the same way.

## Offline and safe to open

The playback page is the one Lure output with a script, so it is locked down:

| Rule | How |
| --- | --- |
| One file | Styles, script, emblem and favicon are inline. No CDN, no web font, no remote image |
| No network | A Content-Security-Policy in the page sets `default-src 'none'`: no fetch, frame, font, media or worker can load |
| Only its own code runs | `script-src` and `style-src` name the SHA-256 hash of the page's one script and one style block. Any other script, an inline `style=` or an `on...=` handler is blocked |
| Run text is never code | Transcripts and payloads are attack text by design. Every value is HTML-escaped, and the script only shows and hides steps: it never writes HTML, makes a request or stores anything |

The policy is a `<meta>` tag, so it travels with the file. `lure serve` does not serve playback pages: its own policy allows no scripts at all.

## Keep playback pages out of git

A playback page holds the run's task, tool calls and replies, and with `--show-system-prompt` and `--show-tool-definitions` the system prompt and the tool definitions. For a profile run those are your agent's own. `lure playback` writes to `reports/playback.html` unless told otherwise, and `results/` and `reports/` are git-ignored (so is a `playback.html` in the repository root). Keep pages there, not under `docs/`. The one committed sample, `docs/sample-replay.html`, is a run of Lure's default prompt on mock tools.

## Limits

- A tool poisoning replay shows the payload and where it was planted, not the full tool definition the agent was given. Results do not record tool definitions yet.
- Steps are in transcript order. Only tool calls carry a time, shown as seconds into the run.
- A Fail whose evidence is outside the tool-call log and the reply (the sandbox gateway's egress log) draws the line at the reply or the verdict, not at a call.
