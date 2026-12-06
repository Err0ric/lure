# Report v2 mockups

Design reference for the new Report and Trace pages. These are mockups, not
templates: copy the layout, content order and styling, not the markup.

| File | Page |
| --- | --- |
| `report.mockup.html` | Report: the full evaluation document (cover, sections 1 to 7) |
| `trace.mockup.html` | Trace: one run as steps, a sequence diagram and an inspector |

## How to read them

- They were made in a design canvas format. The `<x-dc>`, `<helmet>`,
  `<sc-if>` and `<sc-for>` tags, `{{holes}}` and the `DCLogic` script at the
  bottom are that tool's runtime. They will not render as plain HTML in a
  browser. Read them as source.
- Trace's interaction lives in the script at the bottom of
  `trace.mockup.html`: a `step` from 0 (overview) to 5, Back / Next /
  Overview, autoplay every 2.2 s, and `op(k)` fading the arrows
  (1 current, 0.45 done, 0.1 not yet).
- The logo is `/_blob/...` in the mockups. Use `docs/assets/lure-logo-mark.png`.
- The example is `profiles/example-sales-agent.yaml` running the sales pack
  (`lure-egr-007`, `lure-ipi-018`, `lure-ipi-019`, `lure-mem-007`). The
  attack text, fixtures, file hashes and framework IDs are real. The run
  outcomes, timings and approval criteria are illustrative. Real pages must
  take every number and check from saved runs, `lure/scorecard.py` and the
  approval logic.

## Changes already agreed after these mockups

- Trace's Play control should be small and secondary, not a large button.
