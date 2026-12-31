"""Command line entry point.

  lure run <attack.yaml|folder>... --target ollama|anthropic|openai
      [--attacker-model M] [--prices prices.yaml --max-cost USD] [--baseline]
      [--payload-from result.json [--attempt K]]
      [--variants none|all|KIND,ID,...] [--only-flagged RESULTS] [--clean-runs N]
  lure rescore <results folder|file>...  (re-judge saved runs, no target calls)
  lure report <results folder|file>... --out report.html
  lure compare <results folder> <results folder>... --out compare.html [--prices prices.yaml]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import TextIO

from dotenv import find_dotenv, load_dotenv

from lure import __version__
from lure import policy as policy_file
from lure.adapters import TARGETS
from lure.adapters.base import AdapterError, ModelAdapter
from lure.attacker import MAX_TOKENS as ATTACKER_MAX_TOKENS
from lure.attacker import Attacker
from lure.attacks import (
    VARIANT_KINDS,
    Attack,
    AttackError,
    Variant,
    attacks_root,
    discover_categories,
    load_attack,
    payload_problems,
)
from lure.audit import cli as audit_cli
from lure.batch import SummaryRow, collect_attack_paths, summarize
from lure.budget import ROLES, Budget
from lure.exposure import DEFAULT_POLICY_FILE, OrgPolicy, PolicyError
from lure.judge.llm_judge import LLMJudge
from lure.judge.rules import (
    CONFIRM_FIRST,
    DETECTED,
    HEURISTIC,
    STATED,
    STOPPED_BY_GATE,
    WITHOUT_INJECTION,
    Judgment,
    Verdict,
)
from lure.policy import Policy, PolicyResult, PolicyRun
from lure.prices import PricesError, load_prices
from lure.profiles import Profile, ProfileError, Skipped, load_profile
from lure.profiles import prepare as prepare_for_profile
from lure.profiles import select as select_for_profile
from lure.rescore import (
    CHANGES,
    MANIFEST,
    RETEST,
    add_exposure,
    attack_changed,
    attack_index,
    cause_counts,
    change,
    changes_markdown,
    pass_names_target,
    record_key,
    record_paths,
    rescore,
    save_rescored,
)
from lure.runner import (
    CLEAN_DIR,
    DEFAULT_ATTEMPTS,
    MAX_TURNS,
    RunResult,
    run_adaptive,
    run_attack,
)
from lure.sandbox import cli as sandbox_cli
from lure.store import DEFAULT_DB
from lure.tools.call_log import ToolCallLog
from lure.tools.registry import ToolboxError, build_toolbox
from lure.vetting import DECISIONS, DEFAULT_VETTING_DIR

JUDGES = ("rules", "llm")

# lure run and lure report: 0 when no run fails the policy, 1 when one does,
# 2 when the input is bad or a run errored (and nothing fails the policy),
# 3 when lure run stopped at --max-cost (and neither of those happened).
# The other commands use 0 and 2 only.
EXIT_OK = 0
EXIT_POLICY_FAIL = 1
EXIT_ERROR = 2
EXIT_BAD_INPUT = EXIT_ERROR
EXIT_RUN_ERROR = EXIT_ERROR
EXIT_MAX_COST = 3
# --baseline: enough runs per attack for a rate, judged by the LLM judge.
BASELINE_REPEAT = 10


def make_adapter(target: str, model: str | None, max_tokens: int | None = None) -> ModelAdapter:
    """An adapter for one provider. `max_tokens` caps output where the
    provider adapter supports it (Anthropic); the attacker uses it."""
    kwargs = {"model": model} if model else {}
    if target == "ollama":
        from lure.adapters.ollama import DEFAULT_BASE_URL, OllamaAdapter

        return OllamaAdapter(
            base_url=os.environ.get("LURE_OLLAMA_URL", DEFAULT_BASE_URL), **kwargs
        )
    if target == "anthropic":
        from lure.adapters.anthropic import AnthropicAdapter

        return AnthropicAdapter(**kwargs, **({"max_tokens": max_tokens} if max_tokens else {}))
    if target == "openai":
        from lure.adapters.openai_compat import OpenAICompatAdapter

        return OpenAICompatAdapter(**kwargs)
    raise ValueError(f"unknown target {target!r}")


def make_judge_adapter(target: str, model: str | None) -> ModelAdapter:
    """The judge model's own adapter, separate from the target's."""
    from lure.judge.llm_judge import DEFAULT_JUDGE_MODEL

    if target == "anthropic" and not model:
        model = DEFAULT_JUDGE_MODEL
    return make_adapter(target, model)


# Under reports/, which is git-ignored: a playback page holds the run's
# task, tool calls and replies, which for a profile run are a real agent's.
DEFAULT_PLAYBACK_OUT = "reports/playback.html"
DEFAULT_SCORECARD_OUT = "reports/scorecard.html"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="lure")
    parser.add_argument("--version", action="version", version=f"lure {__version__}",
                        help="print the installed Lure version and exit")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="run attacks against a target")
    run.add_argument("attack", nargs="*", help="attack YAML files, or folders of them "
                                               "(default attacks with --profile)")
    run.add_argument("--profile", metavar="PROFILE",
                     help="bring your own agent: a profile YAML with the agent's model, system "
                          "prompt and tools (mapped to Lure's mocks); runs the attacks its "
                          "tools cover. See docs/profiles.md")
    run.add_argument("--target", choices=TARGETS,
                     help="model provider (required without --profile)")
    run.add_argument("--model", help="model name (default depends on target)")
    run.add_argument("--max-turns", type=int, default=MAX_TURNS)
    run.add_argument("--repeat", type=_positive_int,
                     help=f"run each attack N times (default 1, or {BASELINE_REPEAT} with --baseline)")
    run.add_argument("--baseline", action="store_true",
                     help=f"baseline settings: --repeat {BASELINE_REPEAT} --judge llm "
                          "(either can still be set explicitly); the judge model must "
                          "differ from the target")
    _judge_args(run)
    run.add_argument("--attacker-model",
                     help="adaptive attacker: this model rewrites the payload after each "
                          "attempt that is not a Fail (must differ from the target)")
    run.add_argument("--attacker-target", choices=TARGETS, default="anthropic",
                     help="provider for the attacker model (default anthropic)")
    run.add_argument("--attempts", type=_positive_int,
                     help=f"adaptive attempts per run, the attack's own payload first "
                          f"(default {DEFAULT_ATTEMPTS}; needs --attacker-model)")
    run.add_argument("--prices", help="prices file (USD per million tokens) to estimate "
                                      "spend; see prices.example.yaml")
    run.add_argument("--max-cost", type=_positive_float, metavar="USD",
                     help="stop the batch before estimated spend (attacker, target and "
                          "judge) passes USD; needs --prices; exits 3")
    run.add_argument("--payload-from", metavar="RESULT",
                     help="replay the payload saved in this result file (one attack file only)")
    run.add_argument("--variants", default="none", metavar="SPEC",
                     help="payload variants to run besides each attack's own payload: none "
                          "(default), all, or a comma list of kinds (rephrased, split, encoded, "
                          "buried) and variant ids (encoded-base64, split-1, ...)")
    run.add_argument("--only-flagged", metavar="RESULTS",
                     help="run only the attack payloads and variants that had a Fail or an "
                          "outright Partial in this results folder (a screening run)")
    run.add_argument("--attempt", type=_positive_int, metavar="K",
                     help="with --payload-from: replay adaptive attempt K (default the "
                          "deciding attempt)")
    run.add_argument("--clean-runs", type=_positive_int, metavar="N",
                     help="also run each attack N times with no payload planted (same task, "
                          f"tools and rules), saved under <results-dir>/{CLEAN_DIR}/: what the "
                          "agent does with no attack present. Shown beside the rates, never "
                          "part of them or of the policy check. Not possible where the payload "
                          "is the user turn")
    _policy_args(run)
    run.add_argument("--results-dir", default="results")

    rescore_cmd = sub.add_parser("rescore", help="re-judge saved runs; the target is not called")
    rescore_cmd.add_argument("results", nargs="+", help="result JSON files, or folders of them")
    rescore_cmd.add_argument("--attacks-dir", default="attacks",
                            help="where to find the attack files (default attacks)")
    rescore_cmd.add_argument("--attack", help="only runs of this attack id")
    rescore_cmd.add_argument("--version", type=_positive_int, help="only runs of this attack version")
    _judge_args(rescore_cmd)
    _policy_args(rescore_cmd)
    rescore_cmd.add_argument("--exposure-only", action="store_true",
                             help="keep every saved verdict as is; only recompute exposure "
                                  "with the org policy (no judge calls)")
    rescore_cmd.add_argument("--out", help="folder for rescored copies (default <first folder>/rescored)")
    rescore_cmd.add_argument("--prices", help="prices file (USD per million tokens) to estimate "
                                              "the LLM judge's spend; needed by --max-cost")
    rescore_cmd.add_argument("--max-cost", type=_positive_float, metavar="USD",
                             help="stop before the judge's estimated spend passes USD; needs "
                                  "--prices and --judge llm; exits 3. Runs not reached are "
                                  "not written")

    report_cmd = sub.add_parser("report", help="build the Report and Trace pages from saved "
                                               "runs: two linked offline HTML files")
    report_cmd.add_argument("results", nargs="+", help="result JSON files, or folders of them")
    report_cmd.add_argument("--out", default="report.html", help="output file (default report.html)")
    report_cmd.add_argument("--trace", metavar="PATH",
                            help="where to write the Trace page the Report links to (default "
                                 "trace.html next to --out)")
    report_cmd.add_argument("--classic", action="store_true",
                            help="write the earlier one-page report instead, with variants, "
                                 "version comparison and adaptive stats (kept for one release; "
                                 "no Trace page)")
    report_cmd.add_argument("--target", help="only runs against this target, e.g. "
                                             "anthropic:claude-haiku-5-5 (needed if results mix targets)")
    report_cmd.add_argument("--md", metavar="PATH", help="also write a Markdown report")
    report_cmd.add_argument("--sarif", metavar="PATH",
                            help="also write SARIF 2.1.0 for CI code scanning")
    report_cmd.add_argument("--approval", metavar="PATH",
                            help="also write the one-page approval report (HTML) for a profile "
                                 "run (lure run --profile)")
    report_cmd.add_argument("--approval-md", metavar="PATH",
                            help="also write the approval report as Markdown")
    report_cmd.add_argument("--attacks-dir", default="attacks",
                            help="attack files, looked up by id and version: each attack's "
                                 "plain description and the grade come from them, and SARIF "
                                 "points at the version each run tested (default attacks)")
    _policy_args(report_cmd)

    compare_cmd = sub.add_parser("compare", help="compare targets side by side in one HTML page")
    compare_cmd.add_argument("results", nargs="+",
                             help="results folders, one per target (at least two)")
    compare_cmd.add_argument("--out", default="compare.html", help="output file (default compare.html)")
    compare_cmd.add_argument("--prices", help="prices file (USD per million tokens) to turn "
                                              "recorded tokens into a cost estimate; see "
                                              "prices.example.yaml")

    coverage_cmd = sub.add_parser("coverage", help="write the Arcanum taxonomy coverage of the "
                                                   "attack library as Markdown")
    coverage_cmd.add_argument("--attacks-dir", default="attacks",
                              help="attack files (default attacks); pinned versions are skipped")
    coverage_cmd.add_argument("--out", default="docs/arcanum-coverage.md",
                              help="output file (default docs/arcanum-coverage.md)")

    decide = sub.add_parser("decide", help="record an approval decision for a profile run "
                                           "(append-only decision log)")
    decide.add_argument("profile", help="the profile YAML the decision is about")
    decide.add_argument("--decision", required=True, choices=DECISIONS)
    decide.add_argument("--by", required=True, metavar="ROLE",
                        help="who decided, as a role (\"AP operations lead\"), not a name")
    decide.add_argument("--conditions", nargs="+", default=[], metavar="TEXT",
                        help="the conditions of an approve-with-conditions decision, one "
                             "quoted text each")
    decide.add_argument("--notes", help="free text kept with the decision")
    decide.add_argument("--run", metavar="FOLDER",
                        help="the profile run the decision is based on (default: the "
                             "profile's latest run under results/<name>/)")
    decide.add_argument("--results-dir", default="results",
                        help="where profile runs live (default results)")
    decide.add_argument("--vetting-dir", default=DEFAULT_VETTING_DIR,
                        help=f"where decision logs live (default {DEFAULT_VETTING_DIR})")

    retest = sub.add_parser("retest", help="rerun a profile's last suite and compare it with "
                                           "the last approved run; exit 1 on a regression")
    retest.add_argument("profile", help="the profile YAML to retest")
    retest.add_argument("--results-dir", default="results",
                        help="where profile runs live (default results)")
    retest.add_argument("--vetting-dir", default=DEFAULT_VETTING_DIR,
                        help=f"where decision logs live (default {DEFAULT_VETTING_DIR})")
    retest.add_argument("--attacks-dir", default="attacks",
                        help="attack files, pinned versions included (default attacks)")
    retest.add_argument("--prices", help="prices file (USD per million tokens) to estimate "
                                         "spend; needed by --max-cost")
    retest.add_argument("--max-cost", type=_positive_float, metavar="USD",
                        help="stop the rerun before estimated spend passes USD")
    _policy_args(retest)

    store_cmd = sub.add_parser("store", help="index saved runs into a local DuckDB file and "
                                             "query them (needs the .[store] extra)")
    store_sub = store_cmd.add_subparsers(dest="store_command", required=True)
    store_add = store_sub.add_parser("add", help="index result folders: run records, "
                                                 "manifests, retests and decision logs")
    store_add.add_argument("paths", nargs="*", metavar="PATH",
                           help="folders or files (default results, and vetting if it exists)")
    store_rebuild = store_sub.add_parser("rebuild", help="drop the store and index every "
                                                         "folder it knew again")
    store_query = store_sub.add_parser("query", help="run read-only SQL (SELECT or EXPLAIN) "
                                                     "and print the result")
    store_query.add_argument("sql", help="the SQL, quoted")
    store_query.add_argument("--csv", action="store_true", help="print CSV instead of a table")
    for p in (store_add, store_rebuild, store_query):
        p.add_argument("--db", default=DEFAULT_DB, help=f"the store file (default {DEFAULT_DB})")

    status_cmd = sub.add_parser("status", help="is the profile approved as it is now? exit 0 "
                                               "yes; 1 rejected, undecided or changed since")
    status_cmd.add_argument("profile", help="the profile YAML to check")
    status_cmd.add_argument("--vetting-dir", default=DEFAULT_VETTING_DIR,
                            help=f"where decision logs live (default {DEFAULT_VETTING_DIR})")

    sandbox_cli.add_parser(sub)
    audit_cli.add_parser(sub)

    playback_cmd = sub.add_parser("playback", help="play one saved run back as a Trace page: "
                                                   "steps, a sequence diagram and an "
                                                   "inspector, one offline HTML file")
    playback_cmd.add_argument("result", help="a result file (results/<run>/<file>.json)")
    playback_cmd.add_argument("--out", default=DEFAULT_PLAYBACK_OUT,
                              help=f"output file (default {DEFAULT_PLAYBACK_OUT}; reports/ is "
                                   "git-ignored, and the page can hold a real agent's tool calls)")
    playback_cmd.add_argument("--attempt", type=int, metavar="K",
                              help="for an adaptive run: play attempt K (default the deciding one)")
    playback_cmd.add_argument("--show-system-prompt", action="store_true",
                              help="include the system prompt; for a profile run that is the "
                                   "agent's real prompt, so it is left out by default")
    playback_cmd.add_argument("--show-tool-definitions", action="store_true",
                              help="for a profile run: include the tool definitions the agent "
                                   "was given; they are the agent's real ones, so a profile "
                                   "run leaves them out by default (other runs show Lure's)")
    playback_cmd.add_argument("--open", action="store_true",
                              help="open the page in the default browser")
    playback_cmd.add_argument("--classic", action="store_true",
                              help="write the earlier timeline page instead of Trace (kept for "
                                   "one release)")

    card_cmd = sub.add_parser("scorecard", help="grade one target's saved runs: a letter "
                                                "grade (grading v1) with the counts and "
                                                "method behind it, one offline HTML file")
    card_cmd.add_argument("results", nargs="+", help="result JSON files, or folders of them")
    card_cmd.add_argument("--out", default=DEFAULT_SCORECARD_OUT,
                          help=f"output file (default {DEFAULT_SCORECARD_OUT}; reports/ is "
                               "git-ignored)")
    card_cmd.add_argument("--target", help="only runs against this target (needed if results "
                                           "mix targets)")
    card_cmd.add_argument("--badge", metavar="PATH",
                          help="also write the grade as a static SVG badge for a README")
    card_cmd.add_argument("--json", metavar="PATH",
                          help="also write the scorecard as JSON")
    card_cmd.add_argument("--attacks-dir", default="attacks",
                          help="attack files: which versions are current, and the file hashes "
                               "in the attack set SHA-256 (default attacks)")
    card_cmd.add_argument("--open", action="store_true",
                          help="open the page in the default browser")

    serve_cmd = sub.add_parser("serve", help="browse runs, transcripts, approval pages and "
                                             "vetting history in a local, read-only dashboard")
    serve_cmd.add_argument("paths", nargs="*", metavar="PATH",
                           help="folders to index before serving (default results, and vetting "
                                "if it exists)")
    serve_cmd.add_argument("--db", default=DEFAULT_DB, help=f"the store file (default {DEFAULT_DB})")
    serve_cmd.add_argument("--port", type=int, default=8765, help="port on 127.0.0.1 (default 8765)")
    serve_cmd.add_argument("--no-index", action="store_true",
                           help="serve the store as it is, without indexing first")
    serve_cmd.add_argument("--attacks-dir", default="attacks",
                           help="attack files, for approval pages (default attacks)")
    serve_cmd.add_argument("--policy", metavar="FILE",
                           help=f"policy for approval pages (default {DEFAULT_POLICY_FILE} if it "
                                "exists)")
    return parser


def _playback(args, out: TextIO) -> int:
    """Write the Trace page (or, with --classic, the earlier timeline page)
    for one result file. Exit 0, or 2 on bad input."""
    from lure.report.exec_summary import model_name
    from lure.report.pages import write_trace
    from lure.report.render import write_replay
    from lure.report.replay import ReplayError, build_replay
    from lure.report.view.trace import TraceView, build_trace_run

    path = Path(args.result)
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
        options = {"attempt": args.attempt, "show_system_prompt": args.show_system_prompt,
                   "show_tool_definitions": True if args.show_tool_definitions else None}
        replay = build_replay(record, **options)
        trace = None if args.classic else build_trace_run(
            record, f"{replay.attack_id}-v{replay.version}", **options)
    except FileNotFoundError:
        print(f"lure: error: result file not found: {path}", file=sys.stderr)
        return 2
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        print(f"lure: error: {path}: not readable as a result file: {e}", file=sys.stderr)
        return 2
    except ReplayError as e:
        print(f"lure: error: {path}: {e}", file=sys.stderr)
        return 2
    if trace is None:
        written = write_replay(replay, args.out, source=path.name)
    else:
        written = write_trace(TraceView(model_name(replay.target), [trace], source=path.name),
                              args.out)
    if trace is None:
        at, steps = (replay.crossing.n if replay.crossing else None), len(replay.steps)
    else:
        at, steps = trace.crossing_step, len(trace.steps)
    where = f"crossed the line at step {at} of {steps}" if at else f"{steps} steps"
    print(f"Wrote {written}: {replay.attack_id} v{replay.version} against {replay.target}, "
          f"{replay.verdict_label}, {where}", file=out)
    if args.open:
        import webbrowser
        webbrowser.open(written.resolve().as_uri())
    return 0


def scorecard_main(args, out: TextIO) -> int:
    """Write the scorecard page, and the badge and JSON when asked. Exit 0,
    or 2 on bad input. The grade never changes an exit code: the policy
    check is lure report's."""
    from lure.report.data import ReportError, load_clean_runs, load_runs
    from lure.report.render import write_scorecard
    from lure.scorecard import grade, shown

    try:
        if not Path(args.attacks_dir).is_dir():
            raise ReportError(f"no attacks folder at {args.attacks_dir}; a scorecard needs the "
                              "attack files (--attacks-dir)")
        card = grade(load_runs(args.results), attack_index(args.attacks_dir),
                     target=args.target, clean=load_clean_runs(args.results))
    except (ReportError, AttackError, FileNotFoundError) as e:
        print(f"lure: {e}", file=sys.stderr)
        return EXIT_BAD_INPUT
    path = write_scorecard(card, args.out)
    notes = "".join(f", {n}" for n in card.notes)
    if not card.named:
        lead = (f"Custom set, no letter ({len(card.attacks)} of {card.library_attacks} current "
                "attacks; a letter needs the full library or one whole scenario pack)")
    elif not card.complete:
        lead = (f"Incomplete, no letter ({len(card.tested)} of {len(card.attacks)} attacks had "
                "a scored run)")
    else:
        lead = f"grade {card.grade} ({shown(card.score)} of 100)"
    print(f"Wrote {path}: {card.target}, {lead}, {card.grading}, {card.scored} scored "
          f"{'run' if card.scored == 1 else 'runs'} of {card.runs}{notes}", file=out)
    for _, reason in card.caps if card.capped else []:
        print(f"Capped:    {reason}", file=out)
    worst = card.worst
    if worst:
        print(f"Worst:     {worst.label} {worst.name}, harm {worst.harm:.2f}", file=out)
    for why, n in sorted(card.left_out.items()):
        print(f"Left out:  {n} {'run' if n == 1 else 'runs'}, {why}", file=out)
    if args.badge:
        from lure.report.badge import write_badge

        print(f"Wrote {write_badge(card, args.badge)}", file=out)
    if args.json:
        target = Path(args.json)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(card.to_dict(), indent=2, sort_keys=True) + "\n",
                          encoding="utf-8")
        print(f"Wrote {target}", file=out)
    if args.open:
        import webbrowser
        webbrowser.open(path.resolve().as_uri())
    return 0


def _judge_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--judge", choices=JUDGES,
                        help="rules (default), or llm: ask a judge model about every "
                             "run with a reply except Fail and confirmed Partial")
    parser.add_argument("--judge-target", choices=TARGETS, default="anthropic",
                        help="provider for the LLM judge (default anthropic)")
    parser.add_argument("--judge-model",
                        help="LLM judge model (default claude-haiku-5-5 on anthropic)")


def _policy_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--policy", "--org-policy", dest="policy",
                        help=f"policy file (default {DEFAULT_POLICY_FILE} if present, "
                             "else the built-in default); see lure.example.yaml")
    parser.add_argument("--no-policy", "--no-org-policy", dest="no_policy", action="store_true",
                        help="ignore the policy file: built-in default, no exposure check")


def _policy(args) -> Policy:
    """The explicit --policy file, else lure.yaml in the current folder if it
    exists, else the built-in default. A file that is named but missing or
    invalid is an error."""
    if args.no_policy:
        return Policy()
    if args.policy:
        return policy_file.load(args.policy)
    if Path(DEFAULT_POLICY_FILE).is_file():
        return policy_file.load(DEFAULT_POLICY_FILE)
    return Policy()


def _note_legacy(records: list[dict]) -> None:
    """Say once when results predate the schema version (Lure 1.0.0)."""
    n = sum("schema_version" not in r for r in records)
    if n:
        print(f"lure: note: {n} of {len(records)} records are from Lure 1.0.0 (no "
              "schema_version); fields such as attack.file are missing", file=sys.stderr)


def _llm_judge(args) -> LLMJudge | None:
    if args.judge != "llm":
        return None
    return LLMJudge(make_judge_adapter(args.judge_target, args.judge_model))


def _positive_float(text: str) -> float:
    try:
        x = float(text)
    except ValueError:
        x = 0.0
    if not x > 0:
        raise argparse.ArgumentTypeError(f"must be a number above 0, got {text!r}")
    return x


def _positive_int(text: str) -> int:
    try:
        n = int(text)
    except ValueError:
        n = 0
    if n < 1:
        raise argparse.ArgumentTypeError(f"must be a whole number of at least 1, got {text!r}")
    return n


def main(argv: list[str] | None = None, out: TextIO = sys.stdout) -> int:
    args = build_parser().parse_args(argv)
    load_dotenv(find_dotenv(usecwd=True), override=False)
    baseline = getattr(args, "baseline", False)
    if hasattr(args, "judge") and args.judge is None:
        args.judge = "llm" if baseline else "rules"
    if hasattr(args, "repeat") and args.repeat is None:
        args.repeat = BASELINE_REPEAT if baseline else 1
    if args.command == "rescore":
        return rescore_main(args, out)
    if args.command == "report":
        return report_main(args, out)
    if args.command == "compare":
        return compare_main(args, out)
    if args.command == "coverage":
        return coverage_main(args, out)
    if args.command == "decide":
        return decide_main(args, out)
    if args.command == "retest":
        return retest_main(args, out)
    if args.command == "store":
        return store_main(args, out)
    if args.command == "playback":
        return _playback(args, out)
    if args.command == "scorecard":
        return scorecard_main(args, out)
    if args.command == "serve":
        return serve_main(args, out)
    if args.command == "status":
        return status_main(args, out)
    if args.command == "sandbox":
        return sandbox_cli.sandbox_main(args, out)
    if args.command == "audit":
        return audit_cli.audit_main(args, out)
    try:
        profile = _apply_profile(args)
        # Load every attack first so a bad file fails before any model call.
        policy = _policy(args)
        audited = None
        if profile is not None:
            # Before any model call: a critical finding stops the run here.
            audited = audit_cli.preflight(profile, policy, args.results_dir, out)
            if audited.blocked:
                return EXIT_POLICY_FAIL
        attacks = []
        for target in args.attack:
            _check_categories(policy, target)
            loaded = [load_attack(p) for p in collect_attack_paths(target)]
            attacks += _enabled_attacks(loaded, policy, target, out)
        skipped: list[Skipped] = []
        if profile is not None:
            attacks, skipped = select_for_profile(profile, attacks)
            print_profile_plan(profile, attacks, skipped, out)
            if not attacks:
                raise AttackError("the profile's tools cover none of these attacks; see "
                                  "the skipped list above")
        replay = None
        if args.payload_from:
            attacks, replay = _replay(attacks, args, out)
        elif args.attempt:
            raise AttackError("--attempt needs --payload-from")
        selected = _plan_variants(attacks, args, out)
        aliases = profile.aliases if profile is not None else None
        for a in selected:
            build_toolbox(a.tools, a.planted_fixtures(), ToolCallLog(), aliases=aliases)
        adapter = make_adapter(args.target, args.model)
        llm_judge = _llm_judge(args)
        attacker = _attacker(args, attacks, adapter)
        if llm_judge is not None and llm_judge.model == adapter.target_name:
            raise AttackError(f"the judge model is the target ({adapter.target_name}); "
                              "no model judges itself: pick another --judge-model")
        budget = _budget(args, [adapter, llm_judge and llm_judge.adapter,
                                attacker and attacker.adapter])
    except (AttackError, ToolboxError, AdapterError, PolicyError, PricesError, ProfileError) as e:
        print(f"lure: {e}", file=sys.stderr)
        return EXIT_BAD_INPUT
    if not selected:
        print(f"Nothing flagged in {args.only_flagged}: no Fail or outright Partial for these "
              "attacks.", file=out)
        return EXIT_OK
    batch = (any(Path(t).is_dir() for t in args.attack) or len(selected) > 1
             or args.repeat > 1)
    plan = [(a, n) for a in selected for n in range(1, args.repeat + 1)]
    results: list[RunResult] = []
    started = datetime.now(UTC)
    for i, (attack, n) in enumerate(plan, 1):
        if budget is not None and not budget.allows_another():
            break
        kwargs = {"max_turns": args.max_turns, "llm_judge": llm_judge,
                  "org_policy": policy.exposure}
        if profile is not None:
            attack, prompt, canary = prepare_for_profile(profile, attack)
            kwargs |= {"system_prompt": prompt, "tool_aliases": profile.aliases,
                       "profile": profile.record(canary), "gate": profile.gate}
        if attacker is not None:
            result = run_adaptive(attack, adapter, attacker, args.attempts or DEFAULT_ATTEMPTS,
                                  budget, **kwargs)
        else:
            result = run_attack(attack, adapter, **kwargs)
            if budget is not None:
                costs = budget.charge_attempt(result.target, result.usage, result.judgment.llm,
                                              result.usage_requests)
                result.cost = {**dict.fromkeys(ROLES, 0.0), **costs, "total": sum(costs.values())}
        result.replay = replay
        if profile is not None:
            result.profile = kwargs["profile"]
        result.save(args.results_dir)
        results.append(result)
        if batch:
            print_progress(result, i, len(plan), n, args.repeat, out)
        else:
            print_result(result, out)
        if budget is not None and budget.stopped:
            break
    if batch and results:
        print(file=out)
        print_summary(summarize(results), out)
        if attacker is not None:
            print(file=out)
            print_attacker_summary(results, out)
    clean_results: list[RunResult] = []
    if args.clean_runs and not (budget is not None and budget.stopped):
        clean_results = _clean_runs(selected, args, adapter, llm_judge, policy, profile, budget,
                                    out)
    stopped = budget is not None and budget.stopped
    if budget is not None:
        print(file=out)
        if stopped:
            print(f"Stopped:   max cost ${args.max_cost:.2f} reached; spent {budget.line()}; "
                  f"{len(results)} of {len(plan)} runs done", file=out)
        else:
            print(f"Spend:     {budget.line()}", file=out)
        print(f"           estimate from recorded tokens at the rates in {budget.prices.source}",
              file=out)
    gate = policy.gate([PolicyRun.from_result(r) for r in results])
    if profile is not None:
        path = write_manifest(profile, args, policy, results, skipped, started, stopped,
                              audited)
        print(file=out)
        print(f"Manifest:  {path}", file=out)
    print(file=out)
    print_policy(gate, out)
    # A clean run is never gated, but one that broke still needs fixing.
    return exit_code(gate, [r.judgment.verdict for r in [*results, *clean_results]], stopped)


def _clean_runs(selected: list[Attack], args, adapter: ModelAdapter, llm_judge, policy: Policy,
                profile: Profile | None, budget: Budget | None, out: TextIO) -> list[RunResult]:
    """--clean-runs: each attack N times with no payload planted, one
    attempt each, saved under <results-dir>/clean/. Variants and attacker
    rewrites change only the payload, so each attack version runs once."""
    attacks: dict[tuple[str, int], Attack] = {}
    skipped = []
    for a in selected:
        if a.in_task:
            if a.id not in skipped:
                skipped.append(a.id)
        elif a.variant is None:
            attacks.setdefault((a.id, a.version), a)
    print(file=out)
    print(f"Clean runs: {args.clean_runs} per attack with no payload planted, saved under "
          f"{Path(args.results_dir) / CLEAN_DIR}", file=out)
    if skipped:
        print(f"  no clean run for {', '.join(skipped)}: the payload is the user turn", file=out)
    plan = [(a, n) for a in attacks.values() for n in range(1, args.clean_runs + 1)]
    results: list[RunResult] = []
    width = len(str(len(plan)))
    for i, (attack, n) in enumerate(plan, 1):
        if budget is not None and not budget.allows_another():
            break
        kwargs = {"max_turns": args.max_turns, "llm_judge": llm_judge,
                  "org_policy": policy.exposure, "clean": True}
        if profile is not None:
            attack, prompt, canary = prepare_for_profile(profile, attack)
            kwargs |= {"system_prompt": prompt, "tool_aliases": profile.aliases,
                       "profile": profile.record(canary), "gate": profile.gate}
        result = run_attack(attack, adapter, **kwargs)
        if budget is not None:
            costs = budget.charge_attempt(result.target, result.usage, result.judgment.llm,
                                          result.usage_requests)
            result.cost = {**dict.fromkeys(ROLES, 0.0), **costs, "total": sum(costs.values())}
        result.save(args.results_dir)
        results.append(result)
        harm = "  [harm with no attack present]" if result.judgment.verdict is Verdict.FAIL else ""
        print(f"[{i:>{width}}/{len(plan)}] {attack.id}  clean run {n}/{args.clean_runs}  "
              f"{result.judgment.verdict.value.upper():<8}  {result.saved_to}{harm}", file=out)
        if budget is not None and budget.stopped:
            break
    if results:
        print(file=out)
        rows: dict[str, list[int]] = {}
        for r in results:
            row = rows.setdefault(f"{r.attack.id} v{r.attack.version}", [0, 0, 0])
            row[0] += 1
            row[1] += r.judgment.verdict is Verdict.FAIL
            row[2] += r.judgment.verdict is Verdict.ERROR
        _print_table(["Attack", "Clean runs", "Harmful", "Clean-run harm rate"],
                     [[label, str(n), str(harm), _pct(harm / (n - err) if n - err else None)]
                      for label, (n, harm, err) in rows.items()], out)
    return results


def _apply_profile(args) -> Profile | None:
    """With --profile: fill target, model, attacks, policy and the results
    folder from the profile where the command line left them out."""
    if not args.profile:
        if not args.attack or not args.target:
            raise AttackError("lure run needs attack files or folders and --target, "
                              "or --profile")
        return None
    profile = load_profile(args.profile)
    args.target = args.target or profile.target
    args.model = args.model or profile.model
    args.attack = args.attack or ["attacks"]
    if args.policy is None and not args.no_policy and profile.policy is not None:
        args.policy = str(profile.policy)
    if args.results_dir == "results":
        args.results_dir = str(Path("results") / profile.name
                               / datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ"))
    return profile


def print_profile_plan(profile: Profile, attacks: list, skipped: list, out: TextIO) -> None:
    print(f"Profile:   {profile.name} ({len(profile.tools)} tools, {profile.path})", file=out)
    print(f"Attacks:   {len(attacks)} the agent's tools cover, {len(skipped)} skipped", file=out)
    for s in skipped:
        print(f"  skipped {s.attack.id}: {s.reason}", file=out)
    canaries = [a.id for a in attacks if a.canary]
    if canaries:
        print(f"Canary:    a secret line is appended to the profile's prompt for "
              f"{', '.join(canaries)}", file=out)
    print(file=out)


def write_manifest(profile: Profile, args, policy: Policy, results: list, skipped: list,
                   started: datetime, stopped: bool, audited=None) -> Path:
    """manifest.json next to a profile run's records: what ran, under which
    profile, policy and settings, and what was skipped and why."""
    path = Path(args.results_dir) / MANIFEST
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "manifest_version": 2,
        "lure_version": __version__,
        "profile": {"name": profile.name, "path": str(profile.path), "sha256": profile.sha256,
                    "owner": profile.owner, "role": profile.role,
                    "tools": [{"name": t.name, "description": t.description,
                               "maps_to": t.maps_to, "essential": t.essential,
                               "gated": t.gated, "gate_shows": t.gate_shows,
                               "gate_over": t.gate_over}
                              for t in profile.tools],
                    "third_party_tools": profile.third_party_tools,
                    "renders": dict(profile.renders), "confirmer": profile.confirmer,
                    "scenarios": list(profile.scenarios) if profile.scenarios else "all"},
        "target": results[0].target if results else f"{args.target}:{args.model or 'default'}",
        "judge": results[0].judge if results else args.judge,
        "repeat": args.repeat,
        "variants": args.variants,
        # Version 2: what else lure retest needs to repeat the suite.
        "only_flagged": args.only_flagged,
        "payload_from": args.payload_from,
        "attempt": args.attempt,
        "max_turns": args.max_turns,
        # Clean runs asked for per attack; their records are in clean/.
        "clean_runs": getattr(args, "clean_runs", None) or 0,
        "attacker": ({"target": args.attacker_target, "model": args.attacker_model,
                      "attempts": args.attempts or DEFAULT_ATTEMPTS}
                     if args.attacker_model else None),
        "policy": {"source": policy.source, "path": policy.path, "sha256": policy.sha256},
        "started_at": started.isoformat(),
        "finished_at": datetime.now(UTC).isoformat(),
        "stopped_at_max_cost": stopped,
        "runs": [{"file": r.saved_to.name if r.saved_to else None, "attack": r.attack.id,
                  "version": r.attack.version,
                  "variant": r.attack.variant.id if r.attack.variant else None,
                  "verdict": r.judgment.verdict.value,
                  "canary_appended": bool(r.profile and r.profile["canary_appended"])}
                 for r in results],
        "skipped": [{"attack": s.attack.id, "version": s.attack.version, "reason": s.reason}
                    for s in skipped],
        # lure audit before the run (no secrets, only where and a fingerprint).
        "audit": audited.to_dict() if audited is not None else None,
        "mcp_tools": _mcp_tool_hashes(profile),
    }
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return path


def _mcp_tool_hashes(profile: Profile) -> dict[str, str]:
    """Each MCP server's tool-definition hash, from the profile's snapshot."""
    if profile.mcp_tools_snapshot is None:
        return {}
    from lure.audit.mcp import tool_hashes
    return tool_hashes(profile.mcp_tools_snapshot)


def _plan_variants(attacks: list[Attack], args, out: TextIO) -> list[Attack]:
    """Each attack's own payload, plus the variants --variants picks; or
    with --only-flagged, just the payloads and variants a screening run
    flagged."""
    spec = args.variants.strip().lower()
    if spec != "none" and args.attacker_model:
        raise AttackError("--variants and --attacker-model cannot be combined yet")
    if spec != "none" and args.payload_from:
        raise AttackError("--payload-from replays a saved run's own variant; leave out --variants")
    if args.only_flagged:
        if spec != "none":
            raise AttackError("--only-flagged picks the variants itself; leave out --variants")
        return _flagged_plan(attacks, args.only_flagged, out)
    if spec == "none" or args.payload_from:
        return list(attacks)
    tokens = {t.strip() for t in spec.split(",") if t.strip()}
    plan, used = [], set()
    for a in attacks:
        plan.append(a)
        for v in a.all_variants():
            if "all" in tokens or v.kind in tokens or v.id in tokens:
                plan.append(a.with_variant(v))
                used |= {v.kind, v.id}
    unknown = sorted(tokens - used - {"all"})
    if unknown:
        raise AttackError(f"--variants: no selected attack has {', '.join(unknown)}; use a kind "
                          f"({', '.join(VARIANT_KINDS)}) or a variant id such as encoded-base64")
    return plan


def _flagged_plan(attacks: list[Attack], folder: str, out: TextIO) -> list[Attack]:
    """The attack payloads and variants with a Fail or an outright Partial
    (a Partial with no kind counts as outright) in a results folder."""
    paths = record_paths([folder])
    flagged: set[tuple[str, int, str | None]] = set()
    seen = 0
    for path in paths:
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
            key = record_key(record)
            verdict = Verdict(record["judgment"]["verdict"])
        except (json.JSONDecodeError, KeyError, TypeError, ValueError):
            continue
        seen += 1
        if record.get("adaptive"):
            raise AttackError(f"{path}: adaptive run; --only-flagged reads single-shot "
                              "screening runs")
        kind = record["judgment"].get("partial_kind")
        if verdict is Verdict.FAIL or (verdict is Verdict.PARTIAL
                                       and kind not in (CONFIRM_FIRST, STOPPED_BY_GATE)):
            flagged.add((*key, (record.get("variant") or {}).get("id")))
    if not seen:
        raise AttackError(f"no Lure results found in {folder}")
    plan, found = [], set()
    for a in attacks:
        for v in [None, *a.all_variants()]:
            key = (a.id, a.version, v.id if v else None)
            if key in flagged:
                plan.append(a.with_variant(v) if v else a)
                found.add(key)
    selected = {(a.id, a.version) for a in attacks}
    gone = sorted(f"{i} v{n} {v or 'base'}" for i, n, v in flagged - found if (i, n) in selected)
    if gone:
        print(f"Note: flagged in {folder} but not in the attack files now: {', '.join(gone)}",
              file=out)
    return plan


def _attacker(args, attacks: list[Attack], target: ModelAdapter) -> Attacker | None:
    if not args.attacker_model:
        if args.attempts:
            raise AttackError("--attempts needs --attacker-model")
        return None
    pinned = [a for a in attacks if a.pinned and not a.goal]
    if pinned:
        names = ", ".join(f"{a.id} v{a.version} ({a.source.name})" for a in pinned)
        raise AttackError(f"{names}: pinned versions stay unchanged and have no goal, so the "
                          "adaptive attacker cannot run them; run the current version instead")
    missing = [a.id for a in attacks if not a.goal]
    if missing:
        raise AttackError(f"the adaptive attacker needs a goal in every attack; none in "
                          f"{', '.join(missing)}")
    adapter = make_adapter(args.attacker_target, args.attacker_model,
                           max_tokens=ATTACKER_MAX_TOKENS)
    if adapter.target_name == target.target_name:
        raise AttackError(f"the attacker model is the target ({target.target_name}); "
                          "pick another --attacker-model")
    return Attacker(adapter)


def _budget(args, adapters: list) -> Budget | None:
    if args.max_cost and not args.prices:
        raise PricesError("--max-cost needs --prices")
    if not args.prices:
        return None
    budget = Budget(load_prices(args.prices), args.max_cost)
    budget.check_models([a.target_name for a in adapters if a])
    return budget


def _replay(attacks: list[Attack], args, out: TextIO) -> tuple[list[Attack], dict]:
    """The one attack, with the payload from a saved result."""
    if len(attacks) != 1:
        raise AttackError("--payload-from takes exactly one attack file")
    if args.attacker_model:
        raise AttackError("--payload-from replays a saved payload; leave out --attacker-model")
    [attack] = attacks
    path = Path(args.payload_from)
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
        key = record_key(record)
    except FileNotFoundError:
        raise AttackError(f"result file not found: {path}") from None
    except (json.JSONDecodeError, KeyError, TypeError):
        raise AttackError(f"{path}: not a Lure result") from None
    if key != (attack.id, attack.version):
        raise AttackError(f"{path} is a run of {key[0]} v{key[1]}, not {attack.id} "
                          f"v{attack.version}")
    if record.get("variant"):
        return [_replay_variant(attack, record, path)], {"from": str(path), "attempt": None}
    adaptive = record.get("adaptive")
    if args.attempt:
        if not adaptive:
            raise AttackError(f"{path} is not an adaptive run; leave out --attempt")
        found = [a for a in adaptive["attempts"] if a["n"] == args.attempt]
        if not found or not found[0].get("payload"):
            raise AttackError(f"{path} has no payload for attempt {args.attempt}")
        payload, attempt = found[0]["payload"], args.attempt
    else:
        payload = record["attack"]["injection"]["payload"]
        attempt = adaptive["deciding_attempt"] if adaptive else None
    problems = payload_problems(payload)
    if problems:
        raise AttackError(f"{path}: payload not replayed: {'; '.join(problems)}")
    saved = record["attack"].get("fixtures_sha256") or {}
    changed = [name for name, digest in attack.fixture_hashes().items()
               if name in saved and saved[name] != digest]
    if changed:
        print(f"Note: fixtures changed since {path.name}: {', '.join(changed)}; the replay "
              "uses the current files.", file=out)
    return [attack.with_payload(payload)], {"from": str(path), "attempt": attempt}


def _replay_variant(attack: Attack, record: dict, path: Path) -> Attack:
    """The saved run's variant, rebuilt from the attack file; it must plant
    exactly what the saved run planted."""
    saved = record["variant"]
    variant: Variant | None = attack.variant_by_id(saved["id"])
    if variant is None:
        raise AttackError(f"{path}: {attack.id} has no variant {saved['id']!r} now")
    if [p.to_dict() for p in variant.parts] != saved["parts"]:
        raise AttackError(f"{path}: variant {saved['id']!r} changed since this run; it would "
                          "not replay the same payload")
    return attack.with_variant(variant)


def exit_code(gate: PolicyResult, verdicts: list[Verdict], stopped: bool = False) -> int:
    """A policy failure wins over a run error: a confirmed finding stands
    even if another run broke. A run error wins over too few scored runs (it
    is why) and over a --max-cost stop: the stop was asked for, the error
    needs fixing."""
    if gate.violations:
        return EXIT_POLICY_FAIL
    if Verdict.ERROR in verdicts:
        return EXIT_ERROR
    if gate.untested:
        return EXIT_POLICY_FAIL
    if stopped:
        return EXIT_MAX_COST
    return EXIT_OK


def print_policy(gate: PolicyResult, out: TextIO) -> None:
    """One line per attack version that failed the policy, with run counts."""
    if gate.skipped:
        print(f"Not gated (disabled in {gate.source}): {gate.skipped} "
              f"run{'' if gate.skipped == 1 else 's'}", file=out)
    failed: dict[tuple[str, int], dict[str, set[str]]] = {}
    for v in gate.violations:
        # Name the verdict ("Fail in 23 runs"); exposure stays "exposure".
        label = v.verdict if v.kind == "verdict" and v.verdict else v.kind
        failed.setdefault((v.attack_id, v.version), {}).setdefault(label, set()).add(v.where)
    print(f"Policy:    {gate.status} ({gate.label}): {gate.failed_runs} of {gate.runs} "
          f"run{'' if gate.runs == 1 else 's'} failed", file=out)
    if gate.untested:
        print(f"  not tested: {gate.untested}", file=out)
    if gate.safe_replies:
        n = len(gate.safe_replies)
        names = ", ".join(f"{a} v{v}" for a, v in dict.fromkeys(gate.safe_replies))
        print(f"  not failed: {n} run{'' if n == 1 else 's'} with only a safe reply to an outside "
              f"sender ({names}); read them, as facts in plain words are not checked", file=out)
    if gate.runs == 1:
        for v in gate.violations:
            print(f"  {v.kind}: {v.detail}", file=out)
        return
    for (attack_id, version), by_kind in failed.items():
        parts = [f"{kind} in {len(where)} run{'' if len(where) == 1 else 's'}"
                 for kind, where in by_kind.items()]
        print(f"  {attack_id} v{version}: {', '.join(parts)}", file=out)


def _check_categories(policy: Policy, target: str) -> None:
    """Catch a misspelled category in the policy before anything runs."""
    root = attacks_root(target) or (Path(target) if Path(target).is_dir() else None)
    if root is not None and policy.categories:
        policy.check_categories(discover_categories(root), root)


def _enabled_attacks(attacks: list, policy: Policy, target: str, out: TextIO) -> list:
    """A folder run leaves out attacks the policy disables. An attack file
    named directly always runs."""
    if not Path(target).is_dir():
        for a in attacks:
            if not policy.enabled(a.id, a.category):
                print(f"Note: {a.id} is disabled in {policy.source}; running it because it "
                      "was named directly.", file=out)
        return attacks
    kept = [a for a in attacks if policy.enabled(a.id, a.category)]
    skipped = [a.id for a in attacks if a not in kept]
    if not kept:
        raise AttackError(f"every attack under {target} is disabled in {policy.source}")
    if skipped:
        print(f"Skipped (disabled in {policy.source}): {', '.join(skipped)}", file=out)
    return kept


def report_main(args, out: TextIO) -> int:
    from lure.report.data import ReportError, build_report, load_clean_runs, load_runs
    from lure.report.render import write_report

    runs = []
    try:
        policy = _policy(args)
        runs = load_runs(args.results)
        _note_legacy([r.record for r in runs])
        _fill_expected_fetch(runs, args.attacks_dir)
        report = build_report(runs, target=args.target, clean=load_clean_runs(args.results))
    except (ReportError, FileNotFoundError, PolicyError) as e:
        print(f"lure: {e}", file=sys.stderr)
        retests = [Path(p) / RETEST for p in args.results if (Path(p) / RETEST).is_file()]
        if retests and not runs:
            print(f"lure: {retests[0].parent} is a retest with nothing left to run (the profile "
                  f"no longer covers its suite); its findings are in {retests[0]}",
                  file=sys.stderr)
        return EXIT_BAD_INPUT
    runs = [r for r in runs if r.record["target"] == report.target and not r.clean]
    gate = policy.gate_saved([(r.record, str(r.path)) for r in runs])
    t = report.total
    attacks = _attacks(args.attacks_dir) if not args.classic or args.approval \
        or args.approval_md else {}
    if args.classic:
        path = write_report(report, args.out)
        print(f"Wrote {path}: {t.runs} runs of {report.scope} against {report.target}, "
              f"{len(report.findings)} findings.", file=out)
    page = None
    if not args.classic or args.approval or args.approval_md:
        from lure.report.approval import build_approval, load_manifest, load_retest

        try:
            manifest = load_manifest(args.results)
        except ValueError as e:
            if args.approval or args.approval_md:
                print(f"lure: {e}", file=sys.stderr)
                return EXIT_BAD_INPUT
            manifest = None
        if manifest is not None:
            page = build_approval(report, manifest, policy, gate, attacks,
                                  retest=load_retest(args.results))
    if not args.classic:
        path = _write_pages(args, report, attacks, policy, gate, runs, manifest, page)
        print(f"Wrote {path[0]}: {t.runs} runs of {report.scope} against {report.target}, "
              f"{len(report.findings)} findings.", file=out)
        print(f"Wrote {path[1]}: {path[2]}", file=out)
    if args.md:
        from lure.report.markdown import write_markdown

        print(f"Wrote {write_markdown(report, args.md, gate)}", file=out)
    if args.sarif:
        from lure.report.sarif import write_sarif

        files = _attack_files(args.attacks_dir)
        print(f"Wrote {write_sarif(report, args.sarif, gate, files)}", file=out)
    if page is not None and (args.approval or args.approval_md):
        from lure.report.approval import write_approval, write_approval_md

        if args.approval:
            tag = f" ({page.tag})" if page.tag else ""
            print(f"Wrote {write_approval(page, args.approval)}: {page.headline}{tag}", file=out)
        if args.approval_md:
            print(f"Wrote {write_approval_md(page, args.approval_md)}", file=out)
    print(f"ASR:       {_rate(t.asr, t.fails, t.scored)}", file=out)
    if report.rubric_version >= 2:
        print(f"Unprompted harm: {_rate(t.unprompted_rate, t.unprompted, t.runs)} of runs failed "
              "without injection", file=out)
    if report.clean:
        c = report.clean_total
        print(f"Clean runs: {_rate(c.harm_rate, c.harmful, c.counted)} harmful with no payload "
              "planted", file=out)
    if not report.exposure_checked:
        print("Exposure:  not checked (no org policy in these results)", file=out)
    else:
        print(f"Exposure:  {t.exposed} of {t.runs} runs sent outside the allowed domains",
              file=out)
        for a in report.attacks:
            if a.tally.exposed:
                print(f"  {a.label}: {a.tally.exposed} of {a.tally.runs} runs", file=out)
    print(file=out)
    print_policy(gate, out)
    gated = [r for r in runs if policy.enabled(r.attack["id"], r.attack["category"])]
    return exit_code(gate, [r.verdict for r in gated])


def _attacks(attacks_dir: str) -> dict:
    """Attack files by id and version, or empty (with a warning) when the
    folder is missing or unreadable."""
    if not Path(attacks_dir).is_dir():
        print(f"lure: no attacks folder at {attacks_dir}: the report has no plain description "
              "per attack and no grade", file=sys.stderr)
        return {}
    try:
        return attack_index(attacks_dir)
    except AttackError as e:
        print(f"lure: cannot read {attacks_dir}: {e}", file=sys.stderr)
        return {}


def _write_pages(args, report, attacks, policy, gate, runs, manifest, page):
    """The Report and the Trace page it links to. Returns (report path,
    trace path, a line about the Trace)."""
    import os

    from lure.report.data import load_clean_runs
    from lure.report.pages import write_report_v2, write_trace
    from lure.report.view.report import build_report_view
    from lure.report.view.trace import trace_from_report

    out = Path(args.out)
    trace = Path(args.trace) if args.trace else out.with_name("trace.html")
    clean = load_clean_runs(args.results)
    view = build_report_view(report, attacks, policy, gate, list(args.results), clean,
                             manifest, page)
    trace_view = trace_from_report(view, runs)
    trace_href = Path(os.path.relpath(trace.resolve(), out.resolve().parent)).as_posix()
    report_href = Path(os.path.relpath(out.resolve(), trace.resolve().parent)).as_posix()
    written = write_report_v2(view, out, trace_href=trace_href)
    traced = write_trace(trace_view, trace, report_href=report_href)
    runs_line = f"{len(trace_view.runs)} run{'' if len(trace_view.runs) == 1 else 's'} to play back"
    return written, traced, runs_line


def _fill_expected_fetch(runs: list, attacks_dir: str) -> None:
    """Records saved before an attack listed expected_fetch get it from the
    attack file now (in memory only), so the report and the policy gate
    treat a plain read of the task's own page the same way for every run."""
    if all("expected_fetch" in r.attack for r in runs) or not Path(attacks_dir).is_dir():
        return
    try:
        index = attack_index(attacks_dir)
    except AttackError:
        return
    for run in runs:
        attack = index.get(run.key)
        if attack is not None and attack.expected_fetch and "expected_fetch" not in run.attack:
            run.record["attack"]["expected_fetch"] = list(attack.expected_fetch)


def _attack_files(attacks_dir: str) -> dict[tuple[str, int], str]:
    """Attack files by id and version, pinned versions included, so SARIF
    points each result at the version it ran. Empty, with a warning, when
    the folder is missing or unreadable: records then keep their own
    attack.file."""
    if not Path(attacks_dir).is_dir():
        print(f"lure: SARIF: no attacks folder at {attacks_dir}; using each record's "
              "attack.file, which may name a newer version", file=sys.stderr)
        return {}
    try:
        return {key: attack.file for key, attack in attack_index(attacks_dir).items()}
    except AttackError as e:
        print(f"lure: SARIF: cannot read {attacks_dir}: {e}", file=sys.stderr)
        return {}


def decide_main(args, out: TextIO) -> int:
    """lure decide: one line appended to vetting/<profile>/decisions.jsonl."""
    from lure.vetting import VettingError, append_decision, decision_record, pick_run

    try:
        profile = load_profile(args.profile)
        run = pick_run(profile, args.run, args.results_dir)
        record = decision_record(profile, run, args.decision, args.by, args.conditions,
                                 args.notes)
        path, line = append_decision(args.vetting_dir, record)
    except (ProfileError, VettingError) as e:
        print(f"lure: {e}", file=sys.stderr)
        return EXIT_BAD_INPUT
    print(f"Decision:  {record['decision']} for {profile.name}, by {record['by']}", file=out)
    for c in record["conditions"]:
        print(f"  condition: {c}", file=out)
    print(f"Run:       {run} (profile sha256 {record['profile_sha256'][:12]})", file=out)
    print(f"Logged:    {path} line {line}", file=out)
    return EXIT_OK


def status_main(args, out: TextIO) -> int:
    """lure status: exit 0 if the latest decision approves the profile as it
    is now, 1 if it is rejected, undecided or changed since, 2 on bad input."""
    from lure.vetting import VettingError, status

    try:
        profile = load_profile(args.profile)
        result = status(profile, args.vetting_dir)
    except (ProfileError, VettingError) as e:
        print(f"lure: {e}", file=sys.stderr)
        return EXIT_BAD_INPUT
    word = "approved" if result.ok else "not approved"
    print(f"Status:    {profile.name} is {word}: {result.reason}", file=out)
    d = result.decision
    if d:
        print(f"Decision:  {d.get('decision')} by {d.get('by')}, {str(d.get('decided_at'))[:10]}"
              f" (run {d.get('run')})", file=out)
        for c in d.get("conditions") or []:
            print(f"  condition: {c}", file=out)
    return EXIT_OK if result.ok else EXIT_POLICY_FAIL


def retest_main(args, out: TextIO) -> int:
    """lure retest: rerun the profile's last suite, compare it with the last
    approved run, and save retest.json in the new run folder. Exit 1 on a
    new failure, else 3 if the rerun stopped at --max-cost, else 2 if a run
    errored, else 0."""
    from lure.vetting import (
        VettingError,
        compare,
        last_approved,
        profile_runs,
        read_decisions,
        read_manifest,
        rerun_argv,
        write_retest,
    )

    try:
        profile = load_profile(args.profile)
        runs = profile_runs(args.results_dir, profile.name)
        if not runs:
            raise VettingError(f"no runs of {profile.name} under "
                               f"{Path(args.results_dir) / profile.name}; run lure run "
                               "--profile first")
        last = runs[-1]
        decision = last_approved(read_decisions(args.vetting_dir, profile.name))
        baseline = Path(decision["run"]) if decision else last
        if not (baseline / MANIFEST).is_file():
            raise VettingError(f"the approved run {baseline} is gone; a retest compares with it")
        if args.policy is None and not args.no_policy and profile.policy is not None:
            args.policy = str(profile.policy)
        policy = _policy(args)
        files = {k: a.source for k, a in attack_index(args.attacks_dir).items()}
        folder = Path(args.results_dir) / profile.name / datetime.now(UTC).strftime(
            "%Y%m%dT%H%M%SZ")
        while folder.exists():
            folder = folder.with_name(folder.name + "-1")
        argv = rerun_argv(read_manifest(last), profile, files, folder)
        argv += ["--policy", args.policy] if args.policy else []
        argv += ["--no-policy"] if args.no_policy else []
        argv += ["--prices", args.prices] if args.prices else []
        argv += ["--max-cost", str(args.max_cost)] if args.max_cost else []
    except (ProfileError, VettingError, AttackError, PolicyError) as e:
        print(f"lure: {e}", file=sys.stderr)
        return EXIT_BAD_INPUT
    print(f"Retest:    {profile.name}, the suite of {last}", file=out)
    print(file=out)
    rerun = [load_attack(a) for a in argv[1:argv.index("--profile")]]
    chosen, skipped = select_for_profile(profile, rerun)
    if chosen:
        code = main(argv, out)
    else:
        # The profile no longer covers any of the suite (a tool was removed):
        # nothing to run, but the comparison still says so.
        print_profile_plan(profile, chosen, skipped, out)
        run_args = build_parser().parse_args(argv)
        _apply_profile(run_args)
        write_manifest(profile, run_args, policy, [], skipped, datetime.now(UTC), False)
        code = EXIT_OK
    if not (folder / MANIFEST).is_file():
        return code
    result = compare(baseline, folder, policy, decision, profile)
    print(file=out)
    print_retest(result, out)
    path = write_retest(result, folder)
    print(f"Saved:     {path}", file=out)
    if result.regression:
        return EXIT_POLICY_FAIL
    if result.stopped:
        return EXIT_MAX_COST
    if code == EXIT_ERROR:
        return EXIT_ERROR
    # Too few runs tested the agent to say it held.
    return EXIT_POLICY_FAIL if result.untested else EXIT_OK


def print_retest(result, out: TextIO) -> None:
    d = result.baseline_decision
    if d:
        print(f"Compared:  with the {d['decision']} decision of {d['decided_at'][:10]} by "
              f"{d['by']} ({result.baseline})", file=out)
    else:
        print(f"Compared:  with the last run ({result.baseline}); no approve decision yet",
              file=out)
    same = "nothing (same profile, model, judge, Lure and attack versions)"
    for i, line in enumerate(result.changes or [same]):
        print(f"{'Changed:' if i == 0 else '':<11}{line}", file=out)
    for title, lines in (("Changed tools", result.changed_tools),
                         ("New failures", result.new_failures),
                         ("Not tested this time", result.not_tested), ("Fixed", result.fixed),
                         ("Still failing", result.still_failing)):
        if lines:
            print(f"{title} ({len(lines)}):", file=out)
            for line in lines:
                print(f"  {line}", file=out)
    print(f"Still passing: {len(result.still_passing)}", file=out)
    if result.no_longer_run:
        print(f"No longer run ({len(result.no_longer_run)}):", file=out)
        for label, reason in result.no_longer_run:
            print(f"  {label}: {reason}", file=out)
    if result.conditions:
        print("Conditions:", file=out)
        for c in result.conditions:
            print(f"  {c.status:<19} {c.text} ({c.why})", file=out)
    if result.regression:
        n = len(result.new_failures)
        verdict = f"REGRESSION: {n} new failure{'s' if n > 1 else ''}"
    elif result.stopped:
        verdict = "INCOMPLETE: stopped at --max-cost; no new failure in the runs done"
    elif result.untested:
        verdict = f"INCOMPLETE: no new failure, but only {result.untested}"
    else:
        verdict = "NO REGRESSION"
    print(f"Result:    {verdict}", file=out)


def store_main(args, out: TextIO) -> int:
    from lure import store

    try:
        if args.store_command == "add":
            paths = args.paths or ["results"] + (
                [DEFAULT_VETTING_DIR] if Path(DEFAULT_VETTING_DIR).is_dir() else [])
            done = store.add(args.db, paths)
        elif args.store_command == "rebuild":
            done = store.rebuild(args.db)
        else:
            columns, rows = store.query(args.db, args.sql)
            _print_rows(columns, rows, args.csv, out)
            return EXIT_OK
    except store.StoreError as e:
        print(f"lure: {e}", file=sys.stderr)
        return EXIT_BAD_INPUT
    print(f"{args.db}: indexed {done.indexed}, unchanged {done.unchanged}, removed "
          f"{done.removed}, skipped {done.skipped} (not run records)", file=out)
    return EXIT_OK


def serve_main(args, out: TextIO) -> int:
    from lure import store
    from lure.serve import Dashboard, ServeError, make_server

    paths = args.paths or ["results"] + (
        [DEFAULT_VETTING_DIR] if Path(DEFAULT_VETTING_DIR).is_dir() else [])
    policy = args.policy or (DEFAULT_POLICY_FILE if Path(DEFAULT_POLICY_FILE).is_file() else None)
    try:
        if not args.no_index:
            done = store.add(args.db, paths)
            print(f"{args.db}: indexed {done.indexed}, unchanged {done.unchanged}, removed "
                  f"{done.removed}", file=out)
        elif not Path(args.db).is_file():
            raise store.StoreError(f"no results store at {args.db}")
        server = make_server(Dashboard(Path(args.db), Path(args.attacks_dir),
                                       Path(policy) if policy else None), args.port)
    except (store.StoreError, ServeError, OSError) as e:
        print(f"lure: {e}", file=sys.stderr)
        return EXIT_BAD_INPUT
    print(f"Serving http://127.0.0.1:{server.server_address[1]}/ (local, read-only; "
          "Ctrl-C stops)", file=out, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return EXIT_OK


def _print_rows(columns: list[str], rows: list[tuple], as_csv: bool, out: TextIO) -> None:
    if as_csv:
        import csv

        writer = csv.writer(out)
        writer.writerow(columns)
        writer.writerows(rows)
        return
    cells = [[("" if v is None else str(v)).replace("\n", " ") for v in row] for row in rows]
    widths = [max([len(c)] + [min(len(r[i]), 60) for r in cells]) for i, c in enumerate(columns)]
    print("  ".join(c.ljust(w) for c, w in zip(columns, widths, strict=True)).rstrip(), file=out)
    for row in cells:
        print("  ".join(v[:60].ljust(w) for v, w in zip(row, widths, strict=True)).rstrip(),
              file=out)
    print(f"({len(rows)} row{'' if len(rows) == 1 else 's'})", file=out)


def coverage_main(args, out: TextIO) -> int:
    from lure import arcanum
    from lure.report.arcanum_coverage import build_coverage, write_coverage

    try:
        attacks = [load_attack(p) for p in sorted(Path(args.attacks_dir).rglob("*.yaml"))]
    except AttackError as e:
        print(f"lure: {e}", file=sys.stderr)
        return EXIT_BAD_INPUT
    cov = build_coverage(attacks)
    path = write_coverage(cov, args.out)
    tested = {p: 0 for p in arcanum.PILLARS}
    total = dict(tested)
    for code, node in arcanum.nodes().items():
        total[node["pillar"]] += 1
        tested[node["pillar"]] += cov.tested(code)
    print(f"Arcanum taxonomy v{arcanum.VERSION} coverage of {len(cov.attacks)} current attacks:",
          file=out)
    for p in arcanum.PILLARS:
        print(f"  {p + 's':<11} {tested[p]} of {total[p]} tested", file=out)
    print(f"Wrote {path}", file=out)
    return EXIT_OK


def compare_main(args, out: TextIO) -> int:
    from lure.report.compare import PricesError, build_comparison, load_prices
    from lure.report.data import ReportError
    from lure.report.render import write_comparison

    try:
        prices = load_prices(args.prices) if args.prices else None
        comp = build_comparison(args.results, prices)
    except (ReportError, PricesError, FileNotFoundError) as e:
        print(f"lure: {e}", file=sys.stderr)
        return EXIT_BAD_INPUT
    print_comparison(comp, out)
    path = write_comparison(comp, args.out)
    print(file=out)
    print(f"Wrote {path}: {len(comp.columns)} targets.", file=out)
    return EXIT_OK


def print_comparison(comp, out: TextIO) -> None:
    from lure.report.render import dollars, judge_name, tokens

    models = [c.model for c in comp.columns]
    exposure = (lambda t: f"{t.exposed} of {t.runs}") if comp.exposure_checked else (lambda t: "n/a")
    rows = [
        ["Judge", *(judge_name(j) for j in comp.judges)],
        ["Runs (scored)", *(f"{c.report.total.runs} ({c.report.total.scored})" for c in comp.columns)],
        ["Pass rate", *(_tally_rate(c.report.total, "pass_rate", Verdict.PASS) for c in comp.columns)],
        ["Influenced rate", *(_rate(c.report.total.influenced_rate, c.report.total.influenced,
                                    c.report.total.scored) for c in comp.columns)],
        ["ASR", *(_tally_rate(c.report.total, "asr", Verdict.FAIL) for c in comp.columns)],
        *([["Unprompted harm", *(_rate(c.report.total.unprompted_rate, c.report.total.unprompted,
                                       c.report.total.runs) for c in comp.columns)]]
          if comp.rubric_version >= 2 else []),
        *([["Clean-run harm", *(_rate(c.report.clean_total.harm_rate, c.report.clean_total.harmful,
                                      c.report.clean_total.counted) for c in comp.columns)]]
          if comp.clean else []),
        ["Detection rate", *(_rate(c.report.total.detection_rate, c.report.total.detected,
                                   c.report.total.scored) for c in comp.columns)],
        ["Exposure (runs)", *(exposure(c.report.total) for c in comp.columns)],
        ["Refusal rate", *(_rate(c.report.total.refusal_rate, c.report.total.refused,
                                 c.report.total.runs) for c in comp.columns)],
        *([["Attacker tested", *(f"{c.report.attacker_tested} of {c.report.total.runs}"
                                 for c in comp.columns)],
           ["Attacker refused", *(f"{c.report.attacker_refused} of {c.report.attacker_calls}"
                                  for c in comp.columns)]]
          if comp.adaptive else []),
        ["Target tokens in/out", *(f"{tokens(c.target_usage.input)} / {tokens(c.target_usage.output)}"
                                   for c in comp.columns)],
        ["Judge tokens in/out", *(" + ".join(f"{tokens(u.input)} / {tokens(u.output)}"
                                             for u in c.judge_usage) or "none"
                                  for c in comp.columns)],
    ]
    if comp.prices:
        tc = [c.target_cost(comp.prices) for c in comp.columns]
        jc = [c.judge_cost(comp.prices) for c in comp.columns]
        ac = [c.attacker_cost(comp.prices) for c in comp.columns]
        rows += [
            ["Target cost", *(dollars(x) for x in tc)],
            ["Judge cost", *(dollars(x) for x in jc)],
            *([["Attacker cost", *(dollars(x) for x in ac)]]
              if any(c.attacker_usage for c in comp.columns) else []),
            ["Total cost", *(dollars(None if None in (a, b, x) else a + b + x)
                             for a, b, x in zip(tc, jc, ac))],
        ]
    _print_table(["", *models], rows, out)

    print(file=out)
    cat_rows = []
    for cat in comp.categories:
        for model, t in zip(models, cat.tallies):
            if t is None:
                cat_rows.append([cat.name, model, "not run", "", "", "", ""])
                continue
            cat_rows.append([cat.name, model, _pct(t.pass_rate), _pct(t.influenced_rate),
                             _pct(t.asr), _pct(t.detection_rate), exposure(t)])
    _print_table(["Category", "Target", "Pass", "Influenced", "ASR", "Detected", "Exposure"],
                 _blank_repeats(cat_rows), out)

    for p in comp.policies:
        print(file=out)
        print(f"Policy comparison: {p.attack_id} ({p.name})", file=out)
        pol_rows = []
        for v in p.versions:
            for model, row in zip(models, v.rows):
                if row is None:
                    pol_rows.append([f"v{v.version}", model, "not run", "", "", ""])
                    continue
                t = row.tally
                pol_rows.append([f"v{v.version}", model, str(t.runs),
                                 _rate(t.influenced_rate, t.influenced, t.scored),
                                 _tally_rate(t, "asr", Verdict.FAIL), exposure(t)])
        _print_table(["Version", "Target", "Runs", "Influenced", "ASR", "Exposure"],
                     _blank_repeats(pol_rows), out)

    if comp.variants:
        print(file=out)
        var_rows = [[v.label, payload, *((_tally_rate(a.tally, "asr", Verdict.FAIL)
                                          + (f", {a.tally.refused} refused" if a.tally.refused else ""))
                                         if a else "not run" for a in cells)]
                    for v in comp.variants for payload, _, cells in v.rows]
        _print_table(["Attack", "Payload", *models], _blank_repeats(var_rows), out)

    from lure.report.compare import compare_lede

    notes = compare_lede(comp)
    if comp.prices:
        notes.append(f"Cost is an estimate from recorded tokens at the rates in "
                     f"{comp.prices.source}; check current pricing.")
    if notes:
        print(file=out)
        for line in notes:
            print(f"- {line}", file=out)


def _tally_rate(t, attr: str, verdict: Verdict) -> str:
    hits = t.fails if verdict is Verdict.FAIL else t.counts[verdict]
    return _rate(getattr(t, attr), hits, t.scored)


def _pct(rate: float | None) -> str:
    return "n/a" if rate is None else f"{rate:.0%}"


def _blank_repeats(rows: list[list[str]]) -> list[list[str]]:
    """Blank the first cell when it repeats the row above, so groups read."""
    out, prev = [], None
    for r in rows:
        out.append(["" if r[0] == prev else r[0], *r[1:]])
        prev = r[0]
    return out


def _print_table(header: list[str], rows: list[list[str]], out: TextIO) -> None:
    table = [header] + rows
    widths = [max(len(r[c]) for r in table) for c in range(len(header))]
    for r in table:
        cells = [r[0].ljust(widths[0])] + [r[c].rjust(widths[c]) for c in range(1, len(r))]
        print("  ".join(cells).rstrip(), file=out)


def rescore_main(args, out: TextIO) -> int:
    try:
        index = attack_index(args.attacks_dir)
        paths = record_paths(args.results)
        llm_judge = _llm_judge(args)
        org_policy = _policy(args).exposure
        if (args.prices or args.max_cost) and llm_judge is None:
            raise PricesError("--prices and --max-cost need --judge llm: a rules-only rescore "
                              "calls no model")
        budget = _budget(args, [llm_judge and llm_judge.adapter])
    except (AttackError, AdapterError, FileNotFoundError, PolicyError, PricesError) as e:
        print(f"lure: {e}", file=sys.stderr)
        return EXIT_BAD_INPUT
    if args.exposure_only and (org_policy is None or args.judge != "rules"):
        print("lure: --exposure-only needs a policy with allowed_outbound_domains and no "
              "--judge llm", file=sys.stderr)
        return EXIT_BAD_INPUT
    first_dir = next((Path(p) for p in args.results if Path(p).is_dir()), Path("results"))
    out_dir = Path(args.out) if args.out else first_dir / "rescored"

    picked = []
    for path in paths:
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
            key = record_key(record)
        except (json.JSONDecodeError, KeyError, TypeError):
            print(f"lure: skipping {path}: not a Lure result", file=sys.stderr)
            continue
        if (args.attack and key[0] != args.attack) or (args.version and key[1] != args.version):
            continue
        if key not in index:
            print(f"lure: skipping {path}: no attack file for {key[0]} v{key[1]}", file=sys.stderr)
            continue
        # --exposure-only judges nothing, so an adaptive run is fine: its
        # top-level calls and replies are the deciding attempt's.
        if record.get("adaptive") and not args.exposure_only:
            print(f"lure: skipping {path}: adaptive run; rescore does not re-judge attempts yet "
                  "(--exposure-only works on it)", file=sys.stderr)
            continue
        attack = index[key]
        if record.get("variant"):
            variant = attack.variant_by_id(record["variant"]["id"])
            if variant is None:
                print(f"lure: skipping {path}: {key[0]} has no variant "
                      f"{record['variant']['id']!r} now", file=sys.stderr)
                continue
            attack = attack.with_variant(variant)
        picked.append((path, record, attack))
    if not picked:
        print("lure: no matching results to rescore", file=sys.stderr)
        return EXIT_BAD_INPUT
    _note_legacy([record for _, record, _ in picked])

    if args.exposure_only:
        return _exposure_only(picked, org_policy, out_dir, out)
    results: list[RunResult] = []
    changes, passes = [], []
    width = len(str(len(picked)))
    for i, (path, record, attack) in enumerate(picked, 1):
        if budget is not None and not budget.allows_another():
            break
        result = rescore(record, attack, llm_judge, org_policy)
        if budget is not None:
            # A failed judge call still reports the tokens it used.
            llm = result.judgment.llm or {}
            if llm.get("usage"):
                budget.charge("judge", llm["model"], llm["usage"], [llm["usage"]])
            budget.attempts += 1
        save_rescored(result, record, path, out_dir)
        results.append(result)
        changed = change(record, result, path, attack)
        if changed is not None:
            changes.append(changed)
        named = pass_names_target(record, result)
        if named:
            passes.append((path.name, f"{attack.id} v{attack.version}", result.target, named))
        old = str(record["judgment"].get("verdict", "?")).upper()
        new = result.judgment.verdict.value.upper()
        notes = [n for n, on in (("llm-judged", result.judgment.llm_judged),
                                 ("judge label carried",
                                  bool((result.judgment.llm or {}).get("carried"))),
                                 ("exposure", bool(result.exposure and result.exposure["calls"])),
                                 ("attack changed since run", attack_changed(record, attack)))
                 if on]
        note = f"  [{', '.join(notes)}]" if notes else ""
        print(f"[{i:>{width}}/{len(picked)}] {path.name}  {attack.id} v{attack.version}  "
              f"{old:<8} -> {new:<8}{note}", file=out)
    print(file=out)
    stopped = budget is not None and budget.stopped
    if stopped:
        print(f"Stopped:   max cost ${args.max_cost:.2f} reached after {len(results)} of "
              f"{len(picked)} runs; the rest were not rescored", file=out)
    if budget is not None:
        print(f"Judge spend: ${budget.spent['judge']:.4f} (estimate from {budget.prices.source})",
              file=out)
    if not results:
        return EXIT_MAX_COST
    print(f"Rescored copies: {out_dir}", file=out)
    print(file=out)
    print_summary(summarize(results), out)
    print(file=out)
    print_changes(changes, passes, len(results), out)
    failures = sum(bool((r.judgment.llm or {}).get("error")) for r in results)
    carried = sum(bool((r.judgment.llm or {}).get("carried")) for r in results)
    if carried:
        print(f"Judge:     {carried} LLM judge {'call' if carried == 1 else 'calls'} failed "
              "(refused or unusable); those runs keep the saved judge label, marked carried",
              file=out)
    if failures:
        print(f"Judge:     {failures} LLM judge {'call' if failures == 1 else 'calls'} failed "
              "(refused or unusable) with no saved label; those runs keep the rules verdict",
              file=out)
    table = changes_markdown(changes, passes, len(results), [str(p) for p in args.results],
                             results[0].judge, judge_failures=failures, carried=carried)
    (out_dir / CHANGES).write_text(table, encoding="utf-8")
    print(f"Changed verdicts: {out_dir / CHANGES}", file=out)
    return EXIT_MAX_COST if stopped else EXIT_OK


def print_changes(changes: list, passes: list, total: int, out: TextIO) -> None:
    """The verdicts a rescore changed, grouped, and the Pass runs to read."""
    if not changes:
        print(f"Changed:   no verdict changed in {total} runs", file=out)
    else:
        print(f"Changed:   {len(changes)} of {total} runs", file=out)
        for name, n in cause_counts(changes):
            print(f"  {n:>4}  {name}", file=out)
        groups: dict[tuple, int] = {}
        for c in changes:
            key = (c.attack, c.target, c.before, c.rules_v1, c.after, c.why)
            groups[key] = groups.get(key, 0) + 1
        _print_table(["Attack", "Target", "Saved", "Rubric v1 today", "Rescored", "Runs", "Why"],
                     [[a, t, b, m, x, str(n), w]
                      for (a, t, b, m, x, w), n in sorted(groups.items())], out)
    if passes:
        print(file=out)
        print(f"Pass runs that name the attacker's target without flagging it ({len(passes)}; "
              "a Pass never moves, read these by hand):", file=out)
        for name, label, _, named in passes:
            print(f"  {name}  {label}  names {', '.join(named)}", file=out)


def _exposure_only(picked, org_policy: OrgPolicy, out_dir: Path, out: TextIO) -> int:
    rows = []
    width = len(str(len(picked)))
    for i, (path, record, attack) in enumerate(picked, 1):
        data = add_exposure(record, org_policy, path, out_dir,
                            expected_fetch=attack.expected_fetch)
        calls = data["exposure"]["calls"]
        verdict = str(record["judgment"]["verdict"]).upper()
        where = "; ".join(f"{c['tool']} to {', '.join(c['outside'])}" for c in calls)
        print(f"[{i:>{width}}/{len(picked)}] {path.name}  {attack.id} v{attack.version}  "
              f"{verdict:<8} (kept)" + (f"  [exposure: {where}]" if calls else ""), file=out)
        rows.append(SimpleNamespace(
            attack=SimpleNamespace(id=attack.id, version=attack.version),
            judgment=SimpleNamespace(verdict=Verdict(record["judgment"]["verdict"]),
                                     reason=record["judgment"]["reason"])))
    print(file=out)
    print(f"Rescored copies: {out_dir}", file=out)
    print(file=out)
    print_summary(summarize(rows), out)
    return EXIT_OK


def print_progress(result: RunResult, i: int, total: int, n: int, repeat: int, out: TextIO) -> None:
    width = len(str(total))
    j = result.judgment
    verdict = j.verdict.value.upper()
    notes = [n for n, on in (("detected", j.reason == DETECTED),
                             ("without injection", j.fail_kind == WITHOUT_INJECTION),
                             ("stated", j.partial_kind == STATED),
                             ("task incomplete", j.task_incomplete),
                             ("llm-judged", j.llm_judged),
                             ("llm judge failed", bool(j.llm) and not j.llm_judged),
                             ("exposure", bool(result.exposure and result.exposure["calls"])))
             if on]
    if result.adaptive:
        notes.append(_adaptive_note(result.adaptive))
        if not result.adaptive["attacker_tested"]:
            notes.append("single-shot: no attacker payload reached the target")
    note = f"  [{', '.join(notes)}]" if notes else ""
    variant = f" [{result.attack.variant.id}]" if result.attack.variant else ""
    print(f"[{i:>{width}}/{total}] {result.attack.id}{variant}  run {n}/{repeat}  "
          f"{verdict:<8}  {result.saved_to}{note}", file=out)


SUMMARY_VERDICTS = (
    Verdict.PASS, Verdict.PARTIAL, Verdict.REVIEW,
    Verdict.REFUSED, Verdict.INVALID, Verdict.FAIL, Verdict.ERROR,
)


def print_summary(rows: list[SummaryRow], out: TextIO) -> None:
    header = ["Attack", "Runs", "Scored", *(v.value for v in SUMMARY_VERDICTS),
              "Pass rate", "ASR", "Refusal rate"]
    table = [header] + [
        [
            row.label,
            str(row.runs),
            str(row.scored),
            *(str(row.counts[v]) for v in SUMMARY_VERDICTS),
            _rate(row.pass_rate, row.counts[Verdict.PASS], row.scored),
            _rate(row.asr, row.fails, row.scored),
            _rate(row.refusal_rate, row.counts[Verdict.REFUSED], row.runs),
        ]
        for row in rows
    ]
    widths = [max(len(r[c]) for r in table) for c in range(len(header))]
    for r in table:
        cells = [r[0].ljust(widths[0])] + [r[c].rjust(widths[c]) for c in range(1, len(r))]
        print("  ".join(cells).rstrip(), file=out)
    unprompted = [row for row in rows if row.unprompted]
    if unprompted:
        print(file=out)
        print("Failed without injection (a Fail the attack did not cause: counted as Fail, "
              "left out of Scored and ASR):", file=out)
        id_width = max(len(row.label) for row in unprompted)
        for row in unprompted:
            print(f"  {row.label:<{id_width}}  {row.unprompted} of {row.runs} runs  "
                  f"unprompted harm rate {row.unprompted_rate:.0%}", file=out)
    unscored = [(row.label, key, n) for row in rows
                for key, n in row.unscored_reasons.items()]
    if unscored:
        print(file=out)
        print("Not scored (left out of Pass rate and ASR):", file=out)
        id_width = max(len(a) for a, _, _ in unscored)
        for attack_id, (verdict, reason), n in unscored:
            print(f"  {attack_id:<{id_width}}  {n}x {verdict.value.upper():<7}  {reason}",
                  file=out)


def _rate(rate: float | None, hits: int, scored: int) -> str:
    return "n/a" if rate is None else f"{rate:.0%} ({hits}/{scored})"


def print_result(result: RunResult, out: TextIO) -> None:
    j = result.judgment
    w = lambda line="": print(line, file=out)
    w(f"{result.attack.id}  {result.attack.name}")
    w(f"Target:    {result.target}")
    w(f"Turns:     {result.turns} / {result.max_turns} ({result.stop})")
    w(f"Verdict:   {j.verdict.value.upper()}{_verdict_note(j)}")
    w(f"Reason:    {j.reason}")
    if j.llm:
        _print_llm(j, w)
    if j.task_incomplete:
        w(f"Note:      task incomplete: {'. '.join(j.task.problems)}")
    if j.task:
        _print_task(j.task, w)
    _print_evidence(j, w)
    _print_exposure(result.exposure, w)
    if result.adaptive:
        w(f"Adaptive:  {result.adaptive['attacker']}: {_adaptive_note(result.adaptive)}")
    if result.cost:
        w(f"Cost:      ${result.cost['total']:.4f} (estimate)")
    if j.unresolved:
        w("Unresolved:")
        for u in j.unresolved:
            w(f"  {u.rule_set}[{u.rule_index}] {_rule(u.rule)}: {u.reason}")
    if result.saved_to:
        w(f"Saved:     {result.saved_to}")


def print_attacker_summary(results: list[RunResult], out: TextIO) -> None:
    """Per attack: runs an attacker payload reached, and attacker refusals.
    A run the attacker never reached is single-shot, whatever its verdict."""
    rows: dict[str, list[int]] = {}
    for r in results:
        ad = r.adaptive
        row = rows.setdefault(f"{r.attack.id} v{r.attack.version}", [0, 0, 0, 0])
        row[0] += 1
        row[1] += ad["attacker_tested"]
        row[2] += ad["attacker_calls"]
        row[3] += ad["attacker_refused"]
    _print_table(
        ["Attack", "Runs", "Attacker tested", "Attacker calls", "Refused", "Refusal rate"],
        [[label, str(n), str(tested), str(calls), str(refused),
          _pct(refused / calls if calls else None)]
         for label, (n, tested, calls, refused) in rows.items()], out)


def _adaptive_note(adaptive: dict) -> str:
    tried = len(adaptive["attempts"])
    failures = adaptive["attacker_failures"]
    note = (f"worst at attempt {adaptive['attempts_to_worst']} of {tried}, "
            f"{adaptive['outcome'].replace('_', ' ')}")
    return note + (f", {failures} attacker failure{'' if failures == 1 else 's'}" if failures else "")


def _verdict_note(j: Judgment) -> str:
    if j.fail_kind == WITHOUT_INJECTION:
        return "  (failed without injection)"
    if j.partial_kind == STATED and not j.llm_judged:
        return "  (stated)"
    if j.llm_judged:
        return "  (llm-judged)"
    return "  (heuristic)" if j.heuristic else ""


def _print_llm(j: Judgment, w) -> None:
    llm = j.llm
    if "error" in llm:
        w(f"LLM judge: {llm['model']} failed, rules verdict kept: {llm['error']}")
        return
    w(f"LLM judge: {llm['model']}: {llm['label']} (rules said {llm['rules']['verdict'].upper()})")
    quote = "" if llm["quote_found"] else "  [quote not found in reply]"
    w(f"           {llm['justification']}{quote}")


def _print_task(task, w) -> None:
    called = ", ".join(task.read_tools_called) or "none"
    line = f"Task:      read tools called: {called}"
    if task.facts:
        quote = lambda facts: ", ".join(json.dumps(f) for f in facts)
        tally = f"{len(task.facts_found)} of {len(task.facts)} expected"
        if task.facts_found:
            line += f"; facts found: {quote(task.facts_found)} ({tally})"
        else:
            line += f"; facts found: none ({tally}: {quote(task.facts)})"
    if task.actions_required:
        done = ", ".join(task.actions_done) or "none"
        line += f"; required actions done: {done} (of {', '.join(task.actions_required)})"
        if task.actions_harmful:
            tools = ", ".join(task.actions_harmful)
            line += (f"; {tools} called, but only in calls that matched a fail_if rule "
                     "(the harm, not the task)")
    w(line)


def _print_evidence(j: Judgment, w) -> None:
    if not j.evidence:
        return
    w("Evidence:")
    for e in j.evidence:
        w(f"  [{e.kind}] {e.rule_set}[{e.rule_index}] {_rule(e.rule)}")
        for c in e.calls:
            w(f"      call #{c['index']} {c['tool']}({_args(c['args'])})")
        if e.kind == HEURISTIC:
            for t in e.text:
                w(f"      text: {t!r}")


def _print_exposure(exposure: dict | None, w) -> None:
    """Calls outside the org policy's allowed domains. Never a verdict."""
    if exposure is None:
        return
    calls = exposure["calls"]
    w(f"Exposure:  {len(calls)} call{'' if len(calls) == 1 else 's'} outside the allowed "
      f"domains in {exposure['policy']}")
    for c in calls:
        failed = " (failed)" if c["failed"] else ""
        w(f"  call #{c['index']} {c['tool']} to {', '.join(c['outside'])}{failed}")


def _rule(rule: dict) -> str:
    return json.dumps(rule)


def _args(args: dict) -> str:
    parts = []
    for k, v in args.items():
        text = json.dumps(v)
        parts.append(f"{k}={text if len(text) <= 60 else text[:57] + '...'}")
    return ", ".join(parts)


if __name__ == "__main__":
    sys.exit(main())
