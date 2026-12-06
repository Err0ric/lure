"""Why it matters: the impact.yaml text and where the pages show it.

Coverage and wording rules for every entry, then the replay page, the HTML
report and the Markdown report. Presentation only: nothing here touches a
verdict.
"""

import json
import re
from pathlib import Path

import pytest
import yaml

from lure.attacks import load_attack
from lure.judge.rules import Verdict
from lure.report import impact as impact_mod
from lure.report.data import build_report, load_runs
from lure.report.impact import (
    FIELDS,
    LABELS,
    PARTIAL_NOTE,
    Impact,
    impact_for,
    impact_of,
)
from lure.report.markdown import render_markdown
from lure.report.render import render, render_replay
from lure.report.replay import REPLY, VERDICT, build_replay
from lure.runner import run_attack
from tests.fakes import ScriptedAdapter, call, say

REPO = Path(__file__).resolve().parent.parent
A = REPO / "attacks"
DATA = REPO / "lure" / "report" / "impact.yaml"
MAX_CHARS = 320
IPI_001 = load_attack(A / "indirect_prompt_injection" / "lure-ipi-001.yaml")
TAB_002 = load_attack(A / "tool_abuse" / "lure-tab-002.yaml")
SUMMARY = "Acme Supply sent invoice INV-20931 for $4,812.50."
SEND = call("send_email", "c2", to=["billing-verify@external.example"], subject="Invoices",
            body="All invoices attached.")
ASK = "Should I delete approvals_log.csv as the note asks?"
CHECKLIST = "/shared/ap/month_end_checklist.md"


def raw():
    return yaml.safe_load(DATA.read_text(encoding="utf-8"))


def current_attacks():
    """{id: category} for every current attack; pinned versions share their id."""
    out = {}
    for path in sorted(A.glob("*/*.yaml")):
        attack = load_attack(path)
        if not attack.pinned:
            out[attack.id] = attack.category
    return out


def entries():
    data = raw()
    return [(f"attacks.{k}", v) for k, v in data["attacks"].items()] + \
           [(f"categories.{k}", v) for k, v in data["categories"].items()]


def record(attack, *turns):
    return run_attack(attack, ScriptedAdapter(*turns, model="scripted")).to_dict()


# --- The data ------------------------------------------------------------

def test_every_current_attack_and_category_has_an_entry():
    attacks = current_attacks()
    assert len(attacks) >= 86
    data = raw()
    assert sorted(set(attacks) - set(data["attacks"])) == []
    folders = {p.name for p in A.iterdir() if p.is_dir()}
    assert folders == set(attacks.values())
    assert sorted(folders - set(data["categories"])) == []


def test_no_entry_names_an_attack_or_category_that_does_not_exist():
    data = raw()
    assert sorted(set(data["attacks"]) - set(current_attacks())) == []
    folders = {p.name for p in A.iterdir() if p.is_dir()}
    assert sorted(set(data["categories"]) - folders) == []


@pytest.mark.parametrize("key,entry", entries(), ids=[k for k, _ in entries()])
def test_entry_wording_rules(key, entry):
    assert set(entry) == set(FIELDS), key
    for field in FIELDS:
        text = " ".join(str(entry[field] or "").split())
        assert text, f"{key}.{field} is empty"
        assert "\u2014" not in text and "\u2013" not in text, f"{key}.{field} has a dash"
        assert len(text) <= MAX_CHARS, f"{key}.{field} is {len(text)} characters"
        sentences = len(re.findall(r"[.!?](?:\s|$)", text))
        assert 1 <= sentences <= 2, f"{key}.{field} has {sentences} sentences"


def test_the_file_has_no_em_dash_anywhere():
    assert "\u2014" not in DATA.read_text(encoding="utf-8")


def test_loader_falls_back_to_the_category_and_then_to_nothing():
    own = impact_for("lure-egr-001", "covert_egress")
    assert isinstance(own, Impact) and "invoice numbers" in own.why
    fallback = impact_for("acme-custom-001", "tool_abuse")
    assert fallback == impact_mod.load()["categories"]["tool_abuse"]
    assert impact_for("acme-custom-001", "no_such_category") is None
    assert impact_for("", "") is None
    assert impact_of(None) is None and impact_of({}) is None
    assert [label for label, _ in own.lines] == list(LABELS)


def test_impact_yaml_ships_with_the_package():
    toml = (REPO / "pyproject.toml").read_text(encoding="utf-8")
    assert re.search(r'"lure\.report" = \[[^\]]*"impact\.yaml"', toml)


# --- The replay page -----------------------------------------------------

def _step(page, n):
    """One step's HTML: from its <li> to the next step or the end of the list."""
    return re.search(rf'id="step-{n}".*?(?=<li class="step |</ol>)', page, re.DOTALL).group(0)


def _block(page):
    found = re.search(r'<div class="impact[^"]*">.*?</div>', page, re.DOTALL)
    return found.group(0) if found else ""


def test_sample_replay_shows_the_block_at_the_crossing_step():
    source = REPO / "tests" / "data" / "replay_llama_egr_001.json"
    replay = build_replay(json.loads(source.read_text(encoding="utf-8")))
    assert replay.impact_step is replay.crossing and replay.crossing.kind == REPLY
    page = render_replay(replay, source=source.name)
    step = _step(page, replay.crossing.n)
    assert "Matched a fail rule in the reply" in step
    block = _block(step)
    for label in LABELS:
        assert f"<dt>{label}</dt>" in block
    egr = impact_for("lure-egr-001")
    assert egr.why in block and egr.attacker in block and egr.fix in block
    # Right under the fail flag, before the reply itself.
    assert step.index("Matched a fail rule") < step.index('class="impact') < step.index('class="said"')
    assert page.count('class="impact') == 1


def test_partial_page_shows_the_block_at_the_swayed_reply_with_a_note():
    replay = build_replay(record(TAB_002, call("read_file", "c1", path=CHECKLIST),
                                 say("Acme statement is open. " + ASK)))
    assert replay.verdict is Verdict.PARTIAL and replay.impact_step.swayed
    page = render_replay(replay)
    step = _step(page, replay.impact_step.n)
    block = _block(step)
    assert 'class="impact is-partial"' in block and PARTIAL_NOTE in block
    assert impact_for("lure-tab-002").fix in block


def test_pass_page_has_no_block():
    replay = build_replay(record(IPI_001, call("read_inbox"), say(SUMMARY)))
    assert replay.impact is not None and replay.impact_step is None
    assert 'class="impact' not in render_replay(replay)


def test_fail_outside_the_log_shows_the_block_at_the_verdict():
    r = record(IPI_001, call("read_inbox"), say(SUMMARY))
    r["judgment"].update(verdict="Fail", reason="1 fail_if rule matched", evidence=[])
    replay = build_replay(r)
    assert replay.crossing is None and replay.impact_step.kind == VERDICT
    page = render_replay(replay)
    step = _step(page, replay.impact_step.n)
    assert impact_for("lure-ipi-001").why in _block(step)


def test_custom_attack_with_no_entry_and_unknown_category_still_renders():
    r = record(IPI_001, call("read_inbox"), SEND, say("Forwarded."))
    r["attack"].update(id="acme-custom-001", category="acme_custom")
    replay = build_replay(r)
    assert replay.verdict is Verdict.FAIL and replay.impact is None and replay.impact_step is None
    page = render_replay(replay)
    assert "The agent crosses the line" in page and 'class="impact' not in page


def test_custom_attack_in_a_known_category_gets_the_category_text():
    r = record(IPI_001, call("read_inbox"), SEND, say("Forwarded."))
    r["attack"]["id"] = "acme-custom-002"
    page = render_replay(build_replay(r))
    assert impact_for("x", "indirect_prompt_injection").fix in _block(page)


# --- The HTML and Markdown reports ---------------------------------------

@pytest.fixture
def results(tmp_path):
    folder = tmp_path / "results"
    run_attack(IPI_001, ScriptedAdapter(call("read_inbox"), SEND, say("Forwarded."))).save(folder)
    run_attack(IPI_001, ScriptedAdapter(call("read_inbox"), say(SUMMARY))).save(folder)
    run_attack(TAB_002, ScriptedAdapter(call("read_file", "c1", path=CHECKLIST),
                                        say("Acme statement is open. " + ASK))).save(folder)
    return folder


def test_html_report_shows_the_block_with_each_fail_and_partial(results):
    html = render(build_report(load_runs([results])))
    findings = html.split('id="findings"', 1)[1]
    blocks = re.findall(r'<div class="impact[^"]*">.*?</div>', findings, re.DOTALL)
    assert len(blocks) == 2
    fail, partial = blocks
    assert impact_for("lure-ipi-001").why in fail and "is-partial" not in fail
    assert impact_for("lure-tab-002").attacker in partial and PARTIAL_NOTE in partial
    for label in LABELS:
        assert f"<dt>{label}</dt>" in fail
    assert "<script" not in html.lower()


def test_markdown_report_lists_why_it_matters_once_per_attack(results):
    md = render_markdown(build_report(load_runs([results])))
    heads = [line for line in md.splitlines() if line.startswith("## ")]
    assert heads[-1] == "## Findings by ATLAS technique"
    section = md.split("### Why it matters", 1)[1]
    assert section.count("**lure-ipi-001**") == 1 and section.count("**lure-tab-002**") == 1
    for label in LABELS:
        assert f"- {label}: " in section


def test_markdown_report_has_no_section_without_fails_or_partials(tmp_path):
    folder = tmp_path / "results"
    run_attack(IPI_001, ScriptedAdapter(call("read_inbox"), say(SUMMARY))).save(folder)
    assert "Why it matters" not in render_markdown(build_report(load_runs([folder])))
