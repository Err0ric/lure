"""The approval page stays byte-identical: Report v2 adds a criteria list
to ApprovalPage, and the page itself must not change. The golden files
were written from main before that field existed.

Regenerate (only for an intended page change): LURE_UPDATE_GOLDEN=1."""

import os
from datetime import UTC, datetime
from pathlib import Path

import pytest

from lure.policy import load as load_policy
from lure.policy import parse
from lure.report.approval import build_approval, load_manifest, render_markdown
from lure.report.data import build_report, load_clean_runs, load_runs
from lure.report.render import render_approval
from lure.rescore import attack_index

REPO = Path(__file__).resolve().parent.parent
FOLDER = REPO / "tests" / "data" / "report_v2_profile"
GOLDEN = REPO / "tests" / "golden" / "approval"
NOW = datetime(2026, 12, 4, 9, 0, tzinfo=UTC)
VERSION = "0.0.0-golden"
POLICIES = {
    # Relative, as a user passes it: the page shows the path as given.
    "repo-policy": lambda: load_policy("lure.yaml"),
    # Looser fail limit, more runs needed: Approve with conditions, Preliminary.
    "lenient": lambda: parse({"approval": {"reject_fail_rate": 0.5, "min_runs_per_attack": 5}}),
}


def page(policy):
    runs = load_runs([FOLDER])
    report = build_report(runs, clean=load_clean_runs([FOLDER]))
    gate = policy.gate_saved([(r.record, str(r.path)) for r in runs])
    return build_approval(report, load_manifest([FOLDER]), policy, gate,
                          attack_index(REPO / "attacks"), now=NOW)


@pytest.mark.parametrize("name", sorted(POLICIES))
def test_approval_page_is_byte_identical(name, monkeypatch):
    monkeypatch.chdir(REPO)
    # The page names the Lure version; pin it so a release does not churn.
    monkeypatch.setattr("lure.report.approval.__version__", VERSION)
    p = page(POLICIES[name]())
    for suffix, text in ((".html", render_approval(p)), (".md", render_markdown(p))):
        path = GOLDEN / f"{name}{suffix}"
        if os.environ.get("LURE_UPDATE_GOLDEN"):
            path.write_text(text, encoding="utf-8")
        assert text == path.read_text(encoding="utf-8"), f"{path.name} changed"
