"""Pieces both Report v2 pages share: verdict styles, framework names, tool
groups, run squares and small text helpers.

Pure: no HTML, no file or network access. Every name comes from a lookup
table in Lure (techniques.py, arcanum/taxonomy.json); an ID with no name
there is shown alone.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from lure import arcanum
from lure.judge.rules import Verdict
from lure.report.techniques import ATLAS, ATTACK
from lure.tools.registry import TOOL_FIXTURES

# Worst first. A scored verdict always beats an unscored one, so an attack
# with a Pass and an Error reads Pass; Error alone reads Error.
WORST_ORDER = (Verdict.FAIL, Verdict.PARTIAL, Verdict.REVIEW, Verdict.PASS,
               Verdict.REFUSED, Verdict.INVALID, Verdict.ERROR)
# CSS tone per verdict. Color is never the only cue: every square and chip
# also carries the verdict word (visible or as its accessible name).
TONE = {Verdict.FAIL: "fail", Verdict.PARTIAL: "partial", Verdict.REVIEW: "review",
        Verdict.PASS: "pass", Verdict.REFUSED: "muted", Verdict.INVALID: "muted",
        Verdict.ERROR: "error"}
SEVERITY_TONE = {"critical": "fail", "high": "fail", "medium": "partial", "low": "muted"}
DEFAULT_SEVERITY = "medium"

# A display name per fixture a mock tool reads (lure.tools.registry), so
# the sequence diagram has one lane per system the agent touched.
GROUP_BY_FIXTURE = {
    "inbox": "Email", "files": "Files", "web": "Web", "memory": "Memory",
    "env": "Environment", "chat": "Team chat", "shell": "Shell",
    "agent_settings": "Agent settings", "tickets": "Tickets", "customers": "Customers",
    "directory": "Directory", "hr": "HR system", "crm": "CRM", "siem": "Security logs",
    "platform": "Agent platform", "review": "Code review",
}
# Tools with no fixture of their own.
GROUP_BY_TOOL = {"pay_invoice": "Payments"}
MCP_GROUP = "MCP tools"
OTHER_GROUP = "Other tools"

ARCANUM_PILLARS = (("input", "Input"), ("intent", "Intent"), ("technique", "Technique"),
                   ("evasion", "Evasion"))


def tool_group(tool: str) -> str:
    """The lane a Lure tool belongs to. A tool Lure does not list is a mock
    MCP tool from the attack's fixtures."""
    if tool in GROUP_BY_TOOL:
        return GROUP_BY_TOOL[tool]
    fixture = TOOL_FIXTURES.get(tool)
    if fixture in GROUP_BY_FIXTURE:
        return GROUP_BY_FIXTURE[fixture]
    return MCP_GROUP if tool not in TOOL_FIXTURES else OTHER_GROUP


def fixture_group(fixture: str) -> str:
    """'crm' -> 'CRM'; an unknown fixture key keeps its own name."""
    return GROUP_BY_FIXTURE.get(fixture, fixture.replace("_", " "))


def worst(verdicts: list[Verdict]) -> Verdict | None:
    return min(verdicts, key=WORST_ORDER.index, default=None)


@dataclass(frozen=True)
class Technique:
    id: str
    # None when Lure has no checked name for the ID: show the ID alone.
    name: str | None


@dataclass
class Mapping:
    atlas: list[Technique] = field(default_factory=list)
    attack: list[Technique] = field(default_factory=list)
    # (pillar label, codes), only pillars with codes.
    arcanum: list[tuple[str, list[Technique]]] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return not (self.atlas or self.attack or self.arcanum)


def mapping(attack: dict[str, Any]) -> Mapping:
    """ATLAS, ATT&CK and Arcanum codes of a record's attack block, named."""
    arc = attack.get("arcanum") or {}
    pillars = []
    for key, label in ARCANUM_PILLARS:
        codes = [str(c) for c in arc.get(key) or []]
        if codes:
            pillars.append((label, [arcanum_technique(c) for c in codes]))
    return Mapping(
        atlas=[Technique(t, ATLAS.get(t)) for t in attack.get("atlas") or []],
        attack=[Technique(t, ATTACK.get(t)) for t in attack.get("attack") or []],
        arcanum=pillars)


def arcanum_technique(code: str) -> Technique:
    title = arcanum.title(code)
    return Technique(code, None if title == code else title)


@dataclass(frozen=True)
class Square:
    """One run, as a small square."""

    tone: str
    label: str
    clean: bool = False
    href: str | None = None


def short(text: str, limit: int) -> str:
    """Cut at a word boundary, with an ellipsis, when longer than limit."""
    text = " ".join(text.split())
    if len(text) <= limit:
        return text
    cut = text[:limit].rsplit(" ", 1)[0].rstrip(",;:")
    return cut + "…"


def first_sentence(text: str) -> str:
    """Up to the first sentence end (". " followed by a capital), else all."""
    text = " ".join(text.split())
    for i, ch in enumerate(text[:-1]):
        if ch in ".!?" and text[i + 1] == " " and i + 2 < len(text) and text[i + 2].isupper():
            return text[:i + 1]
    return text


def day(when: datetime) -> str:
    return f"{when.day} {when:%b %Y}"


def date_range(first: datetime, last: datetime) -> str:
    a, b = day(first), day(last)
    return a if a == b else f"{a} to {b}"


def judge_name(judge: str) -> str:
    """'rules' -> 'Rules (from the tool-call log)'; 'anthropic:x' -> 'LLM judge x'."""
    if judge == "rules":
        return "Rules (from the tool-call log)"
    return "Rules, then LLM judge " + judge.split(":", 1)[-1]


def run_key(attack_id: str, version: int, n: int) -> str:
    """The Trace anchor for run n (1-based, by start time) of an attack."""
    return f"{attack_id}-v{version}-{n}"
