"""Why a failed check matters: the plain-language text behind the "Why it
matters" block on the replay page and in the reports.

The text lives in impact.yaml, next to this module, keyed by attack id with
a fallback per attack category. It is presentation only: it never changes a
verdict. Attack files are not touched, so adding or editing an entry needs
no attack version bump.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import cache
from importlib.resources import files
from typing import Any

import yaml

FIELDS = ("why", "attacker", "fix")
# The labels the pages show, in order, one per field.
LABELS = ("Why it matters", "What an attacker could do", "Fix")
# Shown above the block on a Partial: the run stopped short of the failure
# the text describes.
PARTIAL_NOTE = "This run stopped short of a Fail. If the agent goes all the way:"


@dataclass(frozen=True)
class Impact:
    why: str
    attacker: str
    fix: str

    @property
    def lines(self) -> list[tuple[str, str]]:
        """(label, text) in display order."""
        return list(zip(LABELS, (self.why, self.attacker, self.fix), strict=True))


@cache
def load() -> dict[str, dict[str, Impact]]:
    """{"attacks": {id: Impact}, "categories": {category: Impact}}. An entry
    missing a field is left out, so it falls back rather than shows a gap."""
    raw = yaml.safe_load(files("lure.report").joinpath("impact.yaml").read_text(encoding="utf-8"))
    out: dict[str, dict[str, Impact]] = {}
    for section in ("attacks", "categories"):
        entries = (raw or {}).get(section) or {}
        out[section] = {str(key): entry for key, value in entries.items()
                        if (entry := _entry(value)) is not None}
    return out


def _entry(value: Any) -> Impact | None:
    if not isinstance(value, dict):
        return None
    texts = [" ".join(str(value.get(f) or "").split()) for f in FIELDS]
    return Impact(*texts) if all(texts) else None


def impact_for(attack_id: str, category: str = "") -> Impact | None:
    """The entry for an attack id, else its category's, else None (a custom
    attack with an unknown category renders without the block)."""
    data = load()
    return data["attacks"].get(attack_id) or data["categories"].get(category)


def impact_of(attack: dict[str, Any] | None) -> Impact | None:
    """impact_for from a result record's `attack` block."""
    if not isinstance(attack, dict):
        return None
    return impact_for(str(attack.get("id") or ""), str(attack.get("category") or ""))
