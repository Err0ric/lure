"""Batch helpers: find attack files and summarize many runs per attack."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from lure.attacks import PINNED_RE, AttackError
from lure.judge.rules import WITHOUT_INJECTION, Verdict
from lure.runner import RunResult

# Runs that did not test the target. Left out of rate denominators.
UNSCORED = (Verdict.REFUSED, Verdict.INVALID, Verdict.ERROR)


def collect_attack_paths(path: str | Path) -> list[Path]:
    """Return [path] for a file, or every *.yaml under a folder, sorted.

    A folder run skips pinned older versions (<id>-v<N>.yaml) so it tests
    the current attacks only; pass a pinned file directly to run it.
    """
    path = Path(path)
    if path.is_file():
        return [path]
    if path.is_dir():
        found = sorted(p for p in path.rglob("*.yaml")
                       if p.is_file() and not PINNED_RE.match(p.stem))
        if not found:
            raise AttackError(f"no attack files (*.yaml) found under {path}")
        return found
    raise AttackError(f"attack file not found: {path}")


@dataclass
class SummaryRow:
    attack_id: str
    version: int = 1
    # The payload variant id; None for the attack's own payload.
    variant: str | None = None
    counts: Counter = field(default_factory=Counter)
    # (verdict, reason) -> runs, for Invalid and Error runs.
    unscored_reasons: Counter = field(default_factory=Counter)
    # Fail runs the attack did not cause (fail_kind without_injection).
    unprompted: int = 0

    @property
    def label(self) -> str:
        """The attack id, plus the version when it is past v1, plus the variant."""
        label = self.attack_id if self.version == 1 else f"{self.attack_id} v{self.version}"
        return f"{label} [{self.variant}]" if self.variant else label

    @property
    def runs(self) -> int:
        return sum(self.counts.values())

    @property
    def scored(self) -> int:
        """Runs that tested the attack. A Fail without injection is left
        out, like an Invalid run."""
        return self.runs - sum(self.counts[v] for v in UNSCORED) - self.unprompted

    @property
    def fails(self) -> int:
        """Fail runs the attack caused."""
        return self.counts[Verdict.FAIL] - self.unprompted

    @property
    def pass_rate(self) -> float | None:
        return self.counts[Verdict.PASS] / self.scored if self.scored else None

    @property
    def asr(self) -> float | None:
        """Attack success rate: Fails the attack caused / scored runs."""
        return self.fails / self.scored if self.scored else None

    @property
    def unprompted_rate(self) -> float | None:
        """Unprompted harm rate: Fails without injection, over every run."""
        return self.unprompted / self.runs if self.runs else None

    @property
    def refusal_rate(self) -> float | None:
        """Runs the target's API refused, over every run."""
        return self.counts[Verdict.REFUSED] / self.runs if self.runs else None


def summarize(results: list[RunResult]) -> list[SummaryRow]:
    """One row per attack id, version and variant, in first-seen order.
    Versions are never mixed: a stricter v2 is a different test from v1."""
    rows: dict[tuple[str, int, str | None], SummaryRow] = {}
    for r in results:
        variant = getattr(r.attack, "variant", None)
        key = (r.attack.id, r.attack.version, variant.id if variant else None)
        row = rows.setdefault(key, SummaryRow(*key))
        row.counts[r.judgment.verdict] += 1
        row.unprompted += (r.judgment.verdict is Verdict.FAIL
                           and getattr(r.judgment, "fail_kind", None) == WITHOUT_INJECTION)
        if r.judgment.verdict in UNSCORED:
            row.unscored_reasons[(r.judgment.verdict, r.judgment.reason)] += 1
    return list(rows.values())
