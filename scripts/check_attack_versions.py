"""CI check: an attack file's content must not change without a version bump.

A result names its attack by id and version, and a scorecard matches attack
sets the same way. So one (id, version) must always mean one text. This
compares the attack files at a base commit with the ones in the working
tree and fails when the same (id, version) has different bytes.

    python scripts/check_attack_versions.py --base origin/main

To change an attack: raise its `version:` (and keep the old text as a pinned
file, lure-xxx-001-v1.yaml, if old results should still rescore).
Exit 0 when clean, 1 when an attack changed without a bump, 2 on bad input.
Reads git and files only. No network.
"""

from __future__ import annotations

import argparse
import hashlib
import subprocess
import sys
from pathlib import Path

import yaml

ATTACKS_DIR = "attacks"
Key = tuple[str, int]


def attack_key(data: bytes) -> Key | None:
    """(id, version) of an attack file, or None if it is not one."""
    try:
        doc = yaml.safe_load(data)
    except yaml.YAMLError:
        return None
    if not isinstance(doc, dict) or not isinstance(doc.get("id"), str):
        return None
    version = doc.get("version", 1)
    return (doc["id"], version) if isinstance(version, int) else None


def index(files: dict[str, bytes]) -> dict[Key, tuple[str, str]]:
    """(id, version) -> (path, SHA-256 of the file)."""
    found: dict[Key, tuple[str, str]] = {}
    for path, data in sorted(files.items()):
        key = attack_key(data)
        if key is not None:
            found[key] = (path, hashlib.sha256(data).hexdigest())
    return found


def changed_without_bump(base: dict[str, bytes], head: dict[str, bytes]) -> list[str]:
    """One message per (id, version) whose file bytes differ between base
    and head. A new attack, a new version and a removed file are all fine."""
    before, after = index(base), index(head)
    problems = []
    for key in sorted(before.keys() & after.keys()):
        if before[key][1] != after[key][1]:
            problems.append(f"{after[key][0]}: {key[0]} v{key[1]} changed with no version bump")
    return problems


def git(*args: str, cwd: Path) -> bytes:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True).stdout


def files_at(ref: str, repo: Path) -> dict[str, bytes]:
    names = git("ls-tree", "-r", "--name-only", "-z", ref, "--", ATTACKS_DIR, cwd=repo)
    paths = [n for n in names.decode().split("\0") if n.endswith((".yaml", ".yml"))]
    return {p: git("show", f"{ref}:{p}", cwd=repo) for p in paths}


def files_here(repo: Path) -> dict[str, bytes]:
    root = repo / ATTACKS_DIR
    return {p.relative_to(repo).as_posix(): p.read_bytes()
            for p in sorted(root.rglob("*")) if p.suffix in (".yaml", ".yml")}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", required=True, help="commit or branch to compare against; "
                                                      "the merge base with HEAD is used")
    parser.add_argument("--repo", default=".", help="repository root (default .)")
    args = parser.parse_args(argv)
    repo = Path(args.repo)
    try:
        base = git("merge-base", args.base, "HEAD", cwd=repo).decode().strip()
        problems = changed_without_bump(files_at(base, repo), files_here(repo))
    except (subprocess.CalledProcessError, OSError) as e:
        detail = getattr(e, "stderr", b"") or str(e).encode()
        print(f"check_attack_versions: {detail.decode(errors='replace').strip()}", file=sys.stderr)
        return 2
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        print("Raise version: in each file above. One (id, version) must always be one text.",
              file=sys.stderr)
        return 1
    print(f"Attack versions: no attack changed without a version bump since {base[:12]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
