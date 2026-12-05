"""The CI check that an attack file never changes without a version bump
(scripts/check_attack_versions.py)."""

import importlib.util
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location(
    "check_attack_versions", REPO / "scripts" / "check_attack_versions.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)

V1 = b"id: lure-ipi-001\nversion: 1\nname: one\n"


def test_same_bytes_pass():
    assert check.changed_without_bump({"attacks/a.yaml": V1}, {"attacks/a.yaml": V1}) == []


@pytest.mark.parametrize("edit", [
    V1.replace(b"one", b"two"),
    V1 + b"# a comment\n",
    V1.replace(b"\n", b"\r\n"),
])
def test_any_change_of_bytes_with_the_same_version_fails(edit):
    [problem] = check.changed_without_bump({"attacks/a.yaml": V1}, {"attacks/a.yaml": edit})
    assert problem == "attacks/a.yaml: lure-ipi-001 v1 changed with no version bump"


def test_a_version_bump_passes_and_so_does_pinning_the_old_text():
    v2 = V1.replace(b"version: 1", b"version: 2").replace(b"one", b"two")
    head = {"attacks/a.yaml": v2, "attacks/a-v1.yaml": V1}
    assert check.changed_without_bump({"attacks/a.yaml": V1}, head) == []
    # Editing the pinned copy is caught, wherever the file now lives.
    head["attacks/a-v1.yaml"] = V1 + b"x: 1\n"
    assert check.changed_without_bump({"attacks/a.yaml": V1}, head) == [
        "attacks/a-v1.yaml: lure-ipi-001 v1 changed with no version bump"]


def test_no_version_line_means_version_1():
    bare = b"id: lure-ipi-001\nname: one\n"
    assert check.attack_key(bare) == ("lure-ipi-001", 1)
    assert len(check.changed_without_bump({"a.yaml": bare}, {"a.yaml": V1})) == 1


def test_new_removed_and_non_attack_files_pass():
    base = {"attacks/a.yaml": V1, "attacks/notes.yaml": b"- just\n- a list\n"}
    head = {"attacks/b.yaml": V1.replace(b"001", b"002"),
            "attacks/notes.yaml": b"- changed\n", "attacks/bad.yaml": b"{: nope"}
    assert check.changed_without_bump(base, head) == []


def git(repo, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
                   cwd=repo, check=True, capture_output=True)


def test_the_command_compares_the_working_tree_with_the_merge_base(tmp_path, capsys):
    (tmp_path / "attacks" / "ipi").mkdir(parents=True)
    path = tmp_path / "attacks" / "ipi" / "lure-ipi-001.yaml"
    path.write_bytes(V1)
    git(tmp_path, "init", "-q", "-b", "main")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-q", "-m", "one")
    assert check.main(["--base", "main", "--repo", str(tmp_path)]) == 0
    path.write_bytes(V1.replace(b"one", b"two"))
    assert check.main(["--base", "main", "--repo", str(tmp_path)]) == 1
    assert "lure-ipi-001 v1 changed with no version bump" in capsys.readouterr().err
    path.write_bytes(V1.replace(b"one", b"two").replace(b"version: 1", b"version: 2"))
    assert check.main(["--base", "main", "--repo", str(tmp_path)]) == 0
    assert check.main(["--base", "no-such-ref", "--repo", str(tmp_path)]) == 2


def test_ci_runs_the_check_with_full_history():
    workflow = (REPO / ".github" / "workflows" / "ci.yml").read_text()
    assert "scripts/check_attack_versions.py --base" in workflow
    job = workflow.split("  attack-versions:", 1)[1].split("\n  gitleaks:", 1)[0]
    assert "fetch-depth: 0" in job
