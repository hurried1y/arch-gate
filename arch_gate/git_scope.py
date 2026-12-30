"""Git diff scope helper for incremental --changed-only / --diff-base gating."""

import os
import subprocess
from typing import List, Optional, Set, Tuple

from arch_gate.ir import Finding, ModuleIR


def _run_git(cwd: str, args: List[str]) -> Tuple[int, str, str]:
    res = subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
    )
    return res.returncode, res.stdout, res.stderr


def find_git_root(target_dir: str) -> Optional[str]:
    code, out, _ = _run_git(target_dir, ["rev-parse", "--show-toplevel"])
    if code != 0:
        return None
    root = out.strip()
    return os.path.abspath(root) if root else None


def collect_changed_java_files(target_dir: str, diff_base: Optional[str] = None) -> Set[str]:
    """Returns absolute paths of changed .java files in working tree or relative to diff_base."""
    git_root = find_git_root(target_dir)
    if not git_root:
        raise RuntimeError(f"Not inside a git repository: {target_dir}")

    rel_paths: Set[str] = set()
    if diff_base:
        code, out, err = _run_git(git_root, ["diff", "--name-only", "--diff-filter=ACMRT", f"{diff_base}...HEAD"])
        if code != 0:
            code, out, err = _run_git(git_root, ["diff", "--name-only", "--diff-filter=ACMRT", diff_base])
        if code != 0:
            raise RuntimeError(f"git diff against '{diff_base}' failed: {err.strip()}")
        for line in out.splitlines():
            if line.strip().endswith(".java"):
                rel_paths.add(line.strip())
    else:
        for cmd in (
            ["diff", "--name-only", "--diff-filter=ACMRT"],
            ["diff", "--cached", "--name-only", "--diff-filter=ACMRT"],
            ["ls-files", "--others", "--exclude-standard"],
        ):
            code, out, err = _run_git(git_root, cmd)
            if code != 0:
                raise RuntimeError(f"git {' '.join(cmd)} failed: {err.strip()}")
            for line in out.splitlines():
                if line.strip().endswith(".java"):
                    rel_paths.add(line.strip())

    return {os.path.realpath(os.path.join(git_root, p)) for p in rel_paths}


def filter_findings_by_changed_files(
    ir: ModuleIR,
    findings: List[Finding],
    changed_files: Set[str],
) -> List[Finding]:
    """Keeps findings whose location or affected cycle subpackages touch changed_files."""
    if not changed_files:
        return []
    norm_changed = {os.path.realpath(p) for p in changed_files}
    changed_pkgs = {fm.pkg for fm in ir.files if os.path.realpath(fm.path) in norm_changed}

    filtered: List[Finding] = []
    for f in findings:
        if os.path.realpath(f.path) in norm_changed:
            filtered.append(f)
            continue
        if f.rule == "package-cycle" and f.fingerprint.startswith("package-cycle|"):
            cycle_pkgs = set(f.fingerprint.split("|")[1:])
            if cycle_pkgs & changed_pkgs:
                filtered.append(f)
    return filtered
