"""Command-line entry point for arch-gate."""

import argparse
import glob
import json
import os
import sys
import time
from typing import List, Optional, Set, Tuple

from arch_gate import __version__
from arch_gate.analyzers.java import analyze_java_workspace
from arch_gate.config import (
    DEFAULT_BASELINE_NAME,
    GateConfig,
    discover_config_path,
    load_baseline,
    load_config,
    render_sample_config,
    write_baseline,
)
from arch_gate.formatters import (
    format_agent,
    format_human,
    format_json,
    format_mermaid,
    format_sarif,
    rel_path,
)
from arch_gate.git_scope import collect_changed_java_files, filter_findings_by_changed_files
from arch_gate.ir import Finding, ModuleIR
from arch_gate.rules import evaluate_all_rules
from arch_gate.rules.workspace import evaluate_workspace_rules, infer_module_name

PRUNED_WALK_DIRS = {
    ".git",
    ".idea",
    ".venv",
    "__pycache__",
    "build",
    "dist",
    "node_modules",
    "out",
    "target",
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="arch-gate",
        description="Zero-build-dependency cross-file architecture gate for Java modules.",
    )
    parser.add_argument(
        "target_dirs",
        nargs="+",
        help="Target Java package directory (or multiple modules / workspace root)",
    )
    parser.add_argument("--config", default=None, help="Path to .arch-gate.yml or .json (auto-discovered if omitted)")
    parser.add_argument(
        "--analyzer",
        choices=("auto", "ast", "regex"),
        default=None,
        help="Java analyzer backend: auto (JDK 17+ javac AST -> regex fallback), ast, or regex",
    )
    parser.add_argument("--no-cache", action="store_true", help="Disable per-file AST cache")
    parser.add_argument("--base-package", default="", help="Override base package name")
    parser.add_argument("--max-lines", type=int, default=None, help="Override class line count warning threshold")
    parser.add_argument("--max-fan-out", type=int, default=None, help="Override cross-subpackage fan-out threshold")
    parser.add_argument("--max-nested-types", type=int, default=None, help="Override nested type count threshold")
    parser.add_argument(
        "--format",
        choices=("human", "agent", "json", "sarif", "mermaid"),
        default="human",
        help="Output format (default: human)",
    )
    parser.add_argument("--baseline", default=None, help="Baseline JSON path to suppress pre-existing findings")
    parser.add_argument(
        "--write-baseline",
        nargs="?",
        const=DEFAULT_BASELINE_NAME,
        default=None,
        help=f"Write current findings as baseline JSON (default: {DEFAULT_BASELINE_NAME})",
    )
    parser.add_argument(
        "--changed-only",
        action="store_true",
        help="Only report findings touching git-modified/untracked .java files (full module still analyzed)",
    )
    parser.add_argument(
        "--diff-base",
        default=None,
        help="Git ref for incremental gating (e.g. origin/main or HEAD~1); implies --changed-only",
    )
    parser.add_argument("--init-config", action="store_true", help="Print a starter .arch-gate.yml for target_dir and exit")
    parser.add_argument("--show-dag", action="store_true", help="Include subpackage dependency table in human output")
    parser.add_argument("--strict", action="store_true", help="Exit with code 1 when any unsuppressed ERROR exists")
    parser.add_argument("--fail-on-warn", action="store_true", help="Exit with code 1 when any unsuppressed ERROR or WARN exists")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _discover_nested_submodules(root_dir: str) -> List[str]:
    """Recursively discovers all `**/src/main/java` module roots under root_dir."""
    found: List[str] = []
    for dirpath, dirnames, _ in os.walk(root_dir):
        dirnames[:] = sorted(d for d in dirnames if d not in PRUNED_WALK_DIRS and not d.startswith("."))
        cand = os.path.join(dirpath, "src", "main", "java")
        if os.path.isdir(cand):
            found.append(os.path.abspath(cand))
            # Do not descend into `src` of a discovered module, but still inspect sibling nested modules
            if "src" in dirnames:
                dirnames.remove("src")
    return sorted(set(found))


def _expand_targets(raw_targets: List[str], explicit_config: Optional[str]) -> List[str]:
    """Expands workspace roots containing .arch-gate.yml `modules:` or nested `**/src/main/java` submodules."""
    expanded: List[str] = []
    for raw in raw_targets:
        abs_dir = os.path.abspath(raw)
        if not os.path.isdir(abs_dir):
            raise FileNotFoundError(f"directory not found: {abs_dir}")

        cfg_path = discover_config_path(abs_dir, explicit_config)
        cfg = load_config(cfg_path)
        if cfg.modules and cfg.config_dir and os.path.abspath(cfg.config_dir) == abs_dir:
            for mod in cfg.modules:
                mod_path = os.path.abspath(os.path.join(cfg.config_dir, mod))
                if os.path.isdir(mod_path):
                    expanded.append(mod_path)
            continue

        direct_main = os.path.join(abs_dir, "src", "main", "java")
        if os.path.isdir(direct_main):
            expanded.append(direct_main)
            continue

        has_direct_java = bool(glob.glob(os.path.join(abs_dir, "*.java")))
        if not has_direct_java and "src/main/java" not in abs_dir.replace("\\", "/"):
            submodules = _discover_nested_submodules(abs_dir)
            if submodules:
                expanded.extend(submodules)
                continue

        expanded.append(abs_dir)
    return expanded


def _apply_cli_overrides(cfg: GateConfig, args: argparse.Namespace) -> GateConfig:
    if args.base_package:
        cfg.base_package = args.base_package
    if args.analyzer is not None:
        cfg.analyzer = args.analyzer
    if args.max_lines is not None:
        cfg.max_lines = args.max_lines
    if args.max_fan_out is not None:
        cfg.max_fan_out = args.max_fan_out
    if args.max_nested_types is not None:
        cfg.max_nested_types = args.max_nested_types
    return cfg


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    t0 = time.monotonic()
    cwd = os.getcwd()
    try:
        targets = _expand_targets(args.target_dirs, args.config)
    except FileNotFoundError as exc:
        print(f"arch-gate: {exc}", file=sys.stderr)
        return 2

    try:
        baseline_fps = load_baseline(args.baseline)
    except FileNotFoundError as exc:
        print(f"arch-gate: {exc}", file=sys.stderr)
        return 2

    changed_files: Optional[Set[str]] = None
    if args.changed_only or args.diff_base:
        try:
            changed_files = collect_changed_java_files(targets[0], diff_base=args.diff_base)
        except RuntimeError as exc:
            print(f"arch-gate: {exc}", file=sys.stderr)
            return 2

    # Load per-module configs up front and run ONE unified workspace analysis pass
    per_target_cfgs: List[GateConfig] = []
    module_specs: List[Tuple[str, str, Optional[List[str]]]] = []
    for target_dir in targets:
        cfg_path = discover_config_path(target_dir, args.config)
        cfg = _apply_cli_overrides(load_config(cfg_path), args)
        per_target_cfgs.append(cfg)
        module_specs.append((target_dir, cfg.base_package, cfg.ignore_paths))

    analyzer_mode = args.analyzer or (per_target_cfgs[0].analyzer if per_target_cfgs else "auto")
    try:
        all_irs = analyze_java_workspace(
            module_specs,
            analyzer=analyzer_mode,
            use_cache=not args.no_cache,
        )
    except (RuntimeError, ValueError) as exc:
        print(f"arch-gate: {exc}", file=sys.stderr)
        return 2

    results: List[Tuple[ModuleIR, List[Finding], List[Finding], int, int]] = []
    multi_module = len(targets) > 1
    for ir, cfg in zip(all_irs, per_target_cfgs):
        if not ir.files and not ir.parse_errors:
            if len(targets) == 1:
                print(f"arch-gate: no .java files found under {ir.target_dir}", file=sys.stderr)
                return 2
            continue
        all_findings = evaluate_all_rules(ir, cfg)
        mod_prefix = rel_path(ir.target_dir, cwd) + "|" if multi_module else ""
        after_baseline = [
            f
            for f in all_findings
            if f.effective_fingerprint(ir.target_dir) not in baseline_fps
            and (not mod_prefix or (mod_prefix + f.effective_fingerprint(ir.target_dir)) not in baseline_fps)
        ]
        suppressed = len(all_findings) - len(after_baseline)
        diff_filtered = 0
        active_findings = after_baseline
        if changed_files is not None:
            active_findings = filter_findings_by_changed_files(ir, after_baseline, changed_files)
            diff_filtered = len(after_baseline) - len(active_findings)
        results.append((ir, all_findings, active_findings, suppressed, diff_filtered))

    if not results:
        print("arch-gate: no .java files found in any target module", file=sys.stderr)
        return 2

    # Evaluate cross-module dependency rules when scanning multiple modules
    workspace_entry: Optional[Tuple[ModuleIR, List[Finding], List[Finding], int, int]] = None
    if len(results) > 1:
        ws_root = os.path.abspath(args.target_dirs[0]) if len(args.target_dirs) == 1 else cwd
        ws_cfg_path = discover_config_path(ws_root, args.config)
        ws_cfg = _apply_cli_overrides(load_config(ws_cfg_path), args)
        named_modules = [(infer_module_name(r[0].target_dir), r[0]) for r in results]
        ws_ir, ws_all = evaluate_workspace_rules(named_modules, ws_cfg, ws_root)
        ws_after_bl = [f for f in ws_all if f.effective_fingerprint(ws_root) not in baseline_fps]
        ws_suppressed = len(ws_all) - len(ws_after_bl)
        ws_diff_filtered = 0
        ws_active = ws_after_bl
        if changed_files is not None:
            ws_active = filter_findings_by_changed_files(ws_ir, ws_after_bl, changed_files)
            ws_diff_filtered = len(ws_after_bl) - len(ws_active)
        workspace_entry = (ws_ir, ws_all, ws_active, ws_suppressed, ws_diff_filtered)

    if args.init_config:
        ir = results[0][0]
        print(render_sample_config(ir.base_pkg, ir.subpackages), end="")
        return 0

    if args.write_baseline:
        all_fps_findings: List[Finding] = []
        base_dir = results[0][0].target_dir if len(results) == 1 else cwd
        for ir, all_f, _, _, _ in results:
            for f in all_f:
                fp = f.effective_fingerprint(ir.target_dir)
                if len(results) > 1:
                    fp = f"{rel_path(ir.target_dir, cwd)}|{fp}"
                all_fps_findings.append(
                    Finding(
                        rule=f.rule,
                        severity=f.severity,
                        path=f.path,
                        line=f.line,
                        message=f.message,
                        hint=f.hint,
                        fingerprint=fp,
                    )
                )
        if workspace_entry is not None:
            ws_ir, ws_all, _, _, _ = workspace_entry
            for f in ws_all:
                all_fps_findings.append(
                    Finding(
                        rule=f.rule,
                        severity=f.severity,
                        path=f.path,
                        line=f.line,
                        message=f.message,
                        hint=f.hint,
                        fingerprint=f.effective_fingerprint(ws_ir.target_dir),
                    )
                )
        count = write_baseline(args.write_baseline, all_fps_findings, base_dir=base_dir)
        print(f"Wrote {count} baseline fingerprint(s) to {args.write_baseline}")
        return 0

    elapsed = time.monotonic() - t0
    if len(results) == 1:
        ir, _, active_findings, suppressed, diff_filtered = results[0]
        if args.format == "agent":
            print(format_agent(ir, active_findings, suppressed, elapsed, cwd, changed_only_filtered=diff_filtered))
        elif args.format == "json":
            print(format_json(ir, active_findings, suppressed, elapsed, cwd, changed_only_filtered=diff_filtered))
        elif args.format == "sarif":
            print(format_sarif(ir, active_findings, cwd))
        elif args.format == "mermaid":
            print(format_mermaid(ir, active_findings))
        else:
            print(
                format_human(
                    ir,
                    active_findings,
                    suppressed,
                    elapsed,
                    cwd,
                    show_dag=args.show_dag,
                    changed_only_filtered=diff_filtered,
                )
            )
        combined_active = active_findings
    else:
        combined_active = []
        ws_findings_out = workspace_entry[2] if workspace_entry is not None else []
        if args.format == "json":
            modules_payload = []
            for ir, _, active_f, suppressed, diff_filtered in results:
                combined_active.extend(active_f)
                modules_payload.append(
                    json.loads(
                        format_json(ir, active_f, suppressed, elapsed, cwd, changed_only_filtered=diff_filtered)
                    )
                )
            combined_active.extend(ws_findings_out)
            ws_payload = (
                json.loads(
                    format_json(
                        workspace_entry[0],
                        workspace_entry[2],
                        workspace_entry[3],
                        elapsed,
                        cwd,
                        changed_only_filtered=workspace_entry[4],
                    )
                )
                if workspace_entry is not None
                else None
            )
            print(
                json.dumps(
                    {
                        "version": __version__,
                        "modules": modules_payload,
                        "workspace": ws_payload,
                        "summary": {
                            "modules": len(results),
                            "errors": sum(1 for f in combined_active if f.severity == "ERROR"),
                            "warnings": sum(1 for f in combined_active if f.severity == "WARN"),
                        },
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
        elif args.format == "sarif":
            merged_ir = ModuleIR(target_dir=cwd, base_pkg="")
            for _, _, active_f, _, _ in results:
                combined_active.extend(active_f)
            combined_active.extend(ws_findings_out)
            print(format_sarif(merged_ir, combined_active, cwd))
        else:
            chunks = []
            for ir, _, active_f, suppressed, diff_filtered in results:
                combined_active.extend(active_f)
                if args.format == "agent":
                    chunks.append(
                        format_agent(ir, active_f, suppressed, elapsed, cwd, changed_only_filtered=diff_filtered)
                    )
                elif args.format == "mermaid":
                    chunks.append(f"%% module: {rel_path(ir.target_dir, cwd)}\n" + format_mermaid(ir, active_f))
                else:
                    chunks.append(
                        format_human(
                            ir,
                            active_f,
                            suppressed,
                            elapsed,
                            cwd,
                            show_dag=args.show_dag,
                            changed_only_filtered=diff_filtered,
                        )
                    )
            if workspace_entry is not None and (ws_findings_out or args.format == "mermaid" or args.show_dag):
                ws_ir, _, ws_active, ws_supp, ws_df = workspace_entry
                combined_active.extend(ws_active)
                if args.format == "agent":
                    chunks.append(format_agent(ws_ir, ws_active, ws_supp, elapsed, cwd, changed_only_filtered=ws_df))
                elif args.format == "mermaid":
                    chunks.append("%% workspace module DAG\n" + format_mermaid(ws_ir, ws_active))
                else:
                    chunks.append(
                        format_human(
                            ws_ir,
                            ws_active,
                            ws_supp,
                            elapsed,
                            cwd,
                            show_dag=args.show_dag,
                            changed_only_filtered=ws_df,
                        )
                    )
            elif workspace_entry is not None:
                combined_active.extend(ws_findings_out)
            print("\n\n".join(chunks))

    has_error = any(f.severity == "ERROR" for f in combined_active)
    has_any = bool(combined_active)
    if args.fail_on_warn and has_any:
        return 1
    if args.strict and has_error:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
