"""Output formatters: human, agent (LLM-optimized), json, SARIF 2.1.0, and Mermaid DAG."""

from collections import defaultdict
import json
import os
import re
from typing import Dict, List, Set, Tuple

from arch_gate import __version__
from arch_gate.ir import Finding, ModuleIR
from arch_gate.rules import ALL_RULES


def rel_path(path: str, cwd: str) -> str:
    try:
        return os.path.relpath(path, cwd).replace("\\", "/")
    except ValueError:
        return path.replace("\\", "/")


def _analyzer_label(ir: ModuleIR) -> str:
    return str(ir.extra.get("analyzer", "regex"))


def format_human(
    ir: ModuleIR,
    findings: List[Finding],
    suppressed: int,
    elapsed_sec: float,
    cwd: str,
    show_dag: bool = False,
    changed_only_filtered: int = 0,
) -> str:
    errors = sum(1 for f in findings if f.severity == "ERROR")
    warns = sum(1 for f in findings if f.severity == "WARN")
    cycles = sum(1 for f in findings if f.rule == "package-cycle")
    summary_parts = [f"ERRORS={errors}", f"WARNINGS={warns}", f"CYCLES={cycles}"]
    if suppressed:
        summary_parts.append(f"BASELINE_SUPPRESSED={suppressed}")
    if changed_only_filtered:
        summary_parts.append(f"DIFF_FILTERED={changed_only_filtered}")

    lines = [
        f"=== ARCH GATE REPORT ({rel_path(ir.target_dir, cwd)}) ===",
        f"Base: {ir.base_pkg or '(auto)'} | Analyzer: {_analyzer_label(ir)} | Files: {len(ir.files)} | Subpackages: {len(ir.subpackages)} | Elapsed: {elapsed_sec:.2f}s",
        "Summary: " + " | ".join(summary_parts),
    ]

    by_rule = defaultdict(list)
    for f in findings:
        by_rule[f.rule].append(f)

    for idx, rule in enumerate(ALL_RULES, 1):
        items = by_rule.get(rule, [])
        lines.append(f"\n[{idx}] {rule}")
        if not items:
            lines.append("  OK")
            continue
        for f in items:
            loc = f"{rel_path(f.path, cwd)}:{f.line}"
            lines.append(f"  [{f.severity:<5}] {loc} - {f.message}")
            if f.hint:
                lines.append(f"          hint: {f.hint}")

    if show_dag:
        lines.append("\n[DAG] Subpackage Dependencies")
        adj = defaultdict(set)
        for edge in ir.edges:
            adj[edge.src_pkg].add(edge.dst_pkg)
        for pkg in sorted(ir.subpackages):
            targets = sorted(adj.get(pkg, ()))
            lines.append(f"  {pkg} -> [{', '.join(targets)}]")

    return "\n".join(lines)


def format_agent(
    ir: ModuleIR,
    findings: List[Finding],
    suppressed: int,
    elapsed_sec: float,
    cwd: str,
    changed_only_filtered: int = 0,
) -> str:
    """Compact, low-token format optimized for AI coding agents to parse and fix in one turn."""
    errors = sum(1 for f in findings if f.severity == "ERROR")
    warns = sum(1 for f in findings if f.severity == "WARN")
    header = (
        f"ARCH_GATE target={rel_path(ir.target_dir, cwd)} analyzer={_analyzer_label(ir)} "
        f"files={len(ir.files)} subpkgs={len(ir.subpackages)} errors={errors} warnings={warns} "
        f"suppressed={suppressed}"
        + (f" diff_filtered={changed_only_filtered}" if changed_only_filtered else "")
        + f" elapsed={elapsed_sec:.2f}s"
    )
    if not findings:
        return header + "\nSTATUS=PASS"
    out = [header]
    for f in findings:
        loc = f"{rel_path(f.path, cwd)}:{f.line}"
        hint_part = f" | fix: {f.hint}" if f.hint else ""
        out.append(f"[{f.severity}] {f.rule} | {loc} | {f.message}{hint_part}")
    return "\n".join(out)


def format_json(
    ir: ModuleIR,
    findings: List[Finding],
    suppressed: int,
    elapsed_sec: float,
    cwd: str,
    changed_only_filtered: int = 0,
) -> str:
    payload = {
        "version": __version__,
        "target": rel_path(ir.target_dir, cwd),
        "base_package": ir.base_pkg,
        "analyzer": _analyzer_label(ir),
        "files": len(ir.files),
        "subpackages": sorted(ir.subpackages),
        "elapsed_sec": round(elapsed_sec, 3),
        "summary": {
            "errors": sum(1 for f in findings if f.severity == "ERROR"),
            "warnings": sum(1 for f in findings if f.severity == "WARN"),
            "baseline_suppressed": suppressed,
            "diff_filtered": changed_only_filtered,
        },
        "findings": [
            {
                "rule": f.rule,
                "severity": f.severity,
                "path": rel_path(f.path, cwd),
                "line": f.line,
                "message": f.message,
                "hint": f.hint,
                "fingerprint": f.effective_fingerprint(ir.target_dir),
            }
            for f in findings
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def format_sarif(ir: ModuleIR, findings: List[Finding], cwd: str) -> str:
    """Renders SARIF 2.1.0 for GitHub Code Scanning integration."""
    rules_meta = [
        {"id": rule_id, "name": rule_id, "shortDescription": {"text": f"arch-gate rule: {rule_id}"}}
        for rule_id in ALL_RULES
    ]
    results = []
    for f in findings:
        level = "error" if f.severity == "ERROR" else "warning"
        msg = f.message + (f" ({f.hint})" if f.hint else "")
        results.append(
            {
                "ruleId": f.rule,
                "level": level,
                "message": {"text": msg},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": rel_path(f.path, cwd)},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": f.effective_fingerprint(ir.target_dir)},
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "arch-gate",
                        "version": __version__,
                        "rules": rules_meta,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


def _mermaid_node_id(pkg: str) -> str:
    if pkg == "(root)":
        return "pkg_root"
    return "pkg_" + re.sub(r"[^a-zA-Z0-9_]", "_", pkg)


def format_mermaid(ir: ModuleIR, findings: List[Finding]) -> str:
    """Renders subpackage dependency graph as a Mermaid flowchart highlighting cycles & layer violations."""
    edge_counts: Dict[Tuple[str, str], int] = defaultdict(int)
    for edge in ir.edges:
        edge_counts[(edge.src_pkg, edge.dst_pkg)] += 1

    cycle_nodes: Set[str] = set()
    cycle_edges: Set[Tuple[str, str]] = set()
    layer_violation_edges: Set[Tuple[str, str]] = set()

    for f in findings:
        if f.rule == "package-cycle" and f.fingerprint.startswith("package-cycle|"):
            comp = set(f.fingerprint.split("|")[1:])
            cycle_nodes.update(comp)
            for src, dst in edge_counts:
                if src in comp and dst in comp:
                    cycle_edges.add((src, dst))
        elif f.rule == "layer-boundary" and f.fingerprint.startswith("layer-boundary|"):
            parts = f.fingerprint.split("|")
            if len(parts) >= 2 and "->" in parts[1]:
                src, dst = parts[1].split("->", 1)
                layer_violation_edges.add((src, dst))

    lines = ["flowchart LR"]
    for pkg in sorted(ir.subpackages):
        nid = _mermaid_node_id(pkg)
        lines.append(f'  {nid}["{pkg}"]')

    red_links: List[int] = []
    orange_links: List[int] = []
    link_idx = 0
    for (src, dst), count in sorted(edge_counts.items()):
        s_id = _mermaid_node_id(src)
        d_id = _mermaid_node_id(dst)
        if (src, dst) in cycle_edges:
            lines.append(f"  {s_id} -.->|{count} cycle| {d_id}")
            red_links.append(link_idx)
        elif (src, dst) in layer_violation_edges:
            lines.append(f"  {s_id} -.->|{count} violation| {d_id}")
            orange_links.append(link_idx)
        else:
            lines.append(f"  {s_id} -->|{count}| {d_id}")
        link_idx += 1

    for pkg in sorted(cycle_nodes):
        lines.append(f"  style {_mermaid_node_id(pkg)} fill:#fee2e2,stroke:#dc2626,stroke-width:2px")
    for idx in red_links:
        lines.append(f"  linkStyle {idx} stroke:#dc2626,stroke-width:2px")
    for idx in orange_links:
        lines.append(f"  linkStyle {idx} stroke:#d97706,stroke-width:2px")

    return "\n".join(lines)
