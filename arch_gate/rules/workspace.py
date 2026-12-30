"""Workspace-level cross-module rules: module-cycle and module-boundary."""

from collections import defaultdict
from dataclasses import replace
import os
from typing import Dict, List, Optional, Set, Tuple

from arch_gate.config import GateConfig
from arch_gate.ir import Finding, ImportEdge, ModuleIR, normalize_rel_path


def infer_module_name(target_dir: str) -> str:
    """Derives a stable module name (e.g. `mod-a` from `.../mod-a/src/main/java/...`)."""
    norm = os.path.abspath(target_dir).replace("\\", "/")
    marker = "/src/main/java"
    idx = norm.find(marker)
    if idx > 0:
        return os.path.basename(norm[:idx])
    return os.path.basename(norm)


def _match_module_by_import(
    target: str,
    pkg_to_mod: List[Tuple[str, str]],
) -> Optional[str]:
    for base_pkg, mod_name in pkg_to_mod:
        if target == base_pkg or target.startswith(base_pkg + "."):
            return mod_name
    return None


def evaluate_workspace_rules(
    modules: List[Tuple[str, ModuleIR]],
    cfg: GateConfig,
    workspace_root: str,
) -> Tuple[ModuleIR, List[Finding]]:
    """Evaluates cross-module dependency cycles and module_layers boundaries across multiple modules."""
    pkg_to_mod: List[Tuple[str, str]] = []
    for mod_name, ir in modules:
        if ir.base_pkg:
            pkg_to_mod.append((ir.base_pkg, mod_name))
    # Longest base_package first for most-specific match
    pkg_to_mod.sort(key=lambda item: len(item[0]), reverse=True)

    ws_ir = ModuleIR(target_dir=workspace_root, base_pkg="(workspace)")
    ws_ir.extra["analyzer"] = modules[0][1].extra.get("analyzer", "regex") if modules else "regex"
    for mod_name, ir in modules:
        ws_ir.subpackages.add(mod_name)
        ws_ir.files.extend(ir.files)

    adj: Dict[str, Set[str]] = defaultdict(set)
    edge_map: Dict[Tuple[str, str], List[ImportEdge]] = defaultdict(list)

    for src_mod, ir in modules:
        for edge in ir.external_imports:
            target = edge.raw_target or edge.dst_pkg
            if not target:
                continue
            dst_mod = _match_module_by_import(target, pkg_to_mod)
            if not dst_mod or dst_mod == src_mod:
                continue
            adj[src_mod].add(dst_mod)
            cross_edge = ImportEdge(
                src_pkg=src_mod,
                dst_pkg=dst_mod,
                path=edge.path,
                line=edge.line,
                statement=edge.statement,
                raw_target=target,
                is_internal=True,
            )
            edge_map[(src_mod, dst_mod)].append(cross_edge)
            ws_ir.edges.append(cross_edge)

    findings: List[Finding] = []

    # 1. module-cycle (Tarjan SCC)
    if "module-cycle" not in cfg.ignore_rules and cfg.rule_severities.get("module-cycle") != "OFF":
        index = 0
        indices: Dict[str, int] = {}
        lowlink: Dict[str, int] = {}
        stack: List[str] = []
        on_stack: Set[str] = set()
        sccs: List[List[str]] = []

        def strongconnect(v: str) -> None:
            nonlocal index
            indices[v] = index
            lowlink[v] = index
            index += 1
            stack.append(v)
            on_stack.add(v)
            for w in sorted(adj.get(v, ())):
                if w not in indices:
                    strongconnect(w)
                    lowlink[v] = min(lowlink[v], lowlink[w])
                elif w in on_stack:
                    lowlink[v] = min(lowlink[v], indices[w])
            if lowlink[v] == indices[v]:
                comp: List[str] = []
                while True:
                    w = stack.pop()
                    on_stack.remove(w)
                    comp.append(w)
                    if w == v:
                        break
                if len(comp) > 1:
                    sccs.append(sorted(comp))

        for node in sorted(ws_ir.subpackages):
            if node not in indices:
                strongconnect(node)

        sev = cfg.rule_severities.get("module-cycle", "ERROR")
        for comp in sccs:
            comp_set = set(comp)
            internal_edges = []
            for u in comp:
                for v in sorted(adj.get(u, ())):
                    if v in comp_set:
                        ev = edge_map[(u, v)]
                        internal_edges.append((len(ev), u, v, ev[0]))
            internal_edges.sort(key=lambda item: (item[0], item[1], item[2]))
            cheapest = internal_edges[:3]
            cut_summary = ", ".join(f"{u}->{v} ({cnt} import(s))" for cnt, u, v, _ in cheapest)
            anchor = cheapest[0][3]
            findings.append(
                Finding(
                    rule="module-cycle",
                    severity=sev,
                    path=anchor.path,
                    line=anchor.line,
                    message=f"Circular dependency across {len(comp)} modules: {' <-> '.join(comp)}",
                    hint=f"Cheapest cross-module edges to break: {cut_summary}",
                    fingerprint=f"module-cycle|{'|'.join(comp)}",
                )
            )

    # 2. module-boundary (from root .arch-gate.yml `module_layers:`)
    if (
        cfg.module_layers
        and "module-boundary" not in cfg.ignore_rules
        and cfg.rule_severities.get("module-boundary") != "OFF"
    ):
        sev = cfg.rule_severities.get("module-boundary", "ERROR")
        seen = set()
        for edge in ws_ir.edges:
            if edge.src_pkg not in cfg.module_layers:
                continue
            allowed = cfg.module_layers[edge.src_pkg]
            if "*" in allowed or edge.dst_pkg in allowed:
                continue
            dedup_key = (edge.path, edge.dst_pkg)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)
            allowed_desc = ", ".join(allowed) if allowed else "(none)"
            rel = normalize_rel_path(edge.path, workspace_root)
            findings.append(
                Finding(
                    rule="module-boundary",
                    severity=sev,
                    path=edge.path,
                    line=edge.line,
                    message=f"Module `{edge.src_pkg}` must not depend on module `{edge.dst_pkg}` ({edge.statement})",
                    hint=f"Allowed target modules for `{edge.src_pkg}`: [{allowed_desc}]",
                    fingerprint=f"module-boundary|{edge.src_pkg}->{edge.dst_pkg}|{rel}",
                )
            )

    # Apply severity overrides uniformly if any were set
    resolved: List[Finding] = []
    for f in findings:
        ov = cfg.rule_severities.get(f.rule)
        if ov in ("ERROR", "WARN"):
            resolved.append(replace(f, severity=ov))
        else:
            resolved.append(f)
    return ws_ir, resolved
