"""Workspace-level cross-module rules using exact FQN and declared-package indexing."""

from collections import defaultdict
from dataclasses import replace
import os
from typing import Dict, List, Optional, Set, Tuple

from arch_gate.config import GateConfig
from arch_gate.ir import FileMetrics, Finding, ImportEdge, ModuleIR, normalize_rel_path


def infer_module_name(target_dir: str) -> str:
    """Derives a stable module name (e.g. `mod-a` from `.../mod-a/src/main/java/...`)."""
    norm = os.path.abspath(target_dir).replace("\\", "/")
    marker = "/src/main/java"
    idx = norm.find(marker)
    if idx > 0:
        return os.path.basename(norm[:idx])
    return os.path.basename(norm)


def _match_module_exact(
    target: str,
    fqn_to_mods: Dict[str, Set[str]],
    pkg_to_mods: Dict[str, Set[str]],
    src_mod: str,
    src_declared_pkgs: Set[str],
) -> Optional[str]:
    """Resolves an import or inline FQN to a workspace module using exact declared types/packages only."""
    if not target:
        return None

    # 1. Wildcard import `a.b.c.*`: match exact declared package (never parent prefix!)
    if target.endswith(".*"):
        pkg = target[:-2]
        if pkg in src_declared_pkgs:
            return None
        mods = pkg_to_mods.get(pkg)
        if mods:
            others = mods - {src_mod}
            if len(others) == 1:
                return next(iter(others))
        return None

    # 2. Exact FQN match (`pkg.Type` or `pkg.Outer.Inner`)
    mods = fqn_to_mods.get(target)
    if mods:
        pkg = target.rsplit(".", 1)[0] if "." in target else ""
        # Split/patched upstream package: if src_mod also declares files in this exact package,
        # treat sibling patched classes in another module as upstream overrides rather than a dependency.
        if pkg and pkg in src_declared_pkgs:
            return None
        others = mods - {src_mod}
        if len(others) == 1:
            return next(iter(others))
        return None

    # 3. Static member or nested type prefix (`pkg.Type.MEMBER` -> check `pkg.Type`)
    parts = target.split(".")
    for k in range(len(parts) - 1, 1, -1):
        prefix = ".".join(parts[:k])
        p_mods = fqn_to_mods.get(prefix)
        if p_mods:
            pkg = ".".join(parts[: k - 1])
            if pkg and pkg in src_declared_pkgs:
                return None
            others = p_mods - {src_mod}
            if len(others) == 1:
                return next(iter(others))
            return None

    # Anything not declared in any workspace module is an external third-party library
    return None


def _owned_namespace_roots(ir: ModuleIR) -> Optional[Set[str]]:
    """Identifies a module's primary 2-segment package roots to ignore 1-off patched/shaded third-party overrides."""
    if len(ir.files) < 5:
        return None
    counts: Dict[str, int] = defaultdict(int)
    for tt in ir.top_level_types:
        if tt.pkg:
            parts = tt.pkg.split(".")
            root = ".".join(parts[:2]) if len(parts) >= 2 else parts[0]
            counts[root] += 1
    total = sum(counts.values())
    if total < 5:
        return None
    threshold = max(2, int(total * 0.15))
    owned = {r for r, c in counts.items() if c >= threshold}
    return owned or None


def _matches_owned_root(name: str, owned_roots: Optional[Set[str]]) -> bool:
    if owned_roots is None:
        return True
    parts = name.split(".")
    root = ".".join(parts[:2]) if len(parts) >= 2 else parts[0]
    return root in owned_roots


def evaluate_workspace_rules(
    modules: List[Tuple[str, ModuleIR]],
    cfg: GateConfig,
    workspace_root: str,
) -> Tuple[ModuleIR, List[Finding]]:
    """Evaluates cross-module dependency cycles and module_layers boundaries across multiple modules."""
    fqn_to_mods: Dict[str, Set[str]] = defaultdict(set)
    pkg_to_mods: Dict[str, Set[str]] = defaultdict(set)

    ws_ir = ModuleIR(target_dir=workspace_root, base_pkg="(workspace)")
    ws_ir.extra["analyzer"] = modules[0][1].extra.get("analyzer", "regex") if modules else "regex"

    for mod_name, ir in modules:
        ws_ir.subpackages.add(mod_name)
        owned_roots = _owned_namespace_roots(ir)
        for fqn in ir.declared_fqns:
            if _matches_owned_root(fqn, owned_roots):
                fqn_to_mods[fqn].add(mod_name)
        for pkg in ir.declared_packages:
            if _matches_owned_root(pkg, owned_roots):
                pkg_to_mods[pkg].add(mod_name)
        # Preserve module name as FileMetrics.pkg so --changed-only matches module-cycle accurately!
        for fm in ir.files:
            ws_ir.files.append(
                FileMetrics(
                    path=fm.path,
                    pkg=mod_name,
                    top_name=fm.top_name,
                    line_count=fm.line_count,
                    cross_pkg_imports=fm.cross_pkg_imports,
                    nested_count=fm.nested_count,
                )
            )

    adj: Dict[str, Set[str]] = defaultdict(set)
    edge_map: Dict[Tuple[str, str], List[ImportEdge]] = defaultdict(list)

    for src_mod, ir in modules:
        for edge in ir.external_imports:
            target = edge.raw_target or edge.dst_pkg
            dst_mod = _match_module_exact(target, fqn_to_mods, pkg_to_mods, src_mod, ir.declared_packages)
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

    resolved: List[Finding] = []
    for f in findings:
        ov = cfg.rule_severities.get(f.rule)
        if ov in ("ERROR", "WARN"):
            resolved.append(replace(f, severity=ov))
        else:
            resolved.append(f)
    return ws_ir, resolved
