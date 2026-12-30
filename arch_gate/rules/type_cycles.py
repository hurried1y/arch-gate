"""Rule: type-cycle - detect circular class-level dependencies within the same subpackage via Tarjan SCC."""

from collections import defaultdict
from typing import Dict, List, Set, Tuple

from arch_gate.ir import Finding, ModuleIR, TypeEdge


def check_type_cycles(ir: ModuleIR) -> List[Finding]:
    edges_by_pkg: Dict[str, List[TypeEdge]] = defaultdict(list)
    for edge in ir.type_edges:
        if edge.src_pkg == edge.dst_pkg and edge.src_type != edge.dst_type:
            edges_by_pkg[edge.src_pkg].append(edge)

    type_paths: Dict[Tuple[str, str], Set[str]] = defaultdict(set)
    for tt in ir.top_level_types:
        type_paths[(tt.rel_pkg, tt.name)].add(tt.path)
    for fm in ir.files:
        type_paths[(fm.pkg, fm.top_name)].add(fm.path)

    findings: List[Finding] = []
    for pkg in sorted(edges_by_pkg):
        pkg_edges = edges_by_pkg[pkg]
        adj: Dict[str, Set[str]] = defaultdict(set)
        edge_map: Dict[Tuple[str, str], TypeEdge] = {}
        nodes: Set[str] = set()
        for e in pkg_edges:
            adj[e.src_type].add(e.dst_type)
            edge_map.setdefault((e.src_type, e.dst_type), e)
            nodes.add(e.src_type)
            nodes.add(e.dst_type)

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

        for node in sorted(nodes):
            if node not in indices:
                strongconnect(node)

        for comp in sccs:
            comp_set = set(comp)
            anchor = None
            for u in comp:
                for v in sorted(adj.get(u, ())):
                    if v in comp_set:
                        anchor = edge_map[(u, v)]
                        break
                if anchor is not None:
                    break
            if anchor is None:
                continue
            affected_set: Set[str] = {anchor.path}
            for u in comp:
                affected_set.update(type_paths.get((pkg, u), ()))
                for v in sorted(adj.get(u, ())):
                    if v in comp_set and (u, v) in edge_map:
                        affected_set.add(edge_map[(u, v)].path)
            findings.append(
                Finding(
                    rule="type-cycle",
                    severity="WARN",
                    path=anchor.path,
                    line=anchor.line,
                    message=f"Same-package class cycle in `{pkg}`: {' <-> '.join(comp)}",
                    hint="Break mutual type dependency by extracting a shared model/interface or inverting one direction.",
                    fingerprint=f"type-cycle|{pkg}|{'|'.join(comp)}",
                    affected_files=tuple(sorted(affected_set)),
                )
            )
    return findings
