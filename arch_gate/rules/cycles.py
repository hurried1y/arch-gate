"""Rule: package-cycle - detect circular dependencies across subpackages via Tarjan SCC."""

from collections import defaultdict
from typing import Dict, List, Set

from arch_gate.ir import Finding, ImportEdge, ModuleIR


def check_cycles(ir: ModuleIR) -> List[Finding]:
    adj: Dict[str, Set[str]] = defaultdict(set)
    edge_map: Dict[tuple, List[ImportEdge]] = defaultdict(list)
    for edge in ir.edges:
        adj[edge.src_pkg].add(edge.dst_pkg)
        edge_map[(edge.src_pkg, edge.dst_pkg)].append(edge)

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

    for node in sorted(ir.subpackages):
        if node not in indices:
            strongconnect(node)

    files_by_pkg: Dict[str, List[str]] = defaultdict(list)
    for fm in ir.files:
        files_by_pkg[fm.pkg].append(fm.path)

    findings: List[Finding] = []
    for comp in sccs:
        comp_set = set(comp)
        # Find the lowest-weight (fewest import lines) edges in the SCC as cheapest cut suggestions
        internal_edges: List[tuple] = []
        for u in comp:
            for v in sorted(adj.get(u, ())):
                if v in comp_set:
                    ev = edge_map[(u, v)]
                    internal_edges.append((len(ev), u, v, ev[0]))
        internal_edges.sort(key=lambda item: (item[0], item[1], item[2]))
        cheapest = internal_edges[:3]
        cut_summary = ", ".join(f"{u}->{v} ({cnt} import(s))" for cnt, u, v, _ in cheapest)
        anchor = cheapest[0][3]
        affected = tuple(sorted({p for pkg in comp for p in files_by_pkg.get(pkg, ())} | {anchor.path}))
        findings.append(
            Finding(
                rule="package-cycle",
                severity="ERROR",
                path=anchor.path,
                line=anchor.line,
                message=f"Circular dependency across {len(comp)} subpackages: {' <-> '.join(comp)}",
                hint=f"Cheapest edges to break: {cut_summary}",
                fingerprint=f"package-cycle|{'|'.join(comp)}",
                affected_files=affected,
            )
        )
    return findings
