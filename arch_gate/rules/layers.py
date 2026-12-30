"""Rule: layer-boundary - enforce declarative allowed subpackage dependencies from .arch-gate.yml."""

from typing import List, Optional, Tuple

from arch_gate.config import GateConfig
from arch_gate.ir import Finding, ModuleIR, normalize_rel_path


def _match_layer_rule(pkg: str, layers: dict) -> Optional[Tuple[str, List[str]]]:
    """Finds the most specific matching layer entry (exact match or prefix match like `model`)."""
    if pkg in layers:
        return pkg, layers[pkg]
    best_key = None
    for key in layers:
        if key != "(root)" and pkg.startswith(key + "."):
            if best_key is None or len(key) > len(best_key):
                best_key = key
    if best_key is not None:
        return best_key, layers[best_key]
    return None


def _is_allowed(dst_pkg: str, allowed_list: List[str], src_rule_key: str) -> bool:
    if dst_pkg == src_rule_key or (src_rule_key != "(root)" and dst_pkg.startswith(src_rule_key + ".")):
        return True
    for allowed in allowed_list:
        if allowed == "*" or dst_pkg == allowed:
            return True
        if allowed != "(root)" and dst_pkg.startswith(allowed + "."):
            return True
    return False


def check_layers(ir: ModuleIR, cfg: GateConfig) -> List[Finding]:
    if not cfg.layers:
        return []
    findings: List[Finding] = []
    seen = set()
    for edge in ir.edges:
        matched = _match_layer_rule(edge.src_pkg, cfg.layers)
        if matched is None:
            continue
        rule_key, allowed = matched
        if _is_allowed(edge.dst_pkg, allowed, rule_key):
            continue
        dedup_key = (edge.path, edge.dst_pkg)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)
        allowed_desc = ", ".join(allowed) if allowed else "(none)"
        rel = normalize_rel_path(edge.path, ir.target_dir)
        findings.append(
            Finding(
                rule="layer-boundary",
                severity="ERROR",
                path=edge.path,
                line=edge.line,
                message=f"Layer `{edge.src_pkg}` must not depend on `{edge.dst_pkg}` ({edge.statement})",
                hint=f"Allowed targets for `{rule_key}`: [{allowed_desc}]",
                fingerprint=f"layer-boundary|{edge.src_pkg}->{edge.dst_pkg}|{rel}",
            )
        )
    return findings
