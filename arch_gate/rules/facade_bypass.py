"""Rule: facade-bypass - enforce entry-point facade types for guarded subpackages."""

from typing import List, Optional, Tuple

from arch_gate.config import GateConfig
from arch_gate.ir import Finding, ModuleIR, normalize_rel_path


def _match_facade(dst_pkg: str, facades: dict) -> Optional[Tuple[str, List[str]]]:
    if dst_pkg in facades:
        return dst_pkg, facades[dst_pkg]
    best_key = None
    for key in facades:
        if key != "(root)" and dst_pkg.startswith(key + "."):
            if best_key is None or len(key) > len(best_key):
                best_key = key
    if best_key is not None:
        return best_key, facades[best_key]
    return None


def _is_inside_facade_scope(src_pkg: str, facade_key: str) -> bool:
    if src_pkg == facade_key:
        return True
    return facade_key != "(root)" and src_pkg.startswith(facade_key + ".")


def check_facade_bypass(ir: ModuleIR, cfg: GateConfig) -> List[Finding]:
    if not cfg.facades:
        return []
    findings: List[Finding] = []
    seen = set()
    for edge in ir.edges:
        matched = _match_facade(edge.dst_pkg, cfg.facades)
        if matched is None:
            continue
        facade_key, allowed_types = matched
        if _is_inside_facade_scope(edge.src_pkg, facade_key):
            continue

        raw = edge.raw_target or ""
        prefix = ir.base_pkg + "." if ir.base_pkg else ""
        if facade_key != "(root)":
            prefix = prefix + facade_key + "."

        remainder = raw[len(prefix) :] if prefix and raw.startswith(prefix) else raw.split(".")[-1]
        is_wildcard = remainder == "*" or raw.endswith(".*")
        # Direct member of facade_key is the first segment (e.g. OrderStore or OrderStore.Builder -> OrderStore),
        # whereas nested subpackage class (e.g. internal.Helper) will not match allowed_types.
        first_seg = remainder.split(".")[0] if remainder else ""
        if not is_wildcard and first_seg in allowed_types:
            continue

        dedup_key = (edge.path, facade_key, remainder)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)
        rel = normalize_rel_path(edge.path, ir.target_dir)
        allowed_desc = ", ".join(allowed_types) if allowed_types else "(none)"
        findings.append(
            Finding(
                rule="facade-bypass",
                severity="ERROR",
                path=edge.path,
                line=edge.line,
                message=(
                    f"Subpackage `{edge.src_pkg}` bypasses `{facade_key}` facade by referencing `{remainder or raw}`"
                ),
                hint=f"Depend only on `{facade_key}` facade types: [{allowed_desc}]",
                fingerprint=f"facade-bypass|{edge.src_pkg}|{facade_key}|{remainder}|{rel}",
            )
        )
    return findings
