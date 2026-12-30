"""Rule: forbidden-import - block forbidden external or cross-module import prefixes per subpackage."""

from typing import List, Tuple

from arch_gate.config import GateConfig
from arch_gate.ir import Finding, ModuleIR, normalize_rel_path


def _matching_forbidden_prefixes(src_pkg: str, rules: dict) -> List[Tuple[str, str]]:
    """Returns (rule_key, forbidden_prefix) pairs applicable to src_pkg."""
    matched: List[Tuple[str, str]] = []
    for key, prefixes in rules.items():
        applies = (
            key == "*"
            or key == src_pkg
            or (key != "(root)" and src_pkg.startswith(key + "."))
        )
        if applies:
            for prefix in prefixes:
                matched.append((key, prefix))
    return matched


def _matches_prefix(target: str, prefix: str) -> bool:
    if prefix.endswith("."):
        return target.startswith(prefix)
    return target == prefix or target.startswith(prefix + ".")


def check_forbidden_imports(ir: ModuleIR, cfg: GateConfig) -> List[Finding]:
    if not cfg.forbidden_imports:
        return []
    findings: List[Finding] = []
    seen = set()
    all_edges = [*ir.external_imports, *ir.edges]
    for edge in all_edges:
        target = edge.raw_target or edge.dst_pkg
        if not target:
            continue
        for rule_key, prefix in _matching_forbidden_prefixes(edge.src_pkg, cfg.forbidden_imports):
            if not _matches_prefix(target, prefix):
                continue
            dedup_key = (edge.path, target, prefix)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)
            rel = normalize_rel_path(edge.path, ir.target_dir)
            findings.append(
                Finding(
                    rule="forbidden-import",
                    severity="ERROR",
                    path=edge.path,
                    line=edge.line,
                    message=f"Subpackage `{edge.src_pkg}` imports forbidden dependency `{target}` (matched `{prefix}`)",
                    hint=f"Remove `{prefix}` dependency from `{rule_key}` or move integration code behind an adapter boundary.",
                    fingerprint=f"forbidden-import|{edge.src_pkg}|{prefix}|{rel}",
                )
            )
    return findings
