"""Rule: module-bloat - flag oversized classes, excessive cross-package fan-out, and nested type sprawl."""

from typing import List

from arch_gate.config import GateConfig
from arch_gate.ir import Finding, ModuleIR, normalize_rel_path


def check_bloat(ir: ModuleIR, cfg: GateConfig) -> List[Finding]:
    findings: List[Finding] = []
    for fm in ir.files:
        rel = normalize_rel_path(fm.path, ir.target_dir)
        if cfg.max_lines > 0 and fm.line_count > cfg.max_lines:
            findings.append(
                Finding(
                    rule="module-bloat",
                    severity="WARN",
                    path=fm.path,
                    line=1,
                    message=f"Large class `{fm.top_name}` has {fm.line_count} lines (threshold: {cfg.max_lines})",
                    hint="Split cohesive responsibilities into dedicated collaborators before it becomes a God class.",
                    fingerprint=f"module-bloat|lines|{rel}",
                )
            )
        if cfg.max_fan_out > 0 and fm.cross_pkg_imports > cfg.max_fan_out:
            findings.append(
                Finding(
                    rule="module-bloat",
                    severity="WARN",
                    path=fm.path,
                    line=1,
                    message=f"High fan-out in `{fm.top_name}`: imports {fm.cross_pkg_imports} sibling subpackages (threshold: {cfg.max_fan_out})",
                    hint="Keep orchestration classes thin or introduce a clear boundary facade.",
                    fingerprint=f"module-bloat|fanout|{rel}",
                )
            )
        if cfg.max_nested_types > 0 and fm.nested_count >= cfg.max_nested_types:
            findings.append(
                Finding(
                    rule="module-bloat",
                    severity="WARN",
                    path=fm.path,
                    line=1,
                    message=f"Class `{fm.top_name}` declares {fm.nested_count} nested types (threshold: {cfg.max_nested_types})",
                    hint="Inline trivial wrappers or extract reusable domain state classes.",
                    fingerprint=f"module-bloat|nested|{rel}",
                )
            )
    return findings
