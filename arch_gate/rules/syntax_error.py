"""Rule: syntax-error - surface javac parse errors as explicit gate errors."""

from typing import List

from arch_gate.ir import Finding, ModuleIR, normalize_rel_path


def check_syntax_errors(ir: ModuleIR) -> List[Finding]:
    findings: List[Finding] = []
    seen = set()
    for pe in ir.parse_errors:
        key = (pe.path, pe.line, pe.message)
        if key in seen:
            continue
        seen.add(key)
        rel = normalize_rel_path(pe.path, ir.target_dir)
        findings.append(
            Finding(
                rule="syntax-error",
                severity="ERROR",
                path=pe.path,
                line=pe.line,
                message=f"Java parse error: {pe.message}",
                hint="Fix the Java syntax error so architecture analysis covers all files.",
                fingerprint=f"syntax-error|{rel}|{pe.line}|{pe.message}",
            )
        )
    return findings
