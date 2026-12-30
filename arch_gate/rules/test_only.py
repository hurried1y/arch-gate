"""Rule: test-only-api - detect production constructors, overloads, and hooks only called by tests."""

from typing import List

from arch_gate.ir import Finding, ModuleIR, normalize_rel_path


def check_test_only(ir: ModuleIR) -> List[Finding]:
    findings: List[Finding] = []
    for sym in ir.symbols:
        if sym.main_calls != 0 or sym.test_calls <= 0:
            continue
        if sym.kind == "constructor":
            severity = "ERROR"
            label = f"constructor `{sym.owner}({sym.arity} args)` ({sym.visibility})"
            hint = "Remove the test-only constructor overload and update tests to call the production constructor."
        elif sym.kind == "protected-method":
            severity = "ERROR"
            label = f"protected method `{sym.owner}.{sym.name}({sym.arity} args)`"
            hint = "Remove the test-only protected hook and test through the public production entry point."
        elif sym.kind == "overload":
            severity = "ERROR"
            label = f"overload `{sym.owner}.{sym.name}({sym.arity} args)`"
            hint = "Remove the unused production overload and migrate test callers to the real signature."
        else:
            severity = "WARN" if sym.is_model else "ERROR"
            suffix = " (model helper)" if sym.is_model else ""
            label = f"public method `{sym.owner}.{sym.name}({sym.arity} args)`{suffix}"
            hint = "Delete if unused in production or assert via observable production behavior in tests."

        owner_id = sym.owner_fqn or normalize_rel_path(sym.path, ir.target_dir)
        sig_params = ",".join(sym.param_types) if sym.param_types else str(sym.arity)
        findings.append(
            Finding(
                rule="test-only-api",
                severity=severity,
                path=sym.path,
                line=sym.line,
                message=f"Test-only {label}: main=0, test={sym.test_calls}",
                hint=hint,
                fingerprint=f"test-only-api|{owner_id}#{sym.name}({sig_params})",
            )
        )
    return findings
