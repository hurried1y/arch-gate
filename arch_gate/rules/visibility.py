"""Rule: over-exposed-type - tighten visibility of nested classes with zero external/cross-package refs."""

from typing import List

from arch_gate.ir import Finding, ModuleIR


def check_visibility(ir: ModuleIR) -> List[Finding]:
    findings: List[Finding] = []
    for nt in ir.nested_types:
        if nt.kind != "class":
            continue
        owner_fqn = f"{nt.pkg}.{nt.owner}" if nt.pkg else nt.owner
        if nt.visibility == "public" and nt.cross_pkg_refs == 0 and nt.same_pkg_refs == 0:
            # Never recommend `private` for a nested type returned/accepted by a public API method (e.g. Builder)
            if nt.exposed_in_public_api:
                continue
            findings.append(
                Finding(
                    rule="over-exposed-type",
                    severity="ERROR",
                    path=nt.path,
                    line=nt.line,
                    message=f"Nested `public class {nt.owner}.{nt.name}` has 0 external production refs",
                    hint="Change visibility to `private static final class` (or delete if unused).",
                    fingerprint=f"over-exposed-type|{owner_fqn}.{nt.name}|private",
                )
            )
        elif nt.visibility == "public" and nt.cross_pkg_refs == 0:
            if nt.exposed_in_public_api:
                continue
            findings.append(
                Finding(
                    rule="over-exposed-type",
                    severity="WARN",
                    path=nt.path,
                    line=nt.line,
                    message=f"Nested `public class {nt.owner}.{nt.name}` is only referenced within package `{nt.pkg}` ({nt.same_pkg_refs} file(s))",
                    hint="Drop `public` (make package-private) to narrow API surface.",
                    fingerprint=f"over-exposed-type|{owner_fqn}.{nt.name}|pkg",
                )
            )
        elif nt.visibility == "protected" and nt.cross_pkg_refs == 0 and nt.same_pkg_refs == 0:
            if nt.exposed_in_public_api:
                continue
            findings.append(
                Finding(
                    rule="over-exposed-type",
                    severity="WARN",
                    path=nt.path,
                    line=nt.line,
                    message=f"Nested `protected class {nt.owner}.{nt.name}` has 0 external production refs",
                    hint="Change visibility to `private static final class`.",
                    fingerprint=f"over-exposed-type|{owner_fqn}.{nt.name}|protected",
                )
            )
    return findings
