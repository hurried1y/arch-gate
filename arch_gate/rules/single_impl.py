"""Rule: single-impl-interface - detect internal interfaces with only one production implementation."""

from typing import List

from arch_gate.config import GateConfig
from arch_gate.ir import Finding, ModuleIR


def _is_public_api_pkg(rel_pkg: str, public_api_packages: List[str]) -> bool:
    for entry in public_api_packages:
        if entry == "*" or rel_pkg == entry:
            return True
        if entry != "(root)" and rel_pkg.startswith(entry + "."):
            return True
    return False


def check_single_impl_interfaces(ir: ModuleIR, cfg: GateConfig) -> List[Finding]:
    findings: List[Finding] = []
    for tt in ir.top_level_types:
        if tt.kind != "interface" or tt.is_functional_interface:
            continue
        if _is_public_api_pkg(tt.rel_pkg, cfg.public_api_packages):
            continue
        if tt.main_impl_count == 1 and tt.test_impl_count == 0:
            findings.append(
                Finding(
                    rule="single-impl-interface",
                    severity="WARN",
                    path=tt.path,
                    line=tt.line,
                    message=(
                        f"Internal interface `{tt.name}` in `{tt.rel_pkg}` has only 1 production implementation "
                        "and 0 test implementations"
                    ),
                    hint="Inline the single concrete class unless multiple implementations or SPI extension are planned.",
                    fingerprint=f"single-impl-interface|{tt.rel_pkg}|{tt.name}",
                )
            )
    return findings
