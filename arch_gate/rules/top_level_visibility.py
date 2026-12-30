"""Rule: top-level-visibility - tighten public top-level classes in internal subpackages used only in-package."""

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


def check_top_level_visibility(ir: ModuleIR, cfg: GateConfig) -> List[Finding]:
    findings: List[Finding] = []
    for tt in ir.top_level_types:
        if tt.visibility != "public" or tt.kind not in ("class", "enum", "record"):
            continue
        if _is_public_api_pkg(tt.rel_pkg, cfg.public_api_packages):
            continue
        if tt.cross_pkg_refs == 0 and tt.same_pkg_refs > 0:
            findings.append(
                Finding(
                    rule="top-level-visibility",
                    severity="WARN",
                    path=tt.path,
                    line=tt.line,
                    message=(
                        f"Top-level `public {tt.kind} {tt.name}` in `{tt.rel_pkg}` is only referenced "
                        f"within package `{tt.pkg}` ({tt.same_pkg_refs} file(s))"
                    ),
                    hint="Drop `public` (make package-private) to encapsulate internal subpackage details.",
                    fingerprint=f"top-level-visibility|{tt.rel_pkg}|{tt.name}",
                )
            )
    return findings
