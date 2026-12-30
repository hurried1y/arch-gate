"""Rule: api-type-leak - prevent public API signatures from exposing internal or package-private types."""

from typing import Dict, List, Tuple

from arch_gate.config import GateConfig
from arch_gate.ir import Finding, ModuleIR, TopLevelTypeDecl, normalize_rel_path


def _is_internal_pkg(rel_pkg: str, internal_packages: List[str]) -> bool:
    for entry in internal_packages:
        if not entry:
            continue
        if rel_pkg == entry or rel_pkg.startswith(entry + ".") or rel_pkg.endswith("." + entry) or (f".{entry}." in rel_pkg):
            return True
    return False


def check_api_type_leak(ir: ModuleIR, cfg: GateConfig) -> List[Finding]:
    top_by_name: Dict[str, List[TopLevelTypeDecl]] = {}
    for tt in ir.top_level_types:
        top_by_name.setdefault(tt.name, []).append(tt)

    owner_decl: Dict[Tuple[str, str], TopLevelTypeDecl] = {
        (tt.path, tt.name): tt for tt in ir.top_level_types
    }

    findings: List[Finding] = []
    seen = set()

    for sig in ir.method_signatures:
        if sig.visibility != "public":
            continue
        owner = owner_decl.get((sig.path, sig.owner))
        if owner is None or owner.visibility != "public":
            continue
        # Types living inside an internal package may freely expose sibling internal types
        if _is_internal_pkg(sig.owner_pkg, cfg.internal_packages):
            continue

        slots = (
            ("return type", sig.return_types),
            ("parameter", sig.param_types),
            ("throws clause", sig.thrown_types),
        )
        for slot_name, type_names in slots:
            for tname in type_names:
                cands = top_by_name.get(tname)
                if not cands or len(cands) != 1:
                    continue
                target_type = cands[0]
                if target_type.path == sig.path:
                    continue

                reason = ""
                if _is_internal_pkg(target_type.rel_pkg, cfg.internal_packages):
                    reason = f"internal subpackage `{target_type.rel_pkg}`"
                elif target_type.visibility == "package":
                    reason = f"package-private type in `{target_type.rel_pkg}`"
                if not reason:
                    continue

                dedup_key = (sig.path, sig.line, sig.name, tname)
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)
                rel = normalize_rel_path(sig.path, ir.target_dir)
                findings.append(
                    Finding(
                        rule="api-type-leak",
                        severity="ERROR",
                        path=sig.path,
                        line=sig.line,
                        message=(
                            f"Public signature `{sig.owner}.{sig.name}` exposes `{tname}` ({reason}) in {slot_name}"
                        ),
                        hint="Expose a public boundary model/interface instead of leaking internal types.",
                        fingerprint=f"api-type-leak|{rel}|{sig.owner}.{sig.name}|{tname}",
                    )
                )
    return findings
