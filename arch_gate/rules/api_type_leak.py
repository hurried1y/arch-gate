"""Rule: api-type-leak - prevent public API signatures from exposing internal or package-private types."""

from typing import Dict, List, Optional, Tuple

from arch_gate.config import GateConfig
from arch_gate.ir import Finding, ModuleIR, TopLevelTypeDecl, normalize_rel_path


def _is_internal_pkg(rel_pkg: str, internal_packages: List[str]) -> bool:
    for entry in internal_packages:
        if not entry:
            continue
        if (
            rel_pkg == entry
            or rel_pkg.startswith(entry + ".")
            or rel_pkg.endswith("." + entry)
            or (f".{entry}." in rel_pkg)
        ):
            return True
    return False


def _resolve_target_type(
    tname: str,
    owner: TopLevelTypeDecl,
    file_imports: List[str],
    top_by_name: Dict[str, List[TopLevelTypeDecl]],
    top_by_fqn: Dict[str, TopLevelTypeDecl],
) -> Optional[TopLevelTypeDecl]:
    """Resolves a signature type strictly via FQN, explicit import, same-package, or wildcard import."""
    # 1. Qualified type name (e.g. `java.util.Date` vs `demo.internal.Date`) -> exact FQN lookup only!
    if "." in tname:
        return top_by_fqn.get(tname)

    cands = top_by_name.get(tname)
    if not cands:
        return None
    # 2. Explicit single-type import `a.b.Type`
    for imp in file_imports:
        if not imp.endswith(".*") and imp.endswith("." + tname):
            return top_by_fqn.get(imp)
    # 3. Same-file or same-package declaration
    for c in cands:
        if c.pkg == owner.pkg:
            return c
    # 4. Wildcard import `a.b.*`
    for imp in file_imports:
        if imp.endswith(".*"):
            pkg_prefix = imp[:-2]
            found = top_by_fqn.get(f"{pkg_prefix}.{tname}")
            if found is not None:
                return found
    # Never guess an unimported type from another package by simple name (avoids JDK/third-party collisions)
    return None


def check_api_type_leak(ir: ModuleIR, cfg: GateConfig) -> List[Finding]:
    top_by_name: Dict[str, List[TopLevelTypeDecl]] = {}
    top_by_fqn: Dict[str, TopLevelTypeDecl] = {}
    for tt in ir.top_level_types:
        top_by_name.setdefault(tt.name, []).append(tt)
        if tt.pkg:
            top_by_fqn[f"{tt.pkg}.{tt.name}"] = tt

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
        if _is_internal_pkg(sig.owner_pkg, cfg.internal_packages):
            continue

        file_imps = ir.file_imports.get(sig.path, [])
        slots = (
            ("return type", sig.return_types),
            ("parameter", sig.param_types),
            ("throws clause", sig.thrown_types),
        )
        for slot_name, type_names in slots:
            for tname in type_names:
                simple_name = tname.split(".")[-1]
                if simple_name == sig.owner and ("." not in tname or tname == f"{owner.pkg}.{owner.name}"):
                    continue
                target_type = _resolve_target_type(tname, owner, file_imps, top_by_name, top_by_fqn)
                if target_type is None:
                    continue

                reason = ""
                if _is_internal_pkg(target_type.rel_pkg, cfg.internal_packages):
                    reason = f"internal subpackage `{target_type.rel_pkg}`"
                elif target_type.visibility == "package":
                    reason = f"package-private type in `{target_type.rel_pkg}`"
                if not reason:
                    continue

                dedup_key = (sig.path, sig.line, sig.name, target_type.name)
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)
                rel = normalize_rel_path(sig.path, ir.target_dir)
                target_fqn = f"{target_type.pkg}.{target_type.name}" if target_type.pkg else target_type.name
                findings.append(
                    Finding(
                        rule="api-type-leak",
                        severity="ERROR",
                        path=sig.path,
                        line=sig.line,
                        message=(
                            f"Public signature `{sig.owner}.{sig.name}` exposes `{target_type.name}` "
                            f"({reason}) in {slot_name}"
                        ),
                        hint="Expose a public boundary model/interface instead of leaking internal types.",
                        fingerprint=f"api-type-leak|{rel}|{sig.owner}.{sig.name}|{target_fqn}",
                    )
                )
    return findings
