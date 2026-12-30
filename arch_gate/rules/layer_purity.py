"""Rule: layer-purity - enforce structural purity traits (immutable, stateless, enums-only, no-io) per layer."""

from typing import List, Set

from arch_gate.config import GateConfig
from arch_gate.ir import Finding, ModuleIR, normalize_rel_path

IO_IMPORT_PREFIXES = (
    "java.io.",
    "java.nio.file.",
    "java.nio.channels.",
    "java.net.",
    "java.sql.",
    "javax.sql.",
)

MUTABLE_FIELD_TYPES: Set[str] = {
    "HashMap",
    "LinkedHashMap",
    "TreeMap",
    "WeakHashMap",
    "IdentityHashMap",
    "ConcurrentHashMap",
    "Hashtable",
    "ArrayList",
    "LinkedList",
    "Vector",
    "CopyOnWriteArrayList",
    "HashSet",
    "LinkedHashSet",
    "TreeSet",
    "CopyOnWriteArraySet",
    "ArrayDeque",
    "ConcurrentLinkedQueue",
    "LinkedBlockingQueue",
    "StringBuilder",
    "StringBuffer",
    "Date",
    "AtomicReference",
    "AtomicInteger",
    "AtomicLong",
    "AtomicBoolean",
}


def _traits_for_pkg(pkg: str, purity_map: dict) -> Set[str]:
    traits: Set[str] = set()
    for key, vals in purity_map.items():
        if key == "*" or key == pkg or (key != "(root)" and pkg.startswith(key + ".")):
            traits.update(v.lower() for v in vals)
    return traits


def check_layer_purity(ir: ModuleIR, cfg: GateConfig) -> List[Finding]:
    if not cfg.layer_purity:
        return []

    findings: List[Finding] = []
    seen = set()

    # 1. enums-only check on top-level declarations
    for tt in ir.top_level_types:
        traits = _traits_for_pkg(tt.rel_pkg, cfg.layer_purity)
        if "enums-only" in traits and tt.kind != "enum":
            rel = normalize_rel_path(tt.path, ir.target_dir)
            findings.append(
                Finding(
                    rule="layer-purity",
                    severity="ERROR",
                    path=tt.path,
                    line=tt.line,
                    message=f"Layer `{tt.rel_pkg}` requires `enums-only`, found `{tt.kind} {tt.name}`",
                    hint=f"Move non-enum `{tt.name}` out of `{tt.rel_pkg}` or convert it to an enum.",
                    fingerprint=f"layer-purity|enums-only|{rel}|{tt.name}",
                )
            )

    # 2. immutable & stateless checks on fields
    for fl in ir.fields:
        if fl.is_static:
            continue
        traits = _traits_for_pkg(fl.owner_pkg, cfg.layer_purity)
        rel = normalize_rel_path(fl.path, ir.target_dir)
        type_parts = fl.type_name.split("=")
        declared_type = type_parts[0]
        init_type = type_parts[1] if len(type_parts) > 1 else ""

        if "stateless" in traits:
            key = ("stateless", fl.path, fl.owner, fl.name)
            if key not in seen:
                seen.add(key)
                findings.append(
                    Finding(
                        rule="layer-purity",
                        severity="ERROR",
                        path=fl.path,
                        line=fl.line,
                        message=f"Layer `{fl.owner_pkg}` requires `stateless`, found instance field `{fl.owner}.{fl.name}`",
                        hint="Remove instance state or convert to pure static methods.",
                        fingerprint=f"layer-purity|stateless|{rel}|{fl.owner}.{fl.name}",
                    )
                )
        elif "immutable" in traits:
            if not fl.is_final:
                key = ("immutable", fl.path, fl.owner, fl.name)
                if key not in seen:
                    seen.add(key)
                    findings.append(
                        Finding(
                            rule="layer-purity",
                            severity="ERROR",
                            path=fl.path,
                            line=fl.line,
                            message=f"Layer `{fl.owner_pkg}` requires `immutable`, found non-final field `{fl.owner}.{fl.name}`",
                            hint="Mark the field `private final` or convert the type to a Java `record`.",
                            fingerprint=f"layer-purity|immutable|{rel}|{fl.owner}.{fl.name}",
                        )
                    )
            elif declared_type in MUTABLE_FIELD_TYPES or init_type in MUTABLE_FIELD_TYPES or declared_type.endswith("[]"):
                key = ("immutable-mutable-type", fl.path, fl.owner, fl.name)
                if key not in seen:
                    seen.add(key)
                    shown = init_type or declared_type
                    findings.append(
                        Finding(
                            rule="layer-purity",
                            severity="ERROR",
                            path=fl.path,
                            line=fl.line,
                            message=(
                                f"Layer `{fl.owner_pkg}` requires `immutable`, found mutable container "
                                f"`{shown}` in final field `{fl.owner}.{fl.name}`"
                            ),
                            hint="Use an unmodifiable collection (`List.copyOf`/`Map.copyOf`) or immutable value type.",
                            fingerprint=f"layer-purity|immutable-mutable|{rel}|{fl.owner}.{fl.name}",
                        )
                    )
            elif fl.is_mutated:
                key = ("immutable-mutated-field", fl.path, fl.owner, fl.name)
                if key not in seen:
                    seen.add(key)
                    findings.append(
                        Finding(
                            rule="layer-purity",
                            severity="ERROR",
                            path=fl.path,
                            line=fl.line,
                            message=(
                                f"Layer `{fl.owner_pkg}` requires `immutable`, but final field "
                                f"`{fl.owner}.{fl.name}` (`{declared_type}`) is mutated inside `{fl.owner}`"
                            ),
                            hint="Remove mutating methods and store an unmodifiable copy (e.g. `List.copyOf`).",
                            fingerprint=f"layer-purity|immutable-mutated|{rel}|{fl.owner}.{fl.name}",
                        )
                    )

    # 3. no-io check on external imports & inline FQNs
    for edge in ir.external_imports:
        traits = _traits_for_pkg(edge.src_pkg, cfg.layer_purity)
        if "no-io" not in traits:
            continue
        target = edge.raw_target or edge.dst_pkg
        if not any(target.startswith(p) for p in IO_IMPORT_PREFIXES):
            continue
        key = ("no-io", edge.path, target)
        if key in seen:
            continue
        seen.add(key)
        rel = normalize_rel_path(edge.path, ir.target_dir)
        findings.append(
            Finding(
                rule="layer-purity",
                severity="ERROR",
                path=edge.path,
                line=edge.line,
                message=f"Layer `{edge.src_pkg}` requires `no-io`, found reference `{target}`",
                hint="Keep domain/model layers free of I/O, network, and SQL dependencies.",
                fingerprint=f"layer-purity|no-io|{rel}|{target}",
            )
        )

    return findings
