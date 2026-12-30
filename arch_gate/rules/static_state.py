"""Rule: mutable-static-state - detect non-private mutable static fields and exposed mutable static collections."""

from typing import List, Set

from arch_gate.ir import Finding, ModuleIR, normalize_rel_path

MUTABLE_CONTAINER_TYPES: Set[str] = {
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
    "AtomicReference",
    "AtomicInteger",
    "AtomicLong",
    "AtomicBoolean",
    "LongAdder",
}


def check_mutable_static_state(ir: ModuleIR) -> List[Finding]:
    findings: List[Finding] = []
    for fl in ir.fields:
        if not fl.is_static or fl.visibility == "private":
            continue
        type_parts = fl.type_name.split("=")
        declared_type = type_parts[0]
        init_type = type_parts[1] if len(type_parts) > 1 else ""
        rel = normalize_rel_path(fl.path, ir.target_dir)

        if not fl.is_final:
            findings.append(
                Finding(
                    rule="mutable-static-state",
                    severity="WARN",
                    path=fl.path,
                    line=fl.line,
                    message=(
                        f"Non-private mutable static field `{fl.owner}.{fl.name}` (`{declared_type}`) "
                        "introduces implicit cross-file shared state"
                    ),
                    hint="Inject state via constructor/instance fields or make the constant `private static final`.",
                    fingerprint=f"mutable-static-state|{rel}|{fl.owner}.{fl.name}",
                )
            )
        elif declared_type in MUTABLE_CONTAINER_TYPES or init_type in MUTABLE_CONTAINER_TYPES:
            shown = init_type or declared_type
            findings.append(
                Finding(
                    rule="mutable-static-state",
                    severity="WARN",
                    path=fl.path,
                    line=fl.line,
                    message=(
                        f"Exposed static final mutable container `{fl.owner}.{fl.name}` (`{shown}`) "
                        "leaks shared state across files"
                    ),
                    hint="Wrap with an unmodifiable collection (`List.of`/`Map.of`) or encapsulate as `private`.",
                    fingerprint=f"mutable-static-state|{rel}|{fl.owner}.{fl.name}",
                )
            )
    return findings
