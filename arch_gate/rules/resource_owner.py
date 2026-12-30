"""Rule: unclosed-resource-owner - flag classes holding Closeable fields without proper close() handling."""

from typing import Dict, List, Set, Tuple

from arch_gate.ir import Finding, ModuleIR, TopLevelTypeDecl, normalize_rel_path

STD_CLOSEABLE_TYPES: Set[str] = {
    "AutoCloseable",
    "Closeable",
    "InputStream",
    "OutputStream",
    "FileInputStream",
    "FileOutputStream",
    "BufferedInputStream",
    "BufferedOutputStream",
    "DataInputStream",
    "DataOutputStream",
    "Reader",
    "Writer",
    "BufferedReader",
    "BufferedWriter",
    "FileReader",
    "FileWriter",
    "InputStreamReader",
    "OutputStreamWriter",
    "Connection",
    "Statement",
    "PreparedStatement",
    "CallableStatement",
    "ResultSet",
    "Socket",
    "ServerSocket",
    "DatagramSocket",
    "Channel",
    "ByteChannel",
    "SeekableByteChannel",
    "FileChannel",
    "SocketChannel",
    "ServerSocketChannel",
    "Selector",
    "Scanner",
    "ZipFile",
    "JarFile",
    "RandomAccessFile",
    "ExecutorService",
    "ScheduledExecutorService",
}


def _collect_closeable_types(ir: ModuleIR) -> Set[str]:
    closeable = set(STD_CLOSEABLE_TYPES)
    changed = True
    while changed:
        changed = False
        for tt in ir.top_level_types:
            if tt.name in closeable:
                continue
            if any(st in closeable for st in tt.supertypes):
                closeable.add(tt.name)
                changed = True
    return closeable


def check_unclosed_resource_owners(ir: ModuleIR) -> List[Finding]:
    closeable_types = _collect_closeable_types(ir)
    owner_map: Dict[Tuple[str, str], TopLevelTypeDecl] = {
        (tt.path, tt.name): tt for tt in ir.top_level_types
    }

    findings: List[Finding] = []
    for fl in ir.fields:
        if fl.is_static:
            continue
        base_type = fl.type_name.split("=")[0]
        if base_type not in closeable_types:
            continue
        owner = owner_map.get((fl.path, fl.owner))
        if owner is None or owner.kind != "class" or owner.is_abstract:
            continue

        rel = normalize_rel_path(fl.path, ir.target_dir)
        if owner.has_close_method:
            # Flag an empty close() body that performs no calls and never touches the resource field
            if not owner.close_has_calls and fl.name not in owner.close_refs:
                findings.append(
                    Finding(
                        rule="unclosed-resource-owner",
                        severity="WARN",
                        path=fl.path,
                        line=fl.line,
                        message=(
                            f"Class `{fl.owner}` defines an empty `close()` that does not release "
                            f"Closeable field `{fl.name}` (`{base_type}`)"
                        ),
                        hint=f"Close `{fl.name}` inside `{fl.owner}.close()`.",
                        fingerprint=f"unclosed-resource-owner|empty-close|{rel}|{fl.owner}.{fl.name}",
                    )
                )
            continue

        if owner.name in closeable_types:
            continue

        findings.append(
            Finding(
                rule="unclosed-resource-owner",
                severity="WARN",
                path=fl.path,
                line=fl.line,
                message=(
                    f"Class `{fl.owner}` holds Closeable field `{fl.name}` (`{base_type}`) "
                    "without implementing `AutoCloseable` or defining `close()`"
                ),
                hint="Implement `AutoCloseable`/`Closeable` and release owned resources in `close()`.",
                fingerprint=f"unclosed-resource-owner|{rel}|{fl.owner}.{fl.name}",
            )
        )
    return findings
