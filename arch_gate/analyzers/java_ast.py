"""Zero-build-dependency JDK javac TreePathScanner backend (cached in temp dir)."""

from collections import defaultdict
import glob
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from typing import Dict, List, Optional, Set, Tuple

from arch_gate.ir import (
    FieldDecl,
    FileMetrics,
    ImportEdge,
    MethodSignatureDecl,
    ModuleIR,
    NestedTypeDecl,
    SymbolDecl,
    TopLevelTypeDecl,
    TypeEdge,
)

SKIP_METHODS = {"toString", "equals", "hashCode", "close", "main", "compareTo"}
MIN_JDK_MAJOR = 17
_JDK_AVAILABLE_CACHE: Optional[bool] = None


def _parse_jdk_major(version_text: str) -> Optional[int]:
    m = re.search(r"\b(\d+)(?:\.\d+)?", version_text)
    if not m:
        return None
    major = int(m.group(1))
    if major == 1:
        m2 = re.search(r"\b1\.(\d+)", version_text)
        return int(m2.group(1)) if m2 else 1
    return major


def is_jdk_ast_available() -> bool:
    """Returns True if javac and java (JDK 17+) are available on PATH."""
    global _JDK_AVAILABLE_CACHE
    if _JDK_AVAILABLE_CACHE is not None:
        return _JDK_AVAILABLE_CACHE
    if not shutil.which("javac") or not shutil.which("java"):
        _JDK_AVAILABLE_CACHE = False
        return False
    try:
        res = subprocess.run(["javac", "-version"], capture_output=True, text=True, timeout=5)
        out = (res.stdout + " " + res.stderr).strip()
        major = _parse_jdk_major(out)
        _JDK_AVAILABLE_CACHE = res.returncode == 0 and major is not None and major >= MIN_JDK_MAJOR
    except (OSError, subprocess.SubprocessError):
        _JDK_AVAILABLE_CACHE = False
    return _JDK_AVAILABLE_CACHE


def _extractor_source_path() -> Path:
    return Path(__file__).resolve().parent / "java_ast" / "ArchGateAstExtractor.java"


def _ensure_compiled_extractor() -> Path:
    src = _extractor_source_path()
    if not src.is_file():
        raise RuntimeError(f"Missing AST extractor source: {src}")
    digest = hashlib.sha256(src.read_bytes()).hexdigest()[:16]
    cache_dir = Path(tempfile.gettempdir()) / f"arch-gate-ast-{digest}"
    class_file = cache_dir / "ArchGateAstExtractor.class"
    if class_file.is_file():
        return cache_dir

    staging = Path(tempfile.mkdtemp(prefix="arch-gate-ast-build-", dir=cache_dir.parent))
    try:
        res = subprocess.run(
            ["javac", "-encoding", "UTF-8", "-d", str(staging), str(src)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if res.returncode != 0:
            raise RuntimeError(f"Failed to compile ArchGateAstExtractor: {(res.stdout + res.stderr).strip()}")
        try:
            os.replace(staging, cache_dir)
        except OSError:
            if not class_file.is_file():
                raise
    finally:
        if staging.exists() and staging != cache_dir:
            shutil.rmtree(staging, ignore_errors=True)
    return cache_dir


def _infer_module_roots(target_dir: str) -> Tuple[str, Optional[str]]:
    abs_target = os.path.abspath(target_dir)
    marker = os.path.join("src", "main", "java")
    idx = abs_target.find(marker)
    if idx != -1:
        module_root = abs_target[:idx]
        main_root = os.path.join(module_root, "src", "main", "java")
        test_root = os.path.join(module_root, "src", "test", "java")
        return main_root, test_root if os.path.isdir(test_root) else None
    return abs_target, None


def _collect_java_paths(root_dir: Optional[str]) -> List[str]:
    if not root_dir or not os.path.isdir(root_dir):
        return []
    return sorted(
        os.path.abspath(p) for p in glob.glob(os.path.join(root_dir, "**", "*.java"), recursive=True)
    )


def _infer_base_package(pkgs: List[str]) -> str:
    split_pkgs = [p.split(".") for p in pkgs if p]
    if not split_pkgs:
        return ""
    common = split_pkgs[0]
    for parts in split_pkgs[1:]:
        i = 0
        while i < len(common) and i < len(parts) and common[i] == parts[i]:
            i += 1
        common = common[:i]
    return ".".join(common)


def _to_rel_pkg(pkg: str, base_pkg: str) -> str:
    if pkg == base_pkg:
        return "(root)"
    if base_pkg and pkg.startswith(base_pkg + "."):
        return pkg[len(base_pkg) + 1 :]
    return pkg


def _resolve_subpackage(qualified: str, base_pkg: str, subpackages: Set[str]) -> Optional[str]:
    if not base_pkg or not qualified.startswith(base_pkg + "."):
        return None
    rest = qualified[len(base_pkg) + 1 :]
    parts = rest.split(".")
    for k in range(len(parts), 0, -1):
        cand = ".".join(parts[:k])
        if cand in subpackages:
            return cand
    if len(parts) == 1:
        return "(root)"
    return None


def _sum_matching_calls(arity_counts: Dict[int, int], decl_arity: int, is_varargs: bool) -> int:
    if not is_varargs:
        return arity_counts.get(decl_arity, 0)
    min_arity = max(0, decl_arity - 1)
    return sum(cnt for ar, cnt in arity_counts.items() if ar >= min_arity)


def analyze_java_module_ast(
    target_dir: str,
    base_package: str = "",
    ignore_paths: Optional[List[str]] = None,
) -> ModuleIR:
    """Scans a Java package directory using JDK javac AST parsing and returns ModuleIR."""
    abs_target = os.path.abspath(target_dir)
    main_root, test_root = _infer_module_roots(abs_target)

    ignores = ignore_paths or []
    target_paths = [
        p
        for p in _collect_java_paths(abs_target)
        if not any(pat in p.replace("\\", "/") for pat in ignores)
    ]
    target_set = {os.path.realpath(p) for p in target_paths}
    if not target_paths:
        ir = ModuleIR(target_dir=abs_target, base_pkg=base_package)
        ir.extra["analyzer"] = "javac-ast"
        return ir

    main_paths = _collect_java_paths(main_root)
    test_paths = _collect_java_paths(test_root)

    classpath = _ensure_compiled_extractor()
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".manifest", delete=False) as mf:
        manifest_path = mf.name
        for p in main_paths:
            mf.write(f"M\t{p}\n")
        for p in test_paths:
            mf.write(f"T\t{p}\n")

    try:
        res = subprocess.run(
            ["java", "-cp", str(classpath), "ArchGateAstExtractor", manifest_path],
            capture_output=True,
            text=True,
            timeout=120,
        )
    finally:
        try:
            os.unlink(manifest_path)
        except OSError:
            pass

    if res.returncode != 0:
        raise RuntimeError(f"ArchGateAstExtractor failed (exit {res.returncode}): {res.stderr.strip()}")

    payload = json.loads(res.stdout)
    all_facts = payload.get("files", [])
    parse_errors = payload.get("parse_errors", [])

    main_facts = [f for f in all_facts if f["scope"] == "M"]
    test_facts = [f for f in all_facts if f["scope"] == "T"]
    target_facts = [f for f in main_facts if os.path.realpath(f["path"]) in target_set]

    base_pkg = base_package or _infer_base_package([f["pkg"] for f in target_facts if f["pkg"]])
    ir = ModuleIR(target_dir=abs_target, base_pkg=base_pkg)
    ir.extra["analyzer"] = "javac-ast"
    if parse_errors:
        ir.extra["parse_errors"] = parse_errors

    # 1. Subpackages and file-package map
    file_rel_pkg: Dict[str, str] = {}
    top_type_index: Dict[str, Tuple[str, str, str]] = {}  # simple_name -> (path, pkg, rel_pkg)
    for f in target_facts:
        pkg = f["pkg"]
        if pkg:
            rel_pkg = _to_rel_pkg(pkg, base_pkg)
            ir.subpackages.add(rel_pkg)
            file_rel_pkg[f["path"]] = rel_pkg
        for t in f["top_types"]:
            top_type_index[t["name"]] = (f["path"], pkg, file_rel_pkg.get(f["path"], ""))

    # 2. Import edges (internal subpackage + external) & inline FQN references
    file_fan_out: Dict[str, Set[str]] = defaultdict(set)
    for f in target_facts:
        path = f["path"]
        src_sub = file_rel_pkg.get(path)
        if not src_sub:
            continue
        seen_fqn_edges: Set[Tuple[str, str]] = set()
        for imp in f["imports"]:
            target = imp["target"]
            dst_sub = _resolve_subpackage(target, base_pkg, ir.subpackages)
            if dst_sub is not None:
                if dst_sub != src_sub:
                    file_fan_out[path].add(dst_sub)
                    ir.edges.append(
                        ImportEdge(
                            src_pkg=src_sub,
                            dst_pkg=dst_sub,
                            path=path,
                            line=imp["line"],
                            statement=imp["stmt"],
                            raw_target=target,
                            is_internal=True,
                        )
                    )
                    seen_fqn_edges.add((src_sub, dst_sub))
            else:
                ir.external_imports.append(
                    ImportEdge(
                        src_pkg=src_sub,
                        dst_pkg=target,
                        path=path,
                        line=imp["line"],
                        statement=imp["stmt"],
                        raw_target=target,
                        is_internal=False,
                    )
                )

        # Inline fully-qualified references without import (e.g. com.example.sub.Foo)
        for qname, ln in f["qualified_refs"].items():
            dst_sub = _resolve_subpackage(qname, base_pkg, ir.subpackages)
            if dst_sub and dst_sub != src_sub and (src_sub, dst_sub) not in seen_fqn_edges:
                file_fan_out[path].add(dst_sub)
                ir.edges.append(
                    ImportEdge(
                        src_pkg=src_sub,
                        dst_pkg=dst_sub,
                        path=path,
                        line=ln,
                        statement=f"fqn {qname}",
                        raw_target=qname,
                        is_internal=True,
                    )
                )
                seen_fqn_edges.add((src_sub, dst_sub))

    # 3. Aggregate global call counts & type references across main and test sources
    main_ctor_calls: Dict[str, Dict[int, int]] = defaultdict(lambda: defaultdict(int))
    test_ctor_calls: Dict[str, Dict[int, int]] = defaultdict(lambda: defaultdict(int))
    main_method_calls: Dict[str, Dict[int, int]] = defaultdict(lambda: defaultdict(int))
    test_method_calls: Dict[str, Dict[int, int]] = defaultdict(lambda: defaultdict(int))
    main_ctor_refs: Set[str] = set()
    main_method_refs: Set[str] = set()
    main_impl_counts: Dict[str, int] = defaultdict(int)
    test_impl_counts: Dict[str, int] = defaultdict(int)
    # type_name -> list of (path, pkg) where referenced in main
    main_type_ref_files: Dict[str, List[Tuple[str, str]]] = defaultdict(list)

    for mf in main_facts:
        for name, arities in mf["ctor_calls"].items():
            for ar_s, cnt in arities.items():
                main_ctor_calls[name][int(ar_s)] += cnt
        for name, arities in mf["method_calls"].items():
            for ar_s, cnt in arities.items():
                main_method_calls[name][int(ar_s)] += cnt
        main_ctor_refs.update(mf["ctor_refs"])
        main_method_refs.update(mf["method_refs"])
        for impl_name in mf.get("implemented_types", ()):
            main_impl_counts[impl_name] += 1
        for tname in mf["type_refs"]:
            main_type_ref_files[tname].append((mf["path"], mf["pkg"]))

    for tf in test_facts:
        for name, arities in tf["ctor_calls"].items():
            for ar_s, cnt in arities.items():
                test_ctor_calls[name][int(ar_s)] += cnt
        for name, arities in tf["method_calls"].items():
            for ar_s, cnt in arities.items():
                test_method_calls[name][int(ar_s)] += cnt
        for impl_name in tf.get("implemented_types", ()):
            test_impl_counts[impl_name] += 1

    # 4. Build symbols, nested types, top-level types, type edges, and file metrics
    for f in target_facts:
        path = f["path"]
        pkg = f["pkg"]
        rel_pkg = file_rel_pkg.get(path, "")
        top_name = (
            f["top_types"][0]["name"]
            if f["top_types"]
            else os.path.splitext(os.path.basename(path))[0]
        )
        is_model = "/model/" in path.replace("\\", "/")

        # Constructors
        ctors = [m for m in f["methods"] if m["ctor"] and m["owner"] == top_name]
        if len(ctors) > 1 or any(m["vis"] == "protected" for m in ctors):
            if top_name not in main_ctor_refs:
                this_arities: Dict[int, int] = defaultdict(int)
                for ar_s, cnt in f["this_calls"].get(top_name, {}).items():
                    this_arities[int(ar_s)] += cnt
                combined_main_ctors = defaultdict(int, main_ctor_calls.get(top_name, {}))
                for ar, cnt in this_arities.items():
                    combined_main_ctors[ar] += cnt
                for m in ctors:
                    ir.symbols.append(
                        SymbolDecl(
                            kind="constructor",
                            owner=top_name,
                            name=top_name,
                            visibility=m["vis"],
                            arity=m["arity"],
                            is_static=False,
                            is_model=is_model,
                            path=path,
                            line=m["line"],
                            main_calls=_sum_matching_calls(combined_main_ctors, m["arity"], m["varargs"]),
                            test_calls=_sum_matching_calls(
                                test_ctor_calls.get(top_name, {}), m["arity"], m["varargs"]
                            ),
                            is_varargs=m["varargs"],
                        )
                    )

        # Public & protected non-override concrete methods
        methods_by_name: Dict[str, List[dict]] = defaultdict(list)
        for m in f["methods"]:
            if m["ctor"] or m["override"] or m["abstract"]:
                continue
            if m["vis"] not in ("public", "protected"):
                continue
            if m["name"] in SKIP_METHODS or m["name"] == top_name:
                continue
            methods_by_name[m["name"]].append(m)

        for mname, decls in methods_by_name.items():
            if mname in main_method_refs:
                continue
            is_overloaded = len(decls) > 1
            for m in decls:
                kind = (
                    "protected-method"
                    if m["vis"] == "protected"
                    else ("overload" if is_overloaded else "public-method")
                )
                ir.symbols.append(
                    SymbolDecl(
                        kind=kind,
                        owner=m["owner"],
                        name=mname,
                        visibility=m["vis"],
                        arity=m["arity"],
                        is_static=m["static"],
                        is_model=is_model,
                        path=path,
                        line=m["line"],
                        main_calls=_sum_matching_calls(main_method_calls.get(mname, {}), m["arity"], m["varargs"]),
                        test_calls=_sum_matching_calls(test_method_calls.get(mname, {}), m["arity"], m["varargs"]),
                        is_varargs=m["varargs"],
                    )
                )

        # Nested types
        for nt in f["nested_types"]:
            same_refs = 0
            cross_refs = 0
            if nt["vis"] in ("public", "protected") and nt["kind"] == "class":
                for ref_path, ref_pkg in main_type_ref_files.get(nt["name"], ()):
                    if ref_path == path:
                        continue
                    if ref_pkg == pkg:
                        same_refs += 1
                    else:
                        cross_refs += 1
            ir.nested_types.append(
                NestedTypeDecl(
                    owner=nt["owner"],
                    name=nt["name"],
                    kind=nt["kind"],
                    visibility=nt["vis"],
                    pkg=pkg,
                    path=path,
                    line=nt["line"],
                    same_pkg_refs=same_refs,
                    cross_pkg_refs=cross_refs,
                )
            )

        # Top-level class fields
        for fl in f.get("fields", ()):
            ir.fields.append(
                FieldDecl(
                    owner=fl["owner"],
                    owner_pkg=rel_pkg,
                    name=fl["name"],
                    type_name=fl["type"],
                    visibility=fl["vis"],
                    is_static=fl["static"],
                    is_final=fl["final"],
                    path=path,
                    line=fl["line"],
                )
            )

        # Public & protected method/constructor signatures for API boundary checks
        for m in f["methods"]:
            if m["vis"] in ("public", "protected"):
                ir.method_signatures.append(
                    MethodSignatureDecl(
                        owner=m["owner"],
                        owner_pkg=rel_pkg,
                        name=m["name"],
                        visibility=m["vis"],
                        return_types=tuple(m.get("ret_types", ())),
                        param_types=tuple(m.get("param_types", ())),
                        thrown_types=tuple(m.get("thrown_types", ())),
                        path=path,
                        line=m["line"],
                    )
                )

        # Top-level types
        for tt in f["top_types"]:
            same_refs = 0
            cross_refs = 0
            for ref_path, ref_pkg in main_type_ref_files.get(tt["name"], ()):
                if ref_path == path:
                    continue
                if ref_pkg == pkg:
                    same_refs += 1
                else:
                    cross_refs += 1
            ir.top_level_types.append(
                TopLevelTypeDecl(
                    name=tt["name"],
                    kind=tt["kind"],
                    visibility=tt["vis"],
                    pkg=pkg,
                    rel_pkg=rel_pkg,
                    path=path,
                    line=tt["line"],
                    same_pkg_refs=same_refs,
                    cross_pkg_refs=cross_refs,
                    is_abstract=tt["abstract"],
                    supertypes=tuple(tt.get("supertypes", ())),
                    has_close_method=bool(tt.get("has_close", False)),
                    is_functional_interface=bool(tt.get("functional", False)),
                    main_impl_count=main_impl_counts.get(tt["name"], 0),
                    test_impl_count=test_impl_counts.get(tt["name"], 0),
                )
            )

        # Class-to-class dependency edges within target module
        for ref_name, ln in f["type_refs"].items():
            if ref_name == top_name or ref_name not in top_type_index:
                continue
            dst_path, _, dst_rel_pkg = top_type_index[ref_name]
            if dst_path == path:
                continue
            ir.type_edges.append(
                TypeEdge(
                    src_type=top_name,
                    dst_type=ref_name,
                    src_pkg=rel_pkg,
                    dst_pkg=dst_rel_pkg,
                    path=path,
                    line=ln,
                )
            )

        ir.files.append(
            FileMetrics(
                path=path,
                pkg=rel_pkg,
                top_name=top_name,
                line_count=f["lines"],
                cross_pkg_imports=len(file_fan_out[path]),
                nested_count=len(f["nested_types"]),
            )
        )

    return ir
