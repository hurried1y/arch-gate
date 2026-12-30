"""Zero-build-dependency JDK javac TreePathScanner backend with per-file cache and workspace analysis."""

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
from typing import Dict, List, Optional, Sequence, Set, Tuple

from arch_gate.ir import (
    FieldDecl,
    FileMetrics,
    ImportEdge,
    MethodSignatureDecl,
    ModuleIR,
    NestedTypeDecl,
    ParseError,
    SymbolDecl,
    TopLevelTypeDecl,
    TypeEdge,
)

SKIP_METHODS = {"toString", "equals", "hashCode", "close", "main", "compareTo"}
MIN_JDK_MAJOR = 17
_JDK_AVAILABLE_CACHE: Optional[bool] = None

PRIMITIVES = {"boolean", "byte", "short", "char", "int", "long", "float", "double"}
BOXING_PAIRS = {
    ("boolean", "Boolean"),
    ("Boolean", "boolean"),
    ("byte", "Byte"),
    ("Byte", "byte"),
    ("short", "Short"),
    ("Short", "short"),
    ("char", "Character"),
    ("Character", "char"),
    ("int", "Integer"),
    ("Integer", "int"),
    ("long", "Long"),
    ("Long", "long"),
    ("float", "Float"),
    ("Float", "float"),
    ("double", "Double"),
    ("Double", "double"),
}
NUMERIC_ORDER = {"byte": 0, "short": 1, "char": 1, "int": 2, "long": 3, "float": 4, "double": 5}
TOP_COMPAT_TYPES = {"Object", "Serializable", "Comparable", "CharSequence", "Number", "Iterable", "Collection"}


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


def _extractor_digest() -> str:
    src = _extractor_source_path()
    if not src.is_file():
        raise RuntimeError(f"Missing AST extractor source: {src}")
    return hashlib.sha256(src.read_bytes()).hexdigest()[:16]


def _ensure_compiled_extractor() -> Tuple[Path, str]:
    src = _extractor_source_path()
    digest = _extractor_digest()
    cache_dir = Path(tempfile.gettempdir()) / f"arch-gate-ast-{digest}"
    class_file = cache_dir / "ArchGateAstExtractor.class"
    if class_file.is_file():
        return cache_dir, digest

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
    return cache_dir, digest


def _file_cache_dir(extractor_digest: str) -> Path:
    return Path(tempfile.gettempdir()) / f"arch-gate-ast-cache-{extractor_digest}"


def _hash_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _load_cached_fact(cache_root: Path, content_hash: str, path: str, scope: str) -> Optional[dict]:
    entry = cache_root / content_hash[:2] / f"{content_hash}.json"
    if not entry.is_file():
        return None
    try:
        data = json.loads(entry.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data["path"] = path
            data["scope"] = scope
            return data
    except (OSError, json.JSONDecodeError):
        return None
    return None


def _save_cached_fact(cache_root: Path, content_hash: str, fact: dict) -> None:
    sub = cache_root / content_hash[:2]
    try:
        sub.mkdir(parents=True, exist_ok=True)
        entry = sub / f"{content_hash}.json"
        if entry.is_file():
            return
        to_store = dict(fact)
        to_store["path"] = ""
        to_store["scope"] = ""
        tmp = sub / f".{content_hash}.{os.getpid()}.tmp"
        tmp.write_text(json.dumps(to_store, separators=(",", ":")), encoding="utf-8")
        os.replace(tmp, entry)
    except OSError:
        pass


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
        os.path.realpath(p) for p in glob.glob(os.path.join(root_dir, "**", "*.java"), recursive=True)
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


def _extract_facts_batch(
    scoped_paths: List[Tuple[str, str]],
    use_cache: bool = True,
) -> Tuple[List[dict], List[ParseError]]:
    """Extracts AST FileFacts for all (scope, realpath) entries using per-file cache + one JVM call."""
    if not scoped_paths:
        return [], []

    classpath, digest = _ensure_compiled_extractor()
    cache_root = _file_cache_dir(digest)

    cached_facts: List[dict] = []
    misses: List[Tuple[str, str, str]] = []  # (scope, path, content_hash)
    seen_paths: Set[str] = set()

    for scope, path in scoped_paths:
        if path in seen_paths or not os.path.isfile(path):
            continue
        seen_paths.add(path)
        if use_cache:
            chash = _hash_file(path)
            hit = _load_cached_fact(cache_root, chash, path, scope)
            if hit is not None:
                cached_facts.append(hit)
                continue
            misses.append((scope, path, chash))
        else:
            misses.append((scope, path, ""))

    parse_errors: List[ParseError] = []
    fresh_facts: List[dict] = []

    if misses:
        hash_by_path = {path: chash for _, path, chash in misses}
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".manifest", delete=False) as mf:
            manifest_path = mf.name
            for scope, path, _ in misses:
                mf.write(f"{scope}\t{path}\n")

        try:
            res = subprocess.run(
                ["java", "-cp", str(classpath), "ArchGateAstExtractor", manifest_path],
                capture_output=True,
                text=True,
                timeout=300,
            )
        finally:
            try:
                os.unlink(manifest_path)
            except OSError:
                pass

        if res.returncode != 0:
            raise RuntimeError(f"ArchGateAstExtractor failed (exit {res.returncode}): {res.stderr.strip()}")

        payload = json.loads(res.stdout)
        error_paths: Set[str] = set()
        for pe in payload.get("parse_errors", ()):
            pe_path = os.path.realpath(pe["path"]) if os.path.exists(pe["path"]) else pe["path"]
            error_paths.add(pe_path)
            parse_errors.append(ParseError(path=pe_path, line=int(pe["line"]), message=str(pe["message"])))

        for fact in payload.get("files", ()):
            fpath = os.path.realpath(fact["path"]) if os.path.exists(fact["path"]) else fact["path"]
            fact["path"] = fpath
            fresh_facts.append(fact)
            if use_cache and fpath not in error_paths:
                chash = hash_by_path.get(fpath, "")
                if chash:
                    _save_cached_fact(cache_root, chash, fact)

    return cached_facts + fresh_facts, parse_errors


def _sum_matching_ctor_calls(arity_counts: Dict[int, int], decl_arity: int, is_varargs: bool) -> int:
    if not is_varargs:
        return arity_counts.get(decl_arity, 0)
    min_arity = max(0, decl_arity - 1)
    return sum(cnt for ar, cnt in arity_counts.items() if ar >= min_arity)


def _arg_type_compatible(arg_t: str, param_t: str, subtypes_map: Dict[str, Set[str]]) -> bool:
    if not arg_t or not param_t:
        return True
    if arg_t == param_t:
        return True
    if arg_t == "null":
        return param_t not in PRIMITIVES
    if (arg_t, param_t) in BOXING_PAIRS:
        return True
    if arg_t in NUMERIC_ORDER and param_t in NUMERIC_ORDER:
        return NUMERIC_ORDER[arg_t] <= NUMERIC_ORDER[param_t]
    # Primitive arrays must match element type exactly (int[] != boolean[])
    if arg_t.endswith("[]") or param_t.endswith("[]"):
        if not (arg_t.endswith("[]") and param_t.endswith("[]")):
            return param_t in TOP_COMPAT_TYPES or len(param_t) == 1
        a_base = arg_t.rstrip("[]")
        p_base = param_t.rstrip("[]")
        if a_base in PRIMITIVES or p_base in PRIMITIVES:
            return arg_t == param_t
        return True
    # Primitive vs reference (non-boxing) mismatch
    if arg_t in PRIMITIVES and param_t not in PRIMITIVES:
        return param_t in TOP_COMPAT_TYPES or len(param_t) == 1
    if param_t in PRIMITIVES and arg_t not in PRIMITIVES:
        return False
    # Generic type parameter (T, E, K, V) or top-level Object
    if len(param_t) == 1 and param_t.isupper():
        return True
    if param_t in TOP_COMPAT_TYPES:
        return True
    # Subtype compatibility
    if arg_t in subtypes_map.get(param_t, ()):
        return True
    # Reference types from external libs may share inheritance we cannot see without classpath
    if arg_t not in PRIMITIVES and param_t not in PRIMITIVES:
        # Distinguish obvious standard library mismatches (e.g. String vs Integer)
        if arg_t == "String" and param_t in ("Integer", "Long", "Double", "Float", "Boolean", "Byte", "Short", "Character"):
            return False
        return True
    return False


def _match_method_call_sites(
    sites_map: Dict[str, int],
    owner: str,
    owner_subtypes: Set[str],
    decl_arity: int,
    is_varargs: bool,
    param_sig_types: List[str],
    has_same_arity_overload: bool,
    unique_owner_for_name: bool,
    subtypes_map: Dict[str, Set[str]],
    conservative: bool,
) -> int:
    """Matches structured call sites ('receiver|arity|argTypesCsv') against a method declaration."""
    total = 0
    for key, cnt in sites_map.items():
        parts = key.split("|", 2)
        if len(parts) != 3:
            continue
        receiver, ar_s, args_csv = parts
        arity = int(ar_s)
        if is_varargs:
            if arity < max(0, decl_arity - 1):
                continue
        elif arity != decl_arity:
            continue

        # Receiver check
        if receiver:
            if receiver != owner and receiver not in owner_subtypes:
                continue
        else:
            # Unknown receiver (e.g., chained call): conservative in main, cautious in test
            if not conservative and not unique_owner_for_name:
                continue

        # Parameter type check (critical for same-arity overloads)
        if arity > 0 and param_sig_types:
            arg_types = args_csv.split(",") if args_csv else [""] * arity
            compatible = True
            any_known_arg = False
            check_len = min(len(arg_types), len(param_sig_types))
            if is_varargs and check_len > 0:
                check_len = min(len(arg_types), max(0, len(param_sig_types) - 1))
            for i in range(check_len):
                at = arg_types[i]
                pt = param_sig_types[i]
                if at:
                    any_known_arg = True
                if not _arg_type_compatible(at, pt, subtypes_map):
                    compatible = False
                    break
            if not compatible:
                continue
            if has_same_arity_overload and not conservative and not any_known_arg:
                # Ambiguous test call with unknown argument types must not falsely blame every overload
                continue

        total += cnt
    return total


def _build_subtypes_closure(all_facts: List[dict]) -> Dict[str, Set[str]]:
    """Computes transitive subtype closure: supertype -> set of all direct/indirect subtypes."""
    direct: Dict[str, Set[str]] = defaultdict(set)
    for f in all_facts:
        for t in f.get("top_types", ()):
            for sup in t.get("supertypes", ()):
                direct[sup].add(t["name"])
        for nt in f.get("nested_types", ()):
            for sup in nt.get("supertypes", ()):
                direct[sup].add(nt["name"])

    closure: Dict[str, Set[str]] = {}
    for sup in list(direct.keys()):
        visited: Set[str] = set()
        stack = list(direct[sup])
        while stack:
            cur = stack.pop()
            if cur in visited:
                continue
            visited.add(cur)
            stack.extend(direct.get(cur, ()))
        closure[sup] = visited
    return closure


def _build_module_ir_from_facts(
    target_dir: str,
    target_facts: List[dict],
    base_package: str,
    parse_errors: List[ParseError],
    global_state: dict,
) -> ModuleIR:
    abs_target = os.path.abspath(target_dir)
    base_pkg = base_package or _infer_base_package([f["pkg"] for f in target_facts if f["pkg"]])
    ir = ModuleIR(target_dir=abs_target, base_pkg=base_pkg)
    ir.extra["analyzer"] = "javac-ast"
    ir.parse_errors.extend(parse_errors)

    # 1. Subpackages, declared FQNs, declared packages, and top-level type index
    file_rel_pkg: Dict[str, str] = {}
    top_type_index: Dict[str, Tuple[str, str, str]] = {}
    for f in target_facts:
        pkg = f["pkg"]
        if pkg:
            ir.declared_packages.add(pkg)
            rel_pkg = _to_rel_pkg(pkg, base_pkg)
            ir.subpackages.add(rel_pkg)
            file_rel_pkg[f["path"]] = rel_pkg
        ir.file_imports[f["path"]] = [imp["target"] for imp in f["imports"]]
        for t in f["top_types"]:
            top_type_index[t["name"]] = (f["path"], pkg, file_rel_pkg.get(f["path"], ""))
            if pkg:
                ir.declared_fqns.add(f"{pkg}.{t['name']}")
        for nt in f["nested_types"]:
            if pkg and nt["owner"]:
                ir.declared_fqns.add(f"{pkg}.{nt['owner']}.{nt['name']}")

    # 2. Import edges (internal + external) & ALL inline FQN references (internal + external)
    file_fan_out: Dict[str, Set[str]] = defaultdict(set)
    for f in target_facts:
        path = f["path"]
        src_sub = file_rel_pkg.get(path)
        if not src_sub:
            continue
        seen_internal_targets: Set[Tuple[str, str, str]] = set()
        seen_external_targets: Set[str] = set()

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
                    seen_internal_targets.add((src_sub, dst_sub, target))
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
                seen_external_targets.add(target)

        # Inline fully-qualified references without import (both internal AND external like java.io.File!)
        for qname, ln in f["qualified_refs"].items():
            dst_sub = _resolve_subpackage(qname, base_pkg, ir.subpackages)
            if dst_sub is not None:
                if dst_sub != src_sub and (src_sub, dst_sub, qname) not in seen_internal_targets:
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
                    seen_internal_targets.add((src_sub, dst_sub, qname))
            elif "." in qname and qname[0].islower() and qname not in seen_external_targets:
                ir.external_imports.append(
                    ImportEdge(
                        src_pkg=src_sub,
                        dst_pkg=qname,
                        path=path,
                        line=ln,
                        statement=f"fqn {qname}",
                        raw_target=qname,
                        is_internal=False,
                    )
                )
                seen_external_targets.add(qname)

    main_ctor_calls = global_state["main_ctor_calls"]
    test_ctor_calls = global_state["test_ctor_calls"]
    main_call_sites = global_state["main_call_sites"]
    test_call_sites = global_state["test_call_sites"]
    main_ctor_refs = global_state["main_ctor_refs"]
    main_method_refs = global_state["main_method_refs"]
    main_impl_counts = global_state["main_impl_counts"]
    test_impl_counts = global_state["test_impl_counts"]
    main_type_ref_files = global_state["main_type_ref_files"]
    subtypes_map = global_state["subtypes_map"]
    method_owners = global_state["method_owners"]

    # 3. Build symbols, fields, method signatures, nested types, top-level types, type edges, file metrics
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
                ctor_arity_counts = defaultdict(int)
                for m in ctors:
                    ctor_arity_counts[m["arity"]] += 1
                for m in ctors:
                    # Skip ambiguous same-arity constructor overloads to avoid false positives
                    if ctor_arity_counts[m["arity"]] > 1:
                        continue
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
                            main_calls=_sum_matching_ctor_calls(combined_main_ctors, m["arity"], m["varargs"]),
                            test_calls=_sum_matching_ctor_calls(
                                test_ctor_calls.get(top_name, {}), m["arity"], m["varargs"]
                            ),
                            is_varargs=m["varargs"],
                            param_types=tuple(m.get("param_sig_types", ())),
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
            arity_freq: Dict[Tuple[str, int], int] = defaultdict(int)
            for m in decls:
                arity_freq[(m["owner"], m["arity"])] += 1
            unique_owner = len(method_owners.get(mname, ())) <= 1
            main_sites = main_call_sites.get(mname, {})
            test_sites = test_call_sites.get(mname, {})

            for m in decls:
                owner = m["owner"]
                owner_subtypes = subtypes_map.get(owner, set())
                same_arity_ov = arity_freq[(owner, m["arity"])] > 1
                param_sigs = m.get("param_sig_types", [])
                main_c = _match_method_call_sites(
                    main_sites,
                    owner,
                    owner_subtypes,
                    m["arity"],
                    m["varargs"],
                    param_sigs,
                    same_arity_ov,
                    unique_owner,
                    subtypes_map,
                    conservative=True,
                )
                test_c = _match_method_call_sites(
                    test_sites,
                    owner,
                    owner_subtypes,
                    m["arity"],
                    m["varargs"],
                    param_sigs,
                    same_arity_ov,
                    unique_owner,
                    subtypes_map,
                    conservative=False,
                )
                kind = (
                    "protected-method"
                    if m["vis"] == "protected"
                    else ("overload" if is_overloaded else "public-method")
                )
                ir.symbols.append(
                    SymbolDecl(
                        kind=kind,
                        owner=owner,
                        name=mname,
                        visibility=m["vis"],
                        arity=m["arity"],
                        is_static=m["static"],
                        is_model=is_model,
                        path=path,
                        line=m["line"],
                        main_calls=main_c,
                        test_calls=test_c,
                        is_varargs=m["varargs"],
                        param_types=tuple(param_sigs),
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
                    close_refs=tuple(tt.get("close_refs", ())),
                    close_has_calls=bool(tt.get("close_has_calls", False)),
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


def _build_global_state(all_facts: List[dict]) -> dict:
    main_facts = [f for f in all_facts if f["scope"] == "M"]
    test_facts = [f for f in all_facts if f["scope"] == "T"]

    main_ctor_calls: Dict[str, Dict[int, int]] = defaultdict(lambda: defaultdict(int))
    test_ctor_calls: Dict[str, Dict[int, int]] = defaultdict(lambda: defaultdict(int))
    main_call_sites: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
    test_call_sites: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))
    main_ctor_refs: Set[str] = set()
    main_method_refs: Set[str] = set()
    main_impl_counts: Dict[str, int] = defaultdict(int)
    test_impl_counts: Dict[str, int] = defaultdict(int)
    main_type_ref_files: Dict[str, List[Tuple[str, str]]] = defaultdict(list)
    method_owners: Dict[str, Set[str]] = defaultdict(set)

    for mf in main_facts:
        for name, arities in mf["ctor_calls"].items():
            for ar_s, cnt in arities.items():
                main_ctor_calls[name][int(ar_s)] += cnt
        for name, sites in mf.get("call_sites", {}).items():
            for skey, cnt in sites.items():
                main_call_sites[name][skey] += cnt
        for m in mf.get("methods", ()):
            if not m["ctor"]:
                method_owners[m["name"]].add(m["owner"])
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
        for name, sites in tf.get("call_sites", {}).items():
            for skey, cnt in sites.items():
                test_call_sites[name][skey] += cnt
        for impl_name in tf.get("implemented_types", ()):
            test_impl_counts[impl_name] += 1

    return {
        "main_ctor_calls": main_ctor_calls,
        "test_ctor_calls": test_ctor_calls,
        "main_call_sites": main_call_sites,
        "test_call_sites": test_call_sites,
        "main_ctor_refs": main_ctor_refs,
        "main_method_refs": main_method_refs,
        "main_impl_counts": main_impl_counts,
        "test_impl_counts": test_impl_counts,
        "main_type_ref_files": main_type_ref_files,
        "subtypes_map": _build_subtypes_closure(all_facts),
        "method_owners": method_owners,
    }


def analyze_java_workspace_ast(
    module_specs: Sequence[Tuple[str, str, Optional[List[str]]]],
    use_cache: bool = True,
) -> List[ModuleIR]:
    """Analyzes one or more Java modules in a single JVM pass with workspace-wide call/ref merging."""
    scoped_paths: List[Tuple[str, str]] = []
    module_target_sets: List[Set[str]] = []

    for target_dir, _, ignore_paths in module_specs:
        abs_target = os.path.abspath(target_dir)
        main_root, test_root = _infer_module_roots(abs_target)
        ignores = ignore_paths or []
        target_paths = [
            p
            for p in _collect_java_paths(abs_target)
            if not any(pat in p.replace("\\", "/") for pat in ignores)
        ]
        module_target_sets.append(set(target_paths))
        for p in _collect_java_paths(main_root):
            scoped_paths.append(("M", p))
        for p in _collect_java_paths(test_root):
            scoped_paths.append(("T", p))

    all_facts, all_parse_errors = _extract_facts_batch(scoped_paths, use_cache=use_cache)
    global_state = _build_global_state(all_facts)
    main_facts = [f for f in all_facts if f["scope"] == "M"]

    irs: List[ModuleIR] = []
    for (target_dir, base_pkg, _), target_set in zip(module_specs, module_target_sets):
        if not target_set:
            ir = ModuleIR(target_dir=os.path.abspath(target_dir), base_pkg=base_pkg)
            ir.extra["analyzer"] = "javac-ast"
            irs.append(ir)
            continue
        mod_facts = [f for f in main_facts if f["path"] in target_set]
        mod_errors = [pe for pe in all_parse_errors if pe.path in target_set]
        irs.append(
            _build_module_ir_from_facts(
                target_dir=target_dir,
                target_facts=mod_facts,
                base_package=base_pkg,
                parse_errors=mod_errors,
                global_state=global_state,
            )
        )
    return irs


def analyze_java_module_ast(
    target_dir: str,
    base_package: str = "",
    ignore_paths: Optional[List[str]] = None,
    use_cache: bool = True,
) -> ModuleIR:
    """Scans a single Java package directory using JDK javac AST parsing and returns ModuleIR."""
    return analyze_java_workspace_ast([(target_dir, base_package, ignore_paths)], use_cache=use_cache)[0]
