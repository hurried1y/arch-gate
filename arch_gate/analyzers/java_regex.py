"""Fast, zero-JDK single-pass regex Java cross-file analyzer producing ModuleIR."""

from collections import defaultdict
import glob
import os
import re
from typing import Dict, List, Optional, Sequence, Set, Tuple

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
CONTROL_KEYWORDS = {
    "if",
    "for",
    "while",
    "switch",
    "catch",
    "synchronized",
    "return",
    "assert",
    "throw",
    "try",
    "else",
    "do",
    "case",
    "new",
    "class",
    "interface",
    "enum",
    "record",
    "yield",
    "when",
}
_CALL_SCAN_PAT = re.compile(r"\b(?:(new)\s+)?([A-Za-z_]\w*)(?:<[^>;\n{}]*>)?\s*\(")
_CTOR_REF_PAT = re.compile(r"\b([A-Z]\w*)\s*::\s*new\b")
_METHOD_REF_PAT = re.compile(r"::\s*(\w+)\b")
_UPPER_IDENT_PAT = re.compile(r"\b[A-Z]\w*\b")
_INLINE_FQN_PAT = re.compile(r"\b([a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+)\.([A-Z]\w*)\b")
_ANON_IMPL_PAT = re.compile(r"\bnew\s+([A-Z]\w*)(?:<[^>]*>)?\s*\([^)]*\)\s*\{")


def strip_comments_and_strings(src: str) -> str:
    """Replaces comments, text blocks, and string/char literals with spaces while preserving line numbers."""
    out = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
        elif ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n - 1 and not (src[i] == "*" and src[i + 1] == "/"):
                out.append("\n" if src[i] == "\n" else " ")
                i += 1
            if i < n - 1:
                out.append("  ")
                i += 2
        elif ch == '"' and i + 2 < n and src[i + 1] == '"' and src[i + 2] == '"':
            out.append("_  ")
            i += 3
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    out.append("\n" if src[i + 1] == "\n" else "  ")
                    i += 2
                elif src[i] == '"' and i + 2 < n and src[i + 1] == '"' and src[i + 2] == '"':
                    out.append("   ")
                    i += 3
                    break
                else:
                    out.append("\n" if src[i] == "\n" else " ")
                    i += 1
        elif ch == '"':
            out.append("_")
            i += 1
            while i < n and src[i] != '"':
                if src[i] == "\\" and i + 1 < n:
                    out.append("  ")
                    i += 2
                else:
                    out.append("\n" if src[i] == "\n" else " ")
                    i += 1
            if i < n:
                out.append(" ")
                i += 1
        elif ch == "'":
            out.append("_")
            i += 1
            while i < n and src[i] != "'":
                if src[i] == "\\" and i + 1 < n:
                    out.append("  ")
                    i += 2
                else:
                    out.append(" ")
                    i += 1
            if i < n:
                out.append(" ")
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def infer_module_roots(target_dir: str) -> Tuple[str, Optional[str]]:
    """Finds enclosing src/main/java and sibling src/test/java for cross-source analysis."""
    abs_target = os.path.abspath(target_dir)
    marker = os.path.join("src", "main", "java")
    idx = abs_target.find(marker)
    if idx != -1:
        module_root = abs_target[:idx]
        main_root = os.path.join(module_root, "src", "main", "java")
        test_root = os.path.join(module_root, "src", "test", "java")
        return main_root, test_root if os.path.isdir(test_root) else None
    return abs_target, None


def _load_java_files(root_dir: Optional[str]) -> Dict[str, Tuple[str, str]]:
    files: Dict[str, Tuple[str, str]] = {}
    if not root_dir or not os.path.isdir(root_dir):
        return files
    for path in sorted(glob.glob(os.path.join(root_dir, "**", "*.java"), recursive=True)):
        rpath = os.path.realpath(path)
        with open(rpath, "r", encoding="utf-8") as f:
            raw = f.read()
        files[rpath] = (raw, strip_comments_and_strings(raw))
    return files


def extract_package(clean_src: str) -> str:
    m = re.search(r"(?m)^\s*package\s+([\w.]+)\s*;", clean_src)
    return m.group(1) if m else ""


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


def _parse_params(params_str: str) -> Tuple[int, bool]:
    s = params_str.strip()
    if not s:
        return 0, False
    depth_angle = 0
    depth_paren = 0
    commas = 0
    for ch in s:
        if ch == "<":
            depth_angle += 1
        elif ch == ">":
            depth_angle = max(0, depth_angle - 1)
        elif ch == "(":
            depth_paren += 1
        elif ch == ")":
            depth_paren = max(0, depth_paren - 1)
        elif ch == "," and depth_angle == 0 and depth_paren == 0:
            commas += 1
    return commas + 1, "..." in s


def _sum_matching_calls(arity_counts: Dict[int, int], decl_arity: int, is_varargs: bool) -> int:
    if not is_varargs:
        return arity_counts.get(decl_arity, 0)
    min_arity = max(0, decl_arity - 1)
    return sum(cnt for ar, cnt in arity_counts.items() if ar >= min_arity)


def _has_override_above(raw_lines: List[str], decl_line: int) -> bool:
    for idx in range(decl_line - 2, max(-1, decl_line - 7), -1):
        stripped = raw_lines[idx].strip()
        if not stripped:
            continue
        if "@Override" in stripped:
            return True
        if stripped.startswith("@") or stripped.startswith("//") or stripped.startswith("*"):
            continue
        break
    return "@Override" in raw_lines[decl_line - 1]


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


def _strip_package_and_imports(clean_src: str) -> str:
    return re.sub(r"(?m)^\s*(?:package|import)\s+[^\n;]+;", "", clean_src)


def _extract_upper_types(text: str) -> Tuple[str, ...]:
    seen: List[str] = []
    for tok in re.findall(r"\b(?:[a-z][a-z0-9_]*\.)+[A-Z]\w*\b|\b[A-Z]\w*\b", text):
        if tok not in seen:
            seen.append(tok)
    return tuple(seen)


def _extract_supertypes_regex(header: str) -> Tuple[str, ...]:
    supers: List[str] = []
    for kw in ("extends", "implements"):
        m = re.search(rf"\b{kw}\s+([^{{]+?)(?=\b(?:implements|permits)\b|$)", header)
        if not m:
            continue
        clause = re.sub(r"<[^>]*>", "", m.group(1))
        for item in clause.split(","):
            name = item.strip().split(".")[-1].strip()
            if name and re.match(r"^[A-Z]\w*$", name) and name not in supers:
                supers.append(name)
    return tuple(supers)


def _scan_file_calls_once(
    clean_src: str,
    ctor_out: Dict[str, Dict[int, int]],
    method_out: Dict[str, Dict[int, int]],
    this_out: Optional[Dict[int, int]] = None,
    super_out: Optional[Dict[int, int]] = None,
) -> None:
    """Single-pass O(len(src)) scan extracting all constructor and method call arities."""
    n = len(clean_src)
    for m in _CALL_SCAN_PAT.finditer(clean_src):
        is_new = m.group(1) is not None
        name = m.group(2)
        if not is_new and name in CONTROL_KEYWORDS:
            continue
        pos = m.end()
        depth = 1
        commas = 0
        has_token = False
        while pos < n and depth > 0:
            ch = clean_src[pos]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    break
            elif ch == "," and depth == 1:
                commas += 1
            elif depth == 1 and not ch.isspace():
                has_token = True
            pos += 1
        if depth != 0:
            continue
        tail = clean_src[pos + 1 : pos + 100].lstrip()
        if not is_new and (tail.startswith("{") or re.match(r"^throws\b", tail)):
            continue
        arity = (commas + 1) if has_token else 0
        if is_new:
            ctor_out[name][arity] += 1
        elif name == "this":
            if this_out is not None:
                this_out[arity] += 1
        elif name == "super":
            if super_out is not None:
                super_out[arity] += 1
        else:
            method_out[name][arity] += 1


def _extract_close_body_info(clean_src: str) -> Tuple[bool, Tuple[str, ...], Tuple[str, ...], bool]:
    m = re.search(r"\bvoid\s+close\s*\(\s*\)\s*(?:throws[^{]+)?\{", clean_src)
    if not m:
        return False, (), (), False
    pos = m.end()
    depth = 1
    n = len(clean_src)
    while pos < n and depth > 0:
        ch = clean_src[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        pos += 1
    body = clean_src[m.end() : max(m.end(), pos - 1)]
    refs = tuple(dict.fromkeys(re.findall(r"\b[A-Za-z_]\w*\b", body)))
    closed = tuple(
        dict.fromkeys(
            re.findall(r"\b(?:this\.)?(\w+)\s*\.\s*(?:close|shutdown|shutdownNow|release|dispose|disconnect|stop)\s*\(", body)
        )
    )
    has_calls = "(" in body
    return True, refs, closed, has_calls


def _index_file_impls(clean_src: str, impl_counts: Dict[str, int]) -> None:
    seen_in_file: Set[str] = set()
    for m in re.finditer(r"\b(?:class|enum|record)\s+\w+\b([^{;]*)\{", clean_src):
        for sup in _extract_supertypes_regex(m.group(1)):
            seen_in_file.add(sup)
    for m in _ANON_IMPL_PAT.finditer(clean_src):
        seen_in_file.add(m.group(1))
    for name in seen_in_file:
        impl_counts[name] += 1


def _build_global_regex_index(
    all_main_files: Dict[str, Tuple[str, str]],
    all_test_files: Dict[str, Tuple[str, str]],
) -> dict:
    main_ctor_calls: Dict[str, Dict[int, int]] = defaultdict(lambda: defaultdict(int))
    test_ctor_calls: Dict[str, Dict[int, int]] = defaultdict(lambda: defaultdict(int))
    main_method_calls: Dict[str, Dict[int, int]] = defaultdict(lambda: defaultdict(int))
    test_method_calls: Dict[str, Dict[int, int]] = defaultdict(lambda: defaultdict(int))
    this_calls_by_file: Dict[str, Dict[int, int]] = {}
    main_ctor_refs: Set[str] = set()
    main_method_refs: Set[str] = set()
    main_impl_counts: Dict[str, int] = defaultdict(int)
    test_impl_counts: Dict[str, int] = defaultdict(int)
    main_type_ref_files: Dict[str, List[Tuple[str, str]]] = defaultdict(list)
    main_bodies: Dict[str, str] = {}

    for mp, (_, mc) in all_main_files.items():
        pkg = extract_package(mc)
        body = _strip_package_and_imports(mc)
        main_bodies[mp] = body
        file_this: Dict[int, int] = defaultdict(int)
        file_super: Dict[int, int] = defaultdict(int)
        _scan_file_calls_once(mc, main_ctor_calls, main_method_calls, this_out=file_this, super_out=file_super)
        if file_this:
            this_calls_by_file[mp] = file_this
        if file_super:
            for m in re.finditer(r"\bextends\s+([A-Z]\w*)\b", mc):
                parent = m.group(1)
                for ar, cnt in file_super.items():
                    main_ctor_calls[parent][ar] += cnt
        main_ctor_refs.update(_CTOR_REF_PAT.findall(mc))
        main_method_refs.update(_METHOD_REF_PAT.findall(mc))
        _index_file_impls(mc, main_impl_counts)
        for tname in set(_UPPER_IDENT_PAT.findall(body)):
            main_type_ref_files[tname].append((mp, pkg))

    for _, (_, tc) in all_test_files.items():
        _scan_file_calls_once(tc, test_ctor_calls, test_method_calls)
        _index_file_impls(tc, test_impl_counts)

    return {
        "main_ctor_calls": main_ctor_calls,
        "test_ctor_calls": test_ctor_calls,
        "main_method_calls": main_method_calls,
        "test_method_calls": test_method_calls,
        "this_calls_by_file": this_calls_by_file,
        "main_ctor_refs": main_ctor_refs,
        "main_method_refs": main_method_refs,
        "main_impl_counts": main_impl_counts,
        "test_impl_counts": test_impl_counts,
        "main_type_ref_files": main_type_ref_files,
        "main_bodies": main_bodies,
    }


def _analyze_one_regex_with_index(
    target_dir: str,
    target_files: Dict[str, Tuple[str, str]],
    base_package: str,
    gidx: dict,
) -> ModuleIR:
    abs_target = os.path.abspath(target_dir)
    pkgs_list = [extract_package(clean) for _, clean in target_files.values() if extract_package(clean)]
    base_pkg = base_package or _infer_base_package(pkgs_list)
    ir = ModuleIR(target_dir=abs_target, base_pkg=base_pkg)
    ir.extra["analyzer"] = "regex"

    # 1. Subpackages, declared FQNs/packages, and top-level type index
    file_pkg: Dict[str, Tuple[str, str]] = {}
    top_type_index: Dict[str, Tuple[str, str, str]] = {}
    top_pat_any = re.compile(
        r"(?m)(?:^|[;}]\s+)(public|protected|private)?\s*(abstract\s+|final\s+|sealed\s+|non-sealed\s+)*"
        r"(class|interface|enum|record)\s+(\w+)\b([^{;]*)"
    )

    for path, (_, clean) in target_files.items():
        pkg = extract_package(clean)
        rel_pkg = _to_rel_pkg(pkg, base_pkg) if pkg else ""
        if pkg:
            ir.declared_packages.add(pkg)
            ir.subpackages.add(rel_pkg)
            file_pkg[path] = (pkg, rel_pkg)
        found_top = False
        for tm in top_pat_any.finditer(clean):
            found_top = True
            tname = tm.group(4)
            top_type_index[tname] = (path, pkg, rel_pkg)
            if pkg:
                ir.declared_fqns.add(f"{pkg}.{tname}")
        if not found_top:
            top_name = os.path.splitext(os.path.basename(path))[0]
            top_type_index[top_name] = (path, pkg, rel_pkg)
            if pkg:
                ir.declared_fqns.add(f"{pkg}.{top_name}")

    # 2. Import edges (internal + external) and inline FQN references
    file_fan_out: Dict[str, Set[str]] = defaultdict(set)
    for path, (raw, clean) in target_files.items():
        if path not in file_pkg:
            continue
        _, src_sub = file_pkg[path]
        raw_lines = raw.splitlines()
        seen_internal: Set[Tuple[str, str, str]] = set()
        seen_external: Set[str] = set()
        file_imps: List[str] = []

        for lineno, line in enumerate(clean.splitlines(), 1):
            m = re.match(r"^\s*import\s+(?:static\s+)?([\w.*]+)\s*;", line)
            if not m:
                continue
            imp = m.group(1)
            file_imps.append(imp)
            stmt = raw_lines[lineno - 1].strip()
            dst_sub = _resolve_subpackage(imp, base_pkg, ir.subpackages)
            if dst_sub is not None:
                if dst_sub != src_sub:
                    file_fan_out[path].add(dst_sub)
                    ir.edges.append(
                        ImportEdge(
                            src_pkg=src_sub,
                            dst_pkg=dst_sub,
                            path=path,
                            line=lineno,
                            statement=stmt,
                            raw_target=imp,
                            is_internal=True,
                        )
                    )
                    seen_internal.add((src_sub, dst_sub, imp))
            else:
                ir.external_imports.append(
                    ImportEdge(
                        src_pkg=src_sub,
                        dst_pkg=imp,
                        path=path,
                        line=lineno,
                        statement=stmt,
                        raw_target=imp,
                        is_internal=False,
                    )
                )
                seen_external.add(imp)
        ir.file_imports[path] = file_imps

        body = gidx["main_bodies"].get(path, _strip_package_and_imports(clean))
        for m in _INLINE_FQN_PAT.finditer(body):
            qname = f"{m.group(1)}.{m.group(2)}"
            ln = body[: m.start()].count("\n") + 1
            dst_sub = _resolve_subpackage(qname, base_pkg, ir.subpackages)
            if dst_sub is not None:
                if dst_sub != src_sub and (src_sub, dst_sub, qname) not in seen_internal:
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
                    seen_internal.add((src_sub, dst_sub, qname))
            elif qname not in seen_external:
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
                seen_external.add(qname)

    main_ctor_calls = gidx["main_ctor_calls"]
    test_ctor_calls = gidx["test_ctor_calls"]
    main_method_calls = gidx["main_method_calls"]
    test_method_calls = gidx["test_method_calls"]
    this_calls_by_file = gidx["this_calls_by_file"]
    main_ctor_refs = gidx["main_ctor_refs"]
    main_method_refs = gidx["main_method_refs"]
    main_impl_counts = gidx["main_impl_counts"]
    test_impl_counts = gidx["test_impl_counts"]
    main_type_ref_files = gidx["main_type_ref_files"]

    # 3. Build symbols, fields, signatures, nested/top-level types, type edges, metrics
    field_line_pat = re.compile(
        r"^\s*(?:(public|protected|private)\s+)?(?:(static)\s+)?(?:(final)\s+)?(?:(?:volatile|transient)\s+)*"
        r"([A-Za-z_][\w.<>\[\],? ]*?)\s+(\w+)\s*(?:=\s*([^;]+))?;\s*$"
    )
    method_pat = re.compile(
        r"(?m)(?:^(?:[ \t]{2,8})|[;{]\s+)(?:@\w+(?:\([^)]*\))?\s+)*(public|protected)\s+(static\s+)?([\w<>\[\], ?]+?)\s+(\w+)\s*\(([^)]*)\)\s*(?:throws\s+([^{]+))?\{"
    )

    for path, (raw, clean) in target_files.items():
        top_name = os.path.splitext(os.path.basename(path))[0]
        pkg = file_pkg[path][0] if path in file_pkg else ""
        rel_pkg = file_pkg[path][1] if path in file_pkg else ""
        is_model = "/model/" in path.replace("\\", "/")
        raw_lines = raw.splitlines()
        clean_lines = clean.splitlines()
        body_clean = gidx["main_bodies"].get(path, _strip_package_and_imports(clean))
        has_close, close_refs, closed_fields, close_has_calls = _extract_close_body_info(clean)

        # All top-level types declared in this file (including package-private sibling types!)
        primary_kind = ""
        for tm in top_pat_any.finditer(clean):
            t_ln = clean[: tm.start()].count("\n") + 1
            t_vis = tm.group(1) or "package"
            t_mods = tm.group(2) or ""
            t_kind = tm.group(3)
            t_name = tm.group(4)
            t_header = tm.group(5) or ""
            if t_name == top_name:
                primary_kind = t_kind
            t_supers = _extract_supertypes_regex(t_header)
            is_func = t_kind == "interface" and any(
                "@FunctionalInterface" in raw_lines[i] for i in range(max(0, t_ln - 5), t_ln)
            )
            same_refs = 0
            cross_refs = 0
            for ref_path, ref_pkg in main_type_ref_files.get(t_name, ()):
                if ref_path == path:
                    continue
                if ref_pkg == pkg:
                    same_refs += 1
                else:
                    cross_refs += 1
            ir.top_level_types.append(
                TopLevelTypeDecl(
                    name=t_name,
                    kind=t_kind,
                    visibility=t_vis,
                    pkg=pkg,
                    rel_pkg=rel_pkg,
                    path=path,
                    line=t_ln,
                    same_pkg_refs=same_refs,
                    cross_pkg_refs=cross_refs,
                    is_abstract="abstract" in t_mods,
                    supertypes=t_supers,
                    has_close_method=has_close if t_name == top_name else False,
                    close_refs=close_refs if t_name == top_name else (),
                    closed_fields=closed_fields if t_name == top_name else (),
                    close_has_calls=close_has_calls if t_name == top_name else False,
                    is_functional_interface=is_func,
                    main_impl_count=main_impl_counts.get(t_name, 0) if t_kind == "interface" else 0,
                    test_impl_count=test_impl_counts.get(t_name, 0) if t_kind == "interface" else 0,
                )
            )

        # Top-level class fields (brace depth == 1 only)
        if primary_kind in ("class", "enum"):
            brace_depth = 0
            for f_ln, cline in enumerate(clean_lines, 1):
                if brace_depth == 1:
                    stripped_line = cline.strip()
                    if stripped_line and stripped_line.endswith(";") and "(" not in stripped_line.split("=")[0]:
                        fm = field_line_pat.match(stripped_line)
                        if fm:
                            f_type_raw = fm.group(4).strip()
                            f_name = fm.group(5)
                            if f_type_raw not in ("return", "throw", "package", "import", "case", "new"):
                                f_vis = fm.group(1) or "package"
                                f_static = bool(fm.group(2))
                                f_final = bool(fm.group(3))
                                base_type = re.sub(r"<[^>]*>", "", f_type_raw).strip().split(".")[-1]
                                init_expr = fm.group(6) or ""
                                if f_final:
                                    nm = re.search(r"\bnew\s+([\w.]+)", init_expr)
                                    if nm:
                                        base_type = f"{base_type}={nm.group(1).split('.')[-1]}"
                                is_mutated = bool(
                                    re.search(
                                        r"\b" + re.escape(f_name) + r"\s*\.\s*(?:add|addAll|clear|put|putAll|remove|removeIf|replace|set|sort|push|pop|offer|poll)\s*\(",
                                        body_clean,
                                    )
                                )
                                ir.fields.append(
                                    FieldDecl(
                                        owner=top_name,
                                        owner_pkg=rel_pkg,
                                        name=f_name,
                                        type_name=base_type,
                                        visibility=f_vis,
                                        is_static=f_static,
                                        is_final=f_final,
                                        path=path,
                                        line=f_ln,
                                        is_mutated=is_mutated,
                                    )
                                )
                brace_depth += cline.count("{") - cline.count("}")

        # Class-to-class dependency edges within target module (O(tokens) lookup)
        body_types = set(_UPPER_IDENT_PAT.findall(body_clean))
        for ref_name in sorted(body_types):
            if ref_name == top_name or ref_name not in top_type_index:
                continue
            dst_path, _, dst_rel_pkg = top_type_index[ref_name]
            if dst_path == path:
                continue
            om = re.search(r"\b" + re.escape(ref_name) + r"\b", body_clean)
            ref_ln = body_clean[: om.start()].count("\n") + 1 if om else 1
            ir.type_edges.append(
                TypeEdge(
                    src_type=top_name,
                    dst_type=ref_name,
                    src_pkg=rel_pkg,
                    dst_pkg=dst_rel_pkg,
                    path=path,
                    line=ref_ln,
                )
            )

        # Constructors
        ctors = []
        ctor_pat = re.compile(
            r"(?m)^(?:[ \t]{2,8})(public|protected)?\s*" + re.escape(top_name) + r"\s*\(([^)]*)\)\s*(?:throws[^{]+)?\{"
        )
        for m in ctor_pat.finditer(clean):
            ln = clean[: m.start()].count("\n") + 1
            vis = m.group(1) or "package"
            arity, is_varargs = _parse_params(m.group(2))
            ctors.append((ln, vis, arity, is_varargs))

        if len(ctors) > 1 or any(v == "protected" for _, v, _, _ in ctors):
            if top_name not in main_ctor_refs:
                combined_main = defaultdict(int, main_ctor_calls.get(top_name, {}))
                for ar, cnt in this_calls_by_file.get(path, {}).items():
                    combined_main[ar] += cnt
                ctor_arities = defaultdict(int)
                for _, _, arity, _ in ctors:
                    ctor_arities[arity] += 1
                for ln, vis, arity, is_varargs in ctors:
                    if ctor_arities[arity] > 1:
                        continue
                    ir.symbols.append(
                        SymbolDecl(
                            kind="constructor",
                            owner=top_name,
                            name=top_name,
                            visibility=vis,
                            arity=arity,
                            is_static=False,
                            is_model=is_model,
                            path=path,
                            line=ln,
                            main_calls=_sum_matching_calls(combined_main, arity, is_varargs),
                            test_calls=_sum_matching_calls(test_ctor_calls.get(top_name, {}), arity, is_varargs),
                            is_varargs=is_varargs,
                            owner_fqn=f"{pkg}.{top_name}" if pkg else top_name,
                        )
                    )

        # Public & protected methods (O(1) lookup against pre-indexed calls!)
        methods = defaultdict(list)
        for m in method_pat.finditer(clean):
            ln = clean[: m.start()].count("\n") + 1
            vis, st, ret_type, mname, params, throws_clause = m.groups()
            ir.method_signatures.append(
                MethodSignatureDecl(
                    owner=top_name,
                    owner_pkg=rel_pkg,
                    name=mname,
                    visibility=vis,
                    return_types=_extract_upper_types(ret_type or ""),
                    param_types=_extract_upper_types(params or ""),
                    thrown_types=_extract_upper_types(throws_clause or ""),
                    path=path,
                    line=ln,
                )
            )
            if _has_override_above(raw_lines, ln):
                continue
            if mname in SKIP_METHODS or mname == top_name:
                continue
            arity, is_varargs = _parse_params(params)
            methods[mname].append((ln, vis, bool(st), arity, is_varargs))

        for mname, decls in methods.items():
            if mname in main_method_refs:
                continue
            is_overloaded = len(decls) > 1
            arity_freq = defaultdict(int)
            for _, _, _, arity, _ in decls:
                arity_freq[arity] += 1
            m_main = main_method_calls.get(mname, {})
            m_test = test_method_calls.get(mname, {})
            for ln, vis, is_static, arity, is_varargs in decls:
                # Regex backend cannot disambiguate same-arity overloads by parameter type -> skip blaming them
                if arity_freq[arity] > 1:
                    continue
                kind = (
                    "protected-method"
                    if vis == "protected"
                    else ("overload" if is_overloaded else "public-method")
                )
                ir.symbols.append(
                    SymbolDecl(
                        kind=kind,
                        owner=top_name,
                        name=mname,
                        visibility=vis,
                        arity=arity,
                        is_static=is_static,
                        is_model=is_model,
                        path=path,
                        line=ln,
                        main_calls=_sum_matching_calls(m_main, arity, is_varargs),
                        test_calls=_sum_matching_calls(m_test, arity, is_varargs),
                        is_varargs=is_varargs,
                        owner_fqn=f"{pkg}.{top_name}" if pkg else top_name,
                    )
                )

        # Nested types
        nested_count = 0
        for i, cline in enumerate(clean_lines, 1):
            m = re.match(
                r"^(\s+)(public|protected|private)?\s*(static\s+)?(final\s+|abstract\s+)?(class|interface|enum|record)\s+(\w+)",
                cline,
            )
            if not m:
                continue
            _, vis, _, _, kind, name = m.groups()
            if name == top_name:
                continue
            nested_count += 1
            if pkg:
                ir.declared_fqns.add(f"{pkg}.{top_name}.{name}")
            same_refs = 0
            cross_refs = 0
            if vis in ("public", "protected") and kind == "class":
                for ref_path, ref_pkg in main_type_ref_files.get(name, ()):
                    if ref_path == path:
                        continue
                    if ref_pkg == pkg:
                        same_refs += 1
                    else:
                        cross_refs += 1
            ir.nested_types.append(
                NestedTypeDecl(
                    owner=top_name,
                    name=name,
                    kind=kind,
                    visibility=vis or "package",
                    pkg=pkg,
                    path=path,
                    line=i,
                    same_pkg_refs=same_refs,
                    cross_pkg_refs=cross_refs,
                )
            )

        ir.files.append(
            FileMetrics(
                path=path,
                pkg=rel_pkg,
                top_name=top_name,
                line_count=len(raw_lines),
                cross_pkg_imports=len(file_fan_out[path]),
                nested_count=nested_count,
            )
        )

    return ir


def analyze_java_workspace_regex(
    module_specs: Sequence[Tuple[str, str, Optional[List[str]]]],
) -> List[ModuleIR]:
    """Single-pass workspace regex analyzer merging cross-module calls and references."""
    all_main: Dict[str, Tuple[str, str]] = {}
    all_test: Dict[str, Tuple[str, str]] = {}
    per_mod_targets: List[Dict[str, Tuple[str, str]]] = []

    for target_dir, _, ignore_paths in module_specs:
        abs_target = os.path.abspath(target_dir)
        main_root, test_root = infer_module_roots(abs_target)
        raw_target = _load_java_files(abs_target)
        ignores = ignore_paths or []
        filtered = {
            p: v for p, v in raw_target.items() if not any(pat in p.replace("\\", "/") for pat in ignores)
        }
        per_mod_targets.append(filtered)
        all_main.update(_load_java_files(main_root))
        all_test.update(_load_java_files(test_root))

    gidx = _build_global_regex_index(all_main, all_test)
    return [
        _analyze_one_regex_with_index(target_dir, tfiles, base_pkg, gidx)
        for (target_dir, base_pkg, _), tfiles in zip(module_specs, per_mod_targets)
    ]


def analyze_java_module_regex(
    target_dir: str,
    base_package: str = "",
    ignore_paths: Optional[List[str]] = None,
) -> ModuleIR:
    """Scans a Java package directory using single-pass zero-JDK regex parsing and builds ModuleIR."""
    return analyze_java_workspace_regex([(target_dir, base_package, ignore_paths)])[0]
