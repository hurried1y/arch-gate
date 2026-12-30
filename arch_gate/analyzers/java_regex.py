"""Fast, zero-JDK regex Java cross-file analyzer producing ModuleIR (fallback for environments without JDK 17+)."""

from collections import defaultdict
import glob
import os
import re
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
            # Java 15+ text block: keep 1 placeholder char so call-site arity counting sees an argument token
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
        with open(path, "r", encoding="utf-8") as f:
            raw = f.read()
        files[os.path.abspath(path)] = (raw, strip_comments_and_strings(raw))
    return files


def extract_package(clean_src: str) -> str:
    m = re.search(r"(?m)^\s*package\s+([\w.]+)\s*;", clean_src)
    return m.group(1) if m else ""


def _infer_base_package(target_files: Dict[str, Tuple[str, str]]) -> str:
    pkgs = [extract_package(clean).split(".") for _, clean in target_files.values() if extract_package(clean)]
    if not pkgs:
        return ""
    common = pkgs[0]
    for parts in pkgs[1:]:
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


def _count_call_arities(clean_src: str, pattern: str) -> Dict[int, int]:
    """Counts call sites by argument count, ignoring method/constructor declarations."""
    counts: Dict[int, int] = defaultdict(int)
    n = len(clean_src)
    for m in re.finditer(pattern, clean_src):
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
        if depth == 0:
            tail = clean_src[pos + 1 : pos + 120].lstrip()
            if tail.startswith("{") or re.match(r"^throws\b", tail):
                continue
            arity = (commas + 1) if has_token else 0
            counts[arity] += 1
    return counts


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
        if stripped.startswith("@Override") or "@Override" in stripped:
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


def _strip_package_and_imports(clean_src: str) -> str:
    return re.sub(r"(?m)^\s*(?:package|import)\s+[^\n;]+;", "", clean_src)


def _extract_upper_types(text: str) -> Tuple[str, ...]:
    seen: List[str] = []
    for tok in re.findall(r"\b[A-Z]\w*\b", text):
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


def _count_impls_in_files(items: List[Tuple[str, Tuple[str, str]]], target_name: str) -> int:
    pat = re.compile(
        r"\b(?:implements|extends)\b[^{]*\b" + re.escape(target_name) + r"\b"
        + r"|\bnew\s+" + re.escape(target_name) + r"(?:<[^>]*>)?\s*\([^)]*\)\s*\{"
    )
    count = 0
    for _, (_, clean) in items:
        if target_name in clean and pat.search(clean):
            count += 1
    return count


def analyze_java_module_regex(
    target_dir: str,
    base_package: str = "",
    ignore_paths: Optional[List[str]] = None,
) -> ModuleIR:
    """Scans a Java package directory using zero-JDK regex parsing and builds ModuleIR."""
    abs_target = os.path.abspath(target_dir)
    main_root, test_root = infer_module_roots(abs_target)

    raw_target = _load_java_files(abs_target)
    ignores = ignore_paths or []
    target_files = {
        p: v
        for p, v in raw_target.items()
        if not any(pat in p.replace("\\", "/") for pat in ignores)
    }
    all_main_files = _load_java_files(main_root)
    all_test_files = _load_java_files(test_root)

    base_pkg = base_package or _infer_base_package(target_files)
    ir = ModuleIR(target_dir=abs_target, base_pkg=base_pkg)
    ir.extra["analyzer"] = "regex"

    # 1. Subpackages, file package map, and top-level type index
    file_pkg: Dict[str, Tuple[str, str]] = {}
    top_type_index: Dict[str, Tuple[str, str, str]] = {}
    for path, (_, clean) in target_files.items():
        pkg = extract_package(clean)
        if pkg:
            rel_pkg = _to_rel_pkg(pkg, base_pkg)
            ir.subpackages.add(rel_pkg)
            file_pkg[path] = (pkg, rel_pkg)
        top_name = os.path.splitext(os.path.basename(path))[0]
        top_type_index[top_name] = (path, pkg, file_pkg[path][1] if path in file_pkg else "")

    # 2. Cross-subpackage & external import edges + file fan-out
    file_fan_out: Dict[str, Set[str]] = defaultdict(set)
    for path, (raw, clean) in target_files.items():
        if path not in file_pkg:
            continue
        _, src_sub = file_pkg[path]
        raw_lines = raw.splitlines()
        for lineno, line in enumerate(clean.splitlines(), 1):
            m = re.match(r"^\s*import\s+(?:static\s+)?([\w.*]+)\s*;", line)
            if not m:
                continue
            imp = m.group(1)
            stmt = raw_lines[lineno - 1].strip()
            if base_pkg and imp.startswith(base_pkg + "."):
                rest = imp[len(base_pkg) + 1 :]
                parts = rest.split(".")
                dst_sub = None
                for k in range(len(parts), 0, -1):
                    cand = ".".join(parts[:k])
                    if cand in ir.subpackages:
                        dst_sub = cand
                        break
                if dst_sub is None and len(parts) == 1:
                    dst_sub = "(root)"
                if dst_sub and dst_sub != src_sub:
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

    main_items = list(all_main_files.items())
    test_items = list(all_test_files.items())
    main_pkgs = {mp: extract_package(mc) for mp, (_, mc) in main_items}
    main_bodies = {mp: _strip_package_and_imports(mc) for mp, (_, mc) in main_items}

    # 3. Symbols, nested types, top-level types, type edges, and file metrics
    for path, (raw, clean) in target_files.items():
        top_name = os.path.splitext(os.path.basename(path))[0]
        pkg = file_pkg[path][0] if path in file_pkg else ""
        rel_pkg = file_pkg[path][1] if path in file_pkg else ""
        is_model = "/model/" in path.replace("\\", "/")
        raw_lines = raw.splitlines()
        clean_lines = clean.splitlines()
        body_clean = main_bodies.get(path, _strip_package_and_imports(clean))

        # Top-level type declaration
        top_pat = re.compile(
            r"(?m)^(public|protected|private)?\s*(abstract\s+|final\s+|sealed\s+|non-sealed\s+)*"
            r"(class|interface|enum|record)\s+" + re.escape(top_name) + r"\b([^{;]*)"
        )
        tm = top_pat.search(clean)
        if tm:
            t_ln = clean[: tm.start()].count("\n") + 1
            t_vis = tm.group(1) or "package"
            t_mods = tm.group(2) or ""
            t_kind = tm.group(3)
            t_header = tm.group(4) or ""
            t_supers = _extract_supertypes_regex(t_header)
            is_func = t_kind == "interface" and any(
                "@FunctionalInterface" in raw_lines[i] for i in range(max(0, t_ln - 5), t_ln)
            )
            has_close = bool(re.search(r"\bvoid\s+close\s*\(\s*\)", clean))
            same_refs = 0
            cross_refs = 0
            tname_pat = re.compile(r"\b" + re.escape(top_name) + r"\b")
            for mp, body in main_bodies.items():
                if mp == path or top_name not in body:
                    continue
                if tname_pat.search(body):
                    if main_pkgs.get(mp) == pkg:
                        same_refs += 1
                    else:
                        cross_refs += 1
            main_impls = _count_impls_in_files(main_items, top_name) if t_kind == "interface" else 0
            test_impls = _count_impls_in_files(test_items, top_name) if t_kind == "interface" else 0
            ir.top_level_types.append(
                TopLevelTypeDecl(
                    name=top_name,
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
                    has_close_method=has_close,
                    is_functional_interface=is_func,
                    main_impl_count=main_impls,
                    test_impl_count=test_impls,
                )
            )

        # Top-level class fields (brace depth == 1 only, avoiding local variables in methods)
        if tm and tm.group(3) in ("class", "enum"):
            field_line_pat = re.compile(
                r"^\s*(public|protected|private)?\s*(static\s+)?(final\s+)?(volatile\s+|transient\s+)*"
                r"([\w.<>\[\], ?]+?)\s+(\w+)\s*(?:=\s*([^;]+))?;\s*$"
            )
            brace_depth = 0
            for f_ln, cline in enumerate(clean_lines, 1):
                if brace_depth == 1:
                    fm = field_line_pat.match(cline)
                    if fm:
                        f_type_raw = fm.group(5).strip()
                        f_name = fm.group(6)
                        if f_type_raw not in ("return", "throw", "package", "import", "case", "new"):
                            f_vis = fm.group(1) or "package"
                            f_static = bool(fm.group(2))
                            f_final = bool(fm.group(3))
                            base_type = re.sub(r"<[^>]*>", "", f_type_raw).replace("[]", "").strip().split(".")[-1]
                            init_expr = fm.group(7) or ""
                            if f_static and f_final:
                                nm = re.search(r"\bnew\s+([\w.]+)", init_expr)
                                if nm:
                                    base_type = f"{base_type}={nm.group(1).split('.')[-1]}"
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
                                )
                            )
                brace_depth += cline.count("{") - cline.count("}")

        # Class-to-class dependency edges within target module
        for other_name, (dst_path, _, dst_rel_pkg) in top_type_index.items():
            if other_name == top_name or dst_path == path:
                continue
            if other_name not in body_clean:
                continue
            om = re.search(r"\b" + re.escape(other_name) + r"\b", body_clean)
            if om:
                ref_ln = body_clean[: om.start()].count("\n") + 1
                ir.type_edges.append(
                    TypeEdge(
                        src_type=top_name,
                        dst_type=other_name,
                        src_pkg=rel_pkg,
                        dst_pkg=dst_rel_pkg,
                        path=path,
                        line=ref_ln,
                    )
                )

        # Constructors (supports 2/4-space or tab indentation)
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
            new_pat = r"\bnew\s+" + re.escape(top_name) + r"(?:<[^>]*>)?\s*\("
            this_pat = r"\bthis\s*\("
            super_pat = r"\bsuper\s*\("
            extends_pat = re.compile(r"\bextends\s+" + re.escape(top_name) + r"\b")
            main_arities: Dict[int, int] = defaultdict(int)
            for mp, (_, mc) in main_items:
                if top_name in mc:
                    for ar, cnt in _count_call_arities(mc, new_pat).items():
                        main_arities[ar] += cnt
                    if mp != path and extends_pat.search(mc):
                        for ar, cnt in _count_call_arities(mc, super_pat).items():
                            main_arities[ar] += cnt
                if mp == path and "this(" in mc.replace(" ", ""):
                    for ar, cnt in _count_call_arities(mc, this_pat).items():
                        main_arities[ar] += cnt
            test_arities: Dict[int, int] = defaultdict(int)
            for _, (_, tc) in test_items:
                if top_name in tc:
                    for ar, cnt in _count_call_arities(tc, new_pat).items():
                        test_arities[ar] += cnt
            ref_pat = re.compile(r"\b" + re.escape(top_name) + r"\s*::\s*new\b")
            has_ctor_ref = any(top_name in mc and ref_pat.search(mc) for _, (_, mc) in main_items)
            if not has_ctor_ref:
                for ln, vis, arity, is_varargs in ctors:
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
                            main_calls=_sum_matching_calls(main_arities, arity, is_varargs),
                            test_calls=_sum_matching_calls(test_arities, arity, is_varargs),
                            is_varargs=is_varargs,
                        )
                    )

        # Public & protected methods (flexible indentation + multi-annotation @Override)
        methods = defaultdict(list)
        method_pat = re.compile(
            r"(?m)^(?:[ \t]{2,8})(?:@\w+(?:\([^)]*\))?\s+)*(public|protected)\s+(static\s+)?([\w<>\[\], ?]+?)\s+(\w+)\s*\(([^)]*)\)\s*(?:throws\s+([^{]+))?\{"
        )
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
            call_pat = r"\b" + re.escape(mname) + r"\s*\("
            ref_pat = re.compile(r"::\s*" + re.escape(mname) + r"\b")
            has_main_ref = any(mname in mc and ref_pat.search(mc) for _, (_, mc) in main_items)
            if has_main_ref:
                continue

            main_arities = defaultdict(int)
            for _, (_, mc) in main_items:
                if mname in mc:
                    for ar, cnt in _count_call_arities(mc, call_pat).items():
                        main_arities[ar] += cnt
            test_arities = defaultdict(int)
            for _, (_, tc) in test_items:
                if mname in tc:
                    for ar, cnt in _count_call_arities(tc, call_pat).items():
                        test_arities[ar] += cnt

            is_overloaded = len(decls) > 1
            for ln, vis, is_static, arity, is_varargs in decls:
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
                        main_calls=_sum_matching_calls(main_arities, arity, is_varargs),
                        test_calls=_sum_matching_calls(test_arities, arity, is_varargs),
                        is_varargs=is_varargs,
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
            same_refs = 0
            cross_refs = 0
            if vis in ("public", "protected") and kind == "class":
                name_pat = re.compile(r"\b" + re.escape(name) + r"\b")
                for mp, body in main_bodies.items():
                    if mp == path or name not in body:
                        continue
                    if name_pat.search(body):
                        if main_pkgs.get(mp) == pkg:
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
