"""Unified Java module/workspace analyzer: selects JDK javac AST with explicit regex fallback."""

import sys
from typing import List, Optional, Sequence, Tuple

from arch_gate.analyzers.java_ast import (
    analyze_java_module_ast,
    analyze_java_workspace_ast,
    is_jdk_ast_available,
)
from arch_gate.analyzers.java_regex import (
    analyze_java_module_regex,
    analyze_java_workspace_regex,
    extract_package,
    infer_module_roots,
    strip_comments_and_strings,
)
from arch_gate.ir import ModuleIR

__all__ = [
    "analyze_java_module",
    "analyze_java_workspace",
    "extract_package",
    "infer_module_roots",
    "strip_comments_and_strings",
]


def analyze_java_workspace(
    module_specs: Sequence[Tuple[str, str, Optional[List[str]]]],
    analyzer: str = "auto",
    use_cache: bool = True,
) -> List[ModuleIR]:
    """Analyzes one or more Java modules together so cross-module calls and refs are merged."""
    mode = (analyzer or "auto").lower()
    if mode == "regex":
        return analyze_java_workspace_regex(module_specs)
    if mode == "ast":
        if not is_jdk_ast_available():
            raise RuntimeError("JDK 17+ (javac & java) is required for --analyzer ast.")
        return analyze_java_workspace_ast(module_specs, use_cache=use_cache)
    if mode == "auto":
        if is_jdk_ast_available():
            # Never silently swallow AST runtime errors when JDK 17+ is available
            return analyze_java_workspace_ast(module_specs, use_cache=use_cache)
        print(
            "arch-gate: JDK 17+ not found on PATH; falling back to regex analyzer.",
            file=sys.stderr,
        )
        return analyze_java_workspace_regex(module_specs)
    raise ValueError(f"Unknown analyzer mode: {analyzer!r} (expected 'auto', 'ast', or 'regex')")


def analyze_java_module(
    target_dir: str,
    base_package: str = "",
    ignore_paths: Optional[List[str]] = None,
    analyzer: str = "auto",
    use_cache: bool = True,
) -> ModuleIR:
    """Analyzes a single Java module using 'auto' (JDK 17+ javac AST -> regex), 'ast', or 'regex'."""
    mode = (analyzer or "auto").lower()
    if mode == "regex":
        return analyze_java_module_regex(target_dir, base_package=base_package, ignore_paths=ignore_paths)
    if mode == "ast":
        if not is_jdk_ast_available():
            raise RuntimeError("JDK 17+ (javac & java) is required for --analyzer ast.")
        return analyze_java_module_ast(
            target_dir,
            base_package=base_package,
            ignore_paths=ignore_paths,
            use_cache=use_cache,
        )
    if mode == "auto":
        if is_jdk_ast_available():
            return analyze_java_module_ast(
                target_dir,
                base_package=base_package,
                ignore_paths=ignore_paths,
                use_cache=use_cache,
            )
        print(
            "arch-gate: JDK 17+ not found on PATH; falling back to regex analyzer.",
            file=sys.stderr,
        )
        return analyze_java_module_regex(target_dir, base_package=base_package, ignore_paths=ignore_paths)
    raise ValueError(f"Unknown analyzer mode: {analyzer!r} (expected 'auto', 'ast', or 'regex')")
