"""Unified Java module analyzer: auto-selects JDK javac AST backend with zero-dep regex fallback."""

from typing import List, Optional

from arch_gate.analyzers.java_ast import analyze_java_module_ast, is_jdk_ast_available
from arch_gate.analyzers.java_regex import (
    analyze_java_module_regex,
    extract_package,
    infer_module_roots,
    strip_comments_and_strings,
)
from arch_gate.ir import ModuleIR

__all__ = [
    "analyze_java_module",
    "extract_package",
    "infer_module_roots",
    "strip_comments_and_strings",
]


def analyze_java_module(
    target_dir: str,
    base_package: str = "",
    ignore_paths: Optional[List[str]] = None,
    analyzer: str = "auto",
) -> ModuleIR:
    """Analyzes a Java module using 'auto' (JDK 17+ javac AST -> regex), 'ast', or 'regex'."""
    mode = (analyzer or "auto").lower()
    if mode == "regex":
        return analyze_java_module_regex(target_dir, base_package=base_package, ignore_paths=ignore_paths)
    if mode == "ast":
        if not is_jdk_ast_available():
            raise RuntimeError("JDK 17+ (javac & java) is required for --analyzer ast.")
        return analyze_java_module_ast(target_dir, base_package=base_package, ignore_paths=ignore_paths)
    if mode == "auto":
        if is_jdk_ast_available():
            try:
                return analyze_java_module_ast(target_dir, base_package=base_package, ignore_paths=ignore_paths)
            except RuntimeError:
                pass
        return analyze_java_module_regex(target_dir, base_package=base_package, ignore_paths=ignore_paths)
    raise ValueError(f"Unknown analyzer mode: {analyzer!r} (expected 'auto', 'ast', or 'regex')")
