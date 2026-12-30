"""Language-agnostic intermediate representation for module architecture checks."""

from dataclasses import dataclass, field
import os
from typing import Dict, List, Set, Tuple


def normalize_rel_path(path: str, base_dir: str) -> str:
    """Returns a portable POSIX path relative to base_dir for stable fingerprints."""
    try:
        rel = os.path.relpath(os.path.realpath(path), os.path.realpath(base_dir))
    except ValueError:
        rel = path
    return rel.replace("\\", "/")


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str  # "ERROR" | "WARN"
    path: str
    line: int
    message: str
    hint: str = ""
    fingerprint: str = ""
    affected_files: Tuple[str, ...] = ()

    def effective_fingerprint(self, base_dir: str = "") -> str:
        if self.fingerprint:
            return self.fingerprint
        norm_path = normalize_rel_path(self.path, base_dir) if base_dir else self.path.replace("\\", "/")
        return f"{self.rule}|{norm_path}|{self.message}"


@dataclass(frozen=True)
class ParseError:
    path: str
    line: int
    message: str


@dataclass(frozen=True)
class ImportEdge:
    src_pkg: str
    dst_pkg: str
    path: str
    line: int
    statement: str
    raw_target: str = ""
    is_internal: bool = True


@dataclass(frozen=True)
class TypeEdge:
    src_type: str
    dst_type: str
    src_pkg: str
    dst_pkg: str
    path: str
    line: int


@dataclass(frozen=True)
class SymbolDecl:
    kind: str  # "constructor" | "protected-method" | "overload" | "public-method"
    owner: str
    name: str
    visibility: str
    arity: int
    is_static: bool
    is_model: bool
    path: str
    line: int
    main_calls: int
    test_calls: int
    is_varargs: bool = False
    param_types: Tuple[str, ...] = ()
    owner_fqn: str = ""


@dataclass(frozen=True)
class FieldDecl:
    owner: str
    owner_pkg: str
    name: str
    type_name: str
    visibility: str
    is_static: bool
    is_final: bool
    path: str
    line: int
    is_mutated: bool = False


@dataclass(frozen=True)
class MethodSignatureDecl:
    owner: str
    owner_pkg: str
    name: str
    visibility: str
    return_types: Tuple[str, ...]
    param_types: Tuple[str, ...]
    thrown_types: Tuple[str, ...]
    path: str
    line: int


@dataclass(frozen=True)
class NestedTypeDecl:
    owner: str
    name: str
    kind: str  # "class" | "interface" | "enum" | "record"
    visibility: str
    pkg: str
    path: str
    line: int
    same_pkg_refs: int
    cross_pkg_refs: int
    exposed_in_public_api: bool = False


@dataclass(frozen=True)
class TopLevelTypeDecl:
    name: str
    kind: str  # "class" | "interface" | "enum" | "record"
    visibility: str
    pkg: str
    rel_pkg: str
    path: str
    line: int
    same_pkg_refs: int
    cross_pkg_refs: int
    is_abstract: bool = False
    supertypes: Tuple[str, ...] = ()
    has_close_method: bool = False
    close_refs: Tuple[str, ...] = ()
    closed_fields: Tuple[str, ...] = ()
    close_has_calls: bool = False
    is_functional_interface: bool = False
    main_impl_count: int = 0
    test_impl_count: int = 0


@dataclass(frozen=True)
class FileMetrics:
    path: str
    pkg: str
    top_name: str
    line_count: int
    cross_pkg_imports: int
    nested_count: int


@dataclass
class ModuleIR:
    target_dir: str
    base_pkg: str
    files: List[FileMetrics] = field(default_factory=list)
    subpackages: Set[str] = field(default_factory=set)
    declared_fqns: Set[str] = field(default_factory=set)
    declared_packages: Set[str] = field(default_factory=set)
    file_imports: Dict[str, List[str]] = field(default_factory=dict)
    edges: List[ImportEdge] = field(default_factory=list)
    external_imports: List[ImportEdge] = field(default_factory=list)
    type_edges: List[TypeEdge] = field(default_factory=list)
    symbols: List[SymbolDecl] = field(default_factory=list)
    fields: List[FieldDecl] = field(default_factory=list)
    method_signatures: List[MethodSignatureDecl] = field(default_factory=list)
    nested_types: List[NestedTypeDecl] = field(default_factory=list)
    top_level_types: List[TopLevelTypeDecl] = field(default_factory=list)
    parse_errors: List[ParseError] = field(default_factory=list)
    extra: Dict[str, object] = field(default_factory=dict)
