# arch-gate

Zero-build-dependency, sub-second cross-file architecture gate for Java modules.

## Overview

`arch-gate` analyzes cross-file module structure directly from Java source trees without compiling the project or resolving external build dependencies.

Key capabilities:
- **Module, package, and class cycle detection**: Tarjan SCC across workspace modules (`module-cycle`), subpackages (`package-cycle`, with cheapest edges to break), and classes within a subpackage (`type-cycle`).
- **Declarative boundaries & purity**: Enforces allowed dependencies (`layers`, `module_layers`), blocked import prefixes (`forbidden_imports`), subpackage entry facades (`facades`), and structural layer purity (`layer_purity`: `immutable`, `stateless`, `enums-only`, `no-io`).
- **API & visibility discipline**: Blocks public signature leaks of internal/package-private types (`api-type-leak`), detects `src/main` APIs referenced only from `src/test` (`test-only-api`), and tightens over-exposed nested and top-level `public` types (`over-exposed-type`, `top-level-visibility`).
- **Resource & state hygiene**: Flags classes holding `AutoCloseable`/`Closeable` fields without implementing `AutoCloseable` or `close()` (`unclosed-resource-owner`), exposed mutable static state (`mutable-static-state`), redundant single-implementation internal interfaces (`single-impl-interface`), and oversized/high-fan-out classes (`module-bloat`).
- **Incremental adoption**: Portable relative-path `--baseline` snapshots and git-diff scoping (`--changed-only`, `--diff-base`).
- **Multiple outputs**: Human-readable reports, compact `--format agent` lines, JSON, SARIF 2.1.0, and Mermaid DAG flowcharts.

## Java Analyzers

`arch-gate` requires **Python 3.9+** with zero third-party runtime dependencies and provides two Java backends:

- **`javac-ast` (`--analyzer auto`, default when JDK 17+ is available)**: Parses sources via the JDK's built-in `javax.tools.JavaCompiler` (`JavacTask.parse()` + `TreePathScanner`) with `-proc:none -implicit:none` and an empty classpath. Extracts scoped receiver/argument types, fields, signatures, and `close()` references in a single JVM pass across workspace modules, caching per-file AST results by content SHA-256 (`--no-cache` to bypass). Java syntax parse errors are surfaced as `syntax-error` (`ERROR`).
- **`regex` (`--analyzer regex`, automatic fallback when JDK 17+ is not on `PATH`)**: Single-pass pure Python standard-library parser with no JDK requirement.

### Benchmark (Apple Silicon)

| Scope | Backend | Modules | Production Files | Cold | Warm Cache |
| --- | --- | ---: | ---: | ---: | ---: |
| Synthetic layered module | `javac-ast` | 1 | 104 | 0.19s | 0.11s |
| Multi-module Java workspace | `javac-ast` | 47 | 1,193 | **2.45s** | **0.68s** |
| Single module (no JDK) | `regex` | 1 | 181 | **1.69s** | — |

## Installation

```bash
# Run directly from checkout
python3 -m arch_gate examples/order-service --show-dag --strict

# Install via pip / pipx
pip install -e .
arch-gate examples/order-service --show-dag --strict
```

## Quickstart

### 1. Generate a configuration file (`.arch-gate.yml`)

```bash
arch-gate path/to/src/main/java/com/example/mymodule --init-config > .arch-gate.yml
```

Configuration reference:

```yaml
base_package: com.example.mymodule
analyzer: auto              # auto | ast | regex
max_lines: 500
max_fan_out: 8
max_nested_types: 5
ignore_rules: []
ignore_paths: [generated/]
public_api_packages: [(root)]
internal_packages: [internal]

# Per-rule severity override: ERROR | WARN | OFF
rule_severities:
  type-cycle: ERROR
  top-level-visibility: WARN
  unclosed-resource-owner: WARN
  mutable-static-state: WARN
  single-impl-interface: WARN
  module-bloat: WARN

# Allowed outbound dependencies per subpackage (unlisted subpackages are unchecked).
# Use `(root)` for classes directly inside base_package.
layers:
  (root): [pipeline, convert, schema, store, source, model, enums]
  convert: [model, enums]
  pipeline: [codec, schema, store, source, model, enums]
  codec: [model, enums]
  store: [model, enums]
  source: [model, enums]
  model: []
  enums: []

# Blocked external or cross-module import prefixes per subpackage (or `*` for all)
forbidden_imports:
  model: [java.sql, javax.sql]
  "*": [java.util.Date]

# Guarded subpackage entry-point facade types (blocks bypassing entry classes)
facades:
  store: [OrderStore]

# Structural purity traits per layer: immutable | stateless | enums-only | no-io
layer_purity:
  model: [immutable, no-io]
  codec: [stateless]
  enums: [enums-only]

# Optional multi-module workspace configuration (root .arch-gate.yml)
# modules:
#   - order-model/src/main/java
#   - order-api/src/main/java
#   - order-core/src/main/java
# ignore_workspace_packages: [io.shaded.vendor]
# module_layers:
#   order-model: []
#   order-api: [order-model]
#   order-core: [order-api, order-model]
```

### 2. Multi-module workspaces

Pass multiple directories, point at a workspace root containing nested `**/src/main/java` submodules, or list `modules:` in `.arch-gate.yml`. Workspace runs parse all modules in a single pass, merge cross-module production calls and references, resolve inter-module edges via exact declared FQN indexing, and evaluate `module-cycle` / `module-boundary` rules:

```bash
arch-gate path/to/workspace --strict
arch-gate mod-a/src/main/java mod-b/src/main/java --format json
```

### 3. Baseline snapshots (`--baseline`)

Fingerprints use module-relative POSIX paths so `.arch-gate-baseline.json` is portable across machines and CI environments:

```bash
# Write baseline snapshot
arch-gate path/to/module --write-baseline .arch-gate-baseline.json

# Gate against baseline (only unsuppressed findings are reported)
arch-gate path/to/module --baseline .arch-gate-baseline.json --strict
```

### 4. Incremental git-diff gating (`--changed-only`, `--diff-base`)

Analyzes the entire module for accurate cross-file edges and reference counts, then filters output to findings touching changed files (or cycles involving a changed subpackage/module):

```bash
# Uncommitted working tree, staged, and untracked files
arch-gate path/to/module --changed-only --strict

# Diff against a base ref
arch-gate path/to/module --diff-base origin/main --format agent --strict
```

### 5. Output formats

```bash
# Compact one-line-per-finding format with fix hints
arch-gate examples/order-service --format agent --strict

# SARIF 2.1.0 report
arch-gate examples/order-service --format sarif > arch-gate.sarif

# Mermaid flowchart highlighting cycles (red) and layer violations (orange)
arch-gate examples/order-service --format mermaid
```

## Rules

| Rule ID | Default Severity | Description |
| --- | --- | --- |
| `syntax-error` | `ERROR` | Java syntax parse errors reported by `javac` so broken files cannot silently pass `--strict`. |
| `module-cycle` | `ERROR` | Cross-module circular dependencies in multi-module workspaces (Tarjan SCC) with cheapest edges to cut. |
| `module-boundary` | `ERROR` | Cross-module imports violating `module_layers:` in the workspace `.arch-gate.yml`. |
| `package-cycle` | `ERROR` | Subpackage circular dependencies (Tarjan SCC) with cheapest import edges to cut. |
| `layer-boundary` | `ERROR` | Imports or inline FQNs violating allowed targets in `.arch-gate.yml` `layers:`. |
| `forbidden-import` | `ERROR` | External or cross-module imports matching `forbidden_imports:` prefixes. |
| `facade-bypass` | `ERROR` | Cross-subpackage imports bypassing entry types declared in `facades:`. |
| `layer-purity` | `ERROR` | Violations of structural purity traits (`immutable`, `stateless`, `enums-only`, `no-io`) in `layer_purity:`. |
| `api-type-leak` | `ERROR` | Public method/constructor signatures exposing types from `internal_packages` or package-private types. |
| `type-cycle` | `WARN` | Circular class-level dependencies within the same subpackage (Tarjan SCC). |
| `test-only-api` | `ERROR` / `WARN` | Constructors, method overloads, `protected` hooks, or helpers in `src/main` with `main=0, test>0`. |
| `over-exposed-type` | `ERROR` / `WARN` | Nested `public`/`protected` classes with zero external or cross-package production references. |
| `top-level-visibility` | `WARN` | Top-level `public` classes in internal subpackages (outside `public_api_packages`) referenced only in-package. |
| `unclosed-resource-owner` | `WARN` | Concrete classes holding `AutoCloseable`/`Closeable` fields without implementing `AutoCloseable` or defining `close()`. |
| `mutable-static-state` | `WARN` | Non-private mutable `static` fields or exposed `static final` mutable containers. |
| `single-impl-interface` | `WARN` | Internal non-functional interfaces with only 1 production implementation and 0 test implementations. |
| `module-bloat` | `WARN` | Classes exceeding `max_lines`, `max_fan_out`, or `max_nested_types`. |

Any rule's severity can be set to `ERROR`, `WARN`, or `OFF` via `rule_severities:` in `.arch-gate.yml`.

## CI Action

```yaml
- name: Architecture Gate
  uses: hurried1y/arch-gate@main
  with:
    target: path/to/src/main/java/com/example/mymodule
    analyzer: ast
    baseline: .arch-gate-baseline.json
    diff-base: origin/main
    sarif-file: arch-gate.sarif
    strict: "true"
```

## Agent Skill

`skill/SKILL.md` provides a concise instruction set and markdown templates (`skill/templates/`) for integrating `arch-gate` into automated coding workflows.

## Development

```bash
python3 -m unittest discover -s tests -v
```
