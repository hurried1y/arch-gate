# arch-gate

Zero-build-dependency, sub-second cross-file architecture gate for Java modules and AI coding agents.

## Why arch-gate?

Single-file linters (`Checkstyle`, `PMD`, `java-format`) guard formatting and local style, while `ArchUnit` requires compiling the full Maven/Gradle project and maintaining Java test suites. In fast iterative or AI-assisted (vibe coding) workflows, structural drift happens **between files**—and goes unnoticed until a painful refactor:

| Problem | Single-file Linters | ArchUnit | **arch-gate** |
| --- | --- | --- | --- |
| Cross-package circular dependencies (`package-cycle`) | No | Full Maven/Gradle build | **<0.5s, zero build deps** |
| Same-package class cycles (`type-cycle`) | No | Custom rules | **Built-in Tarjan SCC** |
| Declarative layer boundaries & forbidden imports (`.arch-gate.yml`) | No | Java test code | **<0.5s, YAML config** |
| Production APIs polluted by test-only constructors/overloads/`protected` hooks | Partial | Custom rules | **Built-in (`main` vs `test`)** |
| Over-exposed nested & top-level `public` classes | Single-file guess | Custom rules | **Built-in cross-file scan** |
| Legacy repo adoption & PR incremental gating | Rare | Manual freeze | **Portable `--baseline` + `--changed-only` / `--diff-base`** |
| AI coding agent output, GitHub SARIF, & Mermaid DAG diagrams | Human / XML | JUnit stacktrace | **`--format agent \| sarif \| mermaid`** |

Pair `arch-gate` (module architecture boundary) with a single-file linter such as `java-format` or Checkstyle (formatting & per-file hygiene).

## Two Zero-Dependency Java Backends

`arch-gate` requires **Python 3.9+** with zero third-party runtime dependencies:

- **`javac-ast` (`--analyzer auto`, default when JDK 17+ is on `PATH`)**: Uses the JDK's built-in `javax.tools.JavaCompiler` (`JavacTask.parse()` + `TreePathScanner`) with empty classpath (`-proc:none -implicit:none`)—**no Maven/Gradle compilation required**. The extractor is compiled once and cached in the OS temp directory (`arch-gate-ast-<sha256>`). Handles Java 17+ `record`s, text blocks (`"""`), varargs, multi-annotation `@Override`, parameterized annotations, `super(...)` constructor calls, and inline fully-qualified references without imports.
- **`regex` (`--analyzer regex`, automatic fallback when no JDK 17+ is installed)**: Pure Python standard-library fallback with zero JDK requirement.

### Speed (104-file, 8-subpackage Java module, Apple Silicon, warm cache)

| Backend | Files | Subpackages | Elapsed | Build Deps |
| --- | ---: | ---: | ---: | --- |
| `javac-ast` (JDK 17 `TreePathScanner`) | 104 | 8 | **0.19s** | None (JDK only) |
| `regex` (pure Python stdlib) | 104 | 8 | **0.10s** | None |

## Installation

```bash
# Run directly from checkout (zero install)
python3 -m arch_gate examples/order-service --show-dag --strict

# Install editable or via pip / pipx
pip install -e .
# or: pipx install .
arch-gate examples/order-service --show-dag --strict
```

## Quickstart

### 1. Generate a starter contract (`.arch-gate.yml`)

```bash
arch-gate path/to/src/main/java/com/example/mymodule --init-config > .arch-gate.yml
```

Full `.arch-gate.yml` reference:

```yaml
base_package: com.example.mymodule
analyzer: auto              # auto | ast | regex
max_lines: 500
max_fan_out: 8
max_nested_types: 5
ignore_rules: []
ignore_paths: [generated/]
public_api_packages: [(root)]

# Optional per-rule severity override: ERROR | WARN | OFF
rule_severities:
  type-cycle: ERROR
  top-level-visibility: WARN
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

# Block forbidden external or cross-module import prefixes per subpackage (or `*` for all)
forbidden_imports:
  model: [java.sql, javax.sql, org.springframework]
  "*": [java.util.Date]

# Optional multi-module workspace list (relative to .arch-gate.yml)
# modules:
#   - order-core/src/main/java
#   - order-api/src/main/java
```

### 2. Multi-module workspaces

Pass multiple module directories, point at a Maven/Gradle root containing `*/src/main/java`, or declare `modules:` in `.arch-gate.yml`:

```bash
arch-gate path/to/multi-module-repo --strict
arch-gate mod-a/src/main/java mod-b/src/main/java --format json
```

### 3. Adopt in legacy repos with portable `--baseline`

Fingerprints use portable module-relative paths so `.arch-gate-baseline.json` can be committed to Git and shared across developers and CI:

```bash
# Snapshot current debt once
arch-gate path/to/module --write-baseline .arch-gate-baseline.json

# Gate every PR / phase against the baseline (only new debt fails)
arch-gate path/to/module --baseline .arch-gate-baseline.json --strict
```

### 4. Incremental PR / working-tree gating (`--changed-only`, `--diff-base`)

Still analyzes the **full module** for accurate cross-file cycles and reference counts, then reports only findings touching changed files (or cycles touching a changed subpackage):

```bash
# Uncommitted working tree + staged + untracked files
arch-gate path/to/module --changed-only --strict

# PR diff against main branch
arch-gate path/to/module --diff-base origin/main --format agent --strict
```

### 5. Output formats: AI Agents, SARIF, JSON, & Mermaid DAG

```bash
# Compact output for coding agents (one finding per line + fix hint)
arch-gate examples/order-service --format agent --strict

# SARIF 2.1.0 for GitHub Code Scanning
arch-gate examples/order-service --format sarif > arch-gate.sarif

# Mermaid flowchart highlighting cycles (red) and layer violations (orange)
arch-gate examples/order-service --format mermaid
```

## Built-in Rules

| Rule ID | Default Severity | What it catches |
| --- | --- | --- |
| `package-cycle` | `ERROR` | Subpackage circular dependencies (Tarjan SCC) with cheapest import edges to cut. |
| `layer-boundary` | `ERROR` | Imports or inline FQNs violating allowed targets in `.arch-gate.yml` `layers:`. |
| `forbidden-import` | `ERROR` | External or cross-module imports matching `forbidden_imports:` prefixes. |
| `type-cycle` | `WARN` | Circular class-level dependencies within the same subpackage (Tarjan SCC). |
| `test-only-api` | `ERROR` / `WARN` | Constructors, method overloads, `protected` hooks, or helpers in `src/main` with `main=0, test>0`. |
| `over-exposed-type` | `ERROR` / `WARN` | Nested `public`/`protected` classes with zero external or cross-package production references. |
| `top-level-visibility` | `WARN` | Top-level `public` classes in internal subpackages (outside `public_api_packages`) only used in-package. |
| `module-bloat` | `WARN` | Classes exceeding `max_lines`, `max_fan_out`, or `max_nested_types`. |

Every rule's severity can be tuned to `ERROR`, `WARN`, or `OFF` via `rule_severities:` in `.arch-gate.yml`.

## GitHub Action

Drop `arch-gate` directly into CI (with optional SARIF Code Scanning upload and PR `--diff-base`):

```yaml
- name: Architecture Gate
  uses: ./ # or <owner>/arch-gate@v0.2.0
  with:
    target: path/to/src/main/java/com/example/mymodule
    baseline: .arch-gate-baseline.json
    diff-base: origin/main
    sarif-file: arch-gate.sarif
    strict: "true"
```

## Agent Skill

`skill/SKILL.md` bundles the 4-step anti-rework workflow for AI coding agents (Antigravity, Claude Code, Codex):
1. Freeze a 1-page package DAG & domain contract (`.arch-gate.yml` + `skill/templates/contract-freeze.md`).
2. Run `arch-gate --format agent --strict` at the end of every small phase.
3. Perform a 3-question trim check (`skill/templates/phase-review.md`).
4. Keep a living design doc with clean session handoff state.

## Roadmap

- **v0.1**: Zero-dependency Python CLI, 5 Java cross-file rules, `.arch-gate.yml`, `--baseline`, `human/agent/json/sarif`, Agent Skill.
- **v0.2 (current)**: Zero-build-dependency JDK 17+ `javac` `TreePathScanner` AST backend (`--analyzer auto|ast|regex`), portable relative baselines, `--changed-only`/`--diff-base`, Mermaid DAG export, `forbidden-import` / `type-cycle` / `top-level-visibility`, `rule_severities`, multi-module workspaces, and GitHub Action.
- **v0.3**: Additional language analyzers (`go`, `typescript`, `python`) sharing the same `ModuleIR` and rule engine.

## Development

```bash
python3 -m unittest discover -s tests -v
```
