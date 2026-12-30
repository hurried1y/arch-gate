# Changelog

All notable changes to `arch-gate` are documented in this file.

## [0.2.0] - 2026-12-30

### Added
- **JDK 17+ `javac` AST analyzer backend** (`--analyzer auto|ast|regex`): zero-build-dependency `JavacTask.parse()` + `TreePathScanner` extractor compiled once and cached in temp dir, with automatic fallback to pure-Python `regex` when JDK 17+ is unavailable. Handles Java 17+ `record`s, text blocks, varargs, multi-annotation `@Override`, annotated parameters, `super(...)` constructor chaining, and inline fully-qualified type references.
- **3 new cross-file architecture rules** (8 rules total):
  - `forbidden-import`: block forbidden external or cross-module import prefixes per subpackage (or `*`).
  - `type-cycle`: detect same-package circular class dependencies via Tarjan SCC.
  - `top-level-visibility`: suggest making `public` internal subpackage classes package-private when only referenced in-package (respecting `public_api_packages`).
- **Per-rule severity overrides** (`rule_severities: { <rule>: ERROR | WARN | OFF }`) in `.arch-gate.yml`.
- **Incremental git-diff gating** (`--changed-only` and `--diff-base <ref>`): runs full-module analysis for accurate cross-file semantics while reporting only findings touching modified files or affected cycle subpackages.
- **Mermaid DAG output** (`--format mermaid`) with cycle nodes/edges highlighted in red and layer violations highlighted in orange.
- **Multi-module workspace support**: pass multiple target directories, point at a Maven/Gradle root (`*/src/main/java`), or configure `modules:` in `.arch-gate.yml`.
- **Reusable GitHub Action** (`action.yml`) and runnable demo project (`examples/order-service/`).

### Fixed
- **Portable baseline fingerprints**: normalized relative paths in `layer-boundary` and fallback `Finding.effective_fingerprint()`, eliminating machine-specific absolute paths in `.arch-gate-baseline.json`.
- **Explicit missing `--baseline` validation**: passing a nonexistent `--baseline` path now exits with code 2 instead of silently treating the baseline as empty.
- **Regex analyzer hardening**: fixed string/text-block stripping so single-string-argument calls count arity accurately, widened indentation matching (2–8 spaces/tabs), and improved multi-annotation `@Override` detection.

## [0.1.0] - 2026-12-30

- Initial release with zero-dependency Python CLI, 5 Java cross-file rules (`package-cycle`, `layer-boundary`, `test-only-api`, `over-exposed-type`, `module-bloat`), `.arch-gate.yml`, `--baseline`, `human/agent/json/sarif` output formats, and bundled Agent Skill.
