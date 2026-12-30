# Changelog

All notable changes to `arch-gate` are documented in this file.

## [0.2.0] - 2026-12-30

- Zero-dependency Python CLI with JDK 17+ `javac` `TreePathScanner` AST backend (`--analyzer auto|ast|regex`), per-file SHA-256 AST caching (`--no-cache`), single-JVM workspace analysis, and single-pass `regex` fallback.
- Exact workspace FQN and declared-package indexing for cross-module dependency resolution, recursive `**/src/main/java` submodule discovery, and cross-module production call/reference merging.
- Scoped receiver and argument type inference in the AST extractor for overload and cross-class method disambiguation, plus inline external FQN tracking and `close()` body inspection.
- Seventeen cross-file and cross-module Java architecture rules: `syntax-error`, `module-cycle`, `module-boundary`, `package-cycle`, `layer-boundary`, `forbidden-import`, `facade-bypass`, `layer-purity`, `api-type-leak`, `type-cycle`, `test-only-api`, `over-exposed-type`, `top-level-visibility`, `unclosed-resource-owner`, `mutable-static-state`, `single-impl-interface`, and `module-bloat`.
- Declarative `.arch-gate.yml` / `.json` configuration with `layers`, `module_layers`, `forbidden_imports`, `facades`, `layer_purity`, `rule_severities`, `public_api_packages`, `internal_packages`, and multi-module `modules`.
- Portable relative-path `--baseline` snapshots and git-diff incremental gating (`--changed-only`, `--diff-base`).
- Output formatters for `human`, `agent`, `json`, `sarif`, and `mermaid`.
- Composite CI action (`action.yml`), example module (`examples/order-service/`), and bundled agent skill (`skill/`).
