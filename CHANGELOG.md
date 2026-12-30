# Changelog

All notable changes to `arch-gate` are documented in this file.

## [0.2.0] - 2026-12-30

- Zero-dependency Python CLI with JDK 17+ `javac` `TreePathScanner` AST backend (`--analyzer auto|ast|regex`) and pure-Python regex fallback.
- Eight cross-file Java architecture rules: `package-cycle`, `layer-boundary`, `forbidden-import`, `type-cycle`, `test-only-api`, `over-exposed-type`, `top-level-visibility`, and `module-bloat`.
- Declarative `.arch-gate.yml` / `.json` configuration with `layers`, `forbidden_imports`, `rule_severities`, `public_api_packages`, and multi-module `modules`.
- Portable relative-path `--baseline` snapshots and git-diff incremental gating (`--changed-only`, `--diff-base`).
- Output formatters for `human`, `agent`, `json`, `sarif`, and `mermaid`.
- Composite CI action (`action.yml`), example module (`examples/order-service/`), and bundled agent skill (`skill/`).
