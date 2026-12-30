---
name: arch-gate
description: Enforce cross-file and cross-module Java architecture boundaries including module/package/class DAG cycles, layer/facade/purity/forbidden-import rules, API type leaks, test-only production APIs, visibility, resource ownership, mutable static state, and class bloat.
---

# Arch Gate

Run cross-file architecture checks before committing changes or opening a pull request:

```bash
python3 -m arch_gate <target_java_dir> --format agent --strict
```

Common options:
- `--baseline .arch-gate-baseline.json` — suppress pre-existing findings and block only newly introduced violations.
- `--changed-only` / `--diff-base origin/main` — scope reported findings to modified files while still running full cross-file analysis.
- `--analyzer auto|ast|regex` — use JDK 17+ `javac` AST parsing with zero build dependencies, falling back to `regex` automatically.
- `--format mermaid` — export the subpackage or workspace module dependency DAG with cycle and boundary-violation highlights.

## Usage Guidelines

1. **Define module boundaries**: Declare allowed dependencies (`layers`, `module_layers`), `facades`, `layer_purity`, and `forbidden_imports` in `.arch-gate.yml` (see [contract-freeze.md](templates/contract-freeze.md)).
2. **Gate before commit**: Run `arch-gate` with `--format agent --strict`, resolve all `ERROR` findings, and review [architecture-review.md](templates/architecture-review.md).
3. **Keep production APIs decoupled from tests**: When changing a production constructor or method signature, update test callers directly instead of keeping compatibility overloads or `protected` hooks in `src/main`.
