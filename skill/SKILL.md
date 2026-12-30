---
name: arch-gate
description: Enforce cross-file module architecture boundaries (package/type DAG cycles, layer & forbidden-import rules, test-only production APIs, nested/top-level visibility, and class bloat) at the end of each development phase.
---

# Arch Gate

Run cross-file architecture checks before committing a phase or opening a PR:

```bash
python3 -m arch_gate <target_java_dir> --format agent --strict
```

Useful flags:
- `--baseline .arch-gate-baseline.json` — adopt in legacy modules so only newly introduced debt fails.
- `--changed-only` / `--diff-base origin/main` — gate only findings touching changed files while still running full cross-file analysis.
- `--analyzer auto|ast|regex` — defaults to JDK 17+ `javac` AST (`TreePathScanner`) with zero build deps, falling back to `regex` automatically.
- `--format mermaid` — export the subpackage dependency DAG (with cycle/layer violation highlights) for docs or PR descriptions.

## Workflow

1. **Before writing code in a new module**: Freeze the package DAG, layer boundaries, and forbidden imports in `.arch-gate.yml` using [contract-freeze.md](templates/contract-freeze.md).
2. **At the end of every small phase (2-3 commits)**:
   - Run `arch-gate` with `--format agent --strict` and clear all `ERROR` findings (`package-cycle`, `layer-boundary`, `forbidden-import`, `test-only-api`, `over-exposed-type`).
   - Run single-file formatting/linting (e.g. `java-format`) alongside it.
   - Complete the 3-question trim pass in [phase-review.md](templates/phase-review.md).
3. **Hard rule on tests**: When changing a production constructor or method signature, update test callers directly. Never leave a compatibility overload or `protected` hook in `src/main` solely for tests.
