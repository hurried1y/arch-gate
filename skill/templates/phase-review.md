# Per-Phase 3-Question Review

Run `arch-gate <target_dir> --format agent --strict` first, then check:

1. **Trim**: Which newly added constructors, overloads, exception classes, nested classes, defensive branches, or progress logs can be deleted or inlined?
2. **Boundaries & Naming**: Does every new file sit in the layer declared by `.arch-gate.yml`, with minimal visibility and canonical naming?
3. **Consistency & Test Decoupling**: Do configs, metrics, and positions match sibling modules, and were tests updated directly instead of adding test-only hooks in `src/main`?
