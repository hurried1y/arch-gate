# Architecture Review Checklist

Run `arch-gate <target_dir> --format agent --strict`, then verify:

1. **Minimal surface area**: Remove unnecessary constructors, overloads, exception classes, nested types, or redundant defensive branches.
2. **Boundaries & visibility**: Place each class in its declared `.arch-gate.yml` layer with minimal visibility (`private` or package-private where external access is unneeded).
3. **Test decoupling**: Update test callers directly when production signatures change; avoid test-only hooks in `src/main`.
