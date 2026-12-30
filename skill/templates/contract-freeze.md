# 1-Page Module Contract Freeze

Freeze these 5 items before creating the first class in a new module:

1. **Package DAG (`.arch-gate.yml`)**: Declare allowed outbound dependencies per subpackage (`codec -> [model, enums]`, `model -> []`, etc.). Zero cycles allowed.
2. **Domain Glossary (10-15 terms)**: Lock canonical names for watermarks, checkpoints, keys, and core entities; forbid synonyms.
3. **Host Platform Reuse**: List existing base utilities, serialization, config, metrics, and UI/console conventions to reuse rather than reinvent.
4. **Fail-Fast & Non-Goals**: Define delivery guarantees, explicit unsupported behavior, and forbid speculative version fields or redundant defensive checks.
5. **Hot-Path Pruning Point**: Specify the exact class/method where unsubscribed objects are skipped before heavy decoding or persistence.
