# Module Architecture Contract

Define these boundaries in `.arch-gate.yml` before adding classes to a new module:

1. **Package DAG (`layers`)**: Declare allowed outbound dependencies per subpackage (`codec -> [model, enums]`, `model -> []`). Keep the graph strictly acyclic.
2. **Forbidden Dependencies (`forbidden_imports`)**: Block unintended external or cross-module package prefixes per subpackage.
3. **Public API Surface (`public_api_packages`)**: Identify entry-point packages (default `(root)`) so internal subpackage classes remain encapsulated.
4. **Domain Naming**: Lock canonical names for core domain entities, state objects, and checkpoints to prevent duplicate synonyms.
5. **Failure & Filtering Boundaries**: Define explicit unsupported behavior and filter irrelevant inputs before heavy decoding or persistence.
