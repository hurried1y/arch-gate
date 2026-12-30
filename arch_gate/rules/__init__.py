"""Built-in cross-file architecture rules."""

from dataclasses import replace
from typing import Callable, List, Tuple

from arch_gate.config import GateConfig
from arch_gate.ir import Finding, ModuleIR
from arch_gate.rules.api_type_leak import check_api_type_leak
from arch_gate.rules.bloat import check_bloat
from arch_gate.rules.cycles import check_cycles
from arch_gate.rules.facade_bypass import check_facade_bypass
from arch_gate.rules.forbidden_imports import check_forbidden_imports
from arch_gate.rules.layer_purity import check_layer_purity
from arch_gate.rules.layers import check_layers
from arch_gate.rules.resource_owner import check_unclosed_resource_owners
from arch_gate.rules.single_impl import check_single_impl_interfaces
from arch_gate.rules.static_state import check_mutable_static_state
from arch_gate.rules.syntax_error import check_syntax_errors
from arch_gate.rules.test_only import check_test_only
from arch_gate.rules.top_level_visibility import check_top_level_visibility
from arch_gate.rules.type_cycles import check_type_cycles
from arch_gate.rules.visibility import check_visibility

ALL_RULES = (
    "syntax-error",
    "module-cycle",
    "module-boundary",
    "package-cycle",
    "layer-boundary",
    "forbidden-import",
    "facade-bypass",
    "layer-purity",
    "api-type-leak",
    "type-cycle",
    "test-only-api",
    "over-exposed-type",
    "top-level-visibility",
    "unclosed-resource-owner",
    "mutable-static-state",
    "single-impl-interface",
    "module-bloat",
)


def evaluate_all_rules(ir: ModuleIR, cfg: GateConfig) -> List[Finding]:
    evaluators: List[Tuple[str, Callable[[], List[Finding]]]] = [
        ("syntax-error", lambda: check_syntax_errors(ir)),
        ("package-cycle", lambda: check_cycles(ir)),
        ("layer-boundary", lambda: check_layers(ir, cfg)),
        ("forbidden-import", lambda: check_forbidden_imports(ir, cfg)),
        ("facade-bypass", lambda: check_facade_bypass(ir, cfg)),
        ("layer-purity", lambda: check_layer_purity(ir, cfg)),
        ("api-type-leak", lambda: check_api_type_leak(ir, cfg)),
        ("type-cycle", lambda: check_type_cycles(ir)),
        ("test-only-api", lambda: check_test_only(ir)),
        ("over-exposed-type", lambda: check_visibility(ir)),
        ("top-level-visibility", lambda: check_top_level_visibility(ir, cfg)),
        ("unclosed-resource-owner", lambda: check_unclosed_resource_owners(ir)),
        ("mutable-static-state", lambda: check_mutable_static_state(ir)),
        ("single-impl-interface", lambda: check_single_impl_interfaces(ir, cfg)),
        ("module-bloat", lambda: check_bloat(ir, cfg)),
    ]

    findings: List[Finding] = []
    for rule_id, fn in evaluators:
        override = cfg.rule_severities.get(rule_id)
        if rule_id in cfg.ignore_rules or override == "OFF":
            continue
        rule_findings = fn()
        if override in ("ERROR", "WARN"):
            rule_findings = [replace(f, severity=override) for f in rule_findings]
        findings.extend(rule_findings)
    return findings
