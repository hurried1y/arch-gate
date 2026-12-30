"""Configuration (.arch-gate.yml / .json) and portable baseline persistence (zero third-party deps)."""

from dataclasses import dataclass, field
import json
import os
import re
from typing import Dict, List, Optional, Set

from arch_gate.ir import Finding

DEFAULT_CONFIG_NAMES = (".arch-gate.yml", ".arch-gate.yaml", ".arch-gate.json")
DEFAULT_BASELINE_NAME = ".arch-gate-baseline.json"
MAP_SECTION_KEYS = {
    "layers",
    "forbidden_imports",
    "rule_severities",
    "facades",
    "layer_purity",
    "module_layers",
}
VALID_SEVERITIES = {"ERROR", "WARN", "OFF"}


@dataclass
class GateConfig:
    base_package: str = ""
    analyzer: str = "auto"  # "auto" | "ast" | "regex"
    max_lines: int = 500
    max_fan_out: int = 8
    max_nested_types: int = 5
    ignore_rules: Set[str] = field(default_factory=set)
    ignore_paths: List[str] = field(default_factory=list)
    public_api_packages: List[str] = field(default_factory=lambda: ["(root)"])
    internal_packages: List[str] = field(default_factory=lambda: ["internal"])
    ignore_workspace_packages: List[str] = field(default_factory=list)
    modules: List[str] = field(default_factory=list)
    layers: Dict[str, List[str]] = field(default_factory=dict)
    forbidden_imports: Dict[str, List[str]] = field(default_factory=dict)
    facades: Dict[str, List[str]] = field(default_factory=dict)
    layer_purity: Dict[str, List[str]] = field(default_factory=dict)
    module_layers: Dict[str, List[str]] = field(default_factory=dict)
    rule_severities: Dict[str, str] = field(default_factory=dict)
    config_dir: str = ""


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    for i, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:i]
    return line


def _parse_scalar(val: str) -> object:
    s = val.strip()
    if s.startswith("[") and s.endswith("]"):
        return _parse_inline_list(s)
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    if s.lower() == "true":
        return True
    if s.lower() == "false":
        return False
    return s.strip('"').strip("'")


def _parse_inline_list(raw: str) -> List[str]:
    inner = raw.strip()
    if inner.startswith("[") and inner.endswith("]"):
        inner = inner[1:-1].strip()
    if not inner:
        return []
    return [item.strip().strip('"').strip("'") for item in inner.split(",") if item.strip()]


def parse_simple_yaml(text: str) -> Dict[str, object]:
    """Parses the flat + 1-level map/list YAML subset used by .arch-gate.yml."""
    data: Dict[str, object] = {}
    current_map_key: Optional[str] = None
    current_list_key: Optional[str] = None
    current_nested_list_key: Optional[str] = None

    for raw_line in text.splitlines():
        line = _strip_yaml_comment(raw_line).rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()

        if indent == 0:
            current_map_key = None
            current_list_key = None
            current_nested_list_key = None
            if ":" not in stripped:
                continue
            key, val = stripped.split(":", 1)
            key = key.strip()
            val = val.strip()
            if not val:
                if key in MAP_SECTION_KEYS:
                    data[key] = {}
                    current_map_key = key
                else:
                    data[key] = []
                    current_list_key = key
            else:
                data[key] = _parse_scalar(val)
        elif current_map_key is not None:
            target_map = data[current_map_key]
            assert isinstance(target_map, dict)
            if stripped.startswith("- ") and current_nested_list_key is not None:
                entry = target_map[current_nested_list_key]
                if isinstance(entry, list):
                    entry.append(stripped[2:].strip().strip('"').strip("'"))
            elif ":" in stripped:
                sub_key, sub_val = stripped.split(":", 1)
                sub_key = sub_key.strip().strip('"').strip("'")
                sub_val = sub_val.strip()
                if current_map_key == "rule_severities":
                    target_map[sub_key] = str(_parse_scalar(sub_val)).upper()
                    current_nested_list_key = None
                elif not sub_val:
                    target_map[sub_key] = []
                    current_nested_list_key = sub_key
                else:
                    target_map[sub_key] = _parse_inline_list(sub_val)
                    current_nested_list_key = None
        elif current_list_key is not None and stripped.startswith("- "):
            target_list = data[current_list_key]
            assert isinstance(target_list, list)
            target_list.append(stripped[2:].strip().strip('"').strip("'"))

    return data


def discover_config_path(target_dir: str, explicit_path: Optional[str] = None) -> Optional[str]:
    if explicit_path:
        return explicit_path
    cur = os.path.abspath(target_dir)
    for _ in range(12):
        for name in DEFAULT_CONFIG_NAMES:
            cand = os.path.join(cur, name)
            if os.path.isfile(cand):
                return cand
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return None


def _parse_str_list_map(raw_val: object) -> Dict[str, List[str]]:
    if not isinstance(raw_val, dict):
        return {}
    return {str(k): [str(v) for v in vals] for k, vals in raw_val.items() if isinstance(vals, list)}


def load_config(config_path: Optional[str]) -> GateConfig:
    if not config_path or not os.path.isfile(config_path):
        return GateConfig()
    with open(config_path, "r", encoding="utf-8") as f:
        text = f.read()
    if config_path.endswith(".json"):
        raw = json.loads(text)
    else:
        raw = parse_simple_yaml(text)

    cfg = GateConfig(config_dir=os.path.dirname(os.path.abspath(config_path)))
    if isinstance(raw.get("base_package"), str):
        cfg.base_package = raw["base_package"]
    if isinstance(raw.get("analyzer"), str) and raw["analyzer"] in ("auto", "ast", "regex"):
        cfg.analyzer = raw["analyzer"]
    if isinstance(raw.get("max_lines"), int):
        cfg.max_lines = raw["max_lines"]
    if isinstance(raw.get("max_fan_out"), int):
        cfg.max_fan_out = raw["max_fan_out"]
    if isinstance(raw.get("max_nested_types"), int):
        cfg.max_nested_types = raw["max_nested_types"]
    if isinstance(raw.get("ignore_rules"), list):
        cfg.ignore_rules = {str(r) for r in raw["ignore_rules"]}
    if isinstance(raw.get("ignore_paths"), list):
        cfg.ignore_paths = [str(p) for p in raw["ignore_paths"]]
    if isinstance(raw.get("public_api_packages"), list):
        cfg.public_api_packages = [str(p) for p in raw["public_api_packages"]]
    if isinstance(raw.get("internal_packages"), list):
        cfg.internal_packages = [str(p) for p in raw["internal_packages"]]
    if isinstance(raw.get("ignore_workspace_packages"), list):
        cfg.ignore_workspace_packages = [str(p) for p in raw["ignore_workspace_packages"]]
    if isinstance(raw.get("modules"), list):
        cfg.modules = [str(m) for m in raw["modules"]]
    cfg.layers = _parse_str_list_map(raw.get("layers"))
    cfg.forbidden_imports = _parse_str_list_map(raw.get("forbidden_imports"))
    cfg.facades = _parse_str_list_map(raw.get("facades"))
    cfg.layer_purity = _parse_str_list_map(raw.get("layer_purity"))
    cfg.module_layers = _parse_str_list_map(raw.get("module_layers"))
    if isinstance(raw.get("rule_severities"), dict):
        for rule_id, sev in raw["rule_severities"].items():
            sev_upper = str(sev).upper()
            if sev_upper in VALID_SEVERITIES:
                cfg.rule_severities[str(rule_id)] = sev_upper
    return cfg


def load_baseline(baseline_path: Optional[str]) -> Set[str]:
    if not baseline_path:
        return set()
    if not os.path.isfile(baseline_path):
        raise FileNotFoundError(f"Baseline file not found: {baseline_path}")
    with open(baseline_path, "r", encoding="utf-8") as f:
        payload = json.load(f)
    if isinstance(payload, dict) and isinstance(payload.get("fingerprints"), list):
        return {str(fp) for fp in payload["fingerprints"]}
    return set()


def write_baseline(baseline_path: str, findings: List[Finding], base_dir: str = "") -> int:
    fingerprints = sorted({f.effective_fingerprint(base_dir) for f in findings})
    payload = {
        "version": 1,
        "count": len(fingerprints),
        "fingerprints": fingerprints,
    }
    parent = os.path.dirname(os.path.abspath(baseline_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(baseline_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
        f.write("\n")
    return len(fingerprints)


def render_sample_config(base_pkg: str, subpackages: Set[str]) -> str:
    lines = [
        "# arch-gate configuration (package DAG & architecture thresholds)",
        f"base_package: {base_pkg}" if base_pkg else "# base_package: com.example.module",
        "analyzer: auto",
        "max_lines: 500",
        "max_fan_out: 8",
        "max_nested_types: 5",
        "ignore_rules: []",
        "public_api_packages: [(root)]",
        "internal_packages: [internal]",
        "",
        "# Optional per-rule severity overrides: ERROR | WARN | OFF",
        "rule_severities:",
        "  type-cycle: WARN",
        "  top-level-visibility: WARN",
        "  unclosed-resource-owner: WARN",
        "  mutable-static-state: WARN",
        "  single-impl-interface: WARN",
        "  module-bloat: WARN",
        "",
        "# Allowed outbound dependencies per subpackage (unlisted subpackages are unchecked).",
        "# Use `(root)` for classes directly inside base_package.",
        "layers:",
    ]
    ordered = sorted(subpackages) if subpackages else ["(root)", "pipeline", "codec", "store", "model", "enums"]
    for pkg in ordered:
        if pkg in ("model", "enums") or pkg.startswith("model."):
            lines.append(f"  {pkg}: []")
        else:
            lines.append(f"  {pkg}: [model, enums]")
    lines.extend(
        [
            "",
            "# Optional forbidden external/cross-module import prefixes per subpackage (use `*` for all).",
            "# forbidden_imports:",
            "#   model: [java.sql, javax.sql]",
            "",
            "# Optional subpackage facade entry types (blocks bypassing entry classes).",
            "# facades:",
            "#   store: [OrderStore]",
            "",
            "# Optional structural purity traits: immutable | stateless | enums-only | no-io",
            "# layer_purity:",
            "#   model: [immutable, no-io]",
            "#   enums: [enums-only]",
        ]
    )
    return "\n".join(lines) + "\n"
