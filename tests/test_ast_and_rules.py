"""Extended tests for JDK javac AST backend, new rules, git-diff scope, Mermaid, and multi-module."""

import ast
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO_ROOT)

from arch_gate.analyzers.java_ast import is_jdk_ast_available


def run_cli(*args: str, cwd: str = REPO_ROOT) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["PYTHONPATH"] = REPO_ROOT + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    return subprocess.run(
        [sys.executable, "-m", "arch_gate", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
    )


def write_text(path: str, content: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def run_git(cwd: str, *args: str) -> None:
    res = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)
    if res.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {res.stdout}\n{res.stderr}")


class ArchGateV02Test(unittest.TestCase):

    def test_ast_and_regex_parity_plus_java17_edge_cases(self):
        modes = ["regex"] + (["ast"] if is_jdk_ast_available() else [])
        with tempfile.TemporaryDirectory() as tmp:
            main_base = os.path.join(tmp, "src", "main", "java", "com", "edge")
            test_base = os.path.join(tmp, "src", "test", "java", "com", "edge")

            # Uses 2-space indent, text blocks, varargs, multi-annotation @Override, protected super() ctor
            write_text(
                os.path.join(main_base, "base", "BaseNode.java"),
                '''package com.edge.base;

public abstract class BaseNode {
  protected BaseNode(String id, int flags) {
  }

  public void log(String fmt, Object... args) {
    String fake = """
        import com.edge.sub.ChildNode;
        new BaseNode("x", 1);
        """;
  }

  @Override
  @SuppressWarnings("unchecked")
  public String toString() {
    return "BaseNode";
  }
}
''',
            )
            write_text(
                os.path.join(main_base, "sub", "ChildNode.java"),
                """package com.edge.sub;

import com.edge.base.BaseNode;

public class ChildNode extends BaseNode {
  public ChildNode(String id) {
    super(id, 0);
  }

  public void run() {
    log("only-one-arg");
  }
}
""",
            )
            write_text(
                os.path.join(test_base, "ChildNodeTest.java"),
                """package com.edge;

import com.edge.sub.ChildNode;

public class ChildNodeTest {
  void verify() {
    ChildNode c = new ChildNode("a");
    c.log("three", 1, 2);
  }
}
""",
            )

            for mode in modes:
                res = run_cli(main_base, "--analyzer", mode, "--format", "json", "--strict")
                self.assertEqual(res.returncode, 0, f"mode={mode}: {res.stdout}\n{res.stderr}")
                data = json.loads(res.stdout)
                self.assertEqual(data["analyzer"], "javac-ast" if mode == "ast" else "regex")
                # Must not false-positive on super() ctor call, varargs call, or fake import in text block
                rules_hit = [f["rule"] for f in data["findings"]]
                self.assertNotIn("package-cycle", rules_hit, f"mode={mode}: {data}")
                self.assertNotIn("test-only-api", rules_hit, f"mode={mode}: {data}")

    @unittest.skipUnless(is_jdk_ast_available(), "JDK 17+ required for AST-specific test")
    def test_ast_detects_inline_fqn_and_annotated_params(self):
        with tempfile.TemporaryDirectory() as tmp:
            main_base = os.path.join(tmp, "src", "main", "java", "com", "fqn")
            test_base = os.path.join(tmp, "src", "test", "java", "com", "fqn")
            cfg_path = os.path.join(tmp, ".arch-gate.yml")
            write_text(
                cfg_path,
                """base_package: com.fqn
layers:
  codec: [model]
  pipeline: [codec, model]
  model: []
""",
            )
            write_text(
                os.path.join(main_base, "model", "Event.java"),
                """package com.fqn.model;
public record Event(String id) {}
""",
            )
            write_text(
                os.path.join(main_base, "pipeline", "Engine.java"),
                """package com.fqn.pipeline;
import com.fqn.model.Event;
public class Engine {
    public void handle(@SuppressWarnings("unused") Event e, int mode) {}
    public void handle(@SuppressWarnings("unused") Event e) { handle(e, 0); }
    public void start() { handle(new Event("1"), 1); }
}
""",
            )
            # No import statement — uses inline FQN `com.fqn.pipeline.Engine`!
            write_text(
                os.path.join(main_base, "codec", "BadCodec.java"),
                """package com.fqn.codec;
public class BadCodec {
    com.fqn.pipeline.Engine engine;
}
""",
            )
            write_text(
                os.path.join(test_base, "EngineTest.java"),
                """package com.fqn;
import com.fqn.model.Event;
import com.fqn.pipeline.Engine;
public class EngineTest {
    void t() { new Engine().handle(new Event("t")); }
}
""",
            )

            res = run_cli(main_base, "--config", cfg_path, "--analyzer", "ast", "--format", "agent", "--strict")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("layer-boundary", res.stdout)
            self.assertIn("Layer `codec` must not depend on `pipeline`", res.stdout)
            self.assertIn("test-only-api", res.stdout)
            self.assertIn("Engine.handle(1 args)", res.stdout)

    def test_new_rules_forbidden_import_type_cycle_top_level_visibility_and_severities(self):
        with tempfile.TemporaryDirectory() as tmp:
            main_base = os.path.join(tmp, "src", "main", "java", "com", "rules")
            cfg_path = os.path.join(tmp, ".arch-gate.yml")
            write_text(
                cfg_path,
                """base_package: com.rules
public_api_packages: [(root)]
rule_severities:
  type-cycle: ERROR
  top-level-visibility: WARN
forbidden_imports:
  model: [java.sql, org.springframework]
  "*": [java.util.Date]
""",
            )
            write_text(
                os.path.join(main_base, "App.java"),
                """package com.rules;
import com.rules.codec.CodecEntry;
public class App {
    CodecEntry entry;
}
""",
            )
            write_text(
                os.path.join(main_base, "model", "BadModel.java"),
                """package com.rules.model;
import java.sql.Connection;
import java.util.Date;
public class BadModel {
    Connection conn;
    Date created;
}
""",
            )
            # Same-package class cycle (CodecEntry <-> CodecInternal) + public internal class
            write_text(
                os.path.join(main_base, "codec", "CodecEntry.java"),
                """package com.rules.codec;
public class CodecEntry {
    CodecInternal internal;
}
""",
            )
            write_text(
                os.path.join(main_base, "codec", "CodecInternal.java"),
                """package com.rules.codec;
public class CodecInternal {
    CodecEntry backRef;
}
""",
            )

            res = run_cli(main_base, "--config", cfg_path, "--format", "json", "--strict")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            data = json.loads(res.stdout)
            by_rule = {f["rule"]: f for f in data["findings"]}
            self.assertIn("forbidden-import", by_rule)
            self.assertEqual(by_rule["forbidden-import"]["severity"], "ERROR")
            self.assertIn("type-cycle", by_rule)
            # Promoted via rule_severities
            self.assertEqual(by_rule["type-cycle"]["severity"], "ERROR")
            self.assertIn("CodecEntry <-> CodecInternal", by_rule["type-cycle"]["message"])
            self.assertIn("top-level-visibility", by_rule)
            self.assertEqual(by_rule["top-level-visibility"]["severity"], "WARN")
            self.assertIn("CodecInternal", by_rule["top-level-visibility"]["message"])
            # Root class App must NOT be flagged by top-level-visibility
            self.assertFalse(
                any(f["rule"] == "top-level-visibility" and "App" in f["message"] for f in data["findings"])
            )

    def test_baseline_fingerprints_are_portable_across_directories(self):
        with tempfile.TemporaryDirectory() as tmp1, tempfile.TemporaryDirectory() as tmp2:
            mod1 = os.path.join(tmp1, "src", "main", "java", "com", "port")
            cfg1 = os.path.join(tmp1, ".arch-gate.yml")
            baseline = os.path.join(tmp1, ".arch-gate-baseline.json")

            write_text(cfg1, "base_package: com.port\nlayers:\n  a: []\n  b: []\n")
            write_text(os.path.join(mod1, "a", "A.java"), "package com.port.a;\nimport com.port.b.B;\npublic class A { B b; }\n")
            write_text(os.path.join(mod1, "b", "B.java"), "package com.port.b;\npublic class B {}\n")

            res_w = run_cli(mod1, "--config", cfg1, "--write-baseline", baseline)
            self.assertEqual(res_w.returncode, 0, res_w.stdout + res_w.stderr)
            with open(baseline, "r", encoding="utf-8") as f:
                raw_baseline = f.read()
            # Must not embed machine-specific absolute directory path
            self.assertNotIn(tmp1, raw_baseline)

            # Copy entire workspace to a different temp path and gate with the same baseline
            shutil.copytree(os.path.join(tmp1, "src"), os.path.join(tmp2, "src"))
            shutil.copy2(cfg1, os.path.join(tmp2, ".arch-gate.yml"))
            shutil.copy2(baseline, os.path.join(tmp2, ".arch-gate-baseline.json"))

            mod2 = os.path.join(tmp2, "src", "main", "java", "com", "port")
            res_check = run_cli(
                mod2,
                "--config",
                os.path.join(tmp2, ".arch-gate.yml"),
                "--baseline",
                os.path.join(tmp2, ".arch-gate-baseline.json"),
                "--format",
                "agent",
                "--strict",
            )
            self.assertEqual(res_check.returncode, 0, res_check.stdout + res_check.stderr)
            self.assertIn("STATUS=PASS", res_check.stdout)
            self.assertIn("suppressed=1", res_check.stdout)

            # Missing explicit baseline must exit 2
            res_missing = run_cli(mod2, "--baseline", os.path.join(tmp2, "does-not-exist.json"))
            self.assertEqual(res_missing.returncode, 2)

    def test_git_changed_only_and_diff_base(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_git(tmp, "init", "-b", "main")
            run_git(tmp, "config", "user.email", "test@example.com")
            run_git(tmp, "config", "user.name", "Test")

            main_base = os.path.join(tmp, "src", "main", "java", "com", "inc")
            write_text(
                os.path.join(main_base, "legacy", "Old.java"),
                "package com.inc.legacy;\npublic class Old { public static final class DeadLeak {} }\n",
            )
            write_text(
                os.path.join(main_base, "fresh", "Good.java"),
                "package com.inc.fresh;\npublic class Good {}\n",
            )
            run_git(tmp, "add", ".")
            run_git(tmp, "commit", "-m", "initial")

            # Clean change in fresh/Good.java -> legacy/Old.java error should be filtered out
            write_text(
                os.path.join(main_base, "fresh", "Good.java"),
                "package com.inc.fresh;\npublic class Good { int x = 1; }\n",
            )
            res_clean = run_cli(main_base, "--changed-only", "--format", "agent", "--strict")
            self.assertEqual(res_clean.returncode, 0, res_clean.stdout + res_clean.stderr)
            self.assertIn("STATUS=PASS", res_clean.stdout)
            self.assertIn("diff_filtered=1", res_clean.stdout)

            # Introduce new leak in fresh/Good.java -> caught!
            write_text(
                os.path.join(main_base, "fresh", "Good.java"),
                "package com.inc.fresh;\npublic class Good { public static final class NewLeak {} }\n",
            )
            res_dirty = run_cli(main_base, "--changed-only", "--format", "agent", "--strict")
            self.assertEqual(res_dirty.returncode, 1, res_dirty.stdout + res_dirty.stderr)
            self.assertIn("NewLeak", res_dirty.stdout)
            self.assertNotIn("DeadLeak", res_dirty.stdout)

            # Commit and verify --diff-base HEAD~1
            run_git(tmp, "add", ".")
            run_git(tmp, "commit", "-m", "add leak")
            res_base = run_cli(main_base, "--diff-base", "HEAD~1", "--format", "agent", "--strict")
            self.assertEqual(res_base.returncode, 1, res_base.stdout + res_base.stderr)
            self.assertIn("NewLeak", res_base.stdout)
            self.assertNotIn("DeadLeak", res_base.stdout)

    def test_mermaid_dag_output_and_multi_module_workspace(self):
        with tempfile.TemporaryDirectory() as tmp:
            mod_a = os.path.join(tmp, "mod-a", "src", "main", "java", "com", "a")
            mod_b = os.path.join(tmp, "mod-b", "src", "main", "java", "com", "b")

            write_text(os.path.join(mod_a, "x", "X.java"), "package com.a.x;\nimport com.a.y.Y;\npublic class X { Y y; }\n")
            write_text(os.path.join(mod_a, "y", "Y.java"), "package com.a.y;\nimport com.a.x.X;\npublic class Y { X x; }\n")
            write_text(os.path.join(mod_b, "model", "M.java"), "package com.b.model;\npublic class M {}\n")
            write_text(os.path.join(mod_b, "App.java"), "package com.b;\nimport com.b.model.M;\npublic class App { M m; }\n")

            # Mermaid on single cyclic module
            res_mmd = run_cli(mod_a, "--format", "mermaid")
            self.assertEqual(res_mmd.returncode, 0, res_mmd.stdout + res_mmd.stderr)
            self.assertIn("flowchart LR", res_mmd.stdout)
            self.assertIn("cycle", res_mmd.stdout)
            self.assertIn("linkStyle", res_mmd.stdout)

            # Multi-module workspace root auto-discovery
            res_ws = run_cli(tmp, "--format", "json", "--strict")
            self.assertEqual(res_ws.returncode, 1, res_ws.stdout + res_ws.stderr)
            payload = json.loads(res_ws.stdout)
            self.assertEqual(payload["summary"]["modules"], 2)
            self.assertEqual(payload["summary"]["errors"], 1)

            # Multi-module baseline write + verify pass
            ws_baseline = os.path.join(tmp, ".arch-gate-baseline.json")
            res_wb = run_cli(tmp, "--write-baseline", ws_baseline)
            self.assertEqual(res_wb.returncode, 0, res_wb.stdout + res_wb.stderr)
            res_ws_clean = run_cli(tmp, "--baseline", ws_baseline, "--strict")
            self.assertEqual(res_ws_clean.returncode, 0, res_ws_clean.stdout + res_ws_clean.stderr)

    def test_arch_gate_own_python_modules_form_strict_dag(self):
        """Dogfood check: arch_gate's own internal Python package imports must have zero cycles."""
        pkg_root = os.path.join(REPO_ROOT, "arch_gate")
        graph = {}
        for dirpath, _, filenames in os.walk(pkg_root):
            for fn in filenames:
                if not fn.endswith(".py"):
                    continue
                full = os.path.join(dirpath, fn)
                rel = os.path.relpath(full, REPO_ROOT)[:-3].replace(os.sep, ".")
                if rel.endswith(".__init__"):
                    rel = rel[:-9]
                deps = set()
                with open(full, "r", encoding="utf-8") as f:
                    tree = ast.parse(f.read(), filename=full)
                for node in ast.walk(tree):
                    if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("arch_gate"):
                        deps.add(node.module)
                    elif isinstance(node, ast.Import):
                        for alias in node.names:
                            if alias.name.startswith("arch_gate"):
                                deps.add(alias.name)
                deps.discard(rel)
                graph[rel] = deps

        # DFS cycle check
        visiting, visited = set(), set()

        def dfs(node: str, trail: list) -> None:
            visiting.add(node)
            for nxt in sorted(graph.get(node, ())):
                if nxt not in graph:
                    continue
                if nxt in visiting:
                    raise AssertionError(f"Cycle detected in arch_gate itself: {' -> '.join(trail + [nxt])}")
                if nxt not in visited:
                    dfs(nxt, trail + [nxt])
            visiting.remove(node)
            visited.add(node)

        for mod in sorted(graph):
            if mod not in visited:
                dfs(mod, [mod])


if __name__ == "__main__":
    unittest.main()
