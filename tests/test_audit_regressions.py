"""Regression tests for real-world multi-module, FQN, overload, git-diff, and syntax-error edge cases."""

import json
import os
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


class ArchGateAuditRegressionsTest(unittest.TestCase):

    def _modes(self):
        return ["regex"] + (["ast"] if is_jdk_ast_available() else [])

    def test_third_party_import_not_misattributed_to_workspace_module(self):
        """Reproduces org.apache.commons.lang3.ArrayUtils misattributed to a module whose base_pkg was org.apache."""
        with tempfile.TemporaryDirectory() as tmp:
            common = os.path.join(tmp, "mod-common", "src", "main", "java")
            runtime = os.path.join(tmp, "mod-runtime", "src", "main", "java")

            write_text(
                os.path.join(common, "org", "apache", "demo", "common", "GenericArrayData.java"),
                """package org.apache.demo.common;
import org.apache.commons.lang3.ArrayUtils;
public class GenericArrayData {
    Object x = ArrayUtils.class;
}
""",
            )
            # Runtime has files under org.apache.demo.runtime AND org.apache.calcite -> common prefix is org.apache!
            write_text(
                os.path.join(runtime, "org", "apache", "demo", "runtime", "Engine.java"),
                """package org.apache.demo.runtime;
import org.apache.demo.common.GenericArrayData;
public class Engine {
    GenericArrayData data;
}
""",
            )
            write_text(
                os.path.join(runtime, "org", "apache", "calcite", "CalciteBridge.java"),
                """package org.apache.calcite;
public class CalciteBridge {}
""",
            )

            for mode in self._modes():
                res = run_cli(tmp, "--analyzer", mode, "--format", "json", "--strict")
                self.assertEqual(res.returncode, 0, f"mode={mode}: {res.stdout}\n{res.stderr}")
                payload = json.loads(res.stdout)
                ws_rules = [f["rule"] for f in payload["workspace"]["findings"]]
                self.assertNotIn("module-cycle", ws_rules, f"mode={mode}: {payload['workspace']}")

    def test_cross_module_production_call_prevents_test_only_api_false_positive(self):
        """Reproduces DataTypes.BYTES() in mod-common called by mod-runtime production code."""
        with tempfile.TemporaryDirectory() as tmp:
            common_main = os.path.join(tmp, "mod-common", "src", "main", "java", "com", "demo", "common")
            common_test = os.path.join(tmp, "mod-common", "src", "test", "java", "com", "demo", "common")
            runtime_main = os.path.join(tmp, "mod-runtime", "src", "main", "java", "com", "demo", "runtime")

            write_text(
                os.path.join(common_main, "DataTypes.java"),
                """package com.demo.common;
public class DataTypes {
    public static String BYTES() { return "bytes"; }
    public static String ONLY_TEST() { return "test"; }
}
""",
            )
            write_text(
                os.path.join(common_test, "DataTypesTest.java"),
                """package com.demo.common;
public class DataTypesTest {
    void t() {
        DataTypes.BYTES();
        DataTypes.ONLY_TEST();
    }
}
""",
            )
            write_text(
                os.path.join(runtime_main, "FunctionDef.java"),
                """package com.demo.runtime;
import com.demo.common.DataTypes;
public class FunctionDef {
    String[] types = new String[] { DataTypes.BYTES() };
}
""",
            )

            for mode in self._modes():
                res = run_cli(tmp, "--analyzer", mode, "--format", "json")
                payload = json.loads(res.stdout)
                all_msgs = [f["message"] for m in payload["modules"] for f in m["findings"] if f["rule"] == "test-only-api"]
                self.assertFalse(any("BYTES" in msg for msg in all_msgs), f"mode={mode}: {all_msgs}")
                self.assertTrue(any("ONLY_TEST" in msg for msg in all_msgs), f"mode={mode}: {all_msgs}")

    @unittest.skipUnless(is_jdk_ast_available(), "JDK 17+ required for AST overload & receiver disambiguation")
    def test_same_arity_overloads_and_cross_class_same_method_name(self):
        """Reproduces BinaryArrayData.fromPrimitiveArray(boolean[]|int[]|long[]) and OrderService.save vs UserService.save."""
        with tempfile.TemporaryDirectory() as tmp:
            main_base = os.path.join(tmp, "src", "main", "java", "com", "ov")
            test_base = os.path.join(tmp, "src", "test", "java", "com", "ov")

            write_text(
                os.path.join(main_base, "BinaryArrayData.java"),
                """package com.ov;
public class BinaryArrayData {
    public static void fromPrimitiveArray(boolean[] arr) {}
    public static void fromPrimitiveArray(int[] arr) {}
    public static void fromPrimitiveArray(long[] arr) {}
}
""",
            )
            write_text(
                os.path.join(main_base, "OrderService.java"),
                """package com.ov;
public class OrderService {
    public void save(String order) {}
}
""",
            )
            write_text(
                os.path.join(main_base, "UserService.java"),
                """package com.ov;
public class UserService {
    public void save(String user) {}
}
""",
            )
            write_text(
                os.path.join(main_base, "App.java"),
                """package com.ov;
public class App {
    private final OrderService orderService = new OrderService();
    public void run() {
        orderService.save("o1");
    }
}
""",
            )
            write_text(
                os.path.join(test_base, "OvTest.java"),
                """package com.ov;
public class OvTest {
    void t() {
        int[] nums = new int[] { 1, 2 };
        BinaryArrayData.fromPrimitiveArray(nums);
        UserService userService = new UserService();
        userService.save("u1");
    }
}
""",
            )

            res = run_cli(main_base, "--analyzer", "ast", "--format", "json")
            findings = json.loads(res.stdout)["findings"]
            test_only = [f for f in findings if f["rule"] == "test-only-api"]
            # Must ONLY blame fromPrimitiveArray(int[]) (line 4), NOT boolean[] (line 3) or long[] (line 5)
            fpa_lines = [f["line"] for f in test_only if "fromPrimitiveArray" in f["message"]]
            self.assertEqual(fpa_lines, [4], test_only)
            # Must blame UserService.save, NOT OrderService.save
            save_owners = [f["message"] for f in test_only if ".save(" in f["message"]]
            self.assertEqual(len(save_owners), 1, save_owners)
            self.assertIn("UserService.save", save_owners[0])

    def test_inline_external_fqn_caught_by_forbidden_import_and_layer_purity(self):
        with tempfile.TemporaryDirectory() as tmp:
            main_base = os.path.join(tmp, "src", "main", "java", "com", "fqnext")
            cfg_path = os.path.join(tmp, ".arch-gate.yml")
            write_text(
                cfg_path,
                """base_package: com.fqnext
layer_purity:
  model: [no-io]
forbidden_imports:
  model: [java.io]
""",
            )
            write_text(
                os.path.join(main_base, "model", "A.java"),
                """package com.fqnext.model;
public class A {
    java.io.File f;
}
""",
            )
            for mode in self._modes():
                res = run_cli(main_base, "--config", cfg_path, "--analyzer", mode, "--format", "json", "--strict")
                self.assertEqual(res.returncode, 1, f"mode={mode}: {res.stdout}\n{res.stderr}")
                rules = {f["rule"] for f in json.loads(res.stdout)["findings"]}
                self.assertIn("forbidden-import", rules, f"mode={mode}")
                self.assertIn("layer-purity", rules, f"mode={mode}")

    def test_facade_bypass_not_masked_by_legal_import_from_same_subpackage(self):
        with tempfile.TemporaryDirectory() as tmp:
            main_base = os.path.join(tmp, "src", "main", "java", "com", "acme")
            cfg_path = os.path.join(tmp, ".arch-gate.yml")
            write_text(
                cfg_path,
                """base_package: com.acme
facades:
  store: [Entry]
""",
            )
            write_text(os.path.join(main_base, "store", "Entry.java"), "package com.acme.store;\npublic class Entry {}\n")
            write_text(os.path.join(main_base, "store", "Secret.java"), "package com.acme.store;\npublic class Secret {}\n")
            write_text(
                os.path.join(main_base, "api", "A.java"),
                """package com.acme.api;
import com.acme.store.Entry;
public class A {
    Entry entry;
    com.acme.store.Secret secret;
}
""",
            )
            for mode in self._modes():
                res = run_cli(main_base, "--config", cfg_path, "--analyzer", mode, "--format", "json", "--strict")
                self.assertEqual(res.returncode, 1, f"mode={mode}: {res.stdout}\n{res.stderr}")
                fb = [f["message"] for f in json.loads(res.stdout)["findings"] if f["rule"] == "facade-bypass"]
                self.assertEqual(len(fb), 1, f"mode={mode}: {fb}")
                self.assertIn("Secret", fb[0])

    def test_api_type_leak_catches_same_file_package_private_type(self):
        with tempfile.TemporaryDirectory() as tmp:
            main_base = os.path.join(tmp, "src", "main", "java", "com", "acme")
            write_text(
                os.path.join(main_base, "api", "A.java"),
                """package com.acme.api;
public class A {
    public Hidden get() { return null; }
}
class Hidden {}
""",
            )
            for mode in self._modes():
                res = run_cli(main_base, "--analyzer", mode, "--format", "json", "--strict")
                self.assertEqual(res.returncode, 1, f"mode={mode}: {res.stdout}\n{res.stderr}")
                leaks = [f["message"] for f in json.loads(res.stdout)["findings"] if f["rule"] == "api-type-leak"]
                self.assertEqual(len(leaks), 1, f"mode={mode}: {leaks}")
                self.assertIn("Hidden", leaks[0])

    def test_changed_only_catches_newly_introduced_module_cycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_git(tmp, "init", "-b", "main")
            run_git(tmp, "config", "user.email", "test@example.com")
            run_git(tmp, "config", "user.name", "Test")

            mod_a = os.path.join(tmp, "mod-a", "src", "main", "java", "com", "ws", "a")
            mod_b = os.path.join(tmp, "mod-b", "src", "main", "java", "com", "ws", "b")
            write_text(
                os.path.join(mod_a, "A.java"),
                "package com.ws.a;\nimport com.ws.b.B;\npublic class A { B b; }\n",
            )
            write_text(
                os.path.join(mod_b, "B.java"),
                "package com.ws.b;\npublic class B {}\n",
            )
            run_git(tmp, "add", ".")
            run_git(tmp, "commit", "-m", "init")

            # Only modify mod-b to create cycle mod-a <-> mod-b
            write_text(
                os.path.join(mod_b, "B.java"),
                "package com.ws.b;\nimport com.ws.a.A;\npublic class B { A a; }\n",
            )
            res = run_cli(tmp, "--changed-only", "--format", "json", "--strict")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            ws_rules = [f["rule"] for f in json.loads(res.stdout)["workspace"]["findings"]]
            self.assertIn("module-cycle", ws_rules)

    @unittest.skipUnless(is_jdk_ast_available(), "JDK 17+ required for javac syntax-error check")
    def test_syntax_error_fails_strict_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            main_base = os.path.join(tmp, "src", "main", "java", "com", "bad")
            write_text(os.path.join(main_base, "Broken.java"), "package com.bad;\npublic class Broken { int n = ; }\n")
            res = run_cli(main_base, "--analyzer", "ast", "--format", "agent", "--strict")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("[ERROR] syntax-error", res.stdout)

    def test_recursive_nested_submodule_discovery_and_purity_and_empty_close(self):
        with tempfile.TemporaryDirectory() as tmp:
            nested = os.path.join(tmp, "connect", "sources", "mysql-cdc", "src", "main", "java", "com", "m")
            cfg_path = os.path.join(tmp, ".arch-gate.yml")
            write_text(
                cfg_path,
                """layer_purity:
  model: [immutable]
""",
            )
            write_text(
                os.path.join(nested, "model", "MutableUser.java"),
                """package com.m.model;
import java.util.ArrayList;
import java.util.List;
public final class MutableUser {
    private final List<String> names = new ArrayList<>();
}
""",
            )
            write_text(
                os.path.join(nested, "io", "EmptyCloser.java"),
                """package com.m.io;
import java.io.InputStream;
public class EmptyCloser implements AutoCloseable {
    private InputStream input;
    @Override
    public void close() {}
}
""",
            )

            for mode in self._modes():
                res = run_cli(tmp, "--config", cfg_path, "--analyzer", mode, "--format", "json", "--strict")
                self.assertEqual(res.returncode, 1, f"mode={mode}: {res.stdout}\n{res.stderr}")
                data = json.loads(res.stdout)
                findings = data["findings"]
                self.assertTrue(
                    any(f["rule"] == "layer-purity" and "ArrayList" in f["message"] for f in findings),
                    f"mode={mode}: {findings}",
                )
                self.assertTrue(
                    any(f["rule"] == "unclosed-resource-owner" and "empty `close()`" in f["message"] for f in findings),
                    f"mode={mode}: {findings}",
                )


    def test_split_patched_upstream_package_does_not_create_false_module_cycle(self):
        """Two connectors overriding different classes in the same upstream package must not form a module cycle."""
        with tempfile.TemporaryDirectory() as tmp:
            mod_a = os.path.join(tmp, "conn-mysql", "src", "main", "java")
            mod_b = os.path.join(tmp, "conn-ob", "src", "main", "java")

            write_text(
                os.path.join(mod_a, "com", "demo", "mysql", "MySqlTask.java"),
                """package com.demo.mysql;
import io.upstream.mysql.UpstreamSource;
public class MySqlTask { UpstreamSource src; }
""",
            )
            write_text(
                os.path.join(mod_a, "io", "upstream", "mysql", "PatchedReader.java"),
                "package io.upstream.mysql;\npublic class PatchedReader {}\n",
            )
            write_text(
                os.path.join(mod_b, "com", "demo", "ob", "ObTask.java"),
                """package com.demo.ob;
import com.demo.mysql.MySqlTask;
public class ObTask { MySqlTask task; }
""",
            )
            write_text(
                os.path.join(mod_b, "io", "upstream", "mysql", "UpstreamSource.java"),
                "package io.upstream.mysql;\npublic class UpstreamSource {}\n",
            )

            res = run_cli(tmp, "--format", "json", "--strict")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            ws_rules = [f["rule"] for f in json.loads(res.stdout)["workspace"]["findings"]]
            self.assertNotIn("module-cycle", ws_rules)


if __name__ == "__main__":
    unittest.main()
