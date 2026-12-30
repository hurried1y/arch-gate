"""Comprehensive unit tests for arch-gate rules, config, baseline, and CLI formats."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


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


class ArchGateTest(unittest.TestCase):

    def test_detects_cycles_test_only_visibility_and_bloat(self):
        with tempfile.TemporaryDirectory() as tmp:
            main_base = os.path.join(tmp, "src", "main", "java", "com", "demo")
            test_base = os.path.join(tmp, "src", "test", "java", "com", "demo")

            write_text(
                os.path.join(main_base, "a", "Alpha.java"),
                """package com.demo.a;

import com.demo.b.Beta;
import java.util.Map;

public class Alpha {
    public Alpha(int x) {
        this(x, 0);
    }

    public Alpha(int x, int y) {
        new Beta();
    }

    public void run(int a) {
        run(a, 1);
    }

    public void run(int a, int b) {
    }

    public static void usedWithGenerics(Map<String, Integer> map, int n) {
    }

    protected static void testHook() {
    }

    public static final class SecretHelper {
    }

    public static final class SamePkgHelper {
    }
}
""",
            )
            write_text(
                os.path.join(main_base, "a", "AlphaPeer.java"),
                """package com.demo.a;

import java.util.Collections;

public class AlphaPeer {
    public void work() {
        Alpha.SamePkgHelper h = new Alpha.SamePkgHelper();
        Alpha.usedWithGenerics(Collections.emptyMap(), 1);
    }
}
""",
            )
            write_text(
                os.path.join(main_base, "b", "Beta.java"),
                """package com.demo.b;

import com.demo.a.Alpha;

public class Beta {
    public void call() {
        new Alpha(1, 2).run(1, 2);
    }
}
""",
            )
            write_text(
                os.path.join(test_base, "AlphaTest.java"),
                """package com.demo;

import com.demo.a.Alpha;
import java.util.Collections;

public class AlphaTest {
    void test() {
        new Alpha(1).run(1);
        Alpha.testHook();
        Alpha.usedWithGenerics(Collections.emptyMap(), 2);
    }
}
""",
            )

            res = run_cli(main_base, "--max-lines", "25", "--strict")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            out = res.stdout
            self.assertIn("Circular dependency across 2 subpackages: a <-> b", out)
            self.assertIn("Test-only constructor `Alpha(1 args)`", out)
            self.assertIn("Test-only overload `Alpha.run(1 args)`", out)
            self.assertIn("Test-only protected method `Alpha.testHook(0 args)`", out)
            # Must NOT flag usedWithGenerics (has Map<String, Integer> generic comma + main caller)
            self.assertNotIn("usedWithGenerics", out)
            self.assertIn("Nested `public class Alpha.SecretHelper` has 0 external production refs", out)
            self.assertIn("Nested `public class Alpha.SamePkgHelper` is only referenced within package", out)
            self.assertIn("Large class `Alpha` has", out)

    def test_layer_boundary_from_yaml_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            main_base = os.path.join(tmp, "src", "main", "java", "com", "app")
            cfg_path = os.path.join(tmp, ".arch-gate.yml")

            write_text(
                cfg_path,
                """base_package: com.app
max_lines: 500
layers:
  codec: [model]
  pipeline: [codec, model]
  model: []
""",
            )
            write_text(
                os.path.join(main_base, "model", "tx", "TxEvent.java"),
                """package com.app.model.tx;

public class TxEvent {
}
""",
            )
            write_text(
                os.path.join(main_base, "pipeline", "Runner.java"),
                """package com.app.pipeline;

import com.app.codec.Decoder;
import com.app.model.tx.TxEvent;

public class Runner {
    public void go() {
        Decoder.decode(new TxEvent());
    }
}
""",
            )
            write_text(
                os.path.join(main_base, "codec", "Decoder.java"),
                """package com.app.codec;

import com.app.model.tx.TxEvent;
import com.app.pipeline.Runner;

public class Decoder {
    public static void decode(TxEvent ev) {
        Runner r = null;
    }
}
""",
            )

            res = run_cli(main_base, "--config", cfg_path, "--format", "agent", "--strict")
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("[ERROR] layer-boundary", res.stdout)
            self.assertIn("Layer `codec` must not depend on `pipeline`", res.stdout)
            # Allowed prefix match: codec -> model.tx must pass
            self.assertNotIn("must not depend on `model.tx`", res.stdout)

    def test_baseline_suppresses_existing_and_catches_new_debt(self):
        with tempfile.TemporaryDirectory() as tmp:
            main_base = os.path.join(tmp, "src", "main", "java", "com", "legacy")
            baseline_path = os.path.join(tmp, ".arch-gate-baseline.json")

            write_text(
                os.path.join(main_base, "a", "A.java"),
                """package com.legacy.a;
import com.legacy.b.B;
public class A { B b; }
""",
            )
            write_text(
                os.path.join(main_base, "b", "B.java"),
                """package com.legacy.b;
import com.legacy.a.A;
public class B { A a; }
""",
            )

            # 1. Write baseline
            res_write = run_cli(main_base, "--write-baseline", baseline_path)
            self.assertEqual(res_write.returncode, 0, res_write.stdout + res_write.stderr)
            self.assertTrue(os.path.isfile(baseline_path))

            # 2. Re-run with baseline -> passes strict!
            res_clean = run_cli(main_base, "--baseline", baseline_path, "--format", "agent", "--strict")
            self.assertEqual(res_clean.returncode, 0, res_clean.stdout + res_clean.stderr)
            self.assertIn("STATUS=PASS", res_clean.stdout)
            self.assertIn("suppressed=1", res_clean.stdout)

            # 3. Introduce new over-exposed nested class -> fails strict!
            write_text(
                os.path.join(main_base, "b", "B.java"),
                """package com.legacy.b;
import com.legacy.a.A;
public class B {
    A a;
    public static final class NewLeak {}
}
""",
            )
            res_new = run_cli(main_base, "--baseline", baseline_path, "--format", "agent", "--strict")
            self.assertEqual(res_new.returncode, 1, res_new.stdout + res_new.stderr)
            self.assertIn("NewLeak", res_new.stdout)
            self.assertNotIn("package-cycle", res_new.stdout)

    def test_json_sarif_and_init_config_formats(self):
        with tempfile.TemporaryDirectory() as tmp:
            main_base = os.path.join(tmp, "src", "main", "java", "com", "clean")
            write_text(
                os.path.join(main_base, "model", "Item.java"),
                """package com.clean.model;
public class Item {}
""",
            )
            write_text(
                os.path.join(main_base, "core", "Service.java"),
                """package com.clean.core;
import com.clean.model.Item;
public class Service { Item item; }
""",
            )

            res_init = run_cli(main_base, "--init-config")
            self.assertEqual(res_init.returncode, 0)
            self.assertIn("base_package: com.clean", res_init.stdout)
            self.assertIn("layers:", res_init.stdout)

            res_json = run_cli(main_base, "--format", "json", "--strict")
            self.assertEqual(res_json.returncode, 0)
            parsed = json.loads(res_json.stdout)
            self.assertEqual(parsed["summary"]["errors"], 0)
            self.assertEqual(parsed["base_package"], "com.clean")

            res_sarif = run_cli(main_base, "--format", "sarif", "--strict")
            self.assertEqual(res_sarif.returncode, 0)
            sarif = json.loads(res_sarif.stdout)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "arch-gate")
            self.assertEqual(sarif["runs"][0]["results"], [])


if __name__ == "__main__":
    unittest.main()
