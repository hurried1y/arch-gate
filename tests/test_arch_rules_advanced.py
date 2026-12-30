"""Tests for facade-bypass, layer-purity, api-type-leak, resource-owner, static-state, single-impl, and workspace rules."""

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


class ArchGateAdvancedRulesTest(unittest.TestCase):

    def _modes(self):
        return ["regex"] + (["ast"] if is_jdk_ast_available() else [])

    def test_facade_bypass_and_layer_purity_and_api_type_leak(self):
        with tempfile.TemporaryDirectory() as tmp:
            main_base = os.path.join(tmp, "src", "main", "java", "com", "shop")
            cfg_path = os.path.join(tmp, ".arch-gate.yml")
            write_text(
                cfg_path,
                """base_package: com.shop
public_api_packages: [(root)]
internal_packages: [internal]
facades:
  store: [OrderStore]
layer_purity:
  model: [immutable, no-io]
  codec: [stateless]
  enums: [enums-only]
""",
            )
            # Clean model record + impure model class
            write_text(
                os.path.join(main_base, "model", "CleanOrder.java"),
                "package com.shop.model;\npublic record CleanOrder(String id) {}\n",
            )
            write_text(
                os.path.join(main_base, "model", "DirtyOrder.java"),
                """package com.shop.model;
import java.io.File;
public class DirtyOrder {
    private String mutableName;
    private final File sourceFile = null;
}
""",
            )
            # Impure codec with instance field (violates stateless) + clean local var inside method
            write_text(
                os.path.join(main_base, "codec", "StatefulCodec.java"),
                """package com.shop.codec;
public class StatefulCodec {
    private static final int MAX = 16;
    private int cursor;
    public int decode(String raw) {
        String[] localParts = raw.split(":");
        return localParts.length + cursor + MAX;
    }
}
""",
            )
            # Clean enum + stray class in enums (violates enums-only)
            write_text(
                os.path.join(main_base, "enums", "Status.java"),
                "package com.shop.enums;\npublic enum Status { OPEN, CLOSED }\n",
            )
            write_text(
                os.path.join(main_base, "enums", "StrayHelper.java"),
                "package com.shop.enums;\npublic class StrayHelper {}\n",
            )
            # Store facade + internal impl
            write_text(
                os.path.join(main_base, "store", "OrderStore.java"),
                "package com.shop.store;\npublic class OrderStore { StoreEngine engine; }\n",
            )
            write_text(
                os.path.join(main_base, "store", "StoreEngine.java"),
                "package com.shop.store;\npublic class StoreEngine {}\n",
            )
            # Internal subpackage type + package-private type
            write_text(
                os.path.join(main_base, "internal", "InternalState.java"),
                "package com.shop.internal;\npublic class InternalState {}\n",
            )
            write_text(
                os.path.join(main_base, "PackageSecret.java"),
                "package com.shop;\nclass PackageSecret {}\n",
            )
            # Pipeline bypassing store facade
            write_text(
                os.path.join(main_base, "pipeline", "BadPipeline.java"),
                """package com.shop.pipeline;
import com.shop.store.OrderStore;
import com.shop.store.StoreEngine;
public class BadPipeline {
    OrderStore ok;
    StoreEngine bypass;
}
""",
            )
            # Public API leaking internal & package-private types
            write_text(
                os.path.join(main_base, "ShopApi.java"),
                """package com.shop;
import com.shop.internal.InternalState;
import com.shop.model.CleanOrder;
import java.util.List;
public class ShopApi {
    public List<InternalState> dumpInternal() { return null; }
    public CleanOrder find(PackageSecret secret) { return null; }
    public CleanOrder cleanApi(String id) { return new CleanOrder(id); }
}
""",
            )

            for mode in self._modes():
                res = run_cli(main_base, "--config", cfg_path, "--analyzer", mode, "--format", "json", "--strict")
                self.assertEqual(res.returncode, 1, f"mode={mode}: {res.stdout}\n{res.stderr}")
                data = json.loads(res.stdout)
                findings = data["findings"]

                facade_msgs = [f["message"] for f in findings if f["rule"] == "facade-bypass"]
                self.assertEqual(len(facade_msgs), 1, f"mode={mode}: {facade_msgs}")
                self.assertIn("StoreEngine", facade_msgs[0])
                self.assertNotIn("OrderStore", facade_msgs[0])

                purity_msgs = [f["message"] for f in findings if f["rule"] == "layer-purity"]
                self.assertTrue(any("immutable" in m and "mutableName" in m for m in purity_msgs), f"mode={mode}: {purity_msgs}")
                self.assertTrue(any("no-io" in m and "java.io.File" in m for m in purity_msgs), f"mode={mode}: {purity_msgs}")
                self.assertTrue(any("stateless" in m and "cursor" in m for m in purity_msgs), f"mode={mode}: {purity_msgs}")
                self.assertFalse(any("localParts" in m for m in purity_msgs), f"mode={mode}: {purity_msgs}")
                self.assertTrue(any("enums-only" in m and "StrayHelper" in m for m in purity_msgs), f"mode={mode}: {purity_msgs}")

                leak_msgs = [f["message"] for f in findings if f["rule"] == "api-type-leak"]
                self.assertTrue(any("InternalState" in m for m in leak_msgs), f"mode={mode}: {leak_msgs}")
                self.assertTrue(any("PackageSecret" in m for m in leak_msgs), f"mode={mode}: {leak_msgs}")
                self.assertFalse(any("cleanApi" in m for m in leak_msgs), f"mode={mode}: {leak_msgs}")

    def test_resource_owner_mutable_static_state_and_single_impl_interface(self):
        with tempfile.TemporaryDirectory() as tmp:
            main_base = os.path.join(tmp, "src", "main", "java", "com", "res")
            test_base = os.path.join(tmp, "src", "test", "java", "com", "res")

            # Custom AutoCloseable resource
            write_text(
                os.path.join(main_base, "io", "NetChannel.java"),
                """package com.res.io;
public class NetChannel implements AutoCloseable {
    @Override
    public void close() {}
}
""",
            )
            # Leaky owner (holds NetChannel, no AutoCloseable, no close()) + mutable static state
            write_text(
                os.path.join(main_base, "io", "LeakyHolder.java"),
                """package com.res.io;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
public class LeakyHolder {
    public static int globalCounter = 0;
    public static final Map<String, String> SHARED_CACHE = new HashMap<>();
    public static final String SAFE_CONST = "v1";
    public static final List<String> SAFE_IMMUTABLE = List.of("a", "b");
    private static int privateState = 0;
    private final NetChannel channel;
    public LeakyHolder(NetChannel channel) { this.channel = channel; }
}
""",
            )
            # Safe owner implementing AutoCloseable
            write_text(
                os.path.join(main_base, "io", "ProperHolder.java"),
                """package com.res.io;
public class ProperHolder implements AutoCloseable {
    private final NetChannel channel;
    public ProperHolder(NetChannel channel) { this.channel = channel; }
    @Override
    public void close() { channel.close(); }
}
""",
            )
            # Single-impl internal interface (should warn)
            write_text(
                os.path.join(main_base, "codec", "SingleCodec.java"),
                "package com.res.codec;\npublic interface SingleCodec { void decode(); }\n",
            )
            write_text(
                os.path.join(main_base, "codec", "SingleCodecImpl.java"),
                "package com.res.codec;\npublic class SingleCodecImpl implements SingleCodec { public void decode() {} }\n",
            )
            # Functional interface (should NOT warn)
            write_text(
                os.path.join(main_base, "codec", "ParserFn.java"),
                "package com.res.codec;\n@FunctionalInterface\npublic interface ParserFn { String parse(String s); }\n",
            )
            write_text(
                os.path.join(main_base, "codec", "ParserFnImpl.java"),
                "package com.res.codec;\npublic class ParserFnImpl implements ParserFn { public String parse(String s) { return s; } }\n",
            )
            # Internal interface with test fake (should NOT warn)
            write_text(
                os.path.join(main_base, "codec", "TestableCodec.java"),
                "package com.res.codec;\npublic interface TestableCodec { void run(); }\n",
            )
            write_text(
                os.path.join(main_base, "codec", "ProdCodec.java"),
                "package com.res.codec;\npublic class ProdCodec implements TestableCodec { public void run() {} }\n",
            )
            write_text(
                os.path.join(test_base, "FakeCodecTest.java"),
                "package com.res;\nimport com.res.codec.TestableCodec;\npublic class FakeCodecTest { static class Fake implements TestableCodec { public void run() {} } }\n",
            )
            # Root public API interface with 1 impl (should NOT warn)
            write_text(
                os.path.join(main_base, "PublicSpi.java"),
                "package com.res;\npublic interface PublicSpi { void call(); }\n",
            )
            write_text(
                os.path.join(main_base, "PublicSpiImpl.java"),
                "package com.res;\npublic class PublicSpiImpl implements PublicSpi { public void call() {} }\n",
            )

            for mode in self._modes():
                res = run_cli(main_base, "--analyzer", mode, "--format", "json")
                self.assertEqual(res.returncode, 0, f"mode={mode}: {res.stdout}\n{res.stderr}")
                findings = json.loads(res.stdout)["findings"]

                res_msgs = [f["message"] for f in findings if f["rule"] == "unclosed-resource-owner"]
                self.assertEqual(len(res_msgs), 1, f"mode={mode}: {res_msgs}")
                self.assertIn("LeakyHolder", res_msgs[0])
                self.assertIn("NetChannel", res_msgs[0])

                static_msgs = [f["message"] for f in findings if f["rule"] == "mutable-static-state"]
                self.assertTrue(any("globalCounter" in m for m in static_msgs), f"mode={mode}: {static_msgs}")
                self.assertTrue(any("SHARED_CACHE" in m for m in static_msgs), f"mode={mode}: {static_msgs}")
                self.assertFalse(any("SAFE_CONST" in m for m in static_msgs), f"mode={mode}: {static_msgs}")
                self.assertFalse(any("SAFE_IMMUTABLE" in m for m in static_msgs), f"mode={mode}: {static_msgs}")
                self.assertFalse(any("privateState" in m for m in static_msgs), f"mode={mode}: {static_msgs}")

                iface_msgs = [f["message"] for f in findings if f["rule"] == "single-impl-interface"]
                self.assertEqual(len(iface_msgs), 1, f"mode={mode}: {iface_msgs}")
                self.assertIn("SingleCodec", iface_msgs[0])

    def test_workspace_module_cycle_and_module_boundary(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_text(
                os.path.join(tmp, ".arch-gate.yml"),
                """module_layers:
  mod-api: [mod-model]
  mod-core: [mod-api, mod-model]
  mod-model: []
""",
            )
            api_base = os.path.join(tmp, "mod-api", "src", "main", "java", "com", "ws", "api")
            core_base = os.path.join(tmp, "mod-core", "src", "main", "java", "com", "ws", "core")
            model_base = os.path.join(tmp, "mod-model", "src", "main", "java", "com", "ws", "model")

            write_text(
                os.path.join(model_base, "OrderDto.java"),
                "package com.ws.model;\npublic record OrderDto(String id) {}\n",
            )
            # mod-api imports mod-core (creates mod-api <-> mod-core cycle AND violates module_layers!)
            write_text(
                os.path.join(api_base, "ApiService.java"),
                """package com.ws.api;
import com.ws.core.CoreEngine;
import com.ws.model.OrderDto;
public class ApiService {
    CoreEngine engine;
    OrderDto dto;
}
""",
            )
            write_text(
                os.path.join(core_base, "CoreEngine.java"),
                """package com.ws.core;
import com.ws.api.ApiService;
import com.ws.model.OrderDto;
public class CoreEngine {
    ApiService api;
    OrderDto dto;
}
""",
            )

            res_json = run_cli(tmp, "--format", "json", "--strict")
            self.assertEqual(res_json.returncode, 1, res_json.stdout + res_json.stderr)
            payload = json.loads(res_json.stdout)
            ws_findings = payload["workspace"]["findings"]
            ws_rules = {f["rule"] for f in ws_findings}
            self.assertIn("module-cycle", ws_rules)
            self.assertIn("module-boundary", ws_rules)
            self.assertTrue(any("mod-api <-> mod-core" in f["message"] for f in ws_findings))
            self.assertTrue(
                any("Module `mod-api` must not depend on module `mod-core`" in f["message"] for f in ws_findings)
            )

            # Mermaid output should include workspace module DAG with cycle highlighting
            res_mmd = run_cli(tmp, "--format", "mermaid")
            self.assertEqual(res_mmd.returncode, 0, res_mmd.stdout + res_mmd.stderr)
            self.assertIn("%% workspace module DAG", res_mmd.stdout)
            self.assertIn("cycle", res_mmd.stdout)

            # Baseline suppresses workspace findings too
            bl_path = os.path.join(tmp, ".arch-gate-baseline.json")
            res_wb = run_cli(tmp, "--write-baseline", bl_path)
            self.assertEqual(res_wb.returncode, 0, res_wb.stdout + res_wb.stderr)
            res_clean = run_cli(tmp, "--baseline", bl_path, "--strict")
            self.assertEqual(res_clean.returncode, 0, res_clean.stdout + res_clean.stderr)


if __name__ == "__main__":
    unittest.main()
