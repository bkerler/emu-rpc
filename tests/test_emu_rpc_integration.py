"""Integration tests for emu-rpc using the real emulator and a sample binary."""

from __future__ import annotations

import json
import socket
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path
import unittest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

try:
    import unicorn

    HAS_UNICORN = True
except ImportError:
    HAS_UNICORN = False

from emu_rpc.server import main as server_main
from emu_rpc.server.context import EmuContext
from emu_rpc.session import Session
from emu_rpc.transport import Endpoint, connect

BINARY_PATH = PROJECT_ROOT / "examples" / "preloader" / "preloader_cci_k57pv1.bin"


def _free_tcp_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _send_request(endpoint: Endpoint, cmd: str, args: dict | None = None) -> dict:
    request = {"id": str(uuid.uuid4()), "cmd": cmd, "args": args or {}}
    s = connect(endpoint, 30)
    s.sendall((json.dumps(request) + "\n").encode())
    buf = b""
    while b"\n" not in buf:
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    s.close()
    return json.loads(buf.decode().strip())


@unittest.skipUnless(HAS_UNICORN, "unicorn not installed")
class TestEmuRpcIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Clear polluted class-level state from the framework before starting
        import Library.architecture as arch_mod

        arch_mod.architecture.regs = []
        arch_mod.architecture.data = []
        arch_mod.architecture.altFunc = {}
        arch_mod.architecture.skip_pc = set()
        arch_mod.architecture.jump_addr = {}
        arch_mod.architecture.logBuffer = []
        arch_mod.architecture.traceOptions = 0
        cls.endpoint = Endpoint(kind="tcp", port=_free_tcp_port())
        cls.sock_path = Path(tempfile.gettempdir()) / "emu-rpc-integration-test.sock"
        server_main._HANDLERS.clear()
        from emu_rpc.server.tools import register_all_tools

        register_all_tools()
        session = Session(
            mode="headless",
            project_binary=BINARY_PATH,
            socket_path=cls.sock_path,
            transport=cls.endpoint.kind,
            host=cls.endpoint.host,
            port=cls.endpoint.port,
        )
        cls.ctx = EmuContext(session)
        cls.server_thread = threading.Thread(
            target=server_main.run_server, args=(session, cls.ctx), daemon=True
        )
        cls.server_thread.start()
        deadline = time.time() + 5
        while time.time() < deadline:
            try:
                if _send_request(cls.endpoint, "ping")["ok"]:
                    break
            except Exception:
                pass
            time.sleep(0.05)
        else:
            raise AssertionError("Server endpoint did not become reachable")

    @classmethod
    def tearDownClass(cls):
        try:
            _send_request(cls.endpoint, "stop")
        except Exception:
            pass
        cls.server_thread.join(timeout=5)
        # Clean up any residual class-level mutable state
        import Library.architecture as arch_mod

        arch_mod.architecture.regs = []
        arch_mod.architecture.data = []
        arch_mod.architecture.altFunc = {}
        arch_mod.architecture.skip_pc = set()
        arch_mod.architecture.jump_addr = {}

    def test_01_create(self):
        resp = _send_request(self.endpoint, "create", {"arch": "arm", "mode": "arm"})
        self.assertTrue(resp.get("ok"), resp)
        self.assertEqual(resp["result"]["arch"], "arm")

    def test_02_load_binary(self):
        self.assertTrue(BINARY_PATH.exists(), f"Binary not found: {BINARY_PATH}")
        resp = _send_request(
            self.endpoint,
            "setMemoryFileData",
            {
                "filename": str(BINARY_PATH),
                "base": 0,
                "offset": 0,
                "size": 0x10000,
            },
        )
        self.assertTrue(resp.get("ok"), resp)
        self.assertEqual(resp["result"]["base"], 0)

    def test_03_map_memory(self):
        # mem_map before setup is queued and applied after setup
        resp = _send_request(
            self.endpoint, "mem_map", {"address": 0x200000, "size": 0x1000}
        )
        self.assertTrue(resp.get("ok"), resp)

    def test_04_set_data(self):
        resp = _send_request(
            self.endpoint,
            "setData",
            {
                "address": 0x145F0,
                "data": "aecb76395861d4ad24d754bb4fd53c68",
                "init": False,
            },
        )
        self.assertTrue(resp.get("ok"), resp)
        resp = _send_request(
            self.endpoint,
            "setData",
            {
                "address": 0x14620,
                "data": "06000000",
                "init": False,
            },
        )
        self.assertTrue(resp.get("ok"), resp)
        resp = _send_request(
            self.endpoint,
            "setData",
            {
                "address": 0x14624,
                "data": "20000000",
                "init": False,
            },
        )
        self.assertTrue(resp.get("ok"), resp)
        resp = _send_request(
            self.endpoint,
            "setData",
            {
                "address": 0x10C0C0,
                "data": "mtkInc".encode().hex(),
                "init": False,
            },
        )
        self.assertTrue(resp.get("ok"), resp)
        # Ensure scratch page at 0x100000 is mapped for later mem_write test
        resp = _send_request(
            self.endpoint,
            "setData",
            {
                "address": 0x100000,
                "data": "00000000",
                "init": False,
            },
        )
        self.assertTrue(resp.get("ok"), resp)

    def test_05_setup(self):
        resp = _send_request(
            self.endpoint,
            "setup",
            {"stopAddr": 0xFFFFFFFF, "args": [], "DisablePatchRA": True},
        )
        self.assertTrue(resp.get("ok"), resp)

    def test_06_setReg_and_getReg(self):
        resp = _send_request(
            self.endpoint, "setReg", {"reg": "R0", "value": 0xDEADBEEF}
        )
        self.assertTrue(resp.get("ok"), resp)
        resp = _send_request(self.endpoint, "getReg", {"reg": "R0"})
        self.assertTrue(resp.get("ok"), resp)
        self.assertEqual(resp["result"]["value"], 0xDEADBEEF)

    def test_07_emulate_single_step(self):
        resp = _send_request(
            self.endpoint,
            "emulate",
            {
                "startAddr": 0x8FB4,
                "stopAddr": 0x8FB8,
                "count": 1,
            },
        )
        self.assertTrue(resp.get("ok"), resp)
        self.assertEqual(resp["result"]["pc"], 0x8FB8)
        self.assertTrue(resp["result"]["completed"])
        self.assertEqual(resp["result"]["stop_reason"], "stop-address")
        self.assertIsNone(resp["result"]["error"])

    def test_07a_emulate_reports_step_limit(self):
        resp = _send_request(
            self.endpoint,
            "emulate",
            {
                "startAddr": 0x8FB4,
                "stopAddr": 0x8FC8,
                "maxSteps": 1,
            },
        )
        self.assertTrue(resp.get("ok"), resp)
        self.assertFalse(resp["result"]["completed"])
        self.assertEqual(resp["result"]["stop_reason"], "step-limit")
        self.assertEqual(resp["result"]["steps"], 1)

    def test_07b_step_reports_execution_status(self):
        resp = _send_request(self.endpoint, "step", {"count": 1})
        self.assertTrue(resp.get("ok"), resp)
        self.assertTrue(resp["result"]["completed"])
        self.assertIsNone(resp["result"]["error"])

    def test_07c_stop_emu_interrupts_running_emulation_without_stopping_daemon(self):
        code_address = 0x300000
        resp = _send_request(
            self.endpoint,
            "mem_map",
            {
                "address": code_address,
                "size": 0x1000,
            },
        )
        self.assertTrue(resp.get("ok"), resp)
        resp = _send_request(
            self.endpoint,
            "mem_write",
            {
                "address": code_address,
                "data": "feffffea",  # ARM B .
            },
        )
        self.assertTrue(resp.get("ok"), resp)

        emulate_response = {}
        emulate_thread = threading.Thread(
            target=lambda: emulate_response.update(
                _send_request(
                    self.endpoint,
                    "emulate",
                    {
                        "startAddr": code_address,
                        "stopAddr": code_address + 0x100,
                        "count": 1,
                    },
                )
            ),
            daemon=True,
        )
        emulate_thread.start()

        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not self.ctx.emu.active:
            if not emulate_thread.is_alive():
                break
            time.sleep(0.01)

        self.assertTrue(self.ctx.emu.active, "emulation did not start")
        try:
            stop_response = _send_request(self.endpoint, "stop_emu")
            self.assertTrue(stop_response.get("ok"), stop_response)
            self.assertEqual("stop_requested", stop_response["result"]["status"])
        finally:
            if emulate_thread.is_alive():
                _send_request(self.endpoint, "stop_emu")
            emulate_thread.join(timeout=5)

        self.assertFalse(emulate_thread.is_alive(), "emulation did not stop")
        self.assertTrue(emulate_response.get("ok"), emulate_response)
        self.assertFalse(emulate_response["result"]["completed"])
        self.assertEqual("stopped", emulate_response["result"]["stop_reason"])
        self.assertTrue(_send_request(self.endpoint, "ping")["ok"])

    def test_08_mem_read(self):
        resp = _send_request(self.endpoint, "mem_read", {"address": 0x0, "length": 4})
        self.assertTrue(resp.get("ok"), resp)
        self.assertEqual(resp["result"]["data"], "4d4d4d01")

    def test_09_mem_write(self):
        resp = _send_request(
            self.endpoint, "mem_write", {"address": 0x100000, "data": "aabbccdd"}
        )
        self.assertTrue(resp.get("ok"), resp)
        resp = _send_request(
            self.endpoint, "mem_read", {"address": 0x100000, "length": 4}
        )
        self.assertTrue(resp.get("ok"), resp)
        self.assertEqual(resp["result"]["data"], "aabbccdd")

    def test_10_skip_func(self):
        resp = _send_request(
            self.endpoint, "skip_func", {"address": 0x8E9C, "retval": 0}
        )
        self.assertTrue(resp.get("ok"), resp)

    def test_11_break_n_jump(self):
        resp = _send_request(
            self.endpoint,
            "break_n_jump",
            {"from_address": 0x1000, "to_address": 0x2000},
        )
        self.assertTrue(resp.get("ok"), resp)

    def test_12_dumpRegs(self):
        resp = _send_request(self.endpoint, "dumpRegs", {})
        self.assertTrue(resp.get("ok"), resp)
        self.assertIn("regs", resp["result"])

    def test_13_PC_and_LR(self):
        resp = _send_request(self.endpoint, "PC", {})
        self.assertTrue(resp.get("ok"), resp)
        self.assertIn("pc", resp["result"])
        resp = _send_request(self.endpoint, "LR", {})
        self.assertTrue(resp.get("ok"), resp)
        self.assertIn("lr", resp["result"])

    def test_14_trace(self):
        resp = _send_request(self.endpoint, "setTrace", {"opt": ["TRACE_CODE"]})
        self.assertTrue(resp.get("ok"), resp)
        resp = _send_request(self.endpoint, "showTrace", {})
        self.assertTrue(resp.get("ok"), resp)

    def test_15_list_methods(self):
        resp = _send_request(self.endpoint, "list_methods", {})
        self.assertTrue(resp.get("ok"), resp)
        self.assertIn("methods", resp["result"])
        self.assertIn("eFunc", resp["result"]["methods"])

    def test_15a_scripted_hook_round_trips_through_rpc(self):
        hook_address = 0x8FB4
        output_address = 0x100000
        counter_address = 0x100008
        resp = _send_request(
            self.endpoint,
            "hook_sequence",
            {
                "address": hook_address,
                "argc": 1,
                "counter_address": counter_address,
                "actions": [
                    {
                        "operations": [
                            {
                                "write": {"address": {"arg": 0}, "data": "aabbccdd"},
                            }
                        ],
                        "retval": 0x77,
                    }
                ],
            },
        )
        self.assertTrue(resp.get("ok"), resp)

        resp = _send_request(
            self.endpoint, "setReg", {"reg": "R0", "value": output_address}
        )
        self.assertTrue(resp.get("ok"), resp)
        resp = _send_request(self.endpoint, "setReg", {"reg": "LR", "value": 0x2000})
        self.assertTrue(resp.get("ok"), resp)
        resp = _send_request(
            self.endpoint,
            "emulate",
            {
                "startAddr": hook_address,
                "stopAddr": 0x2000,
                "count": 1,
            },
        )
        self.assertTrue(resp.get("ok"), resp)
        self.assertTrue(resp["result"]["completed"], resp)
        self.assertEqual(
            0x77,
            _send_request(self.endpoint, "getReg", {"reg": "R0"})["result"]["value"],
        )

        resp = _send_request(
            self.endpoint, "mem_read", {"address": output_address, "length": 4}
        )
        self.assertTrue(resp.get("ok"), resp)
        self.assertEqual("aabbccdd", resp["result"]["data"])

        resp = _send_request(
            self.endpoint, "hook_sequence_status", {"address": hook_address}
        )
        self.assertTrue(resp.get("ok"), resp)
        self.assertEqual(1, resp["result"]["calls"])
        self.assertEqual(1, resp["result"]["actions_applied"])
        self.assertEqual(0, resp["result"]["exhausted_calls"])
        self.assertEqual([], resp["result"]["errors"])
        resp = _send_request(
            self.endpoint, "mem_read", {"address": counter_address, "length": 4}
        )
        self.assertTrue(resp.get("ok"), resp)
        self.assertEqual("01000000", resp["result"]["data"])

    def test_15b_record_calls_round_trips_without_replacing_native_code(self):
        call_address = 0x200000
        resp = _send_request(
            self.endpoint,
            "mem_write",
            {
                "address": call_address,
                "data": "010080e01eff2fe1",  # add r0,r0,r1; bx lr
            },
        )
        self.assertTrue(resp.get("ok"), resp)
        resp = _send_request(
            self.endpoint,
            "record_calls",
            {
                "address": call_address,
                "name": "native_add",
                "argc": 2,
                "max_events": 2,
            },
        )
        self.assertTrue(resp.get("ok"), resp)
        for register, value in (("R0", 3), ("R1", 4), ("LR", call_address + 8)):
            resp = _send_request(
                self.endpoint, "setReg", {"reg": register, "value": value}
            )
            self.assertTrue(resp.get("ok"), resp)

        resp = _send_request(
            self.endpoint,
            "emulate",
            {
                "startAddr": call_address,
                "stopAddr": call_address + 8,
                "count": 1,
            },
        )
        self.assertTrue(resp.get("ok"), resp)
        self.assertTrue(resp["result"]["completed"], resp)
        self.assertEqual(
            7, _send_request(self.endpoint, "getReg", {"reg": "R0"})["result"]["value"]
        )
        status = _send_request(
            self.endpoint, "record_calls_status", {"address": call_address}
        )
        self.assertTrue(status.get("ok"), status)
        self.assertEqual(1, status["result"]["calls"])
        self.assertEqual([3, 4], status["result"]["events"][0]["args"])

    def test_16_stop(self):
        resp = _send_request(self.endpoint, "stop", {})
        self.assertTrue(resp.get("ok"), resp)


if __name__ == "__main__":
    unittest.main()
