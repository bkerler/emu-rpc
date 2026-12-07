"""Tests for bare-metal primitives, AI/RPC ergonomics, multi-context, snapshots, traps, and MCP."""

from __future__ import annotations

import importlib.util
import json
import struct
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

HAS_UNICORN = importlib.util.find_spec("unicorn") is not None


@unittest.skipUnless(HAS_UNICORN, "unicorn is not installed")
class TestCoreErgonomics(unittest.TestCase):
    def test_register_names_and_typed_memory_helpers(self):
        from emu_rpc import Emu

        emu = Emu(arch="arm", mode="arm", stack=0x8000)
        emu.map_region(0x1000, 0x4000, name="ram")
        emu.setData(0x1000, bytes.fromhex("1eff2fe1"))  # BX LR
        emu.emu_setup(0x1004, args=[], DisablePatchRA=False)

        emu.setReg("R0", 0x12345678)
        self.assertEqual(0x12345678, emu.getReg("r0"))

        emu.write_u32(0x2000, 0xDEADBEEF)
        self.assertEqual(0xDEADBEEF, emu.read_u32(0x2000))
        emu.write_u64(0x2008, 0x0102030405060708)
        self.assertEqual(0x0102030405060708, emu.read_u64(0x2008))
        emu.write_cstring(0x2020, "hello_world")
        self.assertEqual("hello_world", emu.read_cstring(0x2020))

        with TemporaryDirectory() as tmpdir:
            dump_path = Path(tmpdir) / "out.bin"
            info = emu.mem_dump_file(0x2000, 16, dump_path)
            self.assertEqual(16, info["length"])
            self.assertEqual(info["sha256"], emu.mem_hash(0x2000, 16)["digest"])
            cmp_info = emu.mem_compare(0x2000, dump_path)
            self.assertTrue(cmp_info["match"])
            self.assertEqual(0, cmp_info["diffs"])

    def test_map_region_never_wipes_rom_and_stack_overlap_is_safe(self):
        from emu_rpc import Emu

        emu = Emu(arch="aarch64", mode="arm", stack=0xFEC04000, stacklen=0x10000)
        # Queue ROM/code BEFORE map_region covering the same range + stack range.
        emu.setData(0xFC010000, bytes.fromhex("c0035fd6"))  # RET
        emu.map_region(0xFC000000, 0x100000, name="rom_window")
        emu.map_region(0xFEC00000, 0x200000, name="ocmem_with_stack")
        emu.emu_setup(0xFC010004, args=[], DisablePatchRA=False)

        self.assertEqual(bytes.fromhex("c0035fd6"), bytes(emu.mem_read(0xFC010000, 4)))
        regions = emu.mem_regions()
        self.assertTrue(any(r["name"] == "rom_window" for r in regions))

    def test_unmapped_policy_fault_stops_and_records_event(self):
        from emu_rpc import Emu

        # ARM: ldr r0, [r1]; bx lr
        emu = Emu(arch="arm", mode="arm", stack=0x8000, on_unmapped="fault")
        emu.setData(0x1000, bytes.fromhex("000091e51eff2fe1"))
        emu.emu_setup(0x1008, args=[0, 0x55550000], DisablePatchRA=False)

        completed = emu.emulate(0x1000, 0x1008, max_steps=10)
        self.assertFalse(completed)
        self.assertEqual("error", emu.last_execution_stop_reason)
        self.assertEqual(1, len(emu.unmapped_events))
        self.assertEqual(0x55550000, emu.unmapped_events[0]["address"])
        self.assertEqual("R", emu.unmapped_events[0]["access"])

    def test_arm_cp15_and_aarch64_sysreg_shadowing(self):
        from emu_rpc import Emu

        # ARM32: mrc p15,0,r0,c0,c0,5 (MPIDR); mcr p15,0,r1,c12,c0,2 (RMR_EL3); bx lr
        arm_code = bytes.fromhex("b00f10ee501f0cee1eff2fe1")
        emu = Emu(
            arch="arm",
            mode="arm",
            stack=0x8000,
            options={"sysreg_mode": "shadow", "sysregs": {"MPIDR": 0x410FD030}},
        )
        emu.setData(0x1000, arm_code)
        emu.emu_setup(0x100C, args=[0, 0x2], DisablePatchRA=False)
        completed = emu.emulate(0x1000, 0x100C, max_steps=20)
        self.assertTrue(completed, emu.last_execution_error)
        self.assertEqual(0x410FD030, emu.getReg("R0"))
        state = emu.sysreg_state()
        self.assertEqual(0x2, state["shadow"]["RMR_EL3"])
        self.assertEqual(1, state["writes_count"])

        # AArch64: msr vbar_el3, x0; mrs x1, vbar_el3; ret
        a64_code = bytes.fromhex("00c01ed501c03ed5c0035fd6")
        emu64 = Emu(
            arch="aarch64",
            mode="arm",
            stack=0x20000,
            options={"sysreg_mode": "shadow"},
        )
        emu64.setData(0x1000, a64_code)
        emu64.emu_setup(0x100C, args=[0x12345000], DisablePatchRA=False)
        completed64 = emu64.emulate(0x1000, 0x100C, max_steps=20)
        self.assertTrue(completed64, emu64.last_execution_error)
        self.assertEqual(0x12345000, emu64.getReg("X1"))
        self.assertEqual(0x12345000, emu64.sysreg_state()["shadow"]["VBAR_EL3"])

    def test_vtable_traps_snapshots_and_stop_honors_active_flag(self):
        from emu_rpc import Emu

        # ARM: ldr r3, [r0, #16]; blx r3; add r0, r0, #1; nop
        code = bytes.fromhex("103090e533ff2fe1010080e20000a0e1")
        emu = Emu(arch="arm", mode="arm", stack=0x8000)
        emu.map_region(0x2000, 0x2000, name="work")
        emu.setData(0x1000, code)
        emu.create_vtable(0x2000, 0x2400, {16: 0}, ptr_cell=0x2100, slots=6)
        # Replace slot +16 with a yielding trap
        emu.emu.altFunc.pop(0x2410, None)
        emu.trap_func(0x2410, name="op_send", argc=2)
        emu.emu_setup(0x100C, args=[0x2000, 0x55], DisablePatchRA=False)

        emu.snapshot_save("before_call")
        completed = emu.emulate(0x1000, 0x100C, max_steps=50)
        self.assertFalse(completed)
        self.assertEqual("hook-trap", emu.last_execution_stop_reason)
        self.assertEqual("op_send", emu.emu.last_trap["name"])
        self.assertEqual([0x2000, 0x55], emu.emu.last_trap["args"])

        # Resume with retval = 10 -> guest adds 1 -> R0 == 11
        completed = emu.resume_from_trap(retval=10, stopAddr=0x100C, max_steps=50)
        self.assertTrue(completed)
        self.assertEqual(11, emu.getReg("R0"))

        # Restore snapshot and replay with retval = 41 -> R0 == 42
        emu.snapshot_restore("before_call")
        emu.emulate(0x1000, 0x100C, max_steps=50)
        completed = emu.resume_from_trap(retval=41, stopAddr=0x100C, max_steps=50)
        self.assertTrue(completed)
        self.assertEqual(42, emu.getReg("R0"))

    def test_break_n_write_register_integer_fix(self):
        from emu_rpc import Emu

        emu = Emu(arch="arm", mode="arm", stack=0x8000)
        emu.setData(0x1000, bytes.fromhex("0000a0e11eff2fe1"))  # nop; bx lr
        emu.break_n_write(0x1000, register="R0", data=0x99)
        res = emu.eFunc(0x1000, 0x1008, args=[0], max_steps=10)
        self.assertEqual(0x99, res)

    def test_aarch64_hook_sequence_64bit_pointer_not_truncated(self):
        from types import SimpleNamespace
        from emu_rpc import Emu
        from emu_rpc.server.tools.hooks import _handle_hook_sequence

        emu = Emu(arch="aarch64", mode="arm", stack=0x20000)
        emu.setData(0x1000, bytes.fromhex("c0035fd6"))  # RET
        high_addr = 0x1_0000_2000
        emu.map_region(high_addr, 0x1000, name="high_ram")
        ctx = SimpleNamespace(emu=emu)
        _handle_hook_sequence(
            ctx,
            {
                "address": 0x1000,
                "argc": 1,
                "actions": [
                    {
                        "operations": [
                            {"write": {"address": {"arg": 0}, "data": "11223344"}}
                        ],
                        "retval": 0,
                    }
                ],
            },
        )
        emu.eFunc(0x1000, 0x1004, args=[high_addr], max_steps=10)
        self.assertEqual(bytes.fromhex("11223344"), bytes(emu.mem_read(high_addr, 4)))


@unittest.skipUnless(HAS_UNICORN, "unicorn is not installed")
class TestRpcAndMcpErgonomics(unittest.IsolatedAsyncioTestCase):
    def test_rpc_batch_profile_multicontext_channels_and_structured_outputs(self):
        from emu_rpc.server.context import EmuContext
        from emu_rpc.server.main import dispatch_command
        from emu_rpc.server.tools import register_all_tools

        register_all_tools()
        ctx = EmuContext(session=None)

        profile = {
            "arch": "arm",
            "mode": "arm",
            "stack": "0x8000",
            "symbols": {"entry": "0x1000", "helper": "0x1010"},
            "regions": [{"start": "0x2000", "size": "0x2000", "name": "ram"}],
            "mem_values": [
                {"address": "0x1000", "hex": "020000eb1eff2fe1"},  # bl 0x1010; bx lr
                {"address": "0x1010", "hex": "1eff2fe1"},          # bx lr
                {"address": "0x2000", "cstring": "diag_msg"},
            ],
        }
        res = dispatch_command(
            ctx, "load_profile", {"profile": profile, "auto_setup": True}
        )
        self.assertEqual("loaded", res["status"])

        # Structured outputs (previously stdout-only)
        hd = dispatch_command(ctx, "mem_hexdump", {"address": "0x2000", "length": 8})
        self.assertIn("diag_msg", hd["hexdump"])
        sp_out = dispatch_command(ctx, "dumpSP", {"length": 16})
        self.assertGreaterEqual(len(sp_out["words"]), 4)
        regs_out = dispatch_command(ctx, "showRegs", {})
        self.assertIn("R0", regs_out["regs"])
        self.assertIn("R0:", regs_out["formatted"])

        # Channel + hook_sequence + batch + symbol resolution
        batch_res = dispatch_command(
            ctx,
            "batch",
            {
                "commands": [
                    {"cmd": "channel_push", "args": {"name": "rx", "data": "deadbeef"}},
                    {
                        "cmd": "hook_sequence",
                        "args": {
                            "address": "helper",
                            "argc": 2,
                            "actions": [
                                {
                                    "operations": [
                                        {
                                            "channel_read": {
                                                "channel": "rx",
                                                "destination": {"arg": 0},
                                                "length": {"arg": 1},
                                            }
                                        }
                                    ],
                                    "retval": 4,
                                }
                            ],
                        },
                    },
                    {
                        "cmd": "eFunc",
                        "args": {
                            "address": "entry",
                            "retAddr": "entry+0x4",
                            "args": [0x2100, 4],
                            "maxSteps": 20,
                        },
                    },
                    {"cmd": "read_int", "args": {"address": "0x2100", "width": 4}},
                    {"cmd": "inspect", "args": {"disasm_count": 2}},
                ]
            },
        )
        self.assertTrue(batch_res["ok"], batch_res)
        self.assertEqual(4, batch_res["results"][2]["result"]["result"])
        self.assertEqual(0xEFBEADDE, batch_res["results"][3]["result"]["value"])
        self.assertEqual("entry+0x4", batch_res["results"][4]["result"]["pc_symbol"])

        # Multi-context copy_mem
        dispatch_command(
            ctx,
            "create",
            {"context": "stage2", "arch": "aarch64", "mode": "arm", "stack": 0x20000},
        )
        dispatch_command(ctx, "setup", {"stopAddr": -1})
        cp = dispatch_command(
            ctx,
            "copy_mem",
            {
                "from_context": "default",
                "to_context": "stage2",
                "src_address": "0x2100",
                "dst_address": "0x30000",
                "length": 4,
            },
        )
        self.assertEqual(4, cp["length"])
        got = dispatch_command(
            ctx,
            "mem_read",
            {"context": "stage2", "address": 0x30000, "length": 4},
        )
        self.assertEqual("deadbeef", got["data"])

    async def test_mcp_unified_rpc_tools(self):
        from mcp_server import build_server

        server = build_server()
        tools = {t.name for t in await server.list_tools()}
        for expected in ("emu_rpc_call", "emu_rpc_batch", "emu_inspect", "emu_load_profile"):
            self.assertIn(expected, tools)

        resp = await server.call_tool(
            "emu_load_profile",
            {
                "profile": {
                    "arch": "arm",
                    "mode": "arm",
                    "stack": 0x8000,
                    "symbols": {"add1": 0x1000},
                    "mem_values": [
                        {"address": 0x1000, "hex": "010080e21eff2fe1"}
                    ],
                },
                "auto_setup": True,
            },
        )
        self.assertFalse(resp.is_error)
        sid = resp.structured_content["result"]["session_id"]

        run_resp = await server.call_tool(
            "emu_rpc_call",
            {
                "session_id": sid,
                "cmd": "eFunc",
                "args": {"address": "add1", "retAddr": "add1+8", "args": [41], "maxSteps": 10},
            },
        )
        self.assertFalse(run_resp.is_error)
        self.assertEqual(42, run_resp.structured_content["result"]["result"]["result"])

        insp = await server.call_tool("emu_inspect", {"session_id": sid})
        self.assertFalse(insp.is_error)
        self.assertEqual(42, insp.structured_content["result"]["result"]["regs"]["R0"])

    def test_quiet_mode_and_engine_ergonomics(self):
        import contextlib
        import io
        from emu_rpc import Emu

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            emu = Emu("arm", "arm", stack=0x8000, quiet=True)
            emu.map_region(0x1000, 0x1000, name="code")
            # add r0, r0, #1; bx lr
            emu.setData(0x1000, bytes.fromhex("010080e21eff2fe1"))
            uc = emu.ensure_started()
            self.assertIs(uc, emu.engine)
            emu.set_regs({"r0": 9, "lr": 0x1008})
            hits = []
            h = emu.add_code_hook(lambda _u, addr, _sz, _ud: hits.append(addr), begin=0x1000)
            emu.emulate(0x1000, 0x1008, max_steps=10)
            emu.remove_hook(h)
            regs = emu.get_regs(["r0", "pc"])
            emu.sysreg_write("VBAR", 0x20000)
            self.assertEqual(0x20000, emu.sysreg_read("VBAR"))
            # setData after start must write immediately to live memory
            emu.setData(0x12000, b"\xde\xad\xbe\xef")
            self.assertEqual(0xEFBEADDE, emu.read_u32(0x12000))
        self.assertEqual("", buf.getvalue())
        self.assertEqual([0x1000], hits)
        self.assertEqual(10, regs["r0"])
        self.assertTrue(len(emu.get_logs()) > 0)

    def test_cp14_sysregs_and_mmio_bank(self):
        from emu_rpc import Emu, MmioBank

        # ARM32:
        #   mrc p14, 0, r0, c7, c14, 6  (DBGAUTHSTATUS -> 0xEE170ECE)
        #   mcr p14, 0, r1, c0, c0, 4   (DBGBVR0       -> 0xEE001E94)
        #   ldr r2, [r3]                (read monotonic GPT @ 0x10008048)
        #   ldr r4, [r3]                (read monotonic GPT again)
        #   str r5, [r6]                (write custom handler @ 0x1000DC20)
        #   bx lr
        code = bytes.fromhex(
            "de0e17ee"  # mrc p14,0,r0,c7,c14,6 (DBGAUTHSTATUS)
            "901e00ee"  # mcr p14,0,r1,c0,c0,4  (DBGBVR0)
            "002093e5"  # ldr r2, [r3]
            "004093e5"  # ldr r4, [r3]
            "005086e5"  # str r5, [r6]
            "1eff2fe1"  # bx lr
        )
        emu = Emu(
            "arm",
            "arm",
            stack=0x8000,
            options={"sysreg_mode": "shadow"},
            quiet=True,
        )
        observed = []
        emu.sysregs.on_access(lambda pc, dec, name, val: observed.append((name, val)))
        emu.setData(0x1000, code)
        emu.ensure_started()

        written = []
        bank = MmioBank()
        bank.add_region("gpt", 0x10008000, 0x1000)
        bank.add_region("pwrap", 0x1000D000, 0x1000)
        bank.add_monotonic_counter(0x10008048, start=0, step=0x1000)
        bank.add_handler(
            0x1000DC20,
            on_write=lambda b, addr, size, val, pc: (
                written.append((addr, val)),
                b.set_register(0x1000DC24, 0x00760000 | (val & 0xFFFF)),
            ),
        )
        emu.attach_mmio(bank)
        emu.set_regs(
            {"r1": 0x12340000, "r3": 0x10008048, "r5": 0x5AA5, "r6": 0x1000DC20, "lr": 0x1018}
        )
        emu.emulate(0x1000, 0x1018, max_steps=20)

        self.assertEqual(0xFF, emu.getReg("r0"))
        self.assertEqual(0x12340000, emu.sysreg_read("DBGBVR0"))
        self.assertEqual(0x1000, emu.getReg("r2"))
        self.assertEqual(0x2000, emu.getReg("r4"))
        self.assertEqual([(0x1000DC20, 0x5AA5)], written)
        self.assertEqual(0x00765AA5, emu.read_u32(0x1000DC24))
        self.assertTrue(any(name == "DBGAUTHSTATUS" for name, _ in observed))
        self.assertTrue(any(name == "DBGBVR0" for name, _ in observed))
        report = bank.report()
        self.assertEqual(2, report["read_count"])
        self.assertEqual(1, report["write_count"])


if __name__ == "__main__":
    unittest.main()
