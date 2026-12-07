#!/usr/bin/env python3
"""Self-contained walkthrough of emu_rpc's bare-metal & AI/RPC workflow primitives.

Demonstrates:
  1. Declarative board profiles (Emu.from_profile) with safe zero-mapped regions
  2. ARM32 CP15 and AArch64 MRS/MSR system-register shadowing
  3. Synthetic vtable builder (create_vtable) + yielding trap hooks (trap_func / resume_from_trap)
  4. CPU + RAM snapshots (snapshot_save / snapshot_restore)
  5. Multi-context RPC batching, FIFO channels, and post-mortem inspect()
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from emu_rpc import Emu
from emu_rpc.server.context import EmuContext
from emu_rpc.server.main import dispatch_command
from emu_rpc.server.tools import register_all_tools


def demo_python_baremetal() -> None:
    """Run an ARM32 snippet that reads MPIDR, calls a vtable entry, and returns."""
    # ARM32:
    #   0x1000: mrc p15, 0, r1, c0, c0, 5   (ee101fb0 -> b0 1f 10 ee) read MPIDR
    #   0x1004: ldr r3, [r0, #16]           (e5903010 -> 10 30 90 e5) load vtable[+16]
    #   0x1008: blx r3                      (e12fff33 -> 33 ff 2f e1) call op_send(r0, r1)
    #   0x100c: add r0, r0, #1              (e2800001 -> 01 00 80 e2)
    #   0x1010: nop                         (e1a00000 -> 00 00 a0 e1)
    code = bytes.fromhex("b01f10ee103090e533ff2fe1010080e20000a0e1")

    profile = {
        "arch": "arm",
        "mode": "arm",
        "stack": 0x8000,
        "options": {
            "sysreg_mode": "shadow",
            "sysregs": {"MPIDR": 0x410FD030},
        },
        "on_unmapped": "fault",
        "symbols": {"entry": 0x1000, "done": 0x1010},
        "regions": [{"start": 0x2000, "size": 0x4000, "name": "work_ram"}],
        "mem_values": [{"address": 0x1000, "hex": code.hex()}],
    }

    emu = Emu.from_profile(profile)
    emu.create_vtable(0x2000, 0x2400, {16: 0}, ptr_cell=0x2100, slots=6)
    emu.emu.altFunc.pop(0x2410, None)
    emu.trap_func(0x2410, name="op_send", argc=2)

    emu.emu_setup("done", args=[0x2000], DisablePatchRA=True)
    emu.snapshot_save("initial")

    emu.emulate("entry", "done", max_steps=100)
    trap = emu.emu.last_trap
    assert trap is not None and trap["name"] == "op_send"
    assert trap["args"][1] == 0x410FD030

    emu.resume_from_trap(retval=41, stopAddr="done", max_steps=100)
    assert emu.getReg("R0") == 42

    # Replay from snapshot with a different host reply in microseconds.
    emu.snapshot_restore("initial")
    emu.emulate("entry", "done", max_steps=100)
    emu.resume_from_trap(retval=99, stopAddr="done", max_steps=100)
    assert emu.getReg("R0") == 100
    print(f"Python demo OK: R0={emu.getReg('R0')} PC={emu.symbolize(emu.PC())}")


def demo_rpc_multicontext() -> None:
    """Run an ARM32 -> AArch64 hand-off using emu_rpc batch and multi-context tools."""
    register_all_tools()
    ctx = EmuContext(session=None)

    # AArch64 stage2: msr vbar_el3, x0; mrs x1, vbar_el3; add x0, x1, #7; ret
    stage2_code = bytes.fromhex("00c01ed501c03ed5201c0091c0035fd6")

    batch = dispatch_command(
        ctx,
        "batch",
        {
            "commands": [
                {
                    "cmd": "load_profile",
                    "args": {
                        "context": "stage1",
                        "auto_setup": True,
                        "profile": {
                            "arch": "arm",
                            "mode": "arm",
                            "stack": 0x8000,
                            "regions": [{"start": 0x3000, "size": 0x1000, "name": "staging"}],
                            "mem_values": [{"address": 0x3000, "hex": stage2_code.hex()}],
                        },
                    },
                },
                {
                    "cmd": "create",
                    "args": {
                        "context": "stage2",
                        "arch": "aarch64",
                        "mode": "arm",
                        "stack": 0x20000,
                        "options": {"sysreg_mode": "shadow"},
                    },
                },
                {"cmd": "setup", "args": {"stopAddr": -1}},
                {
                    "cmd": "copy_mem",
                    "args": {
                        "from_context": "stage1",
                        "to_context": "stage2",
                        "src_address": 0x3000,
                        "dst_address": 0x10000,
                        "length": len(stage2_code),
                    },
                },
                {
                    "cmd": "eFunc",
                    "args": {
                        "address": 0x10000,
                        "retAddr": 0x10010,
                        "args": [0x40000],
                        "maxSteps": 50,
                    },
                },
                {"cmd": "inspect", "args": {"disasm_count": 2}},
            ]
        },
    )
    assert batch["ok"], batch
    result = batch["results"][4]["result"]["result"]
    insp = batch["results"][5]["result"]
    assert result == 0x40007
    assert insp["sysregs"]["shadow"]["VBAR_EL3"] == 0x40000
    print(f"RPC multi-context demo OK: X0={result:#x} VBAR_EL3={insp['sysregs']['shadow']['VBAR_EL3']:#x}")


def main() -> None:
    demo_python_baremetal()
    demo_rpc_multicontext()


if __name__ == "__main__":
    main()
