import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from emu_rpc import Emu, TraceOptions, memrange

parser = argparse.ArgumentParser(
    description="Emulate the MT6833 BootROM get_meid routine."
)
parser.add_argument("firmware", type=Path, help="raw MT6833 BootROM image")
inputs = parser.parse_args()

a = Emu(arch="arm", mode="thumb", stack=0x100000, options={"vfp": True}, coloring=True)
a.set_filename(filename=inputs.firmware, base=0, offset=0)
a.map_region(0x100000, 0x19000, name="sram")
a.map_region(0x11002000, 0x1000, name="efuse_mmio")

a.setTrace(TraceOptions.TRACE_CODE)

get_meid = 0xE964 + 1
efuse_func_ptr = 0x102884
efuse_special_ptr = 0x102888
a.set_mem_hook(memrange(start=0x11002000, end=0x11002010))
a.set_mem_hook(memrange(start=0x11002014, access="R", value=0x20))

a.write_u32(efuse_special_ptr, 0)
a.write_u32(efuse_func_ptr, 0xDD36 + 1)
a.setData(0x102B98, b"\xaa" * 16)


def trace_efuse_args(uc, _emu):
    print(f"eFuse arguments R0={a.getReg('R0'):#x} R1={a.getReg('R1'):#x}")


a.break_n_read(0xDF2C, "R6", name="R6")
a.break_n_run_code(0xDD36, trace_efuse_args)
return_address = 0x100001
a.emu_setup(return_address)
if not a.emulate(get_meid, return_address, max_steps=100_000):
    raise SystemExit(
        f"get_meid stopped at {a.PC():#x} ({a.last_execution_stop_reason})"
    )
a.showTrace()
