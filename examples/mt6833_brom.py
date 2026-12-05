import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from Library.architecture import TraceOptions
from Library.memory import memrange
from emulator import Emu
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R6

parser = argparse.ArgumentParser(
    description="Emulate the MT6833 BootROM get_meid routine."
)
parser.add_argument("firmware", type=Path, help="raw MT6833 BootROM image")
inputs = parser.parse_args()

a = Emu(arch="arm", mode="thumb", stack=0x100000, options={"vfp": True}, coloring=True)
a.set_filename(filename=inputs.firmware, base=0, offset=0)
a.setData(0x100000, b"\x00" * 0x19000, True)
a.setData(0x11002000, b"\x00" * 0x1000, True)

a.setTrace(TraceOptions.TRACE_CODE)
"""
enc_seed_ptr = 0x100000
enc_key_ptr = 0x100200
a.setData(enc_seed_ptr,bytes.fromhex("01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10 11 12 0B 14 15 16 17 18 19 1A 1B 1C 00 00 00 00"))
a.setData(enc_key_ptr,bytes.fromhex("35 23 32 53 42 45 54 24 43 86 68 34 78 56 34 12"))
SST_Scramble_NVRAM_Key_Source = 0x5BB1B4
a.eFunc(SST_Scramble_NVRAM_Key_Source, None, [enc_seed_ptr,enc_key_ptr,enc_seed_ptr,enc_key_ptr])
"""

get_meid = 0xE964 + 1
efuse_func_ptr = 0x102884
efuse_special_ptr = 0x102888
mr = memrange(start=0x11002000, end=0x11002010)
mr2 = memrange(start=0x11002014, access="R", value=0x20)
a.set_mem_hook(mr)
a.set_mem_hook(mr2)

a.setData(efuse_special_ptr, b"\x00\x00\x00\x00")
a.setData(efuse_func_ptr, int.to_bytes(0xDD36 + 1, 4, "little"))
a.setData(0x102B98, b"\xaa" * 16)


def trace_efuse_args(uc, _emu):
    print(
        f"eFuse arguments R0={uc.reg_read(UC_ARM_REG_R0):#x} R1={uc.reg_read(UC_ARM_REG_R1):#x}"
    )


a.break_n_read(0xDF2C, UC_ARM_REG_R6, name="R6")
a.break_n_run_code(0xDD36, trace_efuse_args)
return_address = 0x100001
a.emu_setup(return_address)
if not a.emulate(get_meid, return_address, max_steps=100_000):
    raise SystemExit(
        f"get_meid stopped at {a.PC():#x} ({a.last_execution_stop_reason})"
    )
a.showTrace()
# a.showData('B',enc_key_ptr,0x100,"seed")
# a.showData('B',enc_seed_ptr,0x20)
