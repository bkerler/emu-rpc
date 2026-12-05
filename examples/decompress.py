import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from emulator import *
from unicorn.arm_const import *

ctx = None

parser = argparse.ArgumentParser(
    description="Emulate the MT6261 firmware decompressor."
)
parser.add_argument("firmware", type=Path, help="MT6261 firmware image")
parser.add_argument(
    "compressed_input", type=Path, help="compressed data for the firmware decompressor"
)
inputs = parser.parse_args()

a = Emu(arch="arm", mode="thumb", stack=0x100000, options={"vfp": True})


def alloc(uc, out, args):
    r0 = args.R0
    r1 = args.R1
    PC = a.getReg(a.emu.REG_PC)
    print(f"alloc {hex(PC)}: {hex(r0)}/{hex(r1)}")


a.hook(0x10197CC8, alloc, 2, False)


def memcpy(uc, out, args):
    r0 = args.R0
    r1 = args.R1
    r2 = args.R2
    PC = a.getReg(a.emu.REG_PC)
    data = a.mem_read(r1, r2)
    a.mem_write(r0, bytes(data))
    # print(f"memcpy {hex(PC)}: DST:{hex(r0)}/SRC:{hex(r1)}/LEN:{hex(r2)} => {data.hex()}")


a.hook(0x101198AC, memcpy, 3, False)


def field_4(uc, emu):
    r0_init = uc.reg_read(UC_ARM_REG_R0)
    r0 = int.from_bytes(a.mem_read(r0_init + 4, 4), "little")
    r4 = uc.reg_read(UC_ARM_REG_R4)
    print(f"field_4: {hex(r0)}->/{hex(r4)}")


a.break_n_run_code(0x10266B90, field_4)


def memcpy2(uc, out, args):
    r0 = args.R0
    r1 = args.R1
    r2 = args.R2
    PC = a.getReg(a.emu.REG_PC)
    data = a.mem_read(r1, r2)
    a.mem_write(r0, bytes(data))
    print(
        f"memcpy2 {hex(PC)}: DST:{hex(r0)}/SRC:{hex(r1)}/LEN:{hex(r2)} => {data.hex()}"
    )


a.hook(0x101783F0, memcpy2, 3, False)


def buf2structure(uc, emu):
    r0 = uc.reg_read(UC_ARM_REG_R0)
    r1 = uc.reg_read(UC_ARM_REG_R1)
    pos = int.from_bytes(a.mem_read(r0 + (r1 << 2), 4), "little")
    data = a.mem_read(pos, 0x1C)
    mdata = a.mem_read(0xFFBB0, 0x70)
    print(f"buf2structure_in R0 {hex(r0)} MPOS {hex(r1)}->{data.hex()}")
    # print(mdata.hex())


a.break_n_run_code(0x102679B0, buf2structure)


def buf2structure_out(uc, emu):
    r0 = uc.reg_read(UC_ARM_REG_R0)
    data = a.mem_read(r0, 0x1C)
    print(f"buf2structure_out R0 {hex(r0)}->{data.hex()}")


a.break_n_run_code(0x102679BA, buf2structure_out)

"""def freqptr(uc, emu):
    data = a.mem_read(0xF0140DC4,0x1000)
    print(f"freqptr: {data.hex()}")
a.break_n_run_code(0x10266B24, freqptr)
"""


def nodebuf_loop(uc, emu):
    r2 = uc.reg_read(UC_ARM_REG_R2)
    r4 = uc.reg_read(UC_ARM_REG_R4)
    data = a.mem_read(r4, 0x4)
    mdata = a.mem_read(0xFFBB0, 0x70)
    v = mdata.hex()
    print(f"nodebuf_loop: {hex(r2)} => {hex(r4)} = {data.hex()}")


a.break_n_run_code(0x10266B62, nodebuf_loop)


def tmp_func(uc, emu):
    r0 = uc.reg_read(UC_ARM_REG_R0)
    r4 = uc.reg_read(UC_ARM_REG_R4)
    mdata = a.mem_read(0xFFBB0, 0x70)
    v = mdata.hex()
    print(f"tmp_func: {hex(r0)}->{hex(r4)}")


a.break_n_run_code(0x10266B92, tmp_func)


def builddict(uc, emu):
    data = a.mem_read(0xF0140DC4, 0x4000)
    # print(f"builddict init: {data.hex()}")


a.break_n_run_code(0x10265B94, builddict)


def builddict2(uc, emu):
    r6 = uc.reg_read(UC_ARM_REG_R6)
    data = a.mem_read(r6, 0x4000)
    print(f"builddict done: {data.hex()}")


a.break_n_run_code(0x10265B9A, builddict2)


def freqbufloop(uc, emu):
    r2 = uc.reg_read(UC_ARM_REG_R2)
    print(f"freqbufloop: R2:{hex(r2)}")


a.break_n_run_code(0x10266B12, freqbufloop)


def freqbufloop1(uc, emu):
    r1 = uc.reg_read(UC_ARM_REG_R1)
    r6 = uc.reg_read(UC_ARM_REG_R6)
    r2 = uc.reg_read(UC_ARM_REG_R2)
    print(f"freqbufloop1: R2 {hex(r2)} <= R1:{hex(r1)} + R6:{hex(r6)}")


a.break_n_run_code(0x10266B1C, freqbufloop1)


a.setMemoryFileData(inputs.firmware, 0x10019000, 0, 0x300000)
# Stack
a.setData(0xF0000, b"\x00" * 0x10000, True)

a.setData(0xF0140000, b"\x00" * 0x10000, True)
a.setData(0x300000, b"\x00" * 0x40000, True)

data = inputs.compressed_input.read_bytes()
a.setData(0x200000, data, True)
a.setData(0x210000, b"\x00" * 0x10000, True)

# a.setTrace(TraceOptions.TRACE_CODE|TraceOptions.TRACE_PC)
decompress = 0x10265B50 + 1
return_address = 0x102679DB
a.emu_setup(return_address, [0x200000, 0, 0x300000, 0x210000])
if not a.emulate(decompress, return_address, count=10_000):
    raise SystemExit(
        f"Decompression stopped at {a.PC():#x} ({a.last_execution_stop_reason})"
    )
print("---- below is the trace ----")
a.showTrace()

reg = a.getReg(UC_ARM_REG_R0)
reg5 = a.getReg(UC_ARM_REG_R5)
print(f"R0={hex(reg)}: R5={hex(reg5)}")
print(a.mem_read(0x300000, 0x3C070).hex())


"""
reg = a.getReg(UC_ARM_REG_SP)
print(f"SP:{hex(reg)}")
spdata = a.mem_read(reg,0x50)
for i in range(0x50//4):
    print(f"SP: {hex(reg+i*4)} {hex(int.from_bytes(spdata[i*4:i*4+4], byteorder='little'))}")
reg = a.getReg(UC_ARM_REG_R2)
print(f"R2:{hex(reg)}")
reg = a.getReg(UC_ARM_REG_R4)
print(f"R4:{hex(reg)}")
reg = a.getReg(UC_ARM_REG_R6)
print(f"R6:{hex(reg)}")
reg = a.getReg(UC_ARM_REG_R8)
print(f"R8:{hex(reg)}")
#a.showData('B', 0x1DA4, 0x20)
##reg=a.getReg(UC_ARM_REG_R0)
#reg=0x4021B008
#data=a.mem_read(reg,0x4)
#print(data)
# a.showData('B', reg, 33)
# 6530347de536625259cca0f4365727acd42a4ebb6abcb69ad7acb975d5e6c775
#print(reg)
#print(hex(a.getReg(UC_ARM_REG_R7)))
# a.showTrace()
"""
