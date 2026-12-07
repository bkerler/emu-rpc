import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from emu_rpc import Emu, TraceOptions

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
    print(f"alloc {a.PC():#x}: {r0:#x}/{r1:#x}")


a.hook(0x10197CC8, alloc, 2, False, name="alloc")


def memcpy(uc, out, args):
    r0, r1, r2 = args.R0, args.R1, args.R2
    data = a.mem_read(r1, r2)
    a.mem_write(r0, bytes(data))


a.hook(0x101198AC, memcpy, 3, False, name="memcpy")


def field_4(uc, emu):
    r0_init = a.getReg("R0")
    r0 = a.read_u32(r0_init + 4)
    r4 = a.getReg("R4")
    print(f"field_4: {r0:#x}->/{r4:#x}")


a.break_n_run_code(0x10266B90, field_4)


def memcpy2(uc, out, args):
    r0, r1, r2 = args.R0, args.R1, args.R2
    data = a.mem_read(r1, r2)
    a.mem_write(r0, bytes(data))
    print(f"memcpy2 {a.PC():#x}: DST:{r0:#x}/SRC:{r1:#x}/LEN:{r2:#x} => {data.hex()}")


a.hook(0x101783F0, memcpy2, 3, False, name="memcpy2")


def buf2structure(uc, emu):
    r0 = a.getReg("R0")
    r1 = a.getReg("R1")
    pos = a.read_u32(r0 + (r1 << 2))
    data = a.mem_read(pos, 0x1C)
    print(f"buf2structure_in R0 {r0:#x} MPOS {r1:#x}->{data.hex()}")


a.break_n_run_code(0x102679B0, buf2structure)


def buf2structure_out(uc, emu):
    r0 = a.getReg("R0")
    data = a.mem_read(r0, 0x1C)
    print(f"buf2structure_out R0 {r0:#x}->{data.hex()}")


a.break_n_run_code(0x102679BA, buf2structure_out)


def nodebuf_loop(uc, emu):
    r2 = a.getReg("R2")
    r4 = a.getReg("R4")
    data = a.mem_read(r4, 0x4)
    print(f"nodebuf_loop: {r2:#x} => {r4:#x} = {data.hex()}")


a.break_n_run_code(0x10266B62, nodebuf_loop)


def tmp_func(uc, emu):
    r0 = a.getReg("R0")
    r4 = a.getReg("R4")
    print(f"tmp_func: {r0:#x}->{r4:#x}")


a.break_n_run_code(0x10266B92, tmp_func)


def builddict(uc, emu):
    a.mem_read(0xF0140DC4, 0x4000)


a.break_n_run_code(0x10265B94, builddict)


def builddict2(uc, emu):
    r6 = a.getReg("R6")
    data = a.mem_read(r6, 0x4000)
    print(f"builddict done: {data.hex()}")


a.break_n_run_code(0x10265B9A, builddict2)


def freqbufloop(uc, emu):
    print(f"freqbufloop: R2:{a.getReg('R2'):#x}")


a.break_n_run_code(0x10266B12, freqbufloop)


def freqbufloop1(uc, emu):
    print(
        f"freqbufloop1: R2 {a.getReg('R2'):#x} <= R1:{a.getReg('R1'):#x} + R6:{a.getReg('R6'):#x}"
    )


a.break_n_run_code(0x10266B1C, freqbufloop1)


a.map_region(0xF0000, 0x10000, name="stack_area")
a.map_region(0xF0140000, 0x10000, name="dict_ram")
a.map_region(0x300000, 0x40000, name="output_buf")
a.map_region(0x210000, 0x10000, name="scratch_buf")
a.setMemoryFileData(inputs.firmware, 0x10019000, 0, 0x300000)
a.setData(0x200000, inputs.compressed_input.read_bytes(), True)

# a.setTrace(TraceOptions.TRACE_CODE | TraceOptions.TRACE_PC)
decompress = 0x10265B50 + 1
return_address = 0x102679DB
a.emu_setup(return_address, [0x200000, 0, 0x300000, 0x210000])
if not a.emulate(decompress, return_address, count=10_000):
    raise SystemExit(
        f"Decompression stopped at {a.PC():#x} ({a.last_execution_stop_reason})"
    )
print("---- below is the trace ----")
a.showTrace()

print(f"R0={a.getReg('R0'):#x}: R5={a.getReg('R5'):#x}")
print(a.mem_read(0x300000, 0x3C070).hex())
