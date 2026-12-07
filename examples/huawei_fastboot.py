import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from emu_rpc import Emu, TraceOptions

path = ""
filename = os.path.join(path, "fastboot.bin")
fsize = os.stat(filename).st_size

stack = 0xC00000
subdata = 0xF00000
a = Emu(arch="aarch64", stack=stack, options={"fp_simd": True})
a.setMemoryFileData(filename, 0x0, 0x0, fsize)

for base, size, name in (
    (0xB00000, 0x100000, "ram_b00"),
    (0x800000, 0x100000, "heap"),
    (0x37A00000, 0x300000, "mmio_hi"),
    (0x37200000, 0x300000, "mmio_lo"),
    (subdata, 0x10000, "subdata"),
):
    a.map_region(base, size, name=name)

a.setData(
    0x367FFF00,
    bytes.fromhex(
        "37 93 75 54 35 6C 88 F8 D2 A2 5D AD BD 1D 46 13 7A 11 AF 13 1B 26 F6 69 BF F1 9B 62 81 F3 39 A1"
    ),
)
pos = 0x801000


def storage_read(uc, out, args):
    offset, address, length = args[1], args[2], min(0x10000, args[3])
    with open("teeos.bin", "rb") as rf:
        rf.seek(offset)
        a.mem_write(address, rf.read(length))
    print(f"{a.LR():#x} storage_read {offset:#x} {address:#x} {length:#x}")
    return 0


# Build both 64-bit operator vtables cleanly with create_vtable
a.create_vtable(0xFF10000, 0xFF10030, {0: storage_read}, slots=0x30, argc=4)
a.create_vtable(0xFF20000, 0xFF20030, {0x38: 0}, slots=0x30, argc=4)

a.skip_func(0x107158, name="get_boot_time", retval=0)


def log_buffer(uc, out, args):
    msg = a.read_cstring(args[0], 255)
    print(f"{a.LR():#x} log_buffer {msg!r}")
    return 0


a.hook(0x10A540, log_buffer, 4, False, name="log_buffer")


def get_operators(uc, out, args):
    name = a.read_cstring(args[0], 0x10)
    ptr = 0xFF10000 if "stor" in name else 0xFF20000
    print(f"{a.LR():#x} get_operators {args[0]:#x} ({name}) -> {ptr:#x}")
    return ptr


a.hook(0x135FB0, get_operators, 3, False, name="get_operators")


def malloc(uc, out, args):
    global pos
    tmp = pos
    pos += args[0]
    print(f"{a.LR():#x} malloc {args[0]:#x} -> {tmp:#x}")
    return tmp


a.hook(0x61FB0, malloc, 2, False, name="malloc")

print("-------")
load_encrypt_secure_img_to_ram = 0x134218
teeos_string = 0x175FC0
# a.setTrace(TraceOptions.TRACE_CODE | TraceOptions.TRACE_PC | TraceOptions.TRACE_DATA_READ | TraceOptions.TRACE_DATA_WRITE)
a.eFunc(load_encrypt_secure_img_to_ram, 0x135DA0, [teeos_string])
a.showTrace()
for reg in ("PC", "X0", "X1", "X2", "X3", "X4", "SP"):
    print(f"{reg}: {a.getReg(reg):#x}")
print(a.mem_read(a.getReg("X23"), 0x20).hex())
