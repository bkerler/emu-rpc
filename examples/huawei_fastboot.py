import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from Library.memory import memrange

from emulator import *
from unicorn.arm64_const import *
import os

path = ""
filename = os.path.join(path, "fastboot.bin")
fsize = os.stat(filename).st_size

stack = 0xC00000
subdata = 0xF00000
# pos = stack+0x20000
a = Emu(arch="aarch64", stack=stack, options={"fp_simd": True})
size = a.setMemoryFileData(filename, 0x0, 0x0, fsize)
a.setData(0xB00000, b"\x00" * 0x100000)
a.setData(0x800000, b"\x00" * 0x100000)
a.setData(0x37A00000, b"\x00" * 0x100000)
a.setData(0x37B00000, b"\x00" * 0x100000)
a.setData(0x37C00000, b"\x00" * 0x100000)
a.setData(0x37200000, b"\x00" * 0x100000)
a.setData(0x37300000, b"\x00" * 0x100000)
a.setData(0x37400000, b"\x00" * 0x100000)
a.setData(subdata, b"\x00" * 0x10000)
# 0x23F448
a.setData(
    0x367FFF00,
    bytes.fromhex(
        "37 93 75 54 35 6C 88 F8 D2 A2 5D AD BD 1D 46 13 7A 11 AF 13 1B 26 F6 69 BF F1 9B 62 81 F3 39 A1"
    ),
)
pos = 0x801000

for i in range(0x30):
    a.setData(0xFF10000 + (i * 8), int.to_bytes(0xFF10030 + (i * 8), 8, "little"))

for i in range(0x30):
    a.setData(0xFF20000 + (i * 8), int.to_bytes(0xFF20030 + (i * 8), 8, "little"))


def get_boot_time(uc, out, args):
    return 0


a.hook(0x107158, get_boot_time, 4, False)


def secboot(uc, out, args):
    return 0


a.hook(0xFF20068, secboot, 4, False)
"""
def get_teeos_shared_mem(uc, out, args):
    x0 = args[0]
    x1 = args[1]
    x2 = args[2]
    pc = uc.reg_read(UC_ARM64_REG_LR)
    print(f"{hex(pc)} get_teeos_shared_mem {hex(x0)} {hex(x1)} {hex(x2)}")
    return 0
a.hook(0x107158, get_teeos_shared_mem, 4, False)
"""


def log_buffer(uc, out, args):
    x0 = args[0]
    data = bytes(uc.mem_read(x0, 255))
    data = data[: data.find(b"\x00")]
    pc = uc.reg_read(UC_ARM64_REG_LR)
    print(f"{hex(pc)} log_buffer {data}")
    return 0


a.hook(0x10A540, log_buffer, 4, False)


def storage_read(uc, out, args):
    partname = args[0]
    offset = args[1]
    address = args[2]
    length = args[3]
    pc = uc.reg_read(UC_ARM64_REG_LR)
    with open("teeos.bin", "rb") as rf:
        rf.seek(offset)
        length = min(0x10000, length)
        data = rf.read(length)
        uc.mem_write(address, bytes(data))
    print(f"{hex(pc)} storage_read {hex(offset)} {hex(address)} {hex(length)}")
    return 0


a.hook(0xFF10030, storage_read, 4, False)


def get_operators(uc, out, args):
    X0 = args[0]  # length
    data = uc.mem_read(X0, 0x10)
    if b"stor" in data:
        ptr = 0xFF10000
    elif b"secboot" in data:
        ptr = 0xFF20000
    pc = uc.reg_read(UC_ARM64_REG_LR)
    print(f"{hex(pc)} get_operators {hex(X0)} {hex(ptr)}")
    uc.reg_write(UC_ARM64_REG_X0, ptr)
    return ptr


a.hook(0x135FB0, get_operators, 3, False)


def malloc(uc, out, args):
    global pos
    X0 = args[0]  # length
    tmp = pos
    pos += X0
    pc = uc.reg_read(UC_ARM64_REG_LR)
    print(f"{hex(pc)} malloc {hex(X0)} {hex(tmp)}")
    return tmp


a.hook(0x61FB0, malloc, 2, False)

print("-------")
load_encrypt_secure_img_to_ram = 0x134218

oemkey_ptr = subdata
outkey_ptr = subdata + 0x1000
teeos_data_ptr = subdata + 0x2000
prokey = bytes.fromhex(
    "37937554356C88F8D2A25DADBD1D46137A11AF131B26F669BFF19B6281F339A1"
)
teeos_string = 0x175FC0
# a.setData(oemkey_ptr, prokey[:16])
# a.setData(teeos_data_ptr, open("/media/bjk/Storage/kirin_dumps/ok/Honor7X_659/teeos.bin","rb").read(0x20000))
# a.setTrace(TraceOptions.TRACE_CODE | TraceOptions.TRACE_PC | TraceOptions.TRACE_DATA_READ | TraceOptions.TRACE_DATA_WRITE)
a.eFunc(load_encrypt_secure_img_to_ram, 0x135DA0, [teeos_string])  #
a.showTrace()
print("PC: " + hex(a.getReg(UC_ARM64_REG_PC)))
print("X0: " + hex(a.getReg(UC_ARM64_REG_X0)))
print("X1: " + hex(a.getReg(UC_ARM64_REG_X1)))
print("X2: " + hex(a.getReg(UC_ARM64_REG_X2)))
print("X3: " + hex(a.getReg(UC_ARM64_REG_X3)))
print("X4: " + hex(a.getReg(UC_ARM64_REG_X4)))
print("SP: " + hex(a.getReg(UC_ARM64_REG_SP)))
# print(a.mem_read(0xbfffb0,0x20).hex())
print(a.mem_read(a.getReg(UC_ARM64_REG_X23), 0x20).hex())
# print(a.mem_read(a.getReg(UC_ARM64_REG_X3),0x43).hex())
# print(a.mem_read(outkey_ptr,0x40).hex())
