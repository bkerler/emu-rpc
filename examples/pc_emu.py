import argparse
import sys
from pathlib import Path

parser = argparse.ArgumentParser(
    description="Emulate the 32-bit FTLibMtkCore.dll with Qiling."
)
parser.add_argument(
    "dll", type=Path, help="FTLibMtkCore.dll build matching the hook addresses"
)
parser.add_argument("rootfs", type=Path, help="Qiling Windows x86 root filesystem")
inputs = parser.parse_args()

from qiling import Qiling
from qiling.const import QL_ARCH, QL_OS, QL_VERBOSE
from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from struct import unpack
from binascii import hexlify


class colors:
    if sys.stdout.isatty():
        BLUE = "\033[94m"
        GREEN = "\033[92m"
        YELLOW = "\033[93m"
        RED = "\033[91m"
        ENDC = "\033[0m"
        BOLD = "\033[1m"
        UNDERLINE = "\033[4m"
    else:
        HEADER = ""
        BLUE = ""
        GREEN = ""
        YELLOW = ""
        RED = ""
        ENDC = ""
        BOLD = ""
        UNDERLINE = ""


def dump_regs(ql: Qiling):
    regs = {
        "eax": ql.arch.regs.eax,
        "ebx": ql.arch.regs.ebx,
        "ecx": ql.arch.regs.ecx,
        "edx": ql.arch.regs.edx,
        "edi": ql.arch.regs.edi,
        "esi": ql.arch.regs.esi,
        "ebp": ql.arch.regs.ebp,
        "esp": ql.arch.regs.esp,
    }

    if not hasattr(dump_regs, "regs"):
        dump_regs.regs = regs

    rtn = ""

    # build string in order
    for reg in ("eax", "ebx", "ecx", "edx", "edi", "esi", "ebp", "esp"):
        val = "{}: {:08X}    ".format(reg.upper(), regs[reg])

        if regs[reg] != dump_regs.regs[reg]:
            rtn += colors.RED + val + colors.ENDC
        else:
            rtn += val

    dump_regs.regs = regs

    return rtn


def spaced_hex(data):
    return b" ".join(
        hexlify(data)[i : i + 2] for i in range(0, len(hexlify(data)), 2)
    ).decode("utf-8")


def disasm(count, ql: Qiling, address: int, size: int):
    buf = ql.mem.read(address, size)
    try:
        for i in md.disasm(buf, address):
            return "{:08X}\t{:08X}: {:24s} {:10s} {:16s}".format(
                count[0], i.address, spaced_hex(buf), i.mnemonic, i.op_str
            )
    except Exception:
        import traceback

        print(traceback.format_exc())


def trace(ql: Qiling):
    count = [0]
    ql.hook_code(trace_cb, count)


def trace_cb(ql: Qiling, address: int, size: int, count):
    rtn = "{:100s}".format(disasm(count, ql, address, size))
    """
    if args.reg:
        try:
            rtn += dump_regs(ql)
        except Exception:
            import traceback
            print(traceback.format_exc())
    """
    # print(rtn)
    """
    if address == 0x1008E3E4:
        ql.arch.regs.write("RAX", 0x100000)
        ql.arch.regs.write("RBX", 0x200000)
        ql.arch.regs.write("RCX", 0x10)
        ql.arch.regs.write("EBP", 0x300000)
        #ql.arch.regs.write("RCX",0x100000)
        #print(ql.arch.regs.read("RCX"))
    """
    if address == 0x1008E3D0:
        print(hex(ql.arch.regs.read("EBP")))
        print(hex(ql.arch.regs.read("ESP")))
    # print("PC:"+hex(address))
    count[0] += 1


def memset(ql):
    old_sp = ql.arch.regs.arch_sp
    a = ql.stack_read(0)
    eax = ql.stack_read(4)
    ebx = ql.stack_read(8)
    ecx = ql.stack_read(12)
    buf = bytearray()
    for i in range(ecx):
        buf.append(ebx)
    ql.mem.write(eax, bytes(buf))
    ql.arch.regs.eip = a
    ql.arch.regs.arch_sp = old_sp + (4 * 8 // 8)
    return ecx


def memcpy(ql):
    old_sp = ql.arch.regs.arch_sp
    a = ql.stack_read(0)
    eax = ql.stack_read(4)
    ebx = ql.stack_read(8)
    ecx = ql.stack_read(12)
    buf = ql.mem.read(ebx, ecx)
    ql.mem.write(eax, bytes(buf))
    ql.arch.regs.eip = a
    ql.arch.regs.arch_sp = old_sp + (4 * 8 // 8)
    return ecx


spos = 0x600000


def malloc(ql):
    global spos
    old_sp = ql.arch.regs.arch_sp
    a = ql.stack_read(0)
    eax = ql.stack_read(4)
    res = spos
    ql.arch.regs.eax = res
    spos += eax
    ql.arch.regs.eip = a
    ql.arch.regs.arch_sp = old_sp + (4 * 8 // 8)
    return res


def sha1_update(ql):
    old_sp = ql.arch.regs.arch_sp
    a = ql.stack_read(0)
    eax = ql.stack_read(4)
    ebx = ql.stack_read(8)
    ecx = ql.stack_read(12)
    data = ql.mem.read(eax, ebx)
    data2 = ql.mem.read(ql.arch.regs.ebp - 0x44, 0x10)
    data3 = ql.mem.read(ql.arch.regs.ebp - 0x34, 0x10)
    print("AES:" + data2.hex())
    print("IV:" + data3.hex())


def aes(ql):
    old_sp = ql.arch.regs.arch_sp
    a = ql.stack_read(0)
    eax = ql.stack_read(4)
    ebx = ql.stack_read(8)
    data = ql.mem.read(eax, ebx // 8)
    print("AES-Key:" + data.hex())


def aes_round(ql):
    old_sp = ql.arch.regs.arch_sp
    eax = ql.arch.regs.eax
    data = ql.mem.read(ql.arch.regs.ebp - 52, 0x10)
    print("AES-IV:" + data.hex())


def sha1init(ql):
    eax = ql.arch.regs.eax
    ebx = ql.arch.regs.ebx
    ecx = ql.arch.regs.ecx


ql = Qiling(
    [str(inputs.dll)],
    rootfs=str(inputs.rootfs),
    archtype=QL_ARCH.X86,
    ostype=QL_OS.WINDOWS,
    console=True,
    verbose=QL_VERBOSE.DEBUG,
)
md = Cs(CS_ARCH_X86, CS_MODE_32)
ql.mem.map(addr=0x10000, size=0x20000)
ql.mem.map(addr=0x100000, size=0x10000)
ql.mem.map(addr=0x200000, size=0x100000)
ql.mem.map(addr=0x300000, size=0x100000)
ql.mem.map(addr=0x400000, size=0x100000)
ql.mem.map(addr=0x500000, size=0x100000)
ql.mem.map(addr=0x600000, size=0x100000)
ql.arch.regs.write("EAX", 0x100000)
ql.arch.regs.write("EBX", 0x10)
ql.arch.regs.write("ECX", 0x200000)
ql.arch.regs.write("EDX", 0x0)
ql.arch.regs.write("EBP", 0x400000)
ql.arch.regs.write("ESP", 0x400000)
ql.arch.regs.write("ESI", 0x500000)
ql.mem.write(addr=0x100000, data=int.to_bytes(0x300000, 4, "little"))
ql.mem.write(addr=0x200000, data=int.to_bytes(0x301000, 4, "little"))
ql.mem.write(addr=0x400000, data=int.to_bytes(0x500000, 4, "little"))
ql.mem.write(addr=0x400168, data=int.to_bytes(0x500100, 4, "little"))
# run decryption function
trace(ql)
ql.hook_address(sha1_update, 0x1008E5F9)
ql.hook_address(memset, 0x100D8EB6)
ql.hook_address(memcpy, 0x100D8EB0)
ql.hook_address(malloc, 0x100D8EF8)
ql.hook_address(aes, 0x100CFC00)
ql.hook_address(aes_round, 0x100D00E0)
ql.run(begin=0x1008E3D0, end=0x1008E7E7)
# ql.run(0x1008DF40)
# aes key = be594eab795ccc85
# iv = 2016267766ad552b
