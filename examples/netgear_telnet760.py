import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from emulator import *
import hashlib
from binascii import hexlify
from unicorn.arm_const import *

passwd = b"Excitedstreet320"
http_passwd_digest = bytes(hashlib.sha256(passwd).hexdigest().lower(), "utf-8")
lan_hwaddr = b"\xc8\x9e\x43\x49\x73\xa6"
http_username = b"admin"

"""
a = Emu(arch="arm", mode="arm", stack=0x200000, options={"vfp":True},coloring=True)
a.set_filename(filename="/home/bjk/Projects/netgear_telnet/research_new760/_RBR760-V6.3.2.4.img.extracted/squashfs-root-1/usr/sbin/telnetenable",
               base=0x56555000,offset=0)
"""
# a = IdaEmu(arch="arm", mode="arm", stack=0x200000, options={"vfp":True},coloring=True)

a = BinjaEmu(
    arch="arm", mode="arm", stack=0x200000, options={"vfp": True}, coloring=True
)
a.set_filename(
    filename="/home/bjk/Projects/netgear_telnet/research_new760/_RBR760-V6.3.2.4.img.extracted/squashfs-root-1/usr/sbin/telnetenable",
    base=0x56555000,
    offset=0,
)

a.setData(0x10000, b"\x00" * 0x20000, True)
# a.setData(0x56516000,b"\x00"*0x5000, True)
a.setData(0xC221000, b"\x00" * 0x1000, True)


def strlength(data):
    for i in range(255):
        if data[i] == 0:
            return i


def cstring(uc, ptr):
    tmp = uc.mem_read(ptr, 255)
    length = strlength(tmp)
    srcdat = tmp[:length]
    return srcdat


indataptr = 0x300000
a.setData(indataptr, b"\x00" * 0x1000, True)


def memset(uc, out, args):
    r0 = args[0]
    r1 = pack("<B", args[1])
    r2 = args[2]
    print(f"memset at {hex(r0)} char {hexlify(r1).decode('utf-8')} len {hex(r2)}")
    data = r1 * r2
    uc.mem_write(r0, data)
    return 0


a.hook(0x56555B2C, memset, 3, False)


def memmove(uc, out, args):
    try:
        r0 = args[0]
        r1 = args[1]
        r2 = args[2]
        data = uc.mem_read(r1, r2)
        uc.mem_write(r0, bytes(data))
        print(
            f"memmove dst({hex(r0)}) src({hex(r1)}) len({hex(r2)}) => data({data.hex()})"
        )
    except Exception as err:
        print("memmove Error:{err}")
    return 0


a.hook(0x56555A24, memmove, 3, False)


def strlcpy(uc, out, args):
    dst = cstring(uc, args[0])
    src = cstring(uc, args[1])
    towrite = bytearray(src + b"\x00")
    print(f"strlcpy: src({hex(args[1])}),dst({hex(args[0])}),towrite({towrite})")
    try:
        uc.mem_write(args[0], bytes(towrite))
    except Exception as err:
        print(err)
    return len(towrite)


a.hook(0x56555AE4, strlcpy, 3, False)


def strncpy(uc, out, args):
    dst = cstring(uc, args[0])
    src = cstring(uc, args[1])
    towrite = bytearray(src + b"\x00")
    print(f"strncpy: src({hex(args[1])}),dst({hex(args[0])}),towrite({towrite})")
    try:
        uc.mem_write(args[0], bytes(towrite))
    except Exception as err:
        print(err)
    return len(towrite)


a.hook(0x56555AF0, strncpy, 3, False)


def strlen(uc, out, args):
    src = cstring(uc, args[0])
    print(src)
    length = len(src)
    print(f"strlen: {src}, length {length}")
    return length


# a.hook(0x10B4C, strlen, 1, False)


def memcmp(uc, out, args):
    print("Memcmp")
    src = uc.mem_read(args[0], args[2])
    dst = uc.mem_read(args[1], args[2])
    print(hexlify(src).decode("utf-8"))
    print(hexlify(dst).decode("utf-8"))
    return 0


# a.hook(0x10C30, memcmp, 3, False)


def socket(uc, out, args):
    print("socket")
    return 0


a.hook(0x56555A84, socket, 3, False)


def ioctl(uc, out, args):
    print("ioctl")
    print(hex(args[2]))
    a.mem_write(args[2] + 0x12, lan_hwaddr)
    return 0


a.hook(0x56555A00, ioctl, 3, False)


def close(uc, out, args):
    print("Close")
    return 0


a.hook(0x56555BB0, close, 1, False)


def snprintf(uc, out, args):
    data = uc.mem_read(args[2], 0x100)
    datalen = strlength(data)
    data = data[:datalen]
    buffer1 = uc.mem_read(args[3], 0x80)
    blen = strlength(buffer1)
    buffer1 = buffer1[:blen]
    retval = data % buffer1
    try:
        uc.mem_write(args[0], bytes(retval))
        print(
            f"snprintf: Dst({hex(args[0])}), Src({hex(args[0])}), Data(\"{retval.decode('utf-8')}\")"
        )
    except Exception as err:
        print(f"snprintf: {err}")
    return len(retval)


a.hook(0x56555A30, snprintf, 4, False)


def read_file(uc, out, args):
    print("read_file")
    uc.reg_write(UC_ARM_REG_R0, 0xC221000)
    pad = (0x7F - len(http_passwd_digest)) * b"\x00"
    uc.mem_write(0xC221000, http_passwd_digest + pad)
    return 0xC221000


a.hook(0x56556FE4, read_file, 1, False)

a.break_n_read(
    address=0x56557650,
    register=UC_ARM_REG_R1,
    register_length=UC_ARM_REG_R2,
    name="md5_update(data)",
)
a.break_n_read(
    address=0x56557660,
    register=UC_ARM_REG_R1,
    register_length=UC_ARM_REG_R2,
    name="md5_final(hash)",
)
a.break_n_read(
    address=0x56557690,
    register=UC_ARM_REG_R1,
    register_length=UC_ARM_REG_R2,
    name="blowfish_key",
)
a.break_n_read(
    address=0x565576A4,
    register=UC_ARM_REG_R1,
    register_length=UC_ARM_REG_R3,
    name="blowfish_data",
)
"""
def ft(uc):
    r12=uc.reg_read(UC_ARM_REG_R12)
    lr = uc.reg_read(UC_ARM_REG_LR)
    print(f"R12:{hex(r12)} LR:{hex(lr)}")

a.break_n_run_code(address=0x56556214,func=ft)
"""
print("-------")
ambit_enable = 0x56557488
# a.setTrace(TraceOptions.TRACE_PC|TraceOptions.TRACE_CODE|TraceOptions.TRACE_DATA_READ | TraceOptions.TRACE_DATA_WRITE)
end = 0x565576C8
a.eFunc(ambit_enable, end, [indataptr])
# a.showTrace()
# r0=a.getReg(UC_ARM_REG_R0)
# r1=a.getReg(UC_ARM_REG_R1)
# r2=a.getReg(UC_ARM_REG_R2)
# print(hex(r0))
# print(hex(r1))
# print(hex(r2))
val = a.mem_read(indataptr, 0xF8)
print(val.hex())
# x=a.getReg(UC_ARM_REG_R6)
# val2=a.getData(addr=x,fmt='B',count=0xB0)
# print(val.decode('utf-8'))
# print(val2)
# print(hex(x))  #0x4018fc - 0x40190c
# val2=a.getData(addr=0x4018fc,fmt='B',count=0xB0)
# print(val2)
