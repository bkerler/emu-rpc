import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from emulator import *
import hashlib
import os
from binascii import hexlify
from unicorn.arm_const import *

passwd = b"Excitedstreet320"
http_passwd_digest = bytes(hashlib.sha256(passwd).hexdigest().lower(), "utf-8")
lan_hwaddr = b"C8:9E:43:49:73:A6"
http_username = b"admin"
stack = 400000


def load_file(filename):
    with open(filename, "rb") as rf:
        data = rf.read()
    return data


def elf_load(a, data):
    a.setData(0x10CB4, data[0xCB4 : 0xCB4 + 12244])  # .text
    a.setData(0x13C94, data[0x3C94 : 0x3C94 + 0x1230])  # .rodata
    """
    hdr,pentry = elf(data,filename).parse()
    for pe in pentry:
        print(f"type {pe.p_type}, flags{pe.p_flags}, offs {hex(pe.from_file)}, virt {hex(pe.virt_addr)}, phy {hex(pe.phy_addr)}, len{hex(pe.seg_file_len)}, mlen{hex(pe.seg_mem_len)}, align {pe.p_align}")
        if pe.p_type==1:
            if pe.p_flags in [5,6]:
                tmpmem=bytearray(b"\00"*pe.seg_mem_len)
                tmpmem[0:]=data[pe.from_file:pe.from_file+pe.seg_file_len]
                print(f"Allocating {hex(pe.seg_mem_len)} bytes at {hex(pe.virt_addr)} from file at {hex(pe.from_file)}.")
                a.setData(int(pe.virt_addr),bytearray(tmpmem))
    """


stack = 0x400000
pos = stack + 0x60000
a = Emu(arch="arm", mode="arm", stack=stack)
# a.setExtensionEnabled(VFP_ENABLED)
a.setData(stack, b"\x00" * 0x60000, True)
filename = (
    "/home/bjk/Projects/archive/netgear_telnet/research_new/usr/sbin/telnetenabled"
)
data = load_file(filename)
elf_load(a, data)


def strlength(data):
    for i in range(255):
        if data[i] == 0:
            return i


def cstring(uc, ptr):
    tmp = uc.mem_read(ptr, 255)
    length = strlength(tmp)
    srcdat = tmp[:length]
    return srcdat


indataptr = pos
indata = bytes.fromhex(
    "336d562afb6f59bee011865664f07ecece621e62b510991ecb0a9fc149ad2b98ce15da0f1fc890a9a1f950765279aa7e6218dcfdd1067a6bddbd260c742ac44fd2104add77dbf0623af2e9cd5365a79e2db624a69057bb78cb4ff081fd82824b7fc1e81a183df196e8e4ff3de6739919a1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7ea1f950765279aa7e"
)
pos += len(indata)
a.setData(indataptr, indata)


def sha256_to_lower(uc, out, args):
    print("Sha256")
    inhash = cstring(uc, args[0])
    print("sha256: " + hexlify(inhash).decode("utf-8"))
    dig = hashlib.sha256(inhash).digest()
    uc.mem_write(args[1], dig)
    return 0


a.hook(0x10E14, sha256_to_lower, 2, False)


def memset(uc, out, args):
    r0 = args[0]
    r1 = pack("<B", args[1])
    r2 = args[2]
    print(f"memset at {hex(r0)} char {hexlify(r1).decode('utf-8')} len {hex(r2)}")
    data = r1 * r2
    uc.mem_write(r0, data)
    return 0


a.hook(0x10C00, memset, 3, False)


def strcat(uc, out, args):
    dst = cstring(uc, args[0])
    src = cstring(uc, args[1])
    towrite = bytearray(dst + src + b"\x00")
    print(f"strcat: {src},{dst},{towrite}")
    try:
        uc.mem_write(args[0], bytes(towrite))
    except Exception as err:
        print(err)
    return len(towrite)


a.hook(0x10B28, strcat, 3, False)


def strlen(uc, out, args):
    src = cstring(uc, args[0])
    print(src)
    length = len(src)
    print(f"strlen: {src}, length {length}")
    return length


a.hook(0x10B4C, strlen, 1, False)


def memcmp(uc, out, args):
    print("Memcmp")
    src = uc.mem_read(args[0], args[2])
    dst = uc.mem_read(args[1], args[2])
    print(hexlify(src).decode("utf-8"))
    print(hexlify(dst).decode("utf-8"))
    return 0


a.hook(0x10C30, memcmp, 3, False)


def sub_11468(uc, out, args):
    print()


def acosNvramConfig_get(uc, out, args):
    global pos
    # breakpoint()
    label = cstring(uc, args[0]).decode("utf-8")
    print(f"acosNvramConfig_get: {label}")
    if label == "http_passwd_digest":
        loc = pos
        uc.mem_write(pos, http_passwd_digest + b"\x00")
        pos += len(http_passwd_digest) + 1
        return loc
    elif label == "http_username":
        loc = pos
        uc.mem_write(pos, http_username + b"\x00")
        pos += len(http_username) + 1
        return loc
    elif label == "lan_hwaddr":
        loc = pos
        uc.mem_write(pos, lan_hwaddr + b"\x00")
        pos += len(lan_hwaddr) + 1
        return loc


a.hook(0x10C60, acosNvramConfig_get, 2, False)

print("-------")
a.setTrace(
    TraceOptions.TRACE_CODE
    | TraceOptions.TRACE_DATA_READ
    | TraceOptions.TRACE_DATA_WRITE
)
end = 0x11758
a.eFunc(0x115BC, end, [indataptr, len(indata)])
a.showTrace()
x = a.getReg(UC_ARM_REG_R0)
# val=a.getData(addr=x,fmt='B',count=0xB0)
# x=a.getReg(UC_ARM_REG_R1)
# val2=a.getData(addr=x,fmt='B',count=0xB0)
# print(val)
# print(val2)
print(hex(x))  # 0x4018fc - 0x40190c
# val2=a.getData(addr=0x4018fc,fmt='B',count=0xB0)
# print(val2)
