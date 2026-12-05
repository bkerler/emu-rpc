import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from emulator import *
from unicorn.arm_const import *

ctx = None

parser = argparse.ArgumentParser(description="Emulate Kirin 990 BootROM startup.")
parser.add_argument("firmware", type=Path, help="Kirin 990 BootROM image")
inputs = parser.parse_args()

a = Emu(arch="arm", mode="thumb", stack=0x5D3FC, options={"vfp": False})
a.set_filename(filename=inputs.firmware, base=0, offset=0)

# Timer
a.setData(0x20000, b"\x00" * 0x10000)
a.setData(0x40281000, b"\x00" * 0x1000)
a.setData(0x40282000, b"\x00" * 0x1000)
a.setData(0x4028E000, b"\x00" * 0x1000)
#
a.setData(0x4022A000, b"\x00" * 0x1000)
a.setData(0x4021B000, b"\x00" * 0x1000)
a.setData(0x4021C000, b"\x00" * 0x1000)
a.setData(0xBE102000, b"\x00" * 0x1000)

# Set init param
# Timer test
a.setData(0x4028E004, b"\x12\x34\x56\x78")
# Timer is inited
a.setData(0x4021B000, b"\x20\x00\x00\x00")
a.setData(0x4021B008, b"\x00")
a.setData(0x4021B40C, b"\x00\x00\x00\x80")
# Boot mode 0=Download, 1=Normal
a.setData(0x40285114, b"\x00")

a.setTrace(TraceOptions.TRACE_CODE | TraceOptions.TRACE_PC)


def timer_init(uc, _emu):
    r2 = uc.reg_read(UC_ARM_REG_R2)
    r3 = uc.reg_read(UC_ARM_REG_R3)
    uc.reg_write(UC_ARM_REG_R3, r2 + 4)


a.break_n_run_code(0x53A0, timer_init)


def uart_printf(uc, out, args):
    r0 = args[0]  # loglevel
    r1 = args[1]  # info
    pc = uc.reg_read(UC_ARM_REG_LR)
    data = bytes(uc.mem_read(r0, 255))
    data = data[: data.find(b"\x00")]
    print(f"{hex(pc)} uart_printf {data}")


a.hook(0xB41C, uart_printf, 3, False)


def download(uc, out, args):
    r0 = args[0]  # loglevel
    r1 = args[1]  # info
    pc = uc.reg_read(UC_ARM_REG_LR)
    print(f"{hex(pc)} download")
    reg = uc.reg_read(UC_ARM_REG_SP)
    print(f"SP:{hex(reg)}")
    spc = (0x427, 0, 0x913)
    data = b""
    for spval in spc:
        data += int.to_bytes(spval, 4, "little")
    uc.mem_write(0x5D3C8, data)
    spdata = a.mem_read(reg, 0x50)
    for i in range(0x50 // 4):
        print(
            f"SP: {hex(reg + i * 4)} {hex(int.from_bytes(spdata[i * 4:i * 4 + 4], byteorder='little'))}"
        )
    return 0x22000


a.hook(0x0, download, 3, False)

main = 0x49
# The download loop waits for input from peripherals this example does not model.
download_wait = 0x55A8
a.emu_setup(0x93C)
if not a.emulate(main, download_wait, max_steps=100_000):
    raise SystemExit(f"BootROM stopped at {a.PC():#x} ({a.last_execution_stop_reason})")
print(f"Reached the BootROM download wait at {a.PC():#x}")
print("---- below is the trace ----")
a.showTrace()
reg = a.getReg(UC_ARM_REG_SP)
print(f"SP:{hex(reg)}")
spdata = a.mem_read(reg, 0x50)
for i in range(0x50 // 4):
    print(
        f"SP: {hex(reg+i*4)} {hex(int.from_bytes(spdata[i*4:i*4+4], byteorder='little'))}"
    )
reg = a.getReg(UC_ARM_REG_R2)
print(f"R2:{hex(reg)}")
reg = a.getReg(UC_ARM_REG_R4)
print(f"R4:{hex(reg)}")
reg = a.getReg(UC_ARM_REG_R6)
print(f"R6:{hex(reg)}")
reg = a.getReg(UC_ARM_REG_R8)
print(f"R8:{hex(reg)}")
# a.showData('B', 0x1DA4, 0x20)
##reg=a.getReg(UC_ARM_REG_R0)
# reg=0x4021B008
# data=a.mem_read(reg,0x4)
# print(data)
# a.showData('B', reg, 33)
# 6530347de536625259cca0f4365727acd42a4ebb6abcb69ad7acb975d5e6c775
# print(reg)
# print(hex(a.getReg(UC_ARM_REG_R7)))
# a.showTrace()
