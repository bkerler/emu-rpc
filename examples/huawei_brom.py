import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from emu_rpc import Emu, TraceOptions

parser = argparse.ArgumentParser(description="Emulate Kirin 990 BootROM startup.")
parser.add_argument("firmware", type=Path, help="Kirin 990 BootROM image")
inputs = parser.parse_args()

a = Emu(arch="arm", mode="thumb", stack=0x5D3FC, options={"vfp": False})
a.set_filename(filename=inputs.firmware, base=0, offset=0)

# Peripheral / RAM windows (zero-mapped safely via Unicorn without large buffers)
for base, size, name in (
    (0x20000, 0x10000, "sram"),
    (0x40281000, 0x1000, "timer1"),
    (0x40282000, 0x1000, "timer2"),
    (0x4028E000, 0x1000, "timer_cfg"),
    (0x4022A000, 0x1000, "sysctrl"),
    (0x4021B000, 0x2000, "boot_regs"),
    (0xBE102000, 0x1000, "misc_mmio"),
):
    a.map_region(base, size, name=name)

# Set init params
a.write_u32(0x4028E004, 0x78563412)  # Timer test
a.write_u32(0x4021B000, 0x20)        # Timer is inited
a.write_u8(0x4021B008, 0x0)
a.write_u32(0x4021B40C, 0x80000000)
a.write_u8(0x40285114, 0x0)          # Boot mode 0=Download, 1=Normal

a.setTrace(TraceOptions.TRACE_CODE | TraceOptions.TRACE_PC)


def timer_init(uc, _emu):
    a.setReg("R3", a.getReg("R2") + 4)


a.break_n_run_code(0x53A0, timer_init)


def uart_printf(uc, out, args):
    msg = a.read_cstring(args[0], 255)
    print(f"{a.LR():#x} uart_printf {msg!r}")


a.hook(0xB41C, uart_printf, 3, False, name="uart_printf")


def download(uc, out, args):
    print(f"{a.LR():#x} download")
    for idx, spval in enumerate((0x427, 0, 0x913)):
        a.write_u32(0x5D3C8 + idx * 4, spval)
    print(a.format_sp(0x50)["formatted"])
    return 0x22000


a.hook(0x0, download, 3, False, name="download")

main = 0x49
# The download loop waits for input from peripherals this example does not model.
download_wait = 0x55A8
a.emu_setup(0x93C)
if not a.emulate(main, download_wait, max_steps=100_000):
    raise SystemExit(f"BootROM stopped at {a.PC():#x} ({a.last_execution_stop_reason})")
print(f"Reached the BootROM download wait at {a.PC():#x}")
print("---- below is the trace ----")
a.showTrace()
print(a.format_sp(0x50)["formatted"])
for reg in ("R2", "R4", "R6", "R8"):
    print(f"{reg}:{a.getReg(reg):#x}")
