from colorama import Fore

# Tk is only needed by the optional GUI logger.  Keep the core emulation and
# RPC paths usable on headless Python installations where _tkinter is absent.
try:
    import tkinter as tk
    from tkinter import ttk
    from tkinter import scrolledtext
except ModuleNotFoundError:  # pragma: no cover - depends on the Python build
    tk = None
    ttk = None
    scrolledtext = None


class bcolors:
    """ANSI color escape codes used by legacy console helpers."""

    HEADER = "\033[95m"
    BLUE = "\033[94m"
    CYAN = "\033[96m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    WARNING = "\033[93m"
    FAIL = "\033[91m"
    ENDC = "\033[0m"
    BOLD = "\033[1m"
    UNDERLINE = "\033[4m"


def recover(a):
    """
    Convert the bytearray back into a string. However, modify the string so only
    ascii printable characters are there.

    Usage:
        recover(a)
    """
    b = []
    for c in a:
        if 0x7E >= c >= 0x20:  # only print ascii chars
            b.append(chr(c))
        else:  # all others just replace with '.'
            b.append(Fore.RED + "." + Fore.GREEN)
    ret = "".join(b)
    return ret


class Logger:
    """Small adapter that writes log messages to stdout or a Tk widget."""

    def __init__(self, logger=None, emu=None):
        """Create the logger wrapper.

        Usage:
            Logger(logger=None, emu=None)
        """
        self.logger = logger
        self.emu = emu

    def print(self, *args):
        """Emit one log line to the configured destination.

        Usage:
            print(*args)
        """
        owner = self.emu
        if owner is not None and getattr(owner, "quiet", False):
            logs = getattr(owner, "_logs", None)
            if logs is not None and owner is not self:
                logs.append(" ".join(str(a) for a in args))
            return
        if not self.logger:
            if hasattr(self.emu, "engine") and hasattr(self.emu.engine, "reg_read"):
                lr = self.emu.LR()
                pc = self.emu.PC()
                print(f"LR({hex(lr)})/PC({hex(pc)})->", *args)
            else:
                print(*args)
        else:
            if tk is None:
                print(*args)
                return
            self.logger.insert(tk.INSERT, *args)
            self.logger.insert(tk.INSERT, "\n")
            self.logger.see(tk.END)
            self.logger.update()

    def set_logger(self, logger=None, emu=None):
        """Replace the current logger target and emulator reference.

        Usage:
            set_logger(logger=None, emu=None)
        """
        self.logger = logger
        self.emu = emu


def hexdump(offset, data, cols=80):
    """
    This is the main function which prints everything.

    Usage:
        hexdump(offset, data, cols=80)
    """
    # print the header
    print(
        Fore.BLUE
        + "{:>6} | {:02X} {:02X} {:02X} {:02X} {:02X} {:02X} {:02X} {:02X} {:02X} {:02X} {:02X} {:02X} {:02X} {:02X} {:02X} {:02X} | {}".format(
            "Offset(h)", 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, "String"
        )
    )
    print("-" * cols + Fore.RESET)

    # formating string for each line
    print_string = (
        Fore.BLUE
        + "{:09X} | "
        + Fore.RESET
        + "{:02X} {:02X} {:02X} {:02X} {:02X} {:02X} {:02X} {:02X} {:02X} {:02X} {:02X} {:02X} {:02X} {:02X} {:02X} {:02X} "
        + Fore.GREEN
        + "| {}"
        + Fore.RESET
    )

    # break data up into 16 byte chunks
    size = 16
    buff = []
    line = [0] * size
    for i, char in enumerate(data):
        if i % size == 0 and i != 0:
            buff.append(line)
            line = [0] * size
            line[0] = char
        else:
            line[i % size] = char

            if i == len(data) - 1:
                buff.append(line)

    # print data out
    for i, line in enumerate(buff):
        print(
            print_string.format(
                offset + i * 16,
                line[0],
                line[1],
                line[2],
                line[3],
                line[4],
                line[5],
                line[6],
                line[7],
                line[8],
                line[9],
                line[10],
                line[11],
                line[12],
                line[13],
                line[14],
                line[15],
                recover(line),
            )
        )
