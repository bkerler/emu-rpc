import json
import os
import sys
import threading
import time
from io import BytesIO

try:
    from elftools.elf.elffile import ELFFile
except ImportError:
    ELFFile = None
from unicorn import *
from unicorn.arm_const import UC_ARM_REG_CPSR
from struct import pack
from Library.architecture import TraceOptions
from Library.arm import arm
from Library.mips import mips
from Library.aarch64 import aarch64
from Library.utils import hexdump, Logger
from Library.x86 import x86
from Library.memory import Memory, PAGE_ALIGN, alignAddr
from Library.elf import elf

binja = False
ida = False
try:
    import ida_bytes
    import idaapi
    import idautils
    import idc
    from idaapi import get_func, visit_patched_bytes, ph, PLFM_ARM, PR_USE64
    from idc import (
        get_qword,
        get_bytes,
        read_selection_start,
        read_selection_end,
        here,
        get_item_size,
        GetDisasm,
        get_sreg,
        BADSEL,
        CIC_ITEM,
        set_color,
        get_segm_start,
        get_segm_end,
        get_screen_ea,
    )
    from idautils import XrefsTo, Heads

    print("IDA support enabled")
    ida = True
except ImportError:
    pass

try:
    import binaryninja as binaryninja

    print("Binja support enabled")
    binja = True
except ImportError:
    pass

if not binja and not ida:
    print("Generic support enabled")


TRACE_OFF = TraceOptions.TRACE_OFF
TRACE_DATA_READ = TraceOptions.TRACE_DATA_READ
TRACE_DATA_WRITE = TraceOptions.TRACE_DATA_WRITE
TRACE_CODE = TraceOptions.TRACE_CODE
TRACE_PC = TraceOptions.TRACE_PC
TRACE_PC_TO_FILE = TraceOptions.TRACE_PC_TO_FILE


class Emu(Logger):
    """Top-level emulator facade around the backend-specific helpers."""

    def __init__(
        self,
        arch: str,
        mode: str = "",
        options=None,
        stack=0xF000000,
        stacklen: int = 0x10000,
        coloring=False,
        logger=None,
    ):
        """Create an emulator instance.

        Usage:
            Emu(arch, mode="", options=None, stack=0xf000000, stacklen=0x10000, coloring=False, logger=None)
        """
        super().__init__(logger, self)
        arch, mode = self._normalize_arch_mode(arch, mode)
        ssize = stacklen // PAGE_ALIGN
        self.thumb = False
        self.pc = 0
        self.active = False
        self.last_execution_error = None
        self.last_execution_stop_reason = "not-started"
        self.last_execution_steps = 0
        self._uc = None
        self._invalid_memory_hook_engine = None
        self._memory_monitor_hook_engine = None
        self._code_hook_engine = None
        if arch == "x86":
            if mode in ["16", "32", "64"]:
                if options is None:
                    options = {"compiler": "gcc"}
                self.emu = x86(
                    mode=mode,
                    options=options,
                    coloring=coloring,
                    emu=self,
                    logger=logger,
                )
            else:
                raise ValueError("Wrong x86 mode, use 16, 32 or 64")
        elif arch == "arm":
            if mode in ["arm", "thumb"]:
                if options is None:
                    options = {"vfp": False}
                self.emu = arm(
                    mode=mode,
                    options=options,
                    coloring=coloring,
                    emu=self,
                    logger=logger,
                )
            else:
                raise ValueError("Wrong ARM mode, use arm or thumb")
        elif arch == "aarch64":
            self.emu = aarch64(
                mode=mode, options=options, coloring=coloring, emu=self, logger=logger
            )
        elif arch == "mips" and mode in [
            "32be",
            "32le",
            "64be",
            "64le",
            "micro",
            "3",
            "32R6",
        ]:
            self.emu = mips(
                mode=mode, options=options, coloring=coloring, emu=self, logger=logger
            )
        else:
            raise ValueError("Wrong architecture")

        self.emu.initData = self._initData
        self.memory = Memory(emu=self.emu, stack=stack, stacksize=ssize, arch=arch)
        self.memory.getOriginData = self._getOriginData
        self.dataFiles = []
        self.regs = []
        self.base = 0
        self.rf = None

    @staticmethod
    def _normalize_arch_mode(arch, mode):
        """Normalize legacy Unicorn arch/mode pairs into string names.

        Usage:
            _normalize_arch_mode(arch, mode)
        """
        if isinstance(arch, str):
            arch = arch.lower()
            aliases = {
                "x86_64": "x86",
                "amd64": "x86",
                "x64": "x86",
                "i386": "x86",
                "i686": "x86",
                "x86-64": "x86",
            }
            return aliases.get(arch, arch), mode

        legacy_modes = {
            (UC_ARCH_X86, UC_MODE_16): ("x86", "16"),
            (UC_ARCH_X86, UC_MODE_32): ("x86", "32"),
            (UC_ARCH_X86, UC_MODE_64): ("x86", "64"),
            (UC_ARCH_ARM, UC_MODE_ARM): ("arm", "arm"),
            (UC_ARCH_ARM, UC_MODE_THUMB): ("arm", "thumb"),
            (UC_ARCH_ARM64, UC_MODE_ARM): ("aarch64", "arm"),
            (UC_ARCH_MIPS, UC_MODE_MIPS32 | UC_MODE_BIG_ENDIAN): ("mips", "32be"),
            (UC_ARCH_MIPS, UC_MODE_MIPS32 | UC_MODE_LITTLE_ENDIAN): ("mips", "32le"),
            (UC_ARCH_MIPS, UC_MODE_MIPS64 | UC_MODE_BIG_ENDIAN): ("mips", "64be"),
            (UC_ARCH_MIPS, UC_MODE_MIPS64 | UC_MODE_LITTLE_ENDIAN): ("mips", "64le"),
            (UC_ARCH_MIPS, UC_MODE_MICRO): ("mips", "micro"),
            (UC_ARCH_MIPS, UC_MODE_MIPS3 | UC_MODE_LITTLE_ENDIAN): ("mips", "3"),
            (UC_ARCH_MIPS, UC_MODE_MIPS32R6 | UC_MODE_LITTLE_ENDIAN): ("mips", "32R6"),
        }
        normalized = legacy_modes.get((arch, mode))
        if normalized is None:
            raise ValueError(
                f"Unsupported Unicorn arch/mode pair: arch={arch}, mode={mode}"
            )
        return normalized

    def _normalize_stop_addr(self, stopAddr):
        """Normalize stop addresses for Unicorn and Thumb-mode loop checks.

        Usage:
            _normalize_stop_addr(stopAddr)
        """
        if stopAddr in (None, -1):
            return -1, -1
        if not self.thumb:
            return stopAddr, stopAddr
        return stopAddr & ~1, stopAddr | 1

    def set_breakpoints(self, breakpoints):
        """Register breakpoint addresses with the active backend.

        Usage:
            set_breakpoints(breakpoints)
        """
        self.emu.set_breakpoints(breakpoints)

    def set_base(self, baseaddr):
        """Store the base address used by file-backed loading helpers.

        Usage:
            set_base(baseaddr)
        """
        self.base = baseaddr

    def set_filename(self, filename, base, offset, length=None):
        """Load a file into the emulator, parsing ELF segments when possible.

        Usage:
            set_filename(filename, base, offset, length=None)
        """
        self.symbols = {}
        if not os.path.exists(filename):
            raise FileNotFoundError(f"Unknown filename: {filename}")
        filesize = os.stat(filename).st_size
        if length is None:
            length = filesize - offset
        with open(filename, "rb") as rf:
            rf.seek(offset)
            self.base = base
            self.rf = BytesIO(bytearray(rf.read(length)))

        # self.emu.GetDisasm = GetDisasm
        elfheader = elf(self.rf.read(), filename, logger=self.logger, emu=self.emu)
        if elfheader.header is not None:
            if ELFFile is not None:
                with open(filename, "rb") as elf_file:
                    e = ELFFile(elf_file)
                    for section in e.iter_sections():
                        if section.name == ".symtab":
                            symtab = e.get_section_by_name(".symtab")
                            for symbol in symtab.iter_symbols():
                                self.symbols[symbol.name] = symbol.entry.st_value
            else:
                self.print("pyelftools is not installed; ELF symbols are unavailable.")
            i = 0
            for entry in elfheader.memorylayout:
                self.print(entry)

            for entry in elfheader.memorylayout:
                start = entry.virt_start_addr
                end = entry.virt_end_addr
                name = "ID:%d" % i
                mlen = entry.file_end_addr - entry.file_start_addr
                if mlen != 0:
                    self.rf.seek(entry.file_start_addr)
                    data = self.rf.read(mlen)
                    self.print(
                        f"Setting up segment data: {hex(self.base + start)} - {hex(self.base + end)} -> {name}"
                    )
                    self.setData(start, data)
                i += 1
        else:
            self.rf.seek(0)
            self.setData(self.base, self.rf.read())

    def get_bytes(self, address, length):
        """Read file-backed bytes at a virtual address, zero-filling gaps.

        Usage:
            get_bytes(address, length)
        """
        file_offset = address - self.base
        file_size = len(self.rf.getbuffer())
        result = bytearray(length)
        read_start = max(file_offset, 0)
        read_end = min(file_offset + length, file_size)
        if read_start < read_end:
            self.rf.seek(read_start)
            data = self.rf.read(read_end - read_start)
            result[read_start - file_offset : read_start - file_offset + len(data)] = (
                data
            )
        return bytes(result)

    def eFunc(
        self, address=None, retAddr=None, args=None, force=False, DisablePatchRA=False
    ):
        """Emulate a function-like entry point and return the result register.

        Usage:
            eFunc(address=None, retAddr=None, args=None, force=False, DisablePatchRA=False)
        """
        if args is None:
            args = []
        self.emu_setup(stopAddr=retAddr, args=args, DisablePatchRA=DisablePatchRA)
        self.emulate(startAddr=address, stopAddr=retAddr)
        res = self.emu.getReg(self.emu.REG_RES)
        return res

    def _unpatch(self, from_ea, to_ea):
        """Restore original bytes for patched ranges when the backend supports it.

        Usage:
            _unpatch(from_ea, to_ea)
        """
        pass

    def skip_func(self, address: int, name: str = "", retval: int = 0):
        """Replace a function call with a Python stub that returns a fixed value.

        Usage:
            skip_func(address, name="", retval=0)
        """
        self.emu.skip_func(address=address, name=name, retval=retval)

    def _get_unpatched_qword(self, ea):
        """Read one original qword from the underlying analysis database.

        Usage:
            _get_unpatched_qword(ea)
        """
        return b""

    def _getOriginData(self, address, size):
        """Read original file-backed bytes for a mapped range.

        Usage:
            _getOriginData(address, size)
        """
        if self.rf is None:
            return b"\x00" * size
        res = b""
        for offset in range(0, size, 64):
            chunk_size = min(64, size - offset)
            self.unp_tmp = self.get_bytes(address + offset, chunk_size)
            if self.unp_tmp is None:
                for i in range(0, chunk_size, 8):
                    qword_size = min(8, chunk_size - i)
                    qword = self._get_unpatched_qword(address + offset + i)
                    res += pack("<Q", qword)[:qword_size]
            else:
                self._unpatch(address + offset, address + offset + chunk_size)
                res += self.unp_tmp
        return res[:size]

    def _initData(self):
        """Map queued memory regions and write deferred initialization data.

        Usage:
            _initData()
        """
        # data by values
        mapped = []
        for address, data, init in self.emu.data:
            if isinstance(data, int):
                data = int.to_bytes(data, self.emu.step, "little")
            startaddr = address // PAGE_ALIGN * PAGE_ALIGN
            endaddr = startaddr + (address % PAGE_ALIGN) + len(data)
            if endaddr % PAGE_ALIGN != 0:
                endaddr = endaddr // PAGE_ALIGN * PAGE_ALIGN
                endaddr += PAGE_ALIGN
            else:
                endaddr = endaddr // PAGE_ALIGN * PAGE_ALIGN
            for pos in range(startaddr, endaddr, PAGE_ALIGN):
                if pos not in mapped:
                    mapped.append((pos, PAGE_ALIGN))
        self.memory.mappedarea = self.memory.merge_memory_areas(mapped)
        del mapped
        for start, length in self.memory.mappedarea:
            self.print(f"Mapping {hex(start)}->{hex(length)}")
            self.memory.mem_map(start, length)

        for address, data, init in self.emu.data:
            if isinstance(data, int):
                data = int.to_bytes(data, self.emu.step, "little")
            size = len(data)
            if init:
                self.print(
                    f"Writing init data: Addr {hex(address)}, Size: {hex(size)}, Data: {self._getOriginData(address, size)[:min(size,32)].hex()}"
                    + "..."
                    if size > 32
                    else ""
                )
                self.emu.mem_write(address, self._getOriginData(address, size))
            try:
                self.print(
                    f"Writing init data: Addr {hex(address)}, Size: {hex(size)}, Data: {data[:min(len(data),32)].hex()}"
                    + "..."
                    if len(data) > 32
                    else ""
                )
                self.emu.mem_write(address, data)
            except Exception as err:
                self.print(f"Error init data: Addr {hex(address)}, Size: {hex(size)}")
                self.print(err)

        # data by memory dumps
        for filename, address, offset, filesize in self.dataFiles:
            with open(filename, "rb") as f:
                f.seek(offset)
                data = f.read(filesize)
            # map data
            addr = alignAddr(address)
            size = PAGE_ALIGN
            while addr + size < address + filesize:
                size += PAGE_ALIGN
            pos = 0
            mapped = False
            while size > 0:
                sz = min(0x100000, size)
                try:
                    # toDo: improve me for edge cases
                    for x in self.memory.mappedarea:
                        start = x[0]
                        max = x[0] + x[1]
                        if start <= addr + pos <= max:
                            if addr + pos + sz < max:
                                mapped = True
                                break
                    if not mapped:
                        self.memory.mem_map(addr + pos, sz)
                except Exception as err:
                    self.print(f"Error Alloc: Addr, Size: {hex(addr + pos)} {hex(sz)}")
                    self.print(err)
                    pass
                try:
                    self.emu.mem_write(address + pos, data[pos : pos + sz])
                except Exception as err:
                    self.print(f"Error MW: Addr, Size: {hex(address)}")
                    self.print(err)
                    pass
                size -= sz
                pos += sz

    def _is_thumb_ea(self, ea):
        """Return whether an ARM entry point should execute in Thumb mode.

        Usage:
            _is_thumb_ea(ea)
        """
        if ea & 1 == 1:
            return True
        return False

    # force Unicorne object to be created before emulating,
    # e.g. to have abilty access data
    def silentStart(self):
        """Create the backend engine without starting execution.

        Usage:
            silentStart()
        """
        self.emu.initEngine()

    def reset(self):
        """Reset the backend engine state.

        Usage:
            reset()
        """
        self.emu.reset()
        self._uc = None
        self._invalid_memory_hook_engine = None
        self._memory_monitor_hook_engine = None
        self._code_hook_engine = None

    def setData(self, address, data, init: bool = False):
        """Queue bytes or integers for memory initialization.

        Usage:
            setData(address, data, init=False)
        """
        if isinstance(data, int):
            data = int.to_bytes(
                data, 4 if self.emu.step in [2, 4] else self.emu.step, "little"
            )
        self.emu.setData(address, data, init)

    def set_mem_hook(self, memrange):
        """Register a memory range monitor.

        Usage:
            set_mem_hook(memrange)
        """
        self.memory.set_mem_hook(memoryrange=memrange)
        self._ensure_memory_monitor_hook()

    def _ensure_memory_monitor_hook(self):
        """Install the data-memory monitor once an engine and a watch exist.

        Usage:
            _ensure_memory_monitor_hook()
        """
        engine = self.emu.engine
        if engine is None:
            return
        self._uc = engine
        monitor_enabled = self.memory.memaddr is not None or self.emu.traceOptions & (
            TraceOptions.TRACE_DATA_READ | TraceOptions.TRACE_DATA_WRITE
        )
        if monitor_enabled and self._memory_monitor_hook_engine is not engine:
            engine.hook_add(
                UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE,
                self.memory.hook_monitor_mem,
            )
            self._memory_monitor_hook_engine = engine

    def break_n_jump(self, from_address: int, to_address: int):
        """Jump from one program counter value to another when hit.

        Usage:
            break_n_jump(from_address, to_address)
        """
        self.emu.break_n_jump(from_address=from_address, to_address=to_address)

    def break_n_read(
        self,
        address: int,
        register: int,
        length: int = None,
        register_length: int = None,
        name: str = "",
    ):
        """Log register or pointed-buffer contents when a PC is reached.

        Usage:
            break_n_read(address, register, length=None, register_length=None, name="")
        """
        self.emu.break_n_read(
            address=address,
            register=register,
            length=length,
            register_length=register_length,
            name=name,
        )

    def break_n_write(
        self,
        address: int,
        register: int = None,
        offset: int = None,
        data: (int, bytes) = None,
        name: str = "",
    ):
        """Install a write-style breakpoint action for a PC address.

        Usage:
            break_n_write(address, register=None, offset=None, data=None, name="")
        """
        self.emu.break_n_write(
            address=address, register=register, offset=offset, data=data, name=name
        )

    def break_n_run_code(self, address: int, func):
        """Run a Python callback when execution reaches a PC value.

        Usage:
            break_n_run_code(address, func)
        """
        self.emu.break_n_run_code(address=address, func=func)

    def hook(self, address, func, argc, balance: bool = False):
        """Replace a call target with a Python implementation.

        Usage:
            hook(address, func, argc, balance=False)
        """
        self.emu.hook(address=address, func=func, argc=argc, balance=balance)

    def setTrace(self, opt: TraceOptions):
        """Enable or clear trace flags on the backend.

        Usage:
            setTrace(opt)
        """
        self.emu.setTrace(opt=opt)
        self._ensure_memory_monitor_hook()

    def showTrace(self):
        """Print the in-memory trace log.

        Usage:
            showTrace()
        """
        self.emu.showTrace()

    def writeTrace(self, filename):
        """Write the in-memory trace log to disk.

        Usage:
            writeTrace(filename)
        """
        self.emu.writeTrace(filename)

    def showData(self, fmt: str, addr: int, count: int = 1, label=None):
        """Print formatted memory contents.

        Usage:
            showData(fmt, addr, count=1, label=None)
        """
        self.emu.showData(fmt=fmt, addr=addr, count=count, label=label)

    def showRegs(self):
        """Print the backend register dump.

        Usage:
            showRegs()
        """
        self.print(">>> regs:")
        self.print(self.regs_to_string())

    def regs_to_string(self):
        """Format the backend register dump as aligned text.

        Usage:
            regs_to_string()
        """
        data = self.emu.dumpRegs()
        info = ""
        i = 0
        for field in data:
            if i % 4 == 0:
                info += "\n"
            value = data[field]
            if isinstance(value, int):
                info += f"{field}: %08X " % value
            else:
                info += f"{field}:{value} "
            i += 1
        return info

    def dumpRegs(self):
        """Return the backend register dump as a dictionary.

        Usage:
            dumpRegs()
        """
        return self.emu.dumpRegs()

    def dumpSP(self):
        """Print the current stack contents using the backend formatter.

        Usage:
            dumpSP()
        """
        self.emu.dumpSP()

    def LR(self):
        """Return the backend link register value.

        Usage:
            LR()
        """
        return self.emu.LR()

    def PC(self):
        """Return the backend program counter value.

        Usage:
            PC()
        """
        return self.emu.PC()

    def stop(self):
        """Stop the currently running emulation session.

        Usage:
            stop()
        """
        self._uc.emu_stop()

    def setReg(self, reg, value):
        """Queue or write a register value.

        Usage:
            setReg(reg, value)
        """
        assert isinstance(
            value, int
        ), f"Register is not an integer value: {reg}, {value}"

        self.emu.setReg(reg, value)

    def getReg(self, reg):
        """Read a register from the active backend.

        Usage:
            getReg(reg)
        """
        return self.emu.getReg(reg=reg)

    def mem_map(self, address: int, size: int, perms: int = UC_PROT_ALL):
        """Map memory into the Unicorn engine.

        Usage:
            mem_map(address, size, perms=UC_PROT_ALL)
        """
        return self.emu.mem_map(address=address, size=size, perms=perms)

    def mem_read(self, address: int, length: int):
        """Read bytes from emulated memory.

        Usage:
            mem_read(address, length)
        """
        return self.emu.mem_read(address=address, length=length)

    def mem_hexdump(self, address: int, length: int):
        """Print a hexadecimal dump of emulated memory.

        Usage:
            mem_hexdump(address, length)
        """
        data = self.emu.mem_read(address, length)
        hexdump(address, data)

    def mem_write(self, address: int, data: bytes):
        """Write bytes into emulated memory.

        Usage:
            mem_write(address, data)
        """
        return self.emu.mem_write(address=address, data=data)

    def skip(self, address: int):
        """Skip one instruction when a PC value is reached.

        Usage:
            skip(address)
        """
        self.emu.skip(address)

    def setMemoryFileData(self, filename, base, offset=0, size: int = None):
        """Queue raw file data for mapping during initialization.

        Usage:
            setMemoryFileData(filename, base, offset=0, size=None)
        """
        with open(filename, "rb") as rf:
            rf.seek(offset)
            self.base = base
            self.rf = BytesIO(bytearray(rf.read(size)))
        if size is None:
            size = os.path.getsize(filename)
        if size == 0:
            self.print("file size is zero or file != found")
            return 0
        if size >= 0x100000:
            self.print("Filesize is larger than 0x100000, loading in segments")
            for pos in range(0, size, 0x100000):
                self.dataFiles.append(
                    (filename, base + pos, offset + pos, min(size - pos, 0x100000))
                )
        else:
            self.dataFiles.append((filename, base, offset, size))
        return size

    def emu_setup(self, stopAddr, args=None, DisablePatchRA=False):
        """Prepare the engine, stack, hooks, and arguments for execution.

        Usage:
            emu_setup(stopAddr, args=None, DisablePatchRA=False)
        """
        if args is None:
            args = []
        self.emu.logBuffer = []
        if self.emu.engine is None:
            self.emu.initEngine()
        self._uc = self.emu.engine

        # process arguments passing
        # A stop address of -1 means "no stop"; don't push it as a return address.
        ra = stopAddr if stopAddr not in (None, -1) else None
        self.memory.initStackAndArgs(RA=ra, args=args, DisablePatchRA=DisablePatchRA)

        # A second setup on the same engine must not register duplicate hooks:
        # each duplicate code hook replays Python breakpoints/altFunc callbacks
        # for one native instruction, which can consume scripted I/O twice.
        if self._invalid_memory_hook_engine is not self._uc:
            self._uc.hook_add(
                UC_HOOK_MEM_READ_UNMAPPED
                | UC_HOOK_MEM_WRITE_UNMAPPED
                | UC_HOOK_MEM_FETCH_UNMAPPED,
                self.memory.hook_mem_invalid,
            )
            self._invalid_memory_hook_engine = self._uc

        self._ensure_memory_monitor_hook()

        if self._code_hook_engine is not self._uc:
            self._uc.hook_add(UC_HOOK_CODE, self.emu.hook_code)
            self._code_hook_engine = self._uc

    def step(self, count=1, timeout=0, stopAddr=-1):
        """Execute one or more engine steps from the current PC.

        Usage:
            step(count=1, timeout=0, stopAddr=-1)
        """
        self.last_execution_error = None
        self.last_execution_stop_reason = "running"
        try:
            if self.active:
                engine_stop_addr, _ = self._normalize_stop_addr(stopAddr)
                self._uc.emu_start(
                    self.pc, engine_stop_addr, timeout=timeout, count=count
                )
                if self.emu.arch == UC_ARCH_ARM:
                    cpsr = self.emu.getReg(UC_ARM_REG_CPSR)
                    self.thumb = bool(cpsr & (1 << 5))
                self.pc = self.emu.getReg(self.emu.REG_PC)
                self.pc = self.pc | 1 if self.thumb else self.pc
                if self.memory.lock_detected:
                    self.active = False
                    self.last_execution_stop_reason = "repeated-memory-access"
                    return False
                self.last_execution_stop_reason = "step-complete"
            return True
        except UcError as e:
            self.print("#ERROR: %s (PC = %x)" % (e, self.emu.getReg(self.emu.REG_PC)))
            self.last_execution_error = str(e)
            self.last_execution_stop_reason = "error"
            return False

    def emulate(self, startAddr, stopAddr, timeout=0, count=1, max_steps=None):
        """Run the current engine until the stop address or an error is hit.

        Usage:
            emulate(startAddr, stopAddr, timeout=0, count=1, max_steps=None)
        """
        if max_steps is not None and max_steps < 0:
            raise ValueError("max_steps must be non-negative")
        self.thumb = self._is_thumb_ea(startAddr)
        self.pc = startAddr | 1 if self.thumb else startAddr
        self.active = True
        self.last_execution_error = None
        self.last_execution_stop_reason = "running"
        self.last_execution_steps = 0
        self.memory.reset_lock_detector()
        instruction_count = [0]
        count_hook = None
        if max_steps is not None:

            def count_instruction(uc, _address, _size, _user_data):
                if self.memory.lock_detected:
                    uc.emu_stop()
                else:
                    instruction_count[0] += 1

            count_hook = self._uc.hook_add(UC_HOOK_CODE, count_instruction)
        try:
            engine_stop_addr, public_stop_addr = self._normalize_stop_addr(stopAddr)
            while self.pc != public_stop_addr and self.active:
                if max_steps is not None and self.last_execution_steps >= max_steps:
                    self.last_execution_stop_reason = "step-limit"
                    return False
                if max_steps is not None:
                    instruction_count[0] = 0
                    step_count = min(max_steps - self.last_execution_steps, 10_000)
                else:
                    step_count = count
                if not self.step(
                    count=step_count, timeout=timeout, stopAddr=engine_stop_addr
                ):
                    if self.memory.lock_detected:
                        self.last_execution_steps += instruction_count[0]
                        self.last_execution_stop_reason = "repeated-memory-access"
                    else:
                        self.last_execution_steps += max(0, instruction_count[0] - 1)
                        self.last_execution_stop_reason = "error"
                    return False
                self.last_execution_steps += (
                    instruction_count[0] if max_steps is not None else 1
                )
            if self.pc == public_stop_addr:
                self.last_execution_stop_reason = "stop-address"
                return True
            self.last_execution_stop_reason = "stopped"
            return False
        except UcError as e:
            self.print("#ERROR: %s (PC = %x)" % (e, self.emu.getReg(self.emu.REG_PC)))
            self.last_execution_error = str(e)
            self.last_execution_stop_reason = "error"
            return False
        except KeyboardInterrupt:
            self.last_execution_stop_reason = "interrupted"
            return False
        finally:
            if count_hook is not None:
                self._uc.hook_del(count_hook)

    def eBlock(self, codeStart=None, codeEnd=None):
        """Emulate a code range and then print registers.

        Usage:
            eBlock(codeStart=None, codeEnd=None)
        """
        codeStart = codeStart | 1 if self._is_thumb_ea(codeStart) else codeStart
        self.emu_setup(stopAddr=codeEnd, args=[], DisablePatchRA=True)
        self.emulate(startAddr=codeStart, stopAddr=codeEnd, timeout=0, count=0)
        self.emu.showRegs()

    def eUntilAddress(self, startAddr, stopAddr, args=None, TimeOut=0, Count=0):
        """Emulate from one address until another, then print registers.

        Usage:
            eUntilAddress(startAddr, stopAddr, args=None, TimeOut=0, Count=0)
        """
        if args is None:
            args = []
        startAddr = startAddr | 1 if self._is_thumb_ea(startAddr) else startAddr
        self.emu_setup(stopAddr=stopAddr, args=args, DisablePatchRA=True)
        self.emulate(
            startAddr=startAddr, stopAddr=stopAddr, timeout=TimeOut, count=Count
        )
        self.emu.showRegs()

    def setTraceFilename(self, filename: str):
        """Set the output file used by PC-to-file tracing.

        Usage:
            setTraceFilename(filename)
        """
        self.emu.setTraceFilename(filename)


class BinjaEmu(Emu):
    """Binary Ninja-backed emulator loader."""

    def __init__(
        self,
        arch: str,
        mode: str = "",
        options=None,
        stack=0xF000000,
        ssize=3,
        coloring=False,
    ):
        """Create a Binary Ninja-backed emulator wrapper.

        Usage:
            BinjaEmu(arch, mode="", options=None, stack=0xf000000, ssize=3, coloring=False)
        """
        stacklen = ssize if ssize >= PAGE_ALIGN else ssize * PAGE_ALIGN
        super().__init__(
            arch, mode, options, stack, stacklen=stacklen, coloring=coloring
        )
        self.bv = None

    def set_filename(self, filename, base, offset, length=None):
        """Load a file through Binary Ninja and seed its sections into memory.

        Usage:
            set_filename(filename, base, offset, length=None)
        """
        self.bv = binaryninja.open_view(filename=filename)
        self.bv.rebase(address=base, force=True)
        if self.bv:
            self.print(
                f"Opened {self.bv.file.filename} which has {len(list(self.bv.functions))} functions"
            )
            for name in self.bv.sections:
                section = self.bv.sections[name]
                start = base + section.start
                end = base + section.end
                name = name
                data = self.bv.read(section.start, section.end - section.start)
                # if name in [".text",".data",".rodata"]:
                self.print(
                    f"Setting up segment data: {hex(start)}-{hex(end)} -> {name}"
                )
                self.setData(start, data)

    def get_bytes(self, address, length):
        """Read bytes from the Binary Ninja view.

        Usage:
            get_bytes(address, length)
        """
        data = self.bv.read(address, length)
        return data

    def __del__(self):
        """Close the Binary Ninja view on object destruction.

        Usage:
            __del__()
        """
        if self.bv is not None:
            self.bv.file.close()
        if "binaryninja" in globals():
            binaryninja.shutdown()


class IdaEmu(Emu):
    """IDA-backed emulator loader."""

    def __init__(
        self,
        arch: str,
        mode: str = "",
        options=None,
        stack=0xF000000,
        ssize=3,
        coloring=False,
    ):
        """Create an IDA-backed emulator wrapper.

        Usage:
            IdaEmu(arch, mode="", options=None, stack=0xf000000, ssize=3, coloring=False)
        """
        stacklen = ssize if ssize >= PAGE_ALIGN else ssize * PAGE_ALIGN
        super().__init__(
            arch, mode, options, stack, stacklen=stacklen, coloring=coloring
        )
        # Clear color if used before
        heads = Heads(get_segm_start(get_screen_ea()), get_segm_end(get_screen_ea()))
        for i in heads:
            set_color(i, CIC_ITEM, 0xFFFFFF)

        self.emu.GetDisasm = GetDisasm
        for s in idautils.Segments():
            start = idc.get_segm_start(s)
            end = idc.get_segm_end(s)
            name = idc.get_segm_name(s)
            data = ida_bytes.get_bytes(start, end - start)
            # if name in [".text",".data",".rodata"]:
            self.print(f"Setting up segment data: {hex(start)}-{hex(end)} -> {name}")
            self.setData(start, data)

        idc_breakpoints = []
        for idx in range(idc.get_bpt_qty()):
            addr = idc.get_bpt_ea(idx)
            if idc.get_bpt_attr(addr, idc.BPTATTR_FLAGS) & idc.BPT_ENABLED:
                idc_breakpoints.append(addr)
        self.emu.set_breakpoints(idc_breakpoints)

    def eFunc(self, address=None, retAddr=None, args=None, force=False):
        """Emulate the current or selected IDA function.

        Usage:
            eFunc(address=None, retAddr=None, args=None, force=False)
        """
        if args is None:
            args = []
        if address is None:
            address = here()
        func = get_func(address)
        if not "start_ea" in str(dir(func)):
            self.print("No start ea found, enforcing ea")
            force = True
        if retAddr is None:
            refs = [ref.frm for ref in XrefsTo(func.start_ea, 0)]
            if len(refs) != 0:
                retAddr = refs[0] + get_item_size(refs[0])
            else:
                self.print("Please offer the return address.")
                return
        if not force:
            address = func.start_ea
        address = address | 1 if self._is_thumb_ea(address) else address
        self.emu_setup(stopAddr=retAddr, args=args, DisablePatchRA=False)
        self.emulate(startAddr=address, stopAddr=retAddr)
        res = self.emu.getReg(self.emu.REG_RES)
        return res

    def _unpatch(self, from_ea, to_ea):
        """Restore original IDA bytes for patched ranges when requested.

        Usage:
            _unpatch(from_ea, to_ea)
        """
        if not self.emu.disablePatchedBytes:
            return
        if isinstance(self.unp_tmp, bytes):
            self.unp_tmp = bytearray(self.unp_tmp)

        def restore_byte(ea, file_offset, original, _patched):
            if file_offset == -1:
                return
            offset = ea - from_ea
            if isinstance(self.unp_tmp, bytearray):
                self.unp_tmp[offset] = original
            elif isinstance(self.unp_tmp, int):
                shift = offset * 8
                self.unp_tmp = (self.unp_tmp & ~(0xFF << shift)) | (original << shift)

        visit_patched_bytes(from_ea, to_ea, restore_byte)

    def get_bytes(self, address, length):
        """Read bytes from the IDA database.

        Usage:
            get_bytes(address, length)
        """
        return get_bytes(address, length)

    def _get_unpatched_qword(self, ea):
        """Read one original qword from the IDA database.

        Usage:
            _get_unpatched_qword(ea)
        """
        self.unp_tmp = get_qword(ea)
        self._unpatch(ea, ea + 8)
        return self.unp_tmp

    def _is_thumb_ea(self, ea):
        """Resolve Thumb state using IDA segment register metadata.

        Usage:
            _is_thumb_ea(ea)
        """
        if ph.id == PLFM_ARM:
            t = get_sreg(ea, "T")  # get T flag
            return t != BADSEL and t != 0
        else:
            return False

    def eBlock(self, codeStart=None, codeEnd=None):
        """Emulate the current or selected IDA range and print registers.

        Usage:
            eBlock(codeStart=None, codeEnd=None)
        """
        if codeStart is None:
            codeStart = read_selection_start()
        if codeEnd is None:
            codeEnd = read_selection_end()
        codeStart = codeStart | 1 if self._is_thumb_ea(codeStart) else codeStart
        self.emu_setup(stopAddr=codeEnd, args=[], DisablePatchRA=True)
        self.emulate(startAddr=codeStart, stopAddr=codeEnd, timeout=0, count=0)
        self.emu.showRegs()
