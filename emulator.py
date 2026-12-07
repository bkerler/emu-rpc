import hashlib
import json
import os
import struct
import sys
import threading
import time
from collections import deque
from io import BytesIO
from pathlib import Path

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
from Library.memory import Memory, PAGE_ALIGN, alignAddr, map_missing_pages, memrange
from Library.elf import elf
from Library.registers import resolve_reg_name
from Library.sysregs import SysRegModel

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

if not binja and not ida and os.environ.get("EMU_RPC_VERBOSE") == "1":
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
        on_unmapped: str = None,
        quiet: bool = None,
    ):
        """Create an emulator instance.

        Usage:
            Emu(arch, mode="", options=None, stack=0xf000000, stacklen=0x10000, coloring=False, logger=None, on_unmapped=None, quiet=None)
        """
        super().__init__(logger, self)
        self.quiet = (
            bool(quiet)
            if quiet is not None
            else os.environ.get("EMU_RPC_QUIET") == "1"
        )
        arch, mode = self._normalize_arch_mode(arch, mode)
        ssize = stacklen // PAGE_ALIGN
        self._arch_name = arch
        self._mode_name = mode
        self.thumb = False
        self.pc = 0
        self.active = False
        self.last_execution_error = None
        self.last_execution_stop_reason = "not-started"
        self.last_execution_steps = 0
        self.last_sysreg_stop = None
        self._uc = None
        self._invalid_memory_hook_engine = None
        self._memory_monitor_hook_engine = None
        self._memory_monitor_hook_handle = None
        self._targeted_mem_hooks = {}
        self._code_hook_engine = None
        self._code_hook_handle = None
        self._targeted_code_hooks = {}
        self._logs = deque(maxlen=1000)
        opts_in = dict(options) if options is not None else {}
        if arch == "x86":
            if mode in ["16", "32", "64"]:
                if "compiler" not in opts_in:
                    opts_in["compiler"] = "gcc"
                self.emu = x86(
                    mode=mode,
                    options=opts_in,
                    coloring=coloring,
                    emu=self,
                    logger=logger,
                )
            else:
                raise ValueError("Wrong x86 mode, use 16, 32 or 64")
        elif arch == "arm":
            if mode in ["arm", "thumb"]:
                if "vfp" not in opts_in:
                    opts_in["vfp"] = False
                self.emu = arm(
                    mode=mode,
                    options=opts_in,
                    coloring=coloring,
                    emu=self,
                    logger=logger,
                )
            else:
                raise ValueError("Wrong ARM mode, use arm or thumb")
        elif arch == "aarch64":
            self.emu = aarch64(
                mode=mode, options=opts_in, coloring=coloring, emu=self, logger=logger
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
                mode=mode, options=opts_in, coloring=coloring, emu=self, logger=logger
            )
        else:
            raise ValueError("Wrong architecture")

        self.emu.initData = self._initData
        self.emu._on_code_target = self._register_targeted_code_hook
        self.memory = Memory(emu=self.emu, stack=stack, stacksize=ssize, arch=arch)
        self.memory.getOriginData = self._getOriginData
        effective_unmapped = on_unmapped or opts_in.get("on_unmapped", "auto_map")
        self.memory.set_unmapped_policy(effective_unmapped)
        sysreg_mode = opts_in.get("sysreg_mode") or opts_in.get("cp15") or "off"
        initial_sysregs = opts_in.get("sysregs") or opts_in.get("cp15_regs")
        self.sysregs = SysRegModel(
            self.emu.arch, mode=sysreg_mode, initial_regs=initial_sysregs
        )
        if not hasattr(self, "symbols") or self.symbols is None:
            self.symbols = {}
        self.regions = []
        self.region_names = {}
        self._snapshots = {}
        self._channels = {}
        self._blobs = {}
        self.dataFiles = []
        self.regs = []
        self.base = 0
        self.rf = None

    def print(self, *args):
        """Log a message into the ring buffer and forward to the parent logger.

        Usage:
            print(*args)
        """
        msg = " ".join(str(a) for a in args)
        if hasattr(self, "_logs"):
            self._logs.append(msg)
        if self.quiet:
            return
        super().print(*args)

    @property
    def engine(self):
        """Return the active Unicorn engine instance, or None before start.

        Usage:
            emu.engine
        """
        backend = self.__dict__.get("emu")
        if backend is None or backend is self:
            return None
        return getattr(backend, "engine", None)

    def ensure_started(self):
        """Ensure the underlying Unicorn engine is initialized and return it.

        Usage:
            ensure_started()
        """
        if self.emu.engine is None:
            self.silentStart()
        return self.emu.engine

    def resolve_reg(self, reg):
        """Resolve a register name (e.g. ``"r0"``, ``"cpsr"``) to its Unicorn id.

        Usage:
            resolve_reg("cpsr")
        """
        return self._resolve_reg(reg)

    def get_regs(self, names):
        """Read a mapping of named registers in one call.

        Usage:
            get_regs(["r0", "r1", "sp", "lr", "pc"])
        """
        return {name: self.getReg(name) for name in names}

    def set_regs(self, values: dict):
        """Write multiple named or constant registers in one call.

        Usage:
            set_regs({"sp": 0x3F0000, "lr": 0x3EFFF0})
        """
        for name, value in values.items():
            self.setReg(name, value)

    def add_code_hook(self, callback, begin: int = 1, end: int = 0):
        """Register a Unicorn UC_HOOK_CODE callback on the active engine.

        If ``begin`` is given without ``end``, hooks only that single address.

        Usage:
            handle = add_code_hook(callback, begin=0x1000)
        """
        uc = self.ensure_started()
        if begin != 1 and end == 0:
            end = begin
        return uc.hook_add(UC_HOOK_CODE, callback, begin=begin, end=end)

    def remove_hook(self, handle) -> None:
        """Remove a previously registered Unicorn hook handle.

        Usage:
            remove_hook(handle)
        """
        if handle is not None and self.emu.engine is not None:
            self.emu.engine.hook_del(handle)

    def sysreg_read(self, reg_spec, default: int = 0) -> int:
        """Read a shadowed system register by name or encoding tuple.

        Usage:
            sysreg_read("VBAR_EL3")
        """
        return self.sysregs.get_reg(reg_spec, default=default)

    def sysreg_write(self, reg_spec, value: int) -> None:
        """Write a shadowed system register by name or encoding tuple.

        Usage:
            sysreg_write("VBAR_EL3", 0x40000)
        """
        self.sysregs.set_reg(reg_spec, value)

    def attach_mmio(self, bank):
        """Attach a :class:`Library.mmio.MmioBank` to this emulator instance.

        Usage:
            emu.attach_mmio(bank)
        """
        bank.attach(self)
        self._mmio_bank = bank
        return bank

    def get_logs(self, tail: int = 200):
        """Return recent logged messages captured from this emulator instance.

        Usage:
            get_logs(tail=200)
        """
        if tail is None or tail <= 0:
            return list(self._logs)
        return list(self._logs)[-tail:]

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
        if not hasattr(self, "symbols") or self.symbols is None:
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
        self,
        address=None,
        retAddr=None,
        args=None,
        force=False,
        DisablePatchRA=False,
        max_steps=None,
    ):
        """Emulate a function-like entry point and return the result register.

        Usage:
            eFunc(address=None, retAddr=None, args=None, force=False, DisablePatchRA=False, max_steps=None)
        """
        if args is None:
            args = []
        address = self.resolve_addr(address) if isinstance(address, str) else address
        retAddr = self.resolve_addr(retAddr) if isinstance(retAddr, str) else retAddr
        self.emu_setup(stopAddr=retAddr, args=args, DisablePatchRA=DisablePatchRA)
        self.emulate(startAddr=address, stopAddr=retAddr, max_steps=max_steps)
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
        engine = self.emu.engine
        # 1. Zero-initialized explicit regions are mapped first via Unicorn
        # without allocating giant zero byte buffers or clobbering ROM overlays.
        for start, size, perms, name in self.regions:
            aligned_start = alignAddr(start)
            aligned_end = (start + size + PAGE_ALIGN - 1) & ~(PAGE_ALIGN - 1)
            aligned_size = aligned_end - aligned_start
            self.print(f"Mapping region {name or hex(aligned_start)}: {hex(aligned_start)}->{hex(aligned_size)}")
            newly_mapped = map_missing_pages(engine, aligned_start, aligned_size, perms)
            for mstart, msize in newly_mapped:
                self.memory.mapped[mstart] = msize
            if name:
                self.region_names[(aligned_start, aligned_end - 1)] = name

        # 2. Deduplicated page mapping for queued setData entries.
        page_intervals = []
        for address, data, _init in self.emu.data:
            if isinstance(data, int):
                data = int.to_bytes(data, self.emu.step, "little")
            if not data:
                continue
            startaddr = alignAddr(address)
            endaddr = (address + len(data) + PAGE_ALIGN - 1) & ~(PAGE_ALIGN - 1)
            page_intervals.append((startaddr, endaddr - startaddr))
        self.memory.mappedarea = self.memory.merge_memory_areas(page_intervals)
        for start, length in self.memory.mappedarea:
            self.print(f"Mapping {hex(start)}->{hex(length)}")
            newly_mapped = map_missing_pages(engine, start, length)
            for mstart, msize in newly_mapped:
                self.memory.mapped[mstart] = msize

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

        # 3. Data by memory dumps (keep per-segment open semantics).
        for filename, address, offset, filesize in self.dataFiles:
            with open(filename, "rb") as f:
                f.seek(offset)
                data = f.read(filesize)
            try:
                newly_mapped = map_missing_pages(engine, address, len(data))
                for mstart, msize in newly_mapped:
                    self.memory.mapped[mstart] = msize
            except Exception as err:
                self.print(f"Error Alloc: Addr, Size: {hex(address)} {hex(len(data))}")
                self.print(err)
            try:
                self.emu.mem_write(address, data)
            except Exception as err:
                self.print(f"Error MW: Addr, Size: {hex(address)}")
                self.print(err)

        # 4. Attach system-register model if enabled.
        # On AArch64, UC_HOOK_INTR + UC_HOOK_INSN_INVALID catches MRS/MSR
        # dynamically with zero UC_HOOK_CODE overhead; on ARM32 we also scan
        # loaded buffers for CP15 ops that Unicorn executes natively (e.g. MIDR).
        if self.sysregs.mode != "off":
            self.sysregs.attach(engine, emu=self)
            if self.emu.arch == UC_ARCH_ARM:
                if self.rf is not None:
                    raw_file = bytes(self.rf.getbuffer())
                    if raw_file:
                        self.sysregs.scan_code(engine, self.base, raw_file, emu=self)
                for address, data, _init in self.emu.data:
                    if isinstance(data, (bytes, bytearray)) and len(data) >= 4:
                        if any(data[:64]) or any(data):
                            self.sysregs.scan_code(engine, address, bytes(data), emu=self)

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
        self._uc = self.emu.engine

    def reset(self):
        """Reset the backend engine state.

        Usage:
            reset()
        """
        self.emu.reset()
        self._uc = None
        self._invalid_memory_hook_engine = None
        self._memory_monitor_hook_engine = None
        self._memory_monitor_hook_handle = None
        self._targeted_mem_hooks = {}
        self._code_hook_engine = None
        self._code_hook_handle = None
        self._targeted_code_hooks = {}
        self.sysregs._engine = None

    def map_region(
        self, start: int, size: int, name: str = "", perms: int = UC_PROT_ALL
    ):
        """Map a zero-initialized memory region safely without clobbering overlays.

        Usage:
            map_region(start, size, name="", perms=UC_PROT_ALL)
        """
        if isinstance(start, str):
            start = self.resolve_addr(start)
        aligned_start = alignAddr(start)
        aligned_end = (start + size + PAGE_ALIGN - 1) & ~(PAGE_ALIGN - 1)
        aligned_size = aligned_end - aligned_start
        self.regions.append((aligned_start, aligned_size, perms, name))
        if name:
            self.region_names[(aligned_start, aligned_end - 1)] = name
        if self.emu.engine is not None:
            newly_mapped = map_missing_pages(
                self.emu.engine, aligned_start, aligned_size, perms
            )
            for mstart, msize in newly_mapped:
                self.memory.mapped[mstart] = msize
        return (aligned_start, aligned_size)

    def mem_regions(self):
        """Return currently mapped memory regions with optional names and permissions.

        Usage:
            mem_regions()
        """
        engine = self.emu.engine
        if engine is None:
            return [
                {
                    "start": start,
                    "end": start + size - 1,
                    "size": size,
                    "perms": perms,
                    "name": name,
                }
                for start, size, perms, name in self.regions
            ]
        out = []
        for start, end, perms in sorted(engine.mem_regions()):
            label = ""
            for (rstart, rend), rname in self.region_names.items():
                if start <= rend and end >= rstart:
                    label = rname
                    break
            out.append(
                {
                    "start": start,
                    "end": end,
                    "size": end - start + 1,
                    "perms": perms,
                    "name": label,
                }
            )
        return out

    def set_unmapped_policy(self, policy: str):
        """Set how unmapped memory accesses behave ('auto_map', 'fault', 'log_and_map').

        Usage:
            set_unmapped_policy(policy)
        """
        self.memory.set_unmapped_policy(policy)

    @property
    def unmapped_events(self):
        """Return the list of recorded unmapped memory access events.

        Usage:
            emu.unmapped_events
        """
        return self.memory.unmapped_events

    def sysreg_state(self):
        """Return shadow system-register values and access counts.

        Usage:
            sysreg_state()
        """
        return self.sysregs.state()

    def install_sysreg_hooks(self, start: int, size: int):
        """Scan an already-mapped code range and attach targeted sysreg hooks.

        Usage:
            install_sysreg_hooks(start, size)
        """
        if self.emu.engine is None or self.sysregs.mode == "off":
            return (0, 0)
        raw = bytes(self.emu.engine.mem_read(start, size))
        return self.sysregs.scan_code(self.emu.engine, start, raw, emu=self)

    def setData(self, address, data, init: bool = False):
        """Write or queue bytes or integers for emulated memory.

        If the engine is already started, maps any missing pages and writes
        immediately in addition to recording the data for initialization.

        Usage:
            setData(address, data, init=False)
        """
        if isinstance(address, str):
            address = self.resolve_addr(address)
        if isinstance(data, int):
            data = int.to_bytes(
                data, 4 if self.emu.step in [2, 4] else self.emu.step, "little"
            )
        self.emu.setData(address, data, init)
        if self.emu.engine is not None and data:
            self.map_region(address, len(data))
            self.emu.engine.mem_write(address, bytes(data))

    def set_mem_hook(self, memrange):
        """Register a memory range monitor.

        Usage:
            set_mem_hook(memrange)
        """
        self.memory.set_mem_hook(memoryrange=memrange)
        self._ensure_memory_monitor_hook()

    def _ensure_memory_monitor_hook(self):
        """Install targeted or global memory hooks once an engine and watch exist.

        Usage:
            _ensure_memory_monitor_hook()
        """
        engine = self.emu.engine
        if engine is None:
            return
        self._uc = engine
        targeted_map = getattr(self, "_targeted_mem_hooks", None)
        if targeted_map is None:
            targeted_map = {}
            self._targeted_mem_hooks = targeted_map
        global_handle = getattr(self, "_memory_monitor_hook_handle", None)

        data_trace_enabled = bool(
            self.emu.traceOptions
            & (TraceOptions.TRACE_DATA_READ | TraceOptions.TRACE_DATA_WRITE)
        )
        if data_trace_enabled:
            # Upgrade any targeted hooks into one global monitor so events never fire twice.
            for handle in list(targeted_map.values()):
                try:
                    engine.hook_del(handle)
                except Exception:
                    pass
            targeted_map.clear()
            if self._memory_monitor_hook_engine is not engine:
                self._memory_monitor_hook_handle = engine.hook_add(
                    UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE,
                    self.memory.hook_monitor_mem,
                )
                self._memory_monitor_hook_engine = engine
            return

        if self._memory_monitor_hook_engine is engine and global_handle is not None:
            try:
                engine.hook_del(global_handle)
            except Exception:
                pass
            self._memory_monitor_hook_handle = None
            self._memory_monitor_hook_engine = None

        if self.memory.memaddr:
            for mr in self.memory.memaddr:
                key = id(mr)
                if key in targeted_map:
                    continue
                if mr.access == "R":
                    hook_type = UC_HOOK_MEM_READ
                elif mr.access == "W":
                    hook_type = UC_HOOK_MEM_WRITE
                else:
                    hook_type = UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE
                end_addr = mr.end if mr.end is not None else mr.start
                cb = (
                    self.memory.make_range_hook(mr)
                    if hasattr(self.memory, "make_range_hook")
                    else self.memory.hook_monitor_mem
                )
                targeted_map[key] = engine.hook_add(
                    hook_type, cb, begin=mr.start, end=end_addr
                )

    def _needs_global_code_hook(self) -> bool:
        """Return True if tracing or coloring requires a per-instruction global code hook.

        Usage:
            _needs_global_code_hook()
        """
        return bool(
            self.emu.coloring
            or (
                self.emu.traceOptions
                & (
                    TraceOptions.TRACE_PC
                    | TraceOptions.TRACE_PC_TO_FILE
                    | TraceOptions.TRACE_CODE
                )
            )
        )

    def _register_targeted_code_hook(self, address: int):
        """Attach a targeted UC_HOOK_CODE for one address when global hooking is off.

        Usage:
            _register_targeted_code_hook(address)
        """
        engine = self.emu.engine
        if engine is None or self._code_hook_engine is engine:
            return
        clean = address & ~1 if self.emu.arch == UC_ARCH_ARM else address
        if clean in self._targeted_code_hooks:
            return
        self._targeted_code_hooks[clean] = engine.hook_add(
            UC_HOOK_CODE, self.emu.hook_code, begin=clean, end=clean
        )

    def _sync_code_hooks(self):
        """Ensure either targeted code hooks or a global code hook are active.

        Usage:
            _sync_code_hooks()
        """
        engine = self.emu.engine
        if engine is None:
            return
        if self._needs_global_code_hook():
            for handle in list(self._targeted_code_hooks.values()):
                try:
                    engine.hook_del(handle)
                except Exception:
                    pass
            self._targeted_code_hooks.clear()
            if self._code_hook_engine is not engine:
                self._code_hook_handle = engine.hook_add(
                    UC_HOOK_CODE, self.emu.hook_code
                )
                self._code_hook_engine = engine
        else:
            if self._code_hook_engine is engine and self._code_hook_handle is not None:
                try:
                    engine.hook_del(self._code_hook_handle)
                except Exception:
                    pass
                self._code_hook_handle = None
                self._code_hook_engine = None
            for target in self.emu.all_code_targets():
                self._register_targeted_code_hook(target)

    def break_n_jump(self, from_address: int, to_address: int):
        """Jump from one program counter value to another when hit.

        Usage:
            break_n_jump(from_address, to_address)
        """
        from_address = self.resolve_addr(from_address) if isinstance(from_address, str) else from_address
        to_address = self.resolve_addr(to_address) if isinstance(to_address, str) else to_address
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
        address = self.resolve_addr(address) if isinstance(address, str) else address
        register = self._resolve_reg(register)
        if register_length is not None and isinstance(register_length, str):
            register_length = self._resolve_reg(register_length)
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
        address = self.resolve_addr(address) if isinstance(address, str) else address
        if register is not None:
            register = self._resolve_reg(register)
        self.emu.break_n_write(
            address=address, register=register, offset=offset, data=data, name=name
        )

    def break_n_run_code(self, address: int, func):
        """Run a Python callback when execution reaches a PC value.

        Usage:
            break_n_run_code(address, func)
        """
        address = self.resolve_addr(address) if isinstance(address, str) else address
        self.emu.break_n_run_code(address=address, func=func)

    def hook(self, address, func, argc, balance: bool = False, name: str = ""):
        """Replace a call target with a Python implementation.

        Usage:
            hook(address, func, argc, balance=False, name="")
        """
        if isinstance(address, str):
            if not name:
                name = address
            address = self.resolve_addr(address)
        self.emu.hook(address=address, func=func, argc=argc, balance=balance, name=name)

    def skip_funcs(self, targets, retval: int = 0):
        """Register fixed-return stubs for a list of addresses/names or a dict of targets.

        Usage:
            skip_funcs(targets, retval=0)
        """
        count = 0
        if isinstance(targets, dict):
            for key, val in targets.items():
                if isinstance(key, str):
                    addr = self.resolve_addr(key)
                    name = key
                else:
                    addr = int(key)
                    name = self.symbolize(addr) or f"stub_{addr:#x}"
                self.skip_func(addr, name=name, retval=int(val))
                count += 1
        else:
            for item in targets:
                if isinstance(item, str):
                    if item in self.symbols and self.symbols[item] is None:
                        continue
                    addr = self.resolve_addr(item)
                    name = item
                else:
                    addr = int(item)
                    name = self.symbolize(addr) or f"stub_{addr:#x}"
                self.skip_func(addr, name=name, retval=int(retval))
                count += 1
        return count

    def trap_func(self, address, name: str = "", argc: int = 4, capture=None):
        """Install a yielding trap hook that pauses emulation for host/RPC handling.

        Usage:
            trap_func(address, name="", argc=4, capture=None)
        """
        if isinstance(address, str):
            if not name:
                name = address
            address = self.resolve_addr(address)
        self.emu.trap_func(address=address, name=name, argc=argc, capture=capture)

    def resume_from_trap(
        self,
        retval: int = 0,
        stopAddr=-1,
        timeout: int = 0,
        count: int = 1,
        max_steps=None,
    ):
        """Return from the most recent trap hook with retval and resume execution.

        Usage:
            resume_from_trap(retval=0, stopAddr=-1, timeout=0, count=1, max_steps=None)
        """
        trap = self.emu.last_trap
        if trap is None:
            raise RuntimeError("No active trap to resume from")
        if self._uc is None:
            raise RuntimeError("Emulator engine is not initialized")
        self._uc.reg_write(self.emu.REG_RES, int(retval))
        self._uc.reg_write(self.emu.REG_SP, int(trap["resume_sp"]))
        resume_pc = int(trap["lr"])
        self.emu.last_trap = None
        return self.emulate(
            startAddr=resume_pc,
            stopAddr=stopAddr,
            timeout=timeout,
            count=count,
            max_steps=max_steps,
        )

    def create_vtable(
        self,
        table_addr: int,
        sentinel_base: int,
        handlers,
        ptr_cell: int = None,
        slots: int = None,
        argc: int = 5,
    ):
        """Populate a synthetic pointer table of sentinel stubs and bind callbacks.

        Usage:
            create_vtable(table_addr, sentinel_base, handlers, ptr_cell=None, slots=None, argc=5)
        """
        ptr_size = 8 if self.emu.step == 8 else 4
        pack_fmt = "<Q" if ptr_size == 8 else "<I"
        max_offset = max(handlers.keys(), default=0)
        slot_count = slots if slots is not None else (max_offset // ptr_size) + 1
        table = b"".join(
            struct.pack(pack_fmt, sentinel_base + ptr_size * n)
            for n in range(slot_count)
        )
        if self.emu.engine is not None:
            map_missing_pages(self.emu.engine, table_addr, len(table))
            self.mem_write(table_addr, table)
            if ptr_cell is not None:
                map_missing_pages(self.emu.engine, ptr_cell, ptr_size)
                self.mem_write(ptr_cell, struct.pack(pack_fmt, table_addr))
        else:
            self.setData(table_addr, table)
            if ptr_cell is not None:
                self.setData(ptr_cell, struct.pack(pack_fmt, table_addr))

        bound = {}
        for byte_offset, fn in handlers.items():
            target = sentinel_base + int(byte_offset)
            label = f"vtable+{byte_offset}"
            if callable(fn):
                self.hook(target, fn, argc, name=label)
            elif isinstance(fn, int):
                self.skip_func(target, name=label, retval=fn)
            bound[int(byte_offset)] = target
        return {
            "table_addr": table_addr,
            "sentinel_base": sentinel_base,
            "ptr_size": ptr_size,
            "slots": slot_count,
            "entries": bound,
        }

    def setTrace(self, opt: TraceOptions):
        """Enable or clear trace flags on the backend.

        Usage:
            setTrace(opt)
        """
        self.emu.setTrace(opt=opt)
        self._ensure_memory_monitor_hook()
        if hasattr(self, "_sync_code_hooks") and getattr(self, "_uc", None) is not None:
            try:
                self._sync_code_hooks()
            except AttributeError:
                pass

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
        self.active = False
        if self._uc is not None:
            self._uc.emu_stop()

    def _resolve_reg(self, reg) -> int:
        """Resolve a register name or constant for the active backend.

        Usage:
            _resolve_reg(reg)
        """
        return resolve_reg_name(self.emu.arch, self.emu.mode, reg)

    def setReg(self, reg, value):
        """Queue or write a register value (accepts name or Unicorn constant).

        Usage:
            setReg(reg, value)
        """
        assert isinstance(
            value, int
        ), f"Register is not an integer value: {reg}, {value}"
        resolved = self._resolve_reg(reg)
        self.emu.setReg(resolved, value)
        if self.emu.engine is not None:
            self.emu.engine.reg_write(resolved, value)

    def getReg(self, reg):
        """Read a register from the active backend (accepts name or Unicorn constant).

        Usage:
            getReg(reg)
        """
        resolved = self._resolve_reg(reg)
        return self.emu.getReg(reg=resolved)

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
        if isinstance(address, str):
            address = self.resolve_addr(address)
        return self.emu.mem_read(address=address, length=length)

    def format_hexdump(self, address: int, length: int) -> str:
        """Return a plain-text hexadecimal + ASCII dump of emulated memory.

        Usage:
            format_hexdump(address, length)
        """
        data = self.mem_read(address, length)
        if data is None:
            return ""
        lines = []
        raw = bytes(data)
        for offset in range(0, len(raw), 16):
            chunk = raw[offset : offset + 16]
            hex_part = " ".join(f"{b:02x}" for b in chunk)
            ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            lines.append(f"{address + offset:08x}  {hex_part:<47}  |{ascii_part}|")
        return "\n".join(lines)

    def format_sp(self, length: int = 0x50) -> dict:
        """Return structured and formatted stack words starting at SP.

        Usage:
            format_sp(length=0x50)
        """
        if self.emu.engine is None:
            return {"sp": None, "words": [], "formatted": ""}
        sp = self.emu.getReg(self.emu.REG_SP)
        word_size = 8 if self.emu.step == 8 else 4
        raw = self.mem_read(sp, length)
        words = []
        lines = [f">>> SP ({sp:#x})"]
        if raw is not None:
            for off in range(0, len(raw) - (word_size - 1), word_size):
                val = int.from_bytes(raw[off : off + word_size], "little")
                addr = sp + off
                words.append({"address": addr, "value": val})
                lines.append(f"   {addr:#x} = {val:#x}")
        return {"sp": sp, "words": words, "formatted": "\n".join(lines)}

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
        if isinstance(address, str):
            address = self.resolve_addr(address)
        return self.emu.mem_write(address=address, data=data)

    def read_int(self, address, width: int = 4, byteorder: str = "little", signed: bool = False) -> int:
        """Read an integer of width 1, 2, 4, or 8 bytes from emulated memory.

        Usage:
            read_int(address, width=4, byteorder="little", signed=False)
        """
        if width not in (1, 2, 4, 8):
            raise ValueError(f"Unsupported integer width: {width}")
        raw = self.mem_read(address, width)
        if raw is None or len(raw) < width:
            raise RuntimeError(f"Failed to read {width} bytes at {address!r}")
        return int.from_bytes(bytes(raw), byteorder=byteorder, signed=signed)

    def write_int(self, address, value: int, width: int = 4, byteorder: str = "little", signed: bool = False):
        """Write an integer of width 1, 2, 4, or 8 bytes to emulated memory.

        Usage:
            write_int(address, value, width=4, byteorder="little", signed=False)
        """
        if width not in (1, 2, 4, 8):
            raise ValueError(f"Unsupported integer width: {width}")
        blob = int(value).to_bytes(width, byteorder=byteorder, signed=signed)
        if self.emu.engine is None:
            self.setData(address, blob)
            return
        self.mem_write(address, blob)

    def read_u8(self, address) -> int:
        """Read an unsigned 8-bit integer from emulated memory.

        Usage:
            read_u8(address)
        """
        return self.read_int(address, 1)

    def read_u16(self, address, byteorder: str = "little") -> int:
        """Read an unsigned 16-bit integer from emulated memory.

        Usage:
            read_u16(address, byteorder="little")
        """
        return self.read_int(address, 2, byteorder=byteorder)

    def read_u32(self, address, byteorder: str = "little") -> int:
        """Read an unsigned 32-bit integer from emulated memory.

        Usage:
            read_u32(address, byteorder="little")
        """
        return self.read_int(address, 4, byteorder=byteorder)

    def read_u64(self, address, byteorder: str = "little") -> int:
        """Read an unsigned 64-bit integer from emulated memory.

        Usage:
            read_u64(address, byteorder="little")
        """
        return self.read_int(address, 8, byteorder=byteorder)

    def write_u8(self, address, value: int):
        """Write an unsigned 8-bit integer to emulated memory.

        Usage:
            write_u8(address, value)
        """
        self.write_int(address, value, 1)

    def write_u16(self, address, value: int, byteorder: str = "little"):
        """Write an unsigned 16-bit integer to emulated memory.

        Usage:
            write_u16(address, value, byteorder="little")
        """
        self.write_int(address, value, 2, byteorder=byteorder)

    def write_u32(self, address, value: int, byteorder: str = "little"):
        """Write an unsigned 32-bit integer to emulated memory.

        Usage:
            write_u32(address, value, byteorder="little")
        """
        self.write_int(address, value, 4, byteorder=byteorder)

    def write_u64(self, address, value: int, byteorder: str = "little"):
        """Write an unsigned 64-bit integer to emulated memory.

        Usage:
            write_u64(address, value, byteorder="little")
        """
        self.write_int(address, value, 8, byteorder=byteorder)

    def read_cstring(self, address, max_len: int = 256, encoding: str = "utf-8") -> str:
        """Read a NUL-terminated string from emulated memory without overflowing.

        Usage:
            read_cstring(address, max_len=256, encoding="utf-8")
        """
        raw = self.mem_read(address, max_len)
        if raw is None:
            return ""
        return bytes(raw).split(b"\x00", 1)[0].decode(encoding, "replace")

    def write_cstring(self, address, text: str, encoding: str = "utf-8"):
        """Write a NUL-terminated string to emulated memory.

        Usage:
            write_cstring(address, text, encoding="utf-8")
        """
        blob = text.encode(encoding) + b"\x00"
        if self.emu.engine is None:
            self.setData(address, blob)
            return len(blob)
        self.mem_write(address, blob)
        return len(blob)

    def mem_dump_file(self, address, length: int, path) -> dict:
        """Dump emulated memory directly to a host file and return its SHA-256.

        Usage:
            mem_dump_file(address, length, path)
        """
        addr = self.resolve_addr(address) if isinstance(address, str) else int(address)
        raw = self.mem_read(addr, length)
        if raw is None:
            raise RuntimeError(f"Failed to read {length} bytes from {addr:#x}")
        data = bytes(raw)
        out_path = Path(path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(data)
        return {
            "address": addr,
            "length": len(data),
            "path": str(out_path),
            "sha256": hashlib.sha256(data).hexdigest(),
        }

    def mem_load_file(self, address, path, offset: int = 0, length: int = None, map_pages: bool = True) -> dict:
        """Load raw bytes from a host file into emulated memory.

        Usage:
            mem_load_file(address, path, offset=0, length=None, map_pages=True)
        """
        addr = self.resolve_addr(address) if isinstance(address, str) else int(address)
        in_path = Path(path)
        with in_path.open("rb") as f:
            f.seek(offset)
            data = f.read() if length is None else f.read(length)
        if self.emu.engine is None:
            self.setData(addr, data)
        else:
            if map_pages:
                map_missing_pages(self.emu.engine, addr, len(data))
            self.mem_write(addr, data)
        return {
            "address": addr,
            "length": len(data),
            "path": str(in_path),
            "offset": offset,
            "sha256": hashlib.sha256(data).hexdigest(),
        }

    def mem_hash(self, address, length: int, algo: str = "sha256") -> dict:
        """Compute a cryptographic digest of emulated memory without returning raw bytes.

        Usage:
            mem_hash(address, length, algo="sha256")
        """
        addr = self.resolve_addr(address) if isinstance(address, str) else int(address)
        raw = self.mem_read(addr, length)
        if raw is None:
            raise RuntimeError(f"Failed to read {length} bytes from {addr:#x}")
        data = bytes(raw)
        h = hashlib.new(algo)
        h.update(data)
        return {"address": addr, "length": len(data), "algo": algo, "digest": h.hexdigest()}

    def mem_compare(self, address, path, offset: int = 0, length: int = None) -> dict:
        """Compare emulated memory against a host file slice and report diffs.

        Usage:
            mem_compare(address, path, offset=0, length=None)
        """
        addr = self.resolve_addr(address) if isinstance(address, str) else int(address)
        in_path = Path(path)
        with in_path.open("rb") as f:
            f.seek(offset)
            want = f.read() if length is None else f.read(length)
        raw = self.mem_read(addr, len(want))
        if raw is None:
            raise RuntimeError(f"Failed to read {len(want)} bytes from {addr:#x}")
        got = bytes(raw)
        diffs = 0
        first_diff = None
        for idx, (a_byte, b_byte) in enumerate(zip(got, want)):
            if a_byte != b_byte:
                diffs += 1
                if first_diff is None:
                    first_diff = idx
        return {
            "address": addr,
            "length": len(want),
            "match": diffs == 0 and len(got) == len(want),
            "diffs": diffs,
            "first_diff_offset": first_diff,
            "first_diff_address": (addr + first_diff) if first_diff is not None else None,
            "got_sha256": hashlib.sha256(got).hexdigest(),
            "want_sha256": hashlib.sha256(want).hexdigest(),
        }

    def add_symbols(self, symbols: dict):
        """Merge a name->address symbol dictionary into the emulator symbol table.

        Usage:
            add_symbols(symbols)
        """
        added = 0
        for name, addr in symbols.items():
            if addr is None:
                continue
            self.symbols[str(name)] = int(addr, 0) if isinstance(addr, str) else int(addr)
            added += 1
        return added

    def load_symbols(self, path) -> int:
        """Load symbols from a JSON dict/list or whitespace 'addr name' map file.

        Usage:
            load_symbols(path)
        """
        src = Path(path)
        text = src.read_text(encoding="utf-8")
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            return self.add_symbols(parsed)
        if isinstance(parsed, list):
            mapping = {}
            for item in parsed:
                if isinstance(item, dict) and "name" in item and "address" in item:
                    mapping[item["name"]] = item["address"]
            return self.add_symbols(mapping)
        mapping = {}
        for line in text.splitlines():
            parts = line.strip().split()
            if len(parts) >= 2 and not parts[0].startswith("#"):
                try:
                    addr = int(parts[0], 0)
                    mapping[parts[1]] = addr
                except ValueError:
                    try:
                        addr = int(parts[1], 0)
                        mapping[parts[0]] = addr
                    except ValueError:
                        continue
        return self.add_symbols(mapping)

    def resolve_addr(self, value) -> int:
        """Resolve an integer, hex string, or 'symbol[+offset]' expression to an address.

        Usage:
            resolve_addr(value)
        """
        if isinstance(value, int):
            return value
        if not isinstance(value, str):
            raise ValueError(f"Invalid address: {value!r}")
        expr = value.strip()
        try:
            return int(expr, 0)
        except ValueError:
            pass
        sign = 1
        if "+" in expr:
            sym_name, off_str = expr.split("+", 1)
        elif "-" in expr and not expr.startswith("-"):
            sym_name, off_str = expr.split("-", 1)
            sign = -1
        else:
            sym_name, off_str = expr, None
        sym_name = sym_name.strip()
        if sym_name not in self.symbols:
            raise ValueError(f"Unknown symbol or invalid address: {value!r}")
        base = self.symbols[sym_name]
        if off_str is not None:
            return base + sign * int(off_str.strip(), 0)
        return base

    def symbolize(self, address: int, max_offset: int = 0x4000) -> str | None:
        """Format an address as 'symbol+0xoff' if within max_offset of a known symbol.

        Usage:
            symbolize(address, max_offset=0x4000)
        """
        if address is None or not self.symbols:
            return None
        best_name = None
        best_delta = None
        for name, sym_addr in self.symbols.items():
            if sym_addr is None or sym_addr > address:
                continue
            delta = address - sym_addr
            if delta <= max_offset and (best_delta is None or delta < best_delta):
                best_name = name
                best_delta = delta
        if best_name is None:
            return None
        return best_name if best_delta == 0 else f"{best_name}+{best_delta:#x}"

    def channel_push(self, name: str, data: bytes) -> int:
        """Append bytes to a named host->guest FIFO channel.

        Usage:
            channel_push(name, data)
        """
        q = self._channels.setdefault(name, deque())
        q.append(bytes(data))
        return sum(len(chunk) for chunk in q)

    def channel_pop(self, name: str, max_len: int = None) -> bytes:
        """Pop up to max_len bytes (or the next queued chunk) from a named channel.

        Usage:
            channel_pop(name, max_len=None)
        """
        q = self._channels.get(name)
        if not q:
            return b""
        blob = q.popleft()
        if max_len is None or len(blob) <= max_len:
            return blob
        q.appendleft(blob[max_len:])
        return blob[:max_len]

    def channel_peek(self, name: str) -> dict:
        """Inspect queued chunks and byte counts for a named channel.

        Usage:
            channel_peek(name)
        """
        q = self._channels.get(name)
        if not q:
            return {"name": name, "chunks": 0, "total_bytes": 0}
        return {
            "name": name,
            "chunks": len(q),
            "total_bytes": sum(len(c) for c in q),
        }

    def blob_load(self, name: str, source) -> dict:
        """Register a host file or bytes object as a named blob for hooks.

        Usage:
            blob_load(name, source)
        """
        if isinstance(source, (bytes, bytearray)):
            data = bytes(source)
        else:
            data = Path(source).read_bytes()
        self._blobs[name] = data
        return {
            "name": name,
            "length": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }

    def snapshot_save(self, name: str) -> dict:
        """Save CPU context and all mapped memory contents under a snapshot name.

        Usage:
            snapshot_save(name)
        """
        engine = self.emu.engine
        if engine is None:
            raise RuntimeError("Cannot save snapshot before engine initialization")
        cpu_ctx = engine.context_save()
        mem_chunks = []
        total_bytes = 0
        for start, end, perms in sorted(engine.mem_regions()):
            size = end - start + 1
            mem_chunks.append((start, size, perms, bytes(engine.mem_read(start, size))))
            total_bytes += size
        self._snapshots[name] = {
            "cpu": cpu_ctx,
            "mem": mem_chunks,
            "pc": self.pc,
            "thumb": self.thumb,
            "active": self.active,
            "sysreg_shadow": dict(self.sysregs.shadow),
        }
        return {"name": name, "regions": len(mem_chunks), "total_bytes": total_bytes}

    def snapshot_restore(self, name: str) -> dict:
        """Restore CPU context and mapped memory from a previously saved snapshot.

        Usage:
            snapshot_restore(name)
        """
        snap = self._snapshots.get(name)
        if snap is None:
            raise KeyError(f"Unknown snapshot: {name}")
        engine = self.emu.engine
        if engine is None:
            raise RuntimeError("Cannot restore snapshot before engine initialization")
        for start, size, perms, data in snap["mem"]:
            map_missing_pages(engine, start, size, perms)
            engine.mem_write(start, data)
        engine.context_restore(snap["cpu"])
        self.pc = snap["pc"]
        self.thumb = snap["thumb"]
        self.active = snap["active"]
        self.sysregs.shadow = dict(snap["sysreg_shadow"])
        self.emu.last_trap = None
        self.last_sysreg_stop = None
        return {"name": name, "pc": self.PC(), "regions": len(snap["mem"])}

    def snapshot_list(self) -> list[str]:
        """List saved snapshot names.

        Usage:
            snapshot_list()
        """
        return sorted(self._snapshots.keys())

    def snapshot_delete(self, name: str) -> bool:
        """Delete a saved snapshot by name.

        Usage:
            snapshot_delete(name)
        """
        return self._snapshots.pop(name, None) is not None

    def disasm(self, address=None, count: int = 8) -> list[dict]:
        """Disassemble instructions starting at address (defaults to PC) using Capstone.

        Usage:
            disasm(address=None, count=8)
        """
        if self.emu.engine is None:
            return []
        try:
            import capstone
        except ImportError:
            return []
        if address is None:
            addr = self.PC()
        elif isinstance(address, str):
            addr = self.resolve_addr(address)
        else:
            addr = int(address)

        cs_arch = None
        cs_mode = None
        if self.emu.arch == UC_ARCH_ARM:
            cs_arch = capstone.CS_ARCH_ARM
            is_thumb = bool(self.emu.getReg(UC_ARM_REG_CPSR) & (1 << 5))
            cs_mode = capstone.CS_MODE_THUMB if is_thumb else capstone.CS_MODE_ARM
            addr &= ~1
        elif self.emu.arch == UC_ARCH_ARM64:
            cs_arch = capstone.CS_ARCH_ARM64
            cs_mode = capstone.CS_MODE_ARM
        elif self.emu.arch == UC_ARCH_X86:
            cs_arch = capstone.CS_ARCH_X86
            if self.emu.mode == UC_MODE_64:
                cs_mode = capstone.CS_MODE_64
            elif self.emu.mode == UC_MODE_16:
                cs_mode = capstone.CS_MODE_16
            else:
                cs_mode = capstone.CS_MODE_32
        elif self.emu.arch == UC_ARCH_MIPS:
            cs_arch = capstone.CS_ARCH_MIPS
            cs_mode = capstone.CS_MODE_MIPS32
            if self.emu.mode & UC_MODE_64:
                cs_mode = capstone.CS_MODE_MIPS64
            if self.emu.mode & UC_MODE_BIG_ENDIAN:
                cs_mode |= capstone.CS_MODE_BIG_ENDIAN
            else:
                cs_mode |= capstone.CS_MODE_LITTLE_ENDIAN
        if cs_arch is None:
            return []
        raw = self.mem_read(addr, count * 16)
        if raw is None:
            return []
        md = capstone.Cs(cs_arch, cs_mode)
        out = []
        for insn in md.disasm(bytes(raw), addr, count=count):
            out.append(
                {
                    "address": insn.address,
                    "symbol": self.symbolize(insn.address),
                    "bytes": insn.bytes.hex(),
                    "mnemonic": insn.mnemonic,
                    "op_str": insn.op_str,
                }
            )
        return out

    def inspect(self, disasm_count: int = 6, stack_bytes: int = 0x40, log_tail: int = 20) -> dict:
        """Return a structured post-mortem snapshot of execution state for AI/users.

        Usage:
            inspect(disasm_count=6, stack_bytes=0x40, log_tail=20)
        """
        pc = self.PC() if self.emu.engine is not None else None
        lr = None
        if self.emu.engine is not None:
            try:
                lr = self.LR()
            except Exception:
                lr = None
        return {
            "arch": self._arch_name,
            "mode": self._mode_name,
            "pc": pc,
            "pc_symbol": self.symbolize(pc) if pc is not None else None,
            "lr": lr,
            "lr_symbol": self.symbolize(lr) if lr is not None else None,
            "stop_reason": self.last_execution_stop_reason,
            "error": self.last_execution_error,
            "steps": self.last_execution_steps,
            "regs": self.dumpRegs() if self.emu.engine is not None else {},
            "stack": self.format_sp(stack_bytes) if self.emu.engine is not None else {},
            "disasm": self.disasm(pc, count=disasm_count) if pc is not None else [],
            "lock_detected": self.memory.lock_detected,
            "lock_address": self.memory.lock_detected_address,
            "lock_pc": self.memory.lock_detected_pc,
            "unmapped_events": list(self.memory.unmapped_events),
            "trap": self.emu.last_trap,
            "sysreg_stop": self.last_sysreg_stop,
            "sysregs": self.sysregs.state() if self.sysregs.mode != "off" else None,
            "hook_counts": dict(self.emu.hook_counts),
            "logs": self.get_logs(tail=log_tail),
        }

    def apply_profile(self, profile) -> dict:
        """Apply a declarative board/target profile dictionary or JSON file.

        Usage:
            apply_profile(profile)
        """
        base_dir = Path.cwd()
        if isinstance(profile, (str, Path)):
            path = Path(profile)
            base_dir = path.parent
            cfg = json.loads(path.read_text(encoding="utf-8"))
        else:
            cfg = dict(profile)

        summary = {"regions": 0, "files": 0, "symbols": 0, "stubs": 0, "mem_values": 0}
        if "on_unmapped" in cfg:
            self.set_unmapped_policy(cfg["on_unmapped"])
        if "symbols" in cfg:
            syms = cfg["symbols"]
            if isinstance(syms, (str, Path)):
                sym_path = Path(syms)
                if not sym_path.is_absolute():
                    sym_path = base_dir / sym_path
                summary["symbols"] += self.load_symbols(sym_path)
            elif isinstance(syms, dict):
                summary["symbols"] += self.add_symbols(syms)

        for reg in cfg.get("regions", []):
            start = int(reg["start"], 0) if isinstance(reg["start"], str) else int(reg["start"])
            size = int(reg["size"], 0) if isinstance(reg["size"], str) else int(reg["size"])
            perms = int(reg.get("perms", UC_PROT_ALL))
            self.map_region(start, size, name=reg.get("name", ""), perms=perms)
            summary["regions"] += 1

        for fentry in cfg.get("files", []):
            fpath = Path(fentry["path"])
            if not fpath.is_absolute():
                fpath = base_dir / fpath
            base = self.resolve_addr(fentry["base"]) if isinstance(fentry["base"], str) else int(fentry["base"])
            offset = int(fentry.get("offset", 0), 0) if isinstance(fentry.get("offset", 0), str) else int(fentry.get("offset", 0))
            length = fentry.get("length")
            if isinstance(length, str):
                length = int(length, 0)
            if fentry.get("raw", False):
                self.mem_load_file(base, fpath, offset=offset, length=length)
            else:
                self.set_filename(str(fpath), base=base, offset=offset, length=length)
            summary["files"] += 1

        for mv in cfg.get("mem_values", []):
            addr = self.resolve_addr(mv["address"]) if isinstance(mv["address"], str) else int(mv["address"])
            if "hex" in mv:
                blob = bytes.fromhex(mv["hex"])
                if self.emu.engine is None:
                    self.setData(addr, blob)
                else:
                    self.mem_write(addr, blob)
            elif "cstring" in mv:
                self.write_cstring(addr, mv["cstring"])
            elif "u32" in mv:
                val = int(mv["u32"], 0) if isinstance(mv["u32"], str) else int(mv["u32"])
                self.write_u32(addr, val)
            elif "u64" in mv:
                val = int(mv["u64"], 0) if isinstance(mv["u64"], str) else int(mv["u64"])
                self.write_u64(addr, val)
            summary["mem_values"] += 1

        for stub_group in cfg.get("stubs", []):
            if isinstance(stub_group, dict) and "targets" in stub_group:
                retval = stub_group.get("retval", 0)
                if isinstance(retval, str):
                    retval = int(retval, 0)
                summary["stubs"] += self.skip_funcs(stub_group["targets"], retval=retval)
            elif isinstance(stub_group, dict) and "address" in stub_group:
                addr = self.resolve_addr(stub_group["address"])
                retval = stub_group.get("retval", 0)
                if isinstance(retval, str):
                    retval = int(retval, 0)
                self.skip_func(addr, name=stub_group.get("name", ""), retval=retval)
                summary["stubs"] += 1

        for reg_name, reg_val in cfg.get("regs", {}).items():
            val = self.resolve_addr(reg_val) if isinstance(reg_val, str) else int(reg_val)
            self.setReg(reg_name, val)

        for sysreg_name, sysreg_val in cfg.get("sysregs", {}).items():
            val = int(sysreg_val, 0) if isinstance(sysreg_val, str) else int(sysreg_val)
            self.sysregs.set_reg(sysreg_name, val)

        for stop_reg in cfg.get("stop_on_sysreg_write", []):
            self.sysregs.stop_on_write(stop_reg)

        for skip_addr in cfg.get("skips", []):
            self.skip(self.resolve_addr(skip_addr))

        for trap in cfg.get("traps", []):
            self.trap_func(
                trap["address"],
                name=trap.get("name", ""),
                argc=int(trap.get("argc", 4)),
                capture=trap.get("capture"),
            )

        return summary

    @classmethod
    def from_profile(cls, profile):
        """Construct and configure an Emu instance from a JSON profile or dict.

        Usage:
            Emu.from_profile(profile)
        """
        if isinstance(profile, (str, Path)):
            path = Path(profile)
            cfg = json.loads(path.read_text(encoding="utf-8"))
        else:
            cfg = dict(profile)
        stack = cfg.get("stack", 0xF000000)
        if isinstance(stack, str):
            stack = int(stack, 0)
        stacklen = cfg.get("stacklen", 0x10000)
        if isinstance(stacklen, str):
            stacklen = int(stacklen, 0)
        emu = cls(
            arch=cfg["arch"],
            mode=cfg.get("mode", ""),
            options=cfg.get("options"),
            stack=stack,
            stacklen=stacklen,
            coloring=cfg.get("coloring", False),
            on_unmapped=cfg.get("on_unmapped"),
        )
        emu.apply_profile(profile)
        return emu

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
        self._sync_code_hooks()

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

    def emulate(
        self,
        startAddr,
        stopAddr,
        timeout=0,
        count=1,
        max_steps=None,
        exact_steps=None,
    ):
        """Run the current engine until the stop address or an error is hit.

        Usage:
            emulate(startAddr, stopAddr, timeout=0, count=1, max_steps=None, exact_steps=None)
        """
        if self._uc is None:
            self.ensure_started()
        if max_steps is not None and max_steps < 0:
            raise ValueError("max_steps must be non-negative")
        startAddr = self.resolve_addr(startAddr) if isinstance(startAddr, str) else startAddr
        stopAddr = self.resolve_addr(stopAddr) if isinstance(stopAddr, str) else stopAddr
        self.thumb = self._is_thumb_ea(startAddr)
        self.pc = startAddr | 1 if self.thumb else startAddr
        self.active = True
        self.last_execution_error = None
        self.last_execution_stop_reason = "running"
        self.last_execution_steps = 0
        self.emu.last_trap = None
        self.last_sysreg_stop = None
        self.memory.reset_lock_detector()
        instruction_count = [0]
        count_hook = None
        # Exact per-instruction counting uses a global UC_HOOK_CODE, which is
        # ideal for small step budgets/tests; large budgets run natively in C
        # chunks via Unicorn's count parameter unless exact_steps=True.
        use_exact_count = (
            max_steps is not None
            and (
                exact_steps is True
                or (exact_steps is None and max_steps <= 50_000)
                or bool(self.emu.traceOptions)
            )
        )
        if use_exact_count:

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
                    chunk_cap = 10_000 if use_exact_count else 500_000
                    step_count = min(max_steps - self.last_execution_steps, chunk_cap)
                else:
                    step_count = count
                sysreg_before = (
                    self.sysregs.reads_count
                    + self.sysregs.writes_count
                    + self.sysregs.skipped_count
                )
                if not self.step(
                    count=step_count, timeout=timeout, stopAddr=engine_stop_addr
                ):
                    if self.memory.lock_detected:
                        self.last_execution_steps += (
                            instruction_count[0] if use_exact_count else step_count
                        )
                        self.last_execution_stop_reason = "repeated-memory-access"
                    else:
                        self.last_execution_steps += (
                            max(0, instruction_count[0] - 1) if use_exact_count else 0
                        )
                        self.last_execution_stop_reason = "error"
                    return False
                if use_exact_count:
                    self.last_execution_steps += instruction_count[0]
                elif max_steps is not None:
                    sysreg_after = (
                        self.sysregs.reads_count
                        + self.sysregs.writes_count
                        + self.sysregs.skipped_count
                    )
                    if sysreg_after > sysreg_before and self.pc != public_stop_addr and self.active:
                        self.last_execution_steps += 1
                    else:
                        self.last_execution_steps += step_count
                else:
                    self.last_execution_steps += 1
            if self.emu.last_trap is not None:
                self.last_execution_stop_reason = "hook-trap"
                return False
            if self.last_sysreg_stop is not None:
                self.last_execution_stop_reason = "sysreg-write"
                return False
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
