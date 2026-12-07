import os
import sys

from unicorn import *
from struct import pack, unpack, unpack_from, calcsize
from unicorn.arm64_const import *
from unicorn.arm_const import *
from binascii import hexlify

from Library.utils import Logger


class TraceOptions:
    """Trace flag constants used by the emulator backends."""

    TRACE_OFF = 0
    TRACE_DATA_READ = 1
    TRACE_DATA_WRITE = 2
    TRACE_CODE = 4
    TRACE_PC = 8
    TRACE_PC_TO_FILE = 16


def _getBit(value, offset):
    """Return one bit from an integer value.

    Usage:
        _getBit(value, offset)
    """
    mask = 1 << offset
    return 1 if (value & mask) > 0 else 0


try:
    import idc
    from idc import set_color, CIC_ITEM

    print("IDA coloring enabled")
    enablecolor = True
except ImportError:
    enablecolor = False
    pass


class BreakType:
    """Internal breakpoint type constants."""

    JUMP = 1
    READ = 2
    WRITE = 3
    CODE = 4


class BreakHandler:
    """Factory for lightweight breakpoint action descriptors."""

    def add(self, breaktype: int, address, **args):
        """Build a breakpoint descriptor object.

        Usage:
            add(breaktype, address, **args)
        """
        if breaktype == BreakType.JUMP:

            class jump:
                breaktype = BreakType.JUMP
                from_addr = 0
                to_addr = 0

                def __init__(self, from_addr: int, to_addr: int):
                    self.from_addr = from_addr
                    self.to_addr = to_addr

            for arg in args.items():
                if arg[0] == "to_address":
                    to_addr = arg[1]
                    return jump(from_addr=address, to_addr=to_addr)
        elif breaktype == BreakType.READ:

            class read:
                breaktype = BreakType.READ
                address = 0
                register = 0
                register_length = None
                name = ""
                length = None

                def __init__(
                    self,
                    address: int,
                    register: int,
                    name: str = "",
                    length: int = None,
                    register_length: int = None,
                ):
                    self.address = address
                    self.register = register
                    self.name = name
                    self.length = length
                    self.register_length = register_length

            register = 0
            name = ""
            length = None
            register_length = None
            for arg in args.items():
                if arg[0] == "register":
                    register = arg[1]
                if arg[0] == "name":
                    name = arg[1]
                if arg[0] == "length":
                    length = arg[1]
                if arg[0] == "register_length":
                    register_length = arg[1]
            return read(
                address=address,
                register=register,
                name=name,
                length=length,
                register_length=register_length,
            )
        elif breaktype == BreakType.WRITE:

            class write:
                breaktype = BreakType.WRITE
                address = 0
                register = 0
                offset = 0
                data = None
                name = ""

                def __init__(
                    self,
                    address: int,
                    register: int,
                    offset: int,
                    name: str = "",
                    data: (int, bytes) = None,
                ):
                    self.address = address
                    self.offset = offset
                    self.register = register
                    self.name = name
                    self.data = data

            register = 0
            name = ""
            data = None
            offset = None
            for arg in args.items():
                if arg[0] == "register":
                    register = arg[1]
                if arg[0] == "name":
                    name = arg[1]
                if arg[0] == "data":
                    data = arg[1]
                if arg[0] == "offset":
                    offset = arg[1]
            return write(
                address=address, register=register, offset=offset, name=name, data=data
            )
        elif breaktype == BreakType.CODE:

            class runcode:
                breaktype = BreakType.CODE
                code = None
                address = 0

                def __init__(self, address: int, code):
                    self.address = address
                    self.code = code

            code = None
            for arg in args.items():
                if arg[0] == "code":
                    code = arg[1]
            return runcode(address=address, code=code)

        return None


class architecture(Logger):
    """Base class shared by all Unicorn-backed architecture helpers."""

    step = 0
    pack_fmt = "<I"
    REG_PC = None
    REG_SP = None
    REG_RA = 0
    REG_RES = None
    REG_ARGS = []
    mode = None
    options = {}
    arch = None
    engine = None
    regs = []
    data = []
    logBuffer = []
    traceOptions = TraceOptions.TRACE_CODE
    disablePatchedBytes = False
    altFunc = {}
    skip_pc = set()
    jump_addr = {}

    def __init__(self, logger, emu):
        """Initialize backend state and trace bookkeeping.

        Usage:
            architecture(logger, emu)
        """
        super().__init__(logger, emu)
        self.traceFilename = None
        self.traceOptions = 0
        self.coloring = False
        self.GetDisasm = None
        self._initRegs()
        # Get all breakpoints set in ida
        self.breakpoints = []
        # Shadow class-level mutable containers so each instance is isolated
        self.regs = []
        self.data = []
        self.altFunc = {}
        self.skip_pc = set()
        self.jump_addr = {}
        self.logBuffer = []
        self.hook_counts = {}
        self.hook_names = {}
        self.trap_funcs = {}
        self.last_trap = None
        self._on_code_target = None

    def _notify_code_target(self, address: int):
        """Notify the owning Emu that a specific PC needs a code hook.

        Usage:
            _notify_code_target(address)
        """
        if callable(self._on_code_target):
            self._on_code_target(address)

    def _init(self):
        """Apply deferred register initialization.

        Usage:
            _init()
        """
        self._initRegs()

    def set_breakpoints(self, breakpoints):
        """Store breakpoint addresses for the code hook.

        Usage:
            set_breakpoints(breakpoints)
        """
        for breakpoint in breakpoints:
            self.breakpoints.append(breakpoint)
            self._notify_code_target(breakpoint)

    def _create(self):
        """Create the Unicorn engine instance for this backend.

        Usage:
            _create()
        """
        uc = Uc(self.arch, self.mode)
        if "cpu" in self.options:
            uc.ctl_set_cpu_model(self.options["cpu"])
        self.engine = uc
        self._init()

    def _initRegs(self):
        """Initialize backend registers from deferred values.

        Usage:
            _initRegs()
        """
        raise NotImplementedError("_initRegs() is not implemented for this backend")

    def _showRegs(self):
        """Display registers for interactive backends.

        Usage:
            _showRegs()
        """
        raise NotImplementedError("_showRegs() is not implemented for this backend")

    def dumpRegs(self):
        """Return a backend-specific register snapshot.

        Usage:
            dumpRegs()
        """
        raise NotImplementedError("dumpRegs() is not implemented for this backend")

    def dumpSP(self, length=0x50):
        """Display a backend-specific stack dump.

        Usage:
            dumpSP(length=0x50)
        """
        raise NotImplementedError("dumpSP() is not implemented for this backend")

    def LR(self):
        """Return the link register for the current backend.

        Usage:
            LR()
        """
        raise NotImplementedError("LR() is not implemented for this backend")

    def PC(self):
        """Return the program counter for the current backend.

        Usage:
            PC()
        """
        raise NotImplementedError("PC() is not implemented for this backend")

    def setData(self, address, data, init=False):
        """Queue bytes for deferred initialization.

        Usage:
            setData(address, data, init=False)
        """
        self.data.append((address, data, init))

    def map(self, address, size):
        """Map memory through the owning emulator memory helper.

        Usage:
            map(address, size)
        """
        self.emu.memory.mem_map(address, size)

    def setReg(self, reg, value):
        """Queue a deferred register write.

        Usage:
            setReg(reg, value)
        """
        self.regs.append((reg, value))

    def getReg(self, reg):
        """Read a backend register from the active engine.

        Usage:
            getReg(reg)
        """
        if self.engine is None:
            self.print("No engine enabled.")
            return
        return self.engine.reg_read(reg)

    def showRegs(self, *regs):
        """Print one or more register values.

        Usage:
            showRegs(*regs)
        """
        if self.engine is None:
            self.print("No engine enabled.")
            return
        [self.print("0x%x" % self.getReg(reg)) for reg in regs]

    def readStack(self, fmt, count):
        """Read stack values using a struct format string.

        Usage:
            readStack(fmt, count)
        """
        if self.engine is None:
            self.print("No engine enabled.")
            return
        stackData = []
        stackPointer = self.getReg(self.REG_SP)
        for i in range(count):
            dataSize = calcsize(fmt)
            data = self.engine.mem_read(stackPointer + i * dataSize, dataSize)
            st = unpack_from(fmt, data)
            stackData.append((stackPointer + i * dataSize, st[0]))
        return stackData

    def getstring(self, addr):
        """Read a NUL-terminated UTF-8 string from emulated memory.

        Usage:
            getstring(addr)
        """
        if self.engine is None:
            self.print("No engine enabled.")
            return b""
        data = bytearray()
        for i in range(256):
            t = self.engine.mem_read(addr + i, 1)
            if t == b"\x00":
                break
            data += t
        return data.decode("utf-8")

    def skip_func(self, address, name: str = "", retval=0):
        """Replace a call target with a fixed-return stub.

        Usage:
            skip_func(address, name="", retval=0)
        """

        def skip(uc, out, args):
            self.print(f"Skipping: {hex(address)}:{name}")
            return retval

        self.hook(address, skip, 8, False, name=name or f"stub_{address:#x}")

    def break_n_jump(self, from_address: int, to_address: int):
        """Jump to another PC when a given address is reached.

        Usage:
            break_n_jump(from_address, to_address)
        """
        if from_address in self.jump_addr:
            return False
        br = BreakHandler()
        pr = br.add(
            breaktype=BreakType.JUMP, address=from_address, to_address=to_address
        )
        self.jump_addr[from_address] = pr
        self._notify_code_target(from_address)
        return True

    def break_n_read(
        self,
        address: int,
        register: int,
        length: int = None,
        register_length: int = None,
        name: str = "",
    ):
        """Log a register or pointed buffer when a PC is reached.

        Usage:
            break_n_read(address, register, length=None, register_length=None, name="")
        """
        if address in self.jump_addr:
            return False
        br = BreakHandler()
        pr = br.add(
            breaktype=BreakType.READ,
            address=address,
            register=register,
            name=name,
            length=length,
            register_length=register_length,
        )
        self.jump_addr[address] = pr
        self._notify_code_target(address)
        return True

    def break_n_write(
        self,
        address: int,
        register: int = None,
        offset: int = None,
        data: (int, bytes) = None,
        name: str = "",
    ):
        """Install a write-style PC action descriptor.

        Usage:
            break_n_write(address, register=None, offset=None, data=None, name="")
        """
        if address in self.jump_addr:
            return False
        br = BreakHandler()
        pr = br.add(
            breaktype=BreakType.WRITE,
            address=address,
            register=register,
            name=name,
            offset=offset,
            data=data,
        )
        self.jump_addr[address] = pr
        self._notify_code_target(address)
        return True

    def break_n_run_code(self, address: int, func):
        """Run a Python callback when a PC is reached.

        Usage:
            break_n_run_code(address, func)
        """
        if address in self.jump_addr:
            return False
        br = BreakHandler()
        pr = br.add(breaktype=BreakType.CODE, address=address, code=func)
        self.jump_addr[address] = pr
        self._notify_code_target(address)
        return True

    def addTrace(self, logInfo):
        """Append one line to the in-memory trace log.

        Usage:
            addTrace(logInfo)
        """
        self.logBuffer.append(logInfo)

    def setTraceOptions(self, traceoptions: TraceOptions):
        """Replace the full trace mask.

        Usage:
            setTraceOptions(traceoptions)
        """
        self.traceOptions = traceoptions

    def setTraceFilename(self, filename: str):
        """Set the output file for PC tracing.

        Usage:
            setTraceFilename(filename)
        """
        self.traceFilename = filename
        if os.path.exists(self.traceFilename):
            os.remove(self.traceFilename)

    def setTrace(self, opt):
        """Enable or clear individual trace flags.

        Usage:
            setTrace(opt)
        """
        if opt != TraceOptions.TRACE_OFF:
            self.traceOptions |= opt
        else:
            self.traceOptions = TraceOptions.TRACE_OFF

    def showTrace(self):
        """Print the current trace log.

        Usage:
            showTrace()
        """
        logs = "\n".join(self.logBuffer)
        self.print(logs)

    def writeTrace(self, filename):
        """Write the current trace log to a file.

        Usage:
            writeTrace(filename)
        """
        logs = "\n".join(self.logBuffer)
        open(filename, "w").write(logs)
        self.print(f"Wrote trace to {filename}")

    def mem_read(self, address=0, length=0):
        """Read bytes from emulated memory.

        Usage:
            mem_read(address=0, length=0)
        """
        if self.engine is None:
            self.print("No engine enabled.")
            return None
        try:
            return bytearray(self.engine.mem_read(address, length))
        except Exception as err:
            if self.arch == UC_ARCH_ARM64:
                LR = self.reg_read(UC_ARM64_REG_LR)
            elif self.arch == UC_ARCH_ARM:
                LR = self.reg_read(UC_ARM_REG_LR)
            else:
                LR = None
            if LR:
                self.print(
                    f"mem_read (LR:{hex(LR)}) at offset {hex(address)}, length {hex(length)}, error {str(err)}"
                )
            else:
                self.print(
                    f"mem_read at {hex(address)}, length {hex(length)}, error {str(err)}"
                )
            return None

    def mem_write(self, address: int = 0, data: (bytes, int) = 0):
        """Write bytes or integers to emulated memory.

        Usage:
            mem_write(address=0, data=0)
        """
        if self.engine is None:
            self.print("No engine enabled.")
            return None
        try:
            if isinstance(data, int):
                data = int.to_bytes(data, self.step, "little")
            return self.engine.mem_write(address=address, data=data)
        except Exception as err:
            self.print(
                f"mem_write at {hex(address)}, data:{bytearray(data).hex()}, {str(err)}"
            )
            return None

    def mem_map(self, address=0, size=0, perms=UC_PROT_ALL):
        """Map memory into the Unicorn engine.

        Usage:
            mem_map(address=0, size=0, perms=UC_PROT_ALL)
        """
        if self.engine is None:
            self.print("No engine enabled.")
            return None
        return self.engine.mem_map(address=address, size=size, perms=perms)

    def reg_write(self, reg_id, value):
        """Write one backend register.

        Usage:
            reg_write(reg_id, value)
        """
        if self.engine is None:
            self.print("No engine enabled.")
            return None
        try:
            return self.engine.reg_write(reg_id=reg_id, value=value)
        except Exception as err:
            self.print(
                f"reg_write at {str(reg_id)}, {bytearray(value).hex()}, error {str(err)}"
            )
            return False

    def reg_read(self, reg_id):
        """Read one backend register.

        Usage:
            reg_read(reg_id)
        """
        if self.engine is None:
            self.print("No engine enabled.")
            return None
        try:
            return self.engine.reg_read(reg_id=reg_id)
        except Exception as err:
            self.print(f"reg_read at {str(reg_id)}, error {str(err)}")
            return False

    def getData(self, fmt, addr, count=1, label=None):
        """Return formatted memory contents.

        Usage:
            getData(fmt, addr, count=1, label=None)
        """
        dataSize = calcsize(fmt)
        if dataSize == 0:
            return None
        if count == 1:
            return unpack_from(fmt, self.mem_read(addr, dataSize))
        if label is not None:
            res = label + "=>["
        else:
            res = "["
        if fmt == "B":
            res += self.mem_read(addr, count).hex()
        else:
            for i in range(count):
                st = unpack_from(fmt, self.mem_read(addr + i * dataSize, dataSize))
                if i < count - 1:
                    if fmt != "B":
                        res += " " * 1
                res += hexlify(
                    (
                        b"".join(int.to_bytes(i, dataSize, "big") for i in st)
                        if type(st) == tuple
                        else b"".join(st)
                    )
                ).decode("utf-8")
                if i < count - 1:
                    if fmt != "B":
                        res += ","
        res += "]"
        return res

    def showData(self, fmt, addr, count=1, label=None):
        """Print formatted memory contents.

        Usage:
            showData(fmt, addr, count=1, label=None)
        """
        data = self.getData(fmt, addr, count, label)
        if type(data) == tuple:
            data = "".join(data)
        self.print(data)

    def showDump(self, addr, count=1, label=None):
        """Print a simple hexadecimal byte dump.

        Usage:
            showDump(addr, count=1, label=None)
        """
        data = self.mem_read(addr, count)
        info = ""
        if label is not None:
            info = label
        info += "["
        q = ""
        for c in data:
            q += "%02x " % c
        info += q
        info += "]"
        self.print(info)

    def initEngine(self):
        """Create and initialize the Unicorn engine on first use.

        Usage:
            initEngine()
        """
        if self.engine:
            return

        # create Unicorn engine and save
        self._create()
        if self.engine is not None:
            if self.arch == UC_ARCH_ARM64:
                if "fp_simd" in self.options and self.options["fp_simd"]:
                    self.print("Enabling ARMV8 FP/SIMD...")
                    regval = self.engine.reg_read(UC_ARM64_REG_CPACR_EL1)
                    regval |= (1 << 18) | (3 << 20)
                    self.engine.reg_write(UC_ARM64_REG_CPACR_EL1, regval)
            elif self.arch == UC_ARCH_ARM:
                if "vfp" in self.options and self.options["vfp"]:
                    self.print("Enabling ARMV7 VFP...")
                    regval = self.engine.reg_read(UC_ARM_REG_C1_C0_2)
                    regval |= 0xF << 20
                    self.engine.reg_write(UC_ARM_REG_C1_C0_2, regval)
                    self.engine.reg_write(UC_ARM_REG_FPEXC, 0x40000000)

            if self.initData:
                self.initData()

    def reset(self):
        """Discard the active Unicorn engine.

        Usage:
            reset()
        """
        self.print("reset")
        if self.engine:
            self.engine = None

    def initData(self):
        """Populate memory after the engine is created.

        Usage:
            initData()
        """
        raise NotImplementedError("No data setup callback was registered")

    def set_disablePatchedBytes(self, isDisable=True):
        """Toggle whether patched bytes should be ignored.

        Usage:
            set_disablePatchedBytes(isDisable=True)
        """
        self.disablePatchedBytes = isDisable

    def hook_code(self, uc, address, size, user_data):
        """Main Unicorn code hook used for tracing and hook dispatch.

        Usage:
            hook_code(uc, address, size, user_data)
        """
        global enablecolor
        pc = self.REG_PC
        sp = self.REG_SP
        rargs = self.REG_ARGS
        step = self.step
        ra = self.REG_RA

        if self.traceOptions & TraceOptions.TRACE_PC:
            self.print(f"PC: {hex(address)}")
        if (
            self.traceOptions & TraceOptions.TRACE_PC_TO_FILE
            and self.traceFilename is not None
        ):
            open(self.traceFilename, "a").write(hex(address) + "\n")
        if self.coloring and enablecolor:
            set_color(address, CIC_ITEM, 0x00FFE699)
        if address in self.breakpoints:
            self.dumpRegs()
            uc.emu_stop()
            return
        if self.traceOptions & TraceOptions.TRACE_CODE and callable(self.GetDisasm):
            self.addTrace(
                "### Trace Instruction at 0x%x, size = %u,  %s"
                % (address, size, self.GetDisasm(address))
            )
        if address in self.skip_pc:
            self.print(f"Skipping PC: {hex(address)}")
            uc.reg_write(pc, address + step)
            return

        if address in self.jump_addr:
            try:
                bh = self.jump_addr[address]
                if bh.breaktype == BreakType.JUMP:
                    self.print(
                        f"Skipping PC: {hex(address)}, jumping to {hex(bh.to_addr)}"
                    )
                    uc.reg_write(pc, bh.to_addr)
                    return
                elif bh.breaktype == BreakType.READ:
                    if bh.length is not None:
                        raddr = uc.reg_read(bh.register)
                        self.print(
                            f"Read Hook Ptr at PC: {hex(address)}, {bh.name} Len:{hex(bh.length)}) = {uc.mem_read(raddr, bh.length).hex()}"
                        )
                    elif bh.register_length is not None:
                        rlen = uc.reg_read(bh.register_length)
                        raddr = uc.reg_read(bh.register)
                        self.print(
                            f"Read Hook Ptr at PC: {hex(address)}, {bh.name} Len:{hex(rlen)} = {uc.mem_read(raddr, rlen).hex()}"
                        )
                    else:
                        self.print(
                            f"Read Hook at PC: {hex(address)}, {bh.name} = {hex(uc.reg_read(bh.register))}"
                        )
                elif bh.breaktype == BreakType.WRITE:
                    if bh.data is not None and (bh.register is not None or bh.offset is not None):
                        if bh.register is not None:
                            if isinstance(bh.data, (bytes, bytearray)):
                                reg_val = int.from_bytes(bh.data, "little")
                            else:
                                reg_val = int(bh.data)
                            uc.reg_write(bh.register, reg_val)
                        else:
                            if isinstance(bh.data, int):
                                uc.mem_write(
                                    bh.offset, int.to_bytes(bh.data, 4, "little")
                                )
                            else:
                                uc.mem_write(bh.offset, bh.data)
                            self.print(
                                f"Write Hook Ptr at PC: {hex(address)}, {bh.name} Address:{hex(bh.address)}) = {bh.data}"
                            )
                elif bh.breaktype == BreakType.CODE:
                    name = bh.code.__name__
                    self.print(f"Running {name} at PC: {hex(address)}")
                    before_pc = uc.reg_read(pc)
                    bh.code(uc, self.emu)
                    after_pc = uc.reg_read(pc)
                    if after_pc != before_pc:
                        return
            except Exception as err:
                self.print(f"HookCode Error at PC {hex(address)}: {err}")
        if address in self.trap_funcs:
            trap_cfg = self.trap_funcs[address]
            argc = trap_cfg["argc"]
            name = trap_cfg["name"]
            rsp = uc.reg_read(self.REG_SP)
            if ra == 0:
                ret_addr = unpack(self.pack_fmt, uc.mem_read(rsp, step))[0]
                next_sp = rsp + step
            else:
                ret_addr = uc.reg_read(ra)
                next_sp = rsp
            call_args = []
            for idx in range(argc):
                if idx < len(rargs):
                    call_args.append(int(uc.reg_read(rargs[idx])))
                else:
                    call_args.append(
                        int(
                            unpack(
                                self.pack_fmt,
                                uc.mem_read(next_sp + ((idx - len(rargs)) * step), step),
                            )[0]
                        )
                    )
            self.hook_counts[name] = self.hook_counts.get(name, 0) + 1
            captured = None
            capture = trap_cfg.get("capture")
            if capture is not None:
                captured = self._capture_trap_memory(uc, call_args, rsp, capture)
            self.last_trap = {
                "name": name,
                "address": address,
                "pc": address,
                "lr": int(ret_addr),
                "sp": int(rsp),
                "resume_sp": int(next_sp),
                "args": call_args,
                "capture": captured,
                "hits": self.hook_counts[name],
            }
            if self.emu is not None:
                self.emu.active = False
            uc.emu_stop()
            return
        if address in self.altFunc:
            func, argc, balance = self.altFunc[address]
            hook_label = self.hook_names.get(address) or getattr(
                func, "__name__", hex(address)
            )
            self.hook_counts[hook_label] = self.hook_counts.get(hook_label, 0) + 1
            try:
                rsp = uc.reg_read(self.REG_SP)
                if ra == 0:
                    RA = unpack(self.pack_fmt, uc.mem_read(rsp, step))[0]
                    rsp += step
                else:
                    RA = uc.reg_read(ra)

                """
                args = []
                i = 0
                while i < argc and i < len(rargs):
                    args.append(uc.reg_read(rargs[i]))
                    i += 1
                sp2 = sp
                while i < argc:
                    args.append(unpack(self.pack_fmt, uc.mem_read(sp2, step))[0])
                    sp2 += step
                    i += 1
                """
                i = 0
                while i < argc and i < len(rargs):
                    i += 1
                rsp2 = rsp
                while i < argc:
                    rsp2 += step
                    i += 1
                pack_fmt = self.pack_fmt

                class Args:
                    def _read_arg(self, index):
                        if index < len(rargs):
                            return uc.reg_read(rargs[index])
                        if index < argc:
                            return unpack(
                                pack_fmt,
                                uc.mem_read(rsp + ((index - len(rargs)) * step), step),
                            )[0]
                        raise IndexError(index)

                    def _write_arg(self, index, value):
                        if index < len(rargs):
                            uc.reg_write(rargs[index], value)
                            return
                        if index < argc:
                            uc.mem_write(
                                rsp + ((index - len(rargs)) * step),
                                pack(pack_fmt, value),
                            )
                            return
                        raise IndexError(index)

                    def __getattr__(self, rvalue):
                        if (
                            len(rvalue) < 2
                            or rvalue[0].lower() != "r"
                            or not rvalue[1:].isdigit()
                        ):
                            raise AttributeError(rvalue)
                        return self._read_arg(int(rvalue[1:]))

                    def __getitem__(self, index):
                        if not isinstance(index, int):
                            raise TypeError("Argument indices must be integers")
                        return self._read_arg(index)

                    def __setitem__(self, index, value):
                        if not isinstance(index, int):
                            raise TypeError("Argument indices must be integers")
                        self._write_arg(index, value)

                res = func(self, self.logBuffer, Args())
                if type(res) != int:
                    res = 0
                uc.reg_write(self.REG_RES, res)
                uc.reg_write(pc, RA)
                if balance:
                    uc.reg_write(self.REG_SP, rsp2)
                else:
                    uc.reg_write(self.REG_SP, rsp)
                return
            except Exception as e:
                self.print("alt exception: %s" % e)
                sys.stdout.flush()
                self.addTrace("alt exception: %s" % e)

    def _capture_trap_memory(self, uc, call_args, sp: int, capture: dict) -> dict:
        """Capture bounded memory or a C-string when a trap hook fires.

        Usage:
            _capture_trap_memory(uc, call_args, sp, capture)
        """
        max_length = int(capture.get("max_length", 256))
        if "sp_offset" in capture:
            addr = sp + int(capture["sp_offset"])
        else:
            addr = call_args[int(capture["address_arg"])]
        cap_type = capture.get("type", "bytes")
        if cap_type == "cstring":
            out = {"address": addr, "type": "cstring", "text": ""}
            try:
                raw = bytes(uc.mem_read(addr, max_length))
                out["text"] = raw.split(b"\x00", 1)[0].decode("utf-8", "replace")
            except Exception as err:
                out["error"] = str(err)
            return out
        if capture.get("length_arg") is not None:
            req_len = call_args[int(capture["length_arg"])]
        else:
            req_len = int(capture.get("length", max_length))
        cap_len = min(max(0, req_len), max_length)
        out = {"address": addr, "requested_length": req_len, "data": ""}
        try:
            out["data"] = bytes(uc.mem_read(addr, cap_len)).hex()
        except Exception as err:
            out["error"] = str(err)
        return out

    def trap_func(self, address: int, name: str = "", argc: int = 4, capture=None):
        """Register a yielding trap hook that pauses emulation for inspection.

        Usage:
            trap_func(address, name="", argc=4, capture=None)
        """
        label = name or f"trap_{address:#x}"
        self.trap_funcs[address] = {
            "name": label,
            "argc": argc,
            "capture": capture,
        }
        self._notify_code_target(address)

    def hook(self, address, func, argc, balance=False, name: str = ""):
        """Replace a call target with a Python callback.

        Usage:
            hook(address, func, argc, balance=False, name="")
        """
        assert callable(func)
        self.altFunc[address] = (func, argc, balance)
        if name:
            self.hook_names[address] = name
        self._notify_code_target(address)

    def skip(self, address: int):
        """Skip one instruction when a PC is reached.

        Usage:
            skip(address)
        """
        self.skip_pc.add(address)
        self._notify_code_target(address)

    def all_code_targets(self) -> set[int]:
        """Return every PC address that has an active breakpoint, skip, trap, or hook.

        Usage:
            all_code_targets()
        """
        targets = set(self.breakpoints)
        targets.update(self.skip_pc)
        targets.update(self.jump_addr.keys())
        targets.update(self.altFunc.keys())
        targets.update(self.trap_funcs.keys())
        return targets

    def stop(self):
        """Stop the active Unicorn engine.

        Usage:
            stop()
        """
        self.engine.emu_stop()
