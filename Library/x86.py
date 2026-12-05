from Library.architecture import architecture, _getBit
from unicorn.x86_const import *
from unicorn import UC_MODE_16, UC_MODE_32, UC_MODE_64, UC_ARCH_X86, UcError


class x86(architecture):
    """x86 backend wrapper for 16-bit, 32-bit, and 64-bit Unicorn modes."""

    def __init__(
        self, mode: str = "32", options=None, coloring=False, emu=None, logger=None
    ):
        """Create an x86 backend.

        Usage:
            x86(mode="32", options=None, coloring=False, emu=None, logger=None)
        """
        super().__init__(logger, emu)
        self.emu = emu
        if options is None:
            options = {"compiler": "gcc"}
        self.options = options
        self.arch = UC_ARCH_X86
        self.coloring = coloring
        if mode == "16":
            self.mode = UC_MODE_16
            self.step = 2
            self.pack_fmt = "<H"
            self.REG_PC = UC_X86_REG_IP
            self.REG_SP = UC_X86_REG_SP
            self.REG_RA = 0
            self.REG_RES = UC_X86_REG_AX
            self.REG_ARGS = []
        elif mode == "32":
            self.mode = UC_MODE_32
            self.step = 4
            self.pack_fmt = "<I"
            self.REG_PC = UC_X86_REG_EIP
            self.REG_SP = UC_X86_REG_ESP
            self.REG_RA = 0
            self.REG_RES = UC_X86_REG_EAX
            self.REG_ARGS = []
        elif mode == "64":
            self.mode = UC_MODE_64
            self.step = 8
            self.pack_fmt = "<Q"
            self.REG_PC = UC_X86_REG_RIP
            self.REG_SP = UC_X86_REG_RSP
            self.REG_RA = 0
            self.REG_RES = UC_X86_REG_RAX
            if "compiler" in options:
                if options["compiler"] == "gcc":
                    self.REG_ARGS = [
                        UC_X86_REG_RDI,
                        UC_X86_REG_RSI,
                        UC_X86_REG_RDX,
                        UC_X86_REG_RCX,
                        UC_X86_REG_R8,
                        UC_X86_REG_R9,
                    ]
                elif options["compiler"] == "msvc":
                    self.REG_ARGS = [
                        UC_X86_REG_RCX,
                        UC_X86_REG_RDX,
                        UC_X86_REG_R8,
                        UC_X86_REG_R9,
                    ]

    def _initRegs(self):
        """Apply deferred register writes to the active Unicorn engine.

        Usage:
            _initRegs()
        """
        for reg, value in self.regs:
            self.engine.reg_write(reg, value)

    def LR(self):
        """x86 has no link register; return 0 for logging compatibility.

        Usage:
            LR()
        """
        return 0

    def PC(self):
        """Return the current instruction pointer.

        Usage:
            PC()
        """
        if self.engine:
            return self.engine.reg_read(self.REG_PC)
        return 0

    def dumpRegs(self):
        """Return a dictionary with the current general-purpose register state.

        Usage:
            dumpRegs()
        """
        print(">>> regs:")
        try:
            if self.arch == UC_ARCH_X86:
                eflags = None
                if self.mode == UC_MODE_16:
                    ax = self.engine.reg_read(UC_X86_REG_AX)
                    bx = self.engine.reg_read(UC_X86_REG_BX)
                    cx = self.engine.reg_read(UC_X86_REG_CX)
                    dx = self.engine.reg_read(UC_X86_REG_DX)
                    di = self.engine.reg_read(UC_X86_REG_DI)
                    si = self.engine.reg_read(UC_X86_REG_SI)
                    bp = self.engine.reg_read(UC_X86_REG_BP)
                    sp = self.engine.reg_read(UC_X86_REG_SP)
                    ip = self.engine.reg_read(UC_X86_REG_IP)
                    eflags = self.engine.reg_read(UC_X86_REG_EFLAGS)
                    return {
                        "AX": ax,
                        "BX": bx,
                        "CX": cx,
                        "DX": dx,
                        "DI": di,
                        "SI": si,
                        "BP": bp,
                        "SP": sp,
                        "IP": ip,
                    }
                elif self.mode == UC_MODE_32:
                    eax = self.engine.reg_read(UC_X86_REG_EAX)
                    ebx = self.engine.reg_read(UC_X86_REG_EBX)
                    ecx = self.engine.reg_read(UC_X86_REG_ECX)
                    edx = self.engine.reg_read(UC_X86_REG_EDX)
                    edi = self.engine.reg_read(UC_X86_REG_EDI)
                    esi = self.engine.reg_read(UC_X86_REG_ESI)
                    ebp = self.engine.reg_read(UC_X86_REG_EBP)
                    esp = self.engine.reg_read(UC_X86_REG_ESP)
                    eip = self.engine.reg_read(UC_X86_REG_EIP)
                    eflags = self.engine.reg_read(UC_X86_REG_EFLAGS)
                    return {
                        "EAX": eax,
                        "EBX": ebx,
                        "ECX": ecx,
                        "EDX": edx,
                        "EDI": edi,
                        "ESI": esi,
                        "EBP": ebp,
                        "ESP": esp,
                        "EIP": eip,
                    }
                elif self.mode == UC_MODE_64:
                    rax = self.engine.reg_read(UC_X86_REG_RAX)
                    rbx = self.engine.reg_read(UC_X86_REG_RBX)
                    rcx = self.engine.reg_read(UC_X86_REG_RCX)
                    rdx = self.engine.reg_read(UC_X86_REG_RDX)
                    rdi = self.engine.reg_read(UC_X86_REG_RDI)
                    rsi = self.engine.reg_read(UC_X86_REG_RSI)
                    rbp = self.engine.reg_read(UC_X86_REG_RBP)
                    rsp = self.engine.reg_read(UC_X86_REG_RSP)
                    rip = self.engine.reg_read(UC_X86_REG_RIP)
                    r8 = self.engine.reg_read(UC_X86_REG_R8)
                    r9 = self.engine.reg_read(UC_X86_REG_R9)
                    r10 = self.engine.reg_read(UC_X86_REG_R10)
                    r11 = self.engine.reg_read(UC_X86_REG_R11)
                    r12 = self.engine.reg_read(UC_X86_REG_R12)
                    r13 = self.engine.reg_read(UC_X86_REG_R13)
                    r14 = self.engine.reg_read(UC_X86_REG_R14)
                    r15 = self.engine.reg_read(UC_X86_REG_R15)
                    eflags = self.engine.reg_read(UC_X86_REG_EFLAGS)
                    info = {
                        "RAX": rax,
                        "RBX": rbx,
                        "RCX": rcx,
                        "RDX": rdx,
                        "RDI": rdi,
                        "RSI": rsi,
                        "RBP": rbp,
                        "RSP": rsp,
                        "R8": r8,
                        "R9": r9,
                        "R10": r10,
                        "R11": r11,
                        "R12": r12,
                        "R13": r13,
                        "R14": r14,
                        "R15": r15,
                        "RIP": rip,
                    }
                    if eflags:
                        value = (
                            "CF=%d PF=%d AF=%d ZF=%d SF=%d TF=%d IF=%d DF=%d OF=%d IOPL=%d NT=%d RF=%d VM=%d AC=%d VIF=%d VIP=%d ID=%d"
                            % (
                                _getBit(eflags, 0),
                                _getBit(eflags, 2),
                                _getBit(eflags, 4),
                                _getBit(eflags, 6),
                                _getBit(eflags, 7),
                                _getBit(eflags, 8),
                                _getBit(eflags, 9),
                                _getBit(eflags, 10),
                                _getBit(eflags, 11),
                                _getBit(eflags, 12) + _getBit(eflags, 13) * 2,
                                _getBit(eflags, 14),
                                _getBit(eflags, 16),
                                _getBit(eflags, 17),
                                _getBit(eflags, 18),
                                _getBit(eflags, 19),
                                _getBit(eflags, 20),
                                _getBit(eflags, 21),
                            )
                        )
                        info["eflags"] = value
                    return info
        except UcError as e:
            print("#ERROR: %s (PC = %x)" % (e, self.engine.reg_read(self.REG_PC)))
