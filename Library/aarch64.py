from Library.architecture import architecture
from unicorn.arm64_const import *
from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, UcError


class aarch64(architecture):
    """AArch64 backend wrapper with optional FP/SIMD and pointer-auth support."""

    SCR_EL3 = (3, 6, 1, 1, 0)
    SCTLR_EL1 = (3, 0, 1, 0, 0)
    HCR_EL2 = (3, 4, 1, 1, 0)

    def __init__(
        self, mode: str = "aarch64", options=None, coloring=False, emu=None, logger=None
    ):
        """Create an AArch64 backend.

        Usage:
            aarch64(mode="aarch64", options=None, coloring=False, emu=None, logger=None)
        """
        super().__init__(logger, emu)
        self.emu = emu
        defaults = {"fp_simd": False, "pointer_auth": False}
        self.options = defaults.copy()
        if options is not None:
            self.options.update(options)
        if self.options.get("pointer_auth") and "cpu" not in self.options:
            self.options["cpu"] = UC_CPU_ARM64_MAX
        self.coloring = coloring
        self.arch = UC_ARCH_ARM64
        self.mode = UC_MODE_ARM
        self.step = 8
        self.pack_fmt = "<Q"
        self.REG_PC = UC_ARM64_REG_PC
        self.REG_SP = UC_ARM64_REG_SP
        self.REG_RA = UC_ARM64_REG_LR
        self.REG_RES = UC_ARM64_REG_X0
        self.REG_ARGS = [
            UC_ARM64_REG_X0,
            UC_ARM64_REG_X1,
            UC_ARM64_REG_X2,
            UC_ARM64_REG_X3,
            UC_ARM64_REG_X4,
            UC_ARM64_REG_X5,
            UC_ARM64_REG_X6,
            UC_ARM64_REG_X7,
        ]

    def _initRegs(self):
        """Apply deferred register writes to the active Unicorn engine.

        Usage:
            _initRegs()
        """
        if self.engine is not None:
            self.print("Init regs ...")
            for reg, value in self.regs:
                self.engine.reg_write(reg, value)

    def _cp_reg_read(self, encoding):
        """Read one system register encoding using the Unicorn compatibility API.

        Usage:
            _cp_reg_read(encoding)
        """
        if hasattr(self.engine, "cpr_read"):
            return self.engine.cpr_read(*encoding)
        return self.engine.reg_read(UC_ARM64_REG_CP_REG, encoding)

    def _cp_reg_write(self, encoding, value):
        """Write one system register encoding using the Unicorn compatibility API.

        Usage:
            _cp_reg_write(encoding, value)
        """
        if hasattr(self.engine, "cpr_write"):
            self.engine.cpr_write(*encoding, value)
            return
        self.engine.reg_write(UC_ARM64_REG_CP_REG, (*encoding, value))

    def _enable_pointer_auth(self):
        """Enable the control bits required for pointer authentication instructions.

        Usage:
            _enable_pointer_auth()
        """
        self.print("Enabling ARMv8 pointer authentication...")

        scr_el3 = self._cp_reg_read(self.SCR_EL3)
        scr_el3 |= (1 << 0) | (1 << 10) | (1 << 17)
        self._cp_reg_write(self.SCR_EL3, scr_el3)

        sctlr_el1 = self._cp_reg_read(self.SCTLR_EL1)
        sctlr_el1 |= (1 << 31) | (1 << 30)
        self._cp_reg_write(self.SCTLR_EL1, sctlr_el1)

        hcr_el2 = self._cp_reg_read(self.HCR_EL2)
        hcr_el2 |= 1 << 41
        self._cp_reg_write(self.HCR_EL2, hcr_el2)

    def initEngine(self):
        """Create the Unicorn engine and enable backend-specific extensions.

        Usage:
            initEngine()
        """
        if self.engine:
            return

        super().initEngine()

        if self.engine is not None and self.options.get("pointer_auth"):
            self._enable_pointer_auth()

    def dumpSP(self, length=0x50):
        """Print a stack window starting at the current stack pointer.

        Usage:
            dumpSP(length=0x50)
        """
        reg = self.engine.reg_read(UC_ARM64_REG_SP)
        self.print(f">>> SP")
        spdata = self.engine.mem_read(reg, length)
        for i in range(length // 4):
            self.print(
                f"   {hex(reg + i * 4)} = {hex(int.from_bytes(spdata[i * 4:i * 4 + 4], byteorder='little'))}"
            )

    def dumpRegs(self):
        """Return a dictionary with the current general-purpose register state.

        Usage:
            dumpRegs()
        """
        try:
            X0 = self.engine.reg_read(UC_ARM64_REG_X0)
            X1 = self.engine.reg_read(UC_ARM64_REG_X1)
            X2 = self.engine.reg_read(UC_ARM64_REG_X2)
            X3 = self.engine.reg_read(UC_ARM64_REG_X3)
            X4 = self.engine.reg_read(UC_ARM64_REG_X4)
            X5 = self.engine.reg_read(UC_ARM64_REG_X5)
            X6 = self.engine.reg_read(UC_ARM64_REG_X6)
            X7 = self.engine.reg_read(UC_ARM64_REG_X7)
            X8 = self.engine.reg_read(UC_ARM64_REG_X8)
            X9 = self.engine.reg_read(UC_ARM64_REG_X9)
            X10 = self.engine.reg_read(UC_ARM64_REG_X10)
            X11 = self.engine.reg_read(UC_ARM64_REG_X11)
            X12 = self.engine.reg_read(UC_ARM64_REG_X12)
            X13 = self.engine.reg_read(UC_ARM64_REG_X13)
            X14 = self.engine.reg_read(UC_ARM64_REG_X14)
            X15 = self.engine.reg_read(UC_ARM64_REG_X15)
            X16 = self.engine.reg_read(UC_ARM64_REG_X16)
            X17 = self.engine.reg_read(UC_ARM64_REG_X17)
            X18 = self.engine.reg_read(UC_ARM64_REG_X18)
            X19 = self.engine.reg_read(UC_ARM64_REG_X19)
            X20 = self.engine.reg_read(UC_ARM64_REG_X20)
            X21 = self.engine.reg_read(UC_ARM64_REG_X21)
            X22 = self.engine.reg_read(UC_ARM64_REG_X22)
            X23 = self.engine.reg_read(UC_ARM64_REG_X23)
            X24 = self.engine.reg_read(UC_ARM64_REG_X24)
            X25 = self.engine.reg_read(UC_ARM64_REG_X25)
            X26 = self.engine.reg_read(UC_ARM64_REG_X26)
            X27 = self.engine.reg_read(UC_ARM64_REG_X27)
            X28 = self.engine.reg_read(UC_ARM64_REG_X28)
            X29 = self.engine.reg_read(UC_ARM64_REG_X29)
            SP = self.engine.reg_read(UC_ARM64_REG_SP)  # X30
            FP = self.engine.reg_read(UC_ARM64_REG_FP)
            PC = self.engine.reg_read(UC_ARM64_REG_PC)
            LR = self.engine.reg_read(UC_ARM64_REG_LR)
            info = {
                "X0": X0,
                "X1": X1,
                "X2": X2,
                "X3": X3,
                "X4": X4,
                "X5": X5,
                "X6": X6,
                "X7": X7,
                "X8": X8,
                "X9": X9,
                "X10": X10,
                "X11": X11,
                "X12": X12,
                "X13": X13,
                "X14": X14,
                "X15": X15,
                "X16": X16,
                "X17": X17,
                "X18": X18,
                "X19": X19,
                "X20": X20,
                "X21": X21,
                "X22": X22,
                "X23": X23,
                "X24": X24,
                "X25": X25,
                "X26": X26,
                "X27": X27,
                "X28": X28,
                "X29": X29,
                "SP": SP,
                "FP": FP,
                "PC": PC,
                "LR": LR,
            }
            return info
        except UcError as e:
            return {"error": "#ERROR: %s (PC = 0x%x)" % (e, self.REG_PC)}

    def LR(self):
        """Return the current link register value.

        Usage:
            LR()
        """
        return self.engine.reg_read(UC_ARM64_REG_LR)

    def PC(self):
        """Return the current program counter value.

        Usage:
            PC()
        """
        return self.engine.reg_read(UC_ARM64_REG_PC)
