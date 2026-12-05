from Library.architecture import architecture
from unicorn.arm_const import *
from unicorn import UC_MODE_ARM, UC_MODE_THUMB, UC_ARCH_ARM, UcError


class arm(architecture):
    """ARM and Thumb backend wrapper around the Unicorn engine."""

    def __init__(
        self, mode: str = "thumb", options=None, coloring=False, emu=None, logger=None
    ):
        """Create an ARM backend.

        Usage:
            arm(mode="thumb", options=None, coloring=False, emu=None, logger=None)
        """
        super().__init__(logger, emu)
        self.emu = emu
        self.mode = mode
        if options is None:
            options = {"vfp": False}
        self.options = options
        self.coloring = coloring
        if mode == "arm":
            self.print("Running ARM mode...")
            self.arch = UC_ARCH_ARM
            self.mode = UC_MODE_ARM
            self.step = 4
            self.pack_fmt = "<I"
        elif mode == "thumb":
            self.print("Running Thumb mode...")
            self.arch = UC_ARCH_ARM
            self.mode = UC_MODE_THUMB
            self.step = 2
            self.pack_fmt = "<H"

        self.REG_PC = UC_ARM_REG_PC
        self.REG_SP = UC_ARM_REG_SP
        self.REG_RA = UC_ARM_REG_LR
        self.REG_RES = UC_ARM_REG_R0
        self.REG_ARGS = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3]

    def _initRegs(self):
        """Apply deferred register writes to the active Unicorn engine.

        Usage:
            _initRegs()
        """
        for reg, value in self.regs:
            self.engine.reg_write(reg, value)

    def cpsr(self, regval):
        """Split a CPSR value into the most common condition flags.

        Usage:
            cpsr(regval)
        """
        N = regval >> 31 & 1
        Z = regval >> 30 & 1
        C = regval >> 29 & 1
        V = regval >> 28 & 1
        Q = regval >> 27 & 1
        return (N, Z, C, V, Q)

    def dumpSP(self, length=0x50):
        """Print a stack window starting at the current stack pointer.

        Usage:
            dumpSP(length=0x50)
        """
        reg = self.engine.reg_read(UC_ARM_REG_SP)
        self.print(f">>> SP")
        spdata = self.engine.mem_read(reg, length)
        for i in range(length // 4):
            self.print(
                f"   {hex(reg + i * 4)} = {hex(int.from_bytes(spdata[i * 4:i * 4 + 4], byteorder='little'))}"
            )

    def LR(self):
        """Return the current link register value.

        Usage:
            LR()
        """
        return self.engine.reg_read(UC_ARM_REG_LR)

    def PC(self):
        """Return the current program counter value.

        Usage:
            PC()
        """
        return self.engine.reg_read(UC_ARM_REG_PC)

    def dumpRegs(self):
        """Return a dictionary with the current general-purpose register state.

        Usage:
            dumpRegs()
        """
        try:
            R0 = self.engine.reg_read(UC_ARM_REG_R0)
            R1 = self.engine.reg_read(UC_ARM_REG_R1)
            R2 = self.engine.reg_read(UC_ARM_REG_R2)
            R3 = self.engine.reg_read(UC_ARM_REG_R3)
            R4 = self.engine.reg_read(UC_ARM_REG_R4)
            R5 = self.engine.reg_read(UC_ARM_REG_R5)
            R6 = self.engine.reg_read(UC_ARM_REG_R6)
            R7 = self.engine.reg_read(UC_ARM_REG_R7)
            R8 = self.engine.reg_read(UC_ARM_REG_R8)
            R9 = self.engine.reg_read(UC_ARM_REG_R9)
            R10 = self.engine.reg_read(UC_ARM_REG_R10)
            R11 = self.engine.reg_read(UC_ARM_REG_R11)
            R12 = self.engine.reg_read(UC_ARM_REG_R12)
            SP = self.engine.reg_read(UC_ARM_REG_SP)  # R13
            PC = self.engine.reg_read(UC_ARM_REG_PC)
            LR = self.engine.reg_read(UC_ARM_REG_LR)
            N, Z, C, V, Q = self.cpsr(self.engine.reg_read(UC_ARM_REG_CPSR))
            info = {
                "R0": R0,
                "R1": R1,
                "R2": R2,
                "R3": R3,
                "R4": R4,
                "R5": R5,
                "R6": R6,
                "R7": R7,
                "R8": R8,
                "R9": R9,
                "R10": R10,
                "R11": R11,
                "R12": R12,
                "SP": SP,
                "PC": PC,
                "LR": LR,
                "CPSR": f"( N={N} Z={Z}, C={C}, V={V}, Q={Q} )",
            }
            return info

        except UcError as e:
            return {
                "error": "#ERROR: %s (PC = %x)" % (e, self.engine.reg_read(self.REG_PC))
            }
