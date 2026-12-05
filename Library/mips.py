from Library.architecture import architecture
from unicorn.mips_const import *
from unicorn import (
    UC_MODE_MIPS3,
    UC_MODE_MIPS32,
    UC_MODE_MIPS64,
    UC_ARCH_MIPS,
    UC_MODE_MIPS32R6,
    UC_MODE_MICRO,
    UC_MODE_BIG_ENDIAN,
    UC_MODE_LITTLE_ENDIAN,
    UcError,
)


class mips(architecture):
    """MIPS backend wrapper for the supported Unicorn execution modes."""

    def __init__(
        self, mode: str = "32le", options=None, coloring=False, emu=None, logger=None
    ):
        """Create a MIPS backend.

        Usage:
            mips(mode="32le", options=None, coloring=False, emu=None, logger=None)
        """
        super().__init__(logger, emu)
        self.emu = emu
        if options is None:
            options = {"vfp": False}
        self.options = options
        self.coloring = coloring
        if mode == "32be":
            print("Running MIPS 32 big endian mode...")
            self.arch = UC_ARCH_MIPS
            self.mode = UC_MODE_MIPS32 | UC_MODE_BIG_ENDIAN
            self.step = 4
            self.pack_fmt = ">I"
        elif mode == "32le":
            print("Running MIPS 32 little endian mode...")
            self.arch = UC_ARCH_MIPS
            self.mode = UC_MODE_MIPS32 | UC_MODE_LITTLE_ENDIAN
            self.step = 4
            self.pack_fmt = "<I"
        elif mode == "3":
            print("Running MIPS3 little endian mode...")
            self.arch = UC_ARCH_MIPS
            self.mode = UC_MODE_MIPS3 | UC_MODE_LITTLE_ENDIAN
            self.step = 4
            self.pack_fmt = "<I"
        elif mode == "32R6":
            print("Running MIPS32R6 little endian mode...")
            self.arch = UC_ARCH_MIPS
            self.mode = UC_MODE_MIPS32R6 | UC_MODE_LITTLE_ENDIAN
            self.step = 4
            self.pack_fmt = "<I"
        elif mode == "64le":
            print("Running MIPS 64 little endian mode...")
            self.arch = UC_ARCH_MIPS
            self.mode = UC_MODE_MIPS64 | UC_MODE_LITTLE_ENDIAN
            self.step = 4
            self.pack_fmt = "<I"
        elif mode == "64be":
            print("Running MIPS 64 big endian mode...")
            self.arch = UC_ARCH_MIPS
            self.mode = UC_MODE_MIPS64 | UC_MODE_BIG_ENDIAN
            self.step = 4
            self.pack_fmt = ">I"
        elif mode == "micro":
            print("Running MIPS micro mode...")
            self.arch = UC_ARCH_MIPS
            self.mode = UC_MODE_MICRO
            self.step = 2
            self.pack_fmt = "<H"

        self.REG_PC = UC_MIPS_REG_PC
        self.REG_SP = UC_MIPS_REG_29
        self.REG_RA = UC_MIPS_REG_RA
        self.REG_RES = UC_MIPS_REG_0
        self.REG_ARGS = [UC_MIPS_REG_0, UC_MIPS_REG_1, UC_MIPS_REG_2, UC_MIPS_REG_3]

    def _initRegs(self):
        """Apply deferred register writes to the active Unicorn engine.

        Usage:
            _initRegs()
        """
        for reg, value in self.regs:
            self.engine.reg_write(reg, value)

    def dumpSP(self, length=0x50):
        """Print a stack window starting at the current stack pointer.

        Usage:
            dumpSP(length=0x50)
        """
        reg = self.engine.reg_read(UC_MIPS_REG_SP)
        print(f"SP:{hex(reg)}")
        spdata = self.engine.mem_read(reg, length)
        for i in range(length // 4):
            print(
                f"SP: {hex(reg + i * 4)} {hex(int.from_bytes(spdata[i * 4:i * 4 + 4], byteorder='little'))}"
            )

    def LR(self):
        """Return the current return-address register value.

        Usage:
            LR()
        """
        return self.engine.reg_read(UC_MIPS_REG_RA)

    def dumpRegs(self):
        """Return a dictionary with the current general-purpose register state.

        Usage:
            dumpRegs()
        """
        try:
            R0 = self.engine.reg_read(UC_MIPS_REG_0)
            R1 = self.engine.reg_read(UC_MIPS_REG_1)
            R2 = self.engine.reg_read(UC_MIPS_REG_2)
            R3 = self.engine.reg_read(UC_MIPS_REG_3)
            R4 = self.engine.reg_read(UC_MIPS_REG_4)
            R5 = self.engine.reg_read(UC_MIPS_REG_5)
            R6 = self.engine.reg_read(UC_MIPS_REG_6)
            R7 = self.engine.reg_read(UC_MIPS_REG_7)
            R8 = self.engine.reg_read(UC_MIPS_REG_8)
            R9 = self.engine.reg_read(UC_MIPS_REG_9)
            R10 = self.engine.reg_read(UC_MIPS_REG_10)
            R11 = self.engine.reg_read(UC_MIPS_REG_11)
            R12 = self.engine.reg_read(UC_MIPS_REG_12)
            R13 = self.engine.reg_read(UC_MIPS_REG_13)
            R14 = self.engine.reg_read(UC_MIPS_REG_14)
            R15 = self.engine.reg_read(UC_MIPS_REG_15)
            R16 = self.engine.reg_read(UC_MIPS_REG_16)
            R17 = self.engine.reg_read(UC_MIPS_REG_17)
            R18 = self.engine.reg_read(UC_MIPS_REG_18)
            R19 = self.engine.reg_read(UC_MIPS_REG_19)
            R20 = self.engine.reg_read(UC_MIPS_REG_20)
            R21 = self.engine.reg_read(UC_MIPS_REG_21)
            R22 = self.engine.reg_read(UC_MIPS_REG_22)
            R23 = self.engine.reg_read(UC_MIPS_REG_23)
            R24 = self.engine.reg_read(UC_MIPS_REG_24)
            R25 = self.engine.reg_read(UC_MIPS_REG_25)
            R26 = self.engine.reg_read(UC_MIPS_REG_26)
            R27 = self.engine.reg_read(UC_MIPS_REG_27)
            R30 = self.engine.reg_read(UC_MIPS_REG_30)

            GP = self.engine.reg_read(UC_MIPS_REG_28)
            SP = self.engine.reg_read(UC_MIPS_REG_29)
            RA = self.engine.reg_read(UC_MIPS_REG_RA)
            PC = self.engine.reg_read(UC_MIPS_REG_PC)
            info = {
                "zero": R0,
                "at": R1,
                "v0": R2,
                "v1": R3,
                "a0": R4,
                "a1": R5,
                "a2": R6,
                "a3": R7,
                "t0": R8,
                "t1": R9,
                "t2": R10,
                "t3": R11,
                "t4": R12,
                "t5": R13,
                "t6": R14,
                "t7": R15,
                "s0": R16,
                "s1": R17,
                "s2": R18,
                "s3": R19,
                "s4": R20,
                "s5": R21,
                "s6": R22,
                "s7": R23,
                "t8": R24,
                "t9": R25,
                "k0": R26,
                "k1": R27,
                "fp": R30,
                "SP": SP,
                "GP": GP,
                "PC": PC,
                "LR": RA,
            }
            return info
        except UcError as e:
            info = {
                "error": "#ERROR: %s (PC = %x)" % (e, self.engine.reg_read(self.REG_PC))
            }
            return info
