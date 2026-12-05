import importlib.util
import unittest

HAS_UNICORN = importlib.util.find_spec("unicorn") is not None


@unittest.skipUnless(HAS_UNICORN, "unicorn is not installed")
class TestArchitectureConfiguration(unittest.TestCase):
    def test_arm_modes_initialize(self):
        from emulator import Emu

        for mode, options, step in (
            ("arm", {"vfp": False}, 4),
            ("thumb", {"vfp": True}, 2),
        ):
            with self.subTest(mode=mode, options=options):
                emu = Emu(arch="arm", mode=mode, options=options, stack=0x8000)
                emu.silentStart()
                self.assertIsNotNone(emu.emu.engine)
                self.assertEqual(step, emu.emu.step)

    def test_aarch64_options_initialize(self):
        from emulator import Emu

        for options in ({}, {"fp_simd": True}):
            with self.subTest(options=options):
                emu = Emu(arch="aarch64", mode="arm", options=options, stack=0x8000)
                emu.silentStart()
                self.assertIsNotNone(emu.emu.engine)
                self.assertEqual(8, emu.emu.step)

    def test_mips_modes_configure_backend(self):
        from emulator import Emu

        expected = {
            "32be": (4, ">I"),
            "32le": (4, "<I"),
            "64be": (4, ">I"),
            "64le": (4, "<I"),
            "micro": (2, "<H"),
            "3": (4, "<I"),
            "32R6": (4, "<I"),
        }
        for mode, (step, pack_fmt) in expected.items():
            with self.subTest(mode=mode):
                emu = Emu(arch="mips", mode=mode, stack=0x8000)
                self.assertEqual(step, emu.emu.step)
                self.assertEqual(pack_fmt, emu.emu.pack_fmt)

    def test_x86_modes_initialize(self):
        from emulator import Emu

        for mode, step in (("16", 2), ("32", 4), ("64", 8)):
            with self.subTest(mode=mode):
                emu = Emu(arch="x86", mode=mode, stack=0x8000)
                emu.silentStart()
                self.assertIsNotNone(emu.emu.engine)
                self.assertEqual(step, emu.emu.step)

    def test_x86_64_compiler_options_choose_argument_registers(self):
        from emulator import Emu
        from unicorn.x86_const import (
            UC_X86_REG_R8,
            UC_X86_REG_R9,
            UC_X86_REG_RCX,
            UC_X86_REG_RDI,
            UC_X86_REG_RDX,
            UC_X86_REG_RSI,
        )

        gcc_emu = Emu(arch="x86", mode="64", options={"compiler": "gcc"}, stack=0x8000)
        msvc_emu = Emu(
            arch="x86", mode="64", options={"compiler": "msvc"}, stack=0x8000
        )

        self.assertEqual(
            [
                UC_X86_REG_RDI,
                UC_X86_REG_RSI,
                UC_X86_REG_RDX,
                UC_X86_REG_RCX,
                UC_X86_REG_R8,
                UC_X86_REG_R9,
            ],
            gcc_emu.emu.REG_ARGS,
        )
        self.assertEqual(
            [UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9],
            msvc_emu.emu.REG_ARGS,
        )

    def test_x86_dump_regs_reports_rdi_and_rsi_correctly(self):
        from emulator import Emu
        from unicorn.x86_const import UC_X86_REG_RDI, UC_X86_REG_RSI

        emu = Emu(arch="x86", mode="64", stack=0x8000)
        emu.silentStart()
        emu.emu.engine.reg_write(UC_X86_REG_RDI, 0x1111)
        emu.emu.engine.reg_write(UC_X86_REG_RSI, 0x2222)

        regs = emu.dumpRegs()

        self.assertEqual(0x1111, regs["RDI"])
        self.assertEqual(0x2222, regs["RSI"])
