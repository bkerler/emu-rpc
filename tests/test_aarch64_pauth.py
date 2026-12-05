import importlib.util
import unittest

HAS_UNICORN = importlib.util.find_spec("unicorn") is not None

if HAS_UNICORN:
    from unicorn import UcError
    from unicorn.arm64_const import (
        UC_ARM64_REG_LR,
        UC_ARM64_REG_PC,
        UC_ARM64_REG_SP,
        UC_ARM64_REG_X0,
        UC_CPU_ARM64_MAX,
    )
else:
    UcError = RuntimeError
    UC_ARM64_REG_LR = 0
    UC_ARM64_REG_PC = 0
    UC_ARM64_REG_SP = 0
    UC_ARM64_REG_X0 = 0
    UC_CPU_ARM64_MAX = 0


PACIZA_X0 = bytes([0xE0, 0x23, 0xC1, 0xDA])
XPACI_X0 = bytes([0xE0, 0x43, 0xC1, 0xDA])
PACIASP = bytes([0x3F, 0x23, 0x03, 0xD5])
AUTIASP = bytes([0xBF, 0x23, 0x03, 0xD5])


@unittest.skipUnless(HAS_UNICORN, "unicorn is not installed")
class TestAArch64PointerAuthentication(unittest.TestCase):
    CODE_ADDR = 0x1000
    MAP_SIZE = 0x1000
    POINTER = 0x1234567890
    STACK_ADDR = 0x7000

    def _make_emulator(self, pointer_auth=False, cpu=None):
        from emulator import Emu

        options = {"pointer_auth": pointer_auth}
        if cpu is not None:
            options["cpu"] = cpu

        emu = Emu(arch="aarch64", mode="arm", options=options, stack=self.STACK_ADDR)
        emu.silentStart()
        emu.mem_map(self.CODE_ADDR, self.MAP_SIZE)
        return emu

    def _run(self, emu, code, count, regs=None, start=None):
        uc = emu.emu.engine
        address = self.CODE_ADDR if start is None else start
        uc.mem_write(self.CODE_ADDR, code)
        if regs:
            for reg, value in regs.items():
                uc.reg_write(reg, value)
        uc.reg_write(UC_ARM64_REG_PC, address)
        uc.emu_start(address, 0, count=count)
        return uc

    def test_pointer_auth_selects_compatible_cpu_by_default(self):
        from emulator import Emu

        emu = Emu(
            arch="aarch64",
            mode="arm",
            options={"pointer_auth": True},
            stack=self.STACK_ADDR,
        )
        self.assertEqual(UC_CPU_ARM64_MAX, emu.emu.options["cpu"])

    def test_pointer_auth_sets_control_bits(self):
        emu = self._make_emulator(pointer_auth=True)
        uc = emu.emu.engine

        scr_el3 = uc.cpr_read(3, 6, 1, 1, 0)
        sctlr_el1 = uc.cpr_read(3, 0, 1, 0, 0)
        hcr_el2 = uc.cpr_read(3, 4, 1, 1, 0)

        self.assertTrue(scr_el3 & (1 << 0))
        self.assertTrue(scr_el3 & (1 << 10))
        self.assertTrue(scr_el3 & (1 << 17))
        self.assertTrue(sctlr_el1 & (1 << 31))
        self.assertTrue(sctlr_el1 & (1 << 30))
        self.assertTrue(hcr_el2 & (1 << 41))

    def test_pac_disabled_raises(self):
        emu = self._make_emulator(pointer_auth=False)
        uc = emu.emu.engine
        uc.mem_write(self.CODE_ADDR, PACIZA_X0)
        uc.reg_write(UC_ARM64_REG_X0, self.POINTER)
        uc.reg_write(UC_ARM64_REG_PC, self.CODE_ADDR)

        with self.assertRaises(UcError):
            uc.emu_start(self.CODE_ADDR, 0, count=1)

    def test_paciza_signs_pointer(self):
        emu = self._make_emulator(pointer_auth=True)
        uc = self._run(emu, PACIZA_X0, count=1, regs={UC_ARM64_REG_X0: self.POINTER})
        self.assertNotEqual(self.POINTER, uc.reg_read(UC_ARM64_REG_X0))

    def test_paciza_xpaci_round_trip(self):
        emu = self._make_emulator(pointer_auth=True)
        uc = self._run(
            emu,
            PACIZA_X0 + XPACI_X0,
            count=2,
            regs={UC_ARM64_REG_X0: self.POINTER},
        )
        self.assertEqual(self.POINTER, uc.reg_read(UC_ARM64_REG_X0))

    def test_paciasp_autiasp_round_trip(self):
        emu = self._make_emulator(pointer_auth=True)
        uc = self._run(
            emu,
            PACIASP + AUTIASP,
            count=2,
            regs={UC_ARM64_REG_LR: self.POINTER, UC_ARM64_REG_SP: self.STACK_ADDR},
        )
        self.assertEqual(self.POINTER, uc.reg_read(UC_ARM64_REG_LR))

    def test_autiasp_with_wrong_sp_does_not_restore(self):
        emu = self._make_emulator(pointer_auth=True)
        uc = self._run(
            emu,
            PACIASP + AUTIASP,
            count=1,
            regs={UC_ARM64_REG_LR: self.POINTER, UC_ARM64_REG_SP: self.STACK_ADDR},
        )
        signed_lr = uc.reg_read(UC_ARM64_REG_LR)
        self.assertNotEqual(self.POINTER, signed_lr)

        uc.reg_write(UC_ARM64_REG_SP, self.STACK_ADDR + 0x10)
        uc.reg_write(UC_ARM64_REG_PC, self.CODE_ADDR + len(PACIASP))
        uc.emu_start(self.CODE_ADDR + len(PACIASP), 0, count=1)

        self.assertNotEqual(self.POINTER, uc.reg_read(UC_ARM64_REG_LR))


if __name__ == "__main__":
    unittest.main()
