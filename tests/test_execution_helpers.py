import importlib.util
import unittest
from unittest.mock import patch

HAS_UNICORN = importlib.util.find_spec("unicorn") is not None
THUMB_NOPS = b"\x00\xbf\x00\xbf"


@unittest.skipUnless(HAS_UNICORN, "unicorn is not installed")
class TestExecutionHelpers(unittest.TestCase):
    def _make_thumb_nop_emu(self):
        from emulator import Emu

        emu = Emu(arch="arm", mode="thumb", stack=0x8000)
        emu.setData(0x1000, THUMB_NOPS)
        return emu

    def test_e_until_address_stops_at_thumb_stop_address(self):
        from unicorn.arm_const import UC_ARM_REG_R0

        emu = self._make_thumb_nop_emu()

        emu.eUntilAddress(startAddr=0x1001, stopAddr=0x1005, args=[0x11])

        self.assertEqual(0x1004, emu.PC())
        self.assertEqual(0x11, emu.getReg(UC_ARM_REG_R0))

    def test_e_block_stops_at_thumb_block_end(self):
        emu = self._make_thumb_nop_emu()

        emu.eBlock(codeStart=0x1001, codeEnd=0x1005)

        self.assertEqual(0x1004, emu.PC())

    def test_emulate_reports_stop_address_completion(self):
        emu = self._make_thumb_nop_emu()
        emu.emu_setup(stopAddr=0x1005, args=[], DisablePatchRA=True)

        with patch.object(emu, "step", wraps=emu.step) as emu_step:
            completed = emu.emulate(startAddr=0x1001, stopAddr=0x1005, max_steps=10)

        self.assertTrue(completed)
        self.assertEqual("stop-address", emu.last_execution_stop_reason)
        self.assertEqual(2, emu.last_execution_steps)
        self.assertEqual(1, emu_step.call_count)
        self.assertIsNone(emu.last_execution_error)

    def test_bounded_emulate_keeps_skip_func_hooks(self):
        from emulator import Emu

        emu = Emu(arch="arm", mode="arm", stack=0x8000)
        emu.setData(0x1000, bytes.fromhex("020000eb0000a0e11eff2fe1"))
        emu.emu_setup(stopAddr=0x1004, args=[], DisablePatchRA=True)
        emu.skip_func(0x1010, "bounded-hook", 0)

        completed = emu.emulate(startAddr=0x1000, stopAddr=0x1004, max_steps=10)

        self.assertTrue(completed, emu.last_execution_error)
        self.assertEqual(0x1004, emu.PC())
        self.assertEqual(2, emu.last_execution_steps)

    def test_repeated_setup_does_not_duplicate_code_hooks(self):
        from emulator import Emu

        emu = Emu(arch="arm", mode="arm", stack=0x8000)
        emu.setData(0x1000, bytes.fromhex("1eff2fe1"))  # BX LR
        emu.emu_setup(stopAddr=0x1004, args=[], DisablePatchRA=False)
        emu.emu_setup(stopAddr=0x1004, args=[], DisablePatchRA=False)

        hits = []
        emu.emu.break_n_run_code(0x1000, lambda *_args: hits.append(1))
        completed = emu.emulate(startAddr=0x1000, stopAddr=0x1004, count=1)

        self.assertTrue(completed, emu.last_execution_error)
        self.assertEqual([1], hits)

    def test_emulate_reports_step_failure(self):
        emu = self._make_thumb_nop_emu()

        with patch.object(emu, "step", return_value=False):
            completed = emu.emulate(startAddr=0x1001, stopAddr=0x1005)

        self.assertFalse(completed)
        self.assertEqual("error", emu.last_execution_stop_reason)

    def test_emulate_stops_at_step_limit(self):
        from emulator import Emu

        emu = Emu(arch="arm", mode="thumb", stack=0x8000)
        emu.setData(0x1000, bytes.fromhex("fee7"))  # Thumb B .
        emu.emu_setup(stopAddr=0x1005, args=[], DisablePatchRA=True)

        completed = emu.emulate(startAddr=0x1001, stopAddr=0x1005, max_steps=5)

        self.assertFalse(completed)
        self.assertEqual("step-limit", emu.last_execution_stop_reason)
        self.assertEqual(5, emu.last_execution_steps)

    def test_emulate_count_zero_still_honors_instruction_limit(self):
        from emulator import Emu

        emu = Emu(arch="arm", mode="thumb", stack=0x8000)
        emu.setData(0x1000, bytes.fromhex("fee7"))  # Thumb B .
        emu.emu_setup(stopAddr=0x1005, args=[], DisablePatchRA=True)

        completed = emu.emulate(startAddr=0x1001, stopAddr=0x1005, count=0, max_steps=5)

        self.assertFalse(completed)
        self.assertEqual("step-limit", emu.last_execution_stop_reason)
        self.assertEqual(5, emu.last_execution_steps)

    def test_arm_thumb_interworking_survives_single_instruction_steps(self):
        from unicorn.arm_const import UC_ARM_REG_CPSR, UC_ARM_REG_R0
        from emulator import Emu

        # ARM BLX 0x1010, six Thumb NOPs, then Thumb MOVS r0,#42; BX LR.
        code = bytes.fromhex("020000fa") + (b"\x00\xbf" * 6) + bytes.fromhex("2a207047")
        emu = Emu(arch="arm", mode="arm", stack=0x8000)
        emu.setData(0x1000, code)
        emu.emu_setup(stopAddr=0x1004, args=[], DisablePatchRA=True)

        completed = emu.emulate(startAddr=0x1000, stopAddr=0x1004, count=1)

        self.assertTrue(completed)
        self.assertEqual(0x1004, emu.PC())
        self.assertEqual(42, emu.getReg(UC_ARM_REG_R0))
        self.assertEqual(0, emu.getReg(UC_ARM_REG_CPSR) & (1 << 5))

    def test_arm_vfp_option_executes_da_vfp_instruction(self):
        from unicorn.arm_const import UC_ARM_REG_R5
        from emulator import Emu

        emu = Emu(arch="arm", mode="arm", options={"vfp": True}, stack=0x8000)
        # First VFP context-save instruction at offset 0xb8 in the affected DA2.
        emu.setData(0x1000, bytes.fromhex("104b55ec"))
        emu.setData(0x2000, bytes(0x100))
        emu.setReg(UC_ARM_REG_R5, 0x2000)
        emu.emu_setup(stopAddr=0x1004, args=[], DisablePatchRA=True)

        completed = emu.emulate(startAddr=0x1000, stopAddr=0x1004)

        self.assertTrue(completed, emu.last_execution_error)
        self.assertEqual("stop-address", emu.last_execution_stop_reason)

    def test_arm_bx_lr_returns_to_stop_address(self):
        from emulator import Emu

        emu = Emu(arch="arm", mode="arm", stack=0x8000)
        emu.setData(0x1000, bytes.fromhex("1eff2fe1"))  # BX LR
        emu.emu_setup(stopAddr=0x1004, args=[], DisablePatchRA=False)

        completed = emu.emulate(startAddr=0x1000, stopAddr=0x1004, max_steps=1)

        self.assertTrue(completed)
        self.assertEqual(0x1004, emu.PC())

    def test_arm_callback_bx_lr_returns_across_mapped_regions(self):
        from emulator import Emu

        emu = Emu(arch="arm", mode="arm", stack=0x8000)
        emu.setData(0x50000100, bytes.fromhex("0100a0e31eff2fe1"))
        emu.setData(0x40027FCC, bytes.fromhex("000050e3"))
        emu.emu_setup(stopAddr=0x40027FCC, args=[], DisablePatchRA=False)

        completed = emu.emulate(startAddr=0x50000104, stopAddr=0x40027FCC, max_steps=1)

        self.assertTrue(completed)
        self.assertEqual(0x40027FCC, emu.PC())
