import importlib.util
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

HAS_UNICORN = importlib.util.find_spec("unicorn") is not None


@unittest.skipUnless(HAS_UNICORN, "unicorn is not installed")
class TestCoreApi(unittest.TestCase):
    def test_elf_program_header_repr_shows_segment_type_and_permissions(self):
        from Library.elf import elf, p_flags, p_type_e

        entry = elf.programentry()
        entry.p_type = p_type_e.PT_LOAD
        entry.p_flags = p_flags.PF_Read_Exec

        self.assertEqual("Type: Loadable Segment, Flags: (R_X)", repr(entry))

    def test_ida_unpatch_restores_original_bytes_in_a_file_backed_range(self):
        from emulator import IdaEmu

        emu = object.__new__(IdaEmu)
        emu.emu = SimpleNamespace(disablePatchedBytes=True)
        emu.unp_tmp = b"\x01\xff\x03"

        def visit(_start, _end, callback):
            callback(0x1001, 1, 2, 0xFF)
            callback(0x1002, -1, 0, 3)

        with patch("emulator.visit_patched_bytes", side_effect=visit, create=True):
            emu._unpatch(0x1000, 0x1003)

        self.assertEqual(b"\x01\x02\x03", emu.unp_tmp)

    def test_trace_aliases_match_trace_options(self):
        from emulator import (
            TRACE_CODE,
            TRACE_DATA_READ,
            TRACE_DATA_WRITE,
            TRACE_OFF,
            TRACE_PC,
            TRACE_PC_TO_FILE,
        )
        from Library.architecture import TraceOptions

        self.assertEqual(TraceOptions.TRACE_OFF, TRACE_OFF)
        self.assertEqual(TraceOptions.TRACE_DATA_READ, TRACE_DATA_READ)
        self.assertEqual(TraceOptions.TRACE_DATA_WRITE, TRACE_DATA_WRITE)
        self.assertEqual(TraceOptions.TRACE_CODE, TRACE_CODE)
        self.assertEqual(TraceOptions.TRACE_PC, TRACE_PC)
        self.assertEqual(TraceOptions.TRACE_PC_TO_FILE, TRACE_PC_TO_FILE)

    def test_legacy_unicorn_constructor_form_is_supported(self):
        from emulator import Emu
        from unicorn import UC_ARCH_ARM, UC_MODE_THUMB

        emu = Emu(UC_ARCH_ARM, UC_MODE_THUMB, stack=0x8000)

        self.assertEqual(2, emu.emu.step)
        self.assertEqual("<H", emu.emu.pack_fmt)

    def test_invalid_architecture_and_mode_raise_value_error(self):
        from emulator import Emu

        with self.assertRaises(ValueError):
            Emu(arch="x86", mode="bad-mode")
        with self.assertRaises(ValueError):
            Emu(arch="not-a-real-arch", mode="")

    def test_set_filename_raises_for_missing_files(self):
        from emulator import Emu

        emu = Emu(arch="arm", mode="thumb")
        with self.assertRaises(FileNotFoundError):
            emu.set_filename("/tmp/does-not-exist.bin", base=0x1000, offset=0)

    def test_non_elf_offset_load_uses_selected_slice(self):
        from emulator import Emu

        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "payload.bin"
            path.write_bytes(b"\x00ABCDEF")

            emu = Emu(arch="arm", mode="thumb")
            emu.set_filename(str(path), base=0x4000, offset=1, length=3)

            address, data, init = emu.emu.data[-1]
            self.assertEqual(0x4000, address)
            self.assertEqual(b"ABC", data)
            self.assertFalse(init)
