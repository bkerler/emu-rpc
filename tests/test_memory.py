import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, patch

from emu_rpc.server.tools.memory import _handle_mem_write


class TestMemoryWrite(unittest.TestCase):
    def test_mem_write_rejects_uninitialized_engine(self):
        ctx = SimpleNamespace(
            emu=SimpleNamespace(
                emu=SimpleNamespace(engine=None),
                mem_write=Mock(),
            )
        )

        with self.assertRaisesRegex(RuntimeError, "use setData"):
            _handle_mem_write(ctx, {"address": 0x1000, "data": "01020304"})

        ctx.emu.mem_write.assert_not_called()


class TestMemoryFileData(unittest.TestCase):
    def test_large_file_segments_are_written_at_their_mapped_addresses(self):
        from emulator import Emu

        base = 0x10000000
        payload = bytearray(0x100000 + 37)
        payload[:8] = b"firstseg"
        payload[0x100000:] = bytes(range(37))
        with TemporaryDirectory() as tmpdir:
            filename = Path(tmpdir) / "segmented.bin"
            filename.write_bytes(payload)

            emu = Emu(arch="arm", mode="arm", stack=0xF000000)
            emu.setMemoryFileData(str(filename), base)
            with patch("emulator.open", wraps=open) as open_segment:
                emu.emu_setup(stopAddr=-1, args=[], DisablePatchRA=True)

            self.assertEqual(
                ["rb", "rb"], [call.args[1] for call in open_segment.call_args_list]
            )
            self.assertEqual(bytes(payload[:16]), bytes(emu.mem_read(base, 16)))
            self.assertEqual(
                bytes(payload[0x100000:]),
                bytes(emu.mem_read(base + 0x100000, 37)),
            )

    def test_file_backing_uses_virtual_base_and_zero_fills_unbacked_memory(self):
        from emulator import Emu

        base = 0x90000000
        payload = bytes(range(16))
        with TemporaryDirectory() as tmpdir:
            filename = Path(tmpdir) / "backing.bin"
            filename.write_bytes(payload)

            emu = Emu(arch="arm", mode="arm", stack=0xF000000)
            emu.setMemoryFileData(str(filename), base)

            self.assertEqual(payload, emu.get_bytes(base, len(payload)))
            self.assertEqual(b"\x00" * 16, emu._getOriginData(0x00637000, 16))
            self.assertEqual(
                b"\x00" * 4 + payload[:4],
                emu.get_bytes(base - 4, 8),
            )
            self.assertEqual(
                payload[-4:] + b"\x00" * 4,
                emu._getOriginData(base + 12, 8),
            )

    def test_file_backing_offset_maps_slice_start_to_virtual_base(self):
        from emulator import Emu

        base = 0x90000000
        payload = bytes(range(16))
        with TemporaryDirectory() as tmpdir:
            filename = Path(tmpdir) / "backing-slice.bin"
            filename.write_bytes(payload)

            emu = Emu(arch="arm", mode="arm", stack=0xF000000)
            emu.setMemoryFileData(str(filename), base, offset=4, size=8)

            self.assertEqual(payload[4:12], emu.get_bytes(base, 8))


class TestMemoryWatch(unittest.TestCase):
    def test_ranged_watch_honors_access_filter(self):
        from unicorn import UC_MEM_READ, UC_MEM_WRITE

        from Library.architecture import TraceOptions
        from Library.memory import Memory, memrange

        backend = SimpleNamespace(
            traceOptions=TraceOptions.TRACE_OFF,
            REG_PC=1,
            REG_RA=2,
            reg_read=lambda register: 0x40001000 if register == 1 else 0x40002000,
        )
        memory = Memory(backend)
        memory.print = Mock()
        memory.set_mem_hook(memrange(0x1000, end=0x1010, access="W"))

        memory.hook_monitor_mem(None, UC_MEM_READ, 0x1004, 4, 0x11, None)
        memory.print.assert_not_called()

        memory.hook_monitor_mem(None, UC_MEM_WRITE, 0x1004, 4, 0x22, None)
        memory.print.assert_called_once()

    def test_repeated_access_stops_emulation_without_exiting_daemon(self):
        from unicorn import UC_MEM_READ

        from Library.architecture import TraceOptions
        from Library.memory import Memory

        backend = SimpleNamespace(
            traceOptions=TraceOptions.TRACE_OFF,
            REG_PC=1,
            REG_RA=2,
            reg_read=lambda register: 0x400089B4,
        )
        memory = Memory(backend)
        memory.print = Mock()
        memory.oldaddr = 0x4
        memory.lockcounter = 99
        engine = Mock()

        memory.hook_monitor_mem(engine, UC_MEM_READ, 0x4, 4, 0, None)

        self.assertTrue(memory.lock_detected)
        self.assertEqual(0x4, memory.lock_detected_address)
        self.assertEqual(0x400089B4, memory.lock_detected_pc)
        engine.emu_stop.assert_called_once_with()


class TestRepeatedAccessStopReason(unittest.TestCase):
    def test_emulate_reports_repeated_access_without_rpc_thread_exit(self):
        from emulator import Emu
        from Library.architecture import TraceOptions

        emu = Emu(arch="arm", mode="thumb", stack=0x8000)
        emu.setData(0x1000, bytes.fromhex("0868fde7"))  # LDR r0, [r1]; B 0x1000
        emu.setData(0x3000, bytes(4))
        emu.setTrace(TraceOptions.TRACE_DATA_READ)
        emu.emu_setup(0x1005, [0, 0x3000])

        completed = emu.emulate(0x1001, 0x1005, max_steps=300)

        self.assertFalse(completed)
        self.assertEqual("repeated-memory-access", emu.last_execution_stop_reason)
        self.assertIsNone(emu.last_execution_error)
        self.assertEqual(201, emu.last_execution_steps)


class TestTraceMonitorInstallation(unittest.TestCase):
    def test_enabling_data_trace_after_setup_installs_memory_hook(self):
        from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE

        from emulator import Emu
        from Library.architecture import TraceOptions

        engine = Mock()
        backend = SimpleNamespace(engine=engine, traceOptions=TraceOptions.TRACE_OFF)
        backend.setTrace = lambda opt: setattr(backend, "traceOptions", opt)

        emu = object.__new__(Emu)
        emu.emu = backend
        emu._uc = engine
        emu._memory_monitor_hook_engine = None
        emu.memory = SimpleNamespace(memaddr=None, hook_monitor_mem=Mock())

        emu.setTrace(TraceOptions.TRACE_DATA_WRITE)

        engine.hook_add.assert_called_once_with(
            UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE,
            emu.memory.hook_monitor_mem,
        )

    def test_adding_watch_after_setup_installs_memory_hook(self):
        from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE

        from emulator import Emu
        from Library.memory import memrange

        engine = Mock()
        backend = SimpleNamespace(engine=engine, traceOptions=0)
        emu = object.__new__(Emu)
        emu.emu = backend
        emu._uc = engine
        emu._memory_monitor_hook_engine = None
        emu.memory = SimpleNamespace(memaddr=None, hook_monitor_mem=Mock())
        emu.memory.set_mem_hook = Mock(
            side_effect=lambda memoryrange: setattr(
                emu.memory, "memaddr", [memoryrange]
            )
        )

        emu.set_mem_hook(memrange(0x1000, end=0x1010))

        engine.hook_add.assert_called_once_with(
            UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE,
            emu.memory.hook_monitor_mem,
            begin=0x1000,
            end=0x1010,
        )


if __name__ == "__main__":
    unittest.main()
