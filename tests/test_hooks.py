import importlib.util
import unittest
from types import SimpleNamespace

HAS_UNICORN = importlib.util.find_spec("unicorn") is not None
THUMB_BX_LR = b"\x70\x47"


@unittest.skipUnless(HAS_UNICORN, "unicorn is not installed")
class TestHookCompatibility(unittest.TestCase):
    def _make_thumb_emu(self):
        from emulator import Emu

        emu = Emu(arch="arm", mode="thumb", stack=0x8000)
        emu.setData(0x1000, THUMB_BX_LR, True)
        return emu

    def _make_arm_emu(self, code):
        from emulator import Emu

        emu = Emu(arch="arm", mode="arm", stack=0x8000)
        emu.setData(0x1000, code, True)
        return emu

    def test_hook_arguments_support_index_and_attribute_access(self):
        from unicorn.arm_const import UC_ARM_REG_R1

        emu = self._make_thumb_emu()
        observed = {}

        def callback(backend, out, args):
            observed["attr"] = args.R0
            observed["index"] = args[0]
            args[1] = 0x55
            return 0x44

        emu.hook(0x1000, callback, 2, False)
        result = emu.eFunc(address=0x1001, retAddr=0x2001, args=[0x11, 0x22])

        self.assertEqual(0x11, observed["attr"])
        self.assertEqual(0x11, observed["index"])
        self.assertEqual(0x44, result)
        self.assertEqual(0x55, emu.getReg(UC_ARM_REG_R1))

    def test_skip_func_returns_stub_value(self):
        emu = self._make_thumb_emu()
        emu.skip_func(address=0x1000, name="thumb_stub", retval=0x33)

        result = emu.eFunc(address=0x1001, retAddr=0x2001, args=[])

        self.assertEqual(0x33, result)

    def test_break_n_run_code_can_redirect_pc_before_instruction_executes(self):
        from unicorn.arm_const import UC_ARM_REG_PC

        # ARM: mov r0, #1; mov r0, #2; bx lr
        emu = self._make_arm_emu(b"\x01\x00\xa0\xe3\x02\x00\xa0\xe3\x1e\xff\x2f\xe1")

        def redirect(uc, _emu):
            uc.reg_write(UC_ARM_REG_PC, 0x1008)

        emu.break_n_run_code(0x1000, redirect)
        result = emu.eFunc(address=0x1000, retAddr=0x2000, args=[0x77])

        self.assertEqual(0x77, result)

    def test_hook_stack_arguments_use_stack_relative_indices(self):
        emu = self._make_thumb_emu()
        observed = {}

        def callback(_backend, _out, args):
            observed["arg4"] = args[4]
            observed["arg5"] = args[5]
            args[5] = 0x66
            return 0x99

        emu.hook(0x1000, callback, 6, False)
        result = emu.eFunc(address=0x1001, retAddr=0x2001, args=[1, 2, 3, 4, 5, 6])

        self.assertEqual(0x99, result)
        self.assertEqual(5, observed["arg4"])
        self.assertEqual(6, observed["arg5"])

    def test_rpc_hook_sequence_writes_and_copies_emulated_memory(self):
        from emu_rpc.server.tools.hooks import (
            _handle_hook_sequence,
            _handle_hook_sequence_status,
        )

        emu = self._make_arm_emu(bytes.fromhex("1eff2fe1"))
        emu.setData(0x3000, bytes(0x40))
        emu.setData(0x4000, bytes.fromhex("1122334455667788"))
        ctx = SimpleNamespace(emu=emu)
        address = 0x1000
        counter_address = 0x3020

        result = _handle_hook_sequence(
            ctx,
            {
                "address": address,
                "argc": 2,
                "counter_address": counter_address,
                "actions": [
                    {
                        "operations": [
                            {"assert": {"address": 0x4000, "data": "112233"}},
                            {"write": {"address": {"arg": 0}, "data": "aabbccdd"}},
                            {
                                "copy": {
                                    "destination": {"arg": 1},
                                    "source": 0x4000,
                                    "length": 8,
                                }
                            },
                        ],
                        "retval": 0x42,
                    }
                ],
            },
        )

        self.assertEqual(1, result["actions"])
        self.assertEqual(
            0x42, emu.eFunc(address=address, retAddr=0x2000, args=[0x3000, 0x3010])
        )
        self.assertEqual(bytes.fromhex("aabbccdd"), emu.mem_read(0x3000, 4))
        self.assertEqual(bytes.fromhex("1122334455667788"), emu.mem_read(0x3010, 8))
        status = _handle_hook_sequence_status(ctx, {"address": address})
        self.assertEqual(
            {
                "address": address,
                "calls": 1,
                "actions_applied": 1,
                "exhausted_calls": 0,
                "repeat_last": False,
                "errors": [],
            },
            status,
        )
        self.assertEqual(1, int.from_bytes(emu.mem_read(counter_address, 4), "little"))

    def test_rpc_hook_sequence_can_capture_callback_arguments(self):
        from emu_rpc.server.tools.hooks import (
            _handle_hook_sequence,
            _handle_hook_sequence_status,
        )

        emu = self._make_arm_emu(bytes.fromhex("1eff2fe1"))
        ctx = SimpleNamespace(emu=emu)
        address = 0x1000
        _handle_hook_sequence(
            ctx,
            {
                "address": address,
                "argc": 2,
                "capture_args": True,
                "actions": [{"retval": 0}],
            },
        )

        emu.eFunc(address=address, retAddr=0x2000, args=[0x3000, 0x3010])

        status = _handle_hook_sequence_status(ctx, {"address": address})
        trace = status["argument_trace"]
        self.assertEqual([0x3000, 0x3010], trace[0]["args"])
        self.assertEqual(address, trace[0]["pc"])
        self.assertEqual(0x2000, trace[0]["lr"])
        self.assertIn("sp", trace[0])
        self.assertEqual(0, status["argument_trace_dropped"])

    def test_rpc_hook_sequence_can_fill_using_callback_arguments(self):
        from emu_rpc.server.tools.hooks import _handle_hook_sequence

        emu = self._make_arm_emu(bytes.fromhex("1eff2fe1"))
        emu.setData(0x3000, bytes(16))
        ctx = SimpleNamespace(emu=emu)
        _handle_hook_sequence(
            ctx,
            {
                "address": 0x1000,
                "argc": 3,
                "actions": [
                    {
                        "operations": [
                            {
                                "fill": {
                                    "destination": {"arg": 0},
                                    "value": {"arg": 1},
                                    "length": {"arg": 2},
                                },
                            }
                        ],
                        "retval": {"arg": 0},
                    }
                ],
                "repeat_last": True,
            },
        )

        self.assertEqual(
            0x3000, emu.eFunc(address=0x1000, retAddr=0x2000, args=[0x3000, 0xA5, 9])
        )
        self.assertEqual(bytes.fromhex("a5" * 9), emu.mem_read(0x3000, 9))

    def test_rpc_hook_sequence_fill_can_map_dynamic_destination(self):
        from emu_rpc.server.tools.hooks import _handle_hook_sequence

        emu = self._make_arm_emu(bytes.fromhex("1eff2fe1"))
        ctx = SimpleNamespace(emu=emu)
        _handle_hook_sequence(
            ctx,
            {
                "address": 0x1000,
                "argc": 1,
                "actions": [
                    {
                        "operations": [
                            {
                                "fill": {
                                    "destination": {"arg": 0},
                                    "value": 0xA5,
                                    "length": 0x2000,
                                    "map_destination": True,
                                }
                            }
                        ],
                        "retval": 0,
                    }
                ],
            },
        )

        emu.eFunc(address=0x1000, retAddr=0x2000, args=[0x50000004])

        self.assertEqual(b"\xa5", bytes(emu.mem_read(0x50002003, 1)))

    def test_rpc_hook_sequence_stream_copies_across_calls_then_advances(self):
        from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1
        from emu_rpc.server.tools.hooks import (
            _handle_hook_sequence,
            _handle_hook_sequence_status,
        )

        emu = self._make_arm_emu(bytes.fromhex("1eff2fe1"))
        emu.setData(0x3000, bytes(32))
        emu.setData(0x3010, (6).to_bytes(4, "little"))
        emu.setData(0x4000, b"abcdefghij")
        ctx = SimpleNamespace(emu=emu)
        address = 0x1000
        _handle_hook_sequence(
            ctx,
            {
                "address": address,
                "argc": 2,
                "actions": [
                    {
                        "operations": [
                            {
                                "stream_copy": {
                                    "destination": {"arg": 0},
                                    "source": 0x4000,
                                    "capacity_pointer": {"arg": 1},
                                    "total_length": 10,
                                },
                            }
                        ],
                        "retval": 0,
                    },
                    {
                        "operations": [
                            {
                                "write": {"address": {"arg": 0}, "data": "4f4b"},
                            }
                        ],
                        "retval": 0x42,
                    },
                ],
            },
        )

        self.assertEqual(
            0, emu.eFunc(address=address, retAddr=0x2000, args=[0x3000, 0x3010])
        )
        self.assertEqual(6, int.from_bytes(emu.mem_read(0x3010, 4), "little"))
        emu.emu.engine.reg_write(UC_ARM_REG_R0, 0x3006)
        emu.emu.engine.reg_write(UC_ARM_REG_R1, 0x3010)
        self.assertTrue(emu.emulate(startAddr=address, stopAddr=0x2000))
        self.assertEqual(0, emu.getReg(emu.emu.REG_RES))
        self.assertEqual(4, int.from_bytes(emu.mem_read(0x3010, 4), "little"))
        self.assertEqual(b"abcdefghij", emu.mem_read(0x3000, 10))
        emu.emu.engine.reg_write(UC_ARM_REG_R0, 0x300A)
        emu.emu.engine.reg_write(UC_ARM_REG_R1, 0x3010)
        self.assertTrue(emu.emulate(startAddr=address, stopAddr=0x2000))
        self.assertEqual(0x42, emu.getReg(emu.emu.REG_RES))
        self.assertEqual(b"OK", emu.mem_read(0x300A, 2))

        status = _handle_hook_sequence_status(ctx, {"address": address})
        self.assertEqual(3, status["actions_applied"])
        self.assertEqual({"0": {"copied": 10, "total": 10}}, status["stream_progress"])
        self.assertEqual([], status["errors"])

    def test_rpc_hook_sequence_stream_copy_must_be_the_only_action_operation(self):
        from emu_rpc.server.tools.hooks import _handle_hook_sequence

        emu = self._make_arm_emu(bytes.fromhex("1eff2fe1"))
        ctx = SimpleNamespace(emu=emu)
        with self.assertRaisesRegex(ValueError, "must be its only operation"):
            _handle_hook_sequence(
                ctx,
                {
                    "address": 0x1000,
                    "argc": 2,
                    "actions": [
                        {
                            "operations": [
                                {
                                    "stream_copy": {
                                        "destination": {"arg": 0},
                                        "source": 0x4000,
                                        "capacity_pointer": {"arg": 1},
                                        "total_length": 4,
                                    }
                                },
                                {"write": {"address": 0x3000, "data": "00"}},
                            ],
                        }
                    ],
                },
            )

    def test_rpc_hook_sequence_stream_copy_can_interleave_control_payloads(self):
        from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1
        from emu_rpc.server.tools.hooks import (
            _handle_hook_sequence,
            _handle_hook_sequence_status,
        )

        emu = self._make_arm_emu(bytes.fromhex("1eff2fe1"))
        emu.setData(0x3000, bytes(32))
        emu.setData(0x3020, (64).to_bytes(4, "little"))
        emu.setData(0x3100, bytes(16))
        emu.setData(0x4000, b"abcdef")
        ctx = SimpleNamespace(emu=emu)
        address = 0x1000
        _handle_hook_sequence(
            ctx,
            {
                "address": address,
                "argc": 2,
                "actions": [
                    {
                        "operations": [
                            {
                                "stream_copy": {
                                    "destination": {"arg": 0},
                                    "source": 0x4000,
                                    "capacity_pointer": {"arg": 1},
                                    "total_length": 6,
                                    "interleave": "41434b00",
                                },
                            }
                        ],
                        "retval": 0,
                    },
                    {
                        "operations": [
                            {
                                "write": {"address": {"arg": 0}, "data": "4f4b"},
                            }
                        ],
                        "retval": 0x42,
                    },
                ],
            },
        )

        self.assertEqual(
            0, emu.eFunc(address=address, retAddr=0x2000, args=[0x3000, 0x3020])
        )
        self.assertEqual(b"ACK\0", emu.mem_read(0x3000, 4))
        self.assertEqual(4, int.from_bytes(emu.mem_read(0x3020, 4), "little"))

        def invoke(destination, capacity):
            emu.emu.engine.reg_write(UC_ARM_REG_R0, destination)
            emu.emu.engine.reg_write(UC_ARM_REG_R1, 0x3020)
            emu.mem_write(0x3020, capacity.to_bytes(4, "little"))
            self.assertTrue(emu.emulate(startAddr=address, stopAddr=0x2000))
            return emu.getReg(emu.emu.REG_RES)

        self.assertEqual(0, invoke(0x3100, 4))
        self.assertEqual(b"abcd", emu.mem_read(0x3100, 4))
        self.assertEqual(0, invoke(0x3000, 64))
        self.assertEqual(b"ACK\0", emu.mem_read(0x3000, 4))
        self.assertEqual(0, invoke(0x3104, 4))
        self.assertEqual(b"abcdef", emu.mem_read(0x3100, 6))
        self.assertEqual(0x42, invoke(0x3008, 64))
        self.assertEqual(b"OK", emu.mem_read(0x3008, 2))

        status = _handle_hook_sequence_status(ctx, {"address": address})
        self.assertEqual(5, status["actions_applied"])
        self.assertEqual(
            {"0": {"copied": 6, "total": 6, "phase": "complete"}},
            status["stream_progress"],
        )
        self.assertEqual([], status["errors"])

    def test_rpc_hook_sequence_stream_copy_can_map_dynamic_destination(self):
        from emu_rpc.server.tools.hooks import (
            _handle_hook_sequence,
            _handle_hook_sequence_status,
        )

        emu = self._make_arm_emu(bytes.fromhex("1eff2fe1"))
        emu.setData(0x3020, bytes(4))
        emu.setData(0x4000, b"abcd")
        emu.emu_setup(stopAddr=0x2000, args=[], DisablePatchRA=False)
        ctx = SimpleNamespace(emu=emu)
        address = 0x1000
        _handle_hook_sequence(
            ctx,
            {
                "address": address,
                "argc": 2,
                "actions": [
                    {
                        "operations": [
                            {
                                "stream_copy": {
                                    "destination": {"arg": 0},
                                    "source": 0x4000,
                                    "capacity_pointer": {"arg": 1},
                                    "total_length": 4,
                                    "interleave": "41434b00",
                                    "map_destination": True,
                                }
                            }
                        ],
                        "retval": 0,
                    }
                ],
            },
        )

        def invoke(destination, capacity):
            emu.mem_write(0x3020, capacity.to_bytes(4, "little"))
            return emu.eFunc(
                address=address, retAddr=0x2000, args=[destination, 0x3020]
            )

        self.assertEqual(0, invoke(0x50000000, 64))
        self.assertEqual(0, invoke(0x50000004, 4))
        self.assertEqual(b"ACK\0abcd", bytes(emu.mem_read(0x50000000, 8)))
        status = _handle_hook_sequence_status(ctx, {"address": address})
        self.assertEqual([], status["errors"])
        self.assertEqual(
            {"0": {"copied": 4, "total": 4, "phase": "complete"}},
            status["stream_progress"],
        )

    def test_rpc_hook_sequence_maps_large_stream_destination_once(self):
        from emu_rpc.server.tools.hooks import _handle_hook_sequence

        emu = self._make_arm_emu(bytes.fromhex("1eff2fe1"))
        emu.setData(0x3020, bytes(4))
        emu.setData(0x4000, b"abcd")
        emu.emu_setup(stopAddr=0x2000, args=[], DisablePatchRA=False)
        ctx = SimpleNamespace(emu=emu)
        address = 0x1000
        _handle_hook_sequence(
            ctx,
            {
                "address": address,
                "argc": 2,
                "actions": [
                    {
                        "operations": [
                            {
                                "stream_copy": {
                                    "destination": {"arg": 0},
                                    "source": 0x4000,
                                    "capacity_pointer": {"arg": 1},
                                    "total_length": 0x2000,
                                    "interleave": "41434b00",
                                    "map_destination": True,
                                }
                            }
                        ],
                        "retval": 0,
                    }
                ],
            },
        )

        def invoke(destination, capacity):
            emu.mem_write(0x3020, capacity.to_bytes(4, "little"))
            return emu.eFunc(
                address=address, retAddr=0x2000, args=[destination, 0x3020]
            )

        self.assertEqual(0, invoke(0x50000000, 64))
        self.assertEqual(0, invoke(0x50000004, 4))
        regions = list(emu.emu.engine.mem_regions())
        self.assertTrue(
            any(start <= 0x50001FFF <= end for start, end, _permissions in regions),
            regions,
        )
        self.assertEqual(b"ACK\0abcd", bytes(emu.mem_read(0x50000000, 8)))

    def test_rpc_hook_sequence_rejects_invalid_argument_indexes(self):
        from emu_rpc.server.tools.hooks import _handle_hook_sequence

        emu = self._make_arm_emu(bytes.fromhex("1eff2fe1"))
        ctx = SimpleNamespace(emu=emu)
        with self.assertRaisesRegex(ValueError, "argument index"):
            _handle_hook_sequence(
                ctx,
                {
                    "address": 0x1000,
                    "argc": 2,
                    "actions": [
                        {
                            "operations": [
                                {
                                    "write": {"address": {"arg": 2}, "data": "00"},
                                }
                            ],
                        }
                    ],
                },
            )

    def test_rpc_hook_sequence_reports_failed_memory_assertions(self):
        from emu_rpc.server.tools.hooks import (
            _handle_hook_sequence,
            _handle_hook_sequence_status,
        )

        emu = self._make_arm_emu(bytes.fromhex("1eff2fe1"))
        emu.setData(0x3000, bytes.fromhex("01020304"))
        ctx = SimpleNamespace(emu=emu)
        address = 0x1000
        _handle_hook_sequence(
            ctx,
            {
                "address": address,
                "actions": [
                    {
                        "operations": [
                            {
                                "assert": {"address": 0x3000, "data": "aabbccdd"},
                            }
                        ],
                        "retval": 0,
                    }
                ],
            },
        )

        self.assertEqual(
            0xFFFFFFFF, emu.eFunc(address=address, retAddr=0x2000, args=[])
        )
        status = _handle_hook_sequence_status(ctx, {"address": address})
        self.assertEqual(0, status["actions_applied"])
        self.assertEqual(False, status["repeat_last"])
        self.assertIn("Memory assertion failed", status["errors"][0]["message"])

    def test_rpc_hook_sequence_reports_arguments_and_failing_write_address(self):
        from emu_rpc.server.tools.hooks import (
            _handle_hook_sequence,
            _handle_hook_sequence_status,
        )

        emu = self._make_arm_emu(bytes.fromhex("1eff2fe1"))
        ctx = SimpleNamespace(emu=emu)
        address = 0x1000
        _handle_hook_sequence(
            ctx,
            {
                "address": address,
                "argc": 1,
                "actions": [
                    {
                        "operations": [
                            {"write": {"address": {"arg": 0}, "data": "aabb"}}
                        ],
                    }
                ],
            },
        )

        self.assertEqual(
            0xFFFFFFFF, emu.eFunc(address=address, retAddr=0x2000, args=[0xDEAD0000])
        )
        error = _handle_hook_sequence_status(ctx, {"address": address})["errors"][0]
        self.assertEqual([0xDEAD0000], error["args"])
        self.assertEqual(0, error["operation_index"])
        self.assertEqual(
            {"type": "write", "address": 0xDEAD0000, "length": 2}, error["operation"]
        )
        self.assertIn("Invalid memory write", error["message"])

    def test_rpc_hook_sequence_condition_skips_without_consuming_action(self):
        from emu_rpc.server.tools.hooks import (
            _handle_hook_sequence,
            _handle_hook_sequence_status,
        )

        emu = self._make_arm_emu(bytes.fromhex("1eff2fe1"))
        emu.setData(0x3000, bytes(4))
        ctx = SimpleNamespace(emu=emu)
        address = 0x1000
        _handle_hook_sequence(
            ctx,
            {
                "address": address,
                "argc": 1,
                "actions": [
                    {
                        "when": {"arg": 0, "not_equals": 0},
                        "skip_retval": 0xC0030007,
                        "operations": [
                            {"write": {"address": {"arg": 0}, "data": "aabb"}}
                        ],
                        "retval": 0,
                    }
                ],
            },
        )

        self.assertEqual(
            0xC0030007,
            emu.eFunc(address=address, retAddr=0x2000, args=[0]),
        )
        self.assertEqual(
            0,
            _handle_hook_sequence_status(ctx, {"address": address})["actions_applied"],
        )
        self.assertEqual(0, int.from_bytes(emu.mem_read(0x3000, 2), "little"))
        self.assertEqual(0, emu.eFunc(address=address, retAddr=0x2000, args=[0x3000]))
        self.assertEqual(bytes.fromhex("aabb"), emu.mem_read(0x3000, 2))
        status = _handle_hook_sequence_status(ctx, {"address": address})
        self.assertGreaterEqual(status["calls"], 2)
        self.assertEqual(1, status["conditional_skips"])
        self.assertEqual(1, status["actions_applied"])

    def test_rpc_hook_sequence_can_require_mapped_argument(self):
        from emu_rpc.server.tools.hooks import (
            _handle_hook_sequence,
            _handle_hook_sequence_status,
        )

        emu = self._make_arm_emu(bytes.fromhex("1eff2fe1"))
        emu.setData(0x3000, bytes(4))
        ctx = SimpleNamespace(emu=emu)
        address = 0x1000
        _handle_hook_sequence(
            ctx,
            {
                "address": address,
                "argc": 1,
                "actions": [
                    {
                        "when": {"arg": 0, "mapped": True},
                        "skip_retval": 0xC0030007,
                        "operations": [
                            {"write": {"address": {"arg": 0}, "data": "aabb"}}
                        ],
                        "retval": 0,
                    }
                ],
            },
        )

        self.assertEqual(
            0xC0030007,
            emu.eFunc(address=address, retAddr=0x2000, args=[0xC0030007]),
        )
        self.assertEqual(
            0,
            _handle_hook_sequence_status(ctx, {"address": address})["actions_applied"],
        )
        self.assertEqual(0, emu.eFunc(address=address, retAddr=0x2000, args=[0x3000]))
        self.assertEqual(bytes.fromhex("aabb"), emu.mem_read(0x3000, 2))
        status = _handle_hook_sequence_status(ctx, {"address": address})
        self.assertEqual(1, status["conditional_skips"])
        self.assertEqual(1, status["actions_applied"])

    def test_rpc_call_recorder_observes_args_and_preserves_native_execution(self):
        from emu_rpc.server.tools.hooks import (
            _handle_record_calls,
            _handle_record_calls_status,
        )

        # BL 0x1010; BX LR; padding; add r0,r0,r1; BX LR.
        code = bytes.fromhex("020000eb1eff2fe10000000000000000010080e01eff2fe1")
        emu = self._make_arm_emu(code)
        ctx = SimpleNamespace(emu=emu)
        result = _handle_record_calls(
            ctx, {"address": 0x1010, "argc": 2, "max_events": 2}
        )

        self.assertEqual(0x1010, result["address"])
        self.assertEqual(16, emu.eFunc(address=0x1000, retAddr=0x1004, args=[7, 9]))
        status = _handle_record_calls_status(ctx, {"address": 0x1010})
        self.assertEqual(1, status["calls"])
        self.assertEqual(0, status["dropped"])
        self.assertEqual([7, 9], status["events"][0]["args"])
        self.assertEqual(0x1010, status["events"][0]["pc"])

    def test_rpc_call_recorder_can_capture_bounded_argument_memory(self):
        from emu_rpc.server.tools.hooks import (
            _handle_record_calls,
            _handle_record_calls_status,
        )

        code = bytes.fromhex("020000eb1eff2fe10000000000000000010080e01eff2fe1")
        emu = self._make_arm_emu(code)
        emu.setData(0x3000, bytes.fromhex("aabbccddeeff"))
        ctx = SimpleNamespace(emu=emu)
        _handle_record_calls(
            ctx,
            {
                "address": 0x1010,
                "argc": 2,
                "capture": {"address_arg": 0, "length_arg": 1, "max_length": 4},
            },
        )

        self.assertEqual(
            0x3006, emu.eFunc(address=0x1000, retAddr=0x1004, args=[0x3000, 6])
        )
        event = _handle_record_calls_status(ctx, {"address": 0x1010})["events"][0]
        self.assertEqual(
            {
                "address": 0x3000,
                "requested_length": 6,
                "data": "aabbccdd",
            },
            event["capture"],
        )

    def test_rpc_call_recorder_caps_events_and_rejects_duplicate_probe(self):
        from emu_rpc.server.tools.hooks import (
            _handle_record_calls,
            _handle_record_calls_status,
        )

        emu = self._make_arm_emu(bytes.fromhex("1eff2fe1"))
        ctx = SimpleNamespace(emu=emu)
        _handle_record_calls(ctx, {"address": 0x1000, "argc": 1, "max_events": 1})
        with self.assertRaisesRegex(ValueError, "already installed"):
            _handle_record_calls(ctx, {"address": 0x1000, "argc": 1})
        emu.eFunc(address=0x1000, retAddr=0x2000, args=[1])
        emu.eFunc(address=0x1000, retAddr=0x2000, args=[2])
        status = _handle_record_calls_status(ctx, {"address": 0x1000})
        self.assertGreater(status["calls"], 1)
        self.assertEqual(status["calls"] - 1, status["dropped"])
        self.assertEqual(1, len(status["events"]))
        self.assertEqual([1], status["events"][0]["args"])
