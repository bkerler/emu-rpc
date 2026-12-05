import unittest
from pathlib import Path
from unittest.mock import patch

from click.testing import CliRunner

from emu_rpc.cli import cli


class TestCreateCommand(unittest.TestCase):
    def test_create_forwards_backend_options(self):
        runner = CliRunner()
        with patch("emu_rpc.cli._rpc_command") as rpc_command:
            result = runner.invoke(
                cli,
                [
                    "create",
                    "--project",
                    "test-project",
                    "--arch",
                    "arm",
                    "--mode",
                    "arm",
                    "--options",
                    '{"vfp": true}',
                ],
            )

        self.assertEqual(0, result.exit_code, result.output)
        args = rpc_command.call_args.args[2]
        self.assertEqual({"vfp": True}, args["options"])

    def test_create_rejects_non_object_backend_options(self):
        runner = CliRunner()
        with patch("emu_rpc.cli._rpc_command") as rpc_command:
            result = runner.invoke(
                cli,
                [
                    "create",
                    "--project",
                    "test-project",
                    "--options",
                    "[true]",
                ],
            )

        self.assertNotEqual(0, result.exit_code)
        self.assertIn("--options must be a JSON object string", result.output)
        rpc_command.assert_not_called()


class TestHookSequenceCommand(unittest.TestCase):
    def test_hook_sequence_forwards_actions(self):
        runner = CliRunner()
        with patch("emu_rpc.cli._rpc_command") as rpc_command:
            result = runner.invoke(
                cli,
                [
                    "hook-sequence",
                    "0x1000",
                    '[{"operations":[{"write":{"address":{"arg":0},"data":"4f4b00"}}],"retval":0}]',
                    "--argc",
                    "2",
                    "--capture-args",
                    "--project",
                    "test-project",
                ],
            )

        self.assertEqual(0, result.exit_code, result.output)
        self.assertEqual("hook_sequence", rpc_command.call_args.args[1])
        args = rpc_command.call_args.args[2]
        self.assertEqual(0x1000, args["address"])
        self.assertEqual(2, args["argc"])
        self.assertTrue(args["capture_args"])
        self.assertEqual("4f4b00", args["actions"][0]["operations"][0]["write"]["data"])

    def test_hook_sequence_rejects_malformed_json(self):
        runner = CliRunner()
        with patch("emu_rpc.cli._rpc_command") as rpc_command:
            result = runner.invoke(
                cli,
                ["hook-sequence", "0x1000", "not-json", "--project", "test-project"],
            )

        self.assertNotEqual(0, result.exit_code)
        self.assertIn("ACTIONS_JSON must be a JSON list", result.output)
        rpc_command.assert_not_called()


class TestRecordCallsCommand(unittest.TestCase):
    def test_record_calls_forwards_bounded_probe(self):
        runner = CliRunner()
        with patch("emu_rpc.cli._rpc_command") as rpc_command:
            result = runner.invoke(
                cli,
                [
                    "record-calls",
                    "0x1234",
                    "--argc",
                    "2",
                    "--max-events",
                    "8",
                    "--project",
                    "test-project",
                ],
            )

        self.assertEqual(0, result.exit_code, result.output)
        rpc_command.assert_called_once_with(
            Path("test-project").resolve(),
            "record_calls",
            {
                "address": 0x1234,
                "argc": 2,
                "max_events": 8,
            },
        )

    def test_record_calls_forwards_memory_capture_descriptor(self):
        runner = CliRunner()
        with patch("emu_rpc.cli._rpc_command") as rpc_command:
            result = runner.invoke(
                cli,
                [
                    "record-calls",
                    "0x1234",
                    "--argc",
                    "2",
                    "--capture",
                    '{"address_arg":0,"length_arg":1,"max_length":64}',
                    "--project",
                    "test-project",
                ],
            )

        self.assertEqual(0, result.exit_code, result.output)
        self.assertEqual(
            {
                "address": 0x1234,
                "argc": 2,
                "max_events": 256,
                "capture": {"address_arg": 0, "length_arg": 1, "max_length": 64},
            },
            rpc_command.call_args.args[2],
        )


class TestStopEmuCommand(unittest.TestCase):
    def test_stop_emu_uses_cancellation_route_not_server_shutdown(self):
        runner = CliRunner()
        with patch("emu_rpc.cli._rpc_command") as rpc_command:
            result = runner.invoke(cli, ["stop-emu", "--project", "test-project"])

        self.assertEqual(0, result.exit_code, result.output)
        self.assertEqual("stop_emu", rpc_command.call_args.args[1])
