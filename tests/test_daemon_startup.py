import os
import socket
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import Mock, patch

from emu_rpc import daemon, session as session_mod
from emu_rpc.session import Session
from emu_rpc.transport import bind, cleanup, endpoint_from_session


class TestDaemonStartup(unittest.TestCase):
    def test_concurrent_start_requests_launch_only_one_daemon(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            project = Path(temp_dir) / "offline.emu"
            session = Session(
                mode="headless",
                project_binary=project,
                socket_path=session_mod.socket_path_for_project(project),
                arch="arm",
            )
            state = {"running": False, "launches": 0}
            state_lock = threading.Lock()

            def is_running(_endpoint):
                with state_lock:
                    return state["running"]

            def popen(*_args, **_kwargs):
                with state_lock:
                    state["launches"] += 1
                    state["running"] = True
                return Mock(poll=Mock(return_value=None))

            with (
                patch.object(daemon, "is_running", side_effect=is_running),
                patch.object(daemon.subprocess, "Popen", side_effect=popen),
                patch.object(daemon.time, "sleep", return_value=None),
            ):
                with ThreadPoolExecutor(max_workers=2) as executor:
                    results = list(
                        executor.map(
                            lambda _index: daemon.start_background(session, timeout=2),
                            range(2),
                        )
                    )

            self.assertEqual([None, None], results)
            self.assertEqual(1, state["launches"])

    def test_start_fails_immediately_when_daemon_child_exits(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            project = Path(temp_dir) / "offline.emu"
            session = Session(
                mode="headless",
                project_binary=project,
                socket_path=session_mod.socket_path_for_project(project),
                arch="arm",
            )
            child = Mock(poll=Mock(return_value=1))

            def popen(*_args, **kwargs):
                kwargs["stdout"].write("PermissionError: socket bind denied\n")
                return child

            with (
                patch.object(daemon, "is_running", return_value=False),
                patch.object(daemon.subprocess, "Popen", side_effect=popen),
                patch.object(daemon.time, "sleep") as sleep,
            ):
                with self.assertRaisesRegex(
                    RuntimeError,
                    "(?s)exited with status 1.*PermissionError: socket bind denied",
                ):
                    daemon.start_background(session, timeout=60)

            sleep.assert_not_called()

    @unittest.skipUnless(
        hasattr(socket, "AF_UNIX") and os.name != "nt", "requires Unix sockets"
    )
    def test_bind_does_not_unlink_a_live_daemon_socket(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            endpoint_path = Path(temp_dir) / "live.sock"
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(str(endpoint_path))
            server.listen(1)
            try:
                with self.assertRaises(OSError):
                    bind(
                        endpoint_from_session(
                            Session(
                                mode="headless",
                                project_binary=Path(temp_dir) / "project.emu",
                                socket_path=endpoint_path,
                            )
                        )
                    )
                self.assertTrue(endpoint_path.exists())
            finally:
                server.close()
                cleanup(
                    endpoint_from_session(
                        Session(
                            mode="headless",
                            project_binary=Path(temp_dir) / "project.emu",
                            socket_path=endpoint_path,
                        )
                    )
                )

    @unittest.skipUnless(
        hasattr(socket, "AF_UNIX") and os.name != "nt", "requires Unix sockets"
    )
    def test_bind_reclaims_a_stale_unlistened_socket(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            endpoint_path = Path(temp_dir) / "stale.sock"
            stale_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            stale_socket.bind(str(endpoint_path))
            stale_socket.close()
            session = Session(
                mode="headless",
                project_binary=Path(temp_dir) / "project.emu",
                socket_path=endpoint_path,
            )
            endpoint = endpoint_from_session(session)

            active_socket = bind(endpoint)
            try:
                self.assertTrue(endpoint_path.exists())
            finally:
                active_socket.close()
                cleanup(endpoint)


if __name__ == "__main__":
    unittest.main()
