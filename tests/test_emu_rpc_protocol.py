"""Tests for the emu-rpc socket protocol and server dispatch."""

from __future__ import annotations

import json
import socket
import sys
import threading
import time
import uuid
from pathlib import Path
from unittest.mock import MagicMock

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from emu_rpc.server import main as server_main
from emu_rpc.session import Session
from emu_rpc.transport import Endpoint, connect


def _make_mock_context():
    ctx = MagicMock()
    ctx.emu = None
    ctx.run_on_main_thread = lambda fn, *a, **kw: fn(*a, **kw)
    return ctx


def _free_tcp_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _send_request(endpoint: Endpoint, cmd: str, args: dict | None = None) -> dict:
    request = {"id": str(uuid.uuid4()), "cmd": cmd, "args": args or {}}
    s = connect(endpoint, 5)
    s.sendall((json.dumps(request) + "\n").encode())
    buf = b""
    while b"\n" not in buf:
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    s.close()
    return json.loads(buf.decode().strip())


def test_zero_emulation_timeout_uses_default_rpc_timeout():
    from emu_rpc.client import _DEFAULT_SOCKET_TIMEOUT, _derive_socket_timeout

    assert (
        _derive_socket_timeout({"timeout": 0, "maxSteps": 3_000_000})
        == _DEFAULT_SOCKET_TIMEOUT
    )
    assert _derive_socket_timeout({"analysis_timeout": 5}) == 35


class TestProtocol:
    @pytest.fixture(autouse=True)
    def setup_server(self, tmp_path):
        server_main._HANDLERS.clear()

        def echo_handler(ctx, args):
            return {"echo": args}

        server_main.register_handler("echo", echo_handler)

        self.endpoint = Endpoint(kind="tcp", port=_free_tcp_port())
        self.sock_path = tmp_path / "test.sock"
        session = Session(
            mode="headless",
            project_binary=tmp_path / "test.bin",
            socket_path=self.sock_path,
            transport=self.endpoint.kind,
            host=self.endpoint.host,
            port=self.endpoint.port,
        )

        self.ctx = _make_mock_context()
        self.server_thread = threading.Thread(
            target=server_main.run_server,
            args=(session, self.ctx),
            daemon=True,
        )
        self.server_thread.start()

        deadline = time.time() + 5
        while time.time() < deadline:
            try:
                if _send_request(self.endpoint, "ping")["ok"]:
                    break
            except Exception:
                pass
            time.sleep(0.05)
        else:
            pytest.fail("Server endpoint did not become reachable")

        yield

        # Teardown: stop the server cleanly
        try:
            _send_request(self.endpoint, "stop")
        except Exception:
            pass
        self.server_thread.join(timeout=2)

    def test_ping(self):
        resp = _send_request(self.endpoint, "ping")
        assert resp["ok"] is True
        assert resp["result"]["status"] == "alive"

    def test_echo_handler(self):
        resp = _send_request(self.endpoint, "echo", {"hello": "world"})
        assert resp["ok"] is True
        assert resp["result"]["echo"] == {"hello": "world"}

    def test_unknown_command(self):
        resp = _send_request(self.endpoint, "nonexistent_cmd")
        assert resp["ok"] is False
        assert resp["error"] == "UnknownCommand"

    def test_stop_emu_bypasses_handler_lock_and_requests_cancellation(self):
        self.ctx.emu = MagicMock()
        self.ctx.emu.active = True
        self.ctx.emu._uc = MagicMock()
        response = {}
        request_thread = threading.Thread(
            target=lambda: response.update(_send_request(self.endpoint, "stop_emu")),
            daemon=True,
        )

        with server_main._HANDLER_LOCK:
            request_thread.start()
            request_thread.join(timeout=2)
            assert (
                not request_thread.is_alive()
            ), "stop_emu waited behind the active emulate lock"

        assert response["ok"] is True
        assert response["result"]["status"] == "stop_requested"
        assert self.ctx.emu.active is False
        self.ctx.emu.stop.assert_called_once_with()

    def test_stop(self):
        resp = _send_request(self.endpoint, "stop")
        assert resp["ok"] is True
        self.server_thread.join(timeout=5)
        assert not self.server_thread.is_alive()

    def test_invalid_json(self):
        s = connect(self.endpoint, 5)
        s.sendall(b"not valid json\n")
        buf = b""
        while b"\n" not in buf:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
        s.close()
        resp = json.loads(buf.decode().strip())
        assert resp["ok"] is False
        assert resp["error"] == "InvalidJSON"

    def test_request_id_echoed(self):
        req_id = "test-id-12345"
        request = {"id": req_id, "cmd": "ping", "args": {}}
        s = connect(self.endpoint, 5)
        s.sendall((json.dumps(request) + "\n").encode())
        buf = b""
        while b"\n" not in buf:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
        s.close()
        resp = json.loads(buf.decode().strip())
        assert resp["id"] == req_id
