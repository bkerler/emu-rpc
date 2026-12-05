"""Client for communicating with the emu-rpc daemon."""

from __future__ import annotations

import json
import uuid
from pathlib import Path

from emu_rpc import session as session_mod
from emu_rpc.transport import Endpoint, connect, endpoint_from_session


class DaemonNotRunning(Exception):
    """Raised when the daemon socket doesn't exist or can't be connected to."""

    pass


class DaemonError(Exception):
    """Raised when the daemon returns an error response (ok: false)."""

    def __init__(self, error: str, message: str, full_response: dict):
        super().__init__(message)
        self.error = error
        self.full_response = full_response


_TIMEOUT_ARG_KEYS = ("timeout", "analysis_timeout")
_DEFAULT_SOCKET_TIMEOUT: float = 120.0
_SOCKET_TIMEOUT_BUFFER: float = 30.0


def _derive_socket_timeout(args: dict | None) -> float:
    if not args:
        return _DEFAULT_SOCKET_TIMEOUT
    timeouts = [
        float(args[k])
        for k in _TIMEOUT_ARG_KEYS
        if args.get(k) is not None and float(args[k]) > 0
    ]
    if timeouts:
        return max(timeouts) + _SOCKET_TIMEOUT_BUFFER
    return _DEFAULT_SOCKET_TIMEOUT


def send_request(
    socket_path: Path | Endpoint,
    cmd: str,
    args: dict | None = None,
    *,
    socket_timeout: float | None = None,
) -> dict:
    """Send a JSON-RPC-style request to the daemon and return the parsed response."""
    endpoint = (
        socket_path
        if isinstance(socket_path, Endpoint)
        else Endpoint(kind="unix", path=Path(socket_path))
    )

    effective_timeout = (
        socket_timeout if socket_timeout is not None else _derive_socket_timeout(args)
    )

    request = {
        "id": str(uuid.uuid4()),
        "cmd": cmd,
        "args": args or {},
    }
    request_bytes = (json.dumps(request) + "\n").encode("utf-8")

    try:
        sock = connect(endpoint, effective_timeout)
    except (ConnectionRefusedError, FileNotFoundError, OSError) as e:
        raise DaemonNotRunning(f"Cannot connect to daemon at {endpoint.label}: {e}")

    try:
        sock.sendall(request_bytes)
        buf = b""
        while b"\n" not in buf:
            chunk = sock.recv(65536)
            if not chunk:
                break
            buf += chunk
    finally:
        sock.close()

    if not buf.strip():
        raise DaemonError("EmptyResponse", "Daemon returned empty response", {})

    response = json.loads(buf.decode().strip())

    if not response.get("ok", False):
        raise DaemonError(
            response.get("error", "UnknownError"),
            response.get("message", "Unknown error from daemon"),
            response,
        )

    return response


def send_request_with_auto_restart(
    project_binary: Path,
    cmd: str,
    args: dict | None = None,
    *,
    socket_timeout: float | None = None,
) -> dict:
    """Send a request, auto-restarting the daemon if it's not running."""
    from emu_rpc import daemon as daemon_mod

    endpoint = session_mod.endpoint_for_project(project_binary)

    try:
        return send_request(endpoint, cmd, args, socket_timeout=socket_timeout)
    except DaemonNotRunning:
        pass

    session = session_mod.load(project_binary)
    if session is None:
        raise DaemonNotRunning(
            f"Daemon not running. Start it with: emu-rpc start --project {project_binary}"
        )

    try:
        daemon_mod.start_background(session)
    except Exception:
        raise DaemonNotRunning(
            f"Failed to restart daemon. Please run: emu-rpc start --project {project_binary}"
        )

    return send_request(
        endpoint_from_session(session), cmd, args, socket_timeout=socket_timeout
    )
