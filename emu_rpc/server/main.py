"""Socket server for emu-rpc.

Accepts newline-delimited JSON requests and dispatches to tool handlers.
"""

from __future__ import annotations

import json
import logging
import socket
import sys
import threading
import uuid
from typing import Any

from emu_rpc.session import Session
from emu_rpc.transport import (
    advisory_lock,
    bind,
    cleanup,
    endpoint_from_session,
    lock_path_for_endpoint,
)

logger = logging.getLogger("emu-rpc.server")

_HANDLERS: dict[str, Any] = {}
_HANDLER_LOCK = threading.Lock()


def register_handler(cmd: str, handler):
    """Register a command handler function."""
    _HANDLERS[cmd] = handler


def _handle_connection(conn: socket.socket, ctx: Any, shutdown_event: threading.Event):
    """Handle a single client connection: read request, dispatch, send response."""
    try:
        buf = b""
        while b"\n" not in buf:
            chunk = conn.recv(65536)
            if not chunk:
                return
            buf += chunk

        line = buf.decode("utf-8").strip()
        if not line:
            return

        try:
            request = json.loads(line)
        except json.JSONDecodeError as e:
            response = {
                "id": None,
                "ok": False,
                "error": "InvalidJSON",
                "message": f"Malformed JSON: {e}",
            }
            conn.sendall((json.dumps(response) + "\n").encode())
            return

        req_id = request.get("id", str(uuid.uuid4()))
        cmd = request.get("cmd", "")
        args = request.get("args", {})

        if cmd == "ping":
            response = {"id": req_id, "ok": True, "result": {"status": "alive"}}
        elif cmd == "stop":
            response = {"id": req_id, "ok": True, "result": {"status": "stopping"}}
            conn.sendall((json.dumps(response) + "\n").encode())
            shutdown_event.set()
            return
        elif cmd in _HANDLERS:
            try:
                if cmd == "stop_emu":
                    # Cancellation must be able to interrupt an emulate
                    # handler that currently owns _HANDLER_LOCK.
                    result = _HANDLERS[cmd](ctx, args)
                else:

                    def _dispatch():
                        with _HANDLER_LOCK:
                            return _HANDLERS[cmd](ctx, args)

                    if hasattr(ctx, "run_on_main_thread"):
                        result = ctx.run_on_main_thread(_dispatch)
                    else:
                        result = _dispatch()

                response = {"id": req_id, "ok": True, "result": result}
            except Exception as e:
                error_type = type(e).__name__
                response = {
                    "id": req_id,
                    "ok": False,
                    "error": error_type,
                    "message": str(e),
                }
                logger.error(f"Error handling '{cmd}': {e}", exc_info=True)
        else:
            response = {
                "id": req_id,
                "ok": False,
                "error": "UnknownCommand",
                "message": f"Unknown command: {cmd}. Available: {sorted(list(_HANDLERS.keys()) + ['ping', 'stop'])}",
            }

        conn.sendall((json.dumps(response) + "\n").encode())

    except Exception as e:
        logger.error(f"Connection handler error: {e}", exc_info=True)
    finally:
        conn.close()


def run_server(session: Session, ctx: Any, *, synchronous: bool = False) -> None:
    """Run the RPC server on a local socket.

    Blocks until a 'stop' command is received or the process is interrupted.
    """
    logging.basicConfig(
        level=logging.DEBUG,
        format="%(asctime)s %(name)s %(levelname)s: %(message)s",
        stream=sys.stderr,
    )

    from emu_rpc.server.tools import register_all_tools

    register_all_tools()

    endpoint = endpoint_from_session(session)
    if endpoint.kind == "tcp" and session.socket_path.is_socket():
        raise RuntimeError(
            f"Unix daemon already owns {session.socket_path}; stop it before switching to TCP"
        )
    # Serialize bind+listen so a second daemon cannot unlink a socket in the
    # small interval between the first daemon binding it and listening.
    with advisory_lock(lock_path_for_endpoint(endpoint, "server-start")):
        server_sock = bind(endpoint)
        try:
            server_sock.listen(5)
            if endpoint.kind == "tcp":
                session.socket_path.touch()
        except Exception:
            server_sock.close()
            cleanup(endpoint)
            raise
    server_sock.settimeout(1.0)

    shutdown_event = threading.Event()

    logger.info(f"emu-rpc server listening on {endpoint.label}")
    print(f"emu-rpc server listening on {endpoint.label}", file=sys.stderr)

    try:
        while not shutdown_event.is_set():
            try:
                conn, _ = server_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            if synchronous:
                _handle_connection(conn, ctx, shutdown_event)
            else:
                t = threading.Thread(
                    target=_handle_connection,
                    args=(conn, ctx, shutdown_event),
                    daemon=True,
                )
                t.start()
    finally:
        server_sock.close()
        cleanup(endpoint)
        if endpoint.kind == "tcp":
            session.socket_path.unlink(missing_ok=True)
        logger.info("Server shut down.")
        print("Server shut down.", file=sys.stderr)
