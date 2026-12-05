"""Daemon lifecycle management for emu-rpc."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

from emu_rpc.session import Session
from emu_rpc.transport import (
    Endpoint,
    advisory_lock,
    endpoint_from_session,
    lock_path_for_endpoint,
)


def is_running(socket_path: Path | Endpoint) -> bool:
    """Check if a daemon is responsive at the given socket path."""
    from emu_rpc.client import send_request

    try:
        resp = send_request(socket_path, "ping", {}, socket_timeout=5)
        return resp.get("ok", False)
    except Exception:
        return False


def start_blocking(session: Session) -> None:
    """Start the daemon in the foreground (blocking)."""
    from emu_rpc.server.main import run_server
    from emu_rpc.server.context import EmuContext

    if os.environ.get("EMU_RPC_TRANSPORT") == "tcp" and session.socket_path.is_socket():
        raise RuntimeError(
            f"Unix daemon already owns {session.socket_path}; stop it before switching to TCP"
        )

    ctx = EmuContext(session)
    try:
        run_server(session, ctx)
    except KeyboardInterrupt:
        print("\nShutting down...")
    finally:
        if hasattr(ctx, "close"):
            ctx.close()


def start_background(session: Session, timeout: float = 60.0) -> None:
    """Start the daemon in the background and wait for the socket to appear."""
    from emu_rpc import session as session_mod

    if os.environ.get("EMU_RPC_TRANSPORT") == "tcp" and session.socket_path.is_socket():
        raise RuntimeError(
            f"Unix daemon already owns {session.socket_path}; stop it before switching to TCP"
        )

    endpoint = endpoint_from_session(session)
    startup_lock = lock_path_for_endpoint(endpoint, "client-start")
    with advisory_lock(startup_lock):
        # Multiple CLI commands can notice a missing socket at once.  Serialize
        # their startup attempts and re-check after acquiring the lock so they
        # do not launch competing daemons for the same stateful project.
        if is_running(endpoint):
            return

        session_mod.save(session)
        log_dir = session.socket_path.parent
        log_dir.mkdir(parents=True, exist_ok=True)
        log_path = log_dir / f"{session.socket_path.stem}.log"

        env = dict(os.environ)
        cmd = [
            sys.executable,
            "-m",
            "emu_rpc.daemon",
            "--mode",
            session.mode,
            "--project",
            str(session.project_binary),
        ]
        if session.arch:
            cmd.extend(["--arch", session.arch])
        if session.mode_name:
            cmd.extend(["--emu-mode", session.mode_name])

        with open(log_path, "a") as log_fh:
            process = subprocess.Popen(
                cmd,
                stdout=log_fh,
                stderr=log_fh,
                start_new_session=True,
                env=env,
            )

        deadline = time.time() + timeout
        while time.time() < deadline:
            if is_running(endpoint):
                return
            return_code = process.poll()
            if return_code is not None:
                try:
                    with log_path.open("rb") as log_fh:
                        log_fh.seek(0, os.SEEK_END)
                        log_fh.seek(max(0, log_fh.tell() - 8192))
                        log_tail = log_fh.read().decode(errors="replace")
                    log_tail = "".join(log_tail.splitlines(keepends=True)[-20:])
                except OSError:
                    log_tail = ""
                detail = (
                    f"\nLast daemon log output:\n{log_tail.rstrip()}"
                    if log_tail
                    else ""
                )
                raise RuntimeError(
                    f"Daemon exited with status {return_code} before becoming responsive. "
                    f"Check logs at {log_path}{detail}"
                )
            time.sleep(0.5)

        raise TimeoutError(
            f"Daemon did not start within {timeout}s. Check logs at {log_path}"
        )


def stop_daemon(socket_path: Path | Endpoint) -> bool:
    """Send a stop command to a running daemon. Returns True if stopped."""
    from emu_rpc.client import send_request, DaemonNotRunning

    try:
        send_request(socket_path, "stop")
        return True
    except DaemonNotRunning:
        return False
    except Exception:
        return True


def main():
    """Entry point for emu-rpcd."""
    import argparse

    parser = argparse.ArgumentParser(description="emu-rpc daemon")
    parser.add_argument("--mode", choices=["gui", "headless"], required=True)
    parser.add_argument("--project", type=Path, required=True)
    parser.add_argument("--arch", default=None)
    parser.add_argument("--emu-mode", default=None)
    args = parser.parse_args()

    from emu_rpc.session import Session, socket_path_for_project

    session = Session(
        mode=args.mode,
        project_binary=args.project,
        socket_path=socket_path_for_project(args.project),
        arch=args.arch,
        mode_name=args.emu_mode,
    )

    start_blocking(session)


if __name__ == "__main__":
    main()
