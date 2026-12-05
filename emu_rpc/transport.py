"""Socket transport helpers for emu-rpc."""

from __future__ import annotations

import hashlib
import errno
import os
import socket
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Endpoint:
    """Concrete RPC endpoint."""

    kind: str
    path: Path | None = None
    host: str = "127.0.0.1"
    port: int | None = None

    @property
    def label(self) -> str:
        if self.kind == "unix":
            return str(self.path)
        return f"{self.host}:{self.port}"


def supports_unix_sockets() -> bool:
    return (
        os.environ.get("EMU_RPC_TRANSPORT") != "tcp"
        and hasattr(socket, "AF_UNIX")
        and os.name != "nt"
    )


def digest_for_project(binary: Path | str) -> str:
    return hashlib.sha256(str(Path(binary).resolve()).encode()).hexdigest()[:8]


def socket_path_for_digest(digest: str) -> Path:
    return Path(tempfile.gettempdir()) / f"emu-rpc-{digest}.sock"


def tcp_port_for_digest(digest: str) -> int:
    return 39000 + (int(digest, 16) % 20000)


def endpoint_for_project(binary: Path | str) -> Endpoint:
    digest = digest_for_project(binary)
    if supports_unix_sockets():
        return Endpoint(kind="unix", path=socket_path_for_digest(digest))
    return Endpoint(kind="tcp", port=tcp_port_for_digest(digest))


def endpoint_from_session(session) -> Endpoint:
    if (
        os.environ.get("EMU_RPC_TRANSPORT") == "tcp"
        and getattr(session, "transport", None) != "tcp"
    ):
        return endpoint_for_project(session.project_binary)
    transport = getattr(session, "transport", None)
    if transport == "tcp":
        return Endpoint(
            kind="tcp",
            host=getattr(session, "host", "127.0.0.1") or "127.0.0.1",
            port=int(getattr(session, "port")),
        )
    if transport == "unix":
        return Endpoint(kind="unix", path=Path(session.socket_path))
    return endpoint_for_project(session.project_binary)


def lock_path_for_endpoint(endpoint: Endpoint, purpose: str) -> Path:
    """Return a stable lock-file path for one endpoint and lock purpose."""
    if endpoint.kind == "unix":
        if endpoint.path is None:
            raise ValueError("Unix endpoint requires a path")
        return endpoint.path.with_name(f"{endpoint.path.name}.{purpose}.lock")
    if endpoint.port is None:
        raise ValueError("TCP endpoint requires a port")
    return Path(tempfile.gettempdir()) / f"emu-rpc-tcp-{endpoint.port}.{purpose}.lock"


@contextmanager
def advisory_lock(path: Path):
    """Hold a cross-process lock using the platform's native file locking."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+b") as lock_file:
        if os.name == "nt":
            import msvcrt

            lock_file.seek(0, os.SEEK_END)
            if lock_file.tell() == 0:
                lock_file.write(b"\0")
                lock_file.flush()
            lock_file.seek(0)
            while True:
                try:
                    msvcrt.locking(lock_file.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    time.sleep(0.05)
            try:
                yield
            finally:
                lock_file.seek(0)
                msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def connect(endpoint: Endpoint, timeout: float) -> socket.socket:
    if endpoint.kind == "unix":
        if endpoint.path is None or not endpoint.path.exists():
            raise FileNotFoundError(endpoint.path)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect(str(endpoint.path))
        return sock

    if endpoint.port is None:
        raise ValueError("TCP endpoint requires a port")
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    sock.connect((endpoint.host, endpoint.port))
    return sock


def bind(endpoint: Endpoint) -> socket.socket:
    if endpoint.kind == "unix":
        if endpoint.path is None:
            raise ValueError("Unix endpoint requires a path")
        endpoint.path.parent.mkdir(parents=True, exist_ok=True)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.bind(str(endpoint.path))
        except OSError as bind_error:
            sock.close()
            if bind_error.errno != errno.EADDRINUSE or not endpoint.path.is_socket():
                raise

            # Never unlink a live daemon's socket.  A stale Unix socket can
            # be reclaimed only after a connection attempt proves it is not
            # accepting connections.
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            probe.settimeout(0.2)
            try:
                probe.connect(str(endpoint.path))
            except (ConnectionRefusedError, FileNotFoundError):
                endpoint.path.unlink(missing_ok=True)
            except OSError as probe_error:
                if probe_error.errno not in (errno.ECONNREFUSED, errno.ENOENT):
                    raise
                endpoint.path.unlink(missing_ok=True)
            else:
                raise OSError(
                    errno.EADDRINUSE,
                    "emu-rpc daemon is already listening",
                    str(endpoint.path),
                ) from bind_error
            finally:
                probe.close()

            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.bind(str(endpoint.path))
            except Exception:
                sock.close()
                raise
        return sock

    if endpoint.port is None:
        raise ValueError("TCP endpoint requires a port")
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((endpoint.host, endpoint.port))
    return sock


def cleanup(endpoint: Endpoint) -> None:
    if endpoint.kind == "unix" and endpoint.path is not None and endpoint.path.exists():
        endpoint.path.unlink()
