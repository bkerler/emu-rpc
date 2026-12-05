"""Session persistence for emu-rpc daemon."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path

from emu_rpc import transport


@dataclass
class Session:
    """Stores daemon session state so it can be reconstructed after restart."""

    mode: str
    project_binary: Path
    socket_path: Path
    arch: str | None = None
    mode_name: str | None = None
    transport: str | None = None
    host: str = "127.0.0.1"
    port: int | None = None

    def __post_init__(self):
        self.project_binary = Path(self.project_binary)
        self.socket_path = Path(self.socket_path)
        endpoint = transport.endpoint_for_project(self.project_binary)
        if self.transport is None:
            self.transport = endpoint.kind
        if self.transport == "tcp" and self.port is None:
            self.host = endpoint.host
            self.port = endpoint.port


def socket_path_for_project(binary: Path | str) -> Path:
    """Derive a deterministic Unix-socket path from a binary path."""
    return transport.socket_path_for_digest(transport.digest_for_project(binary))


def endpoint_for_project(binary: Path | str) -> transport.Endpoint:
    """Derive the platform-native endpoint for a project."""
    return transport.endpoint_for_project(binary)


def session_file_path(binary: Path | str) -> Path:
    """Return the path where session state is persisted for a given binary."""
    binary = Path(binary)
    digest = hashlib.sha256(str(binary.resolve()).encode()).hexdigest()[:8]
    state_dir_env = os.environ.get("EMU_RPC_STATE_DIR")
    if state_dir_env:
        return Path(state_dir_env) / f"{digest}.json"
    return binary.resolve().parent / f".emu-rpc-{digest}.json"


def save(session: Session) -> None:
    """Persist session to disk."""
    path = session_file_path(session.project_binary)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "mode": session.mode,
        "project_binary": str(Path(session.project_binary).resolve()),
        "socket_path": str(session.socket_path),
        "arch": session.arch,
        "mode_name": session.mode_name,
        "transport": session.transport,
        "host": session.host,
        "port": session.port,
    }
    path.write_text(json.dumps(data, indent=2))


def load(binary: Path | str) -> Session | None:
    """Load a previously saved session, or return None if not found."""
    binary = Path(binary)
    path = session_file_path(binary)
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text())
        return Session(
            mode=data["mode"],
            project_binary=Path(data["project_binary"]),
            socket_path=Path(data["socket_path"]),
            arch=data.get("arch"),
            mode_name=data.get("mode_name"),
            transport=data.get("transport"),
            host=data.get("host", "127.0.0.1"),
            port=data.get("port"),
        )
    except (json.JSONDecodeError, KeyError):
        return None


def remove(binary: Path | str) -> None:
    """Remove persisted session file."""
    path = session_file_path(binary)
    if path.exists():
        path.unlink()
