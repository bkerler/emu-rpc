"""Opt-in loopback transport for Codex sandbox sessions."""

import socket

import pytest

from emu_rpc import codex, daemon, transport
from emu_rpc.session import Session


def test_forced_tcp_overrides_saved_unix_transport(monkeypatch, tmp_path):
    project = tmp_path / "sample.bin"
    session = Session(
        mode="headless",
        project_binary=project,
        socket_path=tmp_path / "sample.sock",
        transport="unix",
    )
    monkeypatch.setenv("EMU_RPC_TRANSPORT", "tcp")
    endpoint = transport.endpoint_from_session(session)
    assert endpoint.kind == "tcp"
    assert endpoint.host == "127.0.0.1"
    assert endpoint.port == transport.tcp_port_for_digest(
        transport.digest_for_project(project)
    )


def test_forced_tcp_keeps_explicit_tcp_port(monkeypatch, tmp_path):
    project = tmp_path / "sample.bin"
    session = Session(
        mode="headless",
        project_binary=project,
        socket_path=tmp_path / "sample.sock",
        transport="tcp",
        port=51234,
    )
    monkeypatch.setenv("EMU_RPC_TRANSPORT", "tcp")
    assert transport.endpoint_from_session(session).port == 51234


def test_codex_launcher_sets_loopback_transport(monkeypatch):
    call = {}
    monkeypatch.setattr(
        codex.os, "execvp", lambda file, args: call.update(file=file, args=args)
    )
    monkeypatch.setattr(codex.sys, "argv", ["emu-rpc-codex", "--help"])
    codex.main()
    assert call["file"] == "codex"
    assert 'shell_environment_policy.set.EMU_RPC_TRANSPORT="tcp"' in call["args"]
    assert (
        'features.network_proxy={enabled=true,domains={"127.0.0.1"="allow"}}'
        in call["args"]
    )
    assert call["args"][-1] == "--help"


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="requires Unix sockets")
def test_forced_tcp_refuses_existing_unix_socket(monkeypatch, tmp_path):
    path = tmp_path / "existing.sock"
    existing = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        existing.bind(str(path))
        monkeypatch.setenv("EMU_RPC_TRANSPORT", "tcp")
        session = Session(
            mode="headless", project_binary=tmp_path / "sample.bin", socket_path=path
        )
        with pytest.raises(RuntimeError, match="Unix daemon already owns"):
            daemon.start_background(session)
        assert path.is_socket()
    finally:
        existing.close()
        path.unlink(missing_ok=True)
