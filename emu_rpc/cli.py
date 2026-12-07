"""CLI entry point for emu-rpc."""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path
from typing import NoReturn

import click

from emu_rpc import __version__
from emu_rpc import session as session_mod
from emu_rpc.client import DaemonError, DaemonNotRunning
from emu_rpc.transport import endpoint_from_session


class HexInt(click.ParamType):
    name = "integer"

    def convert(self, value, param, ctx):
        if isinstance(value, int):
            return value
        try:
            return int(value, 0)
        except (ValueError, TypeError):
            self.fail(f"{value!r} is not a valid integer", param, ctx)


class AddrParam(click.ParamType):
    name = "address"

    def convert(self, value, param, ctx):
        if isinstance(value, int):
            return value
        try:
            return int(value, 0)
        except (ValueError, TypeError):
            if isinstance(value, str) and value.strip():
                return value.strip()
            self.fail(f"{value!r} is not a valid address or symbol", param, ctx)


HEX_INT = HexInt()
ADDR = AddrParam()


def _resolve_project(project: str | None) -> Path:
    if project:
        return Path(project).resolve()
    env = os.environ.get("EMU_RPC_PROJECT")
    if env:
        return Path(env).resolve()
    click.echo(
        "Error: No project specified. Use --project or set EMU_RPC_PROJECT.", err=True
    )
    sys.exit(1)


def _json_output(data: dict) -> None:
    click.echo(json.dumps(data, indent=2))


def _json_error(error: str, message: str) -> NoReturn:
    click.echo(json.dumps({"ok": False, "error": error, "message": message}))
    sys.exit(1)


def _rpc_command(project: Path, cmd: str, args: dict) -> None:
    from emu_rpc.client import send_request_with_auto_restart

    try:
        resp = send_request_with_auto_restart(project, cmd, args)
        _json_output(resp)
    except DaemonNotRunning as e:
        _json_error("DaemonNotRunning", str(e))
    except DaemonError as e:
        _json_output(e.full_response)
        sys.exit(1)


@click.group()
@click.version_option(__version__, prog_name="emu-rpc")
def cli():
    """emu-rpc: CLI for the ida_emu RPC daemon."""
    pass


@cli.command()
@click.argument("binary", required=False, default="")
@click.option("--project", "-p", type=str, help="Project identifier")
@click.option("--arch", "-a", type=str, default="arm")
@click.option("--mode", "-m", type=str, default="")
@click.option("--headless", is_flag=True)
@click.option("--detach", is_flag=True)
@click.option("--timeout", "-t", type=float, default=None)
def start(
    binary: str,
    project: str | None,
    arch: str,
    mode: str,
    headless: bool,
    detach: bool,
    timeout: float | None,
):
    from emu_rpc.daemon import start_background, start_blocking

    if not binary and not project:
        _json_error("MissingArgument", "Provide either BINARY or --project")
    binary_path = Path(binary).resolve() if binary else None
    if binary_path is not None and not binary_path.exists():
        _json_error("FileNotFound", f"Binary not found: {binary}")
    proj_path = Path(project).resolve() if project else binary_path
    mode_str = "headless" if headless else "gui"
    sock = session_mod.socket_path_for_project(proj_path)
    session = session_mod.Session(
        mode=mode_str,
        project_binary=proj_path,
        socket_path=sock,
        arch=arch,
        mode_name=mode,
    )
    if detach:
        effective_timeout = timeout if timeout is not None else 60.0
        try:
            start_background(session, timeout=effective_timeout)
            _json_output(
                {
                    "ok": True,
                    "result": {
                        "status": "started",
                        "mode": mode_str,
                        "project": str(proj_path),
                        "socket": str(sock),
                    },
                }
            )
        except TimeoutError as e:
            _json_error("StartTimeout", str(e))
    else:
        click.echo(f"Starting emu-rpc daemon ({mode_str} mode)...", err=True)
        click.echo(f"  Project: {proj_path}", err=True)
        click.echo(f"  Socket:  {sock}", err=True)
        start_blocking(session)


@cli.command()
@click.option("--project", "-p", type=str)
def stop(project: str | None):
    from emu_rpc.daemon import stop_daemon

    proj = _resolve_project(project)
    session = session_mod.load(proj)
    endpoint = (
        endpoint_from_session(session)
        if session
        else session_mod.endpoint_for_project(proj)
    )
    if stop_daemon(endpoint):
        _json_output({"ok": True, "result": {"status": "stopped"}})
    else:
        _json_error("NotRunning", "Daemon is not running.")


@cli.command()
@click.option("--project", "-p", type=str)
def status(project: str | None):
    from emu_rpc.daemon import is_running

    proj = _resolve_project(project)
    sock = session_mod.socket_path_for_project(proj)
    session = session_mod.load(proj)
    endpoint = (
        endpoint_from_session(session)
        if session
        else session_mod.endpoint_for_project(proj)
    )
    running = is_running(endpoint)
    _json_output(
        {
            "ok": True,
            "result": {
                "running": running,
                "socket": str(sock),
                "endpoint": endpoint.label,
                "transport": endpoint.kind,
                "mode": session.mode if session else None,
                "project": str(proj),
            },
        }
    )


@cli.command(name="list")
def list_projects():
    from emu_rpc.daemon import is_running
    from emu_rpc.transport import Endpoint, tcp_port_for_digest

    socks = sorted(Path(tempfile.gettempdir()).glob("emu-rpc-*.sock"))
    results = []
    for sock in socks:
        endpoint = (
            sock
            if sock.is_socket()
            else Endpoint(
                kind="tcp", port=tcp_port_for_digest(sock.stem.removeprefix("emu-rpc-"))
            )
        )
        entry = {"socket": str(sock), "running": is_running(endpoint)}
        results.append(entry)
    _json_output({"ok": True, "result": {"projects": results, "count": len(results)}})


# --- Lifecycle ---
@cli.command()
@click.option("--arch", "-a", type=str, default="arm")
@click.option("--mode", "-m", type=str, default="")
@click.option("--stack", type=HEX_INT, default=0xF000000)
@click.option("--stacklen", type=HEX_INT, default=0x10000)
@click.option("--coloring", is_flag=True, default=False)
@click.option(
    "--options",
    "emu_options",
    type=str,
    default="",
    help="Backend options as a JSON object",
)
@click.option(
    "--on-unmapped",
    type=click.Choice(["auto_map", "fault", "log_and_map"]),
    default=None,
    help="Policy for unmapped memory accesses",
)
@click.option("--context", "-C", "context_name", type=str, default=None)
@click.option("--project", "-p", type=str)
def create(
    arch: str,
    mode: str,
    stack: int,
    stacklen: int,
    coloring: bool,
    emu_options: str,
    on_unmapped: str | None,
    context_name: str | None,
    project: str | None,
):
    args = {
        "arch": arch,
        "mode": mode,
        "stack": stack,
        "stacklen": stacklen,
        "coloring": coloring,
    }
    if on_unmapped is not None:
        args["on_unmapped"] = on_unmapped
    if context_name is not None:
        args["context"] = context_name
    if emu_options:
        try:
            options = json.loads(emu_options)
        except json.JSONDecodeError:
            _json_error("InvalidJSON", "--options must be a JSON object string")
        if not isinstance(options, dict):
            _json_error("InvalidJSON", "--options must be a JSON object string")
        args["options"] = options
    _rpc_command(_resolve_project(project), "create", args)


@cli.command()
@click.argument("filename")
@click.option("--base", "-b", type=HEX_INT, default=0)
@click.option("--offset", "-o", type=HEX_INT, default=0)
@click.option("--length", "-l", type=HEX_INT, default=None)
@click.option("--project", "-p", type=str)
def load(
    filename: str, base: int, offset: int, length: int | None, project: str | None
):
    args: dict = {"filename": filename, "base": base, "offset": offset}
    if length is not None:
        args["length"] = length
    _rpc_command(_resolve_project(project), "load", args)


@cli.command()
@click.option("--stop-addr", type=HEX_INT, default=-1)
@click.option("--args", "emu_args", type=str, default="")
@click.option("--disable-patch-ra", is_flag=True, default=False)
@click.option("--project", "-p", type=str)
def setup(stop_addr: int, emu_args: str, disable_patch_ra: bool, project: str | None):
    args_dict: dict = {"stopAddr": stop_addr, "DisablePatchRA": disable_patch_ra}
    if emu_args:
        try:
            args_dict["args"] = json.loads(emu_args)
        except json.JSONDecodeError:
            _json_error("InvalidJSON", "--args must be a JSON array string")
    _rpc_command(_resolve_project(project), "setup", args_dict)


@cli.command()
@click.option("--project", "-p", type=str)
def reset(project: str | None):
    _rpc_command(_resolve_project(project), "reset", {})


@cli.command()
@click.option("--project", "-p", type=str)
def close(project: str | None):
    _rpc_command(_resolve_project(project), "close", {})


# --- Execution ---
@cli.command(name="eFunc")
@click.option("--address", "-a", type=ADDR, required=True)
@click.option("--ret-addr", type=ADDR, default=None)
@click.option("--args", "emu_args", type=str, default="")
@click.option("--force", is_flag=True, default=False)
@click.option("--disable-patch-ra", is_flag=True, default=False)
@click.option("--max-steps", type=int, default=None)
@click.option("--project", "-p", type=str)
def eFunc(
    address,
    ret_addr,
    emu_args: str,
    force: bool,
    disable_patch_ra: bool,
    max_steps: int | None,
    project: str | None,
):
    args: dict = {
        "address": address,
        "force": force,
        "DisablePatchRA": disable_patch_ra,
    }
    if ret_addr is not None:
        args["retAddr"] = ret_addr
    if max_steps is not None:
        args["maxSteps"] = max_steps
    if emu_args:
        try:
            args["args"] = json.loads(emu_args)
        except json.JSONDecodeError:
            _json_error("InvalidJSON", "--args must be a JSON array string")
    _rpc_command(_resolve_project(project), "eFunc", args)


@cli.command()
@click.option("--count", "-c", type=int, default=1)
@click.option("--timeout", "-t", type=float, default=0)
@click.option("--stop-addr", type=ADDR, default=-1)
@click.option("--project", "-p", type=str)
def step(count: int, timeout: float, stop_addr, project: str | None):
    _rpc_command(
        _resolve_project(project),
        "step",
        {"count": count, "timeout": timeout, "stopAddr": stop_addr},
    )


@cli.command()
@click.option("--start-addr", type=ADDR, required=True)
@click.option("--stop-addr", type=ADDR, required=True)
@click.option("--timeout", "-t", type=float, default=0)
@click.option("--count", "-c", type=int, default=1)
@click.option(
    "--max-steps",
    type=int,
    default=None,
    help="Stop after this many executed instructions.",
)
@click.option("--include-regs", is_flag=True, default=False)
@click.option("--include-disasm", is_flag=True, default=False)
@click.option("--project", "-p", type=str)
def emulate(
    start_addr,
    stop_addr,
    timeout: float,
    count: int,
    max_steps: int | None,
    include_regs: bool,
    include_disasm: bool,
    project: str | None,
):
    args = {
        "startAddr": start_addr,
        "stopAddr": stop_addr,
        "timeout": timeout,
        "count": count,
        "maxSteps": max_steps,
    }
    if include_regs:
        args["include_regs"] = True
    if include_disasm:
        args["include_disasm"] = True
    _rpc_command(_resolve_project(project), "emulate", args)


@cli.command(name="eBlock")
@click.option("--code-start", type=HEX_INT, default=None)
@click.option("--code-end", type=HEX_INT, default=None)
@click.option("--project", "-p", type=str)
def eBlock(code_start: int | None, code_end: int | None, project: str | None):
    args: dict = {}
    if code_start is not None:
        args["codeStart"] = code_start
    if code_end is not None:
        args["codeEnd"] = code_end
    _rpc_command(_resolve_project(project), "eBlock", args)


@cli.command(name="eUntilAddress")
@click.option("--start-addr", type=HEX_INT, required=True)
@click.option("--stop-addr", type=HEX_INT, required=True)
@click.option("--args", "emu_args", type=str, default="")
@click.option("--timeout", "-t", type=float, default=0)
@click.option("--count", "-c", type=int, default=0)
@click.option("--project", "-p", type=str)
def eUntilAddress(
    start_addr: int,
    stop_addr: int,
    emu_args: str,
    timeout: float,
    count: int,
    project: str | None,
):
    args: dict = {
        "startAddr": start_addr,
        "stopAddr": stop_addr,
        "TimeOut": timeout,
        "Count": count,
    }
    if emu_args:
        try:
            args["args"] = json.loads(emu_args)
        except json.JSONDecodeError:
            _json_error("InvalidJSON", "--args must be a JSON array string")
    _rpc_command(_resolve_project(project), "eUntilAddress", args)


@cli.command()
@click.option("--project", "-p", type=str)
def stop_emu(project: str | None):
    _rpc_command(_resolve_project(project), "stop_emu", {})


# --- Memory ---
@cli.command(name="mem-read")
@click.argument("address", type=HEX_INT)
@click.argument("length", type=HEX_INT)
@click.option("--project", "-p", type=str)
def mem_read(address: int, length: int, project: str | None):
    _rpc_command(
        _resolve_project(project), "mem_read", {"address": address, "length": length}
    )


@cli.command(name="mem-write")
@click.argument("address", type=HEX_INT)
@click.argument("data")
@click.option("--project", "-p", type=str)
def mem_write(address: int, data: str, project: str | None):
    _rpc_command(
        _resolve_project(project), "mem_write", {"address": address, "data": data}
    )


@cli.command(name="mem-map")
@click.argument("address", type=HEX_INT)
@click.argument("size", type=HEX_INT)
@click.option("--perms", type=HEX_INT, default=7)
@click.option("--project", "-p", type=str)
def mem_map(address: int, size: int, perms: int, project: str | None):
    _rpc_command(
        _resolve_project(project),
        "mem_map",
        {"address": address, "size": size, "perms": perms},
    )


@cli.command(name="mem-hexdump")
@click.argument("address", type=HEX_INT)
@click.argument("length", type=HEX_INT)
@click.option("--project", "-p", type=str)
def mem_hexdump(address: int, length: int, project: str | None):
    _rpc_command(
        _resolve_project(project), "mem_hexdump", {"address": address, "length": length}
    )


@cli.command(name="setData")
@click.argument("address", type=HEX_INT)
@click.argument("data")
@click.option("--init", is_flag=True, default=False)
@click.option("--project", "-p", type=str)
def setData(address: int, data: str, init: bool, project: str | None):
    _rpc_command(
        _resolve_project(project),
        "setData",
        {"address": address, "data": data, "init": init},
    )


@cli.command(name="get-bytes")
@click.argument("address", type=HEX_INT)
@click.argument("length", type=HEX_INT)
@click.option("--project", "-p", type=str)
def get_bytes(address: int, length: int, project: str | None):
    _rpc_command(
        _resolve_project(project), "get_bytes", {"address": address, "length": length}
    )


@cli.command(name="setMemoryFileData")
@click.argument("filename")
@click.argument("base", type=HEX_INT)
@click.option("--offset", "-o", type=HEX_INT, default=0)
@click.option("--size", "-s", type=HEX_INT, default=None)
@click.option("--project", "-p", type=str)
def setMemoryFileData(
    filename: str, base: int, offset: int, size: int | None, project: str | None
):
    args: dict = {"filename": filename, "base": base, "offset": offset}
    if size is not None:
        args["size"] = size
    _rpc_command(_resolve_project(project), "setMemoryFileData", args)


@cli.command(name="set-filename")
@click.argument("filename")
@click.argument("base", type=HEX_INT)
@click.option("--offset", "-o", type=HEX_INT, default=0)
@click.option("--length", "-l", type=HEX_INT, default=None)
@click.option("--project", "-p", type=str)
def set_filename(
    filename: str, base: int, offset: int, length: int | None, project: str | None
):
    args: dict = {"filename": filename, "base": base, "offset": offset}
    if length is not None:
        args["length"] = length
    _rpc_command(_resolve_project(project), "set_filename", args)


@cli.command(name="showData")
@click.argument("fmt", default="B")
@click.argument("addr", type=HEX_INT)
@click.option("--count", "-c", type=int, default=1)
@click.option("--project", "-p", type=str)
def showData(fmt: str, addr: int, count: int, project: str | None):
    _rpc_command(
        _resolve_project(project),
        "showData",
        {"fmt": fmt, "addr": addr, "count": count},
    )


# --- Registers ---
@cli.command(name="getReg")
@click.argument("reg")
@click.option("--project", "-p", type=str)
def getReg(reg: str, project: str | None):
    _rpc_command(_resolve_project(project), "getReg", {"reg": reg})


@cli.command(name="setReg")
@click.argument("reg")
@click.argument("value", type=HEX_INT)
@click.option("--project", "-p", type=str)
def setReg(reg: str, value: int, project: str | None):
    _rpc_command(_resolve_project(project), "setReg", {"reg": reg, "value": value})


@cli.command(name="dumpRegs")
@click.option("--project", "-p", type=str)
def dumpRegs(project: str | None):
    _rpc_command(_resolve_project(project), "dumpRegs", {})


@cli.command(name="showRegs")
@click.option("--project", "-p", type=str)
def showRegs(project: str | None):
    _rpc_command(_resolve_project(project), "showRegs", {})


@cli.command(name="regs-to-string")
@click.option("--project", "-p", type=str)
def regs_to_string(project: str | None):
    _rpc_command(_resolve_project(project), "regs_to_string", {})


@cli.command(name="PC")
@click.option("--project", "-p", type=str)
def pc(project: str | None):
    _rpc_command(_resolve_project(project), "PC", {})


@cli.command(name="LR")
@click.option("--project", "-p", type=str)
def lr(project: str | None):
    _rpc_command(_resolve_project(project), "LR", {})


@cli.command(name="dumpSP")
@click.option("--project", "-p", type=str)
def dumpSP(project: str | None):
    _rpc_command(_resolve_project(project), "dumpSP", {})


# --- Hooks ---
@cli.command(name="hook-sequence")
@click.argument("address", type=HEX_INT)
@click.argument("actions_json")
@click.option("--name", "hook_name", default="scripted_hook")
@click.option("--argc", type=int, default=4)
@click.option("--counter-address", type=HEX_INT, default=None)
@click.option(
    "--repeat-last",
    is_flag=True,
    default=False,
    help="Repeat the final action after the sequence ends.",
)
@click.option(
    "--capture-args",
    is_flag=True,
    default=False,
    help="Keep a bounded trace of callback arguments.",
)
@click.option("--project", "-p", type=str)
def hook_sequence(
    address: int,
    actions_json: str,
    hook_name: str,
    argc: int,
    counter_address: int | None,
    repeat_last: bool,
    capture_args: bool,
    project: str | None,
):
    """Install a bounded, data-driven function hook.

    ACTIONS_JSON is a JSON list. Each action may contain a retval and ordered
    memory operations; stream_copy actions advance through mapped source data
    across repeated hook calls. Hooks cannot execute host code.
    """
    try:
        actions = json.loads(actions_json)
    except json.JSONDecodeError:
        _json_error("InvalidJSON", "ACTIONS_JSON must be a JSON list")
    if not isinstance(actions, list):
        _json_error("InvalidJSON", "ACTIONS_JSON must be a JSON list")
    args = {"address": address, "name": hook_name, "argc": argc, "actions": actions}
    args["repeat_last"] = repeat_last
    args["capture_args"] = capture_args
    if counter_address is not None:
        args["counter_address"] = counter_address
    _rpc_command(_resolve_project(project), "hook_sequence", args)


@cli.command(name="hook-sequence-status")
@click.argument("address", type=HEX_INT)
@click.option("--project", "-p", type=str)
def hook_sequence_status(address: int, project: str | None):
    """Return invocation and action counts for a scripted function hook."""
    _rpc_command(
        _resolve_project(project), "hook_sequence_status", {"address": address}
    )


@cli.command(name="record-calls")
@click.argument("address", type=HEX_INT)
@click.option("--name", default=None)
@click.option("--argc", type=int, default=4)
@click.option("--max-events", type=int, default=256)
@click.option(
    "--capture", "capture_json", default=None, help="JSON memory-capture descriptor"
)
@click.option("--project", "-p", type=str)
def record_calls(
    address: int,
    name: str | None,
    argc: int,
    max_events: int,
    capture_json: str | None,
    project: str | None,
):
    """Record register arguments at a function entry while native code runs."""
    args = {"address": address, "argc": argc, "max_events": max_events}
    if name is not None:
        args["name"] = name
    if capture_json is not None:
        try:
            capture = json.loads(capture_json)
        except json.JSONDecodeError:
            _json_error("InvalidJSON", "--capture must be a JSON object")
        if not isinstance(capture, dict):
            _json_error("InvalidJSON", "--capture must be a JSON object")
        args["capture"] = capture
    _rpc_command(_resolve_project(project), "record_calls", args)


@cli.command(name="record-calls-status")
@click.argument("address", type=HEX_INT)
@click.option("--project", "-p", type=str)
def record_calls_status(address: int, project: str | None):
    """Return recorded register arguments for a function-entry probe."""
    _rpc_command(_resolve_project(project), "record_calls_status", {"address": address})


@cli.command(name="skip-func")
@click.argument("address", type=HEX_INT)
@click.option("--name", "-n", default="")
@click.option("--retval", "-r", type=HEX_INT, default=0)
@click.option("--project", "-p", type=str)
def skip_func(address: int, name: str, retval: int, project: str | None):
    _rpc_command(
        _resolve_project(project),
        "skip_func",
        {"address": address, "name": name, "retval": retval},
    )


@cli.command(name="break-n-jump")
@click.argument("from_address", type=HEX_INT)
@click.argument("to_address", type=HEX_INT)
@click.option("--project", "-p", type=str)
def break_n_jump(from_address: int, to_address: int, project: str | None):
    _rpc_command(
        _resolve_project(project),
        "break_n_jump",
        {"from_address": from_address, "to_address": to_address},
    )


@cli.command(name="break-n-read")
@click.argument("address", type=HEX_INT)
@click.argument("register")
@click.option("--length", "-l", type=HEX_INT, default=None)
@click.option("--name", "-n", default="")
@click.option("--project", "-p", type=str)
def break_n_read(
    address: int, register: str, length: int | None, name: str, project: str | None
):
    args: dict = {"address": address, "register": register, "name": name}
    if length is not None:
        args["length"] = length
    _rpc_command(_resolve_project(project), "break_n_read", args)


@cli.command(name="break-n-write")
@click.argument("address", type=HEX_INT)
@click.option("--register", "-r", default=None)
@click.option("--offset", "-o", type=HEX_INT, default=None)
@click.option("--data", "-d", default=None)
@click.option("--name", "-n", default="")
@click.option("--project", "-p", type=str)
def break_n_write(
    address: int,
    register: str | None,
    offset: int | None,
    data: str | None,
    name: str,
    project: str | None,
):
    args: dict = {"address": address, "name": name}
    if register is not None:
        args["register"] = register
    if offset is not None:
        args["offset"] = offset
    if data is not None:
        args["data"] = data
    _rpc_command(_resolve_project(project), "break_n_write", args)


@cli.command(name="skip")
@click.argument("address", type=HEX_INT)
@click.option("--project", "-p", type=str)
def skip(address: int, project: str | None):
    _rpc_command(_resolve_project(project), "skip", {"address": address})


@cli.command(name="set-mem-hook")
@click.argument("start", type=HEX_INT)
@click.option("--end", "-e", type=HEX_INT, default=None)
@click.option("--access", "-a", type=click.Choice(["R", "W"]), default=None)
@click.option("--value", "-v", type=HEX_INT, default=None)
@click.option("--project", "-p", type=str)
def set_mem_hook(
    start: int,
    end: int | None,
    access: str | None,
    value: int | None,
    project: str | None,
):
    args: dict = {"start": start}
    if end is not None:
        args["end"] = end
    if access is not None:
        args["access"] = access
    if value is not None:
        args["value"] = value
    _rpc_command(_resolve_project(project), "set_mem_hook", args)


# --- Trace ---
@cli.command(name="setTrace")
@click.argument("opt")
@click.option("--project", "-p", type=str)
def setTrace(opt: str, project: str | None):
    try:
        parsed = json.loads(opt)
    except json.JSONDecodeError:
        parsed = opt
    _rpc_command(_resolve_project(project), "setTrace", {"opt": parsed})


@cli.command(name="setTraceFilename")
@click.argument("filename")
@click.option("--project", "-p", type=str)
def setTraceFilename(filename: str, project: str | None):
    _rpc_command(_resolve_project(project), "setTraceFilename", {"filename": filename})


@cli.command(name="showTrace")
@click.option("--project", "-p", type=str)
def showTrace(project: str | None):
    _rpc_command(_resolve_project(project), "showTrace", {})


@cli.command(name="writeTrace")
@click.argument("filename")
@click.option("--project", "-p", type=str)
def writeTrace(filename: str, project: str | None):
    _rpc_command(_resolve_project(project), "writeTrace", {"filename": filename})


# --- Introspection ---
@cli.command(name="list-methods")
@click.option("--project", "-p", type=str)
def list_methods(project: str | None):
    _rpc_command(_resolve_project(project), "list_methods", {})


# --- AI / Workflow Extensions ---
@cli.command(name="batch")
@click.argument("commands_json")
@click.option("--continue-on-error", is_flag=True, default=False)
@click.option("--project", "-p", type=str)
def batch(commands_json: str, continue_on_error: bool, project: str | None):
    """Execute a JSON list of {cmd, args} requests in a single round-trip."""
    raw = Path(commands_json).read_text(encoding="utf-8") if Path(commands_json).is_file() else commands_json
    try:
        commands = json.loads(raw)
    except json.JSONDecodeError:
        _json_error("InvalidJSON", "COMMANDS_JSON must be a JSON list or path to JSON file")
    if not isinstance(commands, list):
        _json_error("InvalidJSON", "COMMANDS_JSON must be a JSON list")
    _rpc_command(
        _resolve_project(project),
        "batch",
        {"commands": commands, "stop_on_error": not continue_on_error},
    )


@cli.command(name="load-profile")
@click.argument("profile_path")
@click.option("--context", "-C", "context_name", type=str, default=None)
@click.option("--auto-setup", is_flag=True, default=False)
@click.option("--project", "-p", type=str)
def load_profile(profile_path: str, context_name: str | None, auto_setup: bool, project: str | None):
    """Load a declarative JSON board/target profile into the daemon."""
    args: dict = {"path": str(Path(profile_path).resolve()), "auto_setup": auto_setup}
    if context_name is not None:
        args["context"] = context_name
    _rpc_command(_resolve_project(project), "load_profile", args)


@cli.command(name="context-create")
@click.argument("name")
@click.option("--no-select", is_flag=True, default=False)
@click.option("--project", "-p", type=str)
def context_create(name: str, no_select: bool, project: str | None):
    _rpc_command(_resolve_project(project), "context_create", {"name": name, "select": not no_select})


@cli.command(name="context-select")
@click.argument("name")
@click.option("--project", "-p", type=str)
def context_select(name: str, project: str | None):
    _rpc_command(_resolve_project(project), "context_select", {"name": name})


@cli.command(name="context-list")
@click.option("--project", "-p", type=str)
def context_list(project: str | None):
    _rpc_command(_resolve_project(project), "context_list", {})


@cli.command(name="context-delete")
@click.argument("name")
@click.option("--project", "-p", type=str)
def context_delete(name: str, project: str | None):
    _rpc_command(_resolve_project(project), "context_delete", {"name": name})


@cli.command(name="copy-mem")
@click.option("--from", "from_context", required=True)
@click.option("--to", "to_context", required=True)
@click.option("--src", "src_address", type=ADDR, required=True)
@click.option("--dst", "dst_address", type=ADDR, default=None)
@click.option("--length", "-l", type=HEX_INT, required=True)
@click.option("--project", "-p", type=str)
def copy_mem(from_context: str, to_context: str, src_address, dst_address, length: int, project: str | None):
    args = {
        "from_context": from_context,
        "to_context": to_context,
        "src_address": src_address,
        "length": length,
    }
    if dst_address is not None:
        args["dst_address"] = dst_address
    _rpc_command(_resolve_project(project), "copy_mem", args)


@cli.command(name="snapshot-save")
@click.argument("name")
@click.option("--project", "-p", type=str)
def snapshot_save(name: str, project: str | None):
    _rpc_command(_resolve_project(project), "snapshot_save", {"name": name})


@cli.command(name="snapshot-restore")
@click.argument("name")
@click.option("--project", "-p", type=str)
def snapshot_restore(name: str, project: str | None):
    _rpc_command(_resolve_project(project), "snapshot_restore", {"name": name})


@cli.command(name="snapshot-list")
@click.option("--project", "-p", type=str)
def snapshot_list(project: str | None):
    _rpc_command(_resolve_project(project), "snapshot_list", {})


@cli.command(name="snapshot-delete")
@click.argument("name")
@click.option("--project", "-p", type=str)
def snapshot_delete(name: str, project: str | None):
    _rpc_command(_resolve_project(project), "snapshot_delete", {"name": name})


@cli.command(name="load-symbols")
@click.argument("path")
@click.option("--project", "-p", type=str)
def load_symbols(path: str, project: str | None):
    _rpc_command(_resolve_project(project), "load_symbols", {"path": str(Path(path).resolve())})


@cli.command(name="list-symbols")
@click.option("--prefix", default="")
@click.option("--limit", type=int, default=500)
@click.option("--project", "-p", type=str)
def list_symbols(prefix: str, limit: int, project: str | None):
    _rpc_command(_resolve_project(project), "list_symbols", {"prefix": prefix, "limit": limit})


@cli.command(name="resolve-symbol")
@click.argument("expr")
@click.option("--project", "-p", type=str)
def resolve_symbol(expr: str, project: str | None):
    _rpc_command(_resolve_project(project), "resolve_symbol", {"expr": expr})


@cli.command(name="map-region")
@click.argument("start", type=ADDR)
@click.argument("size", type=HEX_INT)
@click.option("--name", default="")
@click.option("--perms", type=HEX_INT, default=7)
@click.option("--project", "-p", type=str)
def map_region(start, size: int, name: str, perms: int, project: str | None):
    _rpc_command(
        _resolve_project(project),
        "map_region",
        {"start": start, "size": size, "name": name, "perms": perms},
    )


@cli.command(name="mem-regions")
@click.option("--project", "-p", type=str)
def mem_regions(project: str | None):
    _rpc_command(_resolve_project(project), "mem_regions", {})


@cli.command(name="read-int")
@click.argument("address", type=ADDR)
@click.option("--width", "-w", type=click.Choice(["1", "2", "4", "8"]), default="4")
@click.option("--byteorder", type=click.Choice(["little", "big"]), default="little")
@click.option("--signed", is_flag=True, default=False)
@click.option("--project", "-p", type=str)
def read_int(address, width: str, byteorder: str, signed: bool, project: str | None):
    _rpc_command(
        _resolve_project(project),
        "read_int",
        {"address": address, "width": int(width), "byteorder": byteorder, "signed": signed},
    )


@cli.command(name="write-int")
@click.argument("address", type=ADDR)
@click.argument("value", type=HEX_INT)
@click.option("--width", "-w", type=click.Choice(["1", "2", "4", "8"]), default="4")
@click.option("--byteorder", type=click.Choice(["little", "big"]), default="little")
@click.option("--signed", is_flag=True, default=False)
@click.option("--project", "-p", type=str)
def write_int(address, value: int, width: str, byteorder: str, signed: bool, project: str | None):
    _rpc_command(
        _resolve_project(project),
        "write_int",
        {
            "address": address,
            "value": value,
            "width": int(width),
            "byteorder": byteorder,
            "signed": signed,
        },
    )


@cli.command(name="read-cstring")
@click.argument("address", type=ADDR)
@click.option("--max-len", type=HEX_INT, default=256)
@click.option("--project", "-p", type=str)
def read_cstring(address, max_len: int, project: str | None):
    _rpc_command(_resolve_project(project), "read_cstring", {"address": address, "max_len": max_len})


@cli.command(name="write-cstring")
@click.argument("address", type=ADDR)
@click.argument("text")
@click.option("--project", "-p", type=str)
def write_cstring(address, text: str, project: str | None):
    _rpc_command(_resolve_project(project), "write_cstring", {"address": address, "text": text})


@cli.command(name="mem-dump-file")
@click.argument("address", type=ADDR)
@click.argument("length", type=HEX_INT)
@click.argument("path")
@click.option("--project", "-p", type=str)
def mem_dump_file(address, length: int, path: str, project: str | None):
    _rpc_command(
        _resolve_project(project),
        "mem_dump_file",
        {"address": address, "length": length, "path": str(Path(path).resolve())},
    )


@cli.command(name="mem-load-file")
@click.argument("address", type=ADDR)
@click.argument("path")
@click.option("--offset", "-o", type=HEX_INT, default=0)
@click.option("--length", "-l", type=HEX_INT, default=None)
@click.option("--project", "-p", type=str)
def mem_load_file(address, path: str, offset: int, length: int | None, project: str | None):
    args = {"address": address, "path": str(Path(path).resolve()), "offset": offset}
    if length is not None:
        args["length"] = length
    _rpc_command(_resolve_project(project), "mem_load_file", args)


@cli.command(name="mem-hash")
@click.argument("address", type=ADDR)
@click.argument("length", type=HEX_INT)
@click.option("--algo", default="sha256")
@click.option("--project", "-p", type=str)
def mem_hash(address, length: int, algo: str, project: str | None):
    _rpc_command(
        _resolve_project(project),
        "mem_hash",
        {"address": address, "length": length, "algo": algo},
    )


@cli.command(name="mem-compare")
@click.argument("address", type=ADDR)
@click.argument("path")
@click.option("--offset", "-o", type=HEX_INT, default=0)
@click.option("--length", "-l", type=HEX_INT, default=None)
@click.option("--project", "-p", type=str)
def mem_compare(address, path: str, offset: int, length: int | None, project: str | None):
    args = {"address": address, "path": str(Path(path).resolve()), "offset": offset}
    if length is not None:
        args["length"] = length
    _rpc_command(_resolve_project(project), "mem_compare", args)


@cli.command(name="set-unmapped-policy")
@click.argument("policy", type=click.Choice(["auto_map", "fault", "log_and_map"]))
@click.option("--project", "-p", type=str)
def set_unmapped_policy(policy: str, project: str | None):
    _rpc_command(_resolve_project(project), "set_unmapped_policy", {"policy": policy})


@cli.command(name="unmapped-events")
@click.option("--clear", is_flag=True, default=False)
@click.option("--project", "-p", type=str)
def unmapped_events(clear: bool, project: str | None):
    _rpc_command(_resolve_project(project), "unmapped_events", {"clear": clear})


@cli.command(name="inspect")
@click.option("--disasm-count", type=int, default=6)
@click.option("--stack-bytes", type=HEX_INT, default=0x40)
@click.option("--log-tail", type=int, default=20)
@click.option("--project", "-p", type=str)
def inspect(disasm_count: int, stack_bytes: int, log_tail: int, project: str | None):
    _rpc_command(
        _resolve_project(project),
        "inspect",
        {"disasm_count": disasm_count, "stack_bytes": stack_bytes, "log_tail": log_tail},
    )


@cli.command(name="disasm")
@click.option("--address", "-a", type=ADDR, default=None)
@click.option("--count", "-c", type=int, default=8)
@click.option("--project", "-p", type=str)
def disasm(address, count: int, project: str | None):
    args: dict = {"count": count}
    if address is not None:
        args["address"] = address
    _rpc_command(_resolve_project(project), "disasm", args)


@cli.command(name="resume-trap")
@click.option("--retval", "-r", type=HEX_INT, default=0)
@click.option("--stop-addr", type=ADDR, default=-1)
@click.option("--max-steps", type=int, default=None)
@click.option("--project", "-p", type=str)
def resume_trap(retval: int, stop_addr, max_steps: int | None, project: str | None):
    args = {"retval": retval, "stopAddr": stop_addr, "maxSteps": max_steps}
    _rpc_command(_resolve_project(project), "resume_trap", args)


@cli.command(name="sysreg-state")
@click.option("--project", "-p", type=str)
def sysreg_state(project: str | None):
    _rpc_command(_resolve_project(project), "sysreg_state", {})


@cli.command(name="get-logs")
@click.option("--tail", type=int, default=200)
@click.option("--project", "-p", type=str)
def get_logs(tail: int, project: str | None):
    _rpc_command(_resolve_project(project), "get_logs", {"tail": tail})


@cli.command(name="skip-funcs")
@click.argument("targets_json")
@click.option("--retval", "-r", type=HEX_INT, default=0)
@click.option("--project", "-p", type=str)
def skip_funcs(targets_json: str, retval: int, project: str | None):
    try:
        targets = json.loads(targets_json)
    except json.JSONDecodeError:
        _json_error("InvalidJSON", "TARGETS_JSON must be a JSON list or object")
    _rpc_command(_resolve_project(project), "skip_funcs", {"targets": targets, "retval": retval})


@cli.command(name="create-vtable")
@click.argument("table_addr", type=ADDR)
@click.argument("sentinel_base", type=ADDR)
@click.argument("entries_json")
@click.option("--ptr-cell", type=ADDR, default=None)
@click.option("--slots", type=int, default=None)
@click.option("--argc", type=int, default=5)
@click.option("--project", "-p", type=str)
def create_vtable(table_addr, sentinel_base, entries_json: str, ptr_cell, slots: int | None, argc: int, project: str | None):
    try:
        entries = json.loads(entries_json)
    except json.JSONDecodeError:
        _json_error("InvalidJSON", "ENTRIES_JSON must be a JSON object")
    args = {
        "table_addr": table_addr,
        "sentinel_base": sentinel_base,
        "entries": entries,
        "argc": argc,
    }
    if ptr_cell is not None:
        args["ptr_cell"] = ptr_cell
    if slots is not None:
        args["slots"] = slots
    _rpc_command(_resolve_project(project), "create_vtable", args)


@cli.command(name="trap-func")
@click.argument("address", type=ADDR)
@click.option("--name", "-n", default="")
@click.option("--argc", type=int, default=4)
@click.option("--capture", "capture_json", default=None)
@click.option("--project", "-p", type=str)
def trap_func(address, name: str, argc: int, capture_json: str | None, project: str | None):
    args: dict = {"address": address, "name": name, "argc": argc}
    if capture_json is not None:
        try:
            args["capture"] = json.loads(capture_json)
        except json.JSONDecodeError:
            _json_error("InvalidJSON", "--capture must be a JSON object")
    _rpc_command(_resolve_project(project), "trap_func", args)


@cli.command(name="hooks-summary")
@click.option("--project", "-p", type=str)
def hooks_summary(project: str | None):
    _rpc_command(_resolve_project(project), "hooks_summary", {})


@cli.command(name="channel-push")
@click.argument("name")
@click.argument("data")
@click.option("--project", "-p", type=str)
def channel_push(name: str, data: str, project: str | None):
    _rpc_command(_resolve_project(project), "channel_push", {"name": name, "data": data})


@cli.command(name="channel-pop")
@click.argument("name")
@click.option("--max-len", type=HEX_INT, default=None)
@click.option("--project", "-p", type=str)
def channel_pop(name: str, max_len: int | None, project: str | None):
    args: dict = {"name": name}
    if max_len is not None:
        args["max_len"] = max_len
    _rpc_command(_resolve_project(project), "channel_pop", args)


@cli.command(name="channel-status")
@click.option("--name", default=None)
@click.option("--project", "-p", type=str)
def channel_status(name: str | None, project: str | None):
    args = {"name": name} if name is not None else {}
    _rpc_command(_resolve_project(project), "channel_status", args)


@cli.command(name="blob-load")
@click.argument("name")
@click.argument("path")
@click.option("--project", "-p", type=str)
def blob_load(name: str, path: str, project: str | None):
    _rpc_command(
        _resolve_project(project),
        "blob_load",
        {"name": name, "path": str(Path(path).resolve())},
    )
