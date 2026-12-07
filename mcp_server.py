from __future__ import annotations

import argparse
import base64
import logging
import uuid
from typing import Any, Dict, Iterable

from mcp.server.mcpserver import MCPServer

from emu_rpc.server.context import EmuContext
from emu_rpc.server.main import _HANDLERS, dispatch_command
from emu_rpc.server.tools import register_all_tools


def _load_emulator_module():
    import emulator

    return emulator


def _decode_bytes(value: Any) -> Any:
    if not isinstance(value, dict) or "__bytes__" not in value:
        return value
    fmt = value.get("__bytes__")
    data = value.get("data", "")
    if fmt == "hex":
        return bytes.fromhex(data)
    if fmt == "base64":
        return base64.b64decode(data)
    raise ValueError(f"Unsupported bytes encoding: {fmt}")


def _convert_inputs(value: Any) -> Any:
    value = _decode_bytes(value)
    if isinstance(value, list):
        return [_convert_inputs(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_convert_inputs(item) for item in value)
    if isinstance(value, dict):
        return {key: _convert_inputs(val) for key, val in value.items()}
    return value


def _serialize_output(value: Any) -> Any:
    if isinstance(value, bytes):
        return {
            "__bytes__": "base64",
            "data": base64.b64encode(value).decode("ascii"),
        }
    if isinstance(value, (list, tuple)):
        return [_serialize_output(item) for item in value]
    if isinstance(value, dict):
        return {key: _serialize_output(val) for key, val in value.items()}
    if isinstance(value, (int, float, str, bool)) or value is None:
        return value
    return repr(value)


def _get_public_methods(obj: Any) -> list[str]:
    methods = []
    for name in dir(obj):
        if name.startswith("_"):
            continue
        attr = getattr(obj, name)
        if callable(attr):
            methods.append(name)
    return sorted(methods)


def build_server() -> MCPServer[None]:
    register_all_tools()
    server = MCPServer(
        name="emu_mcp",
        instructions=(
            "MCP server for emu_rpc. Create a session with emu_create or "
            "emu_load_profile, then use emu_rpc_call / emu_rpc_batch / emu_inspect "
            "(backed by the full emu_rpc command suite) or emu_call for raw methods."
        ),
    )

    sessions: Dict[str, EmuContext] = {}

    def _get_context(session_id: str) -> EmuContext:
        if session_id not in sessions:
            raise ValueError(f"Unknown session_id: {session_id}")
        return sessions[session_id]

    def _get_session(session_id: str) -> Any:
        ctx = _get_context(session_id)
        if ctx.emu is None:
            raise ValueError(f"Session {session_id} has no active emulator")
        return ctx.emu

    @server.tool(
        name="emu_create",
        description=(
            "Create an emulator session. Returns a session_id used by other tools. "
            "impl may be 'Emu' (default) or another emulator class from emulator.py."
        ),
        structured_output=True,
    )
    def emu_create(
        arch: str,
        mode: str = "",
        options: Dict[str, Any] | None = None,
        stack: int = 0xF000000,
        stacklen: int = 0x10000,
        coloring: bool = False,
        impl: str = "Emu",
    ) -> Dict[str, Any]:
        emulator = _load_emulator_module()
        if not hasattr(emulator, impl):
            raise ValueError(f"Unknown emulator class: {impl}")
        cls = getattr(emulator, impl)
        emu = cls(
            arch=arch,
            mode=mode,
            options=_convert_inputs(options) if options is not None else None,
            stack=stack,
            stacklen=stacklen,
            coloring=coloring,
        )
        session_id = uuid.uuid4().hex
        ctx = EmuContext(session=None)
        ctx.emu = emu
        sessions[session_id] = ctx
        return {"session_id": session_id, "impl": impl, "arch": arch, "mode": mode}

    @server.tool(
        name="emu_load_profile",
        description=(
            "Create an emulator session directly from a declarative JSON board/target "
            "profile (file path or inline dict)."
        ),
        structured_output=True,
    )
    def emu_load_profile(
        profile: Dict[str, Any] | None = None,
        path: str | None = None,
        auto_setup: bool = False,
    ) -> Dict[str, Any]:
        ctx = EmuContext(session=None)
        result = dispatch_command(
            ctx,
            "load_profile",
            {"profile": profile, "path": path, "auto_setup": auto_setup},
        )
        session_id = uuid.uuid4().hex
        sessions[session_id] = ctx
        return {"session_id": session_id, **result}

    @server.tool(
        name="emu_close",
        description="Close and remove an emulator session.",
        structured_output=True,
    )
    def emu_close(session_id: str) -> Dict[str, Any]:
        _get_context(session_id)
        sessions.pop(session_id, None)
        return {"session_id": session_id, "closed": True}

    @server.tool(
        name="emu_list_sessions",
        description="List active emulator sessions.",
        structured_output=True,
    )
    def emu_list_sessions() -> Dict[str, Any]:
        return {"sessions": list(sessions.keys())}

    @server.tool(
        name="emu_list_methods",
        description="List public callable methods for a session's emulator instance.",
        structured_output=True,
    )
    def emu_list_methods(session_id: str) -> Dict[str, Any]:
        emu = _get_session(session_id)
        return {"methods": _get_public_methods(emu)}

    @server.tool(
        name="emu_rpc_commands",
        description="List all high-level emu_rpc commands supported by emu_rpc_call.",
        structured_output=True,
    )
    def emu_rpc_commands() -> Dict[str, Any]:
        return {"commands": sorted(list(_HANDLERS.keys()) + ["batch"])}

    @server.tool(
        name="emu_rpc_call",
        description=(
            "Invoke any emu_rpc tool command (e.g. emulate, inspect, hook_sequence, "
            "record_calls, trap_func, resume_trap, snapshot_save, map_region, "
            "create_vtable, mem_dump_file, skip_funcs) against a session."
        ),
        structured_output=True,
    )
    def emu_rpc_call(
        session_id: str,
        cmd: str,
        args: Dict[str, Any] | None = None,
    ) -> Dict[str, Any]:
        ctx = _get_context(session_id)
        if cmd != "batch" and cmd not in _HANDLERS:
            raise ValueError(f"Unknown RPC command: {cmd}")
        result = dispatch_command(ctx, cmd, args or {})
        return {"result": _serialize_output(result)}

    @server.tool(
        name="emu_rpc_batch",
        description="Execute multiple emu_rpc commands atomically in one MCP tool call.",
        structured_output=True,
    )
    def emu_rpc_batch(
        session_id: str,
        commands: Iterable[Dict[str, Any]],
        stop_on_error: bool = True,
    ) -> Dict[str, Any]:
        ctx = _get_context(session_id)
        result = dispatch_command(
            ctx,
            "batch",
            {"commands": list(commands), "stop_on_error": stop_on_error},
        )
        return {"result": _serialize_output(result)}

    @server.tool(
        name="emu_inspect",
        description=(
            "Return a structured post-mortem snapshot of the session: PC/LR symbols, "
            "registers, stack, disassembly around PC, traps, sysregs, unmapped events, "
            "hook counts, and recent logs."
        ),
        structured_output=True,
    )
    def emu_inspect(
        session_id: str,
        disasm_count: int = 6,
        stack_bytes: int = 64,
        log_tail: int = 20,
    ) -> Dict[str, Any]:
        ctx = _get_context(session_id)
        result = dispatch_command(
            ctx,
            "inspect",
            {
                "disasm_count": disasm_count,
                "stack_bytes": stack_bytes,
                "log_tail": log_tail,
            },
        )
        return {"result": _serialize_output(result)}

    @server.tool(
        name="emu_call",
        description=(
            "Call a public emulator method by name. args/kwargs may include byte "
            "values encoded as {'__bytes__': 'hex'|'base64', 'data': '...'}."
        ),
        structured_output=True,
    )
    def emu_call(
        session_id: str,
        method: str,
        args: Iterable[Any] | None = None,
        kwargs: Dict[str, Any] | None = None,
    ) -> Dict[str, Any]:
        emu = _get_session(session_id)
        if method.startswith("_"):
            raise ValueError("Private methods are not allowed.")
        target = getattr(emu, method, None)
        if target is None or not callable(target):
            raise ValueError(f"Unknown method: {method}")
        call_args = _convert_inputs(list(args) if args is not None else [])
        call_kwargs = _convert_inputs(kwargs or {})
        result = target(*call_args, **call_kwargs)
        return {"result": _serialize_output(result)}

    return server


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="emu_rpc MCP Streamable HTTP server")
    parser.add_argument(
        "--host", default="localhost", help="Host to bind (default: localhost)"
    )
    parser.add_argument(
        "--port", type=int, default=8123, help="Port to bind (default: 8123)"
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    logging.basicConfig(level=logging.INFO)
    server = build_server()
    server.run(transport="streamable-http", host=args.host, port=args.port)


if __name__ == "__main__":
    main()
