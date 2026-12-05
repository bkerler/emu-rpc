from __future__ import annotations

import argparse
import base64
import logging
import uuid
from typing import Any, Dict, Iterable

from mcp.server.mcpserver import MCPServer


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
    server = MCPServer(
        name="emu_mcp",
        instructions=(
            "MCP server for emu_rpc. Use emu_create to start a session, then call "
            "methods documented in doc/api.md via emu_call."
        ),
    )

    sessions: Dict[str, Any] = {}

    def _get_session(session_id: str) -> Any:
        if session_id not in sessions:
            raise ValueError(f"Unknown session_id: {session_id}")
        return sessions[session_id]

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
        sessions[session_id] = emu
        return {"session_id": session_id, "impl": impl, "arch": arch, "mode": mode}

    @server.tool(
        name="emu_close",
        description="Close and remove an emulator session.",
        structured_output=True,
    )
    def emu_close(session_id: str) -> Dict[str, Any]:
        _get_session(session_id)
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
