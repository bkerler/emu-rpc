"""Memory handlers for emu-rpc."""

from __future__ import annotations

from emu_rpc.server.main import register_handler
from emu_rpc.server.context import _to_int, _to_bytes, _from_bytes


def _handle_mem_read(ctx, args: dict):
    address = _to_int(args.get("address"))
    length = _to_int(args.get("length"))
    data = ctx.emu.mem_read(address, length)
    return {"address": address, "length": length, "data": _from_bytes(data)}


def _handle_mem_write(ctx, args: dict):
    address = _to_int(args.get("address"))
    data = _to_bytes(args.get("data"))
    if ctx.emu.emu.engine is None:
        raise RuntimeError(
            "Emulator engine is not initialized; use setData to queue bytes before setup"
        )
    ctx.emu.mem_write(address, data)
    return {"address": address, "length": len(data)}


def _handle_mem_map(ctx, args: dict):
    address = _to_int(args.get("address"))
    size = _to_int(args.get("size"))
    perms = _to_int(args.get("perms", 7))  # UC_PROT_ALL
    if ctx.emu.emu.engine is not None:
        ctx.emu.mem_map(address, size, perms)
    else:
        ctx.queue_mem_map(address, size, perms)
    return {"address": address, "size": size}


def _handle_mem_hexdump(ctx, args: dict):
    address = _to_int(args.get("address"))
    length = _to_int(args.get("length"))
    ctx.emu.mem_hexdump(address, length)
    return {"status": "ok"}


def _handle_setData(ctx, args: dict):
    address = _to_int(args.get("address"))
    data = args.get("data")
    init = args.get("init", False)
    if isinstance(data, str):
        data = bytes.fromhex(data.strip())
    elif isinstance(data, int):
        pass
    elif isinstance(data, list):
        data = bytes(data)
    ctx.emu.setData(address, data, init)
    return {"address": address}


def _handle_get_bytes(ctx, args: dict):
    address = _to_int(args.get("address"))
    length = _to_int(args.get("length"))
    data = ctx.emu.get_bytes(address, length)
    return {"address": address, "data": _from_bytes(data)}


def _handle_setMemoryFileData(ctx, args: dict):
    filename = args.get("filename")
    base = _to_int(args.get("base", 0))
    offset = _to_int(args.get("offset", 0))
    size = args.get("size")
    if size is not None:
        size = _to_int(size)
    loaded = ctx.emu.setMemoryFileData(filename, base, offset, size)
    return {"status": "loaded", "base": base, "size": loaded}


def _handle_set_filename(ctx, args: dict):
    filename = args.get("filename")
    base = _to_int(args.get("base", 0))
    offset = _to_int(args.get("offset", 0))
    length = args.get("length")
    if length is not None:
        length = _to_int(length)
    ctx.emu.set_filename(filename, base, offset, length)
    return {
        "status": "loaded",
        "filename": filename,
        "base": base,
        "symbols": list(ctx.emu.symbols.keys()),
    }


def _handle_showData(ctx, args: dict):
    fmt = args.get("fmt", "B")
    addr = _to_int(args.get("addr"))
    count = _to_int(args.get("count", 1))
    label = args.get("label")
    ctx.emu.showData(fmt, addr, count, label)
    return {"status": "ok"}


register_handler("mem_read", _handle_mem_read)
register_handler("mem_write", _handle_mem_write)
register_handler("mem_map", _handle_mem_map)
register_handler("mem_hexdump", _handle_mem_hexdump)
register_handler("setData", _handle_setData)
register_handler("get_bytes", _handle_get_bytes)
register_handler("setMemoryFileData", _handle_setMemoryFileData)
register_handler("set_filename", _handle_set_filename)
register_handler("showData", _handle_showData)
