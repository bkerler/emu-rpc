"""Memory, region, typed read/write, and file I/O handlers for emu-rpc."""

from __future__ import annotations

from emu_rpc.server.context import _from_bytes, _to_bytes, _to_int
from emu_rpc.server.main import register_handler


def _resolve_addr(ctx, value):
    if hasattr(ctx, "resolve_address"):
        return ctx.resolve_address(value)
    return _to_int(value)


def _handle_mem_read(ctx, args: dict):
    address = _resolve_addr(ctx, args.get("address"))
    length = _to_int(args.get("length"))
    data = ctx.emu.mem_read(address, length)
    return {"address": address, "length": length, "data": _from_bytes(data)}


def _handle_mem_write(ctx, args: dict):
    address = _resolve_addr(ctx, args.get("address"))
    data = _to_bytes(args.get("data"))
    if ctx.emu.emu.engine is None:
        raise RuntimeError(
            "Emulator engine is not initialized; use setData to queue bytes before setup"
        )
    ctx.emu.mem_write(address, data)
    return {"address": address, "length": len(data)}


def _handle_mem_map(ctx, args: dict):
    address = _resolve_addr(ctx, args.get("address"))
    size = _to_int(args.get("size"))
    perms = _to_int(args.get("perms", 7))  # UC_PROT_ALL
    if ctx.emu.emu.engine is not None:
        ctx.emu.mem_map(address, size, perms)
    else:
        ctx.queue_mem_map(address, size, perms)
    return {"address": address, "size": size}


def _handle_map_region(ctx, args: dict):
    start = _resolve_addr(ctx, args.get("start", args.get("address")))
    size = _to_int(args.get("size"))
    name = args.get("name", "")
    perms = _to_int(args.get("perms", 7))
    aligned_start, aligned_size = ctx.emu.map_region(start, size, name=name, perms=perms)
    return {
        "start": aligned_start,
        "size": aligned_size,
        "name": name,
        "perms": perms,
    }


def _handle_mem_regions(ctx, args: dict):
    regions = ctx.emu.mem_regions()
    return {"regions": regions, "count": len(regions)}


def _handle_mem_hexdump(ctx, args: dict):
    address = _resolve_addr(ctx, args.get("address"))
    length = _to_int(args.get("length"))
    text = ctx.emu.format_hexdump(address, length)
    return {"status": "ok", "address": address, "length": length, "hexdump": text}


def _handle_setData(ctx, args: dict):
    address = _resolve_addr(ctx, args.get("address"))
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
    address = _resolve_addr(ctx, args.get("address"))
    length = _to_int(args.get("length"))
    data = ctx.emu.get_bytes(address, length)
    return {"address": address, "data": _from_bytes(data)}


def _handle_setMemoryFileData(ctx, args: dict):
    filename = args.get("filename")
    base = _resolve_addr(ctx, args.get("base", 0))
    offset = _to_int(args.get("offset", 0))
    size = args.get("size")
    if size is not None:
        size = _to_int(size)
    loaded = ctx.emu.setMemoryFileData(filename, base, offset, size)
    return {"status": "loaded", "base": base, "size": loaded}


def _handle_set_filename(ctx, args: dict):
    filename = args.get("filename")
    base = _resolve_addr(ctx, args.get("base", 0))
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
    addr = _resolve_addr(ctx, args.get("addr"))
    count = _to_int(args.get("count", 1))
    label = args.get("label")
    data = ctx.emu.emu.getData(fmt, addr, count, label)
    if isinstance(data, tuple):
        data = list(data)
    return {"status": "ok", "address": addr, "fmt": fmt, "count": count, "data": data}


def _handle_read_int(ctx, args: dict):
    address = _resolve_addr(ctx, args.get("address"))
    width = _to_int(args.get("width", 4))
    byteorder = args.get("byteorder", "little")
    signed = bool(args.get("signed", False))
    value = ctx.emu.read_int(address, width=width, byteorder=byteorder, signed=signed)
    return {"address": address, "width": width, "value": value}


def _handle_write_int(ctx, args: dict):
    address = _resolve_addr(ctx, args.get("address"))
    value = _to_int(args.get("value"))
    width = _to_int(args.get("width", 4))
    byteorder = args.get("byteorder", "little")
    signed = bool(args.get("signed", False))
    ctx.emu.write_int(address, value, width=width, byteorder=byteorder, signed=signed)
    return {"address": address, "width": width, "value": value}


def _handle_read_cstring(ctx, args: dict):
    address = _resolve_addr(ctx, args.get("address"))
    max_len = _to_int(args.get("max_len", 256))
    text = ctx.emu.read_cstring(address, max_len=max_len)
    return {"address": address, "text": text}


def _handle_write_cstring(ctx, args: dict):
    address = _resolve_addr(ctx, args.get("address"))
    text = str(args.get("text", ""))
    length = ctx.emu.write_cstring(address, text)
    return {"address": address, "length": length}


def _handle_mem_dump_file(ctx, args: dict):
    address = _resolve_addr(ctx, args.get("address"))
    length = _to_int(args.get("length"))
    path = args.get("path")
    return ctx.emu.mem_dump_file(address, length, path)


def _handle_mem_load_file(ctx, args: dict):
    address = _resolve_addr(ctx, args.get("address"))
    path = args.get("path")
    offset = _to_int(args.get("offset", 0))
    length = _to_int(args.get("length")) if args.get("length") is not None else None
    map_pages = bool(args.get("map_pages", True))
    return ctx.emu.mem_load_file(
        address, path, offset=offset, length=length, map_pages=map_pages
    )


def _handle_mem_hash(ctx, args: dict):
    address = _resolve_addr(ctx, args.get("address"))
    length = _to_int(args.get("length"))
    algo = args.get("algo", "sha256")
    return ctx.emu.mem_hash(address, length, algo=algo)


def _handle_mem_compare(ctx, args: dict):
    address = _resolve_addr(ctx, args.get("address"))
    path = args.get("path")
    offset = _to_int(args.get("offset", 0))
    length = _to_int(args.get("length")) if args.get("length") is not None else None
    return ctx.emu.mem_compare(address, path, offset=offset, length=length)


def _handle_set_unmapped_policy(ctx, args: dict):
    policy = args.get("policy", "auto_map")
    ctx.emu.set_unmapped_policy(policy)
    return {"policy": policy}


def _handle_unmapped_events(ctx, args: dict):
    events = list(ctx.emu.unmapped_events)
    if args.get("clear", False):
        ctx.emu.memory.reset_unmapped_events()
    return {"events": events, "count": len(events)}


register_handler("mem_read", _handle_mem_read)
register_handler("mem_write", _handle_mem_write)
register_handler("mem_map", _handle_mem_map)
register_handler("map_region", _handle_map_region)
register_handler("mem_regions", _handle_mem_regions)
register_handler("mem_hexdump", _handle_mem_hexdump)
register_handler("setData", _handle_setData)
register_handler("get_bytes", _handle_get_bytes)
register_handler("setMemoryFileData", _handle_setMemoryFileData)
register_handler("set_filename", _handle_set_filename)
register_handler("showData", _handle_showData)
register_handler("read_int", _handle_read_int)
register_handler("write_int", _handle_write_int)
register_handler("read_cstring", _handle_read_cstring)
register_handler("write_cstring", _handle_write_cstring)
register_handler("mem_dump_file", _handle_mem_dump_file)
register_handler("mem_load_file", _handle_mem_load_file)
register_handler("mem_hash", _handle_mem_hash)
register_handler("mem_compare", _handle_mem_compare)
register_handler("set_unmapped_policy", _handle_set_unmapped_policy)
register_handler("unmapped_events", _handle_unmapped_events)
