"""Lifecycle, multi-context, profile, snapshot, and symbol handlers for emu-rpc."""

from __future__ import annotations

import sys
from pathlib import Path

from Library.memory import map_missing_pages
from emu_rpc.server.context import _to_int
from emu_rpc.server.main import _HANDLERS, register_handler


def _import_emu():
    project_root = Path(__file__).resolve().parents[3]
    if str(project_root) not in sys.path:
        sys.path.insert(0, str(project_root))
    from emulator import Emu

    return Emu


def _handle_create(ctx, args: dict):
    Emu = _import_emu()
    context_name = args.get("context")
    if context_name and hasattr(ctx, "create_context"):
        ctx.create_context(context_name, select=True)

    arch = args.get("arch", "arm")
    mode = args.get("mode", "")
    options = args.get("options")
    stack = _to_int(args.get("stack", 0xF000000))
    stacklen = _to_int(args.get("stacklen", 0x10000))
    coloring = args.get("coloring", False)
    on_unmapped = args.get("on_unmapped")
    ctx.emu = Emu(
        arch=arch,
        mode=mode,
        options=options,
        stack=stack,
        stacklen=stacklen,
        coloring=coloring,
        on_unmapped=on_unmapped,
    )
    return {
        "status": "created",
        "context": getattr(ctx, "active_context", "default"),
        "arch": arch,
        "mode": mode,
    }


def _handle_load_profile(ctx, args: dict):
    Emu = _import_emu()
    context_name = args.get("context")
    if context_name and hasattr(ctx, "create_context"):
        ctx.create_context(context_name, select=True)
    profile = args.get("profile")
    path = args.get("path")
    source = path if path is not None else profile
    if source is None:
        raise ValueError("Provide either 'path' or 'profile'")
    if ctx.emu is None or args.get("recreate", True):
        emu = Emu.from_profile(source)
        ctx.emu = emu
        summary = {
            "regions": len(emu.regions),
            "symbols": len(emu.symbols),
            "arch": emu._arch_name,
            "mode": emu._mode_name,
        }
    else:
        summary = ctx.emu.apply_profile(source)
    if args.get("auto_setup", False):
        stop_addr = _to_int(args.get("stopAddr", -1))
        emu_args = args.get("args", [])
        ctx.emu.emu_setup(stop_addr, emu_args, args.get("DisablePatchRA", False))
        ctx.apply_pending_mem_maps()
    return {
        "status": "loaded",
        "context": getattr(ctx, "active_context", "default"),
        **summary,
    }


def _handle_load(ctx, args: dict):
    filename = args.get("filename")
    base = ctx.resolve_address(args.get("base", 0))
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


def _handle_setup(ctx, args: dict):
    stop_addr = ctx.resolve_address(args.get("stopAddr", -1))
    emu_args = args.get("args", [])
    disable_patch_ra = args.get("DisablePatchRA", False)
    ctx.emu.emu_setup(stop_addr, emu_args, disable_patch_ra)
    ctx.apply_pending_mem_maps()
    return {"status": "setup", "stopAddr": stop_addr}


def _handle_reset(ctx, args: dict):
    ctx.emu.reset()
    return {"status": "reset"}


def _handle_close(ctx, args: dict):
    ctx.emu = None
    return {"status": "closed"}


def _handle_status(ctx, args: dict):
    if ctx.emu is None:
        return {
            "status": "no_emulator",
            "context": getattr(ctx, "active_context", "default"),
            "contexts": ctx.list_contexts()["contexts"] if hasattr(ctx, "list_contexts") else {},
        }
    pc = ctx.read_reg("PC")
    return {
        "status": "ready",
        "context": getattr(ctx, "active_context", "default"),
        "arch": ctx.emu.emu.arch,
        "mode": ctx.emu.emu.mode,
        "pc": pc,
        "pc_symbol": ctx.emu.symbolize(pc) if pc is not None else None,
        "stop_reason": ctx.emu.last_execution_stop_reason,
        "steps": ctx.emu.last_execution_steps,
    }


def _handle_list_methods(ctx, args: dict):
    rpc_commands = sorted(list(_HANDLERS.keys()) + ["ping", "stop", "batch"])
    if ctx.emu is None:
        return {"methods": [], "rpc_commands": rpc_commands}
    methods = [
        name
        for name in dir(ctx.emu)
        if not name.startswith("_") and callable(getattr(ctx.emu, name))
    ]
    return {"methods": sorted(methods), "rpc_commands": rpc_commands}


# --- Multi-context ---
def _handle_context_create(ctx, args: dict):
    name = args.get("name")
    select = bool(args.get("select", True))
    return ctx.create_context(name, select=select)


def _handle_context_select(ctx, args: dict):
    return ctx.select_context(args.get("name"))


def _handle_context_list(ctx, args: dict):
    return ctx.list_contexts()


def _handle_context_delete(ctx, args: dict):
    return ctx.delete_context(args.get("name"))


def _handle_copy_mem(ctx, args: dict):
    src_name = args.get("from_context")
    dst_name = args.get("to_context")
    src_emu = ctx.get_context_emu(src_name)
    dst_emu = ctx.get_context_emu(dst_name)
    src_addr = src_emu.resolve_addr(args.get("src_address"))
    dst_addr = dst_emu.resolve_addr(args.get("dst_address", src_addr))
    length = _to_int(args.get("length"))
    raw = src_emu.mem_read(src_addr, length)
    if raw is None:
        raise RuntimeError(f"Failed to read {length} bytes from {src_name}@{src_addr:#x}")
    data = bytes(raw)
    if dst_emu.emu.engine is None:
        dst_emu.setData(dst_addr, data)
    else:
        if args.get("map_destination", True):
            map_missing_pages(dst_emu.emu.engine, dst_addr, len(data))
        dst_emu.mem_write(dst_addr, data)
    return {
        "from_context": src_name,
        "to_context": dst_name,
        "src_address": src_addr,
        "dst_address": dst_addr,
        "length": len(data),
    }


# --- Snapshots ---
def _handle_snapshot_save(ctx, args: dict):
    name = args.get("name")
    if not name:
        raise ValueError("'name' is required")
    return ctx.emu.snapshot_save(name)


def _handle_snapshot_restore(ctx, args: dict):
    name = args.get("name")
    if not name:
        raise ValueError("'name' is required")
    return ctx.emu.snapshot_restore(name)


def _handle_snapshot_list(ctx, args: dict):
    return {"snapshots": ctx.emu.snapshot_list()}


def _handle_snapshot_delete(ctx, args: dict):
    name = args.get("name")
    return {"name": name, "deleted": ctx.emu.snapshot_delete(name)}


# --- Symbols ---
def _handle_load_symbols(ctx, args: dict):
    if "symbols" in args and isinstance(args["symbols"], dict):
        added = ctx.emu.add_symbols(args["symbols"])
    elif "path" in args and args["path"]:
        added = ctx.emu.load_symbols(args["path"])
    else:
        raise ValueError("Provide either 'path' or 'symbols'")
    return {"added": added, "total": len(ctx.emu.symbols)}


def _handle_list_symbols(ctx, args: dict):
    prefix = args.get("prefix", "")
    limit = _to_int(args.get("limit", 500))
    items = {
        k: v
        for k, v in sorted(ctx.emu.symbols.items())
        if not prefix or k.startswith(prefix)
    }
    if limit is not None and len(items) > limit:
        sliced = dict(list(items.items())[:limit])
        return {"symbols": sliced, "total": len(items), "truncated": True}
    return {"symbols": items, "total": len(items), "truncated": False}


def _handle_resolve_symbol(ctx, args: dict):
    expr = args.get("expr")
    if expr is None:
        addr = _to_int(args.get("address"))
        return {"address": addr, "symbol": ctx.emu.symbolize(addr)}
    addr = ctx.emu.resolve_addr(expr)
    return {"expr": expr, "address": addr, "symbol": ctx.emu.symbolize(addr)}


register_handler("create", _handle_create)
register_handler("load_profile", _handle_load_profile)
register_handler("load", _handle_load)
register_handler("setup", _handle_setup)
register_handler("reset", _handle_reset)
register_handler("close", _handle_close)
register_handler("status", _handle_status)
register_handler("list_methods", _handle_list_methods)
register_handler("context_create", _handle_context_create)
register_handler("context_select", _handle_context_select)
register_handler("context_list", _handle_context_list)
register_handler("context_delete", _handle_context_delete)
register_handler("copy_mem", _handle_copy_mem)
register_handler("snapshot_save", _handle_snapshot_save)
register_handler("snapshot_restore", _handle_snapshot_restore)
register_handler("snapshot_list", _handle_snapshot_list)
register_handler("snapshot_delete", _handle_snapshot_delete)
register_handler("load_symbols", _handle_load_symbols)
register_handler("list_symbols", _handle_list_symbols)
register_handler("resolve_symbol", _handle_resolve_symbol)
