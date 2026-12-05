"""Lifecycle handlers for emu-rpc."""

from __future__ import annotations

import sys
from pathlib import Path

from emu_rpc.server.main import register_handler
from emu_rpc.server.context import _to_int


def _handle_create(ctx, args: dict):
    project_root = Path(__file__).resolve().parents[3]
    if str(project_root) not in sys.path:
        sys.path.insert(0, str(project_root))
    from emulator import Emu

    arch = args.get("arch", "arm")
    mode = args.get("mode", "")
    options = args.get("options")
    stack = _to_int(args.get("stack", 0xF000000))
    stacklen = _to_int(args.get("stacklen", 0x10000))
    coloring = args.get("coloring", False)
    ctx.emu = Emu(
        arch=arch,
        mode=mode,
        options=options,
        stack=stack,
        stacklen=stacklen,
        coloring=coloring,
    )
    return {"status": "created", "arch": arch, "mode": mode}


def _handle_load(ctx, args: dict):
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


def _handle_setup(ctx, args: dict):
    stop_addr = _to_int(args.get("stopAddr", -1))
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
        return {"status": "no_emulator"}
    return {
        "status": "ready",
        "arch": ctx.emu.emu.arch,
        "mode": ctx.emu.emu.mode,
        "pc": ctx.read_reg("PC"),
    }


def _handle_list_methods(ctx, args: dict):
    if ctx.emu is None:
        return {"methods": []}
    methods = [
        name
        for name in dir(ctx.emu)
        if not name.startswith("_") and callable(getattr(ctx.emu, name))
    ]
    return {"methods": sorted(methods)}


register_handler("create", _handle_create)
register_handler("load", _handle_load)
register_handler("setup", _handle_setup)
register_handler("reset", _handle_reset)
register_handler("close", _handle_close)
register_handler("status", _handle_status)
register_handler("list_methods", _handle_list_methods)
