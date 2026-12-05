"""Execution handlers for emu-rpc."""

from __future__ import annotations

from emu_rpc.server.main import register_handler
from emu_rpc.server.context import _to_int


def _handle_eFunc(ctx, args: dict):
    address = _to_int(args.get("address"))
    ret_addr = _to_int(args.get("retAddr"))
    emu_args = args.get("args", [])
    force = args.get("force", False)
    disable_patch_ra = args.get("DisablePatchRA", False)
    res = ctx.emu.eFunc(
        address=address,
        retAddr=ret_addr,
        args=emu_args,
        force=force,
        DisablePatchRA=disable_patch_ra,
    )
    return {"result": res, "pc": ctx.read_reg("PC")}


def _handle_step(ctx, args: dict):
    count = _to_int(args.get("count", 1))
    timeout = _to_int(args.get("timeout", 0))
    stop_addr = _to_int(args.get("stopAddr", -1))
    completed = ctx.emu.step(count=count, timeout=timeout, stopAddr=stop_addr)
    return {
        "pc": ctx.read_reg("PC"),
        "completed": bool(completed),
        "error": ctx.emu.last_execution_error,
        "stop_reason": ctx.emu.last_execution_stop_reason,
    }


def _handle_emulate(ctx, args: dict):
    start_addr = _to_int(args.get("startAddr"))
    stop_addr = _to_int(args.get("stopAddr"))
    timeout = _to_int(args.get("timeout", 0))
    count = _to_int(args.get("count", 1))
    max_steps = _to_int(args.get("maxSteps"))
    completed = ctx.emu.emulate(
        startAddr=start_addr,
        stopAddr=stop_addr,
        timeout=timeout,
        count=count,
        max_steps=max_steps,
    )
    return {
        "pc": ctx.read_reg("PC"),
        "completed": bool(completed),
        "stop_reason": ctx.emu.last_execution_stop_reason,
        "error": ctx.emu.last_execution_error,
        "steps": ctx.emu.last_execution_steps,
    }


def _handle_eBlock(ctx, args: dict):
    code_start = _to_int(args.get("codeStart"))
    code_end = _to_int(args.get("codeEnd"))
    ctx.emu.eBlock(codeStart=code_start, codeEnd=code_end)
    return {"pc": ctx.read_reg("PC")}


def _handle_eUntilAddress(ctx, args: dict):
    start_addr = _to_int(args.get("startAddr"))
    stop_addr = _to_int(args.get("stopAddr"))
    emu_args = args.get("args", [])
    timeout = _to_int(args.get("TimeOut", 0))
    count = _to_int(args.get("Count", 0))
    ctx.emu.eUntilAddress(start_addr, stop_addr, emu_args, timeout, count)
    return {"pc": ctx.read_reg("PC")}


def _handle_stop_emu(ctx, args: dict):
    emulator = getattr(ctx, "emu", None)
    if emulator is None:
        return {"status": "no_emulator"}

    # The active flag belongs to the Emu facade (not its architecture backend).
    # Clear it so the outer loop exits after emu_stop interrupts the current
    # Unicorn run.
    emulator.active = False
    if getattr(emulator, "_uc", None) is not None:
        emulator.stop()
    return {"status": "stop_requested"}


register_handler("eFunc", _handle_eFunc)
register_handler("step", _handle_step)
register_handler("emulate", _handle_emulate)
register_handler("eBlock", _handle_eBlock)
register_handler("eUntilAddress", _handle_eUntilAddress)
register_handler("stop_emu", _handle_stop_emu)
