"""Execution, trap-resume, disassembly, and inspection handlers for emu-rpc."""

from __future__ import annotations

from emu_rpc.server.context import _to_int
from emu_rpc.server.main import register_handler


def _execution_telemetry(ctx, completed: bool, args: dict) -> dict:
    emu = ctx.emu
    pc = ctx.read_reg("PC")
    lr = None
    try:
        lr = ctx.read_reg("LR")
    except Exception:
        lr = None
    result = {
        "pc": pc,
        "pc_symbol": emu.symbolize(pc) if pc is not None else None,
        "lr": lr,
        "lr_symbol": emu.symbolize(lr) if lr is not None else None,
        "completed": bool(completed),
        "stop_reason": emu.last_execution_stop_reason,
        "error": emu.last_execution_error,
        "steps": emu.last_execution_steps,
    }
    if emu.memory.lock_detected:
        result["lock_address"] = emu.memory.lock_detected_address
        result["lock_pc"] = emu.memory.lock_detected_pc
    if emu.memory.unmapped_events:
        result["unmapped_events"] = list(emu.memory.unmapped_events[-16:])
    if emu.emu.last_trap is not None:
        result["trap"] = emu.emu.last_trap
    if emu.last_sysreg_stop is not None:
        result["sysreg_stop"] = emu.last_sysreg_stop
    include_disasm = args.get("include_disasm")
    if include_disasm or (
        include_disasm is not False
        and emu.last_execution_stop_reason in ("error", "hook-trap", "repeated-memory-access")
    ):
        result["disasm"] = emu.disasm(pc, count=_to_int(args.get("disasm_count", 4)) or 4)
    if args.get("include_regs", False):
        result["regs"] = emu.dumpRegs()
    return result


def _handle_eFunc(ctx, args: dict):
    address = ctx.resolve_address(args.get("address"))
    ret_addr = ctx.resolve_address(args.get("retAddr"))
    emu_args = args.get("args", [])
    force = args.get("force", False)
    disable_patch_ra = args.get("DisablePatchRA", False)
    max_steps = _to_int(args.get("maxSteps"))
    res = ctx.emu.eFunc(
        address=address,
        retAddr=ret_addr,
        args=emu_args,
        force=force,
        DisablePatchRA=disable_patch_ra,
        max_steps=max_steps,
    )
    completed = ctx.emu.last_execution_stop_reason == "stop-address"
    out = _execution_telemetry(ctx, completed, args)
    out["result"] = res
    return out


def _handle_step(ctx, args: dict):
    count = _to_int(args.get("count", 1))
    timeout = _to_int(args.get("timeout", 0))
    stop_addr = ctx.resolve_address(args.get("stopAddr", -1))
    completed = ctx.emu.step(count=count, timeout=timeout, stopAddr=stop_addr)
    return _execution_telemetry(ctx, completed, args)


def _handle_emulate(ctx, args: dict):
    start_addr = ctx.resolve_address(args.get("startAddr"))
    stop_addr = ctx.resolve_address(args.get("stopAddr"))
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
    return _execution_telemetry(ctx, completed, args)


def _handle_resume_trap(ctx, args: dict):
    retval = _to_int(args.get("retval", 0))
    stop_addr = ctx.resolve_address(args.get("stopAddr", -1))
    timeout = _to_int(args.get("timeout", 0))
    count = _to_int(args.get("count", 1))
    max_steps = _to_int(args.get("maxSteps"))
    completed = ctx.emu.resume_from_trap(
        retval=retval,
        stopAddr=stop_addr,
        timeout=timeout,
        count=count,
        max_steps=max_steps,
    )
    return _execution_telemetry(ctx, completed, args)


def _handle_eBlock(ctx, args: dict):
    code_start = ctx.resolve_address(args.get("codeStart"))
    code_end = ctx.resolve_address(args.get("codeEnd"))
    ctx.emu.eBlock(codeStart=code_start, codeEnd=code_end)
    completed = ctx.emu.last_execution_stop_reason == "stop-address"
    return _execution_telemetry(ctx, completed, args)


def _handle_eUntilAddress(ctx, args: dict):
    start_addr = ctx.resolve_address(args.get("startAddr"))
    stop_addr = ctx.resolve_address(args.get("stopAddr"))
    emu_args = args.get("args", [])
    timeout = _to_int(args.get("TimeOut", 0))
    count = _to_int(args.get("Count", 0))
    ctx.emu.eUntilAddress(start_addr, stop_addr, emu_args, timeout, count)
    completed = ctx.emu.last_execution_stop_reason == "stop-address"
    return _execution_telemetry(ctx, completed, args)


def _handle_stop_emu(ctx, args: dict):
    emulator = getattr(ctx, "emu", None)
    if emulator is None:
        return {"status": "no_emulator"}

    emulator.active = False
    if getattr(emulator, "_uc", None) is not None:
        emulator.stop()
    return {"status": "stop_requested"}


def _handle_inspect(ctx, args: dict):
    disasm_count = _to_int(args.get("disasm_count", 6)) or 6
    stack_bytes = _to_int(args.get("stack_bytes", 0x40)) or 0x40
    log_tail = _to_int(args.get("log_tail", 20)) or 20
    return ctx.emu.inspect(
        disasm_count=disasm_count,
        stack_bytes=stack_bytes,
        log_tail=log_tail,
    )


def _handle_disasm(ctx, args: dict):
    address = ctx.resolve_address(args.get("address")) if "address" in args and args["address"] is not None else None
    count = _to_int(args.get("count", 8)) or 8
    return {"instructions": ctx.emu.disasm(address=address, count=count)}


def _handle_sysreg_state(ctx, args: dict):
    return ctx.emu.sysreg_state()


def _handle_get_logs(ctx, args: dict):
    tail = _to_int(args.get("tail", 200))
    lines = ctx.emu.get_logs(tail=tail)
    return {"lines": lines, "count": len(lines)}


register_handler("eFunc", _handle_eFunc)
register_handler("step", _handle_step)
register_handler("emulate", _handle_emulate)
register_handler("resume_trap", _handle_resume_trap)
register_handler("eBlock", _handle_eBlock)
register_handler("eUntilAddress", _handle_eUntilAddress)
register_handler("stop_emu", _handle_stop_emu)
register_handler("inspect", _handle_inspect)
register_handler("disasm", _handle_disasm)
register_handler("sysreg_state", _handle_sysreg_state)
register_handler("get_logs", _handle_get_logs)
