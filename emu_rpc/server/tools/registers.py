"""Register handlers for emu-rpc."""

from __future__ import annotations

from emu_rpc.server.context import _to_int
from emu_rpc.server.main import register_handler


def _handle_getReg(ctx, args: dict):
    return {"reg": args.get("reg"), "value": ctx.read_reg(args.get("reg"))}


def _handle_setReg(ctx, args: dict):
    reg = ctx.resolve_reg(args.get("reg"))
    value = _to_int(args.get("value"))
    ctx.emu.setReg(reg, value)
    if ctx.emu.emu.engine is not None:
        ctx.emu.emu.engine.reg_write(reg, value)
    return {"reg": args.get("reg"), "value": value}


def _handle_dumpRegs(ctx, args: dict):
    regs = ctx.emu.dumpRegs()
    return {"regs": regs}


def _handle_showRegs(ctx, args: dict):
    regs = ctx.emu.dumpRegs()
    formatted = ctx.emu.regs_to_string()
    return {"status": "ok", "regs": regs, "formatted": formatted}


def _handle_regs_to_string(ctx, args: dict):
    s = ctx.emu.regs_to_string()
    return {"regs": s}


def _handle_PC(ctx, args: dict):
    pc = ctx.read_reg("PC")
    return {
        "pc": pc,
        "symbol": ctx.emu.symbolize(pc) if pc is not None else None,
    }


def _handle_LR(ctx, args: dict):
    lr = ctx.read_reg("LR")
    return {
        "lr": lr,
        "symbol": ctx.emu.symbolize(lr) if lr is not None else None,
    }


def _handle_dumpSP(ctx, args: dict):
    length = _to_int(args.get("length", 0x50)) or 0x50
    out = ctx.emu.format_sp(length=length)
    return {"status": "ok", **out}


register_handler("getReg", _handle_getReg)
register_handler("setReg", _handle_setReg)
register_handler("dumpRegs", _handle_dumpRegs)
register_handler("showRegs", _handle_showRegs)
register_handler("regs_to_string", _handle_regs_to_string)
register_handler("PC", _handle_PC)
register_handler("LR", _handle_LR)
register_handler("dumpSP", _handle_dumpSP)
