"""Trace handlers for emu-rpc."""

from __future__ import annotations

from emulator import TraceOptions
from emu_rpc.server.context import _to_int
from emu_rpc.server.main import register_handler

_TRACE_MAP = {
    "TRACE_OFF": TraceOptions.TRACE_OFF,
    "TRACE_DATA_READ": TraceOptions.TRACE_DATA_READ,
    "TRACE_DATA_WRITE": TraceOptions.TRACE_DATA_WRITE,
    "TRACE_CODE": TraceOptions.TRACE_CODE,
    "TRACE_PC": TraceOptions.TRACE_PC,
    "TRACE_PC_TO_FILE": TraceOptions.TRACE_PC_TO_FILE,
}


def _handle_setTrace(ctx, args: dict):
    opt = args.get("opt")
    if isinstance(opt, list):
        mask = 0
        for name in opt:
            mask |= _TRACE_MAP.get(name, 0)
    elif isinstance(opt, int):
        mask = opt
    elif isinstance(opt, str):
        mask = _TRACE_MAP.get(opt, 0)
    else:
        mask = 0
    ctx.emu.setTrace(mask)
    return {"trace": mask}


def _handle_setTraceFilename(ctx, args: dict):
    filename = args.get("filename")
    ctx.emu.setTraceFilename(filename)
    return {"filename": filename}


def _handle_showTrace(ctx, args: dict):
    buf = list(ctx.emu.emu.logBuffer)
    offset = _to_int(args.get("offset", 0)) or 0
    limit = _to_int(args.get("limit"))
    tail = _to_int(args.get("tail"))
    if tail is not None and tail > 0:
        lines = buf[-tail:]
    elif limit is not None:
        lines = buf[offset : offset + limit]
    else:
        lines = buf[offset:]
    return {"status": "ok", "lines": lines, "count": len(lines), "total": len(buf)}


def _handle_writeTrace(ctx, args: dict):
    filename = args.get("filename")
    ctx.emu.writeTrace(filename)
    return {"filename": filename}


register_handler("setTrace", _handle_setTrace)
register_handler("setTraceFilename", _handle_setTraceFilename)
register_handler("showTrace", _handle_showTrace)
register_handler("writeTrace", _handle_writeTrace)
