"""Tool handlers for emu-rpc."""

import importlib
import sys


def register_all_tools():
    """Register all tool command handlers."""
    for name in (
        "emu_rpc.server.tools.lifecycle",
        "emu_rpc.server.tools.execution",
        "emu_rpc.server.tools.memory",
        "emu_rpc.server.tools.registers",
        "emu_rpc.server.tools.hooks",
        "emu_rpc.server.tools.trace",
    ):
        if name in sys.modules:
            importlib.reload(sys.modules[name])
        else:
            importlib.import_module(name)
