"""emu_rpc: Unicorn-based emulation framework with JSON-RPC, CLI, and MCP servers."""

from __future__ import annotations

__version__ = "0.1.1"

try:
    from emulator import Emu, TraceOptions
    from Library.memory import alignAddr, memrange
    from Library.mmio import MmioBank, MmioRegion
except ImportError:
    Emu = None
    TraceOptions = None
    alignAddr = None
    memrange = None
    MmioBank = None
    MmioRegion = None

__all__ = [
    "__version__",
    "Emu",
    "TraceOptions",
    "memrange",
    "alignAddr",
    "MmioBank",
    "MmioRegion",
]
