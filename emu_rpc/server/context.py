"""Emulator context wrapper for emu-rpc with multi-context and symbol support."""

from __future__ import annotations

import contextlib
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from Library.registers import REG_MAPS as _REG_MAPS
from Library.registers import resolve_reg_name

try:
    from unicorn import (
        UC_ARCH_ARM,
        UC_ARCH_ARM64,
        UC_ARCH_MIPS,
        UC_ARCH_X86,
        UC_MODE_64,
    )

    HAS_UNICORN = True
except ImportError:
    HAS_UNICORN = False


def _to_int(value) -> int | None:
    """Normalize a JSON argument to an integer."""
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if value.is_integer():
            return int(value)
        raise ValueError(f"Invalid non-integral integer value: {value}")
    if isinstance(value, str):
        value = value.strip()
        if value.lower().startswith("0x"):
            return int(value, 16)
        try:
            return int(value, 0)
        except ValueError:
            raise ValueError(f"Invalid integer: {value}")
    raise ValueError(f"Invalid integer type: {type(value)}")


def _to_bytes(value) -> bytes | int:
    """Normalize a JSON argument to bytes or keep an int."""
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return bytes.fromhex(value.strip())
    if isinstance(value, int):
        return value
    if isinstance(value, list):
        return bytes(value)
    raise ValueError(f"Invalid bytes type: {type(value)}")


def _from_bytes(value: bytes | bytearray) -> str:
    """Serialize bytes/bytearray to a hex string for JSON."""
    if isinstance(value, (bytes, bytearray)):
        return value.hex()
    return value


@dataclass
class ProgramInfo:
    """Metadata for a loaded binary."""

    name: str
    binary_path: Path | None
    arch: str | None = None
    mode: str | None = None


class EmuContext:
    """Multi-context wrapper for emulator operations."""

    def __init__(self, session):
        self.session = session
        self._lock = threading.RLock()
        self._contexts: dict[str, dict[str, Any]] = {}
        self.active_context = "default"
        self._ensure_context("default")

    def _ensure_context(self, name: str) -> dict[str, Any]:
        if name not in self._contexts:
            self._contexts[name] = {
                "emu": None,
                "pending_mem_maps": [],
                "rpc_hook_sequences": {},
                "rpc_call_recorders": {},
            }
        return self._contexts[name]

    @property
    def _slot(self) -> dict[str, Any]:
        return self._ensure_context(self.active_context)

    @property
    def emu(self):
        return self._slot["emu"]

    @emu.setter
    def emu(self, value) -> None:
        self._slot["emu"] = value

    @property
    def _pending_mem_maps(self) -> list:
        return self._slot["pending_mem_maps"]

    @_pending_mem_maps.setter
    def _pending_mem_maps(self, value: list) -> None:
        self._slot["pending_mem_maps"] = value

    @property
    def _rpc_hook_sequences(self) -> dict:
        return self._slot["rpc_hook_sequences"]

    @_rpc_hook_sequences.setter
    def _rpc_hook_sequences(self, value: dict) -> None:
        self._slot["rpc_hook_sequences"] = value

    @property
    def _rpc_call_recorders(self) -> dict:
        return self._slot["rpc_call_recorders"]

    @_rpc_call_recorders.setter
    def _rpc_call_recorders(self, value: dict) -> None:
        self._slot["rpc_call_recorders"] = value

    def create_context(self, name: str, select: bool = True) -> dict[str, Any]:
        """Create a named context slot and optionally make it active."""
        if not name or not isinstance(name, str):
            raise ValueError("Context name must be a non-empty string")
        self._ensure_context(name)
        if select:
            self.active_context = name
        return {"context": name, "active": self.active_context}

    def select_context(self, name: str) -> dict[str, Any]:
        """Switch the active context to an existing named context."""
        if name not in self._contexts:
            raise KeyError(f"Unknown context: {name}")
        self.active_context = name
        return {"context": name, "active": self.active_context}

    def delete_context(self, name: str) -> dict[str, Any]:
        """Delete a named context slot."""
        if name not in self._contexts:
            raise KeyError(f"Unknown context: {name}")
        if name == "default" and len(self._contexts) == 1:
            self._contexts["default"]["emu"] = None
            self._contexts["default"]["pending_mem_maps"].clear()
            self._contexts["default"]["rpc_hook_sequences"].clear()
            self._contexts["default"]["rpc_call_recorders"].clear()
            return {"deleted": name, "active": self.active_context}
        del self._contexts[name]
        if self.active_context == name:
            self.active_context = next(iter(self._contexts))
        return {"deleted": name, "active": self.active_context}

    def list_contexts(self) -> dict[str, Any]:
        """Return metadata for all named contexts."""
        items = {}
        for name, slot in sorted(self._contexts.items()):
            emu = slot["emu"]
            items[name] = {
                "ready": emu is not None,
                "arch": getattr(emu, "_arch_name", None) if emu is not None else None,
                "mode": getattr(emu, "_mode_name", None) if emu is not None else None,
                "pc": (
                    emu.PC()
                    if emu is not None and emu.emu.engine is not None
                    else None
                ),
            }
        return {"active": self.active_context, "contexts": items}

    def get_context_emu(self, name: str):
        """Return the Emu instance for a named context."""
        if name not in self._contexts:
            raise KeyError(f"Unknown context: {name}")
        emu = self._contexts[name]["emu"]
        if emu is None:
            raise RuntimeError(f"Context {name!r} has no emulator instance")
        return emu

    @contextlib.contextmanager
    def use_context(self, name: str | None):
        """Temporarily switch active context for one RPC call."""
        if not name or name == self.active_context:
            yield
            return
        if name not in self._contexts:
            raise KeyError(f"Unknown context: {name}")
        previous = self.active_context
        self.active_context = name
        try:
            yield
        finally:
            self.active_context = previous

    def queue_mem_map(self, address: int, size: int, perms: int):
        """Queue a mem_map for application after the engine is created."""
        self._pending_mem_maps.append((address, size, perms))

    def apply_pending_mem_maps(self):
        """Apply any queued mem_map operations."""
        if self.emu is None:
            return
        for address, size, perms in self._pending_mem_maps:
            self.emu.mem_map(address, size, perms)
        self._pending_mem_maps.clear()

    def resolve_address(self, addr_str) -> int | None:
        """Parse an integer, hex string, or 'symbol[+offset]' expression."""
        if addr_str is None:
            return None
        if isinstance(addr_str, int):
            return addr_str
        if self.emu is not None and hasattr(self.emu, "resolve_addr"):
            try:
                return self.emu.resolve_addr(addr_str)
            except ValueError:
                pass
        return _to_int(addr_str)

    def resolve_reg(self, reg) -> int:
        """Resolve a register name or constant to a Unicorn register constant."""
        if isinstance(reg, int):
            return reg
        if self.emu is None:
            raise RuntimeError("No emulator instance. Call 'create' first.")
        return resolve_reg_name(self.emu.emu.arch, self.emu.emu.mode, reg)

    def read_reg(self, reg) -> int | None:
        """Read a register from the active engine or queued register state."""
        resolved = self.resolve_reg(reg)
        if self.emu.emu.engine is not None:
            return self.emu.getReg(resolved)
        for queued_reg, value in self.emu.emu.regs:
            if queued_reg == resolved:
                return value
        return None

    def save(self) -> None:
        """Persist emulator state (no-op for now)."""
        pass

    def close(self) -> None:
        """Cleanup emulator state."""
        pass
