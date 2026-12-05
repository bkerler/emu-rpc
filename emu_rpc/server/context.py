"""Emulator context wrapper for emu-rpc."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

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


def _build_reg_map() -> dict[str, dict[str, int]]:
    """Dynamically build register name -> constant mappings."""
    maps: dict[str, dict[str, int]] = {}
    if not HAS_UNICORN:
        return maps

    import unicorn.arm_const as arm
    import unicorn.arm64_const as arm64
    import unicorn.mips_const as mips
    import unicorn.x86_const as x86

    maps["arm"] = {}
    for i in range(16):
        name = f"R{i}"
        const = getattr(arm, f"UC_ARM_REG_R{i}", None)
        if const is not None:
            maps["arm"][name] = const
    maps["arm"].update(
        {
            "SP": arm.UC_ARM_REG_SP,
            "LR": arm.UC_ARM_REG_LR,
            "PC": arm.UC_ARM_REG_PC,
            "CPSR": arm.UC_ARM_REG_CPSR,
        }
    )

    maps["aarch64"] = {}
    for i in range(30):
        name = f"X{i}"
        const = getattr(arm64, f"UC_ARM64_REG_X{i}", None)
        if const is not None:
            maps["aarch64"][name] = const
    maps["aarch64"].update(
        {
            "X30": arm64.UC_ARM64_REG_X30,
            "SP": arm64.UC_ARM64_REG_SP,
            "LR": arm64.UC_ARM64_REG_LR,
            "PC": arm64.UC_ARM64_REG_PC,
            "FP": arm64.UC_ARM64_REG_FP,
        }
    )

    maps["x86_32"] = {}
    for name in ["EAX", "EBX", "ECX", "EDX", "ESI", "EDI", "EBP", "ESP", "EIP"]:
        const = getattr(x86, f"UC_X86_REG_{name}", None)
        if const is not None:
            maps["x86_32"][name] = const

    maps["x86_64"] = {}
    for name in [
        "RAX",
        "RBX",
        "RCX",
        "RDX",
        "RSI",
        "RDI",
        "RBP",
        "RSP",
        "RIP",
        "R8",
        "R9",
        "R10",
        "R11",
        "R12",
        "R13",
        "R14",
        "R15",
    ]:
        const = getattr(x86, f"UC_X86_REG_{name}", None)
        if const is not None:
            maps["x86_64"][name] = const
    # Common aliases used by the RPC execution handlers.
    maps["x86_64"]["PC"] = x86.UC_X86_REG_RIP
    maps["x86_64"]["SP"] = x86.UC_X86_REG_RSP

    maps["mips"] = {}
    for i in range(32):
        name = f"GPR{i}"
        const = getattr(mips, f"UC_MIPS_REG_{i}", None)
        if const is not None:
            maps["mips"][name] = const
    maps["mips"].update(
        {
            "SP": mips.UC_MIPS_REG_SP,
            "PC": mips.UC_MIPS_REG_PC,
            "LR": mips.UC_MIPS_REG_RA,
        }
    )

    return maps


_REG_MAPS = _build_reg_map()


@dataclass
class ProgramInfo:
    """Metadata for a loaded binary."""

    name: str
    binary_path: Path | None
    arch: str | None = None
    mode: str | None = None


class EmuContext:
    """Context wrapper for emulator operations."""

    def __init__(self, session):
        self.session = session
        self.emu = None
        self._lock = threading.RLock()
        self._pending_mem_maps = []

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

    def resolve_address(self, addr_str) -> int:
        """Parse a hex/decimal address string into an integer."""
        return _to_int(addr_str)

    def resolve_reg(self, reg) -> int:
        """Resolve a register name or constant to a Unicorn register constant."""
        if isinstance(reg, int):
            return reg
        if self.emu is None:
            raise RuntimeError("No emulator instance. Call 'create' first.")
        name = str(reg).upper()
        arch = self.emu.emu.arch
        mode = self.emu.emu.mode
        key: str | None = None
        if arch == UC_ARCH_ARM:
            key = "arm"
        elif arch == UC_ARCH_ARM64:
            key = "aarch64"
        elif arch == UC_ARCH_X86:
            key = "x86_64" if mode == UC_MODE_64 else "x86_32"
        elif arch == UC_ARCH_MIPS:
            key = "mips"

        if key and key in _REG_MAPS:
            if name in _REG_MAPS[key]:
                return _REG_MAPS[key][name]

        # Fallback: try to resolve as a Unicorn constant name directly
        try:
            import unicorn

            return getattr(unicorn, name)
        except AttributeError:
            pass

        raise ValueError(f"Unknown register: {reg} for arch {key}")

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
