"""Reusable MMIO register bank with named windows, timers, handlers, and telemetry."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass

from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ, UC_MEM_WRITE


@dataclass(frozen=True)
class MmioRegion:
    """One named MMIO address window tracked by :class:`MmioBank`."""

    name: str
    start: int
    size: int

    @property
    def end(self) -> int:
        """Return the exclusive end address of this region.

        Usage:
            region.end
        """
        return self.start + self.size

    def contains(self, address: int) -> bool:
        """Return True when ``address`` falls inside this region.

        Usage:
            region.contains(0x10008048)
        """
        return self.start <= address < self.end


class MmioBank:
    """Target-agnostic MMIO register bank with targeted Unicorn hooks and telemetry.

    Supports named MMIO regions, seeded 32-bit register values, monotonic timer
    counters, custom per-address/per-range read and write callbacks, and a
    bounded PC-tagged access log.
    """

    def __init__(self, max_events: int = 4000, strict: bool = False):
        """Initialize an empty MMIO register bank.

        Usage:
            MmioBank(max_events=4000, strict=False)
        """
        self.strict = bool(strict)
        self.regions: list[MmioRegion] = []
        self.values: dict[int, int] = {}
        self.monotonic_counters: dict[int, tuple[int, int]] = {}
        self._handlers: list[tuple[int, int, object, object]] = []
        self.events: deque[dict] = deque(maxlen=max_events)
        self.read_counts: dict[int, int] = {}
        self.write_counts: dict[int, int] = {}
        self.unknown_addresses: set[int] = set()
        self._emu = None
        self._hook_handles: list[int] = []

    def add_region(self, name: str, start: int, size: int) -> MmioRegion:
        """Register a named MMIO address window.

        Usage:
            bank.add_region("gpt", 0x10008000, 0x1000)
        """
        region = MmioRegion(name=str(name), start=int(start), size=int(size))
        self.regions.append(region)
        if self._emu is not None:
            self._attach_region(self._emu, region)
        return region

    def region_for(self, address: int) -> MmioRegion | None:
        """Return the first registered MMIO region containing ``address``.

        Usage:
            bank.region_for(0x10008048)
        """
        for region in self.regions:
            if region.contains(address):
                return region
        return None

    def set_register(self, address: int, value: int) -> None:
        """Seed or update a 32-bit MMIO register value.

        Usage:
            bank.set_register(0x11002014, 0x20)
        """
        addr = int(address)
        val = int(value) & 0xFFFFFFFF
        self.values[addr] = val
        if self._emu is not None and self._emu.engine is not None:
            try:
                self._emu.write_u32(addr, val)
            except Exception:
                pass

    def set_registers(self, mapping: dict) -> None:
        """Seed multiple 32-bit MMIO register values at once.

        Usage:
            bank.set_registers({0x11002014: 0x20, 0x1000DC24: 0x00700000})
        """
        for address, value in mapping.items():
            self.set_register(address, value)

    def add_monotonic_counter(
        self, address: int, start: int = 0, step: int = 0x1000
    ) -> None:
        """Configure an address that increments by ``step`` on each read.

        Usage:
            bank.add_monotonic_counter(0x10008048, start=0, step=0x100000)
        """
        addr = int(address)
        self.monotonic_counters[addr] = (int(start) & 0xFFFFFFFF, int(step))
        self.values[addr] = int(start) & 0xFFFFFFFF

    def add_handler(
        self, address: int, on_read=None, on_write=None, size: int = 4
    ) -> None:
        """Register custom read/write callbacks for an MMIO address or range.

        ``on_read(bank, address, size, pc)`` returns an int value (or None to
        fall back to stored value). ``on_write(bank, address, size, value, pc)``
        processes writes and may update other registers via ``bank.set_register``.

        Usage:
            bank.add_handler(0x1000DC20, on_write=handle_pwrap_cmd)
        """
        start = int(address)
        end = start + max(1, int(size))
        self._handlers.append((start, end, on_read, on_write))

    def _find_handler(self, address: int):
        """Return the matching ``(on_read, on_write)`` pair for ``address``.

        Usage:
            bank._find_handler(0x1000DC20)
        """
        for start, end, on_read, on_write in reversed(self._handlers):
            if start <= address < end:
                return on_read, on_write
        return None, None

    def read(self, address: int, size: int = 4, pc: int = 0) -> int:
        """Perform a modeled MMIO read and record telemetry.

        Usage:
            bank.read(0x10008048, 4, pc=0x201000)
        """
        addr = int(address)
        self.read_counts[addr] = self.read_counts.get(addr, 0) + 1
        on_read, _ = self._find_handler(addr)
        value = None
        if on_read is not None:
            value = on_read(self, addr, size, pc)
        if value is None and addr in self.monotonic_counters:
            cur, step = self.monotonic_counters[addr]
            nxt = (cur + step) & 0xFFFFFFFF
            self.monotonic_counters[addr] = (nxt, step)
            self.values[addr] = nxt
            value = nxt
        if value is None:
            if addr in self.values:
                value = self.values[addr]
            else:
                if self.region_for(addr) is None:
                    self.unknown_addresses.add(addr)
                value = 0
        mask = (1 << (min(size, 8) * 8)) - 1
        masked = int(value) & mask
        region = self.region_for(addr)
        self.events.append(
            {
                "pc": int(pc),
                "address": addr,
                "size": int(size),
                "access": "read",
                "value": masked,
                "region": region.name if region is not None else None,
            }
        )
        return masked

    def write(self, address: int, size: int, value: int, pc: int = 0) -> None:
        """Perform a modeled MMIO write and record telemetry.

        Usage:
            bank.write(0x1000DC20, 4, 0x80000001, pc=0x201000)
        """
        addr = int(address)
        mask = (1 << (min(size, 8) * 8)) - 1
        masked = int(value) & mask
        self.write_counts[addr] = self.write_counts.get(addr, 0) + 1
        self.values[addr] = masked
        _, on_write = self._find_handler(addr)
        if on_write is not None:
            on_write(self, addr, size, masked, pc)
        region = self.region_for(addr)
        if region is None:
            self.unknown_addresses.add(addr)
        self.events.append(
            {
                "pc": int(pc),
                "address": addr,
                "size": int(size),
                "access": "write",
                "value": masked,
                "region": region.name if region is not None else None,
            }
        )

    def _attach_region(self, emu, region: MmioRegion) -> None:
        """Map one MMIO region and install a targeted Unicorn memory hook.

        Usage:
            bank._attach_region(emu, region)
        """
        uc = emu.ensure_started()
        emu.map_region(region.start, region.size, name=region.name)
        for addr, val in self.values.items():
            if region.contains(addr):
                try:
                    emu.write_u32(addr, val)
                except Exception:
                    pass

        def _hook(uc_inner, access, address, size, value, _user_data):
            try:
                pc = int(emu.getReg("pc"))
            except Exception:
                pc = 0
            if access == UC_MEM_READ:
                result = self.read(address, size, pc)
                try:
                    uc_inner.mem_write(address, int(result).to_bytes(size, "little"))
                except Exception:
                    pass
            elif access == UC_MEM_WRITE:
                self.write(address, size, value, pc)

        handle = uc.hook_add(
            UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE,
            _hook,
            begin=region.start,
            end=region.end - 1,
        )
        self._hook_handles.append(handle)

    def attach(self, emu) -> None:
        """Attach this MMIO bank to an :class:`Emu` instance.

        Maps every registered region, seeds initial register values, and
        installs targeted per-region Unicorn read/write hooks.

        Usage:
            bank.attach(emu)
        """
        self.detach()
        self._emu = emu
        for region in self.regions:
            self._attach_region(emu, region)

    def detach(self) -> None:
        """Remove all installed Unicorn hooks for this MMIO bank.

        Usage:
            bank.detach()
        """
        if self._emu is not None and self._emu.engine is not None:
            for handle in self._hook_handles:
                try:
                    self._emu.engine.hook_del(handle)
                except Exception:
                    pass
        self._hook_handles.clear()
        self._emu = None

    def report(self, tail: int = 128) -> dict:
        """Return a JSON-serializable summary of MMIO regions and accesses.

        Usage:
            bank.report(tail=128)
        """
        events_list = list(self.events)
        if tail and tail > 0:
            events_list = events_list[-tail:]
        return {
            "regions": [
                {"name": r.name, "start": r.start, "size": r.size}
                for r in self.regions
            ],
            "read_count": sum(self.read_counts.values()),
            "write_count": sum(self.write_counts.values()),
            "top_reads": sorted(
                ((hex(addr), count) for addr, count in self.read_counts.items()),
                key=lambda item: (-item[1], item[0]),
            )[:32],
            "unknown_addresses": sorted(hex(a) for a in self.unknown_addresses),
            "events": events_list,
        }


__all__ = ["MmioBank", "MmioRegion"]
