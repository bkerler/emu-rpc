import sys
from typing import Any

from unicorn import *
from struct import pack
from Library.architecture import architecture, TraceOptions
from collections import OrderedDict

from Library.utils import Logger

PAGE_ALIGN = 0x1000  # 4k


class memrange:
    """Describe a monitored memory range and the action attached to it."""

    start = None
    end = None
    access = None
    value = None
    func = None

    def __init__(
        self, start, end: int = None, access: str = None, value: int = None, func=None
    ) -> None:
        """Create one memory range descriptor.

        Usage:
            memrange(start, end=None, access=None, value=None, func=None)
        """
        self.start = start
        self.end = end
        self.access = access
        self.value = value
        self.func = func


def alignAddr(addr):
    """Round an address down to the current page boundary.

    Usage:
        alignAddr(addr)
    """
    return addr // PAGE_ALIGN * PAGE_ALIGN


class Memory(Logger):
    """Manage Unicorn memory mappings, stack setup, and memory hooks."""

    def __init__(
        self,
        emu: architecture,
        stack: int = 0xF000000,
        stacksize: int = 0x10000,
        arch: str = "",
        logger=None,
    ):
        """Create the memory helper for one emulator instance.

        Usage:
            Memory(emu, stack=0xf000000, stacksize=0x10000, arch="", logger=None)
        """
        super().__init__(logger)
        self.arch = arch
        self.mappedarea = []
        self.emu = emu
        self.stack = stack
        self.oldaddr = 0
        self.memaddr = None
        self.stacksize = stacksize
        self.getOriginData = None
        self.lockcounter = 0
        self.lock_detected = False
        self.lock_detected_address = None
        self.lock_detected_pc = None
        self.mapped = {}

    def reset_lock_detector(self):
        """Reset repeated-address tracking before a new emulation run.

        Usage:
            reset_lock_detector()
        """
        self.oldaddr = 0
        self.lockcounter = 0
        self.lock_detected = False
        self.lock_detected_address = None
        self.lock_detected_pc = None

    def hook_monitor_mem(self, uc, access, address, size, value, user_data):
        """Trace reads and writes and handle configured memory watchpoints.

        Usage:
            hook_monitor_mem(uc, access, address, size, value, user_data)
        """
        if (
            access == UC_MEM_WRITE
            and self.emu.traceOptions & TraceOptions.TRACE_DATA_WRITE
        ):
            self.emu.addTrace(
                "### Memory WRITE at 0x%x, data size = %u, data value = 0x%x"
                % (address, size, value)
            )
        elif (
            access == UC_MEM_READ
            and self.emu.traceOptions & TraceOptions.TRACE_DATA_READ
        ):
            self.emu.addTrace(
                "### Memory READ at 0x%x, data size = %u" % (address, size)
            )
        if address == self.oldaddr:
            self.lockcounter += 1
        else:
            self.lockcounter = 0
        self.oldaddr = address
        if access == UC_MEM_WRITE:
            flag = "W"
        else:
            flag = "R"
        if self.lockcounter >= 100 and not self.lock_detected:
            pc = self.emu.reg_read(self.emu.REG_PC)
            self.print(f"Lock on {hex(address)}[{flag}] : {hex(value)}, PC: {hex(pc)}")
            sys.stdout.flush()
            self.lock_detected = True
            self.lock_detected_address = address
            self.lock_detected_pc = pc
            uc.emu_stop()
            return
        if self.memaddr:
            for memoryrange in self.memaddr:
                if memoryrange.end is None:
                    if memoryrange.access is not None:
                        if address == memoryrange.start:
                            if flag == memoryrange.access:
                                uc.mem_write(
                                    memoryrange.start, pack("<I", memoryrange.value)
                                )
                    elif address == memoryrange.start:
                        self.print(
                            f"{hex(address)}[{flag}] : {hex(value)}, PC: {hex(self.emu.reg_read(self.emu.REG_PC))}, LR: {hex(self.emu.reg_read(self.emu.REG_RA))}"
                        )
                else:
                    if memoryrange.start <= address <= memoryrange.end:
                        if (
                            memoryrange.access is not None
                            and flag != memoryrange.access
                        ):
                            continue
                        if memoryrange.func is not None:
                            pc = self.emu.reg_read(self.emu.REG_PC)
                            memoryrange.func(uc, access, address, size, value, pc)
                        else:
                            self.print(
                                f"{hex(address)}[{flag}] : {hex(value)}, PC: {hex(self.emu.reg_read(self.emu.REG_PC))}, LR: {hex(self.emu.reg_read(self.emu.REG_RA))}"
                            )

    def set_mem_hook(self, memoryrange: memrange):
        """Register one memory watch range.

        Usage:
            set_mem_hook(memoryrange)
        """
        if self.memaddr is None:
            self.memaddr = [memoryrange]
        else:
            self.memaddr.append(memoryrange)

    def merge_memory_areas(self, mappings):
        """Merge overlapping `(start, length)` mappings.

        Usage:
            merge_memory_areas(mappings)
        """
        mappings.sort()  # Sort mappings by starting address

        merged_mappings = []
        current_start = None
        current_end = None

        for start, length in mappings:
            start_addr = start
            end_addr = start + length

            if current_start is None:
                current_start = start_addr
                current_end = end_addr
            elif start_addr <= current_end:
                # Overlapping memory area, extend the current area
                current_end = max(current_end, end_addr)
            else:
                # Non-overlapping memory area, add the current area to the merged list
                merged_mappings.append((current_start, current_end - current_start))
                current_start = start_addr
                current_end = end_addr

        # Add the last merged memory area
        if current_start is not None:
            merged_mappings.append((current_start, current_end - current_start))

        return merged_mappings

    def mem_map(self, address, length):
        """Map a memory range and remember the allocation locally.

        Usage:
            mem_map(address, length)
        """
        self.emu.mem_map(address, length)
        self.mapped[address] = length
        """
        addr = alignAddr(address)
        size = PAGE_ALIGN
        while ((addr - address) + size) < length:
            size += PAGE_ALIGN
        address: int | Any = addr

        mappedaddr = None
        for maddr in self.mapped:
            start = maddr
            end = maddr + self.mapped[maddr]
            if end >= address >= start and address + length < end:
                self.print("Mapped")
                return
            elif start <= address <= end < address + length:
                nexta = list(self.mapped)
                if nexta.index(maddr) + 1 < len(nexta):
                    nextaddr = nexta[nexta.index(maddr) + 1]
                    if nextaddr < address:
                        continue
                self.print(f"Mapping extend {hex(maddr + self.mapped[maddr])} with length {hex((address + length) - end)}")
                self.mapped[maddr] += (address + length) - end
                self.emu.mem_map(maddr + self.mapped[maddr], (address + length) - end)
                return
        if mappedaddr is None:
            if address in self.mapped:
                self.mapped[address] += length - self.mapped[address]
                self.print(
                    f"Mapping extend {hex(address + self.mapped[address])} with length {hex(length - self.mapped[address])}")
                self.emu.mem_map(address + self.mapped[address], length - self.mapped[address])
            else:
                self.mapped[address] = length
                self.print(f"Mapping {hex(address)} with length {hex(length)}")
                self.emu.mem_map(address, length)

        self.mapped = OrderedDict(sorted(self.mapped.items()))
        """

    def initStackAndArgs(self, RA, args, DisablePatchRA):
        """Initialize the emulated stack pointer, return address, and call arguments.

        Usage:
            initStackAndArgs(RA, args, DisablePatchRA)
        """
        mapped = False
        addr = alignAddr(self.stack)
        sz = (self.stacksize + 1) * PAGE_ALIGN
        for x in self.mappedarea:
            start = x[0]
            max = x[0] + x[1]
            if start <= addr <= max:
                if addr + sz < max:
                    mapped = True
                    break
        if not mapped:
            try:
                if self.arch == "aarch64":
                    self.mem_map(
                        alignAddr(self.stack - (self.stacksize + 1) * PAGE_ALIGN),
                        (self.stacksize + 1) * PAGE_ALIGN,
                    )
                else:
                    self.mem_map(
                        alignAddr(self.stack), (self.stacksize + 1) * PAGE_ALIGN
                    )
            except Exception as err:
                self.print("initStackAndArgs MemMap: " + str(err))
                pass
        # sp = self.stack + self.ssize * PAGE_ALIGN
        sp = self.stack
        self.emu.reg_write(self.emu.REG_SP, sp)

        if not DisablePatchRA and RA is not None:
            if self.emu.REG_RA == 0:
                self.emu.mem_write(sp, pack(self.emu.pack_fmt, RA))
            else:
                self.emu.reg_write(self.emu.REG_RA, RA)

        # init the arguments
        i = 0
        while i < len(self.emu.REG_ARGS) and i < len(args):
            self.emu.reg_write(self.emu.REG_ARGS[i], args[i])
            i += 1

        while i < len(args):
            if self.arch == "aarch64":
                self.emu.mem_write(sp - self.emu.step, pack(self.emu.pack_fmt, args[i]))
                sp -= self.emu.step
            else:
                self.emu.mem_write(sp, pack(self.emu.pack_fmt, args[i]))
                sp += self.emu.step
            i += 1

    def hook_mem_invalid(self, uc, access, address, size, value, user_data):
        """Auto-map missing pages and optionally fill them with original bytes.

        Usage:
            hook_mem_invalid(uc, access, address, size, value, user_data)
        """
        # breakpoint()
        addr = alignAddr(address)
        pc = self.emu.getReg(self.emu.REG_PC)
        self.print(
            f"Invalid mem read found at {hex(address)} with size {hex(size)} at PC {hex(pc)}"
        )
        # if addr >= 0x200000:
        #    uc.Stop()
        try:
            uc.mem_map(addr, PAGE_ALIGN)
        except Exception as err:
            self.print(f"hook_mem_invalid, can't map {addr} : {str(err)}")
        if self.getOriginData:
            data = self.getOriginData(addr, PAGE_ALIGN)
            uc.mem_write(addr, data)
        return True
