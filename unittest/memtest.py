from collections import OrderedDict

PAGE_ALIGN = 4096


def alignAddr(addr):
    return addr // PAGE_ALIGN * PAGE_ALIGN


class memory:
    mapped = OrderedDict()

    def memmap(self, address, length):
        addr = alignAddr(address)
        size = PAGE_ALIGN
        while ((addr - address) + size) < length:
            size += PAGE_ALIGN
        address = addr

        mappedaddr = None
        for maddr in self.mapped:
            start = maddr
            end = maddr + self.mapped[maddr]
            if end >= address >= start and address + length < end:
                print("Mapped")
                return
            elif end >= address >= start and address + length > end:
                next = list(self.mapped)
                if next.index(maddr) + 1 < len(next):
                    nextaddr = next[next.index(maddr) + 1]
                    if nextaddr < address:
                        continue
                print("Mapped with overlap")
                self.mapped[maddr] += (address + length) - end
                return
        if mappedaddr is None:
            if address in self.mapped:
                self.mapped[address] += length - self.mapped[address]
            else:
                self.mapped[address] = length

        self.mapped = OrderedDict(sorted(self.mapped.items()))


mem = memory()
mem.memmap(0x4000000, 0x1000)
mem.memmap(0x32000000, 0x1000000)
mem.memmap(0x20200000, 0x1000)
mem.memmap(0x4001000, 0x4000000)
