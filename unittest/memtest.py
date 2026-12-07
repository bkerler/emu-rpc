"""Memory mapping and page-merging tests for Library.memory and Emu.map_region."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from Library.memory import Memory, PAGE_ALIGN, alignAddr, map_missing_pages

HAS_UNICORN = importlib.util.find_spec("unicorn") is not None


class TestMemoryMappingHelpers(unittest.TestCase):
    def test_align_addr_rounds_down_to_page_boundary(self):
        self.assertEqual(0x4000000, alignAddr(0x4000000))
        self.assertEqual(0x4000000, alignAddr(0x4000FFF))
        self.assertEqual(0x4001000, alignAddr(0x4001000))
        self.assertEqual(0x1000, PAGE_ALIGN)

    def test_merge_memory_areas_coalesces_adjacent_and_overlapping_ranges(self):
        mem = Memory(emu=None)
        merged = mem.merge_memory_areas(
            [
                (0x4000000, 0x1000),
                (0x32000000, 0x1000000),
                (0x20200000, 0x1000),
                (0x4001000, 0x4000000),
            ]
        )
        self.assertEqual(
            [
                (0x4000000, 0x4001000),
                (0x20200000, 0x1000),
                (0x32000000, 0x1000000),
            ],
            merged,
        )

    @unittest.skipUnless(HAS_UNICORN, "unicorn is not installed")
    def test_map_missing_pages_and_map_region_handle_overlaps_safely(self):
        from emu_rpc import Emu

        emu = Emu(arch="arm", mode="arm", stack=0x4000000)
        emu.setData(0x4000100, b"\xaa\xbb\xcc\xdd")
        emu.map_region(0x4000000, 0x2000, name="low")
        emu.map_region(0x4001000, 0x4000, name="overlap")
        emu.emu_setup(stopAddr=-1, args=[], DisablePatchRA=True)

        # Data overlay must survive overlapping zero-mapped regions.
        self.assertEqual(b"\xaa\xbb\xcc\xdd", bytes(emu.mem_read(0x4000100, 4)))

        # Direct map_missing_pages across partially mapped range only maps gaps.
        emu.map_region(0x5000000, 0x2000, name="partial")
        newly_mapped = map_missing_pages(emu.emu.engine, 0x5001000, 0x4000)
        self.assertEqual([(0x5002000, 0x3000)], newly_mapped)
        self.assertEqual(b"\x00\x00\x00\x00", bytes(emu.mem_read(0x5004000, 4)))


if __name__ == "__main__":
    unittest.main()
