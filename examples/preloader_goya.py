#!/usr/bin/env python3

from __future__ import annotations

import argparse
import json
import socket
import struct
import sys
from dataclasses import dataclass, field
from io import BytesIO
from pathlib import Path
from typing import Dict, Optional, TextIO

from Cryptodome.Cipher import AES
from Cryptodome.Hash import CMAC
from unicorn import UC_MEM_READ, UC_MEM_WRITE

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from Library.architecture import TraceOptions
from Library.memory import memrange
from emulator import Emu

PRELOADER_PATH = Path(__file__).resolve().with_name("preloader") / "preloader_goya.bin"
PRELOADER_BASE = 0x02001000
PRELOADER_SEGMENT_END = 0x02501000
PRELOADER_MAGIC = 0x014D4D4D

KEY_DERIVE = 0x0209A3DC
DERIVE_RPMB_KEY = 0x020876F8
AES128_CMAC_CCC = 0x02099D24
J_POLL_UNTIL_3A0 = 0x02099D10
PRINT_DBG = 0x020869E0
STACK_CHECK = 0x0208F464

RPMB_KEYS = 0x020E7AB8
RPMB_KEY_ENTRY_SIZE = 0x28
RPMB_KEY_STRUCT = struct.Struct("<I4xQ I4x Q I I")

STACK_BASE = 0x04000000
SCRATCH_BASE = 0x04100000
RET_ADDR = 0x0BADF00D0BADF00D

TIMER_ADDR = 0x1CC10008

CLK_BASE = 0x10000000
CLK_END = 0x10003000
SSR_WIN_BASE = 0x10400000
SSR_WIN_END = 0x10410000
KDF_BASE = 0x10403000
CCC_BASE = 0x10405000
LCS_BASE = 0x10400000

CLK_ALIAS_BASE = 0x14000000
CLK_ALIAS_END = 0x14003000
SSR_ALIAS_BASE = 0x14003000
SSR_ALIAS_END = 0x14010000

CLK_CLR_OFFSET = 0x108
CLK_SET_OFFSET = 0x104
CLK_UPDATE_OFFSET = 0x0C

KDF_OUT_OFFSET = 0x000
KDF_FIN_OFFSET = 0x040
KDF_CMD_OFFSET = 0x084
KDF_STS_OFFSET = 0x08C
KDF_LBL_OFFSET = 0x0A0

CCC_CTRL_OFFSET = 0x08
CCC_STATUS0_OFFSET = 0x14
CCC_STATUS1_OFFSET = 0x18
CCC_CMAC_OUT0_OFFSET = 0x1C
CCC_JOB_ID_OFFSET = 0x54
CCC_QUEUE_AVAILABLE_OFFSET = 0x100
CCC_QUEUE_OFFSET = 0x104
CCC_HW_ERROR2_OFFSET = 0x2D8
CCC_SSR_BOOT_OFFSET = 0x2F8

LCS_OFFSET = 0x18

DEFAULT_KDF_ROOT_KEY = bytes.fromhex("00000000000000000000000000000000")
DEFAULT_KEYSLOT2_KEY = bytes.fromhex("00000000000000000000000000000000")

KDF_CONTEXT_LENGTHS = {
    0: 0x20,
    1: 0x10,
    2: 0x18,
}


def bswap32(value: int) -> int:
    value &= 0xFFFFFFFF
    return (
        ((value & 0x000000FF) << 24)
        | ((value & 0x0000FF00) << 8)
        | ((value & 0x00FF0000) >> 8)
        | ((value & 0xFF000000) >> 24)
    )


DEBUG_SKIP_JUMPS = {
    0x209A4B0: 0x209A4B4,
    0x209A4CC: 0x209A4D0,
    0x209A548: 0x209A584,
    0x209A598: 0x209A59C,
    0x209A5AC: 0x209A5B0,
    0x209A610: 0x209A614,
    0x209A83C: 0x209A840,
    0x209A868: 0x209A86C,
}

RETURN_STOP_JUMPS = {
    0x209A5FC: RET_ADDR,
    0x2087790: RET_ADDR,
}


@dataclass
class KeySlot:
    keymode: int
    key_ptr: int
    keylen: int
    salt_ptr: int
    saltlen: int
    status: int


@dataclass
class RegisterTcpClient:
    host: str = "127.0.0.1"
    port: int = 31337
    timeout: float = 2.0
    sock: Optional[socket.socket] = field(default=None, init=False, repr=False)
    file: Optional[TextIO] = field(default=None, init=False, repr=False)

    @classmethod
    def from_endpoint(cls, endpoint: str, timeout: float = 2.0) -> "RegisterTcpClient":
        host, sep, port = endpoint.partition(":")
        if not sep:
            raise ValueError("--tcp must use HOST:PORT")
        return cls(host=host, port=int(port, 0), timeout=timeout)

    def connect(self) -> None:
        if self.sock is not None:
            return
        self.sock = socket.create_connection(
            (self.host, self.port), timeout=self.timeout
        )
        self.sock.settimeout(self.timeout)
        self.file = self.sock.makefile("r", encoding="utf-8", newline="\n")

    def close(self) -> None:
        if self.file is not None:
            self.file.close()
            self.file = None
        if self.sock is not None:
            self.sock.close()
            self.sock = None

    def request(self, payload: dict) -> dict:
        self.connect()
        assert self.sock is not None
        assert self.file is not None
        self.sock.sendall(json.dumps(payload).encode("utf-8") + b"\n")
        line = self.file.readline()
        if not line:
            raise RuntimeError("mtkclient TCP register server closed the connection")
        response = json.loads(line)
        if response.get("status") != "ok":
            raise RuntimeError(f"mtkclient TCP register server error: {response}")
        return response

    def read(self, address: int, length: int = 4) -> bytes:
        response = self.request(
            {"action": "read", "address": address, "length": length}
        )
        return bytes.fromhex(response["data"])

    def write(self, address: int, data: bytes) -> None:
        self.request({"action": "write", "address": address, "data": data.hex()})

    def read_u32(self, address: int) -> int:
        return int.from_bytes(self.read(address, 4), "little")

    def write_u32(self, address: int, value: int) -> None:
        self.write(address, (value & 0xFFFFFFFF).to_bytes(4, "little"))


def load_image() -> bytes:
    raw = PRELOADER_PATH.read_bytes()
    return build_mapped_image(raw)


def get_jump_offset(raw: bytes) -> int:
    if len(raw) >= 0x34 and struct.unpack_from("<I", raw, 0)[0] == PRELOADER_MAGIC:
        return struct.unpack_from("<I", raw, 0x30)[0]
    return 0


def get_mapped_base(raw: bytes) -> int:
    if len(raw) >= 0x34 and struct.unpack_from("<I", raw, 0)[0] == PRELOADER_MAGIC:
        return struct.unpack_from("<I", raw, 0x1C)[0] + get_jump_offset(raw)
    return PRELOADER_BASE


def build_mapped_image(raw: bytes) -> bytes:
    image = raw[get_jump_offset(raw) :]
    mapped_size = PRELOADER_SEGMENT_END - PRELOADER_BASE
    if len(image) > mapped_size:
        raise ValueError(
            f"file-backed image (0x{len(image):X}) exceeds mapped size 0x{mapped_size:X}"
        )
    return image.ljust(mapped_size, b"\x00")


def image_slice(image: bytes, address: int, size: int) -> bytes:
    offset = address - PRELOADER_BASE
    if offset < 0 or offset + size > len(image):
        raise ValueError(f"address range out of image: 0x{address:X}+0x{size:X}")
    return image[offset : offset + size]


def parse_key_slot(image: bytes, slot: int) -> KeySlot:
    raw = image_slice(
        image, RPMB_KEYS + slot * RPMB_KEY_ENTRY_SIZE, RPMB_KEY_ENTRY_SIZE
    )
    return KeySlot(*RPMB_KEY_STRUCT.unpack(raw))


def aes_cmac(key: bytes, data: bytes) -> bytes:
    ctx = CMAC.new(key, ciphermod=AES)
    ctx.update(data)
    return ctx.digest()


def surrogate_kdf_blocks(
    root_key: bytes, key_material: bytes, derive_len: int, label: bytes = b""
) -> bytes:
    blocks = (derive_len + 0xF) // 0x10
    derived = bytearray()
    for counter in range(1, blocks + 1):
        message = counter.to_bytes(4, "big") + label + key_material
        derived.extend(aes_cmac(root_key, message))
    return bytes(derived[:derive_len])


def mode1_reference(root_key: bytes, key: bytes, salt: bytes, derive_len: int) -> bytes:
    kdf_input = key + b"\x00" + salt + bytes([(derive_len * 8) & 0xFF])
    return surrogate_kdf_blocks(root_key, kdf_input, derive_len)


def mode2_reference(
    keyslot2_key: bytes, key: bytes, salt: bytes, derive_len: int
) -> bytes:
    blocks = (derive_len + 0xF) // 0x10
    derived = bytearray()
    for counter in range(1, blocks + 1):
        message = (
            bytes([counter & 0xFF])
            + key
            + b"\x00"
            + salt
            + bytes([(derive_len * 8) & 0xFF])
        )
        derived.extend(aes_cmac(keyslot2_key, message))
    return bytes(derived[:derive_len])


@dataclass
class RegisterModel:
    image: bytes
    verbose: bool = False
    lcs: int = 1
    loop_limit: int = 64
    kdf_root_key: bytes = DEFAULT_KDF_ROOT_KEY
    keyslot2_key: bytes = DEFAULT_KEYSLOT2_KEY
    keyslot2_ready: bool = True
    live_client: Optional[RegisterTcpClient] = None
    mmio_log: Optional[TextIO] = None
    regs: Dict[int, int] = field(default_factory=dict)
    ccc_queue_words: list[int] = field(default_factory=list)
    ccc_setup_key: Optional[bytes] = None
    ccc_setup_uses_keyslot: bool = False
    ccc_phase: str = "setup"
    last_access: Optional[tuple[int, int, int]] = None
    last_access_count: int = 0
    timer_value: int = 0
    loop_error: Optional[str] = None
    last_kdf_output: bytes = b""
    last_ccc_output: bytes = b""

    def log(self, message: str) -> None:
        if self.verbose:
            print(message)
        if self.mmio_log is not None:
            self.mmio_log.write(message + "\n")
            self.mmio_log.flush()

    def close(self) -> None:
        if self.live_client is not None:
            self.live_client.close()
        if self.mmio_log is not None:
            self.mmio_log.close()
            self.mmio_log = None

    def canonicalize(self, address: int) -> int:
        if CLK_BASE <= address < CLK_END:
            return address
        if SSR_WIN_BASE <= address < SSR_WIN_END:
            return address
        if address == TIMER_ADDR:
            return address
        if CLK_ALIAS_BASE <= address < CLK_ALIAS_END:
            return CLK_BASE + (address - CLK_ALIAS_BASE)
        if SSR_ALIAS_BASE <= address < SSR_ALIAS_END:
            return KDF_BASE + (address - SSR_ALIAS_BASE)
        return address

    def detect_dead_loop(self, access: int, address: int, pc: int) -> None:
        key = (access, address, pc)
        if key == self.last_access:
            self.last_access_count += 1
        else:
            self.last_access = key
            self.last_access_count = 1
        if self.last_access_count > self.loop_limit and self.loop_error is None:
            access_name = "W" if access == UC_MEM_WRITE else "R"
            self.loop_error = (
                f"dead loop on {access_name} @ 0x{address:X} from PC 0x{pc:X}"
            )

    def trace_access(
        self,
        access_name: str,
        pc: int,
        address: int,
        size: int,
        value: int,
        source: str,
    ) -> None:
        self.log(
            f"MMIO {access_name} pc=0x{pc:X} addr=0x{address:X} size={size} "
            f"value=0x{value:X} source={source}"
        )

    def live_read_u32(self, address: int) -> int:
        if self.live_client is None:
            raise RuntimeError("live register backend not configured")
        return self.live_client.read_u32(address)

    def live_write_u32(self, address: int, value: int) -> None:
        if self.live_client is None:
            return
        self.live_client.write_u32(address, value)

    def default_reg_value(self, address: int) -> Optional[int]:
        if address == KDF_BASE + KDF_STS_OFFSET:
            return 0
        if address == KDF_BASE + KDF_CMD_OFFSET:
            return 0
        if address == CCC_BASE + CCC_QUEUE_AVAILABLE_OFFSET:
            return 0x20
        if address == CCC_BASE + CCC_STATUS0_OFFSET:
            return 0
        if address == CCC_BASE + CCC_STATUS1_OFFSET:
            return 0
        if address == CCC_BASE + CCC_JOB_ID_OFFSET:
            return 0x80000001
        if address == CCC_BASE + CCC_HW_ERROR2_OFFSET:
            return 0
        if address == CCC_BASE + CCC_SSR_BOOT_OFFSET:
            return 0x80000000
        if address == CCC_BASE + 0xE8:
            return 0
        return None

    def read_u32_with_source(self, address: int) -> tuple[int, str]:
        if address == TIMER_ADDR:
            self.timer_value = (self.timer_value + 0x100) & 0xFFFFFFFF
            return self.timer_value, "synthetic"
        if address == LCS_BASE + LCS_OFFSET:
            return (self.lcs & 0xF) << 13, "synthetic"
        if address in self.regs:
            return self.regs[address], "shadow"
        default = self.default_reg_value(address)
        if default is not None:
            return default, "shadow-default"
        if self.live_client is not None:
            return self.live_read_u32(address), "live"
        return 0, "shadow-default"

    def read_u32(self, address: int) -> int:
        value, _source = self.read_u32_with_source(address)
        return value

    def write_u32(self, address: int, value: int, uc) -> str:
        value &= 0xFFFFFFFF
        source = "shadow"
        if self.live_client is not None:
            self.live_write_u32(address, value)
            source = "shadow+live"
        self.regs[address] = value

        if address == KDF_BASE + KDF_CMD_OFFSET and (value & 1):
            self.execute_kdf_command(value)
            return source

        if address == CCC_BASE + CCC_QUEUE_OFFSET:
            self.ccc_queue_words.append(value)
            return source

        if address == CCC_BASE + CCC_QUEUE_AVAILABLE_OFFSET:
            self.execute_ccc_phase(uc)
            self.regs[address] = 0x20
            return source

        if address == CCC_BASE + CCC_CTRL_OFFSET:
            if value & 4:
                self.regs[CCC_BASE + CCC_STATUS0_OFFSET] = 0
                self.regs[CCC_BASE + CCC_STATUS1_OFFSET] = 0
            return source

        if address == CCC_BASE + 0x4:
            self.regs[CCC_BASE + 0xE8] = 1 if self.keyslot2_ready else 0
        return source

    def read_bytes(self, address: int, size: int) -> bytes:
        chunks = bytearray()
        for offset in range(0, size, 4):
            chunks.extend(self.read_u32(address + offset).to_bytes(4, "little"))
        return bytes(chunks[:size])

    def read_bytes_with_source(self, address: int, size: int) -> tuple[bytes, str]:
        chunks = bytearray()
        sources: list[str] = []
        for offset in range(0, size, 4):
            value, source = self.read_u32_with_source(address + offset)
            chunks.extend(value.to_bytes(4, "little"))
            sources.append(source)
        if not sources:
            return b"", "shadow-default"
        source = (
            sources[0] if all(entry == sources[0] for entry in sources) else "mixed"
        )
        return bytes(chunks[:size]), source

    def write_bytes(self, address: int, size: int, value: int, uc) -> None:
        data = value.to_bytes(size, "little")
        for offset in range(0, size, 4):
            chunk = data[offset : offset + 4]
            current = self.read_u32(address + offset)
            merged = bytearray(current.to_bytes(4, "little"))
            merged[: len(chunk)] = chunk
            self.write_u32(address + offset, int.from_bytes(merged, "little"), uc)

    def write_bytes_with_source(self, address: int, size: int, value: int, uc) -> str:
        data = value.to_bytes(size, "little")
        sources: list[str] = []
        for offset in range(0, size, 4):
            chunk = data[offset : offset + 4]
            current = self.read_u32(address + offset)
            merged = bytearray(current.to_bytes(4, "little"))
            merged[: len(chunk)] = chunk
            sources.append(
                self.write_u32(address + offset, int.from_bytes(merged, "little"), uc)
            )
        if not sources:
            return "shadow"
        return sources[0] if all(entry == sources[0] for entry in sources) else "mixed"

    def mmio_read32(self, pc: int, address: int) -> int:
        value, source = self.read_u32_with_source(address)
        self.trace_access("R", pc, address, 4, value, source)
        return value

    def mmio_write32(self, pc: int, address: int, value: int, uc) -> None:
        source = self.write_u32(address, value, uc)
        self.trace_access("W", pc, address, 4, value & 0xFFFFFFFF, source)

    def extract_kdf_key_material(self) -> bytes:
        window = bytearray(0x44)
        for index in range(17):
            raw_word = self.read_u32(KDF_BASE + KDF_FIN_OFFSET + index * 4)
            start = 0x40 - index * 4
            window[start : start + 4] = bswap32(raw_word).to_bytes(4, "little")
        key_material_len = struct.unpack_from("<I", window, 0)[0] & 0x7F
        return bytes(window[0x44 - key_material_len : 0x44])

    def extract_kdf_label(self, derive_mode: int) -> bytes:
        label_buf = bytearray(0x20)
        for index in range(8):
            raw_word = self.read_u32(KDF_BASE + KDF_LBL_OFFSET + index * 4)
            start = 0x1C - index * 4
            label_buf[start : start + 4] = bswap32(raw_word).to_bytes(4, "little")
        context_len = KDF_CONTEXT_LENGTHS.get(derive_mode, 0x20)
        return bytes(label_buf[0x20 - context_len : 0x20]).rstrip(b"\x00")

    def store_kdf_output(self, derived: bytes) -> None:
        for group in range(4):
            block = derived[group * 0x10 : (group + 1) * 0x10].ljust(0x10, b"\x00")
            self.regs[KDF_BASE + KDF_OUT_OFFSET + group * 0x10 + 0x00] = bswap32(
                int.from_bytes(block[12:16], "little")
            )
            self.regs[KDF_BASE + KDF_OUT_OFFSET + group * 0x10 + 0x04] = bswap32(
                int.from_bytes(block[8:12], "little")
            )
            self.regs[KDF_BASE + KDF_OUT_OFFSET + group * 0x10 + 0x08] = bswap32(
                int.from_bytes(block[4:8], "little")
            )
            self.regs[KDF_BASE + KDF_OUT_OFFSET + group * 0x10 + 0x0C] = bswap32(
                int.from_bytes(block[0:4], "little")
            )

    def execute_kdf_command(self, control: int) -> None:
        derive_mode = (control >> 6) & 0x3
        key_type = (control >> 8) & 0xF
        block_count = (control >> 16) & 0xFF
        derive_len = block_count * 0x10
        key_material = self.extract_kdf_key_material()
        label = self.extract_kdf_label(derive_mode) if key_type == 0 else b""
        derived = surrogate_kdf_blocks(
            self.kdf_root_key, key_material, derive_len, label
        )
        self.last_kdf_output = derived
        self.store_kdf_output(derived)
        self.regs[KDF_BASE + KDF_STS_OFFSET] = 0
        self.regs[KDF_BASE + KDF_CMD_OFFSET] = 0
        self.log(
            f"KDF cmd=0x{control:X} material={key_material.hex()} out={derived.hex()}"
        )

    def ccc_extract_sw_key(self, words: list[int]) -> Optional[bytes]:
        if not words:
            return None
        if (words[0] & 0x80) == 0:
            return None
        key_words = words[-4:]
        key = bytearray()
        for word in key_words:
            key.extend(bswap32(word).to_bytes(4, "little"))
        return bytes(key)

    def ccc_store_output(self, digest: bytes) -> None:
        for index in range(4):
            chunk = digest[index * 4 : (index + 1) * 4]
            self.regs[CCC_BASE + CCC_CMAC_OUT0_OFFSET + index * 4] = bswap32(
                int.from_bytes(chunk, "little")
            )

    def ccc_complete_job(self, seq: int) -> None:
        self.regs[CCC_BASE + CCC_JOB_ID_OFFSET] = 0x80000000 | (seq & 0xFFFF)
        self.regs[CCC_BASE + CCC_STATUS0_OFFSET] = 0
        self.regs[CCC_BASE + CCC_STATUS1_OFFSET] = 0
        self.regs[CCC_BASE + CCC_HW_ERROR2_OFFSET] = 0
        self.regs[CCC_BASE + CCC_SSR_BOOT_OFFSET] = 0x80000000

    def execute_ccc_phase(self, uc) -> None:
        if not self.ccc_queue_words:
            return
        words = self.ccc_queue_words
        seq = words[1] & 0xFFFF if len(words) > 1 else 1

        if self.ccc_phase == "setup":
            self.ccc_setup_key = self.ccc_extract_sw_key(words)
            self.ccc_setup_uses_keyslot = self.ccc_setup_key is None
            self.ccc_complete_job(seq)
            self.ccc_phase = "data"
            setup_desc = (
                "keyslot2"
                if self.ccc_setup_uses_keyslot
                else (self.ccc_setup_key or b"").hex()
            )
            self.log(f"CCC setup seq={seq} key={setup_desc}")
        else:
            key = self.ccc_extract_sw_key(words)
            if key is None:
                key = self.ccc_setup_key
            if key is None and self.ccc_setup_uses_keyslot:
                key = self.keyslot2_key
            if key is None:
                key = bytes(16)
            data_addr = words[4] if len(words) > 4 else 0
            data_len = words[5] if len(words) > 5 else 0
            digest = aes_cmac(key, bytes(uc.mem_read(data_addr, data_len)))
            self.last_ccc_output = digest
            self.ccc_store_output(digest)
            self.ccc_complete_job(seq)
            self.ccc_phase = "setup"
            self.ccc_setup_key = None
            self.ccc_setup_uses_keyslot = False
            self.log(f"CCC data seq={seq} len=0x{data_len:X} out={digest.hex()}")

        self.ccc_queue_words = []

    def ssr_kdf_enclk(self, pc: int, value: int, uc) -> int:
        if value > 5:
            return 0x7246
        self.mmio_write32(pc, CLK_BASE + CLK_CLR_OFFSET, 0x7F << 16, uc)
        if value:
            self.mmio_write32(pc, CLK_BASE + CLK_SET_OFFSET, value << 16, uc)
        self.mmio_write32(pc, CLK_BASE + CLK_UPDATE_OFFSET, 1, uc)
        return 0

    def emulate_poll_until_3a0(self, pc: int, uc) -> int:
        self.mmio_write32(pc, CCC_BASE + 0x4, 0x101, uc)
        value = self.mmio_read32(pc, CCC_BASE + 0xE8)
        return 0 if self.keyslot2_ready and value == 1 else 0x7261

    def ccc_next_seq(self) -> int:
        current = self.regs.get(CCC_BASE + CCC_JOB_ID_OFFSET, 0x80000001) & 0xFFFF
        next_seq = (current + 1) & 0xFFFF
        return next_seq or 1

    def ccc_queue_submit(self, pc: int, words: list[int], uc) -> int:
        avail = self.mmio_read32(pc, CCC_BASE + CCC_QUEUE_AVAILABLE_OFFSET) & 0xFF
        if avail < len(words):
            return 0x7275
        for word in words:
            self.mmio_write32(pc, CCC_BASE + CCC_QUEUE_OFFSET, word, uc)
        self.mmio_write32(
            pc, CCC_BASE + CCC_QUEUE_AVAILABLE_OFFSET, (avail - len(words)) & 0xFF, uc
        )
        return 0

    def ccc_wait_job(self, pc: int, seq: int, uc) -> int:
        job_status = self.mmio_read32(pc, CCC_BASE + CCC_JOB_ID_OFFSET)
        status0 = self.mmio_read32(pc, CCC_BASE + CCC_STATUS0_OFFSET)
        status1 = self.mmio_read32(pc, CCC_BASE + CCC_STATUS1_OFFSET)
        self.mmio_write32(
            pc,
            CCC_BASE + CCC_CTRL_OFFSET,
            self.read_u32(CCC_BASE + CCC_CTRL_OFFSET) | 0x80000,
            uc,
        )
        self.mmio_write32(
            pc,
            CCC_BASE + CCC_CTRL_OFFSET,
            self.read_u32(CCC_BASE + CCC_CTRL_OFFSET) & ~0x80000,
            uc,
        )
        self.mmio_read32(pc, CCC_BASE + CCC_STATUS0_OFFSET)
        self.mmio_read32(pc, CCC_BASE + CCC_STATUS1_OFFSET)
        if status0 or status1:
            return 0x724E
        if job_status & 0x40000000:
            return 0x72E7
        if (job_status & 0xFFFF) != seq:
            return 0x7275
        return 0 if (job_status & 0x80000000) else 0x724E

    def ccc_read_output(self, pc: int) -> bytes:
        digest = bytearray()
        for index in range(4):
            value = self.mmio_read32(pc, CCC_BASE + CCC_CMAC_OUT0_OFFSET + index * 4)
            digest.extend(bswap32(value).to_bytes(4, "little"))
        return bytes(digest)

    def emulate_aes128_cmac_ccc(
        self, pc: int, data_addr: int, data_len: int, key_addr: int, out_addr: int, uc
    ) -> int:
        if data_addr == 0:
            return 2
        if out_addr == 0:
            return 3
        if data_len == 0:
            return 1

        clk_ret = self.ssr_kdf_enclk(pc, 3, uc)
        if clk_ret != 0:
            return clk_ret

        key = None if key_addr == 0 else bytes(uc.mem_read(key_addr, 0x10))
        seq = self.ccc_next_seq()
        setup_words = [
            0x100A8040 | (0x80 if key is not None else 0),
            0x01000000 | seq,
            0,
            0,
            0,
            0x10,
            0,
            0x0F,
            0,
            0,
            0,
            0,
        ]
        if key is not None:
            for word in struct.unpack("<4I", key):
                setup_words.append(bswap32(word))
        ret = self.ccc_queue_submit(pc, setup_words, uc)
        if ret == 0:
            ret = self.ccc_wait_job(pc, seq, uc)

        if ret == 0:
            seq = self.ccc_next_seq()
            data_words = [
                0x100B0040 | (0x80 if key is not None else 0),
                0x03000000 | seq,
                0,
                0,
                data_addr & 0xFFFFFFFF,
                data_len & 0xFFFFFFFF,
                out_addr & 0xFFFFFFFF,
                (out_addr + 0x10 - 1) & 0xFFFFFFFF,
                0,
                0,
                0,
                0,
            ]
            if key is not None:
                for word in struct.unpack("<4I", key):
                    data_words.append(bswap32(word))
            ret = self.ccc_queue_submit(pc, data_words, uc)
            if ret == 0:
                ret = self.ccc_wait_job(pc, seq, uc)

        if ret == 0:
            digest = self.ccc_read_output(pc)
            uc.mem_write(out_addr, digest)
        self.ssr_kdf_enclk(pc, 0, uc)
        return ret

    def handle(
        self, uc, access: int, address: int, size: int, value: int, pc: int
    ) -> None:
        canonical = self.canonicalize(address)
        self.detect_dead_loop(access, canonical, pc)
        if self.loop_error is not None:
            uc.emu_stop()
            if access == UC_MEM_READ:
                uc.mem_write(address, b"\x00" * size)
            return

        if access == UC_MEM_WRITE:
            source = self.write_bytes_with_source(canonical, size, value, uc)
            self.trace_access("W", pc, canonical, size, value, source)
        else:
            data, source = self.read_bytes_with_source(canonical, size)
            uc.mem_write(address, data)
            self.trace_access(
                "R", pc, canonical, size, int.from_bytes(data, "little"), source
            )


def hook_print_dbg(uc, out, args):
    return 0


def hook_stack_check(uc, out, args):
    uc.stop()
    return 0


def hook_arg(args, index: int) -> int:
    try:
        return args[index]
    except Exception:
        pass
    for prefix in ("x", "r"):
        name = f"{prefix}{index}"
        try:
            value = getattr(args, name)
        except Exception:
            continue
        else:
            if value is not None:
                return value
    raise TypeError(f"unsupported hook argument container: {type(args)!r}")


def hook_poll_until_3a0(uc, out, args, model: RegisterModel):
    return model.emulate_poll_until_3a0(J_POLL_UNTIL_3A0, uc)


def hook_aes128_cmac_ccc(uc, out, args, model: RegisterModel):
    return model.emulate_aes128_cmac_ccc(
        AES128_CMAC_CCC,
        hook_arg(args, 0),
        hook_arg(args, 1),
        hook_arg(args, 2),
        hook_arg(args, 3),
        uc,
    )


def build_emu(
    image_path: Path, image_offset: int, model: RegisterModel, trace: bool = False
) -> Emu:
    raw = image_path.read_bytes()
    image = build_mapped_image(raw)
    emu = Emu(
        arch="aarch64",
        options={"pointer_auth": True},
        stack=STACK_BASE,
        stacklen=0x40000,
        coloring=False,
    )
    emu.set_base(PRELOADER_BASE)
    emu.rf = BytesIO(bytearray(image))
    emu.get_bytes = lambda address, length, _image=image: _image[
        address - PRELOADER_BASE : address - PRELOADER_BASE + length
    ]
    emu.setData(PRELOADER_BASE, image)
    emu.setData(SCRATCH_BASE, b"\x00" * 0x20000)
    if trace:
        emu.setTrace(
            TraceOptions.TRACE_CODE
            | TraceOptions.TRACE_DATA_READ
            | TraceOptions.TRACE_DATA_WRITE
        )

    emu.hook(PRINT_DBG, hook_print_dbg, 8, False)
    emu.hook(STACK_CHECK, hook_stack_check, 0, False)
    emu.hook(
        J_POLL_UNTIL_3A0,
        lambda uc, out, args, _model=model: hook_poll_until_3a0(uc, out, args, _model),
        0,
        False,
    )
    emu.hook(
        AES128_CMAC_CCC,
        lambda uc, out, args, _model=model: hook_aes128_cmac_ccc(uc, out, args, _model),
        4,
        False,
    )
    for source, target in DEBUG_SKIP_JUMPS.items():
        emu.break_n_jump(source, target)
    for source, target in RETURN_STOP_JUMPS.items():
        emu.break_n_jump(source, target)

    emu.set_mem_hook(memrange(start=CLK_BASE, end=CLK_END, func=model.handle))
    emu.set_mem_hook(memrange(start=SSR_WIN_BASE, end=SSR_WIN_END, func=model.handle))
    emu.set_mem_hook(
        memrange(start=CLK_ALIAS_BASE, end=CLK_ALIAS_END, func=model.handle)
    )
    emu.set_mem_hook(
        memrange(start=SSR_ALIAS_BASE, end=SSR_ALIAS_END, func=model.handle)
    )
    emu.set_mem_hook(
        memrange(start=TIMER_ADDR, end=TIMER_ADDR + 0x1000, func=model.handle)
    )
    emu.silentStart()
    return emu


def run_key_derive(
    emu: Emu, model: RegisterModel, slot: int, derive_len: int
) -> tuple[int, bytes]:
    out_addr = SCRATCH_BASE + 0x1000
    emu.mem_write(out_addr, b"\x00" * derive_len)
    status = emu.eFunc(KEY_DERIVE, RET_ADDR, [slot, out_addr, derive_len])
    if model.loop_error:
        raise RuntimeError(model.loop_error)
    return status, bytes(emu.mem_read(out_addr, derive_len))


def run_derive_rpmb_key(
    emu: Emu, model: RegisterModel, derive_len: int
) -> tuple[int, bytes]:
    out_addr = SCRATCH_BASE + 0x2000
    emu.mem_write(out_addr, b"\x00" * derive_len)
    status = emu.eFunc(DERIVE_RPMB_KEY, RET_ADDR, [0, out_addr, derive_len])
    if model.loop_error:
        raise RuntimeError(model.loop_error)
    return status, bytes(emu.mem_read(out_addr, derive_len))


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Emulate key_derive() from preloader_goya.bin"
    )
    parser.add_argument(
        "--slot", type=int, default=0, help="slot index for direct key_derive() test"
    )
    parser.add_argument(
        "--derive-len",
        type=lambda x: int(x, 0),
        default=0x20,
        help="derived length for direct key_derive()",
    )
    parser.add_argument(
        "--kdf-root-key",
        default=DEFAULT_KDF_ROOT_KEY.hex(),
        help="16-byte synthetic KDF root key as hex",
    )
    parser.add_argument(
        "--keyslot2-key",
        default=DEFAULT_KEYSLOT2_KEY.hex(),
        help="16-byte synthetic AES-CMAC keyslot-2 key as hex",
    )
    parser.add_argument(
        "--tcp",
        help="mirror MMIO reads/writes to an mtkclient TCP register server at HOST:PORT",
    )
    parser.add_argument(
        "--tcp-timeout",
        type=float,
        default=2.0,
        help="timeout in seconds for --tcp register requests",
    )
    parser.add_argument(
        "--mmio-log", help="append all MMIO reads and writes to this log file"
    )
    parser.add_argument(
        "--trace", action="store_true", help="enable Unicorn code/data tracing"
    )
    parser.add_argument(
        "--verbose-mmio", action="store_true", help="print MMIO accesses"
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    raw_image = PRELOADER_PATH.read_bytes()
    image_offset = get_jump_offset(raw_image)
    mapped_base = get_mapped_base(raw_image)
    if mapped_base != PRELOADER_BASE:
        raise RuntimeError(
            f"unexpected mapped base 0x{mapped_base:X}, expected 0x{PRELOADER_BASE:X}"
        )
    image = build_mapped_image(raw_image)
    slot = parse_key_slot(image, args.slot)
    kdf_root_key = bytes.fromhex(args.kdf_root_key)
    keyslot2_key = bytes.fromhex(args.keyslot2_key)
    if len(kdf_root_key) != 16:
        raise ValueError("--kdf-root-key must be exactly 16 bytes")
    if len(keyslot2_key) != 16:
        raise ValueError("--keyslot2-key must be exactly 16 bytes")

    live_client = (
        RegisterTcpClient.from_endpoint(args.tcp, timeout=args.tcp_timeout)
        if args.tcp
        else None
    )
    mmio_log = open(args.mmio_log, "w", encoding="utf-8") if args.mmio_log else None

    print(
        f"slot {args.slot}: keymode={slot.keymode} keylen={slot.keylen} saltlen={slot.saltlen} status=0x{slot.status:X}"
    )
    print(f"container jump_offset=0x{image_offset:X}")
    print(
        "LCS register is forced to 1 so slot-0 style masks with bit 0x2 are accepted."
    )
    print(
        "KDF output uses a synthetic 16-byte root key because the fused hardware secret is not present in the binary."
    )
    print(
        "AES-CMAC keyslot-2 uses a synthetic 16-byte key in Python because the real fused key is not present in the binary."
    )
    if live_client is not None:
        print(
            f"Live MMIO mirroring enabled via {args.tcp}. Synthetic shadow registers still drive KDF/CCC completion."
        )
    if mmio_log is not None:
        print(f"MMIO log file: {args.mmio_log}")

    try:
        model = RegisterModel(
            image=image,
            verbose=args.verbose_mmio,
            kdf_root_key=kdf_root_key,
            keyslot2_key=keyslot2_key,
            live_client=live_client,
            mmio_log=mmio_log,
        )
        emu = build_emu(PRELOADER_PATH, image_offset, model, trace=args.trace)

        direct_status, direct_output = run_key_derive(
            emu, model, args.slot, args.derive_len
        )
        print(f"key_derive returned 0x{direct_status:X}")
        print(f"key_derive output: {direct_output.hex()}")

        key = image_slice(image, slot.key_ptr, slot.keylen) if slot.key_ptr else b""
        salt = image_slice(image, slot.salt_ptr, slot.saltlen) if slot.salt_ptr else b""
        if slot.keymode == 1:
            expected = mode1_reference(kdf_root_key, key, salt, args.derive_len)
            if direct_status != 0:
                raise RuntimeError(f"key_derive failed with 0x{direct_status:X}")
            if direct_output != expected:
                raise RuntimeError(
                    "key_derive output did not match the surrogate KDF reference"
                )
            print(f"mode-1 surrogate reference: {expected.hex()}")
        elif slot.keymode == 2:
            expected = mode2_reference(keyslot2_key, key, salt, args.derive_len)
            if direct_status != 0:
                raise RuntimeError(f"key_derive failed with 0x{direct_status:X}")
            if direct_output != expected:
                raise RuntimeError(
                    "key_derive output did not match the surrogate AES-CMAC keyslot-2 reference"
                )
            print(f"mode-2 surrogate reference: {expected.hex()}")

        model2 = RegisterModel(
            image=image,
            verbose=args.verbose_mmio,
            kdf_root_key=kdf_root_key,
            keyslot2_key=keyslot2_key,
            live_client=live_client,
            mmio_log=mmio_log,
        )
        emu2 = build_emu(PRELOADER_PATH, image_offset, model2, trace=False)
        rpmb_status, rpmb_output = run_derive_rpmb_key(emu2, model2, 0x20)
        print(f"derive_rpmb_key returned 0x{rpmb_status:X}")
        print(f"derive_rpmb_key output: {rpmb_output.hex()}")

        if rpmb_status != 0:
            raise RuntimeError(f"derive_rpmb_key failed with 0x{rpmb_status:X}")
        if (
            args.slot == 0
            and args.derive_len == 0x20
            and slot.keymode == 1
            and rpmb_output != direct_output
        ):
            raise RuntimeError(
                "derive_rpmb_key did not match direct key_derive output for slot 0"
            )

        print("emulation completed successfully")
        return 0
    finally:
        if live_client is not None:
            live_client.close()
        if mmio_log is not None:
            mmio_log.close()


if __name__ == "__main__":
    raise SystemExit(main())
