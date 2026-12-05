import sys
import importlib.util
import time
from pathlib import Path
from dataclasses import dataclass
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from unicorn import UC_MEM_READ, UC_MEM_WRITE
from unicorn.arm64_const import (
    UC_ARM64_REG_LR,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
)

from Library.architecture import TraceOptions

from emulator import Emu
from Library.memory import memrange

# Standalone MT6878 ATF emulation example using the raw `atf.bin`.
#
# The function addresses come from the IDA analysis, but the script itself uses
# plain `Emu` and loads `/home/bjk/Projects/mt6878/atf.bin` directly. The ATF
# code touches the same 0x10000000 / 0x104xxxxx MMIO view that is used by the
# MTK client hardware helpers, so the monitor and optional live TCP backend use
# those native addresses directly.

ATF_BIN = "/home/bjk/Projects/mt6878/atf.bin"
ATF_BASE = 0x48800000
LK_CRYPTO_HW_ENGINE_INIT = 0x4880B128
LK_CRYPTO_HW_INIT_PAGE = 0x48401000
LK_CRYPTO_HW_INIT_SIZE = 0x1000
DERIVE_BUILTIN_KEY = 0x4882C68C
DERIVE_BUILTIN_KEY_RET = 0x4882C868
SECIO_SHARED_PAGE_PTR = 0x488F61A0
DERIVE_FUNC = 0x488F61A8
SECIO_DISABLED_FLAG = 0x488F7FE3
SECIO_INIT_FLAG = 0x488F7FE4
KEY_DERIVE_FUNC_TABLE = 0x488462C0
KEY_DERIVE_FUNC_ENTRY_SIZE = 0x18
KEY_DERIVATION_ENGINE_ID = 2
BUILTIN_KEY_PROVIDER_GET_LCS_INDEX = 0x4883884C
BUILTIN_KEY_PROVIDER_KEY_DERIVE = 0x48838990
CRYPTO_DERIVE = 0x4880283C
AES128_CMAC_CCC = 0x4883820C
SEC_SS_CRYPTO = 0x48838C18
WAIT_REG_MASK_EQ_TIMEOUT_MS = 0x48802CB0
CCC_QUEUE_SLOTS_READ_PC = 0x48801684
CCC_QUEUE_SLOTS_STAGE1_READ_PC = 0x488018B4
USE_REAL_HARDWARE = True
HW_SKIP_KEYSLOT_INIT = False
ENABLE_SEC_SS_CRYPTO_BEFORE_CMAC = False
ENABLE_CCC_PREFLIGHT_BEFORE_CMAC = False
ENABLE_SEC_SS_CRYPTO_RESET_CYCLE_BEFORE_CMAC = False
CLEAR_CCC_SKIP_KS_INIT_BEFORE_CMAC = False
ENABLE_CC_CLK_INIT_BEFORE_CMAC = False
ENABLE_HELPER_CCC_INIT_BEFORE_CMAC = False
FORCE_CCC_QUEUE_AVAILABLE_BEFORE_CMAC = None
MTK_TCPIP_CLIENT_PATH = "/home/bjk/Projects/mtkclient_le_github/mtk_tcpip_client.py"
MTK_TCPIP_HOST = "127.0.0.1"
MTK_TCPIP_PORT = 31337
MTKCLIENT_ROOT = str(Path(MTK_TCPIP_CLIENT_PATH).resolve().parent)
MTKCLIENT_SITE_PACKAGES = str(
    Path(MTKCLIENT_ROOT) / ".venv" / "lib" / "python3.14" / "site-packages"
)
CLOCK_ALIAS_BASE = 0x10000000
CLOCK_BASE = 0x10400000
SSR_BASE = 0x10403000
CCC_BASE = 0x10405000
SEC_CTRL_BASE = 0x1C001000
SEC_MISC_BASE = 0x10001000
DA_PAYLOAD_ADDR = 0x201000

BUILTIN_KEY_ID_RPMB = 0
BUILTIN_KEY_ID_ROT = 6
BUILTIN_KEY_ID_FW = 3

KEY_ID = BUILTIN_KEY_ID_FW
KEY_OUTPUT_LENGTHS = {
    BUILTIN_KEY_ID_RPMB: 0x10,
    BUILTIN_KEY_ID_FW: 0x20,
    BUILTIN_KEY_ID_ROT: 0x20,
}
OUT_LEN = KEY_OUTPUT_LENGTHS.get(KEY_ID, 0x20)
OUT_BUF = 0x52000000
STACK_BASE = 0x53000000
SETUP_RET = STACK_BASE - 0x40
CRYPTO_STATE_BASE = 0x488F6000
CRYPTO_STATE_SIZE = 0x3000
LCS_INDEX = 0
FORCED_LCS_INDEX = 1
CLOCK_LCS_OFFSET = 0x18
CCC_CTRL_OFFSET = 0x08
CCC_JOB_STATUS_OFFSET = 21 * 4
CCC_STATUS0_OFFSET = 5 * 4
CCC_STATUS1_OFFSET = 6 * 4
CCC_QUEUE_SLOTS_OFFSET = 64 * 4
CCC_SKIP_KS_INIT_OFFSET = 0x2D4
CCC_HW_ERROR2_OFFSET = 0x2D8
CCC_SSR_BOOT_OFFSET = 0x2F8
SEC_ENGINE_CMD_ADDR = 0x1C001000
SEC_ENGINE_PWR_ADDR = 0x1C001EA0
SEC_CRYPTO_MISC_SET_ADDR = 0x10001C48
SEC_CRYPTO_MISC_CLEAR_ADDR = 0x10001C44
SEC_CRYPTO_MISC_STATUS_ADDR = 0x10001C4C
SEC_CRYPTO_CFG_ADDR = CLOCK_BASE + 0x44
SEC_CRYPTO_CFG_STATUS_ADDR = CLOCK_BASE + 0x50
SEC_SS_CRYPTO_TIMEOUT_MS = 1000
ATF_CC_CLK_CLEAR_OFFSET = 0x188
ATF_CC_CLK_SET_OFFSET = 0x184
ATF_CC_CLK_UPDATE_OFFSET = 0x0C
ATF_CC_CLK_SHIFT = 8
ATF_CC_CLK_MAX = 5
ATF_CC_CLK_UPDATE_BIT = 7
ATF_CC_CLK_ERROR = 29254


@dataclass(frozen=True)
class MmioRegion:
    name: str
    base: int
    size: int


CLOCK_ALIAS_REGION = MmioRegion("clock", CLOCK_ALIAS_BASE, 0x1000)
CLOCK_REGION = MmioRegion("clock", CLOCK_BASE, 0x1000)
SSR_REGION = MmioRegion("ssr", SSR_BASE, 0x1000)
CCC_REGION = MmioRegion("ccc", CCC_BASE, 0x1000)
SEC_CTRL_REGION = MmioRegion("sec_ctrl", SEC_CTRL_BASE, 0x1000)
SEC_MISC_REGION = MmioRegion("sec_misc", SEC_MISC_BASE, 0x1000)
MMIO_REGIONS = (
    CLOCK_ALIAS_REGION,
    CLOCK_REGION,
    SSR_REGION,
    CCC_REGION,
    SEC_CTRL_REGION,
    SEC_MISC_REGION,
)
MMIO_STATE = {region.name: bytearray(region.size) for region in MMIO_REGIONS}
_HW_CLIENT = None
_HW_SSR = None
_FW_NULL_KEY_CMAC_FAILURE = None
_SEC_SS_CRYPTO_REFCOUNT = 0
_SEC_SS_CRYPTO_IMPORTANT_FLAG = 0


def _find_mmio_region(address: int):
    for region in MMIO_REGIONS:
        if region.base <= address < region.base + region.size:
            return region
    return None


def _read_cached_register(address: int, size: int) -> bytes | None:
    region = _find_mmio_region(address)
    if region is None:
        return None
    offset = address - region.base
    return bytes(MMIO_STATE[region.name][offset : offset + size])


def _write_cached_register(address: int, data: bytes) -> None:
    region = _find_mmio_region(address)
    if region is None:
        return
    offset = address - region.base
    MMIO_STATE[region.name][offset : offset + len(data)] = data


def _write_mmio(region: MmioRegion, offset: int, size: int, value: int) -> None:
    mask = (1 << (size * 8)) - 1
    MMIO_STATE[region.name][offset : offset + size] = int.to_bytes(
        value & mask, size, "little"
    )


def _align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) & -alignment


def _load_tcpip_client_class():
    spec = importlib.util.spec_from_file_location(
        "mtk_tcpip_client", MTK_TCPIP_CLIENT_PATH
    )
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {MTK_TCPIP_CLIENT_PATH}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.MtkTcpipClient


def _load_ssr_crypto_class():
    if MTKCLIENT_SITE_PACKAGES not in sys.path:
        sys.path.insert(0, MTKCLIENT_SITE_PACKAGES)
    if MTKCLIENT_ROOT not in sys.path:
        sys.path.insert(0, MTKCLIENT_ROOT)
    from mtkclient.Library.Hardware.hwcrypto_ssr import SSR

    return SSR


def _get_hw_client():
    global _HW_CLIENT
    if _HW_CLIENT is None:
        _HW_CLIENT = _load_tcpip_client_class()(MTK_TCPIP_HOST, MTK_TCPIP_PORT)
    return _HW_CLIENT


def _emit_mmio_log(
    region_name: str,
    address: int,
    access: str,
    size: int,
    value: int,
    data: bytes,
    context: str,
):
    print(
        f"{region_name.upper()} addr={hex(address)} {access} "
        f"size={size} value={hex(value)} data={_format_mmio_data(size, data)} "
        f"{context}"
    )
    sys.stdout.flush()


def _log_helper_register_access(
    address: int, access: str, data: bytes, source: str
) -> None:
    region = _find_mmio_region(address)
    if region is None:
        return
    _emit_mmio_log(
        region.name,
        address,
        access,
        len(data),
        int.from_bytes(data, "little"),
        data,
        f"source={source}",
    )


def _get_hw_ssr():
    global _HW_SSR
    if _HW_SSR is not None:
        return _HW_SSR

    client = _get_hw_client()
    SSR = _load_ssr_crypto_class()

    def read32(address: int) -> int:
        value = client.read32(address)
        data = int.to_bytes(value & 0xFFFFFFFF, 4, "little")
        _write_cached_register(address, data)
        _log_helper_register_access(address, "R", data, "hw-ssr")
        return value

    def write32(address: int, value: int) -> None:
        client.write32(address, value)
        data = int.to_bytes(value & 0xFFFFFFFF, 4, "little")
        _write_cached_register(address, data)
        _log_helper_register_access(address, "W", data, "hw-ssr")

    def writemem(address: int, data: bytes) -> None:
        client.writemem(address, data)

    setup = SimpleNamespace(
        hwcode=0x6878,
        read32=read32,
        write32=write32,
        writemem=writemem,
        da_payload_addr=DA_PAYLOAD_ADDR,
        ssr_base=CLOCK_BASE,
        ssr_clk_base=CLOCK_ALIAS_BASE,
        cc_clk_base=CLOCK_ALIAS_BASE,
    )
    _HW_SSR = SSR(setup=setup)
    return _HW_SSR


def _cc_clk_func_hw(value: int) -> int:
    if value > ATF_CC_CLK_MAX:
        return ATF_CC_CLK_ERROR

    hw = _get_hw_ssr()
    clear_addr = CLOCK_ALIAS_BASE + ATF_CC_CLK_CLEAR_OFFSET
    set_addr = CLOCK_ALIAS_BASE + ATF_CC_CLK_SET_OFFSET
    update_addr = CLOCK_ALIAS_BASE + ATF_CC_CLK_UPDATE_OFFSET

    clear_value = hw.read32(clear_addr) | (0x7F << ATF_CC_CLK_SHIFT)
    hw.write32(clear_addr, clear_value)
    if value != 0:
        set_value = hw.read32(set_addr) | (value << ATF_CC_CLK_SHIFT)
        hw.write32(set_addr, set_value)
    update_value = hw.read32(update_addr) | (1 << ATF_CC_CLK_UPDATE_BIT)
    hw.write32(update_addr, update_value)
    return 0


def _cc_clk_init_hw_enter() -> int:
    gate_addr = CLOCK_BASE + 0x8
    before = _read_hw32_logged(gate_addr, "cc-clk-init")
    after = before
    if (~before & 0x3) != 0:
        after = before | 0x3
        _write_hw32_logged(gate_addr, after, "cc-clk-init")
    print(f"cc_clk_init(1)_hw: before={hex(before)} after={hex(after)}")
    sys.stdout.flush()
    return before


def _cc_clk_init_hw_leave(previous: int) -> None:
    gate_addr = CLOCK_BASE + 0x8
    current = _read_hw32_logged(gate_addr, "cc-clk-init")
    restored = (current & ~0x3) | (previous & 0x3)
    if restored != current:
        _write_hw32_logged(gate_addr, restored, "cc-clk-init")
    print(f"cc_clk_init(0)_hw: current={hex(current)} restored={hex(restored)}")
    sys.stdout.flush()


def _ccc_ctrl_pulse_hw(mask: int, source: str) -> None:
    ctrl_addr = CCC_BASE + CCC_CTRL_OFFSET
    current = _read_hw32_logged(ctrl_addr, source)
    _write_hw32_logged(ctrl_addr, current | mask, source)
    _write_hw32_logged(ctrl_addr, current & ~mask, source)


def _cc_aes_cmac_deinit_after_72d1_hw() -> None:
    _log_ccc_state_snapshot("ccc_deinit_before")
    _ccc_ctrl_pulse_hw(0x1, "ccc-deinit1")
    _log_ccc_state_snapshot("ccc_deinit_after_bit0")

    job_status_addr = CCC_BASE + CCC_JOB_STATUS_OFFSET
    status0_addr = CCC_BASE + CCC_STATUS0_OFFSET
    ctrl_addr = CCC_BASE + CCC_CTRL_OFFSET
    if not _poll_hw32_mask(
        job_status_addr, 0x80000000, 0x80000000, 5000, "ccc-deinit2"
    ):
        print("ccc_deinit2: timeout waiting for JOB_ID bit31")
        sys.stdout.flush()
        return

    job_status = _read_hw32_logged(job_status_addr, "ccc-deinit2")
    status0 = _read_hw32_logged(status0_addr, "ccc-deinit2")
    if (job_status & 0x1FFFFFFF) != 0 or (status0 & 0xFFF) != 0:
        print(
            "ccc_deinit2: residual state "
            f"job_id={hex(job_status)} status0={hex(status0)}"
        )
        sys.stdout.flush()
        return

    ctrl = _read_hw32_logged(ctrl_addr, "ccc-deinit2")
    _write_hw32_logged(ctrl_addr, ctrl | 0x4, "ccc-deinit2")
    _log_ccc_state_snapshot("ccc_deinit_after_bit2")


def _aes128_cmac_ccc_hw(data: bytes, key: bytes | None):
    if data is None:
        return 2, b""
    if len(data) == 0:
        return 1, b""

    hw = _get_hw_ssr()
    cc_clk_state = None
    clk_rate_enabled = False
    try:
        if CLEAR_CCC_SKIP_KS_INIT_BEFORE_CMAC:
            _log_ccc_state_snapshot("ccc_skip_clear_before")
            _write_hw32_logged(CCC_BASE + CCC_SKIP_KS_INIT_OFFSET, 0, "ccc-skip-clear")
            _log_ccc_state_snapshot("ccc_skip_clear_after")
        if ENABLE_SEC_SS_CRYPTO_RESET_CYCLE_BEFORE_CMAC:
            _log_ccc_state_snapshot("ccc_reset_cycle_before")
            sec_off_ret = _sec_ss_crypto_hw(0)
            print(f"sec_ss_crypto_reset_off -> {hex(sec_off_ret & 0xFFFFFFFF)}")
            sys.stdout.flush()
            _log_ccc_state_snapshot("ccc_reset_cycle_after_off")
            sec_on_ret = _sec_ss_crypto_hw(1)
            print(f"sec_ss_crypto_reset_on -> {hex(sec_on_ret & 0xFFFFFFFF)}")
            sys.stdout.flush()
            _log_ccc_state_snapshot("ccc_reset_cycle_after_on")
            if sec_off_ret != 0:
                return sec_off_ret & 0xFFFFFFFF, b""
            if sec_on_ret != 0:
                return sec_on_ret & 0xFFFFFFFF, b""
        if ENABLE_SEC_SS_CRYPTO_BEFORE_CMAC:
            sec_ret = _sec_ss_crypto_hw(1)
            if sec_ret != 0:
                return sec_ret & 0xFFFFFFFF, b""
        if ENABLE_CCC_PREFLIGHT_BEFORE_CMAC:
            _log_ccc_state_snapshot("ccc_preflight_before")
            cleanup_ret = hw.aes.mask_and_wait()
            print(f"ccc_preflight_cleanup -> {hex(cleanup_ret)}")
            sys.stdout.flush()
            _log_ccc_state_snapshot("ccc_preflight_after")
            if cleanup_ret != 0:
                return cleanup_ret & 0xFFFFFFFF, b""
        if ENABLE_CC_CLK_INIT_BEFORE_CMAC:
            cc_clk_state = _cc_clk_init_hw_enter()
        if ENABLE_HELPER_CCC_INIT_BEFORE_CMAC:
            hw.ssr.ssr_cc_init()
            if HW_SKIP_KEYSLOT_INIT:
                hw.ssr.ssr_cc_skip_keyslot_init()
            _log_ccc_state_snapshot("ccc_after_helper_init")
        else:
            _log_ccc_state_snapshot("ccc_before_hw_submit")
        if FORCE_CCC_QUEUE_AVAILABLE_BEFORE_CMAC is not None:
            queue_addr = CCC_BASE + CCC_QUEUE_SLOTS_OFFSET
            _write_hw32_logged(
                queue_addr, FORCE_CCC_QUEUE_AVAILABLE_BEFORE_CMAC, "ccc-queue-force"
            )
            _log_ccc_state_snapshot("ccc_after_queue_force")
        clk_ret = _cc_clk_func_hw(3)
        if clk_ret != 0:
            return clk_ret & 0xFFFFFFFF, b""
        clk_rate_enabled = True
        _log_ccc_state_snapshot("ccc_after_clk_rate")

        data_addr = hw.aes.da_payload_addr - 0x200
        data_len_aligned = (len(data) + 0xF) & ~0xF
        out_addr = data_addr + data_len_aligned + 0x10
        hw.aes.write_scratch(data_addr, data)
        hw.aes.write_scratch(out_addr, b"\x00" * 0x10)

        ret = hw.aes._ccc_aes_cmac_hw(data_addr, len(data), key, out_addr)
        if ret == 0x72D1:
            _cc_aes_cmac_deinit_after_72d1_hw()
        if ret != 0:
            return ret, b""
        return 0, hw.aes._ccc_read_cmac_output()
    finally:
        if clk_rate_enabled:
            _cc_clk_func_hw(0)
        if ENABLE_CC_CLK_INIT_BEFORE_CMAC and cc_clk_state is not None:
            _cc_clk_init_hw_leave(cc_clk_state)


def _read_hw_bytes(hw_address: int, size: int) -> bytes:
    if size <= 0:
        return b""
    client = _get_hw_client()
    start = hw_address & ~0x3
    end = _align_up(hw_address + size, 4)
    dwords = (end - start) // 4
    values = client.read32(start, dwords)
    if isinstance(values, int):
        values = [values]
    raw = b"".join(int.to_bytes(item & 0xFFFFFFFF, 4, "little") for item in values)
    offset = hw_address - start
    return raw[offset : offset + size]


def _write_hw_bytes(hw_address: int, data: bytes) -> None:
    if not data:
        return
    client = _get_hw_client()
    start = hw_address & ~0x3
    end = _align_up(hw_address + len(data), 4)
    if start == hw_address and len(data) % 4 == 0:
        payload = data
    else:
        payload = bytearray(_read_hw_bytes(start, end - start))
        offset = hw_address - start
        payload[offset : offset + len(data)] = data
    client.write32(start, bytes(payload))


def _format_mmio_data(size: int, data: bytes) -> str:
    if size < 4:
        return hex(int.from_bytes(data, "little"))
    return data.hex()


def _read_hw32_logged(address: int, source: str) -> int:
    data = _read_hw_bytes(address, 4)
    _write_cached_register(address, data)
    _log_helper_register_access(address, "R", data, source)
    return int.from_bytes(data, "little")


def _write_hw32_logged(address: int, value: int, source: str) -> None:
    data = int.to_bytes(value & 0xFFFFFFFF, 4, "little")
    _write_hw_bytes(address, data)
    _write_cached_register(address, data)
    _log_helper_register_access(address, "W", data, source)


def _poll_hw32_mask(
    address: int, mask: int, expected: int, timeout_ms: int, source: str
) -> bool:
    deadline = time.monotonic() + timeout_ms / 1000.0
    while time.monotonic() < deadline:
        if (_read_hw32_logged(address, source) & mask) == expected:
            return True
        time.sleep(0.001)
    return (_read_hw32_logged(address, source) & mask) == expected


def _crypto_special_init_hw(flag: int) -> int:
    source = "sec-ss-crypto"
    if flag == 3:
        _write_hw32_logged(SEC_CRYPTO_MISC_SET_ADDR, 0x20000000, source)
        value = _read_hw32_logged(SEC_CRYPTO_CFG_ADDR, source)
        _write_hw32_logged(SEC_CRYPTO_CFG_ADDR, value & ~1, source)
        return 0
    if flag == 2:
        value = _read_hw32_logged(SEC_CRYPTO_CFG_ADDR, source)
        _write_hw32_logged(SEC_CRYPTO_CFG_ADDR, value | 1, source)
        if not _poll_hw32_mask(
            SEC_CRYPTO_CFG_STATUS_ADDR, 1, 1, SEC_SS_CRYPTO_TIMEOUT_MS, source
        ):
            return -5
        _write_hw32_logged(SEC_CRYPTO_MISC_CLEAR_ADDR, 0x20000000, source)
        if not _poll_hw32_mask(
            SEC_CRYPTO_MISC_STATUS_ADDR,
            0x20000000,
            0x20000000,
            SEC_SS_CRYPTO_TIMEOUT_MS,
            source,
        ):
            return -5
        return 0
    return 0


def _crypto_engine_hw(enable: int) -> int:
    global _SEC_SS_CRYPTO_IMPORTANT_FLAG
    source = "sec-ss-crypto"
    _write_hw32_logged(SEC_ENGINE_CMD_ADDR, 0x0B160001, source)

    if enable == 1:
        value = _read_hw32_logged(SEC_ENGINE_PWR_ADDR, source)
        _write_hw32_logged(SEC_ENGINE_PWR_ADDR, value | 0x4, source)
        if not _poll_hw32_mask(
            SEC_ENGINE_PWR_ADDR,
            0x40000000,
            0x40000000,
            SEC_SS_CRYPTO_TIMEOUT_MS,
            source,
        ):
            return -4

        time.sleep(0.001)

        value = _read_hw32_logged(SEC_ENGINE_PWR_ADDR, source)
        _write_hw32_logged(SEC_ENGINE_PWR_ADDR, value | 0x8, source)
        if not _poll_hw32_mask(
            SEC_ENGINE_PWR_ADDR,
            0x80000000,
            0x80000000,
            SEC_SS_CRYPTO_TIMEOUT_MS,
            source,
        ):
            return -4

        value = _read_hw32_logged(SEC_ENGINE_PWR_ADDR, source)
        _write_hw32_logged(SEC_ENGINE_PWR_ADDR, value & ~0x10, source)
        value = _read_hw32_logged(SEC_ENGINE_PWR_ADDR, source)
        _write_hw32_logged(SEC_ENGINE_PWR_ADDR, value & ~0x2, source)
        value = _read_hw32_logged(SEC_ENGINE_PWR_ADDR, source)
        _write_hw32_logged(SEC_ENGINE_PWR_ADDR, value | 0x1, source)

        if _SEC_SS_CRYPTO_IMPORTANT_FLAG == 1:
            value = _read_hw32_logged(SEC_ENGINE_PWR_ADDR, source)
            _write_hw32_logged(SEC_ENGINE_PWR_ADDR, value | 0x10000000, source)
            value = _read_hw32_logged(SEC_ENGINE_PWR_ADDR, source)
            _write_hw32_logged(SEC_ENGINE_PWR_ADDR, value & ~0x02000000, source)
            value = _read_hw32_logged(SEC_ENGINE_PWR_ADDR, source)
            _write_hw32_logged(SEC_ENGINE_PWR_ADDR, value | 0x02000000, source)
            value = _read_hw32_logged(SEC_ENGINE_PWR_ADDR, source)
            _write_hw32_logged(SEC_ENGINE_PWR_ADDR, value & ~0x10000000, source)
            _SEC_SS_CRYPTO_IMPORTANT_FLAG = 0

        value = _read_hw32_logged(SEC_ENGINE_PWR_ADDR, source)
        _write_hw32_logged(SEC_ENGINE_PWR_ADDR, value & ~0x100, source)
        if not _poll_hw32_mask(
            SEC_ENGINE_PWR_ADDR, 0x1000, 0, SEC_SS_CRYPTO_TIMEOUT_MS, source
        ):
            return -3

        return _crypto_special_init_hw(3)

    if enable == 0:
        ret = _crypto_special_init_hw(2)
        if ret != 0:
            return ret

        value = _read_hw32_logged(SEC_ENGINE_PWR_ADDR, source)
        _write_hw32_logged(SEC_ENGINE_PWR_ADDR, value | 0x100, source)
        if not _poll_hw32_mask(
            SEC_ENGINE_PWR_ADDR, 0x1000, 0x1000, SEC_SS_CRYPTO_TIMEOUT_MS, source
        ):
            return -1

        value = _read_hw32_logged(SEC_ENGINE_PWR_ADDR, source)
        _write_hw32_logged(SEC_ENGINE_PWR_ADDR, value | 0x10000000, source)
        value = _read_hw32_logged(SEC_ENGINE_PWR_ADDR, source)
        _write_hw32_logged(SEC_ENGINE_PWR_ADDR, value | 0x1000000, source)
        value = _read_hw32_logged(SEC_ENGINE_PWR_ADDR, source)
        _write_hw32_logged(SEC_ENGINE_PWR_ADDR, value & ~0x1000000, source)
        value = _read_hw32_logged(SEC_ENGINE_PWR_ADDR, source)
        _write_hw32_logged(SEC_ENGINE_PWR_ADDR, value & ~0x10000000, source)
        _SEC_SS_CRYPTO_IMPORTANT_FLAG = 1

        value = _read_hw32_logged(SEC_ENGINE_PWR_ADDR, source)
        _write_hw32_logged(SEC_ENGINE_PWR_ADDR, value | 0x2, source)
        value = _read_hw32_logged(SEC_ENGINE_PWR_ADDR, source)
        _write_hw32_logged(SEC_ENGINE_PWR_ADDR, value | 0x10, source)
        value = _read_hw32_logged(SEC_ENGINE_PWR_ADDR, source)
        _write_hw32_logged(SEC_ENGINE_PWR_ADDR, value & ~0x1, source)
        value = _read_hw32_logged(SEC_ENGINE_PWR_ADDR, source)
        _write_hw32_logged(SEC_ENGINE_PWR_ADDR, value & ~0x4, source)
        value = _read_hw32_logged(SEC_ENGINE_PWR_ADDR, source)
        _write_hw32_logged(SEC_ENGINE_PWR_ADDR, value & ~0x8, source)
        if not _poll_hw32_mask(
            SEC_ENGINE_PWR_ADDR, 0xC0000000, 0, SEC_SS_CRYPTO_TIMEOUT_MS, source
        ):
            return -2
        return 0

    return -1


def _sec_ss_crypto_hw(enable: int) -> int:
    global _SEC_SS_CRYPTO_REFCOUNT
    if enable not in (0, 1):
        return -1

    if enable:
        current = _SEC_SS_CRYPTO_REFCOUNT
        _SEC_SS_CRYPTO_REFCOUNT = current + 1
        ret = _crypto_engine_hw(1) if current == 0 else 0
    else:
        current = _SEC_SS_CRYPTO_REFCOUNT
        if current <= 1:
            current = 1
        _SEC_SS_CRYPTO_REFCOUNT = current - 1
        ret = _crypto_engine_hw(0) if _SEC_SS_CRYPTO_REFCOUNT == 0 else 0

    print(
        f"sec_ss_crypto({enable})_hw -> {hex(ret & 0xFFFFFFFF)} "
        f"refcount={_SEC_SS_CRYPTO_REFCOUNT}"
    )
    sys.stdout.flush()
    return ret


def _read_reg32(address: int) -> int:
    if USE_REAL_HARDWARE:
        return int.from_bytes(_read_hw_bytes(address, 4), "little")
    raw = _read_cached_register(address, 4)
    return int.from_bytes(raw or b"\x00" * 4, "little")


def _set_bits_text(value: int) -> str:
    bits = [str(bit) for bit in range(32) if value & (1 << bit)]
    return ",".join(bits) if bits else "-"


def _capture_ccc_state() -> dict[str, int]:
    return {
        "ctrl": _read_reg32(CCC_BASE + CCC_CTRL_OFFSET),
        "status0": _read_reg32(CCC_BASE + CCC_STATUS0_OFFSET),
        "status1": _read_reg32(CCC_BASE + CCC_STATUS1_OFFSET),
        "job_id": _read_reg32(CCC_BASE + CCC_JOB_STATUS_OFFSET),
        "queue_slots": _read_reg32(CCC_BASE + CCC_QUEUE_SLOTS_OFFSET),
        "skip_ks_init": _read_reg32(CCC_BASE + CCC_SKIP_KS_INIT_OFFSET),
        "hw_error2": _read_reg32(CCC_BASE + CCC_HW_ERROR2_OFFSET),
        "ssr_boot": _read_reg32(CCC_BASE + CCC_SSR_BOOT_OFFSET),
    }


def _log_ccc_failure_state(prefix: str, ret: int) -> dict[str, int]:
    state = _capture_ccc_state()
    print(
        f"{prefix}: ret={hex(ret)} "
        f"ctrl={hex(state['ctrl'])} "
        f"status0={hex(state['status0'])} status0_bits={_set_bits_text(state['status0'])} "
        f"status1={hex(state['status1'])} status1_bits={_set_bits_text(state['status1'])} "
        f"job_id={hex(state['job_id'])} "
        f"queue_slots={hex(state['queue_slots'])} "
        f"skip_ks_init={hex(state['skip_ks_init'])} "
        f"hw_error2={hex(state['hw_error2'])} "
        f"ssr_boot={hex(state['ssr_boot'])}"
    )
    sys.stdout.flush()
    return state


def _describe_cmac_error(ret: int, key_ptr: int, state: dict[str, int]) -> str:
    if ret == 0x72D1:
        reason = "CCC STATUS0 bit 6 set"
        if key_ptr == 0:
            reason += "; ATF will treat this as the null-key CMAC failure and enter the zero-key fallback"
            if state["skip_ks_init"] & 1:
                reason += "; SKIP_KS_INIT is set, which is a strong sign the hardware keyslot path was intentionally bypassed"
        else:
            reason += "; this happened on the software-key fallback path"
        return reason
    if ret == 0x72E1:
        return "CCC STATUS1 bit 7 set"
    return ""


def _log_ccc_state_snapshot(prefix: str) -> dict[str, int]:
    state = _capture_ccc_state()
    print(
        f"{prefix}: "
        f"ctrl={hex(state['ctrl'])} "
        f"status0={hex(state['status0'])} "
        f"status1={hex(state['status1'])} "
        f"job_id={hex(state['job_id'])} "
        f"queue_slots={hex(state['queue_slots'])} "
        f"skip_ks_init={hex(state['skip_ks_init'])}"
    )
    sys.stdout.flush()
    return state


def _read_register(region: MmioRegion, offset: int, size: int):
    if USE_REAL_HARDWARE:
        data = _read_hw_bytes(region.base + offset, size)
    else:
        data = bytes(MMIO_STATE[region.name][offset : offset + size])
    MMIO_STATE[region.name][offset : offset + size] = data
    return int.from_bytes(data, "little"), data


def _write_register(region: MmioRegion, offset: int, size: int, value: int):
    mask = (1 << (size * 8)) - 1
    data = int.to_bytes(value & mask, size, "little")
    if USE_REAL_HARDWARE:
        _write_hw_bytes(region.base + offset, data)
    MMIO_STATE[region.name][offset : offset + size] = data
    return int.from_bytes(data, "little"), data


def _read_bytes(uc, address: int, length: int) -> bytes:
    return bytes(uc.mem_read(address, length))


def _trace_builtin_key_provider_key_derive(uc, _emu):
    derive_mode = uc.reg_read(UC_ARM64_REG_X0)
    label_ptr = uc.reg_read(UC_ARM64_REG_X1)
    label_len = uc.reg_read(UC_ARM64_REG_X2)
    context_ptr = uc.reg_read(UC_ARM64_REG_X3)
    context_len = uc.reg_read(UC_ARM64_REG_X4)

    label = _read_bytes(uc, label_ptr, label_len) if label_ptr and label_len else b""
    context = (
        _read_bytes(uc, context_ptr, context_len)
        if context_ptr and context_len
        else b""
    )
    print(
        "builtin_key_provider_key_derive: "
        f"mode={hex(derive_mode)} "
        f"label_ptr={hex(label_ptr)} label={label!r} "
        f"context_ptr={hex(context_ptr)} context={context!r}"
    )
    sys.stdout.flush()


def _trace_crypto_derive(uc, _emu):
    ssr_base = uc.reg_read(UC_ARM64_REG_X0)
    mode = uc.reg_read(UC_ARM64_REG_X1)
    label_ptr = uc.reg_read(UC_ARM64_REG_X2)
    label_len = uc.reg_read(UC_ARM64_REG_X3)
    message_ptr = uc.reg_read(UC_ARM64_REG_X4)
    print(
        "crypto_derive: "
        f"ssr_base={hex(ssr_base)} mode={hex(mode)} "
        f"label_ptr={hex(label_ptr)} label_len={hex(label_len)} "
        f"message_ptr={hex(message_ptr)}"
    )
    sys.stdout.flush()


def _trace_aes128_cmac_ccc_input(uc, _emu):
    src_addr = uc.reg_read(UC_ARM64_REG_X0)
    data_len = uc.reg_read(UC_ARM64_REG_X1)
    key_ptr = uc.reg_read(UC_ARM64_REG_X2)
    dst_ptr = uc.reg_read(UC_ARM64_REG_X3)
    src = _read_bytes(uc, src_addr, data_len) if src_addr and data_len else b""
    print(
        "aes128_cmac_ccc: "
        f"src_addr={hex(src_addr)} len={hex(data_len)} "
        f"key_ptr={hex(key_ptr)} dst_ptr={hex(dst_ptr)} src={src.hex()}"
    )
    sys.stdout.flush()


def aes128_cmac_ccc(uc, _out, args):
    global _FW_NULL_KEY_CMAC_FAILURE
    src_addr = args[0]
    data_len = args[1]
    key_ptr = args[2]
    dst_ptr = args[3]
    data = _read_bytes(uc, src_addr, data_len) if src_addr and data_len else b""
    key = _read_bytes(uc, key_ptr, 0x10) if key_ptr else None

    if KEY_ID == BUILTIN_KEY_ID_FW and key_ptr:
        print(
            "fw_unexpected_zero_key_fallback: "
            f"key_ptr={hex(key_ptr)} key={key.hex() if key else ''} "
            f"first_failure={_FW_NULL_KEY_CMAC_FAILURE}"
        )
        sys.stdout.flush()
        return 0x72D1

    print(
        "aes128_cmac_ccc: "
        f"src_addr={hex(src_addr)} len={hex(data_len)} "
        f"key_ptr={hex(key_ptr)} dst_ptr={hex(dst_ptr)} src={data.hex()}"
    )
    sys.stdout.flush()

    ret, cmac = _aes128_cmac_ccc_hw(data=data, key=key)
    if KEY_ID == BUILTIN_KEY_ID_FW and key_ptr == 0 and ret != 0:
        _FW_NULL_KEY_CMAC_FAILURE = _log_ccc_failure_state(
            "fw_null_key_cmac_failed", ret
        )
        explanation = _describe_cmac_error(ret, key_ptr, _FW_NULL_KEY_CMAC_FAILURE)
        if explanation:
            print(f"fw_null_key_cmac_failed_explained: {explanation}")
            sys.stdout.flush()
    elif KEY_ID == BUILTIN_KEY_ID_FW and key_ptr != 0 and ret != 0:
        state = _log_ccc_failure_state("fw_zero_key_cmac_failed", ret)
        explanation = _describe_cmac_error(ret, key_ptr, state)
        if explanation:
            print(f"fw_zero_key_cmac_failed_explained: {explanation}")
            sys.stdout.flush()
    if ret == 0 and dst_ptr and cmac:
        uc.mem_write(dst_ptr, cmac[:0x10])
    print(f"aes128_cmac_ccc -> {hex(ret)} mac={cmac.hex()}")
    sys.stdout.flush()
    return ret


def _seed_mmio_state() -> None:
    # cc_query_lcs_index() reads (clock_base + 0x18) >> 13 & 0xF.
    _write_mmio(CLOCK_REGION, CLOCK_LCS_OFFSET, 4, LCS_INDEX << 13)
    # CCC queue/status defaults for a successful zero-tag CMAC completion.
    _write_mmio(CCC_REGION, CCC_QUEUE_SLOTS_OFFSET, 4, 0x40)
    _write_mmio(CCC_REGION, CCC_STATUS0_OFFSET, 4, 0)
    _write_mmio(CCC_REGION, CCC_STATUS1_OFFSET, 4, 0)
    _write_mmio(CCC_REGION, CCC_JOB_STATUS_OFFSET, 4, 0)


def _create_emulator() -> Emu:
    emu = Emu(
        arch="aarch64", stack=STACK_BASE, options={"fp_simd": False}, coloring=False
    )
    emu.set_filename(ATF_BIN, ATF_BASE, 0)
    return emu


def _resolve_lk_crypto_hw_state() -> bytes:
    # IDA shows:
    #   LK_CRYPTO_HW_ENGINE_INIT(0x48401000, 0x1000) maps the shared SECIO page,
    #   stores the base in `unk_488F61A0`, calls `sec_crypto_hw()`, and sets the
    #   initialized flag `unk_488F7FE4`.
    #
    # `sec_crypto_hw()` in turn selects AES/SHA/KDF engine 2, so this is the
    # most faithful way to prepare the ATF/LK crypto globals before any higher-
    # level firmware unwrap or derive flow.
    expected_provider_ops = (
        KEY_DERIVE_FUNC_TABLE + KEY_DERIVATION_ENGINE_ID * KEY_DERIVE_FUNC_ENTRY_SIZE
    )

    setup_emu = _create_emulator()
    setup_emu.setData(LK_CRYPTO_HW_INIT_PAGE, b"\x00" * LK_CRYPTO_HW_INIT_SIZE, True)
    setup_emu.setData(CRYPTO_STATE_BASE, b"\x00" * CRYPTO_STATE_SIZE, True)

    ret = setup_emu.eFunc(
        address=LK_CRYPTO_HW_ENGINE_INIT,
        retAddr=SETUP_RET,
        args=[LK_CRYPTO_HW_INIT_PAGE, LK_CRYPTO_HW_INIT_SIZE],
    )
    derive_func = int.from_bytes(bytes(setup_emu.mem_read(DERIVE_FUNC, 8)), "little")
    secio_page = int.from_bytes(
        bytes(setup_emu.mem_read(SECIO_SHARED_PAGE_PTR, 8)), "little"
    )
    secio_init = int.from_bytes(bytes(setup_emu.mem_read(SECIO_INIT_FLAG, 1)), "little")

    if ret != 0:
        raise RuntimeError(
            f"LK_CRYPTO_HW_ENGINE_INIT({hex(LK_CRYPTO_HW_INIT_PAGE)}, {hex(LK_CRYPTO_HW_INIT_SIZE)}) "
            f"failed with {hex(ret)}"
        )
    if derive_func != expected_provider_ops:
        raise RuntimeError(
            f"derive_func expected {hex(expected_provider_ops)}, got {hex(derive_func)}"
        )
    if secio_page != LK_CRYPTO_HW_INIT_PAGE:
        raise RuntimeError(
            f"SECIO shared page expected {hex(LK_CRYPTO_HW_INIT_PAGE)}, got {hex(secio_page)}"
        )
    if secio_init != 1:
        raise RuntimeError(f"SECIO init flag expected 0x1, got {hex(secio_init)}")

    print(
        f"LK_CRYPTO_HW_ENGINE_INIT({hex(LK_CRYPTO_HW_INIT_PAGE)}, {hex(LK_CRYPTO_HW_INIT_SIZE)}) -> {hex(ret)}, "
        f"secio_page={hex(secio_page)} derive_func={hex(derive_func)}"
    )
    return bytes(setup_emu.mem_read(CRYPTO_STATE_BASE, CRYPTO_STATE_SIZE))


def handle_regs(uc, access, address, size, value, pc):
    region = _find_mmio_region(address)
    if region is None:
        return

    offset = address - region.base

    if access == UC_MEM_WRITE:
        reg_value, data = _write_register(region, offset, size, value)
        _emit_mmio_log(
            region.name, address, "W", size, reg_value, data, f"pc={hex(pc)}"
        )
    elif access == UC_MEM_READ:
        reg_value, data = _read_register(region, offset, size)
        uc.mem_write(address, data)
        _emit_mmio_log(
            region.name, address, "R", size, reg_value, data, f"pc={hex(pc)}"
        )


def _read_actual_lcs_index() -> int:
    if USE_REAL_HARDWARE:
        raw = _read_hw_bytes(CLOCK_ALIAS_REGION.base + CLOCK_LCS_OFFSET, 4)
    else:
        raw = bytes(
            MMIO_STATE[CLOCK_REGION.name][CLOCK_LCS_OFFSET : CLOCK_LCS_OFFSET + 4]
        )
    return (int.from_bytes(raw, "little") >> 13) & 0xF


def builtin_key_provider_get_lcs_index(_uc, _out, args):
    out_ptr = args[0]
    actual_lcs = _read_actual_lcs_index()
    _uc.mem_write(out_ptr, FORCED_LCS_INDEX.to_bytes(4, "little"))
    print(
        "builtin_key_provider_get_lcs_index: "
        f"actual={hex(actual_lcs)} forced={hex(FORCED_LCS_INDEX)} out_ptr={hex(out_ptr)}"
    )
    sys.stdout.flush()
    return 0


def wait_reg_mask_eq_timeout_ms(uc, _out, args):
    reg = args[0]
    mask = args[1] & 0xFFFFFFFF
    expected = args[2] & 0xFFFFFFFF
    timeout_ms = args[3] & 0xFFFFFFFF

    forced_value = expected & mask
    if reg == CCC_REGION.base + CCC_JOB_STATUS_OFFSET:
        # Mark the CCC job as completed while preserving the expected sequence.
        forced_value = 0x80000000 | (expected & 0xFFFF)

    uc.mem_write(reg, forced_value.to_bytes(4, "little"))
    print(
        f"wait_reg_mask_eq_timeout_ms: reg={hex(reg)} mask={hex(mask)} "
        f"expected={hex(expected)} timeout_ms={timeout_ms} -> {hex(forced_value)}"
    )
    sys.stdout.flush()
    return 0


def main():
    if USE_REAL_HARDWARE:
        _get_hw_client()
        print(
            f"MMIO backend=real-hardware client={MTK_TCPIP_HOST}:{MTK_TCPIP_PORT} "
            f"path={MTK_TCPIP_CLIENT_PATH}"
        )
        print(f"HW_SKIP_KEYSLOT_INIT={HW_SKIP_KEYSLOT_INIT}")
    else:
        print("MMIO backend=pure-emulation")

    crypto_state = _resolve_lk_crypto_hw_state()
    a = _create_emulator()
    a.setData(LK_CRYPTO_HW_INIT_PAGE, b"\x00" * LK_CRYPTO_HW_INIT_SIZE, True)
    a.setData(CRYPTO_STATE_BASE, crypto_state, True)
    _seed_mmio_state()
    a.setData(OUT_BUF, b"\x00" * OUT_LEN, True)
    a.setTrace(
        TraceOptions.TRACE_CODE
        | TraceOptions.TRACE_DATA_WRITE
        | TraceOptions.TRACE_DATA_READ
    )
    for region in MMIO_REGIONS:
        a.setData(region.base, bytes(MMIO_STATE[region.name]), True)
    for region in MMIO_REGIONS:
        a.set_mem_hook(
            memrange(
                start=region.base,
                end=region.base + region.size - 1,
                func=handle_regs,
            )
        )
    if not USE_REAL_HARDWARE:
        a.break_n_write(
            address=CCC_QUEUE_SLOTS_READ_PC,
            offset=CCC_REGION.base + CCC_QUEUE_SLOTS_OFFSET,
            data=1,
            name="ccc_queue_slots_ready",
        )
        a.break_n_write(
            address=CCC_QUEUE_SLOTS_STAGE1_READ_PC,
            offset=CCC_REGION.base + CCC_QUEUE_SLOTS_OFFSET,
            data=0x18,
            name="ccc_queue_slots_stage1_ready",
        )
    a.hook(
        BUILTIN_KEY_PROVIDER_GET_LCS_INDEX, builtin_key_provider_get_lcs_index, 1, False
    )
    a.break_n_run_code(
        BUILTIN_KEY_PROVIDER_KEY_DERIVE, _trace_builtin_key_provider_key_derive
    )
    a.break_n_run_code(CRYPTO_DERIVE, _trace_crypto_derive)
    if USE_REAL_HARDWARE:
        a.hook(AES128_CMAC_CCC, aes128_cmac_ccc, 4, False)
    else:
        a.break_n_run_code(AES128_CMAC_CCC, _trace_aes128_cmac_ccc_input)
    a.hook(WAIT_REG_MASK_EQ_TIMEOUT_MS, wait_reg_mask_eq_timeout_ms, 4, False)

    ret = a.eFunc(
        address=DERIVE_BUILTIN_KEY,
        retAddr=DERIVE_BUILTIN_KEY_RET,
        args=[KEY_ID, OUT_BUF, OUT_LEN],
    )

    derived = bytes(a.mem_read(OUT_BUF, OUT_LEN))
    print(f"derive_builtin_key({KEY_ID}, {hex(OUT_BUF)}, {hex(OUT_LEN)}) -> {hex(ret)}")
    print(f"derived_key={derived.hex()}")


if __name__ == "__main__":
    main()
