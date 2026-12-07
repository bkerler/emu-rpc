import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from emu_rpc import TraceOptions
from emulator import IdaEmu

a = IdaEmu(
    arch="arm", mode="thumb", stack=0xA00000, options={"vfp": True}, coloring=True
)
a.map_region(0xA00000, 0x19000, name="stack_area")
a.map_region(0x100000, 0x10000, name="nvram_buf")
a.setTrace(TraceOptions.TRACE_PC | TraceOptions.TRACE_CODE)

custom_nvram_get_key = 0x521EE8
enc_key_ptr = 0x100200
a.setData(enc_key_ptr, b"12abcdef")
a.eFunc(custom_nvram_get_key, None, [enc_key_ptr, enc_key_ptr])

a.showTrace()
a.showData("B", enc_key_ptr, 0x100, "seed")
