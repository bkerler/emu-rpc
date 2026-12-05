import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from emulator import *
import hashlib

a = IdaEmu(
    arch="arm", mode="thumb", stack=0xA00000, options={"vfp": True}, coloring=True
)
a.setData(0xA00000, b"\x00" * 0x19000, True)
a.setData(0x100000, b"\x00" * 0x10000, True)

a.setTrace(TraceOptions.TRACE_PC | TraceOptions.TRACE_CODE)

custom_nvram_get_key = 0x521EE8
enc_key_ptr = 0x100200
a.setData(enc_key_ptr, b"12abcdef")
a.eFunc(custom_nvram_get_key, None, [enc_key_ptr, enc_key_ptr])

a.showTrace()
a.showData("B", enc_key_ptr, 0x100, "seed")
# a.showData('B',enc_seed_ptr,0x20)
# 00be13bb95e218b53d07a089cb935255294f70d4088f3930350bc636cc49c9025ece7a62c292853ef55b23a6ef7b7464c7f3f2a74ae919416d6b4d9c1d6809655dd82d43d65999cf041a386e1c0f1e58849d8ed09ef07e6a9f0d7d3b8dad6cbae4668a2fd53776c3d26f88b0bf617c8112b8b1a871d322d9513491e07396e1638090055f4b8b9aa2f4ec24ebaeb917e81f468783ea771b278614cd5779a3ca50df5cc5af0edc332e2b69b2b42154bcfffd0af13ce5a467abb7fb107fe794f928da44b6db7215aa53bd0398e3403126fad1f7de2a56edfe474c5a06f8dd9bc0b3422c45a9a132e64e48fcacf63f787560c4c89701d7c125118c20a5ee820c3a16
