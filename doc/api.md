# ida_emu API Reference

This document covers the repository's public, non-underscore callables as they exist in the current codebase.

Scope notes:

- Methods and functions whose names start with `_` are internal and are intentionally omitted here.
- Examples below are adapted from the current `examples/` tree, but normalized to the live signatures where older scripts drifted.
- The recommended constructor form uses string architectures such as `"x86"` and `"arm"`, but `Emu` also accepts legacy Unicorn arch/mode constants for backward compatibility.
- The examples shipped in this repository have been normalized to `break_n_read(address=...)` and `setTrace(TraceOptions.TRACE_CODE)`.
- Hook callbacks support both attribute access such as `args.R0` and positional access such as `args[0]`.

## Core Runtime API (`emulator.py`)

### `Emu`

`__init__(arch: str, mode: str = "", options=None, stack=0xF000000, stacklen: int = 0x10000, coloring=False, logger=None, on_unmapped: str = None, quiet: bool = None)`

Creates a top-level emulator wrapper, selects the backend, and wires memory management, system-register shadowing, and tracing together. Also re-exported directly from `emu_rpc` (`from emu_rpc import Emu, MmioBank, TraceOptions, memrange`). Pass `quiet=True` (or set `EMU_RPC_QUIET=1`) to suppress stdout while still capturing messages in `emu.get_logs()`.

Accepted values:

- `arch`: `"x86"`, `"arm"`, `"aarch64"`, `"mips"`
- `mode` for `"x86"`: `"16"`, `"32"`, `"64"`
- `mode` for `"arm"`: `"arm"`, `"thumb"`
- `mode` for `"mips"`: `"32be"`, `"32le"`, `"64be"`, `"64le"`, `"micro"`, `"3"`, `"32R6"`
- `options` for ARM: `{"vfp": bool, "sysreg_mode": "off"|"skip"|"shadow", "sysregs": {...}, "on_unmapped": ...}` (aliases `cp15`, `cp15_regs` accepted)
- `options` for AArch64: `{"fp_simd": bool, "pointer_auth": bool, "cpu": ..., "sysreg_mode": "off"|"skip"|"shadow", "sysregs": {...}, "on_unmapped": ...}`
- `options` for x86-64: `{"compiler": "gcc" | "msvc"}`
- `on_unmapped`: `"auto_map"` (default), `"fault"`, or `"log_and_map"`
- Legacy Unicorn-style `(arch, mode)` constructor pairs are also accepted for x86, ARM, AArch64, and the documented MIPS modes.

Example adapted from `examples/5g_da2.py`:

```python
from emulator import Emu

a = Emu(
    arch="arm",
    mode="thumb",
    stack=0x200000,
    options={"vfp": True},
    coloring=True,
)
```

#### Loading and setup

- `set_breakpoints(breakpoints)`: forwards a list of breakpoint addresses to the active backend.
- `set_base(baseaddr)`: stores a base address used by file-backed loading helpers.
- `set_filename(filename, base, offset, length=None)`: opens a file, loads its bytes into `self.rf`, and, when the file is ELF, maps its loadable segments and exports ELF symbols into `self.symbols`.
- `get_bytes(address, length)`: reads raw bytes from the backing file buffer created by `set_filename()` or `setMemoryFileData()`.
- `silentStart()` / `ensure_started()` / `engine`: creates the Unicorn engine immediately without starting emulation; `ensure_started()` initializes lazily if needed and returns `emu.engine`.
- `reset()`: drops the backend engine so the next execution starts from a fresh Unicorn instance.
- `setData(address, data, init: bool = False)`: queues initial memory contents, and if the engine is already started also maps missing pages and writes immediately to live memory. `data` can be `bytes` or an `int`.
- `set_mem_hook(memrange)` / `attach_mmio(bank)`: installs a `Library.memory.memrange` watch or attaches a reusable `MmioBank` (`Library.mmio.MmioBank`) with named MMIO windows, monotonic timers, custom read/write handlers, and PC-tagged `report()` telemetry.
- `get_regs(names)` / `set_regs(mapping)` / `add_code_hook(callback, begin=1, end=0)` / `remove_hook(handle)`: batch named-register helpers and single-address or global `UC_HOOK_CODE` lifecycle helpers.
- `setMemoryFileData(filename, base, offset=0, size: int = None)`: queues raw file data for mapping into memory during initialization. Large inputs are split into 1 MiB chunks. Returns the loaded size.
- `emu_setup(stopAddr, args=None, DisablePatchRA=False)`: initializes the engine, stack, call arguments, invalid-memory hook, and targeted (or global when tracing) code/memory hooks.
- `map_region(start: int, size: int, name: str = "", perms: int = UC_PROT_ALL)`: maps zero-initialized pages safely via Unicorn without allocating large zero byte buffers, without overwriting loaded ROM overlays, and without colliding with stack setup.
- `mem_regions()`: returns currently mapped regions with `start`, `end`, `size`, `perms`, and `name`.
- `set_unmapped_policy(policy: str)` / `unmapped_events`: configures `"auto_map"`, `"fault"`, or `"log_and_map"` and exposes recorded invalid accesses.
- `sysreg_state()` / `sysreg_read(reg)` / `sysreg_write(reg, val)` / `install_sysreg_hooks(start, size)`: inspects and mutates ARM32 CP15/CP14 and AArch64 `MRS`/`MSR` shadow state, observer callbacks (`emu.sysregs.on_access`), and access history (`writes` and `trace`).
- `apply_profile(profile)` / `Emu.from_profile(profile)`: configures an emulator declaratively from a JSON file or dict (`arch`, `mode`, `options`, `regions`, `files`, `symbols`, `stubs`, `mem_values`, `regs`, `sysregs`, `traps`).
- `add_symbols(mapping)` / `load_symbols(path)` / `resolve_addr(expr)` / `symbolize(addr)`: manages symbols and resolves `"symbol"` or `"symbol+0x10"` expressions.
- `snapshot_save(name)` / `snapshot_restore(name)` / `snapshot_list()` / `snapshot_delete(name)`: saves and restores full CPU context, mapped memory, and shadow system registers.
- `channel_push(name, data)` / `channel_pop(name, max_len=None)` / `channel_peek(name)` / `blob_load(name, source)`: named host FIFO queues and file blobs usable from Python and declarative RPC hooks.

Examples:

```python
# From examples/5g_da2.py
a.set_filename(filename="/path/to/da_x.elf", base=0x68000000, offset=0)
a.setData(0x100000, b"\x00" * 0x100000)
a.setData(0x1000A000, b"\x00" * 0x100)
```

```python
# From examples/fdt1.py
a.setMemoryFileData(filename=filename, base=0x5700, offset=0x200)
```

```python
# From examples/fdt1.py and examples/5g_da2.py
from Library.memory import memrange

a.set_mem_hook(memrange(start=0x327D0134, access="R", value=0x40))
a.set_mem_hook(memrange(start=0x10000000, end=0x12000000, func=handle_regs))
```

#### Execution

- `eFunc(address=None, retAddr=None, args=None, force=False, DisablePatchRA=False, max_steps=None)`: prepares the emulator with `emu_setup()`, runs from `address` until `retAddr` (or `max_steps`), and returns the backend result register (`R0`, `X0`, `EAX`, and so on). Accepts symbol strings for `address` and `retAddr`.
- `step(count=1, timeout=0, stopAddr=-1)`: executes one or more Unicorn steps from the current `self.pc`.
- `emulate(startAddr, stopAddr, timeout=0, count=1, max_steps=None, exact_steps=None)`: runs from `startAddr` until `stopAddr`, trap, fault, or `max_steps`. Uses targeted hooks and native Unicorn chunked execution for large `max_steps` when tracing is off.
- `resume_from_trap(retval=0, stopAddr=-1, timeout=0, count=1, max_steps=None)`: sets `REG_RES = retval`, restores SP/LR from the most recent `trap_func` pause, and resumes execution.
- `eBlock(codeStart=None, codeEnd=None)`: emulates a code range and then prints registers. Thumb ranges are handled correctly when you pass the public Thumb-style odd start and stop addresses.
- `eUntilAddress(startAddr, stopAddr, args=None, TimeOut=0, Count=0)`: emulates until `stopAddr`, then prints registers. Thumb stop addresses are normalized internally, so odd public addresses such as `0x1005` are accepted.
- `stop()`: clears `self.active` and stops the currently running Unicorn engine through `emu_stop()`.
- `disasm(address=None, count=8)` / `inspect(disasm_count=6, stack_bytes=0x40, log_tail=20)` / `get_logs(tail=200)`: disassembles around PC (via optional Capstone) and builds a structured post-mortem snapshot.

Examples:

```python
# From examples/5g_da2.py
sej_hw = a.symbols["cmd_sec_cfg_hw"]
a.eFunc(address=sej_hw, retAddr=0x680006A4 + 1, args=[ptrfunc])
```

```python
a.eFunc(address=a.emu.pc, retAddr=0xFFFFFFFF, args=[])
a.step(count=1)
# a.emulate(0x3946 | 1, stop_at)
```

#### Hooks, skips, and trace control

- `skip_func(address: int, name: str = "", retval: int = 0)`: replaces a call target with a Python stub that logs the skip and returns `retval`.
- `skip_funcs(targets, retval: int = 0)`: bulk-registers fixed-return stubs for a list of addresses/symbols or a `{target: retval}` dict.
- `create_vtable(table_addr, sentinel_base, handlers, ptr_cell=None, slots=None, argc=5)`: builds a synthetic pointer table of sentinel stubs and binds handlers or fixed return values by byte offset.
- `trap_func(address, name="", argc=4, capture=None)`: installs a yielding trap hook that pauses emulation with `stop_reason="hook-trap"` and records args + optional memory/cstring capture until `resume_from_trap()` is called.
- `break_n_jump(from_address: int, to_address: int)`: when execution reaches `from_address`, rewrites the PC to `to_address`.
- `break_n_read(address: int, register, length: int = None, register_length = None, name: str = "")`: prints a register value or a pointed-to buffer when the PC reaches `address`. Accepts register names or constants.
- `break_n_write(address: int, register = None, offset: int = None, data: (int, bytes) = None, name: str = "")`: writes an integer/bytes to a register or memory offset when the PC reaches `address`.
- `break_n_run_code(address: int, func)`: calls `func(uc, emu)` when the PC reaches `address`.
- `hook(address, func, argc, balance: bool = False, name: str = "")`: intercepts a function call at `address` (int or symbol) and runs `func(backend, log_buffer, args)` instead, tracking hit counts in `emu.hook_counts`.
- `setTrace(opt: TraceOptions)`: enables one or more trace flags. `TRACE_OFF` clears tracing; other flags are ORed into the existing mask.
- `setTraceFilename(filename: str)`: sets the path used by `TRACE_PC_TO_FILE` and removes any existing file at that path.
- `showTrace()`: prints the accumulated trace buffer.
- `writeTrace(filename)`: writes the accumulated trace buffer to a file.
- `skip(address: int)`: marks one instruction address to be skipped by advancing the PC by one backend instruction width.

Examples:

```python
# From examples/decompress.py
def memcpy(uc, out, args):
    data = a.mem_read(args.R1, args.R2)
    a.mem_write(args.R0, bytes(data))

a.hook(0x101198AC, memcpy, 3, False)
```

```python
# From examples/fdt1.py
a.skip_func(address=0xDEEC, name="regulator_set_voltage", retval=0)
a.break_n_jump(from_address=0x6184, to_address=0x61A0)
a.break_n_read(address=0xFC74, register=UC_ARM64_REG_W2, name="FC74")
```

```python
# From examples/decompress.py
a.break_n_run_code(0x10266B90, field_4)
```

```python
# From examples/5g_da2.py and examples/fdt1.py
a.setTrace(TraceOptions.TRACE_CODE | TraceOptions.TRACE_DATA_READ | TraceOptions.TRACE_DATA_WRITE)
a.skip(address=0x604C)
```

```python
a.setTraceFilename("/tmp/pc.txt")
a.writeTrace("/tmp/trace.txt")
```

#### Registers, memory, and display helpers

- `showData(fmt: str, addr: int, count: int = 1, label=None)`: decodes memory at `addr` using a `struct` format string and prints the result. `'B'` prints raw byte values in hex.
- `showRegs()`: prints the formatted register dump returned by `regs_to_string()`.
- `regs_to_string()`: formats `dumpRegs()` into a multi-column string.
- `dumpRegs()`: returns a backend-specific register dictionary.
- `dumpSP()`: prints a backend-specific stack dump.
- `LR()`: returns the link register for the active backend.
- `PC()`: returns the current program counter.
- `setReg(reg, value)`: queues or writes a register value; accepts string names (`"R0"`, `"X0"`, `"PC"`, `"LR"`, `"SP"`) or Unicorn constants.
- `getReg(reg)`: reads a backend register; accepts string names or Unicorn constants.
- `mem_map(address: int, size: int, perms: int = UC_PROT_ALL)`: maps memory in the Unicorn engine.
- `mem_read(address: int, length: int)`: reads bytes from emulated memory.
- `mem_hexdump(address: int, length: int)`: pretty-prints a memory region using `Library.utils.hexdump()`.
- `mem_write(address, data: bytes)`: writes bytes to emulated memory (accepts symbol addresses).
- `read_int` / `write_int` / `read_u8` / `read_u16` / `read_u32` / `read_u64` / `write_u8` / `write_u16` / `write_u32` / `write_u64`: typed integer memory accessors.
- `read_cstring(address, max_len=256)` / `write_cstring(address, text)`: NUL-terminated string helpers.
- `mem_dump_file(address, length, path)` / `mem_load_file(address, path, offset=0, length=None)` / `mem_hash(address, length, algo="sha256")` / `mem_compare(address, path, offset=0, length=None)`: direct file I/O and cryptographic/byte verification.
- `format_hexdump(address, length)` / `format_sp(length=0x50)`: structured text/word formatters for memory and stack.

Examples:

```python
a.setReg(UC_ARM64_REG_X0, label)
a.setReg(UC_ARM64_REG_X1, 16)
a.setReg(UC_ARM64_REG_X2, out)
a.setReg(UC_ARM64_REG_X3, 16)
```

```python
# From examples/decompress.py
reg = a.getReg(UC_ARM_REG_R0)
data = a.mem_read(0x300000, 0x3C070)
print(data.hex())
```

```python
a.showData("B", 0xFFFFFFFFE013A000, 0x100)
a.showRegs()
```

```python
var.set(a.regs_to_string())
# a.dumpSP()
# a.mem_hexdump(0x20030, 0x100)
```

### `BinjaEmu`

`__init__(arch: str, mode: str = "", options=None, stack=0xF000000, ssize=3, coloring=False)`

Binary Ninja backed variant of `Emu`. It opens a BN view, rebases it, and copies section bytes into the emulator.

- `set_filename(filename, base, offset, length=None)`: opens the file in Binary Ninja, rebases it to `base`, and maps each section into emulator memory. The current implementation ignores `offset` and `length`.
- `get_bytes(address, length)`: reads bytes directly from the Binary Ninja view.

Example from `examples/netgear_telnet760.py`:

```python
a = BinjaEmu(arch="arm", mode="arm", stack=0x200000, options={"vfp": True}, coloring=True)
a.set_filename(filename="/path/to/telnetenable", base=0x56555000, offset=0)
```

### `IdaEmu`

`__init__(arch: str, mode: str = "", options=None, stack=0xF000000, ssize=3, coloring=False)`

IDA-backed variant of `Emu`. It reads the current IDA segments, imports enabled IDA breakpoints, and optionally colors executed instructions.

- `eFunc(address=None, retAddr=None, args=None, force=False)`: if `address` is omitted, starts at the current cursor. If `retAddr` is omitted, tries to infer it from the first xref to the containing function. Unless `force=True`, execution starts at the containing function start.
- `get_bytes(address, length)`: reads bytes directly from the IDA database.
- `eBlock(codeStart=None, codeEnd=None)`: if omitted, uses the current IDA selection range, then emulates that block and prints registers.

Examples:

```python
# From examples/huawei_whitebox.py
a = IdaEmu(arch="arm", mode="thumb", stack=0x100000, options={"vfp": False})
a.setData(0x100000, b"\x00" * 0x20000, True)
a.setMemoryFileData(filename, 0x0, 0x0, 0x10000)
```

```python
# From examples/fdt1.py
a = IdaEmu(arch="aarch64", stack=0x4000000, options={"vfp": False})
a.eFunc(0x5700, 0xF968, [])
```

## Trace and Breakpoint Support (`Library/architecture.py`)

### `TraceOptions`

Bitmask constants used by `setTrace()` and related helpers:

- `TRACE_OFF = 0`: disable tracing.
- `TRACE_DATA_READ = 1`: trace memory reads.
- `TRACE_DATA_WRITE = 2`: trace memory writes.
- `TRACE_CODE = 4`: trace disassembly for executed instructions.
- `TRACE_PC = 8`: print the PC as execution advances.
- `TRACE_PC_TO_FILE = 16`: append PCs to the file set with `setTraceFilename()`.

Example:

```python
a.setTrace(
    TraceOptions.TRACE_CODE
    | TraceOptions.TRACE_DATA_READ
    | TraceOptions.TRACE_DATA_WRITE
)
```

Compatibility aliases exported by `emulator.py`:

- `TRACE_OFF`
- `TRACE_DATA_READ`
- `TRACE_DATA_WRITE`
- `TRACE_CODE`
- `TRACE_PC`
- `TRACE_PC_TO_FILE`

### `BreakType`

Internal constant holder used by `BreakHandler` and `architecture.hook_code()`:

- `JUMP = 1`
- `READ = 2`
- `WRITE = 3`
- `CODE = 4`

### `BreakHandler`

`add(breaktype: int, address, **args)`

Builds the small descriptor objects consumed by `break_n_jump()`, `break_n_read()`, `break_n_write()`, and `break_n_run_code()`. End users usually call those higher-level helpers instead of calling `BreakHandler.add()` directly.

### `architecture`

This is the low-level backend base class. Most user code talks to `Emu`, which forwards many methods here.

- `__init__(logger, emu)`: initializes backend bookkeeping, trace state, and breakpoint storage.
- `set_breakpoints(breakpoints)`: stores breakpoint addresses for `hook_code()`.
- `dumpRegs()`: abstract register-dump hook implemented by concrete backends.
- `dumpSP(length=0x50)`: abstract stack-dump hook implemented by concrete backends.
- `LR()`: abstract link-register accessor.
- `PC()`: abstract PC accessor.
- `setData(address, data, init=False)`: appends a deferred memory initialization entry.
- `map(address, size)`: convenience wrapper that calls `self.emu.memory.mem_map()`.
- `setReg(reg, value)`: queues a register write to be applied during backend initialization.
- `getReg(reg)`: reads a backend register from the active engine.
- `showRegs(*regs)`: prints the selected register values.
- `readStack(fmt, count)`: reads `count` entries from the current stack pointer using a `struct` format and returns `(address, value)` pairs.
- `getstring(addr)`: reads a NUL-terminated UTF-8 string from emulated memory, up to 256 bytes.
- `skip_func(address, name: str = "", retval=0)`: backend version of `Emu.skip_func()`.
- `break_n_jump(from_address: int, to_address: int)`: backend version of `Emu.break_n_jump()`.
- `break_n_read(address: int, register: int, length: int = None, register_length: int = None, name: str = "")`: backend version of `Emu.break_n_read()`.
- `break_n_write(address: int, register: int = None, offset: int = None, data: (int, bytes) = None, name: str = "")`: backend version of `Emu.break_n_write()`.
- `break_n_run_code(address: int, func)`: backend version of `Emu.break_n_run_code()`.
- `addTrace(logInfo)`: appends a string to the in-memory trace buffer.
- `setTraceOptions(traceoptions: TraceOptions)`: replaces the trace bitmask directly.
- `setTraceFilename(filename: str)`: stores the PC trace output path and removes an existing file.
- `setTrace(opt)`: ORs trace flags into the current mask, or clears tracing when `opt == TRACE_OFF`.
- `showTrace()`: prints the current trace log.
- `writeTrace(filename)`: writes the current trace log to a file.
- `mem_read(address=0, length=0)`: reads emulated memory and returns a `bytearray`, or `None` on failure.
- `mem_write(address: int = 0, data: (bytes, int) = 0)`: writes emulated memory. Integer inputs are converted to little-endian words matching `self.step`.
- `mem_map(address=0, size=0, perms=UC_PROT_ALL)`: maps memory directly in Unicorn.
- `reg_write(reg_id, value)`: writes a Unicorn register.
- `reg_read(reg_id)`: reads a Unicorn register.
- `getData(fmt, addr, count=1, label=None)`: returns a formatted representation of memory decoded with a `struct` format.
- `showData(fmt, addr, count=1, label=None)`: prints the output of `getData()`.
- `showDump(addr, count=1, label=None)`: prints a plain byte dump of a memory region.
- `initEngine()`: creates the Unicorn engine, applies architecture options like VFP or FP/SIMD, and runs `initData()`.
- `reset()`: discards the Unicorn engine.
- `initData()`: abstract data-initialization hook expected to be provided by the owning `Emu`.
- `set_disablePatchedBytes(isDisable=True)`: tells the IDA-backed loader whether to ignore patched bytes.
- `hook_code(uc, address, size, user_data)`: central execution hook that performs tracing, breakpoint handling, skip logic, call replacement, and break-handler dispatch.
- `hook(address, func, argc, balance=False)`: installs an alternate Python implementation for a call target.
- `skip(address: int)`: marks one instruction address to be skipped.
- `stop()`: stops the Unicorn engine.

## Architecture-specific Backends

These classes are normally created by `Emu`, but they are public and can be instantiated directly if you need backend-only control.

### `arm` (`Library/arm.py`)

- `__init__(mode: str = "thumb", options=None, coloring=False, emu=None, logger=None)`: configures Unicorn ARM or Thumb mode, register IDs, step size, and pack format.
- `cpsr(regval)`: decodes CPSR bits and returns `(N, Z, C, V, Q)`.
- `dumpSP(length=0x50)`: prints 32-bit stack words.
- `LR()`: returns `UC_ARM_REG_LR`.
- `PC()`: returns `UC_ARM_REG_PC`.
- `dumpRegs()`: returns a dictionary for `R0` through `R12`, `SP`, `PC`, `LR`, and decoded CPSR bits.

### `aarch64` (`Library/aarch64.py`)

- `__init__(mode: str = "aarch64", options=None, coloring=False, emu=None, logger=None)`: configures the AArch64 backend and merges default options `{"fp_simd": False, "pointer_auth": False}` with user overrides.
- `initEngine()`: creates the engine and optionally enables ARMv8 pointer authentication support when `options["pointer_auth"]` is true.
- `dumpSP(length=0x50)`: prints 32-bit chunks from the AArch64 stack.
- `dumpRegs()`: returns a dictionary covering `X0` through `X29`, `SP`, `FP`, `PC`, and `LR`.
- `LR()`: returns `UC_ARM64_REG_LR`.
- `PC()`: returns `UC_ARM64_REG_PC`.

### `mips` (`Library/mips.py`)

- `__init__(mode: str = "32le", options=None, coloring=False, emu=None, logger=None)`: configures the MIPS backend, endianness, step size, and register assignments.
- `dumpSP(length=0x50)`: prints 32-bit stack words from `SP`.
- `LR()`: returns `UC_MIPS_REG_RA`.
- `dumpRegs()`: returns a dictionary for the general-purpose MIPS registers and `SP`, `GP`, `PC`, and `LR`.

### `x86` (`Library/x86.py`)

- `__init__(mode: str = "32", options=None, coloring=False, emu=None, logger=None)`: intended to configure 16-bit, 32-bit, or 64-bit x86 mode and set the calling convention register list for x86-64.
- `dumpRegs()`: returns a register dictionary for the active x86 mode and includes decoded `eflags` for 64-bit mode.

Current implementation note:

- `Library/x86.py` checks `self.mode` instead of the `mode` argument in the `32` and `64` branches, so those branches do not initialize correctly without a code fix. The older x86 examples in this repository are therefore not reliable as current API examples.

## Memory Helpers (`Library/memory.py`)

### `memrange`

`__init__(start, end: int = None, access: str = None, value: int = None, func=None)`

Defines a memory-monitoring rule:

- `start`: single address or range start.
- `end`: optional range end. If omitted, the rule targets a single address.
- `access`: `"R"` or `"W"` for single-address value patching.
- `value`: value to inject when the single-address access rule matches.
- `func`: callback used for ranged hooks. Callback signature is `func(uc, access, address, size, value, pc)`.

Examples:

```python
# From examples/fdt1.py
a.set_mem_hook(memrange(start=0x327D0134, access="R", value=0x40))
```

```python
# From examples/5g_da2.py
mr = memrange(start=0x10000000, end=0x12000000, func=handle_regs)
a.set_mem_hook(mr)
```

### `alignAddr`

`alignAddr(addr)`

Rounds `addr` down to the nearest 4 KiB page boundary.

### `Memory`

Public but mostly internal helper used by `Emu`.

- `__init__(emu: architecture, stack: int = 0xF000000, stacksize: int = 0x10000, arch: str = "", logger=None)`: stores the backend, stack placement, mapped ranges, and lazy file-data callback.
- `hook_monitor_mem(uc, access, address, size, value, user_data)`: handles trace logging, single-address value injection, ranged callbacks, and dead-loop detection for repeated accesses.
- `set_mem_hook(memoryrange: memrange)`: appends a new `memrange`.
- `merge_memory_areas(mappings)`: merges overlapping `(start, length)` tuples and returns a compact list.
- `mem_map(address, length)`: maps memory and records the mapping in `self.mapped`.
- `initStackAndArgs(RA, args, DisablePatchRA)`: maps the stack if needed, sets `SP`, writes the return address, and places function arguments into registers and then onto the stack according to the backend convention.
- `hook_mem_invalid(uc, access, address, size, value, user_data)`: auto-maps missing pages and, when available, backfills them from the original file image through `getOriginData()`.

## ELF Parsing Helpers (`Library/elf.py`)

`Library/elf.py` also defines enum-style constant containers used by the parser: `ei_class_2e`, `ei_data_e`, `ei_version_e`, `ei_osabi_e`, `e_type`, `e_machine`, `p_type_e`, `p_flags`, `s_name`, `s_type`, and `s_flags`.

### `structhelper_io`

Utility reader around `BytesIO`.

- `__init__(data: BytesIO = None, direction="little")`: stores the stream and default byte order.
- `setdata(data, offset=0)`: replaces the stream and resets the read offset.
- `qword(direction=None)`: reads one 8-byte integer.
- `dword(direction=None)`: reads one 4-byte integer.
- `dwords(dwords=1, direction=None)`: reads a list of 4-byte integers.
- `short(direction=None)`: reads one 2-byte integer.
- `shorts(shorts, direction=None)`: reads a list of 2-byte integers.
- `bytes(rlen=1)`: reads raw bytes. When `rlen == 1`, returns the single byte as an integer.
- `string(rlen=1)`: reads raw bytes and returns them unchanged.
- `getpos()`: returns the current stream position.
- `seek(pos)`: seeks to `pos`.

### `elf`

Helper used by `Emu.set_filename()` to interpret ELF program headers and build memory layouts.

- `__init__(indata, filename, logger, emu)`: parses ELF headers and builds `self.memorylayout` when the input is a valid ELF image.
- `getfileoffset(offset)`: converts a virtual address into a file offset using the parsed load segments.
- `getvirtaddr(fileoffset)`: converts a file offset back into a virtual address.
- `getbaseaddr(offset)`: returns the base virtual address of the load segment that contains `offset`.
- `parse_programentry(dat)`: decodes one program-header entry from raw bytes.
- `parse()`: parses the ELF header, program headers, and section headers, then returns `(header, pentry, sentry)`.

No current script under `examples/` calls `structhelper_io` or `elf` directly; they are used indirectly through `set_filename()`.

## Utility Helpers (`Library/utils.py`)

### `bcolors`

Simple ANSI color constant holder used for terminal output formatting.

### `recover`

`recover(a)`

Converts a byte sequence into a printable string, replacing non-ASCII bytes with a colored `.` marker.

### `Logger`

- `__init__(logger=None, emu=None)`: stores the logger widget or console target.
- `print(*args)`: prints to stdout when no GUI logger is configured. When an emulator is active, it prefixes output with `LR(...)` and `PC(...)`. When a Tk widget logger is present, it appends text into that widget.
- `set_logger(logger=None, emu=None)`: replaces the logger target and owning emulator.

### `hexdump`

`hexdump(offset, data, cols=80)`

Prints a colored 16-byte-per-line dump with an ASCII gutter.

No current script calls `recover()` or `hexdump()` directly. `hexdump()` is used indirectly by `Emu.mem_hexdump()`.

## Example Index

Run the Goya example with the bundled preloader and the `pycryptodomex` package installed.

```bash
python examples/preloader_goya.py
```

These examples take their inputs as command-line arguments. Use `--help` for the expected image or filesystem.

```bash
python examples/decompress.py firmware.bin compressed_input.bin
python examples/huawei_brom.py kirin990_brom.bin
python examples/mt6833_brom.py mt6833_brom.bin
python examples/pc_emu.py FTLibMtkCore.dll windows_x86_rootfs
```

The Kirin example stops when the BootROM reaches its download wait. The Windows example requires Qiling and the DLL build matching its hook addresses.

The most useful current examples for the documented API are:

- `examples/5g_da2.py`: `Emu`, `set_filename`, `setData`, `set_mem_hook`, `break_n_read`, `hook`, `eFunc`, `showRegs`
- `examples/decompress.py`: `hook`, `break_n_run_code`, `setMemoryFileData`, `mem_read`, `mem_write`, `showTrace`
- `examples/fdt1.py`: `IdaEmu`, `memrange`, `skip`, `skip_func`, `break_n_jump`, `setTrace`, `showData`
- `examples/netgear_telnet760.py`: `BinjaEmu`

## RPC Server (`emu_rpc`) & Unified MCP (`emu-mcp`)

In addition to the Python API, the framework includes a Unix/TCP JSON-RPC daemon (`emu-rpc`) and a unified MCP server (`emu-mcp`) that share the same `EmuContext` and command handlers:

- **Daemon & CLI**: `emu-rpc start --project my_firmware --detach`, followed by `load-profile`, `batch`, `context-*`, `snapshot-*`, `trap-func`/`resume-trap`, `inspect`, `mem-dump-file`/`mem-hash`, etc. See `SKILL.md` for the full command reference.
- **MCP (`mcp_server.py`)**: exposes `emu_load_profile`, `emu_rpc_call`, `emu_rpc_batch`, `emu_rpc_commands`, and `emu_inspect` alongside backward-compatible `emu_create`, `emu_call`, `emu_list_methods`, `emu_list_sessions`, and `emu_close`.
- **Standalone example**: run `python3 examples/ai_rpc_workflow.py` to exercise profiles, CP15/AArch64 sysreg shadowing, vtables, trap-and-resume, snapshots, and multi-context RPC batching without external binaries.

### Starting the Server

```bash
pip install -e .
emu-rpc start --project my_firmware --arch arm --mode arm --detach
```

### Protocol

Newline-delimited JSON over Unix domain socket:

```json
{"id": "1", "cmd": "mem_read", "args": {"address": "0x1000", "length": 16}}
{"id": "1", "ok": true, "result": {"address": 4096, "length": 16, "data": "deadbeef..."}}
```

### CLI

All documented API methods are available as `emu-rpc <command>` subcommands. See `SKILL.md` for the full command reference.

### Python Client

```python
from emu_rpc.client import send_request
from emu_rpc.session import socket_path_for_project

sock = socket_path_for_project("my_firmware")
resp = send_request(sock, "dumpRegs", {})
print(resp["result"]["regs"])
```
