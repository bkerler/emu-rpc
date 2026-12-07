# AGENTS.md — emu-rpc

Agent-focused guidance for developing and extending the `emu_rpc` framework, RPC daemon, CLI, and MCP server.

## Project Overview

`emu-rpc` exposes the Unicorn-based emulation framework over three aligned interfaces:

1. **Python API**: `from emu_rpc import Emu, TraceOptions, memrange`
2. **CLI + JSON-RPC daemon (`emu-rpc` / `emu-rpcd`)**: newline-delimited JSON over Unix domain socket or loopback TCP, wire-format compatible with `ida-rpc` and `ghidra-rpc`.
3. **MCP server (`emu-mcp`)**: Streamable HTTP MCP server backed by the same `EmuContext` and `dispatch_command` registry (`emu_rpc_call`, `emu_rpc_batch`, `emu_inspect`, `emu_load_profile`, plus legacy `emu_create`/`emu_call`).

```
┌─────────────┐      Unix / TCP / MCP      ┌──────────────────────────────┐
│  LLM agent  │  ──── JSON/newline ──→     │  emu-rpc daemon / emu-mcp    │
│ (CLI / MCP) │  ←── JSON/newline ───      │  (EmuContext + Unicorn)      │
└─────────────┘                            └──────────────────────────────┘
```

## Repository Layout

| Path | Purpose |
|------|---------|
| `emulator.py` | `Emu`, `IdaEmu`, `BinjaEmu` facade, targeted hook dispatch, profiles, snapshots, inspection |
| `Library/architecture.py` | Base Unicorn backend, `hook_code`, `trap_func`, `hook_counts` |
| `Library/memory.py` | `Memory`, `memrange`, `map_missing_pages`, unmapped policies, scoped range hooks |
| `Library/registers.py` | Shared register-name resolution (`resolve_reg_name`, ARM/AArch64 GPR mapping) |
| `Library/sysregs.py` | Bare-metal ARM32 CP15 & AArch64 `MRS`/`MSR` shadow/skip engine (`SysRegModel`) |
| `emu_rpc/cli.py` | Click-based CLI (`emu-rpc` command) |
| `emu_rpc/client.py` | Socket client + auto-restart |
| `emu_rpc/daemon.py` | Daemon lifecycle (`start`, `stop`, `restart`) |
| `emu_rpc/session.py` | Session persistence (JSON state files) |
| `emu_rpc/server/main.py` | Socket server, `dispatch_command`, `batch` runner, per-call `context` routing |
| `emu_rpc/server/context.py` | Multi-context `EmuContext`, symbol-aware `resolve_address`, shared register resolution |
| `emu_rpc/server/tools/` | Modular RPC command handlers |
| `mcp_server.py` | Unified MCP server backed by `emu_rpc` handlers |

### Tools Modules

| Module | Commands |
|--------|----------|
| `lifecycle.py` | `create`, `load_profile`, `load`, `setup`, `reset`, `close`, `status`, `list_methods`, `context_create`, `context_select`, `context_list`, `context_delete`, `copy_mem`, `snapshot_save`, `snapshot_restore`, `snapshot_list`, `snapshot_delete`, `load_symbols`, `list_symbols`, `resolve_symbol` |
| `execution.py` | `eFunc`, `step`, `emulate`, `resume_trap`, `eBlock`, `eUntilAddress`, `stop_emu`, `inspect`, `disasm`, `sysreg_state`, `get_logs` |
| `memory.py` | `mem_read`, `mem_write`, `mem_map`, `map_region`, `mem_regions`, `mem_hexdump`, `setData`, `get_bytes`, `setMemoryFileData`, `set_filename`, `showData`, `read_int`, `write_int`, `read_cstring`, `write_cstring`, `mem_dump_file`, `mem_load_file`, `mem_hash`, `mem_compare`, `set_unmapped_policy`, `unmapped_events` |
| `registers.py` | `getReg`, `setReg`, `dumpRegs`, `showRegs`, `regs_to_string`, `PC`, `LR`, `dumpSP` |
| `hooks.py` | `skip_func`, `skip_funcs`, `create_vtable`, `trap_func`, `hooks_summary`, `channel_push`, `channel_pop`, `channel_status`, `blob_load`, `hook_sequence`, `hook_sequence_status`, `record_calls`, `record_calls_status`, `break_n_jump`, `break_n_read`, `break_n_write`, `skip`, `set_mem_hook` |
| `trace.py` | `setTrace`, `setTraceFilename`, `showTrace`, `writeTrace` |

## Development Environment

- Python >= 3.10
- `pip install -e .` to install in development mode
- Entry points: `emu-rpc` (CLI), `emu-rpcd` (daemon), `emu-rpc-codex`, `emu-mcp`

## Adding a New Command

1. Create handler in `emu_rpc/server/tools/<module>.py`
2. Call `register_handler("cmd_name", _handler)`
3. Import module in `emu_rpc/server/tools/__init__.py`
4. Add CLI passthrough in `emu_rpc/cli.py`
5. Note: `mcp_server.py` automatically exposes all registered handlers through `emu_rpc_call` and `emu_rpc_batch`.

## Wire Protocol

Run Unix-socket RPC queries outside the sandbox. For a session started with
`emu-rpc-codex`, the TCP transport works inside its loopback-enabled sandbox.

Request (one JSON line, newline-terminated):

```json
{"id": "uuid", "cmd": "mem_read", "args": {"context": "pbl", "address": "rom_base+0x10", "length": 16}}
```

Batch request:

```json
{"id": "uuid", "cmd": "batch", "args": {"commands": [{"cmd": "PC", "args": {}}, {"cmd": "inspect", "args": {}}]}}
```

## Testing & Quality Gates

```bash
python3 -m pytest -q
```

Key enforced suites:
- `tests/test_docstrings.py`: every class and function/method in `emulator.py` and `Library/*.py` must have a docstring with a `Usage:` section.
- `tests/test_static_quality.py`: no mutable literal defaults, no bare `except:`, no `assert False` in core modules.
- `tests/test_ai_ergonomics.py`: profiles, sysregs, vtables, traps, snapshots, channels, multi-context, batch, and unified MCP.
- `tests/test_emu_rpc_protocol.py` & `tests/test_emu_rpc_integration.py`: wire protocol and real binary integration.

## Common Pitfalls

- **Register names are case-insensitive** and work in both Python (`emu.getReg("R0")`) and RPC (`"R0"`, `"X0"`, `"PC"`, `"LR"`, `"SP"`).
- **Addresses accept ints, hex strings, or loaded symbols** (`"sahara_main"`, `"entry+0x10"`).
- **Targeted hooks**: when tracing/coloring is off, `Emu` installs address-scoped `UC_HOOK_CODE` and `UC_HOOK_MEM_*` hooks for speed; keep `Emu._register_targeted_code_hook` notified if adding new PC-hook tables to `architecture`.
- **Never return only `{"status": "ok"}` for inspection commands**: return structured data in JSON so remote/AI callers don't rely on daemon stdout.
