# emu_rpc

Unicorn-based bare-metal and firmware emulation framework with a Python API, Unix/TCP JSON-RPC daemon (`emu-rpc`), and unified MCP server (`emu-mcp`).

## Highlights

- **Clean Python API**: `from emu_rpc import Emu, TraceOptions, memrange` — supports named registers (`emu.getReg("R0")`), symbolic addresses (`"sahara_main+0x10"`), typed memory reads/writes (`read_u32`, `read_cstring`), safe zero-mapped regions (`map_region`), bulk stubbing (`skip_funcs`), synthetic vtables (`create_vtable`), and declarative board profiles (`Emu.from_profile`).
- **Bare-metal ready**: Built-in ARM32 CP15 and AArch64 `MRS`/`MSR` system-register shadowing (`options={"sysreg_mode": "shadow" | "skip"}`), configurable unmapped-memory policy (`on_unmapped="auto_map" | "fault" | "log_and_map"`), and targeted Unicorn `begin`/`end` code & memory hooks for near-native JIT speed.
- **AI & RPC friendly**:
  - `load-profile`, `batch`, and multi-context daemons (`context-create`, `copy-mem`)
  - Yielding trap hooks (`trap-func` / `resume-trap`) + host FIFO channels and file blobs
  - CPU + RAM snapshots (`snapshot-save` / `snapshot-restore`)
  - File-backed memory I/O & SHA-256 verification (`mem-dump-file`, `mem-load-file`, `mem-hash`, `mem-compare`)
  - Single-call post-mortem state inspection (`inspect`, `disasm`, `hooks-summary`, `sysreg-state`)
  - Unified MCP server (`emu-mcp`) exposing the full `emu_rpc` command suite

## Installation

```bash
pip install -e .
```

See [SKILL.md](SKILL.md) for the agent/CLI reference, [doc/api.md](doc/api.md) for the Python API reference, and [examples/ai_rpc_workflow.py](examples/ai_rpc_workflow.py) for a self-contained walkthrough.

## Codex sandbox setup

Install with `pip install -e .`, then run `emu-rpc-codex` from this project
directory to start a new Codex session. The launcher selects loopback TCP and
permits only `127.0.0.1` command networking in the workspace-write sandbox.
Run `emu-rpc` commands normally in that session. Append Codex options to
`emu-rpc-codex` when needed.

Stop an existing Unix-socket daemon for a project before starting it in the
TCP session. The transport refuses to open the same project while its Unix
socket is present. Sessions using the default Unix transport still require
outside-sandbox execution.
