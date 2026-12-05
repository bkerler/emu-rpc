# AGENTS.md — emu-rpc

Agent-focused guidance for developing and extending the emu_rpc RPC server.

## Project Overview

`emu-rpc` is a JSON-RPC daemon that exposes the `emu_rpc` emulation framework over a Unix domain socket. It is wire-format compatible with `ida-rpc` and `ghidra-rpc`.

```
┌─────────────┐      Unix Socket       ┌──────────────────────────────┐
│  LLM agent  │  ──── JSON/newline ──→ │  emu-rpc daemon              │
│  (via CLI)  │  ←── JSON/newline ───  │  (Python + Unicorn engine)   │
└─────────────┘                        └──────────────────────────────┘
```

## Repository Layout

| Path | Purpose |
|------|---------|
| `emu_rpc/cli.py` | Click-based CLI (`emu-rpc` command) |
| `emu_rpc/client.py` | Unix socket client + error types |
| `emu_rpc/daemon.py` | Daemon lifecycle (`start`, `stop`, `restart`) |
| `emu_rpc/session.py` | Session persistence (JSON state files) |
| `emu_rpc/server/main.py` | JSON-line socket server, handler registry |
| `emu_rpc/server/context.py` | `EmuContext` — wraps emulator, register resolution |
| `emu_rpc/server/tools/` | Command handlers |

### Tools Modules

| Module | Commands |
|--------|----------|
| `lifecycle.py` | `create`, `load`, `setup`, `reset`, `close`, `status`, `list_methods` |
| `execution.py` | `eFunc`, `step`, `emulate`, `eBlock`, `eUntilAddress`, `stop` |
| `memory.py` | `mem_read`, `mem_write`, `mem_map`, `mem_hexdump`, `setData`, `get_bytes`, `setMemoryFileData`, `set_filename`, `showData` |
| `registers.py` | `getReg`, `setReg`, `dumpRegs`, `showRegs`, `regs_to_string`, `PC`, `LR`, `dumpSP` |
| `hooks.py` | `skip_func`, `hook_sequence`, `hook_sequence_status`, `record_calls`, `record_calls_status`, `break_n_jump`, `break_n_read`, `break_n_write`, `skip`, `set_mem_hook` |
| `trace.py` | `setTrace`, `setTraceFilename`, `showTrace`, `writeTrace` |

## Development Environment

- Python >= 3.10
- `pip install -e .` to install in development mode
- Entry points: `emu-rpc` (CLI), `emu-rpcd` (daemon)

### Installing / Updating

```bash
pip install -e /path/to/emu_rpc
```

## Adding a New Command

1. Create handler in `emu_rpc/server/tools/<module>.py`
2. Call `register_handler("cmd_name", _handler)`
3. Import module in `emu_rpc/server/tools/__init__.py`
4. Add CLI passthrough in `emu_rpc/cli.py`

## Wire Protocol
Run Unix-socket RPC queries outside the sandbox. For a session started with
`emu-rpc-codex`, the TCP transport works inside its loopback-enabled sandbox.

Request (one JSON line, newline-terminated):

```json
{"id": "uuid", "cmd": "mem_read", "args": {"address": "0x1000", "length": 16}}
```

Response (one JSON line):

```json
{"id": "uuid", "ok": true, "result": {"address": 4096, "length": 16, "data": "deadbeef..."}}
```

## Session & Socket Paths

- Socket path: `/tmp/emu-rpc-<hash>.sock` where hash = SHA256(binary path)[:8]
- Session file: `.emu-rpc-<hash>.json` next to the binary

## Testing

```bash
pytest tests/test_emu_rpc_protocol.py -v
pytest tests/test_emu_rpc_integration.py -v
```

`test_emu_rpc_integration.py` requires `unicorn` and uses `preloader_cci_k57pv1.bin`.

## Common Pitfalls

- **Register names are case-insensitive** but must match the architecture (e.g., `R0` for ARM, `X0` for AArch64).
- **Bytes are hex-encoded** in JSON. Pass `"deadbeef"` for raw bytes.
- **Addresses accept hex strings or ints**.
- **`setReg` queues register writes**. They are applied when the engine is created (first `setup` or `eFunc`).
- **Missing `register_handler` call** — handler exists but is never dispatched.
- **Missing module import in `__init__.py`** — module loads fine but `register_all_tools()` never imports it.
