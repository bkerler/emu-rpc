# SKILL.md — emu-rpc

How to use `emu-rpc` as an emulation skill inside an agent workflow.

## What This Skill Provides

Direct, structured access to the `emu_rpc` Unicorn-based emulation framework over a local Unix/TCP socket (CLI) or Streamable HTTP MCP (`emu-mcp`). Every command returns structured JSON — including hexdumps, register dumps, stack dumps, disassembly, trace logs, hook telemetry, and post-mortem inspection.

## When to Use This Skill

- You need to **emulate** ARM, AArch64, x86, or MIPS bare-metal/firmware code.
- You need to **boot multi-stage chains** (e.g., ARM32 PBL -> AArch64 loader) inside one daemon with named contexts and snapshots.
- You need to **drive interactive protocols** (Sahara, Firehose, Fastboot, UART) using yielding traps, channels, or declarative `hook-sequence` scripts.
- You need to **dump, hash, or compare** large memory regions directly to/from disk without flooding LLM context with hex.

## What is required for this Skill
- Run Unix-socket RPC queries outside the sandbox. `emu-rpc-codex` starts a
  loopback TCP session whose RPC commands can run inside the sandbox.

## Quick Start Workflow

### 1. Start the Daemon

```bash
emu-rpc start --project my_project --detach
```

### 2. Load a Declarative Profile (or Create Manually)

```bash
# Recommended for firmware/BootROM targets: one call sets arch, regions, ROM, symbols, stubs, sysregs
emu-rpc load-profile board_profile.json --auto-setup --project my_project

# Or step-by-step / via batch:
emu-rpc create --project my_project --arch arm --mode arm \
  --options '{"vfp": true, "sysreg_mode": "shadow", "sysregs": {"MPIDR": 1091555376}}' \
  --on-unmapped fault
emu-rpc map-region 0xF8000000 0x80000 --name boot_ram --project my_project
emu-rpc load /path/to/rom.bin --base 0xFC010000 --project my_project
emu-rpc load-symbols symbols.json --project my_project
emu-rpc skip-funcs '["timer_init","cache_flush"]' --retval 0 --project my_project
emu-rpc setup --stop-addr -1 --project my_project
```

### 3. Snapshot, Emulate, and Inspect

```bash
emu-rpc snapshot-save booted --project my_project
emu-rpc emulate --start-addr vec_reset --stop-addr -1 --max-steps 600000 --project my_project
emu-rpc inspect --project my_project
```

### 4. Interactive Protocol Loop (Trap & Resume)

```bash
emu-rpc trap-func 0xF8003414 --name op_send --argc 2 \
  --capture '{"address_arg": 0, "length_arg": 1, "max_length": 256}' --project my_project
emu-rpc emulate --start-addr sahara_main --stop-addr -1 --max-steps 500000 --project my_project
# Inspect trap.capture.data, push response bytes to channel or guest RAM, then:
emu-rpc resume-trap --retval 48 --stop-addr -1 --max-steps 500000 --project my_project
```

### 5. Multi-Stage Context Hand-off & File Verification

```bash
emu-rpc load-profile aarch64_loader.json --context loader --auto-setup --project my_project
emu-rpc copy-mem --from default --to loader --src 0xF800C000 --dst 0xF800C000 --length 0x41350 --project my_project
emu-rpc mem-dump-file 0xFC010000 0x20000 /tmp/rom_dump.bin --project my_project
emu-rpc mem-compare 0xFC010000 /path/to/rom.bin --project my_project
```

## Command Reference for Agents

All address arguments accept hex/decimal integers **or** loaded symbol expressions (`sahara_main`, `entry+0x10`). Pass `"context": "<name>"` in any JSON-RPC `args` dict to target a specific context.

### Lifecycle, Profiles, Contexts & Snapshots

| Command | Description |
|---------|-------------|
| `start [binary] [--project] [--arch] [--mode] [--detach]` | Start daemon |
| `stop --project` / `status --project` / `list` | Manage daemon lifecycle |
| `create --arch --mode --stack --stacklen [--options JSON] [--on-unmapped] [--context]` | Create emulator instance (`options` supports `vfp`, `fp_simd`, `pointer_auth`, `sysreg_mode`, `sysregs`) |
| `load-profile <profile.json> [--context] [--auto-setup]` | Load declarative board/target profile in one call |
| `batch <commands.json-or-string> [--continue-on-error]` | Execute multiple RPC commands atomically in one round-trip |
| `load <filename> [--base] [--offset] [--length]` | Load ELF or raw binary via `set_filename` |
| `setup [--stop-addr] [--args JSON] [--disable-patch-ra]` | Initialize Unicorn engine and stack |
| `reset` / `close` | Reset or destroy active emulator |
| `context-create <name>` / `context-select <name>` / `context-list` / `context-delete <name>` | Manage named multi-stage contexts inside one daemon |
| `copy-mem --from <ctx> --to <ctx> --src <addr> [--dst <addr>] --length <len>` | Copy memory directly between two contexts |
| `snapshot-save <name>` / `snapshot-restore <name>` / `snapshot-list` / `snapshot-delete <name>` | Save/restore CPU context + mapped memory + shadow sysregs |
| `load-symbols <path>` / `list-symbols [--prefix]` / `resolve-symbol <expr>` | Manage and query the symbol table |

### Execution & Inspection

| Command | Description |
|---------|-------------|
| `emulate --start-addr --stop-addr [--timeout] [--count] [--max-steps] [--include-regs] [--include-disasm]` | Run until stop address, trap, fault, or step budget (returns structured telemetry) |
| `eFunc --address [--ret-addr] [--args JSON] [--max-steps]` | Emulate function and return result + execution telemetry |
| `step [--count] [--timeout] [--stop-addr]` | Step instructions |
| `resume-trap [--retval] [--stop-addr] [--max-steps]` | Return from a yielding `trap-func` hook and continue execution |
| `eBlock` / `eUntilAddress` / `stop-emu` | Block/range execution and cancellation |
| `inspect [--disasm-count] [--stack-bytes] [--log-tail]` | One-shot post-mortem snapshot (PC/LR symbols, regs, stack, disasm, traps, sysregs, unmapped events, hook counts, logs) |
| `disasm [--address] [--count]` | Disassemble instructions around PC or address (Capstone) |
| `sysreg-state` | Inspect ARM CP15 / AArch64 shadowed system registers and write history |
| `get-logs [--tail]` | Retrieve captured emulator log lines |

### Memory & File I/O

| Command | Description |
|---------|-------------|
| `map-region <start> <size> [--name] [--perms]` | Map zero-initialized pages safely without wiping ROM overlays or colliding with stack |
| `mem-regions` | List mapped Unicorn regions with names and permissions |
| `mem-read <addr> <len>` / `mem-write <addr> <hex>` / `mem-map <addr> <size>` | Raw hex memory operations |
| `mem-hexdump <addr> <len>` / `showData <fmt> <addr> [--count]` | Return structured hexdump or struct-decoded data in JSON |
| `read-int <addr> [--width 1\|2\|4\|8] [--byteorder] [--signed]` / `write-int <addr> <val>` | Typed integer reads/writes |
| `read-cstring <addr> [--max-len]` / `write-cstring <addr> <text>` | NUL-terminated string reads/writes |
| `mem-dump-file <addr> <len> <path>` / `mem-load-file <addr> <path> [--offset] [--length]` | Direct disk I/O without hex-in-context overhead |
| `mem-hash <addr> <len> [--algo]` / `mem-compare <addr> <path> [--offset] [--length]` | SHA-256 hashing and diff verification against host files |
| `set-unmapped-policy <auto_map\|fault\|log_and_map>` / `unmapped-events [--clear]` | Control and inspect invalid memory accesses |
| `setData` / `get-bytes` / `setMemoryFileData` / `set-filename` | Deferred initialization and file-backed helpers |

### Registers

| Command | Description |
|---------|-------------|
| `getReg <reg>` / `setReg <reg> <value>` | Read/write register by name (`R0`, `X0`, `PC`, `LR`, `SP`, `RAX`, etc.) |
| `dumpRegs` / `showRegs` / `regs-to-string` | Structured and formatted register dumps |
| `PC` / `LR` / `dumpSP` | PC/LR (with symbols) and structured stack words |

### Hooks, VTables, Traps, Channels & Trace

| Command | Description |
|---------|-------------|
| `skip-func <addr> [--name] [--retval]` | Replace single function with fixed return value |
| `skip-funcs <targets-json> [--retval]` | Bulk-stub a list of symbols/addresses or `{target: retval}` map |
| `create-vtable <table_addr> <sentinel_base> <entries-json> [--ptr-cell] [--slots]` | Build a synthetic pointer table and bind sentinel offsets to retvals or traps |
| `trap-func <addr> [--name] [--argc] [--capture JSON]` | Pause emulation on call and return structured args + memory/cstring capture |
| `hook-sequence <addr> <actions-json> [--argc] [--repeat-last] [--capture-args]` | Declarative function hook (`write`, `copy`, `stream_copy`, `fill`, `assert`, `write_reg`, `channel_read`, `channel_write`, `blob_copy`, action `stop`) |
| `hook-sequence-status <addr>` | Inspect scripted hook counters and errors |
| `record-calls <addr> [--argc] [--max-events] [--capture JSON]` | Non-intrusive call recorder (supports `bytes`/`cstring`, `address_arg`/`sp_offset`, `stop_on_hit`, `uart_char_arg`) |
| `record-calls-status <addr>` / `hooks-summary` | Retrieve recorder events or all hook hit counts |
| `channel-push <name> <hex>` / `channel-pop <name> [--max-len]` / `channel-status` | Manage named FIFO byte queues for hooks |
| `blob-load <name> <path>` | Load host file into daemon memory for `blob_copy` hooks |
| `break-n-jump` / `break-n-read` / `break-n-write` / `skip` / `set-mem-hook` | Breakpoints, skips, and address-scoped memory watches |
| `setTrace` / `setTraceFilename` / `showTrace` / `writeTrace` | Tracing controls (`showTrace` returns trace lines in JSON) |

## JSON Response Structure

Every successful response:

```json
{
  "id": "<uuid>",
  "ok": true,
  "result": { ... }
}
```

Every error response:

```json
{
  "id": "<uuid>",
  "ok": false,
  "error": "ValueError",
  "message": "..."
}
```

## Environment Variables

| Variable | Purpose |
|----------|---------|
| `EMU_RPC_PROJECT` | Default `--project` path |
| `EMU_RPC_TRANSPORT` | Force `unix` or `tcp` transport |

## Troubleshooting

| Symptom | Fix |
|---------|-----|
| `DaemonNotRunning` | Run `emu-rpc start --project ... --detach` |
| `Unknown register` | Use register name (e.g., `R0`, `X0`, `EAX`) |
| `Invalid instruction` | Check arch/mode, or enable `options={"sysreg_mode": "shadow"}` for bare-metal CP15/MRS/MSR |
| `UC_ERR_READ_UNMAPPED` | Run `emu-rpc inspect` and `emu-rpc mem-regions`, or use `map-region` / `set-unmapped-policy log_and_map` |
