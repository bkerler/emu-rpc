# SKILL.md — emu-rpc

How to use `emu-rpc` as an emulation skill inside an agent workflow.

## What This Skill Provides

Direct, structured access to the `emu_rpc` Unicorn-based emulation framework over a local socket. Every command returns JSON — no screen scraping, no MCP protocol overhead. Works in both interactive and automation modes.

## When to Use This Skill

- You need to **emulate** ARM, AArch64, x86, or MIPS code.
- You need to **load binaries**, map memory, read/write registers, and intercept execution.
- You need to **trace** memory accesses and instruction execution.
- You are working in an **automation pipeline** or **multi-agent system**.

## What is required for this Skill
- Run Unix-socket RPC queries outside the sandbox. `emu-rpc-codex` starts a
  loopback TCP session whose RPC commands can run inside the sandbox.

## Quick Start Workflow

### 1. Start the Daemon

```bash
# Start with a binary
emu-rpc start /path/to/binary --arch arm --mode arm --detach

# Or start without a binary and load later
emu-rpc start --project my_project --detach
```

### 2. Create an Emulator

```bash
emu-rpc create --project my_project --arch arm --mode arm
```

### 3. Load Binary and Map Memory

```bash
emu-rpc setMemoryFileData /path/to/binary 0x0 --project my_project
emu-rpc mem-map 0x100000 0x10000 --project my_project
```

### 4. Set up Data and Registers

```bash
emu-rpc setData 0x100000 aabbccdd --project my_project
emu-rpc setReg R0 0x100000 --project my_project
```

### 5. Emulate

```bash
emu-rpc eFunc --address 0x1000 --ret-addr 0x2000 --args '[0,1,2]' --project my_project
emu-rpc step --count 5 --project my_project
```

### 6. Inspect State

```bash
emu-rpc dumpRegs --project my_project
emu-rpc mem-read 0x100000 32 --project my_project
```

## Command Reference for Agents

### Lifecycle

| Command | Args | Description |
|---------|------|-------------|
| `start [binary] [--project] [--arch] [--mode] [--detach]` | | Start daemon |
| `stop --project` | | Stop daemon |
| `status --project` | | Check health |
| `create --arch --mode --stack --stacklen [--options JSON]` | | Create emulator instance; backend options include ARM VFP/SIMD controls |
| `load --filename --base --offset --length` | | Load file via set_filename |
| `setup --stop-addr --args --disable-patch-ra` | | Initialize engine |
| `reset` | | Reset engine |
| `close` | | Destroy emulator instance |

### Execution

| Command | Args | Description |
|---------|------|-------------|
| `eFunc --address --ret-addr --args` | | Emulate function |
| `step --count --timeout --stop-addr` | | Step instructions |
| `emulate --start-addr --stop-addr --timeout --count [--max-steps]` | | Run until stop address or an executed-instruction limit |
| `eBlock --code-start --code-end` | | Emulate block |
| `eUntilAddress --start-addr --stop-addr --args --timeout --count` | | Run until address |
| `stop-emu` | | Stop emulation |

### Memory

| Command | Args | Description |
|---------|------|-------------|
| `mem-read <address> <length>` | | Read bytes (hex output) |
| `mem-write <address> <hex-data>` | | Write bytes |
| `mem-map <address> <size> [--perms]` | | Map memory |
| `mem-hexdump <address> <length>` | | Hexdump memory |
| `setData <address> <data> [--init]` | | Queue/init memory data |
| `get-bytes <address> <length>` | | Read from backing file |
| `setMemoryFileData <filename> <base> [--offset] [--size]` | | Queue file data |
| `set-filename <filename> <base> [--offset] [--length]` | | Load ELF or raw file |
| `showData <fmt> <addr> [--count]` | | Decode memory with struct |

### Registers

| Command | Args | Description |
|---------|------|-------------|
| `getReg <reg>` | | Read register (name or constant) |
| `setReg <reg> <value>` | | Write register |
| `dumpRegs` | | Dump all registers |
| `showRegs` | | Print registers |
| `regs-to-string` | | Get formatted register string |
| `PC` | | Get program counter |
| `LR` | | Get link register |
| `dumpSP` | | Dump stack |

### Hooks & Breakpoints

| Command | Args | Description |
|---------|------|-------------|
| `skip-func <address> [--name] [--retval]` | | Skip function with return value |
| `hook-sequence <address> <actions-json> [--argc] [--repeat-last]` | | Install a bounded, declarative function replacement |
| `hook-sequence-status <address>` | | Inspect scripted hook invocation/action counts |
| `record-calls <address> [--argc] [--max-events] [--capture JSON]` | | Capture function-entry registers and optionally a bounded memory snapshot while native code continues unchanged |
| `record-calls-status <address>` | | Retrieve the bounded call trace and dropped-event count |
| `break-n-jump <from> <to>` | | Redirect PC |
| `break-n-read <address> <register> [--length] [--name]` | | Read breakpoint |
| `break-n-write <address> [--register] [--offset] [--data] [--name]` | | Write breakpoint |
| `skip <address>` | | Skip instruction |
| `set-mem-hook <start> [--end] [--access] [--value]` | | Memory watch/inject |

### Trace

| Command | Args | Description |
|---------|------|-------------|
| `setTrace <opt>` | | Set trace flags (names or bitmask) |
| `setTraceFilename <filename>` | | Set trace output file |
| `showTrace` | | Print trace buffer |
| `writeTrace <filename>` | | Write trace buffer to file |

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

## Troubleshooting

| Symptom | Fix |
|---------|-----|
| `DaemonNotRunning` | Run `emu-rpc start --project ... --detach` |
| `Unknown register` | Use register name (e.g., `R0`, `X0`, `EAX`) |
| `Invalid instruction` | Check architecture/mode matches binary |
