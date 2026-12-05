# emu_rpc
Emulation Framework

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
