"""Start a Codex session with loopback RPC available inside its sandbox."""

import os
import sys


def main() -> None:
    os.execvp(
        "codex",
        [
            "codex",
            "--sandbox",
            "workspace-write",
            "-c",
            "sandbox_workspace_write.network_access=true",
            "-c",
            'features.network_proxy={enabled=true,domains={"127.0.0.1"="allow"}}',
            "-c",
            'shell_environment_policy.set.EMU_RPC_TRANSPORT="tcp"',
            *sys.argv[1:],
        ],
    )
