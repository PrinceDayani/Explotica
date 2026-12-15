"""Spawning child `python -m explotica` scans — one correct way for every UI.

The web dashboard, TUI and daemon all run scans as child processes. Each used
to call subprocess.run(capture_output=True) with an inherited stdin and the
parent's encoding, which produced three bugs at once:

  * cp1252 pipe  → child crashed on spinner glyphs and lost its JSON
  * inherited stdin + captured stdout → the child's "Type 'I AM AUTHORIZED'"
    prompt was invisible and the scan hung until timeout (or stole the TUI's
    keystrokes)
  * blocking run() kept no handle → scans could not be stopped

spawn_scan() fixes all three: UTF-8 env, stdin=DEVNULL (the caller must
obtain authorization itself and pass --yes), and a Popen handle in its own
process group so terminate_scan() can stop the whole tree.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
from typing import Optional, Sequence

from .stdio import child_env


def scan_command(argv: Sequence[str]) -> list[str]:
    """Full command line for a child scan with the given explotica args."""
    return [sys.executable, "-m", "explotica", *argv]


def spawn_scan(argv: Sequence[str], *, env_extra: Optional[dict] = None,
               cwd: Optional[str] = None) -> subprocess.Popen:
    """Start a child scan. stdout/stderr are piped (bytes), stdin is closed."""
    kwargs: dict = {}
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True
    return subprocess.Popen(
        scan_command(argv),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=child_env(env_extra),
        cwd=cwd,
        **kwargs,
    )


def terminate_scan(proc: subprocess.Popen, grace_s: float = 5.0) -> None:
    """Ask a child scan to stop (graceful first, then kill). Never raises."""
    if proc.poll() is not None:
        return
    try:
        if os.name == "nt":
            # CTRL_BREAK reaches the child's process group → its graceful
            # shutdown handler writes partial results.
            proc.send_signal(signal.CTRL_BREAK_EVENT)
        else:
            os.killpg(proc.pid, signal.SIGINT)
    except (OSError, ValueError, AttributeError):
        pass
    try:
        proc.wait(timeout=grace_s)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        if os.name == "nt":
            proc.kill()
        else:
            os.killpg(proc.pid, signal.SIGKILL)
    except (OSError, ProcessLookupError):
        pass


def run_scan_blocking(argv: Sequence[str], *, timeout: Optional[float] = None,
                      env_extra: Optional[dict] = None) -> tuple[int, str, str]:
    """Run a child scan to completion. Returns (returncode, stdout, stderr).

    On timeout the child is terminated and returncode is -1.
    """
    proc = spawn_scan(argv, env_extra=env_extra)
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        terminate_scan(proc)
        out, err = proc.communicate()
        return (-1, out.decode("utf-8", "replace"),
                err.decode("utf-8", "replace") + "\nscan timed out")
    return (proc.returncode, out.decode("utf-8", "replace"),
            err.decode("utf-8", "replace"))
