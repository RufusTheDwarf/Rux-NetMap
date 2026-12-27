"""Execution of locally installed tools: argument vectors only, bounded and cancellable."""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from ruxnetmap.core.errors import ToolError
from ruxnetmap.core.text import clean_block

# Variables able to redirect a tool to attacker-supplied scripts or libraries.
_UNSAFE_ENV = {"NMAPDIR", "LD_PRELOAD", "LD_LIBRARY_PATH", "LUA_INIT", "LUA_PATH", "LUA_CPATH",
               "WIRESHARK_PLUGIN_DIR", "WIRESHARK_CONFIG_DIR", "WIRESHARK_EXTCAP_DIR",
               "PYTHONSTARTUP", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH"}


@dataclass(frozen=True, slots=True)
class ToolResult:
    returncode: int
    stdout: bytes
    stderr: str
    seconds: float
    timed_out: bool = False
    cancelled: bool = False

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out and not self.cancelled


def find_tool(name: str, extra: Sequence[Path] = ()) -> Path | None:
    """Absolute path of an installed program. The current directory is never searched."""
    if sys.platform == "win32":
        name = name if name.lower().endswith(".exe") else name + ".exe"
    entries = [p for p in os.environ.get("PATH", "").split(os.pathsep) if p and Path(p).is_absolute()]
    # An explicit directory in the name stops shutil.which from adding the current directory.
    for folder in [*map(Path, entries), *extra]:
        found = shutil.which(str(folder / name))
        if found:
            return Path(found)
    return None


def safe_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k.upper() not in _UNSAFE_ENV}
    env["LC_ALL"] = "C.UTF-8" if sys.platform.startswith("linux") else "C"
    env["LANG"] = env["LC_ALL"]
    return env


def run_tool(argv: Sequence[str | Path], *, timeout: float, cancel: threading.Event | None = None,
             on_stdout: Callable[[bytes], object] | None = None, stdin: bytes | None = None,
             max_output: int = 64 << 20, cwd: Path | None = None) -> ToolResult:
    """Run one program without a shell. Output goes to on_stdout or is collected up to a limit."""
    args = [str(a) for a in argv]
    if not args or not Path(args[0]).is_absolute():
        raise ToolError("External programs are only started from an absolute path.")
    if any("\0" in a for a in args):
        raise ToolError("Invalid argument for an external program.")
    options: dict = {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, "cwd": cwd, "env": safe_env(),
                     "stdin": subprocess.PIPE if stdin is not None else subprocess.DEVNULL}
    if sys.platform == "win32":
        options["creationflags"] = subprocess.CREATE_NO_WINDOW
    else:
        options["start_new_session"] = True
    started = time.monotonic()
    try:
        process = subprocess.Popen(args, **options)
    except OSError as exc:
        raise ToolError("{name} could not be started ({error}).",
                        name=Path(args[0]).name, error=exc.strerror or exc) from exc

    collected: list[bytes] = []
    errors: list[bytes] = []
    failure: list[BaseException] = []
    abandoned = threading.Event()
    size = 0

    def read_stdout() -> None:
        nonlocal size
        assert process.stdout is not None
        while chunk := process.stdout.read1(65536):  # type: ignore[attr-defined]
            if abandoned.is_set():
                process.stdout.close()   # The next write ends a program that signals cannot reach.
                return
            if failure:
                continue  # Drain the pipe so the process can end.
            try:
                size += len(chunk)
                if on_stdout is not None:
                    on_stdout(chunk)
                elif size > max_output:
                    raise ToolError("{name} produced more output than expected.", name=Path(args[0]).name)
                else:
                    collected.append(chunk)
            except BaseException as exc:
                failure.append(exc)

    def read_stderr() -> None:
        assert process.stderr is not None
        kept = 0
        while chunk := process.stderr.read1(16384):  # type: ignore[attr-defined]
            if kept < 262_144:
                errors.append(chunk)
                kept += len(chunk)

    readers = [threading.Thread(target=t, daemon=True) for t in (read_stdout, read_stderr)]
    for thread in readers:
        thread.start()
    if stdin is not None:
        assert process.stdin is not None
        try:
            process.stdin.write(stdin)
            process.stdin.close()
        except OSError:
            pass  # The program ended early. Its exit code tells the rest.

    timed_out = cancelled = False
    while True:
        try:
            process.wait(0.05)
            break
        except subprocess.TimeoutExpired:
            if failure:
                _terminate(process)
                break
            if cancel is not None and cancel.is_set():
                cancelled = True
            elif time.monotonic() - started > timeout:
                timed_out = True
            if cancelled or timed_out:
                _terminate(process)
                break
    if process.poll() is None:
        abandoned.set()
    for thread in readers:
        thread.join(5)
    if failure:
        raise failure[0]
    return ToolResult(process.returncode if process.returncode is not None else -1, b"".join(collected),
                      clean_block(b"".join(errors).decode("utf-8", "replace")),
                      time.monotonic() - started, timed_out, cancelled)


def _terminate(process: subprocess.Popen) -> None:
    def deliver(force: bool) -> None:
        try:
            if sys.platform == "win32":
                process.kill() if force else process.terminate()
            else:
                os.killpg(process.pid, signal.SIGKILL if force else signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            # An elevated child (pkexec, sudo) belongs to another user.
            try:
                process.kill() if force else process.terminate()
            except OSError:
                pass

    deliver(False)
    try:
        process.wait(3)
    except subprocess.TimeoutExpired:
        deliver(True)
        try:
            process.wait(3)
        except subprocess.TimeoutExpired:
            pass
