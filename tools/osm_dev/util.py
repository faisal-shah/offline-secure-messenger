"""Shared helpers for the OSM developer CLI: output, subprocesses, ports, state."""
from __future__ import annotations

import os
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Sequence


class ToolError(RuntimeError):
    """Expected user-facing tooling failure."""


class Color:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    CYAN = "\033[36m"


def color_enabled() -> bool:
    if os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("TERM") == "dumb":
        return False
    return sys.stdout.isatty()


def _paint(text: str, *codes: str) -> str:
    if not color_enabled() or not codes:
        return text
    return "".join(codes) + text + Color.RESET


def bold(text: str) -> str:
    return _paint(text, Color.BOLD)


def dim(text: str) -> str:
    return _paint(text, Color.DIM)


def info(text: str) -> None:
    print(f"{_paint('•', Color.CYAN)} {text}")


def ok(text: str) -> None:
    print(f"{_paint('✓', Color.GREEN)} {text}")


def warn(text: str) -> None:
    print(f"{_paint('!', Color.YELLOW)} {text}")


def error(text: str) -> None:
    print(f"{_paint('✗', Color.RED)} {text}", file=sys.stderr)


def detail(text: str) -> None:
    print(f"  {dim(text)}")


def print_cmd(cmd: Sequence[str]) -> str:
    return shlex.join(str(x) for x in cmd)


def which(name: str) -> str | None:
    return shutil.which(name)


def run_command(
    cmd: Sequence[str | os.PathLike[str]],
    *,
    cwd: Path | str | None = None,
    env: dict[str, str] | None = None,
    check: bool = True,
    capture: bool = False,
    timeout: float | None = None,
    echo: bool = False,
) -> subprocess.CompletedProcess[str]:
    args = [str(c) for c in cmd]
    if echo:
        detail(f"$ {print_cmd(args)}")
    try:
        result = subprocess.run(
            args,
            cwd=str(cwd) if cwd is not None else None,
            env=env,
            text=True,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.STDOUT if capture else None,
            timeout=timeout,
        )
    except FileNotFoundError as exc:
        raise ToolError(f"Command not found: {args[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise ToolError(f"Timed out after {timeout}s: {print_cmd(args)}") from exc
    if check and result.returncode != 0:
        if capture and result.stdout:
            print(result.stdout, end="" if result.stdout.endswith("\n") else "\n")
        raise ToolError(
            f"Command failed (exit {result.returncode}): {print_cmd(args)}"
        )
    return result


def local_sdl_pkgconfig() -> Path | None:
    candidate = Path.home() / "opt" / "sdl2" / "lib" / "pkgconfig"
    return candidate if (candidate / "sdl2.pc").is_file() else None


def build_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Environment with local SDL2/pkg-config prefixes visible to CMake/tests."""
    env = os.environ.copy()
    pkg_dirs: list[str] = []
    local_pc = local_sdl_pkgconfig()
    if local_pc is not None:
        pkg_dirs.append(str(local_pc))
    if env.get("PKG_CONFIG_PATH"):
        pkg_dirs.append(env["PKG_CONFIG_PATH"])
    if pkg_dirs:
        env["PKG_CONFIG_PATH"] = ":".join(pkg_dirs)

    local_lib = Path.home() / "opt" / "sdl2" / "lib"
    if local_lib.is_dir():
        ld_paths = [str(local_lib)]
        if env.get("LD_LIBRARY_PATH"):
            ld_paths.append(env["LD_LIBRARY_PATH"])
        env["LD_LIBRARY_PATH"] = ":".join(ld_paths)

    if extra:
        env.update(extra)
    return env


def state_root() -> Path:
    override = os.environ.get("OSM_DEV_STATE_DIR")
    root = Path(override) if override else Path(f"/tmp/osm-dev-{os.getuid()}")
    if root.is_symlink():
        raise ToolError(f"State directory must not be a symlink: {root}")
    if root.exists():
        st = root.stat()
        if not root.is_dir() or st.st_uid != os.getuid():
            raise ToolError(f"State directory is not owned by this user: {root}")
    else:
        root.mkdir(parents=True, mode=0o700, exist_ok=True)
    try:
        root.chmod(0o700)
    except OSError:
        pass
    return root


def utc_stamp() -> str:
    return time.strftime("%Y%m%d-%H%M%S", time.gmtime())


def format_bytes(size: int) -> str:
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KiB"
    return f"{size / (1024 * 1024):.2f} MiB"


def tcp_listening(port: int) -> bool:
    """Return True if a TCP socket is listening on port without connecting.

    Do not use connect() to probe GDB servers such as OpenOCD: OpenOCD treats
    every TCP connection as a GDB client and accepts only one at a time, so a
    probe would lock out the real GDB session.
    """
    for proc_file in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = Path(proc_file).read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if len(fields) < 4 or fields[3] != "0A":
                continue
            try:
                _, port_hex = fields[1].rsplit(":", 1)
                if int(port_hex, 16) == port:
                    return True
            except (ValueError, IndexError):
                continue
    return False


def port_open(port: int, host: str = "127.0.0.1", timeout: float = 0.15) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        return sock.connect_ex((host, port)) == 0
    except OSError:
        return False
    finally:
        sock.close()


def pick_free_ports(
    count: int, start: int = 19200, end: int = 19209
) -> list[int]:
    free = [p for p in range(start, end + 1) if not port_open(p)]
    if len(free) < count:
        raise ToolError(
            f"Need {count} free TCP ports in {start}-{end}, found {len(free)}"
        )
    return free[:count]


def pick_free_port(preferred: int, search_end: int | None = None) -> int:
    if not port_open(preferred):
        return preferred
    if search_end is None:
        search_end = preferred + 10
    for port in range(preferred + 1, search_end + 1):
        if not port_open(port):
            return port
    raise ToolError(
        f"No free TCP port between {preferred} and {search_end}"
    )


def verify_port_available(port: int, label: str = "port") -> None:
    if not 1 <= port <= 65535:
        raise ToolError(f"Invalid {label} {port}: expected 1-65535")
    if port_open(port):
        raise ToolError(
            f"{label.capitalize()} {port} is already in use. "
            "Stop the other process or choose another port."
        )


def wait_for_port(port: int, timeout: float = 8.0, proc: subprocess.Popen | None = None) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if port_open(port):
            return True
        if proc is not None and proc.poll() is not None:
            return False
        time.sleep(0.05)
    return port_open(port)


def proc_cmdline(pid: int) -> str:
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return ""
    return raw.replace(b"\0", b" ").decode(errors="replace").strip()


def proc_alive(pid: int) -> bool:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return False
    # Field 3 is state; zombies count as not running.
    tail = stat.rsplit(")", 1)[-1].strip().split()
    return bool(tail) and tail[0] != "Z"


def terminate_process_group(pid: int, pgid: int | None = None, timeout: float = 3.0) -> bool:
    """Stop a process group we launched. Returns True if something was stopped."""
    if not proc_alive(pid):
        return False
    group = pgid or pid
    try:
        os.killpg(group, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            return False
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not proc_alive(pid):
            return True
        time.sleep(0.05)
    try:
        os.killpg(group, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    return True


def tail_file(path: Path, lines: int = 20) -> str:
    if lines <= 0:
        try:
            content = path.read_text(errors="replace")
        except OSError:
            return ""
        return "\n".join(content.splitlines()[-lines:])
    try:
        with path.open("rb") as handle:
            handle.seek(0, os.SEEK_END)
            pos = handle.tell()
            data = b""
            newlines = 0
            while pos > 0 and newlines <= lines:
                step = min(8192, pos)
                pos -= step
                handle.seek(pos)
                chunk = handle.read(step)
                data = chunk + data
                newlines += chunk.count(b"\n")
    except OSError:
        return ""
    text = data.decode("utf-8", errors="replace")
    return "\n".join(text.splitlines()[-lines:])


def parse_version(text: str) -> tuple[int, ...]:
    match = re.search(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?", text)
    if not match:
        return ()
    return tuple(int(g) for g in match.groups(default="0"))
