"""Multi-device simulation session manager (simulators + web companion)."""
from __future__ import annotations

import fcntl
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from . import REPO_ROOT
from .build import ensure_sim
from .util import (
    Color,
    ToolError,
    bold,
    build_env,
    info,
    ok,
    pick_free_port,
    pick_free_ports,
    port_open,
    proc_alive,
    proc_cmdline,
    state_root,
    tail_file,
    terminate_process_group,
    verify_port_available,
    wait_for_port,
    warn,
)

SIM_PORT_START = 19200
SIM_PORT_END = 19209
WEB_PORT_DEFAULT = 8787
DEVICE_NAMES = ["Alice", "Bob", "Carol", "Dave", "Erin", "Frank"]


def session_path() -> Path:
    return state_root() / "session.json"


def load_session() -> dict[str, Any] | None:
    path = session_path()
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or data.get("version") != 1:
        return None
    return data


def save_session(session: dict[str, Any]) -> None:
    path = session_path()
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    try:
        tmp.write_text(json.dumps(session, indent=2))
        os.chmod(tmp, 0o600)
        tmp.replace(path)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


@contextmanager
def _session_start_lock() -> Iterator[None]:
    root = state_root()
    root.mkdir(parents=True, mode=0o700, exist_ok=True)
    lock_path = root / "session.lock"
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ToolError(
                "Another OSM dev session start is already in progress"
            ) from exc
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _process_expected(entry: dict[str, Any]) -> bool:
    hint = entry.get("cmdline_hint", "")
    pid = int(entry.get("pid", 0))
    if pid <= 0 or not proc_alive(pid):
        return False
    if not hint:
        return True
    return hint in proc_cmdline(pid)


def _stop_entries(entries: list[dict[str, Any]]) -> None:
    for entry in entries:
        pid = int(entry.get("pid", 0))
        if pid <= 0:
            continue
        name = entry.get("role", entry.get("slug", "process"))
        if not _process_expected(entry):
            if proc_alive(pid):
                warn(f"Skipping PID {pid} for {name} (command line changed)")
            continue
        terminate_process_group(pid, entry.get("pgid"))
        ok(f"Stopped {name}")


def _session_entries(session: dict[str, Any]) -> list[dict[str, Any]]:
    web = session.get("web")
    entries: list[dict[str, Any]] = []
    if isinstance(web, dict):
        entries.append(web)
    entries.extend(reversed(session.get("devices", [])))
    return entries


def _same_session(a: dict[str, Any], b: dict[str, Any]) -> bool:
    if a.get("id") and b.get("id"):
        return a.get("id") == b.get("id")
    return (a.get("created_at") == b.get("created_at") and
            a.get("ports") == b.get("ports"))


def _unlink_session_if_matches(expected: dict[str, Any]) -> bool:
    """Remove session.json only if it still represents `expected`. A newer
    session may have replaced it while we were stopping processes."""
    current = load_session()
    if current is None or _same_session(current, expected):
        try:
            session_path().unlink(missing_ok=True)
        except OSError:
            pass
        return current is not None
    return False


def stop_session(*, quiet: bool = False,
                 expected: dict[str, Any] | None = None) -> bool:
    on_disk = load_session()
    if expected is not None:
        if on_disk is not None and not _same_session(on_disk, expected):
            # A newer session replaced ours while we were exiting; stop only
            # the processes belonging to `expected` and leave the new session
            # (and its state file) untouched.
            if not quiet:
                info("Stopping previous OSM dev session…")
            _stop_entries(_session_entries(expected))
            return False
        session = on_disk or expected
        owned_file = on_disk is not None
    else:
        if not on_disk:
            if not quiet:
                info("No active OSM dev session.")
            # Clear only a still-unreadable/stale state file; never delete a
            # valid session written by another process in the meantime.
            if load_session() is None:
                try:
                    session_path().unlink(missing_ok=True)
                except OSError:
                    pass
            return False
        session = on_disk
        owned_file = True
    entries = _session_entries(session)
    if not quiet:
        info("Stopping OSM dev session…")
    _stop_entries(entries)
    if owned_file:
        _unlink_session_if_matches(session)
    if not quiet:
        ok("Session stopped. Device state is preserved (use --reset on ./dev up for clean state).")
    return True


def _check_display(headless: bool) -> None:
    if headless or os.environ.get("SDL_VIDEODRIVER"):
        return
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        raise ToolError(
            "No graphical display detected. Use './dev up --headless' to run the "
            "simulators without a window, or run from a desktop session."
        )


def _find_free_port_range(count: int, port_base: int | None) -> list[int]:
    if port_base is not None:
        if not (SIM_PORT_START <= port_base <= SIM_PORT_END):
            raise ToolError(
                f"--port-base must be between {SIM_PORT_START} and {SIM_PORT_END}"
            )
        ports = list(range(port_base, port_base + count))
        if ports[-1] > SIM_PORT_END:
            raise ToolError(
                f"{count} simulators from port {port_base} exceed {SIM_PORT_END}"
            )
        for port in ports:
            verify_port_available(port, "simulator port")
        return ports
    return pick_free_ports(count, SIM_PORT_START, SIM_PORT_END)


def _wait_web(url: str, expected_ports: list[int], timeout: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout
    api = url.rstrip("/") + "/api/devices"
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(api, timeout=1) as response:
                data = json.loads(response.read().decode())
            found = {int(d["port"]) for d in data.get("devices", [])}
            if set(expected_ports).issubset(found):
                return True
        except (OSError, urllib.error.URLError, ValueError, KeyError, json.JSONDecodeError):
            pass
        time.sleep(0.1)
    return False


def _make_env(headless: bool, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = build_env(extra)
    if headless:
        env["SDL_VIDEODRIVER"] = "dummy"
    return env


def start_session(
    *,
    count: int = 2,
    port_base: int | None = None,
    web_port: int | None = None,
    no_web: bool = False,
    no_build: bool = False,
    reset: bool = False,
    headless: bool = False,
    open_browser: bool = False,
    variant: str = "sim",
) -> dict[str, Any]:
    with _session_start_lock():
        return _start_session_locked(
            count=count, port_base=port_base, web_port=web_port,
            no_web=no_web, no_build=no_build, reset=reset, headless=headless,
            open_browser=open_browser, variant=variant,
        )


def _start_session_locked(
    *,
    count: int = 2,
    port_base: int | None = None,
    web_port: int | None = None,
    no_web: bool = False,
    no_build: bool = False,
    reset: bool = False,
    headless: bool = False,
    open_browser: bool = False,
    variant: str = "sim",
) -> dict[str, Any]:
    if not 1 <= count <= len(DEVICE_NAMES):
        raise ToolError(f"--count must be between 1 and {len(DEVICE_NAMES)}")
    if no_web and web_port is not None:
        raise ToolError("--web-port cannot be combined with --no-web")
    _check_display(headless)

    existing = load_session()
    if existing:
        info("Stopping previous session…")
        stop_session(quiet=True)

    binary = ensure_sim(variant, build=not no_build)

    root = state_root()
    devices_root = root / "devices"
    logs_dir = root / "logs"
    if reset and devices_root.exists():
        info(f"Resetting simulator state under {devices_root}")
        shutil.rmtree(devices_root)
    devices_root.mkdir(parents=True, mode=0o700, exist_ok=True)
    logs_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    for safe_dir in (devices_root, logs_dir, root):
        try:
            safe_dir.chmod(0o700)
        except OSError:
            pass
    if load_session() is not None:
        raise ToolError(
            "Another OSM dev session started while preparing this one; "
            "refusing to overwrite it"
        )
    # Only remove a stale/unreadable state file here; a valid session file
    # belongs to a concurrent starter and is never overwritten.
    try:
        session_path().unlink(missing_ok=True)
    except OSError:
        pass

    ports = _find_free_port_range(count, port_base)
    if no_web:
        chosen_web = None
    elif web_port is not None:
        if web_port in ports:
            raise ToolError(
                f"--web-port {web_port} conflicts with simulator TCP port "
                f"{web_port}; choose another port"
            )
        verify_port_available(web_port, "web port")
        chosen_web = web_port
    else:
        chosen_web = pick_free_port(WEB_PORT_DEFAULT)
        while chosen_web in ports:
            chosen_web = pick_free_port(chosen_web + 1)

    web_url = f"http://127.0.0.1:{chosen_web}/" if chosen_web else None
    sessions_entries: list[dict[str, Any]] = []
    started: list[dict[str, Any]] = []
    env = _make_env(headless, {"PYTHONUNBUFFERED": "1"})

    def spawn(entry: dict[str, Any], cmd: list[str], cwd: Path, log_path: Path) -> None:
        if entry.get("role") != "web":
            info(f"Starting {entry['name']} on TCP {entry['port']}…")
        with open(log_path, "w", encoding="utf-8") as log:
            try:
                os.chmod(log_path, 0o600)
            except OSError:
                pass
            proc = subprocess.Popen(
                cmd,
                cwd=str(cwd),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        entry["pid"] = proc.pid
        entry["pgid"] = proc.pid
        entry["log"] = str(log_path)
        started.append(entry)

    try:
        for idx in range(count):
            name = DEVICE_NAMES[idx]
            slug = name.lower()
            state_dir = devices_root / slug
            state_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
            try:
                state_dir.chmod(0o700)
            except OSError:
                pass
            port = ports[idx]
            log_path = logs_dir / f"{slug}.log"
            entry: dict[str, Any] = {
                "role": "sim",
                "name": name,
                "slug": slug,
                "port": port,
                "state_dir": str(state_dir),
                "cmdline_hint": binary.name,
            }
            spawn(
                entry,
                [str(binary), "--port", str(port), "--name", name],
                state_dir,
                log_path,
            )
            sessions_entries.append(entry)

        if web_url and chosen_web is not None:
            web_log = logs_dir / "web.log"
            web_entry: dict[str, Any] = {
                "role": "web",
                "name": "web",
                "port": chosen_web,
                "cmdline_hint": "run_local.py",
            }
            spawn(
                web_entry,
                [sys.executable, str(REPO_ROOT / "companion-app" / "run_local.py"),
                 "--port", str(chosen_web), "--no-open"],
                REPO_ROOT,
                web_log,
            )
            sessions_entries.append(web_entry)

        # Wait for simulator ports and fail early with log context.
        for entry in sessions_entries:
            if entry["role"] != "sim":
                continue
            if not wait_for_port(entry["port"], timeout=8.0):
                log = Path(entry["log"])
                tail = tail_file(log, 12)
                raise ToolError(
                    f"{entry['name']} did not open TCP {entry['port']}.\n"
                    f"Log: {log}\n{tail}"
                )

        if web_url and chosen_web is not None:
            if not _wait_web(web_url, ports, timeout=10.0):
                web_log = logs_dir / "web.log"
                tail = tail_file(web_log, 12)
                raise ToolError(
                    f"Web companion bridge did not become ready at {web_url}.\n"
                    f"Log: {web_log}\n{tail}"
                )
    except Exception:
        _stop_entries(list(reversed(started)))
        if load_session() is None:
            try:
                session_path().unlink(missing_ok=True)
            except OSError:
                pass
        raise

    session = {
        "version": 1,
        "id": uuid.uuid4().hex,
        "created_at": time.time(),
        "headless": headless,
        "web": (
            sessions_entries[-1] if web_url else None
        ),
        "devices": [e for e in sessions_entries if e["role"] == "sim"],
        "web_url": web_url,
        "ports": ports,
    }
    save_session(session)
    if open_browser and web_url and not headless:
        _open_browser(web_url)
    return session


def _open_browser(url: str) -> None:
    try:
        import webbrowser
        webbrowser.open(url)
    except Exception as exc:  # pragma: no cover - desktop integration
        warn(f"Could not open browser automatically: {exc}")


def print_session_summary(session: dict[str, Any]) -> None:
    print()
    print(bold("OSM dev session running"))
    if session.get("web_url"):
        print(f"  Web companion  {session['web_url']}")
    for dev in session.get("devices", []):
        print(
            f"  {dev['name']:<14} TCP {dev['port']}  "
            f"state: {dev['state_dir']}  log: {dev['log']}"
        )
    print()
    print("  Try the full flow:")
    print("    1. On each simulator: Generate Keypair → Continue → set/confirm PIN.")
    print("    2. In the web app click Pair, then approve 'Pair new host?' on the device.")
    print("    3. In the web app switch to Send and paste ciphertext between devices.")
    print()
    print("  Commands: ./dev status   ./dev logs -f   ./dev down")
    print("  State is preserved across runs; use './dev up --reset' for a fresh start.")


def _follower_thread(path: Path, label: str, stop: threading.Event, color: str) -> threading.Thread:
    def run() -> None:
        try:
            handle = path.open("r", encoding="utf-8", errors="replace")
        except OSError:
            return
        with handle:
            while not stop.is_set():
                line = handle.readline()
                if line:
                    prefix = f"[{label}] "
                    if sys.stdout.isatty():
                        prefix = color + prefix + Color.RESET
                    sys.stdout.write(prefix + line)
                    sys.stdout.flush()
                else:
                    stop.wait(0.15)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread


def run_foreground(session: dict[str, Any]) -> int:
    stop = threading.Event()
    previous = {}

    def handle_signal(signum, _frame):
        stop.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        previous[sig] = signal.signal(sig, handle_signal)

    streams: list[tuple[str, Path]] = []
    for dev in session.get("devices", []):
        streams.append((dev["slug"], Path(dev["log"])))
    web = session.get("web")
    if isinstance(web, dict):
        streams.append(("web", Path(web["log"])))
    colors = [Color.CYAN, Color.GREEN, Color.YELLOW, Color.BLUE, Color.BOLD, Color.DIM]
    threads = []
    for idx, (label, path) in enumerate(streams):
        threads.append(_follower_thread(path, label, stop, colors[idx % len(colors)]))

    print()
    print("Press Ctrl+C to stop the session.")
    try:
        while not stop.is_set():
            if not session_path().is_file():
                break
            procs = list(session.get("devices", [])) + (
                [session["web"]] if isinstance(session.get("web"), dict) else []
            )
            alive = [p for p in procs if _process_expected(p)]
            if not alive:
                warn("All session processes exited.")
                break
            stop.wait(0.25)
    except KeyboardInterrupt:
        stop.set()
    finally:
        stop.set()
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        stop_session(quiet=True, expected=session)
        for thread in threads:
            thread.join(timeout=0.5)
    return 0


def print_status() -> int:
    session = load_session()
    if not session:
        info("No active OSM dev session.")
        print("Start one with: ./dev up")
        return 0
    print(bold("OSM dev session"))
    web_url = session.get("web_url")
    if web_url:
        web_entry = session.get("web")
        alive = bool(web_entry and _process_expected(web_entry))
        api_ok = False
        if alive:
            try:
                with urllib.request.urlopen(web_url.rstrip("/") + "/api/devices", timeout=1) as r:
                    api_ok = r.status == 200
            except Exception:
                api_ok = False
        state = "running" if alive and api_ok else ("stale" if alive else "stopped")
        print(f"  Web companion  {web_url}  [{state}]")
    for dev in session.get("devices", []):
        alive = _process_expected(dev)
        tcp = port_open(dev["port"])
        state = "running" if alive and tcp else ("stale" if alive else "stopped")
        print(
            f"  {dev['name']:<14} TCP {dev['port']}  [{state}]  "
            f"pid {dev.get('pid', '?')}  log: {dev.get('log')}"
        )
        print(f"  {'':<14} state: {dev.get('state_dir')}")
    alive_any = any(_process_expected(d) for d in session.get("devices", []))
    if isinstance(session.get("web"), dict):
        alive_any = alive_any or _process_expected(session["web"])
    if not alive_any:
        warn("Session is stopped but its state file exists. Run './dev down' to clear it.")
    return 0


def _tail_logs(path: Path, lines: int) -> None:
    content = tail_file(path, lines)
    if content:
        print(content)


def show_logs(service: str | None = None, lines: int = 40, follow: bool = False) -> int:
    session = load_session()
    if not session:
        raise ToolError("No active OSM dev session. Start one with './dev up'.")
    available: dict[str, tuple[str, Path]] = {
        d["slug"]: (d["name"], Path(d["log"])) for d in session.get("devices", [])
    }
    if session.get("web"):
        available["web"] = ("web", Path(session["web"]["log"]))
    if service:
        key = service.lower()
        if key not in available:
            raise ToolError(
                f"Unknown log '{service}'. Available: {', '.join(sorted(available))}"
            )
        selected = {key: available[key]}
    else:
        selected = available

    if not follow:
        for key, (name, path) in selected.items():
            print(bold(f"--- {name} ({path}) ---"))
            _tail_logs(path, lines)
        return 0

    stop = threading.Event()
    threads = []
    colors = [Color.CYAN, Color.GREEN, Color.YELLOW, Color.BLUE, Color.BOLD, Color.DIM]
    for idx, (key, (_name, path)) in enumerate(selected.items()):
        threads.append(_follower_thread(path, key, stop, colors[idx % len(colors)]))

    def on_sig(_signum, _frame):
        stop.set()

    previous = {}
    for sig in (signal.SIGINT, signal.SIGTERM):
        previous[sig] = signal.signal(sig, on_sig)
    print("Following logs. Press Ctrl+C to stop.")
    try:
        while not stop.wait(0.5):
            pass
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        for thread in threads:
            thread.join(timeout=0.5)
    return 0


def run_single(
    *,
    variant: str = "sim",
    port: int = 19200,
    name: str = "",
    zoom: int | None = None,
    data_dir: str | None = None,
    reset: bool = False,
    no_build: bool = False,
    headless: bool = False,
) -> int:
    _check_display(headless)
    if not 1 <= port <= 65535:
        raise ToolError("--port must be between 1 and 65535")
    if zoom is not None and not 1 <= zoom <= 3:
        raise ToolError("--zoom must be between 1 and 3")
    binary = ensure_sim(variant, build=not no_build)
    workdir = Path(data_dir).expanduser().resolve() if data_dir else state_root() / "run"
    workdir.mkdir(parents=True, mode=0o700, exist_ok=True)
    try:
        workdir.chmod(0o700)
    except OSError:
        pass
    if reset:
        info(f"Resetting simulator state in {workdir}")
        for entry_name in (
            "osm_data.img", "device_root.bin", "device_clock.json", "sdcard", "screenshots",
        ):
            path = workdir / entry_name
            try:
                if path.is_dir() and not path.is_symlink():
                    shutil.rmtree(path)
                else:
                    path.unlink(missing_ok=True)
            except OSError:
                pass
    cmd = [str(binary), "--port", str(port)]
    if name:
        cmd += ["--name", name]
    if zoom:
        cmd += ["--zoom", str(zoom)]
    env = _make_env(headless)
    info(f"Launching {binary.relative_to(REPO_ROOT)} in {workdir} (port {port})")
    if variant == "ble":
        info("BlueZ BLE simulator: real peripheral mode via D-Bus")
    try:
        result = subprocess.run(cmd, cwd=str(workdir), env=env)
    except KeyboardInterrupt:
        return 130
    return result.returncode


def launch_cli(args: Any) -> int:
    session = start_session(
        count=args.count,
        port_base=args.port_base,
        web_port=args.web_port,
        no_web=args.no_web,
        no_build=args.no_build,
        reset=args.reset,
        headless=args.headless,
        open_browser=args.open,
    )
    print_session_summary(session)
    if args.detach:
        return 0
    return run_foreground(session)
