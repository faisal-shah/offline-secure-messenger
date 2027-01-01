"""ESP32-S3 firmware build, flash, JTAG, QEMU, and environment helpers."""
from __future__ import annotations

import grp
import os
import re
import select
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import REPO_ROOT
from .util import (
    ToolError,
    build_env,
    detail,
    error,
    format_bytes,
    info,
    ok,
    run_command,
    state_root,
    tail_file,
    tcp_listening,
    terminate_process_group,
    warn,
    which,
)

FIRMWARE_DIR = REPO_ROOT / "firmware"
UDEV_RULES_SRC = REPO_ROOT / "tools" / "udev" / "99-osm-esp32s3.rules"
UDEV_RULES_DST = Path("/etc/udev/rules.d/99-osm-esp32s3.rules")


@dataclass(frozen=True)
class IdfEnv:
    idf_path: Path
    tools_path: Path


@dataclass(frozen=True)
class UsbBoard:
    vid: str
    pid: str
    product: str
    serial: str
    busnum: str
    devnum: str


def find_idf() -> IdfEnv | None:
    env_path = os.environ.get("IDF_PATH")
    candidates: list[Path] = []
    if env_path:
        candidates.append(Path(env_path).expanduser())
    candidates += [
        Path.home() / "opt" / "esp-idf-v5.5.5",
        Path.home() / "esp" / "esp-idf",
        Path("/opt/esp-idf"),
    ]
    opt = Path.home() / "opt"
    if opt.is_dir():
        candidates.extend(sorted(opt.glob("esp-idf-v*"), reverse=True))
    idf_path = None
    for candidate in candidates:
        if (candidate / "export.sh").is_file() and (candidate / "tools" / "idf.py").is_file():
            idf_path = candidate.resolve()
            break
    if idf_path is None:
        return None

    tools_candidates: list[Path] = []
    if os.environ.get("IDF_TOOLS_PATH"):
        tools_candidates.append(Path(os.environ["IDF_TOOLS_PATH"]).expanduser())
    tools_candidates += [
        Path.home() / "opt" / "esp-idf-tools",
        Path.home() / ".espressif",
    ]
    tools_path = None
    for candidate in tools_candidates:
        if (candidate / "python_env").is_dir() and (candidate / "tools").is_dir():
            tools_path = candidate.resolve()
            break
    if tools_path is None:
        # Let export.sh report its own error if the layout is non-standard.
        tools_path = Path.home() / ".espressif"
    return IdfEnv(idf_path=idf_path, tools_path=tools_path)


def _idf_base_env(idf: IdfEnv) -> dict[str, str]:
    env = build_env()
    env["IDF_PATH"] = str(idf.idf_path)
    env["IDF_TOOLS_PATH"] = str(idf.tools_path)
    return env


def _idf_shell_command(
    idf: IdfEnv,
    body: str,
    args: list[str] | None = None,
    *,
    export_failure: str = '{ echo "ESP-IDF export.sh failed" >&2; exit 1; }',
) -> list[str]:
    script = (
        f'source "$1/export.sh" >/dev/null 2>&1 || {export_failure}; '
        f"{body}"
    )
    return ["bash", "-c", script, "osm-idf", str(idf.idf_path), *(args or [])]


def run_in_idf(
    argv: list[str],
    *,
    cwd: Path | None = None,
    capture: bool = False,
    check: bool = True,
    timeout: float | None = None,
    echo: bool = False,
) -> subprocess.CompletedProcess[str]:
    idf = find_idf()
    if idf is None:
        raise ToolError(
            "ESP-IDF v5.5.x not found. Expected ~/opt/esp-idf-v5.5.5 "
            "(or set IDF_PATH). Run './dev firmware doctor' for details."
        )
    env = _idf_base_env(idf)
    env.setdefault("PYTHONUNBUFFERED", "1")
    return run_command(
        _idf_shell_command(idf, 'shift; exec "$@"', argv),
        cwd=cwd or FIRMWARE_DIR,
        env=env,
        check=check,
        capture=capture,
        timeout=timeout,
        echo=echo,
    )


_IDF_PROBE_CACHE: dict[str, str] | None = None


def idf_probe(force: bool = False) -> dict[str, str] | None:
    global _IDF_PROBE_CACHE
    if _IDF_PROBE_CACHE is not None and not force:
        return _IDF_PROBE_CACHE or None
    idf = find_idf()
    if idf is None:
        _IDF_PROBE_CACHE = {}
        return None
    script = r'''
echo "IDF_VERSION=$(idf.py --version 2>&1 | tail -1)"
echo "IDF_PY=$(command -v idf.py || true)"
echo "GCC=$(command -v xtensa-esp32s3-elf-gcc || true)"
echo "GDB=$(command -v xtensa-esp32s3-elf-gdb || true)"
echo "OPENOCD=$(command -v openocd || true)"
echo "OPENOCD_VERSION=$(openocd --version 2>&1 | head -1 || true)"
echo "OPENOCD_SCRIPTS=${OPENOCD_SCRIPTS:-}"
echo "QEMU=$(command -v qemu-system-xtensa || true)"
echo "QEMU_VERSION=$(qemu-system-xtensa --version 2>&1 | head -1 || true)"
'''
    env = _idf_base_env(idf)
    try:
        result = run_command(
            _idf_shell_command(
                idf,
                script,
                export_failure='{ echo "EXPORT=FAIL"; exit 0; }',
            ),
            env=env,
            capture=True,
            timeout=45,
        )
    except ToolError:
        _IDF_PROBE_CACHE = {}
        return None
    info_map: dict[str, str] = {}
    for line in result.stdout.splitlines():
        if "=" in line:
            key, val = line.split("=", 1)
            info_map[key.strip()] = val.strip()
    if info_map.get("EXPORT") == "FAIL":
        _IDF_PROBE_CACHE = {}
        return None
    _IDF_PROBE_CACHE = info_map
    return info_map


def _read_text(path: Path) -> str:
    try:
        return path.read_text(errors="replace").strip()
    except OSError:
        return ""


def _usb_ancestors(path: Path) -> list[Path]:
    result = []
    current = path
    for _ in range(6):
        result.append(current)
        if current.parent == current:
            break
        current = current.parent
    return result


def find_usb_boards() -> list[UsbBoard]:
    boards: list[UsbBoard] = []
    root = Path("/sys/bus/usb/devices")
    if not root.is_dir():
        return boards
    for entry in sorted(root.iterdir()):
        vid = _read_text(entry / "idVendor").lower()
        pid = _read_text(entry / "idProduct").lower()
        if vid != "303a" or pid not in ("1001", "1002"):
            continue
        boards.append(
            UsbBoard(
                vid=vid,
                pid=pid,
                product=_read_text(entry / "product"),
                serial=_read_text(entry / "serial"),
                busnum=_read_text(entry / "busnum"),
                devnum=_read_text(entry / "devnum"),
            )
        )
    return boards


def usb_node_for(board: UsbBoard) -> Path | None:
    try:
        return Path(f"/dev/bus/usb/{int(board.busnum):03d}/{int(board.devnum):03d}")
    except ValueError:
        return None


def find_esp_ports() -> list[dict[str, str]]:
    ports: list[dict[str, str]] = []
    tty_root = Path("/sys/class/tty")
    if not tty_root.is_dir():
        return ports
    for tty in sorted(tty_root.glob("ttyACM*")):
        dev_link = tty / "device"
        if not dev_link.exists():
            continue
        vid = pid = ""
        for parent in _usb_ancestors(dev_link.resolve()):
            if not vid:
                vid = _read_text(parent / "idVendor").lower()
            if not pid:
                pid = _read_text(parent / "idProduct").lower()
            if vid and pid:
                break
        if vid == "303a" and pid in ("1001", "1002"):
            ports.append({"port": f"/dev/{tty.name}", "vid": vid, "pid": pid})
    return ports


def _udev_rule_file_installed() -> tuple[bool, str]:
    dirs = [
        Path("/etc/udev/rules.d"),
        Path("/run/udev/rules.d"),
        Path("/usr/lib/udev/rules.d"),
        Path("/lib/udev/rules.d"),
    ]
    for directory in dirs:
        if not directory.is_dir():
            continue
        for path in sorted(directory.glob("*.rules")):
            text = _read_text(path)
            for line in text.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if (
                    "idVendor" in stripped
                    and "303a" in stripped.lower()
                    and "idProduct" in stripped
                    and "1001" in stripped
                ):
                    return True, str(path)
    return False, ""


def _user_in_group(group_name: str) -> bool:
    try:
        group = grp.getgrnam(group_name)
    except KeyError:
        return False
    return group.gr_gid in os.getgroups() or group.gr_gid == os.getgid()


def _defaults_paths(
    profile: str,
    signing_key: Path | None,
    *,
    firmware_dir: Path | None = None,
) -> tuple[Path, str]:
    root = firmware_dir or FIRMWARE_DIR
    base = root / "sdkconfig.defaults"
    if profile == "dev":
        return root / "sdkconfig", str(base)
    if profile == "qemu":
        defaults = [str(base), str(root / "sdkconfig.qemu.defaults")]
        return root / "sdkconfig.qemu", ";".join(defaults)
    if profile == "prod":
        if signing_key is None:
            raise ToolError(
                "Production builds require a signing key: pass --signing-key PATH "
                "or set OSM_PRODUCTION_SIGNING_KEY."
            )
        raw_key = str(signing_key)
        if any(ch in raw_key for ch in ("\n", "\r", "\x00")) or \
                "-----BEGIN" in raw_key:
            # Never echo potentially secret PEM contents back to stderr/logs.
            raise ToolError(
                "Signing key must be a path to a PEM file, not PEM contents"
            )
        if any(ch in raw_key for ch in ('"',)):
            raise ToolError("Signing key path contains unsupported characters")
        key = signing_key.expanduser().resolve()
        if not key.is_file():
            raise ToolError("Signing key file not found")
        overlay = root / "sdkconfig.prod.signing"
        overlay.write_text(f'CONFIG_SECURE_BOOT_SIGNING_KEY="{key}"\n')
        defaults = [
            str(base),
            str(root / "sdkconfig.production.defaults"),
            str(overlay),
        ]
        return root / "sdkconfig.prod", ";".join(defaults)
    raise ToolError(f"Unknown firmware profile: {profile}")


def _prepare_firmware_build(
    profile: str,
    signing_key: str | Path | None,
    update_keys_file: str | Path | None,
    *,
    clean: bool = False,
    fresh_config: bool = False,
    verbose: bool = False,
) -> tuple[Path, list[str], Path]:
    if find_idf() is None:
        raise ToolError(
            "ESP-IDF v5.5.x not found. Expected ~/opt/esp-idf-v5.5.5 or IDF_PATH. "
            "See docs/DEVELOPMENT.md."
        )
    if profile not in ("dev", "qemu", "prod"):
        raise ToolError(f"Unknown firmware profile: {profile}")
    build_names = {"dev": "build", "qemu": "build-qemu", "prod": "build-prod"}
    build_dir = FIRMWARE_DIR / build_names[profile]
    if clean and build_dir.exists():
        info(f"Removing {build_dir.relative_to(REPO_ROOT)}")
        shutil.rmtree(build_dir)

    key_input = signing_key
    if profile == "prod" and not key_input:
        env_key = os.environ.get("OSM_PRODUCTION_SIGNING_KEY")
        if env_key:
            key_input = env_key
    key_path: Path | None = None
    if key_input:
        raw_key = str(key_input)
        if any(ch in raw_key for ch in ("\n", "\r", "\x00")) or \
                "-----BEGIN" in raw_key:
            raise ToolError(
                "Signing key must be a path to a PEM file, not PEM contents"
            )
        if any(ch in raw_key for ch in ('"',)):
            raise ToolError("Signing key path contains unsupported characters")
        key_path = Path(raw_key).expanduser()
    sdkconfig, defaults = _defaults_paths(profile, key_path)

    update_keys_path: Path | None = None
    if update_keys_file is not None and str(update_keys_file).strip():
        update_keys_path = Path(update_keys_file).expanduser().resolve()
        if not update_keys_path.is_file():
            raise ToolError(f"Update keys file not found: {update_keys_path}")
        if any(ch in str(update_keys_path) for ch in ('"', "\n", "\r")):
            raise ToolError("Update keys file path contains unsupported characters")

    if fresh_config:
        for path in (sdkconfig, sdkconfig.with_name(sdkconfig.name + ".old")):
            if path.exists():
                info(f"Removing {path.relative_to(REPO_ROOT)}")
                path.unlink()

    if profile == "prod" and key_path is not None and sdkconfig.exists():
        expected_line = f'CONFIG_SECURE_BOOT_SIGNING_KEY="{key_path.resolve()}"'
        if expected_line not in sdkconfig.read_text(errors="replace"):
            info("Signing key path changed; regenerating production sdkconfig")
            for path in (sdkconfig, sdkconfig.with_name(sdkconfig.name + ".old")):
                path.unlink(missing_ok=True)

    idf_args = [
        "-B",
        str(build_dir),
        f"-DSDKCONFIG={sdkconfig}",
        f"-DSDKCONFIG_DEFAULTS={defaults}",
        f"-DOSM_BUILD_PROFILE={profile}",
        f"-DOSM_FW_UPDATE_KEYS_FILE={update_keys_path or ''}",
    ]
    if verbose:
        detail("idf.py " + " ".join(idf_args) + " build")
    return build_dir, idf_args, sdkconfig


def build_firmware(
    *,
    profile: str = "dev",
    signing_key: str | Path | None = None,
    update_keys_file: str | Path | None = None,
    clean: bool = False,
    fresh_config: bool = False,
    verbose: bool = False,
) -> Path:
    build_dir, idf_args, sdkconfig = _prepare_firmware_build(
        profile,
        signing_key,
        update_keys_file,
        clean=clean,
        fresh_config=fresh_config,
        verbose=verbose,
    )
    if not sdkconfig.exists():
        info(f"Configuring {profile} firmware target (esp32s3)…")
        run_in_idf(["idf.py", *idf_args, "set-target", "esp32s3"], cwd=FIRMWARE_DIR)

    info(f"Building {profile} firmware in {build_dir.relative_to(REPO_ROOT)}…")
    run_in_idf(["idf.py", *idf_args, "build"], cwd=FIRMWARE_DIR)
    binary = build_dir / "osm_firmware.bin"
    elf = build_dir / "osm_firmware.elf"
    if not binary.is_file():
        raise ToolError(f"Firmware build finished without {binary}")
    ok(
        f"Firmware ({profile}): {binary.relative_to(REPO_ROOT)} "
        f"({format_bytes(binary.stat().st_size)}), ELF: {elf.relative_to(REPO_ROOT)}"
    )
    return build_dir


def _require_port(port_arg: str | None) -> Path:
    if port_arg:
        port = Path(port_arg)
        if not port.exists():
            raise ToolError(f"Serial port does not exist: {port}")
        return port
    ports = find_esp_ports()
    if not ports:
        boards = find_usb_boards()
        if boards:
            raise ToolError(
                "ESP32-S3 USB device found but no /dev/ttyACM* port appeared. "
                "Check kernel cdc_acm support, unplug/replug USB-C, or run "
                "'./dev setup udev'."
            )
        raise ToolError(
            "No ESP32-S3 USB-Serial/JTAG board detected.\n"
            "  - Connect the board with a USB-C data cable.\n"
            "  - Verify with: lsusb | grep -i 303a\n"
            "  - If it is not enumerating, hold BOOT (GPIO0), tap RESET, release BOOT.\n"
            "  - First-time Linux permissions: run './dev setup udev'."
        )
    if len(ports) > 1:
        names = ", ".join(p["port"] for p in ports)
        raise ToolError(f"Multiple ESP32-S3 serial ports found ({names}); pass --port")
    return Path(ports[0]["port"])


def _check_port_access(port: Path) -> None:
    if not os.access(port, os.R_OK | os.W_OK):
        raise ToolError(
            f"Permission denied for {port}. Run './dev setup udev', then unplug/replug "
            "the board (or add your user to plugdev)."
        )


def flash_firmware(
    *,
    port_arg: str | None = None,
    build: bool = True,
    monitor: bool = False,
) -> int:
    port = _require_port(port_arg)
    _check_port_access(port)
    if build:
        build_dir, idf_args, sdkconfig = _prepare_firmware_build(
            "dev", None, None
        )
        if not sdkconfig.exists():
            info("Configuring dev firmware target (esp32s3)…")
            run_in_idf(
                ["idf.py", *idf_args, "set-target", "esp32s3"],
                cwd=FIRMWARE_DIR,
            )
        info(f"Building dev firmware in {build_dir.relative_to(REPO_ROOT)}…")
        info(f"Flashing develop firmware over USB-Serial/JTAG on {port}…")
        flash_cmd = ["idf.py", *idf_args, "build", "flash", "-p", str(port)]
    else:
        build_dir = None
        info(f"Flashing develop firmware over USB-Serial/JTAG on {port}…")
        flash_cmd = ["idf.py", "-B", "build", "-p", str(port), "flash"]
    try:
        run_in_idf(flash_cmd, cwd=FIRMWARE_DIR)
    except ToolError as exc:
        raise ToolError(
            f"{exc}\n\nTroubleshooting:\n"
            "  - Hold BOOT (GPIO0), tap RESET, release BOOT to enter download mode.\n"
            "  - Confirm the USB-C cable supports data (not charge-only).\n"
            "  - Check permissions: ./dev setup udev && unplug/replug the board."
        ) from exc
    if build_dir is not None:
        binary = build_dir / "osm_firmware.bin"
        elf = build_dir / "osm_firmware.elf"
        if not binary.is_file():
            raise ToolError(f"Firmware build finished without {binary}")
        ok(
            f"Firmware (dev): {binary.relative_to(REPO_ROOT)} "
            f"({format_bytes(binary.stat().st_size)}), ELF: {elf.relative_to(REPO_ROOT)}"
        )
    ok("Flash complete (dev firmware; no eFuse burned).")
    print(
        "  Note: after the first flash over other firmware, physically unplug/replug\n"
        "  USB-C. The LCD reset is tied to CHIP_PU; USB reset alone can leave the\n"
        "  panel dark. Later reflashes work without unplugging."
    )
    if monitor:
        return monitor_firmware(port_arg=str(port))
    return 0


def monitor_firmware(*, port_arg: str | None = None) -> int:
    elf = FIRMWARE_DIR / "build" / "osm_firmware.elf"
    if not elf.is_file():
        raise ToolError(
            "No firmware build found. Run './dev firmware build' or "
            "'./dev firmware flash' first."
        )
    port = _require_port(port_arg)
    _check_port_access(port)
    info(f"Opening monitor on {port} (Ctrl+] exits)…")
    try:
        run_in_idf(
            ["idf.py", "-B", "build", "-p", str(port), "monitor"],
            cwd=FIRMWARE_DIR,
        )
    except KeyboardInterrupt:
        return 130
    return 0


def erase_firmware(*, port_arg: str | None = None, yes: bool = False) -> int:
    if not yes:
        raise ToolError(
            "Refusing to erase flash without --yes (erases the entire flash: "
            "bootloader, app, NVS and LittleFS; eFuses are untouched).")
    port = _require_port(port_arg)
    _check_port_access(port)
    info(f"Erasing entire flash on {port} (app + NVS/LittleFS; eFuses untouched)…")
    run_in_idf(["idf.py", "-B", "build", "-p", str(port), "erase-flash"], cwd=FIRMWARE_DIR)
    ok("Flash erased. eFuses are untouched.")
    return 0


def size_firmware() -> int:
    if not (FIRMWARE_DIR / "build" / "osm_firmware.elf").is_file():
        build_firmware(profile="dev")
    run_in_idf(["idf.py", "-B", "build", "size"], cwd=FIRMWARE_DIR)
    return 0


def menuconfig_firmware() -> int:
    if not sys.stdin.isatty():
        raise ToolError("menuconfig needs an interactive terminal.")
    return run_in_idf(["idf.py", "-B", "build", "menuconfig"], cwd=FIRMWARE_DIR).returncode


def _jtag_prereqs(require_board: bool = True) -> dict[str, Any]:
    idf = find_idf()
    if idf is None:
        raise ToolError("ESP-IDF v5.5.x not found; install/provision it and re-run.")
    probe = idf_probe()
    if not probe:
        raise ToolError("ESP-IDF export.sh failed; run './dev firmware doctor'.")
    openocd = probe.get("OPENOCD", "")
    scripts = probe.get("OPENOCD_SCRIPTS", "")
    gdb = probe.get("GDB", "")
    if not openocd:
        raise ToolError("OpenOCD not found in ESP-IDF tools (expected openocd-esp32).")
    if not scripts or not (Path(scripts) / "board" / "esp32s3-builtin.cfg").is_file():
        raise ToolError(
            "OpenOCD ESP32-S3 built-in USB-JTAG config not found "
            "(board/esp32s3-builtin.cfg)."
        )
    boards = find_usb_boards()
    udev_ok, _ = _udev_rule_file_installed()
    if boards:
        if not udev_ok and os.geteuid() != 0:
            node = usb_node_for(boards[0])
            if node and not os.access(node, os.R_OK | os.W_OK):
                raise ToolError(
                    "ESP32-S3 board found, but USB device permissions are missing.\n"
                    "Run: ./dev setup udev\nThen unplug/replug USB-C (or rerun the command)."
                )
        node = usb_node_for(boards[0])
        if node and not node.exists():
            raise ToolError(f"USB device node missing: {node}")
        if node and not os.access(node, os.R_OK | os.W_OK) and os.geteuid() != 0:
            raise ToolError(
                f"No read/write permission on {node}. Run './dev setup udev'."
            )
    elif require_board:
        raise ToolError(
            "No ESP32-S3 USB-Serial/JTAG device (303a:1001) found.\n"
            "  - Connect the board's USB-C port with a data cable.\n"
            "  - Verify enumeration: lsusb | grep -i 303a\n"
            "  - For OpenOCD/JTAG permissions run './dev setup udev'.\n"
            "  - For bootloader recovery: hold BOOT (GPIO0), tap RESET, release BOOT."
        )
    return {
        "openocd": openocd,
        "scripts": scripts,
        "gdb": gdb,
        "boards": boards,
        "udev_ok": udev_ok,
    }


def openocd_firmware(*, check: bool = False) -> int:
    pre = _jtag_prereqs(require_board=not check)
    cmd = [
        pre["openocd"],
        "-s",
        pre["scripts"],
        "-f",
        "board/esp32s3-builtin.cfg",
    ]
    if check:
        ok(f"OpenOCD: {pre['openocd']}")
        ok(f"OpenOCD scripts: {pre['scripts']}")
        ok(f"Built-in USB-JTAG config: board/esp32s3-builtin.cfg")
        if pre["boards"]:
            b = pre["boards"][0]
            ok(f"Board: {b.product or 'ESP32-S3'} (303a:{b.pid}, serial {b.serial or '?'})")
        else:
            warn("No ESP32-S3 board currently connected (preflight otherwise OK).")
        if not pre["udev_ok"] and os.geteuid() != 0:
            warn("USB udev rule not installed; run './dev setup udev' before plugging in.")
        detail(" ".join(cmd))
        return 0
    b = pre["boards"][0]
    info(f"OpenOCD: {b.product or 'ESP32-S3'} built-in USB-JTAG (303a:{b.pid})")
    info("Press Ctrl+C to stop OpenOCD.")
    try:
        result = subprocess.run(cmd, env=build_env())
        return result.returncode
    except KeyboardInterrupt:
        return 0


def gdb_firmware(
    *,
    tui: bool = False,
    no_reset: bool = False,
    no_break: bool = False,
    elf_arg: str | None = None,
    build: bool = True,
) -> int:
    pre = _jtag_prereqs(require_board=not tcp_listening(3333))
    if not pre["gdb"]:
        raise ToolError(
            "Xtensa GDB not found (xtensa-esp32s3-elf-gdb). "
            "Install ESP-IDF tools (idf_tools.py install xtensa-esp-elf-gdb)."
        )
    if elf_arg:
        elf = Path(elf_arg).expanduser().resolve()
        if not elf.is_file():
            raise ToolError(f"ELF file not found: {elf}")
    else:
        if build:
            build_firmware(profile="dev")
        elf = FIRMWARE_DIR / "build" / "osm_firmware.elf"
        if not elf.is_file():
            raise ToolError("No dev firmware ELF; run './dev firmware build'.")

    openocd_proc: subprocess.Popen[bytes] | None = None
    log_path = state_root() / "logs" / "openocd.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    if tcp_listening(3333):
        info("Using existing OpenOCD server on localhost:3333")
    else:
        info("Starting OpenOCD for ESP32-S3 built-in USB-JTAG…")
        cmd = [
            pre["openocd"],
            "-s",
            pre["scripts"],
            "-f",
            "board/esp32s3-builtin.cfg",
        ]
        with open(log_path, "wb") as log:
            openocd_proc = subprocess.Popen(
                cmd,
                env=build_env(),
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        deadline = time.monotonic() + 12.0
        while time.monotonic() < deadline:
            if tcp_listening(3333):
                break
            if openocd_proc.poll() is not None:
                tail = tail_file(log_path, 20)
                raise ToolError(
                    f"OpenOCD exited early (code {openocd_proc.returncode}). "
                    f"Log: {log_path}\n{tail}"
                )
            time.sleep(0.1)
        if not tcp_listening(3333):
            terminate_process_group(openocd_proc.pid, openocd_proc.pid)
            tail = tail_file(log_path, 20)
            raise ToolError(
                f"OpenOCD did not open GDB port 3333 within 12s. Log: {log_path}\n{tail}"
            )
        ok("OpenOCD ready on localhost:3333")

    gdb_cmd = [pre["gdb"], "-q"]
    if tui:
        gdb_cmd.append("-tui")
    gdb_cmd.append(str(elf))
    gdb_cmd += [
        "-ex", "set pagination off",
        "-ex", "set remotetimeout 10",
        "-ex", "target extended-remote :3333",
    ]
    if not no_reset:
        gdb_cmd += ["-ex", "monitor reset halt"]
    if not no_break:
        gdb_cmd += ["-ex", "thbreak app_main", "-ex", "continue"]
    info(f"GDB: {pre['gdb']} {elf.relative_to(REPO_ROOT) if elf.is_relative_to(REPO_ROOT) else elf}")
    if not no_break:
        info("Halting at app_main; use 'continue', Ctrl+C, 'bt', 'monitor reset halt', etc.")
    try:
        result = subprocess.run(gdb_cmd, env=build_env())
        rc = result.returncode
    except KeyboardInterrupt:
        rc = 130
    finally:
        if openocd_proc is not None:
            terminate_process_group(openocd_proc.pid, openocd_proc.pid)
            ok("OpenOCD stopped")
        else:
            info("Existing OpenOCD server left running")
    return rc


def qemu_build_command(extra: str | None = None) -> tuple[list[str], Path]:
    sdkconfig = FIRMWARE_DIR / "sdkconfig.qemu"
    defaults = ";".join([
        str(FIRMWARE_DIR / "sdkconfig.defaults"),
        str(FIRMWARE_DIR / "sdkconfig.qemu.defaults"),
    ])
    args = [
        "idf.py", "-B", "build-qemu",
        f"-DSDKCONFIG={sdkconfig}",
        f"-DSDKCONFIG_DEFAULTS={defaults}",
        "qemu",
    ]
    # idf.py uses -m 32M; the ES3C35P has 8 MB PSRAM and 16 MB flash.
    extra_value = "-m 8M"
    if extra is not None:
        if not isinstance(extra, str):
            raise ToolError("QEMU extra arguments must be a single string")
        extra_text = extra.strip()
        if any(ch in extra_text for ch in ("\n", "\r", "\x00")):
            raise ToolError("QEMU extra arguments contain unsupported characters")
        if extra_text:
            extra_value = f"{extra_value} {extra_text}"
    args += ["--qemu-extra-args", extra_value]
    return args, FIRMWARE_DIR / "build-qemu"


def _qemu_install_hint() -> str:
    idf = find_idf()
    if idf is None:
        raise ToolError("ESP-IDF v5.5.x not found; install/provision it and re-run.")
    return (
        f"  IDF_TOOLS_PATH={idf.tools_path} "
        f"python {idf.idf_path / 'tools' / 'idf_tools.py'} install qemu-xtensa"
    )


def qemu_firmware(
    *, build: bool = True, extra_args: str | None = None,
    fresh_config: bool = False,
) -> int:
    if build:
        build_firmware(profile="qemu", fresh_config=fresh_config)
    probe = idf_probe()
    if not probe or not probe.get("QEMU"):
        raise ToolError(
            "ESP32-S3 QEMU not installed (qemu-system-xtensa). Install with:\n"
            + _qemu_install_hint()
        )
    cmd, _ = qemu_build_command(extra_args)
    info("Launching ESP32-S3 QEMU firmware test image (Ctrl+C / Ctrl-A x exits)…")
    try:
        result = run_in_idf(cmd, cwd=FIRMWARE_DIR)
        return result.returncode
    except KeyboardInterrupt:
        return 130


QEMU_EXPECTED_CHECKS = 128
QEMU_EXPECTED_PHASES = ("PHASE1_PASS", "PHASE2_PASS", "PHASE3_PASS")
_QEMU_MARKER_RE = re.compile(
    r"OSM_QEMU_TEST:(PHASE[123]_PASS|RESULT:(PASS|FAIL))"
    r"(?:\s+pass=(\d+)\s+fail=(\d+))?"
)


class QemuTestTracker:
    """Parse and validate OSM_QEMU_TEST phase/result markers and counts."""

    def __init__(self) -> None:
        self.result_seen = False
        self.result_line = ""
        self.result_error: str | None = None
        self.phase_counts: dict[str, int] = {}
        self.phase_errors: list[str] = []

    def feed(self, line: str) -> bool:
        if "OSM_QEMU_TEST:" not in line:
            return False
        m = _QEMU_MARKER_RE.search(line)
        if not m:
            return False
        token = m.group(1)
        pass_s, fail_s = m.group(3), m.group(4)
        if token.startswith("PHASE"):
            if pass_s is None or fail_s is None:
                self.phase_errors.append(f"{token} marker missing pass/fail counts")
            else:
                passed, failed = int(pass_s), int(fail_s)
                if failed != 0:
                    self.phase_errors.append(
                        f"{token} reported fail={failed}")
                elif passed <= 0:
                    self.phase_errors.append(
                        f"{token} reported pass=0 checks")
                else:
                    self.phase_counts[token] = passed
            return False
        self.result_seen = True
        self.result_line = line.strip()
        status = m.group(2)
        if pass_s is None or fail_s is None:
            self.result_error = "result marker missing pass/fail counts"
            return True
        passed, failed = int(pass_s), int(fail_s)
        if status != "PASS":
            self.result_error = (
                f"QEMU reported RESULT:{status} pass={passed} fail={failed}")
        elif failed != 0:
            self.result_error = (
                f"QEMU result marker reported fail={failed} with pass={passed}")
        elif passed != QEMU_EXPECTED_CHECKS:
            self.result_error = (
                f"expected {QEMU_EXPECTED_CHECKS} checks, got pass={passed} "
                f"fail={failed}")
        return True

    def validation_error(self) -> str | None:
        if self.result_error:
            return self.result_error
        if self.phase_errors:
            return "; ".join(self.phase_errors)
        missing = [p for p in QEMU_EXPECTED_PHASES if p not in self.phase_counts]
        if missing:
            return f"passed marker but missing phase evidence: {missing}"
        total = sum(self.phase_counts[p] for p in QEMU_EXPECTED_PHASES)
        if total != QEMU_EXPECTED_CHECKS:
            return (f"phase check counts sum to {total}, expected "
                    f"{QEMU_EXPECTED_CHECKS}: {self.phase_counts}")
        return None


def qemu_test_firmware(
    *, build: bool = True, timeout: float = 180.0, fresh_config: bool = False,
) -> int:
    if build:
        build_firmware(profile="qemu", fresh_config=fresh_config)
    probe = idf_probe()
    if not probe or not probe.get("QEMU"):
        raise ToolError(
            "ESP32-S3 QEMU not installed (qemu-system-xtensa). Install with:\n"
            + _qemu_install_hint()
        )
    cmd, _ = qemu_build_command()
    log_path = state_root() / "logs" / "firmware-qemu.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    idf = find_idf()
    if idf is None:
        raise ToolError("ESP-IDF v5.5.x not found; install/provision it and re-run.")
    full_cmd = _idf_shell_command(idf, 'shift; exec "$@"', cmd)
    env = _idf_base_env(idf)
    env["PYTHONUNBUFFERED"] = "1"

    info("Running ESP-IDF firmware tests in QEMU (ESP32-S3, 8 MB PSRAM)…")
    proc = subprocess.Popen(
        full_cmd,
        cwd=str(FIRMWARE_DIR),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    assert proc.stdout is not None
    started = time.monotonic()
    deadline = started + timeout
    tracker = QemuTestTracker()
    partial = ""
    try:
        with open(log_path, "w", encoding="utf-8") as log_file:
            while True:
                if time.monotonic() > deadline:
                    raise ToolError(
                        f"QEMU test timed out after {timeout:.0f}s. Log: {log_path}\n"
                        + tail_file(log_path, 25)
                    )
                ready, _, _ = select.select([proc.stdout], [], [], 0.2)
                if ready:
                    chunk = os.read(proc.stdout.fileno(), 4096)
                    if not chunk:
                        break
                    text = partial + chunk.decode(errors="replace")
                    lines = text.split("\n")
                    partial = lines.pop()
                    for line in lines:
                        print(line, flush=True)
                        log_file.write(line + "\n")
                        log_file.flush()
                        tracker.feed(line)
                    if tracker.result_seen:
                        break
                elif proc.poll() is not None:
                    break
                if tracker.result_seen:
                    break
            if partial:
                print(partial, flush=True)
                log_file.write(partial + "\n")
            log_file.write(f"\n# qemu elapsed {time.monotonic() - started:.1f}s\n")
    finally:
        terminate_process_group(proc.pid, proc.pid, timeout=2.0)
        try:
            proc.wait(timeout=3)
        except Exception:
            pass
        proc.stdout.close()

    if not tracker.result_seen:
        raise ToolError(
            f"QEMU ended without an OSM_QEMU_TEST result marker. Log: {log_path}\n"
            + tail_file(log_path, 30)
        )
    reason = tracker.validation_error()
    if reason:
        raise ToolError(
            f"QEMU firmware tests failed: {reason}\n"
            f"Result line: {tracker.result_line}\nLog: {log_path}"
        )
    ok(f"QEMU firmware tests passed (reboot persistence + lock/inbox + erase + protocol)")
    detail(f"Log: {log_path}")
    return 0


def install_udev_rules(*, dry_run: bool = False) -> int:
    if not UDEV_RULES_SRC.is_file():
        raise ToolError(f"Missing udev rule source: {UDEV_RULES_SRC}")
    sudo = [] if os.geteuid() == 0 else [which("sudo") or "sudo"]
    commands = [
        [*sudo, "install", "-m", "0644", str(UDEV_RULES_SRC), str(UDEV_RULES_DST)],
        [*sudo, "udevadm", "control", "--reload-rules"],
        [*sudo, "udevadm", "trigger", "--subsystem-match=usb", "--subsystem-match=tty"],
    ]
    for cmd in commands:
        detail(" ".join(cmd))
    if dry_run:
        return 0
    for cmd in commands:
        try:
            run_command(cmd, check=True)
        except ToolError as exc:
            raise ToolError(
                f"{exc}\nCould not install udev rules (sudo may need a terminal password). "
                "Run the printed commands manually once."
            ) from exc
    ok(f"Installed {UDEV_RULES_DST}")
    if find_usb_boards():
        warn("Unplug and replug the board's USB-C cable so the new rule applies.")
    return 0


def firmware_doctor_checks() -> list[tuple[str, str, str, str]]:
    """Return (status, area, detail, hint) for firmware/hardware readiness."""
    checks: list[tuple[str, str, str, str]] = []
    idf = find_idf()
    if idf is None:
        checks.append((
            "fail", "ESP-IDF", "not found (expected ~/opt/esp-idf-v5.5.5)",
            "Install ESP-IDF v5.5.x or set IDF_PATH.",
        ))
        return checks
    checks.append(("ok", "ESP-IDF", f"{idf.idf_path} (tools: {idf.tools_path})", ""))
    probe = idf_probe(force=True)
    if not probe:
        checks.append((
            "fail", "ESP-IDF env", "export.sh failed (Python venv/toolchain missing?)",
            f"Check IDF_TOOLS_PATH={idf.tools_path} and re-run export.sh.",
        ))
        return checks
    checks.append(("ok", "ESP-IDF version", probe.get("IDF_VERSION", "?"), ""))
    checks.append((
        "ok" if probe.get("GCC") else "fail",
        "Xtensa toolchain",
        probe.get("GCC") or "missing",
        "" if probe.get("GCC") else "Run idf_tools.py install xtensa-esp-elf.",
    ))
    openocd = probe.get("OPENOCD", "")
    scripts = probe.get("OPENOCD_SCRIPTS", "")
    cfg = Path(scripts) / "board" / "esp32s3-builtin.cfg" if scripts else None
    checks.append((
        "ok" if openocd and cfg and cfg.is_file() else "fail",
        "OpenOCD USB-JTAG",
        probe.get("OPENOCD_VERSION") or openocd or "missing",
        "" if openocd and cfg and cfg.is_file() else "Install openocd-esp32 via idf_tools.py.",
    ))
    gdb = probe.get("GDB", "")
    checks.append((
        "ok" if gdb else "fail",
        "Xtensa GDB",
        gdb or "missing",
        "" if gdb else "Run idf_tools.py install xtensa-esp-elf-gdb.",
    ))
    qemu = probe.get("QEMU", "")
    checks.append((
        "ok" if qemu else "warn",
        "QEMU ESP32-S3",
        probe.get("QEMU_VERSION") or qemu or "not installed",
        "" if qemu else "Run: idf_tools.py install qemu-xtensa",
    ))
    udev_ok, udev_path = _udev_rule_file_installed()
    checks.append((
        "ok" if udev_ok else "warn",
        "ESP32-S3 udev rule",
        udev_path or "not installed (USB JTAG/serial need permissions)",
        "" if udev_ok else "Run: ./dev setup udev (one-time sudo), then replug USB-C.",
    ))
    checks.append((
        "ok" if _user_in_group("plugdev") else "warn",
        "plugdev group",
        "member" if _user_in_group("plugdev") else "not a member",
        "" if _user_in_group("plugdev") else "sudo usermod -aG plugdev $USER (then re-login).",
    ))
    boards = find_usb_boards()
    if boards:
        for board in boards:
            node = usb_node_for(board)
            readable = bool(node and os.access(node, os.R_OK | os.W_OK))
            checks.append((
                "ok" if readable else "warn",
                "ESP32-S3 USB",
                f"303a:{board.pid} {board.product or 'board'} serial={board.serial or '?'} "
                f"node={node} access={'rw' if readable else 'denied'}",
                "" if readable else "Run ./dev setup udev, then unplug/replug.",
            ))
    else:
        checks.append((
            "warn", "ESP32-S3 hardware",
            "no board connected (303a:1001 not enumerated)",
            "Plug in USB-C when ready; simulation and QEMU work without hardware.",
        ))
    ports = find_esp_ports()
    for p in ports:
        readable = os.access(p["port"], os.R_OK | os.W_OK)
        checks.append((
            "ok" if readable else "warn",
            "Serial port",
            f"{p['port']} ({'rw' if readable else 'no access'})",
            "" if readable else "Run ./dev setup udev, then replug.",
        ))
    sdkconfig = FIRMWARE_DIR / "sdkconfig"
    if sdkconfig.is_file():
        text = _read_text(sdkconfig)
        console_ok = "CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG=y" in text
        target_ok = 'CONFIG_IDF_TARGET="esp32s3"' in text
        checks.append((
            "ok" if console_ok and target_ok else "warn",
            "Dev sdkconfig",
            "target=esp32s3, USB-Serial/JTAG console"
            if console_ok and target_ok else "config may be stale",
            "" if console_ok and target_ok else "Run ./dev firmware build --fresh-config.",
        ))
    return checks


def firmware_cli(args: Any) -> int:
    cmd = args.firmware_cmd
    if cmd == "doctor":
        checks = firmware_doctor_checks()
        has_fail = False
        has_warn = False
        for status, area, msg, hint in checks:
            if status == "ok":
                ok(f"{area}: {msg}")
            elif status == "warn":
                has_warn = True
                warn(f"{area}: {msg}")
                if hint:
                    detail(hint)
            else:
                has_fail = True
                error(f"{area}: {msg}")
                if hint:
                    detail(hint)
        if has_fail:
            return 1
        if args.strict and has_warn:
            return 1
        return 0
    if cmd == "build":
        profile = "prod" if args.prod else ("qemu" if args.qemu else "dev")
        build_firmware(
            profile=profile,
            signing_key=args.signing_key,
            update_keys_file=args.update_keys_file,
            clean=args.clean,
            fresh_config=args.fresh_config,
            verbose=args.verbose,
        )
        return 0
    if cmd == "flash":
        return flash_firmware(
            port_arg=args.port,
            build=not args.no_build,
            monitor=args.monitor,
        )
    if cmd == "flash-monitor":
        return flash_firmware(port_arg=args.port, build=not args.no_build, monitor=True)
    if cmd == "monitor":
        return monitor_firmware(port_arg=args.port)
    if cmd == "erase":
        return erase_firmware(port_arg=args.port, yes=args.yes)
    if cmd == "size":
        return size_firmware()
    if cmd == "menuconfig":
        return menuconfig_firmware()
    if cmd == "openocd":
        return openocd_firmware(check=args.check)
    if cmd == "gdb":
        return gdb_firmware(
            tui=args.tui,
            no_reset=args.no_reset,
            no_break=args.no_break,
            elf_arg=args.elf,
            build=not args.no_build,
        )
    if cmd == "qemu":
        return qemu_firmware(
            build=not args.no_build,
            extra_args=args.qemu_extra_args or None,
            fresh_config=args.fresh_config,
        )
    if cmd == "qemu-test":
        return qemu_test_firmware(
            build=not args.no_build,
            timeout=args.timeout,
            fresh_config=args.fresh_config,
        )
    raise ToolError(f"Unknown firmware command: {cmd}")
