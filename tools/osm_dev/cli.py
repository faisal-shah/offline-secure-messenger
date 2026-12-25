"""Command-line entry point for `./dev`."""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

from . import DEV_VERSION, REPO_ROOT
from .build import SIM_VARIANTS, build_sim, clean_builds
from .doctor import run_doctor, setup_submodules
from .firmware import (
    build_firmware,
    firmware_cli,
    install_udev_rules,
)
from .session import launch_cli, print_status, run_single, show_logs, stop_session
from .test_runner import list_suites, run_tests
from .util import (
    ToolError,
    build_env,
    detail,
    error,
    info,
    state_root,
    which,
)


def _add_session_up_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--count", type=int, default=2, help="number of simulators to launch (1-6, default 2)")
    p.add_argument("--port-base", type=int, default=None, help="first TCP port (default: first free in 19200-19209)")
    p.add_argument("--web-port", type=int, default=None, help="web companion port (default: 8787 or next free)")
    p.add_argument("--no-web", action="store_true", help="do not start the web companion bridge")
    p.add_argument("--no-build", action="store_true", help="skip incremental simulator build")
    p.add_argument("--reset", action="store_true", help="wipe simulator data for a fresh Setup flow")
    p.add_argument("--headless", action="store_true", help="run simulators without windows (SDL dummy driver)")
    p.add_argument("--detach", "-d", action="store_true", help="start in the background and return")
    p.add_argument("--no-open", dest="open", action="store_false", default=True,
                   help="do not open the web app in a browser")
    p.add_argument("--foreground", dest="detach", action="store_false",
                   help="run in foreground with live logs (default)")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dev",
        description="Offline Secure Messenger developer tooling: build, run, test, debug.",
    )
    parser.add_argument("--version", action="version",
                        version=f"OSM dev tooling {DEV_VERSION}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    p_doc = sub.add_parser("doctor", help="check simulator, web, firmware and hardware readiness")
    p_doc.add_argument("--strict", action="store_true", help="treat warnings as failures")
    p_doc.set_defaults(func=cmd_doctor)

    p_build = sub.add_parser("build", help="build simulator variants and/or firmware")
    p_build.add_argument("targets", nargs="*", default=["sim"],
                         choices=["sim", "debug", "asan", "ble", "firmware", "all"],
                         help="build target(s): sim debug asan ble firmware all (default sim)")
    p_build.add_argument("--clean", action="store_true", help="remove build directory first")
    p_build.add_argument("--jobs", "-j", type=int, default=None, help="parallel build jobs")
    p_build.add_argument("--verbose", action="store_true", help="print commands")
    p_build.set_defaults(func=cmd_build)

    p_run = sub.add_parser("run", help="run one simulator in the foreground")
    p_run.add_argument("--variant", choices=list(SIM_VARIANTS), default="sim")
    p_run.add_argument("--ble", action="store_true", help="shortcut for --variant ble")
    p_run.add_argument("--asan", action="store_true", help="shortcut for --variant asan")
    p_run.add_argument("--port", type=int, default=19200)
    p_run.add_argument("--name", default="")
    p_run.add_argument("--zoom", type=int, default=None)
    p_run.add_argument("--data-dir", default=None,
                       help="directory for osm_data.img/device_root.bin/sdcard")
    p_run.add_argument("--reset", action="store_true", help="clear simulator state in data dir")
    p_run.add_argument("--headless", action="store_true", help="SDL dummy driver")
    p_run.add_argument("--no-build", action="store_true")
    p_run.set_defaults(func=cmd_run)

    p_up = sub.add_parser("up", help="launch simulators + web companion session")
    _add_session_up_args(p_up)
    p_up.set_defaults(func=cmd_up)

    p_down = sub.add_parser("down", help="stop the active simulator/web session")
    p_down.set_defaults(func=lambda _args: 0 if stop_session() else 0)

    p_status = sub.add_parser("status", help="show status of the active session")
    p_status.set_defaults(func=lambda _args: print_status())

    p_logs = sub.add_parser("logs", help="show or follow session logs")
    p_logs.add_argument("service", nargs="?", default=None,
                        help="device slug (alice, bob, ...) or web")
    p_logs.add_argument("-n", "--lines", type=int, default=40, help="lines to show (default 40)")
    p_logs.add_argument("-f", "--follow", action="store_true", help="follow logs")
    p_logs.set_defaults(func=lambda args: show_logs(args.service, args.lines, args.follow))

    p_test = sub.add_parser("test", help="run automated test suites")
    p_test.add_argument("suites", nargs="*", default=["standard"],
                        help="suite/group names (default: standard); see --list")
    p_test.add_argument("--list", action="store_true", help="list suites and exit")
    p_test.add_argument("--keep-going", action="store_true", help="run remaining suites after a failure")
    p_test.add_argument("--no-build", action="store_true", help="do not rebuild before tests")
    p_test.set_defaults(func=cmd_test)

    p_debug = sub.add_parser("debug", help="run the debug simulator under GDB")
    p_debug.add_argument("--port", type=int, default=19200)
    p_debug.add_argument("--name", default="")
    p_debug.add_argument("--zoom", type=int, default=None)
    p_debug.add_argument("--data-dir", default=None)
    p_debug.add_argument("--reset", action="store_true")
    p_debug.add_argument("--headless", action="store_true")
    p_debug.add_argument("--no-build", action="store_true")
    p_debug.add_argument("--break", dest="break_symbol", default=None,
                         help="set a breakpoint on SYMBOL and run")
    p_debug.set_defaults(func=cmd_debug)

    p_fw = sub.add_parser("firmware", help="ESP32-S3 firmware build, flash, JTAG, QEMU")
    fw_sub = p_fw.add_subparsers(dest="firmware_cmd", metavar="SUBCOMMAND")
    fw_sub.required = True

    p = fw_sub.add_parser("doctor", help="check ESP-IDF, OpenOCD/GDB, udev rules and connected board")
    p.add_argument("--strict", action="store_true")
    p.set_defaults(func=firmware_cli)

    p = fw_sub.add_parser("build", help="build firmware (dev default; --prod / --qemu profiles)")
    profile_group = p.add_mutually_exclusive_group()
    profile_group.add_argument("--prod", action="store_true",
                               help="layered production Secure Boot + flash encryption build")
    profile_group.add_argument("--qemu", action="store_true",
                               help="headless ESP32-S3 QEMU test profile build")
    p.add_argument("--signing-key", default=None, help="RSA3072 Secure Boot signing key PEM (production)")
    p.add_argument("--update-keys-file", default=None,
                   help="custom Ed25519 update public key table (label=64-hex lines)")
    p.add_argument("--clean", action="store_true", help="remove profile build directory first")
    p.add_argument("--fresh-config", action="store_true", help="delete profile sdkconfig and regenerate defaults")
    p.add_argument("--verbose", action="store_true")
    p.set_defaults(func=firmware_cli)

    p = fw_sub.add_parser("flash", help="build (incremental) and flash dev firmware over USB-C")
    p.add_argument("--port", default=None, help="serial port (auto-detects /dev/ttyACM*)")
    p.add_argument("--no-build", action="store_true")
    p.add_argument("--monitor", action="store_true", help="open serial monitor after flashing")
    p.set_defaults(func=firmware_cli)

    p = fw_sub.add_parser("flash-monitor", help="flash, then open serial monitor")
    p.add_argument("--port", default=None)
    p.add_argument("--no-build", action="store_true")
    p.set_defaults(func=firmware_cli)

    p = fw_sub.add_parser("monitor", help="open serial monitor (Ctrl+] exits)")
    p.add_argument("--port", default=None)
    p.set_defaults(func=firmware_cli)

    p = fw_sub.add_parser("erase", help="erase dev flash contents (NVS + LittleFS, no eFuses)")
    p.add_argument("--port", default=None)
    p.add_argument("--yes", action="store_true", help="confirm erase")
    p.set_defaults(func=firmware_cli)

    p = fw_sub.add_parser("size", help="show firmware size breakdown")
    p.set_defaults(func=firmware_cli)

    p = fw_sub.add_parser("menuconfig", help="open ESP-IDF menuconfig for dev build")
    p.set_defaults(func=firmware_cli)

    p = fw_sub.add_parser("openocd", help="run OpenOCD for built-in USB-JTAG (foreground)")
    p.add_argument("--check", action="store_true", help="validate tools/rules without connecting")
    p.set_defaults(func=firmware_cli)

    p = fw_sub.add_parser("gdb", help="attach GDB over USB-JTAG (starts OpenOCD if needed)")
    p.add_argument("--tui", action="store_true", help="start GDB with TUI")
    p.add_argument("--no-reset", action="store_true", help="attach without reset/halt")
    p.add_argument("--no-break", action="store_true", help="do not break at app_main")
    p.add_argument("--elf", default=None, help="ELF file (default firmware/build/osm_firmware.elf)")
    p.add_argument("--no-build", action="store_true", help="do not run incremental firmware build")
    p.set_defaults(func=firmware_cli)

    p = fw_sub.add_parser("qemu", help="run headless firmware image in ESP32-S3 QEMU")
    p.add_argument("--no-build", action="store_true")
    p.add_argument("--fresh-config", action="store_true")
    p.add_argument("--qemu-extra-args", default=None, help="extra arguments passed to QEMU")
    p.set_defaults(func=firmware_cli)

    p = fw_sub.add_parser("qemu-test", help="run firmware boot/storage/lock/protocol tests in QEMU")
    p.add_argument("--no-build", action="store_true")
    p.add_argument("--fresh-config", action="store_true")
    p.add_argument("--timeout", type=float, default=180.0)
    p.set_defaults(func=firmware_cli)

    p_setup = sub.add_parser("setup", help="one-time setup helpers (submodules, udev rules)")
    p_setup.add_argument("target", nargs="?", choices=["all", "udev", "submodules"], default="all")
    p_setup.add_argument("--dry-run", action="store_true", help="print udev commands without running")
    p_setup.set_defaults(func=cmd_setup)

    p_clean = sub.add_parser("clean", help="remove build directories and/or runtime state")
    p_clean.add_argument("--sim", action="store_true", help="remove simulator build directories")
    p_clean.add_argument("--firmware", action="store_true", help="remove firmware build directories")
    p_clean.add_argument("--state", action="store_true", help="remove runtime state/test artifacts")
    p_clean.add_argument("--all", action="store_true", help="remove all of the above")
    p_clean.set_defaults(func=cmd_clean)

    return parser


def cmd_doctor(args: argparse.Namespace) -> int:
    return run_doctor(strict=args.strict)


def cmd_build(args: argparse.Namespace) -> int:
    targets = args.targets or ["sim"]
    if "all" in targets:
        targets = ["sim", "debug", "asan", "ble", "firmware"]
        targets = list(dict.fromkeys(targets))
    for target in targets:
        if target == "firmware":
            build_firmware(profile="dev", clean=args.clean, verbose=args.verbose)
        else:
            build_sim(target, clean=args.clean, jobs=args.jobs, verbose=args.verbose)
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    variant = args.variant
    if args.ble:
        variant = "ble"
    if args.asan:
        variant = "asan"
    return run_single(
        variant=variant,
        port=args.port,
        name=args.name,
        zoom=args.zoom,
        data_dir=args.data_dir,
        reset=args.reset,
        no_build=args.no_build,
        headless=args.headless,
    )


def cmd_up(args: argparse.Namespace) -> int:
    return launch_cli(args)


def cmd_test(args: argparse.Namespace) -> int:
    if args.list:
        list_suites()
        return 0
    return run_tests(args.suites, keep_going=args.keep_going, no_build=args.no_build)


def cmd_debug(args: argparse.Namespace) -> int:
    if not args.no_build:
        build_sim("debug")
    binary = SIM_VARIANTS["debug"].build_dir / "secure_communicator"
    if not binary.is_file():
        raise ToolError("Debug simulator not built; omit --no-build or run './dev build debug'.")
    gdb = which("gdb")
    if not gdb:
        raise ToolError("gdb not found; install gdb or use lldb manually with the debug binary.")
    workdir = Path(args.data_dir).expanduser().resolve() if args.data_dir else state_root() / "debug"
    workdir.mkdir(parents=True, exist_ok=True)
    if args.reset:
        for name in ("osm_data.img", "device_root.bin", "device_clock.json", "sdcard", "screenshots"):
            path = workdir / name
            if path.is_dir():
                shutil.rmtree(path)
            else:
                path.unlink(missing_ok=True)
    sim_args = [str(binary), "--port", str(args.port)]
    if args.name:
        sim_args += ["--name", args.name]
    if args.zoom:
        sim_args += ["--zoom", str(args.zoom)]
    cmd = [gdb, "-q", "-ex", "set pagination off"]
    if args.break_symbol:
        cmd += ["-ex", f"break {args.break_symbol}", "-ex", "run"]
    cmd += ["--args", *sim_args]
    env = build_env()
    if args.headless:
        env["SDL_VIDEODRIVER"] = "dummy"
    info(f"Launching {binary.relative_to(REPO_ROOT)} under GDB (cwd {workdir})")
    detail("Useful: break send_reply_cb; run; bt; watch g_app.message_count")
    try:
        return subprocess.run(cmd, cwd=str(workdir), env=env).returncode
    except KeyboardInterrupt:
        return 130


def cmd_setup(args: argparse.Namespace) -> int:
    if args.target in ("all", "submodules"):
        setup_submodules()
    if args.target in ("all", "udev"):
        install_udev_rules(dry_run=args.dry_run)
    return 0


def cmd_clean(args: argparse.Namespace) -> int:
    sim = args.sim
    firmware = args.firmware
    state = args.state
    if args.all:
        sim = firmware = state = True
    if not (sim or firmware or state):
        sim = state = True
    if state:
        stop_session(quiet=True)
    clean_builds(sim=sim, firmware=firmware, state=state)
    return 0


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(line_buffering=True)
        except (AttributeError, ValueError):
            pass
    parser = _build_parser()
    args = parser.parse_args(argv)
    if not hasattr(args, "func"):
        parser.print_help()
        return 0
    try:
        return int(args.func(args) or 0)
    except ToolError as exc:
        error(str(exc))
        return 1
    except KeyboardInterrupt:
        print()
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
