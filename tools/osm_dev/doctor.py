"""`dev doctor`: verify simulator, web, firmware, and hardware prerequisites."""
from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

from . import REPO_ROOT
from .firmware import firmware_doctor_checks
from .util import (
    ToolError,
    build_env,
    detail,
    error,
    info,
    local_sdl_pkgconfig,
    ok,
    parse_version,
    run_command,
    warn,
    which,
)


def _pkg_version(package: str, env: dict[str, str]) -> str | None:
    if not which("pkg-config"):
        return None
    try:
        result = run_command(
            ["pkg-config", "--modversion", package],
            env=env,
            capture=True,
            check=False,
        )
    except ToolError:
        return None
    if result.returncode != 0:
        return None
    return result.stdout.strip()


def _check_sim_web(checks: list[tuple[str, str, str, str]]) -> None:
    env = build_env()
    checks.append((
        "ok" if sys.version_info >= (3, 10) else "fail",
        "Python",
        f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "" if sys.version_info >= (3, 10) else "Python 3.10+ required",
    ))
    uv = which("uv")
    checks.append((
        "ok" if uv else "fail",
        "uv",
        uv or "not found (needed for Python test/Playwright envs)",
        "" if uv else "Install uv: https://docs.astral.sh/uv/",
    ))
    node = which("node")
    node_version = ""
    if node:
        try:
            node_version = run_command(["node", "--version"], capture=True, check=False).stdout.strip()
        except ToolError:
            pass
    node_ok = bool(node) and parse_version(node_version) >= (18,)
    checks.append((
        "ok" if node_ok else "fail",
        "Node.js",
        f"{node_version} ({node})" if node else "not found",
        "" if node_ok else "Node.js 18+ required for protocol tests",
    ))
    cmake = which("cmake")
    cmake_version = ""
    if cmake:
        try:
            cmake_version = run_command(["cmake", "--version"], capture=True, check=False).stdout.splitlines()[0]
        except (ToolError, IndexError):
            pass
    cmake_ok = bool(cmake) and parse_version(cmake_version) >= (3, 16)
    checks.append((
        "ok" if cmake_ok else "fail",
        "CMake",
        cmake_version or "not found",
        "" if cmake_ok else "CMake >= 3.16 required",
    ))
    cc = which("cc") or which("gcc") or which("clang")
    checks.append((
        "ok" if cc else "fail",
        "C compiler",
        cc or "not found",
        "" if cc else "Install build-essential (gcc/clang)",
    ))
    sdl = _pkg_version("sdl2", env)
    if sdl:
        source = "local ~/opt/sdl2" if local_sdl_pkgconfig() else "pkg-config"
        checks.append(("ok", "SDL2 dev", f"{sdl} ({source})", ""))
    else:
        checks.append((
            "fail", "SDL2 dev", "sdl2.pc not found",
            "Install libsdl2-dev or place SDL2 under ~/opt/sdl2.",
        ))
    mbed = _pkg_version("mbedcrypto", env)
    if mbed:
        checks.append(("ok", "Mbed TLS dev", f"{mbed} (mbedcrypto)", ""))
    else:
        checks.append((
            "fail", "Mbed TLS dev", "mbedcrypto.pc not found",
            "Install libmbedtls-dev (host P-256/ECDSA for FIDO2 prototype).",
        ))
    lvgl_ok = (REPO_ROOT / "osm" / "lvgl" / "lvgl.h").is_file()
    checks.append((
        "ok" if lvgl_ok else "fail",
        "Git submodule",
        "osm/lvgl present" if lvgl_ok else "osm/lvgl missing",
        "" if lvgl_ok else "Run: ./dev setup submodules",
    ))
    ninja = which("ninja")
    checks.append((
        "ok" if ninja else "warn",
        "Ninja",
        ninja or "not found (falls back to Make)",
        "" if ninja else "Optional: install ninja-build for faster simulator builds",
    ))
    dbus = _pkg_version("dbus-1", env)
    checks.append((
        "ok" if dbus else "warn",
        "libdbus dev",
        dbus or "not found (optional: BLE simulator only)",
        "" if dbus else "Install libdbus-1-dev to build the BlueZ BLE simulator",
    ))
    chrome = which("google-chrome") or which("chromium") or which("chromium-browser")
    checks.append((
        "ok" if chrome else "warn",
        "Chrome/Chromium",
        chrome or "not found (Playwright fallback browser will be used)",
        "",
    ))
    ffmpeg = which("ffmpeg")
    checks.append((
        "ok" if ffmpeg else "warn",
        "ffmpeg",
        ffmpeg or "not found (optional: demo video tooling)",
        "",
    ))


def run_doctor(*, strict: bool = False) -> int:
    checks: list[tuple[str, str, str, str]] = []
    print("OSM developer environment")
    print("=" * 60)
    _check_sim_web(checks)
    checks.extend(firmware_doctor_checks())

    print(f"{'Status':<7} {'Area':<20} Details")
    print("-" * 60)
    fail_count = warn_count = 0
    for status, area, message, hint in checks:
        if status == "ok":
            print(f"{'PASS':<7} {area:<20} {message}")
        elif status == "warn":
            warn_count += 1
            print(f"{'WARN':<7} {area:<20} {message}")
            if hint:
                print(f"        {'':<20} → {hint}")
        else:
            fail_count += 1
            print(f"{'FAIL':<7} {area:<20} {message}")
            if hint:
                print(f"        {'':<20} → {hint}")
    print("-" * 60)
    print(f"{len(checks) - fail_count - warn_count} passed, {warn_count} warnings, {fail_count} failed")
    if fail_count:
        print("\nFix failures above, then run './dev doctor' again.")
        return 1
    if strict and warn_count:
        print("\nStrict mode: warnings treated as failures.")
        return 1
    print("\nReady. Try:")
    print("  ./dev up              # two simulators + web companion")
    print("  ./dev test quick      # fast automated checks")
    print("  ./dev firmware doctor # ESP-IDF / USB-JTAG readiness")
    return 0


def setup_submodules() -> int:
    if not which("git"):
        raise ToolError("git not found")
    info("Initializing git submodules (LVGL)…")
    run_command(["git", "submodule", "update", "--init", "--recursive"], cwd=REPO_ROOT)
    ok("Submodules ready")
    return 0
