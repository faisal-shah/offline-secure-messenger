"""Build orchestration for the desktop simulator and firmware."""
from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from pathlib import Path

from . import REPO_ROOT
from .util import (
    ToolError,
    build_env,
    detail,
    format_bytes,
    info,
    ok,
    run_command,
    which,
)


@dataclass(frozen=True)
class SimVariant:
    name: str
    build_dir: Path
    build_type: str
    ble: bool = False
    asan: bool = False
    description: str = ""


SIM_VARIANTS: dict[str, SimVariant] = {
    "sim": SimVariant(
        "sim", REPO_ROOT / "osm" / "build", "RelWithDebInfo",
        description="TCP simulator used by tests and the web bridge",
    ),
    "debug": SimVariant(
        "debug", REPO_ROOT / "osm" / "build-debug", "Debug",
        description="Simulator with full debug symbols for GDB",
    ),
    "asan": SimVariant(
        "asan", REPO_ROOT / "osm" / "build-asan", "RelWithDebInfo",
        asan=True,
        description="Simulator with AddressSanitizer + UBSan",
    ),
    "ble": SimVariant(
        "ble", REPO_ROOT / "osm" / "build-ble", "RelWithDebInfo",
        ble=True,
        description="Simulator with BlueZ BLE transport",
    ),
}


def sim_binary(variant: str) -> Path:
    if variant not in SIM_VARIANTS:
        raise ToolError(f"Unknown simulator variant: {variant}")
    return SIM_VARIANTS[variant].build_dir / "secure_communicator"


def build_sim(
    variant: str = "sim",
    *,
    clean: bool = False,
    jobs: int | None = None,
    verbose: bool = False,
) -> Path:
    if variant not in SIM_VARIANTS:
        raise ToolError(
            f"Unknown simulator variant '{variant}' "
            f"(choose from {', '.join(SIM_VARIANTS)})"
        )
    cfg = SIM_VARIANTS[variant]
    build_dir = cfg.build_dir
    if clean and build_dir.exists():
        info(f"Removing {build_dir.relative_to(REPO_ROOT)}")
        shutil.rmtree(build_dir)
    build_dir.mkdir(parents=True, exist_ok=True)

    env = build_env()
    cache = build_dir / "CMakeCache.txt"
    if not cache.exists():
        cmake_cmd: list[str] = ["cmake", "-S", str(REPO_ROOT / "osm"), "-B", str(build_dir)]
        if which("ninja"):
            cmake_cmd[1:1] = ["-G", "Ninja"]
        cmake_cmd += [
            f"-DCMAKE_BUILD_TYPE={cfg.build_type}",
            f"-DTRANSPORT_BLE={'ON' if cfg.ble else 'OFF'}",
            f"-DOSM_ENABLE_SANITIZERS={'ON' if cfg.asan else 'OFF'}",
        ]
        info(f"Configuring simulator '{variant}' ({cfg.description})")
        if verbose:
            detail(" ".join(cmake_cmd))
        run_command(cmake_cmd, env=env, check=True)

    jobs = jobs or max(1, os.cpu_count() or 1)
    info(f"Building simulator '{variant}' with {jobs} jobs")
    build_cmd = ["cmake", "--build", str(build_dir), "--parallel", str(jobs)]
    if verbose:
        detail(" ".join(build_cmd))
    run_command(build_cmd, env=env, check=True)

    binary = build_dir / "secure_communicator"
    if not binary.is_file():
        raise ToolError(f"Build finished without producing {binary}")
    ok(
        f"Simulator '{variant}': {binary.relative_to(REPO_ROOT)} "
        f"({format_bytes(binary.stat().st_size)})"
    )
    return binary


def ensure_sim(variant: str = "sim", *, build: bool = True) -> Path:
    binary = sim_binary(variant)
    if build:
        build_sim(variant)
    elif not binary.is_file():
        raise ToolError(
            f"Simulator binary missing: {binary.relative_to(REPO_ROOT)}. "
            "Run './dev build sim' first."
        )
    return binary


def clean_builds(
    *,
    sim: bool = True,
    firmware: bool = False,
    state: bool = False,
) -> None:
    from .util import state_root

    if sim:
        for cfg in SIM_VARIANTS.values():
            if cfg.build_dir.exists():
                info(f"Removing {cfg.build_dir.relative_to(REPO_ROOT)}")
                shutil.rmtree(cfg.build_dir)
    if firmware:
        for build_dir in [REPO_ROOT / "firmware" / "build",
                          REPO_ROOT / "firmware" / "build-prod",
                          REPO_ROOT / "firmware" / "build-qemu"]:
            if build_dir.exists():
                info(f"Removing {build_dir.relative_to(REPO_ROOT)}")
                shutil.rmtree(build_dir)
        for name in ("sdkconfig", "sdkconfig.old", "sdkconfig.qemu",
                     "sdkconfig.qemu.old", "sdkconfig.prod",
                     "sdkconfig.prod.old", "sdkconfig.prod.signing"):
            cfg = REPO_ROOT / "firmware" / name
            if cfg.exists():
                info(f"Removing {cfg.relative_to(REPO_ROOT)}")
                cfg.unlink()
    if state:
        root = state_root()
        if root.exists():
            info(f"Removing runtime state {root}")
            shutil.rmtree(root)
            root.mkdir(parents=True, exist_ok=True)
    ok("Clean complete")
