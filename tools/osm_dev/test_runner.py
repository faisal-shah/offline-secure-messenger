"""Unified test runner with isolated artifacts and sanitizer/QEMU suites."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Callable

from . import REPO_ROOT
from .build import build_sim, ensure_sim, sim_binary
from .firmware import build_firmware, qemu_test_firmware
from .util import (
    ToolError,
    build_env,
    dim,
    error,
    ok,
    print_cmd,
    state_root,
    utc_stamp,
)

SUITE_DESCRIPTIONS = {
    "tooling": "Developer CLI unit + live session lifecycle tests",
    "node": "Companion protocol, transport, TOTP/QR + firmware package unit tests (node --test)",
    "bridge": "Local bridge HTTP API tests",
    "builtin": "Built-in simulator checks + screenshots + persistence validation",
    "touch": "Touch device UI, Home launcher, Nearby exchange, recovery + password-manager/TOTP data, protocol v2 and USB CDC adapter suites",
    "storage": "Storage OSM2 multi-chunk/corruption fail-closed, SD mirror and JSON escaping tests",
    "firmware_update": "Signed firmware update protocol, policy and UI tests",
    "fuzz": "Fuzz/soak protocol + package parser + lock cooldown regressions",
    "fido2": "FIDO2/U2F security-key protocol, ES256, CTAPHID/BLE framing + touch prompt",
    "e2e": "TCP protocol / adversarial / lock / SD integration",
    "webui": "Playwright browser UI/PWA flows (offline shell, BLE/simulator/Web Serial CDC pairing, messages, firmware, authenticator) against live simulators",
    "authsite": "Local password/TOTP/WebAuthn test site browser flows (Playwright virtual authenticator)",
    "asan": "ASan/UBSan build: built-in + touch + critical E2E subset + fw-update + fuzz",
    "qemu": "ESP32-S3 firmware under QEMU: boot, A/B OTA, storage, erase, lock, protocol",
}

SUITE_GROUPS = {
    "quick": ["tooling", "node", "bridge", "builtin", "fido2"],
    "ui": ["builtin", "touch", "webui"],
    "standard": ["tooling", "node", "bridge", "builtin", "touch", "storage",
                 "firmware_update", "fuzz", "fido2", "e2e", "webui",
                 "authsite"],
    "all": ["standard", "asan", "qemu"],
}

ASAN_E2E_TESTS = [
    "tests/e2e_test.py::test_sd_encrypted_mirror_and_fallback",
    "tests/e2e_test.py::test_config_corruption_guards",
    "tests/e2e_test.py::test_lock_vault_at_rest_locked_inbox_and_boot_lock",
    "tests/e2e_test.py::test_input_validation_and_partial_tcp_frames",
]


def resolve_suites(requested: list[str]) -> list[str]:
    if not requested:
        requested = ["standard"]
    resolved: list[str] = []

    def add(name: str) -> None:
        if name in SUITE_GROUPS:
            for sub in SUITE_GROUPS[name]:
                add(sub)
            return
        if name not in SUITE_DESCRIPTIONS:
            raise ToolError(
                f"Unknown test suite '{name}'. "
                f"Choose from: {', '.join(SUITE_DESCRIPTIONS)} or groups "
                f"{', '.join(SUITE_GROUPS)}"
            )
        if name not in resolved:
            resolved.append(name)

    for item in requested:
        add(item)
    return resolved


def list_suites() -> None:
    print("Individual suites:")
    for name, desc in SUITE_DESCRIPTIONS.items():
        print(f"  {name:<9} {desc}")
    print("\nGroups:")
    for name, members in SUITE_GROUPS.items():
        print(f"  {name:<9} {', '.join(members)}")
    print("\nDefault: standard (use 'all' for sanitizers + QEMU)")


class Runner:
    def __init__(self, artifacts: Path, *, no_build: bool = False):
        self.artifacts = artifacts
        self.no_build = no_build
        self._sim_ready = False
        self.screenshots = artifacts / "screenshots"
        self.screenshots.mkdir(parents=True, exist_ok=True)

    def base_env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = build_env({
            "SDL_VIDEODRIVER": "dummy",
            "PYTHONUNBUFFERED": "1",
            "OSM_SCREENSHOT_DIR": str(self.screenshots),
        })
        if extra:
            env.update(extra)
        return env

    def ensure_sim(self) -> Path:
        if not self._sim_ready:
            if self.no_build and not sim_binary("sim").is_file():
                raise ToolError("Simulator not built and --no-build was requested")
            binary = ensure_sim("sim", build=not self.no_build)
            self._sim_ready = True
        return sim_binary("sim")

    def run_stream(
        self,
        name: str,
        cmd: list[str],
        *,
        cwd: Path,
        env: dict[str, str],
    ) -> int:
        log_path = self.artifacts / f"{name}.log"
        print(dim(f"  $ {print_cmd(cmd)}  (cwd {cwd.relative_to(REPO_ROOT) if cwd.is_relative_to(REPO_ROOT) else cwd})"))
        with open(log_path, "w", encoding="utf-8") as log:
            proc = subprocess.Popen(
                cmd,
                cwd=str(cwd),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            assert proc.stdout is not None
            try:
                for line in proc.stdout:
                    print(line, end="")
                    log.write(line)
            except KeyboardInterrupt:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                raise
            finally:
                proc.stdout.close()
            return proc.wait()

    def run_checked(self, name: str, cmd: list[str], *, cwd: Path,
                    env: dict[str, str], allow_nonzero: bool = False) -> int:
        rc = self.run_stream(name, cmd, cwd=cwd, env=env)
        if rc != 0 and not allow_nonzero:
            raise ToolError(f"{name} exited with status {rc} (log: {self.artifacts / (name + '.log')})")
        return rc

    # --- individual suites -------------------------------------------------
    def suite_tooling(self) -> None:
        self.ensure_sim()
        self.run_checked(
            "tooling",
            ["uv", "run", "--with", "pytest", "--no-project", "pytest",
             "tests/dev_tool_test.py", "tests/ble_session_test.py", "-q"],
            cwd=REPO_ROOT,
            env=self.base_env(),
        )

    def suite_node(self) -> None:
        self.run_checked(
            "node",
            ["node", "--test", "companion-app/tests/protocol.test.mjs",
             "companion-app/tests/firmware.test.mjs",
             "companion-app/tests/totp.test.mjs"],
            cwd=REPO_ROOT,
            env=self.base_env(),
        )

    def suite_bridge(self) -> None:
        self.run_checked(
            "bridge",
            ["uv", "run", "--with", "pytest", "--no-project", "pytest",
             "companion-app/tests/bridge_api_test.py", "-q"],
            cwd=REPO_ROOT,
            env=self.base_env(),
        )

    def _clean_sim_runtime(self, workdir: Path) -> None:
        workdir.mkdir(parents=True, exist_ok=True)
        for name in ("osm_data.img", "device_root.bin", "device_clock.json"):
            (workdir / name).unlink(missing_ok=True)
        for name in ("sdcard", "screenshots"):
            path = workdir / name
            if path.is_dir():
                shutil.rmtree(path)
            elif path.exists():
                path.unlink()

    def _run_builtin_test(self, binary: Path, workdir: Path, log_name: str,
                          env: dict[str, str]) -> None:
        self._clean_sim_runtime(workdir)
        log_path = self.artifacts / f"{log_name}.log"
        rc = self.run_stream(log_name, [str(binary), "--test"], cwd=workdir, env=env)
        text = log_path.read_text(errors="replace") if log_path.exists() else ""
        match = re.search(r"TEST RESULTS: (\d+) passed, (\d+) failed", text)
        if rc != 0:
            raise ToolError(f"Built-in tests exited with status {rc}")
        if not match:
            raise ToolError("Built-in test output had no TEST RESULTS summary")
        passed, failed = int(match.group(1)), int(match.group(2))
        if failed != 0 or passed == 0:
            raise ToolError(f"Built-in tests failed: {passed} passed, {failed} failed")
        shots = workdir / "screenshots"
        expected = {
            "01_contacts_empty.bmp", "02_contacts_empty.bmp",
            "03_contact_alice_pending.bmp", "04_key_exchange_pending.bmp",
            "05_key_exchange_complete.bmp", "06_contacts_established.bmp",
            "07_conversation_screen.bmp", "08_message_sent.bmp",
            "09_inbox_after_send.bmp", "10_conversation_sent.bmp",
            "11_conversation_received.bmp", "12_inbox_unread.bmp",
            "13_contacts_bob_pending.bmp", "14_contacts_bob_established.bmp",
            "15_contacts_with_contacts.bmp", "16_inbox_both_contacts.bmp",
            "17_contacts_after_reload.bmp", "18_final_conversation.bmp",
            "19_interactive_key_exchange.bmp",
            "20_interactive_contacts_after_back.bmp",
            "21_interactive_established.bmp",
            "22_interactive_conversation_sent.bmp",
            "23_interactive_inbox.bmp", "24_interactive_conversation.bmp",
            "25_interactive_contacts_final.bmp",
            "26_interactive_two_contacts.bmp",
            "27_interactive_inbox_unread.bmp",
            "28_interactive_contacts_unread.bmp",
            "29_persistence_contacts_reload.bmp",
            "30_msg_deleted.bmp", "31_thread_deleted.bmp",
            "32_contact_deleted.bmp", "33_setup_screen.bmp",
        }
        produced = {p.name for p in shots.glob("*.bmp")} if shots.is_dir() else set()
        missing = sorted(expected - produced)
        if missing:
            raise ToolError(f"Missing screenshots: {', '.join(missing)}")
        small = [p.name for p in shots.glob("*.bmp")
                 if p.stat().st_size < 50000]
        if small:
            raise ToolError(f"Screenshots too small: {', '.join(small)}")
        data_img = workdir / "osm_data.img"
        if not data_img.is_file() or data_img.stat().st_size < 65536:
            raise ToolError("Persistent LittleFS image osm_data.img missing/too small")
        dest = self.artifacts / f"{log_name}-screenshots"
        if dest.exists():
            shutil.rmtree(dest)
        shutil.copytree(shots, dest)
        ok(f"Built-in: {passed} passed, {failed} failed, {len(produced)} screenshots")

    def suite_builtin(self) -> None:
        binary = self.ensure_sim()
        workdir = REPO_ROOT / "osm" / "build"
        self._run_builtin_test(binary, workdir, "builtin", self.base_env())

    def suite_touch(self) -> None:
        self.ensure_sim()
        env = self.base_env({"OSM_SCREENSHOT_DIR": str(self.artifacts / "touch-screenshots")})
        self.run_checked(
            "touch",
            ["uv", "run", "--with", "pytest", "--with", "pynacl",
             "--with", "cryptography", "--with", "pillow",
             "--no-project", "pytest", "tests/ui_touch_test.py",
             "tests/ui_home_test.py", "tests/ui_nearby_test.py",
             "tests/ui_password_manager_test.py",
             "tests/password_manager_data_test.py",
             "tests/ui_totp_test.py",
             "tests/totp_data_test.py",
             "tests/totp_protocol_test.py",
             "tests/protocol_v2_test.py",
             "tests/usb_cdc_client_test.py", "-q"],
            cwd=REPO_ROOT,
            env=env,
        )

    def suite_storage(self) -> None:
        self.ensure_sim()
        self.run_checked(
            "storage",
            ["uv", "run", "--with", "pytest", "--with", "pynacl",
             "--with", "cryptography", "--with", "pillow",
             "--no-project", "pytest", "tests/storage_data_test.py", "-q"],
            cwd=REPO_ROOT,
            env=self.base_env(),
        )

    def suite_firmware_update(self) -> None:
        self.ensure_sim()
        self.run_checked(
            "firmware-update",
            ["uv", "run", "--with", "pytest", "--with", "pynacl",
             "--with", "cryptography", "--no-project", "pytest",
             "tests/fw_update_test.py", "-q"],
            cwd=REPO_ROOT,
            env=self.base_env(),
        )

    def suite_fuzz(self) -> None:
        self.ensure_sim()
        self.run_checked(
            "fuzz",
            ["uv", "run", "--with", "pytest", "--with", "pynacl",
             "--with", "cryptography", "--no-project", "pytest",
             "tests/fuzz_soak_test.py", "-q"],
            cwd=REPO_ROOT,
            env=self.base_env(),
        )

    def suite_fido2(self) -> None:
        self.ensure_sim()
        self.run_checked(
            "fido2",
            ["uv", "run", "--with", "pytest", "--with", "cryptography",
             "--with", "pillow", "--no-project",
             "pytest", "tests/fido2_test.py", "-q"],
            cwd=REPO_ROOT,
            env=self.base_env(),
        )

    def suite_e2e(self) -> None:
        self.ensure_sim()
        self.run_checked(
            "e2e",
            ["uv", "run", "--with", "pytest", "--with", "pynacl",
             "--with", "cryptography", "--no-project", "pytest",
             "tests/e2e_test.py", "-q"],
            cwd=REPO_ROOT,
            env=self.base_env(),
        )

    def suite_authsite(self) -> None:
        self.run_checked(
            "authsite",
            ["uv", "run", "--with", "pytest", "--with", "cryptography",
             "--with", "playwright", "--no-project", "pytest",
             "tests/auth_site_test.py", "-q"],
            cwd=REPO_ROOT,
            env=self.base_env(),
        )

    def suite_webui(self) -> None:
        self.ensure_sim()
        env = self.base_env({"OSM_SCREENSHOT_DIR": str(self.artifacts / "web-screenshots")})
        rc = self.run_checked(
            "webui",
            ["uv", "run", "--with", "playwright", "--with", "pynacl",
             "--with", "pillow", "--with", "cryptography",
             "--no-project", "python", "companion-app/tests/ui_test.py"],
            cwd=REPO_ROOT,
            env=env,
        )
        if rc == 0 and "WEB UI TEST PASSED" not in (self.artifacts / "webui.log").read_text(errors="replace"):
            raise ToolError("Browser UI test did not print WEB UI TEST PASSED")
        self.run_checked(
            "totp-webui",
            ["uv", "run", "--with", "playwright", "--with", "cryptography",
             "--with", "pillow", "--no-project", "python",
             "companion-app/tests/totp_ui_test.py"],
            cwd=REPO_ROOT,
            env=self.base_env({"OSM_SCREENSHOT_DIR": str(self.artifacts / "totp-web-screenshots")}),
        )
        if "TOTP WEB UI TEST PASSED" not in (self.artifacts / "totp-webui.log").read_text(errors="replace"):
            raise ToolError("TOTP browser UI test did not print TOTP WEB UI TEST PASSED")
        self.run_checked(
            "pwa-webui",
            ["uv", "run", "--with", "playwright", "--with", "pynacl",
             "--no-project", "python", "companion-app/tests/pwa_test.py"],
            cwd=REPO_ROOT,
            env=self.base_env({
                "OSM_SCREENSHOT_DIR": str(self.artifacts / "pwa-screenshots"),
            }),
        )
        if "PWA TEST PASSED" not in (self.artifacts / "pwa-webui.log").read_text(errors="replace"):
            raise ToolError("PWA browser test did not print PWA TEST PASSED")

    def suite_asan(self) -> None:
        if self.no_build:
            asan_bin = sim_binary("asan")
            if not asan_bin.is_file():
                raise ToolError("ASan simulator not built and --no-build was requested")
        else:
            asan_bin = build_sim("asan")
        sanitize_env = {
            "OSM_SIM_BINARY": str(asan_bin),
            "ASAN_OPTIONS": "detect_leaks=0",
            "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1",
        }
        asan_work = self.artifacts / "asan-builtin"
        self._run_builtin_test(
            asan_bin, asan_work, "asan-builtin", self.base_env(sanitize_env)
        )
        self.run_checked(
            "asan-touch",
            ["uv", "run", "--with", "pytest", "--with", "pynacl",
             "--with", "pillow", "--with", "cryptography",
             "--no-project", "pytest", "tests/ui_touch_test.py",
             "tests/ui_home_test.py", "tests/ui_nearby_test.py", "-q"],
            cwd=REPO_ROOT,
            env=self.base_env({
                **sanitize_env,
                "OSM_SCREENSHOT_DIR": str(self.artifacts / "asan-touch-screenshots"),
            }),
        )
        self.run_checked(
            "asan-e2e",
            ["uv", "run", "--with", "pytest", "--with", "pynacl",
             "--with", "cryptography", "--no-project",
             "pytest", *ASAN_E2E_TESTS, "-q"],
            cwd=REPO_ROOT,
            env=self.base_env(sanitize_env),
        )
        self.run_checked(
            "asan-fw-update",
            ["uv", "run", "--with", "pytest", "--with", "pynacl",
             "--with", "cryptography", "--no-project", "pytest",
             "tests/fw_update_test.py", "-q"],
            cwd=REPO_ROOT,
            env=self.base_env(sanitize_env),
        )
        self.run_checked(
            "asan-fuzz",
            ["uv", "run", "--with", "pytest", "--with", "pynacl",
             "--with", "cryptography", "--no-project", "pytest",
             "tests/fuzz_soak_test.py", "-q"],
            cwd=REPO_ROOT,
            env=self.base_env(sanitize_env),
        )
        self.run_checked(
            "asan-storage",
            ["uv", "run", "--with", "pytest", "--with", "pynacl",
             "--with", "cryptography", "--with", "pillow", "--no-project",
             "pytest", "tests/storage_data_test.py", "-q"],
            cwd=REPO_ROOT,
            env=self.base_env(sanitize_env),
        )
        self.run_checked(
            "asan-fido2",
            ["uv", "run", "--with", "pytest", "--with", "cryptography",
             "--with", "pillow", "--no-project",
             "pytest", "tests/fido2_test.py", "-q"],
            cwd=REPO_ROOT,
            env=self.base_env(sanitize_env),
        )

    def suite_qemu(self) -> None:
        if not self.no_build:
            build_firmware(profile="qemu")
        log = state_root() / "logs" / "firmware-qemu.log"
        try:
            qemu_test_firmware(build=False, timeout=180.0)
        finally:
            if log.is_file():
                shutil.copy2(log, self.artifacts / "qemu.log")

    def dispatch(self, suite: str) -> None:
        method: Callable[[], None] = getattr(self, f"suite_{suite}")
        method()


def run_tests(
    suites: list[str],
    *,
    keep_going: bool = False,
    no_build: bool = False,
) -> int:
    resolved = resolve_suites(suites)
    root = state_root() / "test-runs"
    root.mkdir(parents=True, exist_ok=True)
    artifacts = root / utc_stamp()
    if artifacts.exists():
        artifacts = root / f"{utc_stamp()}-{os.getpid()}"
    artifacts.mkdir(parents=True, exist_ok=True)
    latest = root / "latest"
    try:
        if latest.is_symlink() or latest.exists():
            latest.unlink()
        latest.symlink_to(artifacts, target_is_directory=True)
    except OSError:
        pass

    print(f"OSM test run: {', '.join(resolved)}")
    print(f"Artifacts: {artifacts}")
    runner = Runner(artifacts, no_build=no_build)
    results: list[tuple[str, str, float, str]] = []
    for suite in resolved:
        print()
        print(f"=== {suite}: {SUITE_DESCRIPTIONS[suite]} ===")
        started = time.monotonic()
        try:
            runner.dispatch(suite)
            elapsed = time.monotonic() - started
            results.append((suite, "PASS", elapsed, ""))
            ok(f"{suite} passed ({elapsed:.1f}s)")
        except KeyboardInterrupt:
            results.append((suite, "INTERRUPTED", time.monotonic() - started, "Ctrl+C"))
            break
        except Exception as exc:  # noqa: BLE001 - report user-facing failures
            elapsed = time.monotonic() - started
            results.append((suite, "FAIL", elapsed, str(exc)))
            error(f"{suite} failed: {exc}")
            if not keep_going:
                break

    print()
    print("Test summary")
    print("-" * 60)
    for suite, status, elapsed, message in results:
        line = f"{status:<6} {suite:<10} {elapsed:6.1f}s"
        if message and status != "PASS":
            line += f"  {message.splitlines()[0]}"
        print(line)
    print("-" * 60)
    print(f"Artifacts: {artifacts}")
    failed = any(status != "PASS" for _, status, _, _ in results)
    if failed and len(results) < len(resolved):
        skipped = ", ".join(resolved[len(results):])
        print(f"Not run: {skipped}")
    return 1 if failed else 0
