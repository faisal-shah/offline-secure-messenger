#!/usr/bin/env python3
"""Gated hardware Task-WDT reset, crash-counter and safe-mode recovery test.

Requires a provisioned dev board with the debug console and the dev-only
CMD:TEST_HANG hook. The test deliberately stops the LVGL task from feeding
the 5 s Task WDT three times in a row, confirms the persistent abnormal-reset
counter and safe-mode screen, then clears it with Retry (no data erased).

Run (non-destructive recovery/Retry test):
    OSM_HARDWARE_RECOVERY_TEST=1 OSM_PORT=/dev/ttyACM0 \
        uv run --with pytest --with pyserial --no-project pytest \
        tests/firmware_recovery_test.py -v -s

Run (adds destructive confirmed safe-mode erase; leaves fresh Setup, so
re-provision with firmware_ui_test.py OSM_HARDWARE_UI_ERASE=1 afterward):
    OSM_HARDWARE_RECOVERY_ERASE=1 OSM_PORT=/dev/ttyACM0 \
        uv run --with pytest --with pyserial --no-project pytest \
        tests/firmware_recovery_test.py -v -s
"""
from __future__ import annotations

import json
import os
import sys
import time

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "tools"))

from osm_dev.hw_ui import FirmwareUi  # noqa: E402


def _diag(ui: FirmwareUi) -> dict:
    resp = ui.cmd("CMD:DIAG", 8.0)
    assert resp.startswith("CMD:DIAG:"), resp
    return json.loads(resp[len("CMD:DIAG:"):])


def _connect_rebooted(port: str, timeout: float = 25.0) -> FirmwareUi:
    deadline = time.time() + timeout
    last: Exception | None = None
    while time.time() < deadline:
        ui = None
        try:
            ui = FirmwareUi(port)
            ui.wait_ready(3.0)
            return ui
        except Exception as exc:
            last = exc
            if ui:
                ui.close()
            time.sleep(0.25)
    raise AssertionError(f"debug console did not return after reset: {last}")


def _send_hang_and_wait_reboot(ui: FirmwareUi, port: str) -> FirmwareUi:
    ui._send("CMD:TEST_HANG:10000")
    time.sleep(0.3)
    try:
        ui.close()
    except Exception:
        pass
    return _connect_rebooted(port)


@pytest.mark.skipif(os.environ.get("OSM_HARDWARE_RECOVERY_TEST") != "1",
                    reason="set OSM_HARDWARE_RECOVERY_TEST=1 for the physical board")
def test_hardware_watchdog_reset_crash_counter_and_safe_mode():
    port = os.environ.get("OSM_PORT") or "/dev/ttyACM0"
    ui = _connect_rebooted(port)
    try:
        # Clear any stale counter by letting a healthy boot run, then verify
        # a single deliberate hang resets via Task WDT and increments count.
        diag = _diag(ui)
        assert diag.get("safe_mode") == 0, diag
        # Hardware memory margins: internal heap minimum and per-task
        # high-water marks stay above conservative floors.
        assert diag.get("heap_min", 0) >= 32 * 1024, diag.get("heap_min")
        assert diag.get("tasks"), diag
        for task in diag["tasks"]:
            assert task["stack_free"] >= 256, task
        if int(diag.get("crash_count", 0)) != 0:
            time.sleep(31.0)
            assert int(_diag(ui).get("crash_count", -1)) == 0
        pre_lock = ui.cmd("CMD:LOCK_STATE", 5.0)
        print("pre", pre_lock)

        ui = _send_hang_and_wait_reboot(ui, port)
        diag = _diag(ui)
        print("after hang 1", {k: diag.get(k) for k in
                               ("reset", "crash_count", "crash_limit", "safe_mode")})
        assert diag.get("reset") in ("Task WDT", "Watchdog", "Panic"), diag
        assert diag.get("crash_count") == 1 and diag.get("safe_mode") == 0, diag

        # A healthy boot that runs 30 s clears the counter.
        time.sleep(31.0)
        assert _diag(ui).get("crash_count") == 0

        # Three consecutive quick abnormal resets enter safe mode.
        for expected in (1, 2):
            ui = _send_hang_and_wait_reboot(ui, port)
            diag = _diag(ui)
            assert diag.get("crash_count") == expected, diag
            assert diag.get("safe_mode") == 0, diag
        ui = _send_hang_and_wait_reboot(ui, port)
        diag = _diag(ui)
        print("after hang 3", {k: diag.get(k) for k in
                               ("reset", "crash_count", "crash_limit", "safe_mode")})
        assert diag.get("safe_mode") == 1, diag
        assert diag.get("crash_count", 0) >= 3, diag
        assert ui.cmd("CMD:TEXT:safe_title", 5.0) == "CMD:TEXT:Safe mode"
        detail = ui.cmd("CMD:TEXT:safe_detail", 5.0)
        assert "3 abnormal resets" in detail and "limit 3" in detail, detail
        assert ui.cmd("CMD:FIND_NAME:safe_retry_btn", 5.0).startswith("CMD:RECT:")

        # Retry clears the crash counter and reboots normally without erasing.
        # The tap callback calls esp_restart() synchronously, so no CMD reply
        # is sent before the USB console resets.
        ui._send("CMD:TAP_OBJ:safe_retry_btn")
        time.sleep(0.3)
        ui.close()
        ui = _connect_rebooted(port)
        diag = _diag(ui)
        print("after retry", {k: diag.get(k) for k in
                              ("reset", "crash_count", "crash_limit", "safe_mode")})
        assert diag.get("safe_mode") == 0, diag
        assert diag.get("crash_count") == 0, diag
        post_lock = ui.cmd("CMD:LOCK_STATE", 5.0)
        # Reboot with a configured PIN locks the device and leaves vault data
        # unloaded; the PIN/corruption/host fields must be unchanged otherwise.
        assert "locked=1" in post_lock, post_lock
        assert "pin=1" in post_lock and "corrupt=0" in post_lock, post_lock
        assert "hosts=0" in post_lock and "failed=0" in post_lock, post_lock
        assert "pin=1" in pre_lock, pre_lock
    finally:
        try:
            ui.close()
        except Exception:
            pass


@pytest.mark.skipif(os.environ.get("OSM_HARDWARE_RECOVERY_ERASE") != "1",
                    reason="set OSM_HARDWARE_RECOVERY_ERASE=1 for destructive safe-mode erase")
def test_hardware_safe_mode_confirmed_erase_resets_to_setup():
    """Destructive: enters safe mode via 3 hangs, confirms Erase all data on
    the safe screen, and verifies internal storage/NVS are wiped and the
    device boots fresh Setup. Re-provision/erase with firmware_ui_test.py
    after running this test."""
    port = os.environ.get("OSM_PORT") or "/dev/ttyACM0"
    ui = _connect_rebooted(port)
    try:
        diag = _diag(ui)
        if int(diag.get("safe_mode", 0)) == 1:
            pass
        else:
            for _ in range(3):
                ui = _send_hang_and_wait_reboot(ui, port)
            diag = _diag(ui)
        assert diag.get("safe_mode") == 1, diag
        assert ui.cmd("CMD:TEXT:safe_title", 5.0) == "CMD:TEXT:Safe mode"
        assert ui.cmd("CMD:TAP_OBJ:safe_erase_btn", 5.0).startswith("CMD:OK:")
        rect = ui.cmd("CMD:FIND_NAME:safe_erase_confirm_btn", 5.0)
        assert rect.startswith("CMD:RECT:"), rect
        ui._send("CMD:TAP_OBJ:safe_erase_confirm_btn")
        time.sleep(0.5)
        try:
            ui.close()
        except Exception:
            pass
        ui = _connect_rebooted(port, timeout=30.0)
        diag = _diag(ui)
        state = ui.cmd("CMD:LOCK_STATE", 5.0)
        ui_state = ui.cmd("CMD:UI_STATE", 5.0)
        print("after safe erase", diag.get("reset"), state, ui_state)
        assert diag.get("safe_mode") == 0 and diag.get("crash_count") == 0, diag
        assert "pin=0" in state and "corrupt=0" in state, state
        assert "screen=SETUP" in ui_state, ui_state
        # Fresh setup starts with key generation; Continue appears once the
        # new real X25519 keypair exists.
        assert ui.cmd("CMD:FIND_NAME:generate_keypair_btn", 5.0).startswith("CMD:RECT:")
        ui.tap_obj("generate_keypair_btn", timeout=15.0)
        ui.wait_for(lambda: ui.find_rect("setup_continue_btn"),
                    timeout=5.0, desc="setup continue button after fresh keygen")
        assert "identity=1" in ui.cmd("CMD:LOCK_STATE", 5.0)
    finally:
        try:
            ui.close()
        except Exception:
            pass
