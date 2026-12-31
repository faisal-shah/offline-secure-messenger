# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "pytest",
#     "pyserial",
#     "pynacl",
#     "cryptography",
#     "pillow",
#     "bleak",
#     "pyusb",
# ]
# ///
"""Hardware power-fault tests using the switchable USB hub port.

Gated by OSM_HARDWARE_POWER_FAULT_TEST=1. Requires the udev rule for the
Plugable USBC-HUB7BC VIA Labs hubs (2109:2817 / 2109:0817) documented in
docs/DEVELOPMENT.md and a battery-free board (or one whose 3.3 V rail drops
when USB VBUS is removed). The helper toggles PORT_POWER on both the USB2 and
USB3 controllers of the physical port; the board's rail capacitors need ~6 s
off for a full power-on reset. With multiple OSM boards attached, pass
OSM_BOARD_SERIAL (or OSM_SERIAL) or OSM_PORT to select the target board; a
single-board bench auto-selects.

    OSM_HARDWARE_POWER_FAULT_TEST=1 \
        OSM_BOARD_SERIAL=CC:68:C7:8D:F3:BC OSM_BLE_NAME=OSM-F3BC \\
        uv run --with pytest --with pyserial --with pynacl \\
               --with cryptography --with pillow --with bleak --with pyusb \\
               --no-project pytest tests/hardware_power_fault_test.py -q -s

Covers one-shot inactivity recovery, cold power-cycle recovery from composite
mode, cutting power mid-OTA over BLE and over USB composite (running slot and
host records remain intact), power loss right after the last image ACK and
after package commit, PIN-cooldown persistence across a cold power cut, power
loss during a pairing prompt, and TOTP entry persistence across a sudden power
loss. With OSM_HARDWARE_POWER_FAULT_ERASE=1 it also cuts power during the
in-app factory erase and during PIN vault creation (destructive; finishes by
re-provisioning the board with PIN 123456).
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "tools"))

from osm_dev.hw_ui import (  # noqa: E402
    FirmwareUi, RemoteDebugUi, scan_osm_ttys, usb_info_for_tty,
)
from osm_dev.usb_power import find_hub_port  # noqa: E402
from usb_cdc_client import UsbCdcClient  # noqa: E402
from osm_touch_helpers import TcpClient  # noqa: E402
from totp_test_helpers import provision_entry, totp_entry  # noqa: E402
import osm_dev.fw_pack as fw  # noqa: E402
from fw_update_test import (  # noqa: E402
    begin_update, parse_fw_ready, poll_until, send_stream_data,
    send_stream_image,
)

PIN = os.environ.get("OSM_HW_PIN", "123456")
USB_VID = 0x303A
USJ_PID = 0x1001
COMPOSITE_PID = 0x8053
PROXY = ROOT / "tools" / "osm_dev" / "ble_tcp_proxy.py"

pytestmark = pytest.mark.skipif(
    os.environ.get("OSM_HARDWARE_POWER_FAULT_TEST") != "1",
    reason="set OSM_HARDWARE_POWER_FAULT_TEST=1 to run hub power-fault tests",
)


def _diag(ui) -> dict:
    # USB-Serial/JTAG can briefly drop a command right after a reset/re-enum;
    # retry once after draining, matching firmware_ota_test's command helper.
    raw = ""
    for attempt in range(2):
        try:
            raw = ui.cmd("CMD:DIAG", 3.0)
            break
        except TimeoutError:
            if attempt:
                raise
            time.sleep(0.3)
            try:
                ui._drain(0.2)
            except Exception:
                pass
            ui.buf = b""
    return json.loads(raw.split("CMD:DIAG:", 1)[1])


_TARGET_SERIAL: str | None = None
_TARGET_INFO: dict | None = None


def _target_info() -> dict:
    """Resolve the one board this suite may power-cycle and drive.

    With two OSM boards on the bench hub, pass OSM_BOARD_SERIAL (or
    OSM_SERIAL) or OSM_PORT=/dev/ttyACM1 so the test never touches the other
    board. With a single board attached, auto-selection still works. The
    captured sysfs devpath stays stable across USJ/composite serial changes
    and hub power cycles, so it identifies the target in both modes.
    """
    global _TARGET_SERIAL, _TARGET_INFO
    if _TARGET_INFO is not None:
        return _TARGET_INFO
    serial = (os.environ.get("OSM_BOARD_SERIAL")
              or os.environ.get("OSM_SERIAL"))
    info = None
    if not serial:
        port = os.environ.get("OSM_PORT")
        if port:
            info = usb_info_for_tty(port)
            assert info and info.get("vid") == USB_VID, (
                f"OSM_PORT={port} is not an OSM USB console: {info!r}")
            serial = info.get("serial") or ""
        else:
            infos = scan_osm_ttys()
            if len(infos) != 1:
                raise AssertionError(
                    "multiple OSM boards attached; set OSM_BOARD_SERIAL or "
                    "OSM_PORT to select the target: "
                    f"{[(i['tty'], i.get('serial')) for i in infos]}")
            info = infos[0]
            serial = info.get("serial") or ""
    else:
        want = serial.upper()
        matches = [i for i in scan_osm_ttys()
                   if (i.get("serial") or "").upper() == want]
        if matches:
            info = matches[0]
        # Else assume the board is currently in composite mode; match by
        # device ID serial (OSM-<MAC>) if it was initially USJ serial.
    assert serial, "target OSM board has no USB serial descriptor"
    _TARGET_SERIAL = serial
    _TARGET_INFO = dict(info or {"serial": serial, "devpath": ""})
    return _TARGET_INFO


def _target_serial() -> str:
    return _target_info()["serial"]


def _target_ttys(pid: int) -> list[str]:
    target = _target_info()
    want = _target_serial().upper()
    want_devpath = target.get("devpath") or ""
    out = []
    for info in scan_osm_ttys():
        if info.get("pid") != pid:
            continue
        same_dev = bool(want_devpath) and info.get("devpath") == want_devpath
        same_serial = (info.get("serial") or "").upper() == want
        if not (same_dev or same_serial):
            continue
        out.append(info["tty"])
    return out


def _target_tty(pid: int) -> str | None:
    ttys = _target_ttys(pid)
    return ttys[0] if ttys else None


def _wait_target_tty(pid: int, timeout: float = 20.0) -> str:
    deadline = time.time() + timeout
    while time.time() < deadline:
        tty = _target_tty(pid)
        if tty:
            return tty
        time.sleep(0.1)
    raise AssertionError(
        f"target board serial {_target_serial()} pid {pid:04x} tty not found")


_TARGET_HUB = None


def _target_hub():
    global _TARGET_HUB
    if _TARGET_HUB is not None:
        return _TARGET_HUB
    target = _target_info()
    devpath = target.get("devpath") or ""
    if devpath:
        _TARGET_HUB = find_hub_port(devpath=devpath)
    else:
        _TARGET_HUB = find_hub_port(serial=_target_serial())
    return _TARGET_HUB


def _open_usj_ui(timeout: float = 25.0, max_uptime: int | None = None):
    deadline = time.time() + timeout
    last: Exception | None = None
    while time.time() < deadline:
        for tty in _target_ttys(USJ_PID):
            ui = None
            try:
                ui = FirmwareUi(tty)
                ui.wait_ready(timeout=3.5)
                if max_uptime is not None:
                    d = _diag(ui)
                    if d["uptime"] > max_uptime:
                        ui.close()
                        continue
                return ui
            except Exception as exc:  # noqa: BLE001 - retry while enumerating
                last = exc
                if ui:
                    ui.close()
        time.sleep(0.3)
    raise AssertionError(
        f"USJ debug console not ready for serial {_target_serial()}: {last!r}")


def _ensure_usj() -> FirmwareUi:
    """Return a USJ console UI, power-cycling out of composite mode if needed."""
    if _target_tty(COMPOSITE_PID) is not None:
        hub = _target_hub()
        hub.cycle(off_seconds=6.0)
        return _open_usj_ui(timeout=25.0, max_uptime=25)
    return _open_usj_ui(timeout=20.0)


def _unlock(ui, pin: str = PIN) -> None:
    if ui.find_rect("update_close_btn"):
        ui.tap_obj("update_close_btn")
    if ui.lock_state()["locked"]:
        ui.open_textarea("lock_pin_input")
        ui.type_text(pin)
        ui.tap_obj("unlock_btn", timeout=60.0)
    _home(ui)
    assert ui.lock_state()["locked"] == 0


def _home(ui) -> None:
    if ui.ui_state().get("screen") != "HOME":
        ui.swipe(160, 470, 160, 300, steps=10, step_ms=10)
    ui.wait_for(lambda: ui.ui_state().get("screen") == "HOME",
                timeout=6.0, desc="HOME")


def _unpair_all(ui) -> None:
    _home(ui)
    resp = ui.cmd("CMD:UNPAIR_ALL", timeout=10.0)
    assert resp.startswith("CMD:OK"), resp
    assert ui.lock_state()["hosts"] == 0


def _pick_proxy_port() -> int:
    for port in range(19209, 19199, -1):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("127.0.0.1", port))
            return port
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError("no free BLE proxy port in 19200-19209")


@contextmanager
def _ble_proxy():
    port = _pick_proxy_port()
    log_path = Path(f"/tmp/osm_ble_proxy_{os.getpid()}_{port}.log")
    log = open(log_path, "w", encoding="utf-8")
    proc = subprocess.Popen(
        [sys.executable, str(PROXY), "--port", str(port),
         "--name", os.environ.get("OSM_BLE_NAME", "OSM-F3BC")],
        cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, text=True)
    try:
        deadline = time.time() + 20.0
        while time.time() < deadline:
            if "PROXY_READY" in log_path.read_text(errors="replace"):
                break
            if proc.poll() is not None:
                raise RuntimeError(
                    f"BLE proxy exited: {log_path.read_text(errors='replace')}")
            time.sleep(0.2)
        else:
            raise RuntimeError("BLE proxy did not become ready")
        ca = TcpClient(port, "Power Fault Host")
        assert ca.connect(pair=False, timeout=5.0)
        try:
            yield ca
        finally:
            try:
                ca.disconnect()
            except Exception:
                pass
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        log.close()
        try:
            log_path.unlink()
        except OSError:
            pass


def _pair_ble(ca: TcpClient, ui) -> None:
    ca.pair_request()
    ui.wait_for(lambda: ui.find_rect("pair_approve_btn") is not None,
                timeout=8.0, desc="pair prompt")
    ui.tap_obj("pair_approve_btn", timeout=8.0)
    assert ca._wait_auth(b"OSM:PAIR_OK2:", 12.0), ca.last_error
    assert ca.token


def _real_ota_package(build: str) -> tuple[bytes, bytes]:
    image_path = ROOT / "firmware" / "build" / "osm_firmware.bin"
    if not image_path.is_file():
        pytest.skip("firmware/build/osm_firmware.bin missing; build dev firmware first")
    image = image_path.read_bytes()
    version = image[48:80].split(b"\0", 1)[0].decode("ascii")
    blob = fw.build_package(
        image, version=version, build=build, board="es3c35p",
        seed=fw._read_key_text(fw.DEV_KEY_FILE.read_text()),
        secure_version=fw._read_security_version())
    return image, blob


def _start_ota(ca, ui, blob: bytes, image_len: int):
    pending: list = []
    begin_update(ca, blob)
    st = poll_until(
        ca, pending,
        lambda d: d == b"OSM:FW_STATUS:prompt"
        or d.startswith((b"OSM:FW_DENIED:", b"OSM:FW_ERROR:")),
        timeout=10.0, desc="update prompt")
    assert st == b"OSM:FW_STATUS:prompt", st
    ui.wait_for(lambda: ui.find_rect("update_install_btn") is not None,
                timeout=6.0, desc="update_install_btn")
    ui.tap_obj("update_install_btn", timeout=8.0)
    ready = poll_until(
        ca, pending,
        lambda d: d.startswith((b"OSM:FW_READY:", b"OSM:FW_ERROR:",
                                b"OSM:FW_DENIED:")),
        timeout=15.0, desc="FW_READY")
    assert ready.startswith(b"OSM:FW_READY:2:"), ready
    info = parse_fw_ready(ready)
    assert info["image_size"] == image_len
    return pending, info


def _find_totp_ids(ui) -> set[int]:
    return {i for i in range(1, 33)
            if ui.find_rect(f"totp_entry_row:{i}") is not None}


@contextmanager
def _composite_session():
    """Arm one-shot composite boot, unlock, pair a test host over CDC."""
    usj = _ensure_usj()
    try:
        _unlock(usj)
        if usj.lock_state()["hosts"] > 0:
            _unpair_all(usj)
        resp = usj.cmd("CMD:USB_OTG:300")
        assert resp.startswith("CMD:OK:usb_otg_armed:300"), resp
    finally:
        usj.close()
    port = _wait_target_tty(COMPOSITE_PID, timeout=20.0)
    time.sleep(0.5)
    ca = UsbCdcClient(port, "Power Fault Composite")
    assert ca.open(), ca.last_error
    ui = RemoteDebugUi(ca.debug_cmd)
    assert ui.wait_ready(6.0).startswith("CMD:PONG:")
    try:
        if ui.lock_state()["locked"]:
            _unlock(ui)
        ca.pair_request()
        ui.wait_for(lambda: ui.find_rect("pair_approve_btn") is not None,
                    timeout=8.0, desc="pair prompt")
        ui.tap_obj("pair_approve_btn", timeout=8.0)
        assert ca._wait_auth(b"OSM:PAIR_OK2:", 12.0), ca.last_error
        yield ca, ui
    finally:
        try:
            ca.disconnect()
        except Exception:
            pass


def _power_cycle() -> None:
    hub = _target_hub()
    hub.power_off()
    time.sleep(6.0)
    hub.power_on()


def _assert_restored_vault_after_power_cut(ui, expected_slots) -> dict:
    d = _diag(ui)
    assert d["reset"] == "Power-on", d
    assert d["fw_slot"] in expected_slots, d
    lk = ui.lock_state()
    assert lk["locked"] == 1 and lk["pin"] == 1 and lk["corrupt"] == 0, lk
    assert lk["hosts"] == 1, lk
    _unlock(ui)
    _home(ui)
    assert ui.lock_state()["identity"] == 1
    _unpair_all(ui)
    ui.cmd("CMD:LOCK")
    return d


@pytest.fixture(scope="module", autouse=True)
def _cleanup_board():
    yield
    # Restore the shared dev board to USJ + locked + no test host records so
    # suites run after this one (e.g. the BLE web-app test) start clean.
    try:
        ui = _open_usj_ui(timeout=15.0)
        try:
            _unlock(ui)
            if ui.lock_state()["hosts"] > 0:
                ui.cmd("CMD:UNPAIR_ALL", timeout=10.0)
            ui.cmd("CMD:LOCK", timeout=5.0)
        finally:
            ui.close()
    except Exception:
        pass


def test_one_shot_timeout_recovers_to_usj():
    ui = _ensure_usj()
    try:
        assert "active=0" in ui.cmd("CMD:USB_STATE")
        resp = ui.cmd("CMD:USB_OTG:30")
        assert resp.startswith("CMD:OK:usb_otg_armed:30"), resp
    finally:
        ui.close()
    _wait_target_tty(COMPOSITE_PID, timeout=20.0)
    composite_seen = time.time()
    # Do not open the composite tty: any CDC activity would reset the timer.
    deadline = composite_seen + 50.0
    while time.time() < deadline:
        if _target_tty(USJ_PID) is not None:
            break
        time.sleep(0.1)
    else:
        raise AssertionError("one-shot composite mode did not time out to USJ")
    elapsed = time.time() - composite_seen
    assert 25.0 <= elapsed <= 45.0, elapsed
    ui = _open_usj_ui(timeout=15.0, max_uptime=20)
    try:
        assert "active=0,one_shot=0,timeout_s=0,armed=0" in ui.cmd("CMD:USB_STATE")
        d = _diag(ui)
        assert d["uptime"] <= 20, d
        lk = ui.lock_state()
        assert lk["locked"] == 1 and lk["pin"] == 1 and lk["corrupt"] == 0, lk
    finally:
        ui.close()


def test_cold_power_cycle_from_composite_recovers_to_usj():
    ui = _ensure_usj()
    before = _diag(ui)
    lock_before = ui.lock_state()
    resp = ui.cmd("CMD:USB_OTG:300")
    assert resp.startswith("CMD:OK:usb_otg_armed:300"), resp
    ui.close()
    port = _wait_target_tty(COMPOSITE_PID, timeout=20.0)
    time.sleep(0.5)
    ca = UsbCdcClient(port, "Power Cycle Check")
    assert ca.open(), ca.last_error
    dbg = RemoteDebugUi(ca.debug_cmd)
    assert dbg.wait_ready(6.0).startswith("CMD:PONG:")
    assert "active=1" in dbg.cmd("CMD:USB_STATE")
    ca.disconnect()

    hub = _target_hub()
    hub.cycle(off_seconds=6.0)
    ui = _open_usj_ui(timeout=25.0, max_uptime=25)
    try:
        d = _diag(ui)
        assert d["reset"] == "Power-on", d
        assert d["uptime"] <= 25, d
        assert d["fw_slot"] == before["fw_slot"]
        assert d["fw"] == before["fw"]
        lk = ui.lock_state()
        assert lk["locked"] == 1 and lk["pin"] == 1, lk
        assert lk["corrupt"] == 0 and lk["hosts"] == lock_before["hosts"], lk
        assert "active=0,one_shot=0,timeout_s=0,armed=0" in ui.cmd("CMD:USB_STATE")
    finally:
        ui.close()


def test_power_cut_mid_ble_ota_preserves_running_slot():
    ui = _ensure_usj()
    try:
        _unlock(ui)
        _unpair_all(ui)
        slot_before = _diag(ui)["fw_slot"]
        image, blob = _real_ota_package("ble-powercut")
        with _ble_proxy() as ca:
            _pair_ble(ca, ui)
            pending, info = _start_ota(ca, ui, blob, len(image))
            prefix = image[:min(len(image), 6000)]
            send_stream_data(ca, pending, prefix, start_offset=0, acked=0,
                             max_frame=info["max_frame"],
                             window=info["window"], wait_final=False)
            assert ui.find_rect("update_card") is not None
            hub = _target_hub()
            hub.power_off()
            time.sleep(6.0)
            hub.power_on()
    finally:
        try:
            ui.close()
        except Exception:
            pass
    ui = _open_usj_ui(timeout=25.0, max_uptime=25)
    try:
        d = _diag(ui)
        assert d["reset"] == "Power-on", d
        assert d["fw_slot"] == slot_before, (slot_before, d)
        lk = ui.lock_state()
        assert lk["locked"] == 1 and lk["hosts"] == 1 and lk["corrupt"] == 0, lk
        _unlock(ui)
        _home(ui)
        assert ui.find_rect("update_close_btn") is None
        ui.cmd("CMD:LOCK")
    finally:
        ui.close()


def test_power_cut_mid_composite_ota_preserves_slot():
    ui = _ensure_usj()
    try:
        if ui.lock_state()["hosts"] > 0:
            _unlock(ui)
            _unpair_all(ui)
        resp = ui.cmd("CMD:USB_OTG:300")
        assert resp.startswith("CMD:OK:usb_otg_armed:300"), resp
    finally:
        ui.close()
    port = _wait_target_tty(COMPOSITE_PID, timeout=20.0)
    time.sleep(0.5)
    ca = UsbCdcClient(port, "Composite PowerCut")
    assert ca.open(), ca.last_error
    ui = RemoteDebugUi(ca.debug_cmd)
    assert ui.wait_ready(6.0).startswith("CMD:PONG:")
    try:
        if ui.find_rect("update_close_btn"):
            ui.tap_obj("update_close_btn")
        if ui.lock_state()["locked"]:
            _unlock(ui)
        if ui.lock_state()["hosts"] > 0:
            _unpair_all(ui)
        slot_before = _diag(ui)["fw_slot"]
        ca.pair_request()
        ui.wait_for(lambda: ui.find_rect("pair_approve_btn") is not None,
                    timeout=8.0, desc="pair prompt")
        ui.tap_obj("pair_approve_btn", timeout=8.0)
        assert ca._wait_auth(b"OSM:PAIR_OK2:", 12.0), ca.last_error
        image, blob = _real_ota_package("usb-powercut")
        pending, info = _start_ota(ca, ui, blob, len(image))
        prefix = image[:min(len(image), 6000)]
        send_stream_data(ca, pending, prefix, start_offset=0, acked=0,
                         max_frame=info["max_frame"],
                         window=info["window"], wait_final=False)
        assert ui.find_rect("update_card") is not None
        hub = _target_hub()
        hub.power_off()
        time.sleep(6.0)
        hub.power_on()
    finally:
        try:
            ca.disconnect()
        except Exception:
            pass
    ui = _open_usj_ui(timeout=25.0, max_uptime=25)
    try:
        d = _diag(ui)
        assert d["reset"] == "Power-on", d
        assert d["fw_slot"] == slot_before, (slot_before, d)
        lk = ui.lock_state()
        assert lk["locked"] == 1 and lk["hosts"] == 1 and lk["corrupt"] == 0, lk
        _unlock(ui)
        _home(ui)
        assert ui.find_rect("update_close_btn") is None
        ui.cmd("CMD:LOCK")
    finally:
        ui.close()


def test_power_cut_during_pairing_prompt_creates_no_host():
    ui = _ensure_usj()
    try:
        _unlock(ui)
        _unpair_all(ui)
        with _ble_proxy() as ca:
            ca.pair_request()
            ui.wait_for(lambda: ui.find_rect("pair_approve_btn") is not None,
                        timeout=8.0, desc="pair prompt")
            hub = _target_hub()
            hub.power_off()
            time.sleep(6.0)
            hub.power_on()
    finally:
        try:
            ui.close()
        except Exception:
            pass
    ui = _open_usj_ui(timeout=25.0, max_uptime=25)
    try:
        _unlock(ui)
        lk = ui.lock_state()
        assert lk["hosts"] == 0 and lk["corrupt"] == 0, lk
        assert ui.find_rect("pair_approve_btn") is None
        _home(ui)
        ui.cmd("CMD:LOCK")
    finally:
        ui.close()


def test_totp_entry_survives_sudden_power_loss():
    ui = _ensure_usj()
    try:
        _unlock(ui)
        _unpair_all(ui)
        with _ble_proxy() as ca:
            _pair_ble(ca, ui)
            _home(ui)
            ui.tap_obj("home_app_auth")
            ui.wait_for(lambda: ui.ui_state().get("screen") == "TOTP",
                        timeout=5.0, desc="TOTP")
            before = _find_totp_ids(ui)
            resp = provision_entry(None, ca, totp_entry(title="PowerCut TOTP"))
            assert resp.startswith("OSM:TOTP_OK:"), resp
            _home(ui)
            ui.tap_obj("home_app_auth")
            ui.wait_for(lambda: ui.ui_state().get("screen") == "TOTP",
                        timeout=5.0, desc="TOTP")
            new_ids = sorted(_find_totp_ids(ui) - before)
            assert len(new_ids) == 1
            entry_id = new_ids[0]
            assert ui.text(f"totp_entry_name:{entry_id}") == "PowerCut TOTP"
            hub = _target_hub()
            hub.power_off()
            time.sleep(6.0)
            hub.power_on()
    finally:
        try:
            ui.close()
        except Exception:
            pass
    ui = _open_usj_ui(timeout=25.0, max_uptime=25)
    try:
        _unlock(ui)
        _home(ui)
        ui.tap_obj("home_app_auth")
        ui.wait_for(lambda: ui.ui_state().get("screen") == "TOTP",
                    timeout=5.0, desc="TOTP after power loss")
        assert entry_id in _find_totp_ids(ui)
        assert ui.text(f"totp_entry_name:{entry_id}") == "PowerCut TOTP"
        ui.tap_obj(f"totp_entry_row:{entry_id}")
        ui.wait_for(lambda: ui.ui_state().get("screen") == "TOTP_ENTRY",
                    timeout=5.0, desc="TOTP_ENTRY")
        ui.tap_obj("totp_edit_btn")
        ui.tap_obj("totp_delete_entry_btn")
        ui.tap_obj("totp_delete_confirm_btn")
        ui.wait_for(lambda: ui.ui_state().get("screen") == "TOTP"
                    and ui.find_rect(f"totp_entry_row:{entry_id}") is None,
                    timeout=5.0, desc="TOTP deleted")
        ui.cmd("CMD:LOCK")
    finally:
        ui.close()


def test_power_cut_after_transfer_during_verify_or_commit_preserves_data():
    slot_before = None
    version = None
    with _composite_session() as (ca, ui):
        slot_before = _diag(ui)["fw_slot"]
        image, blob = _real_ota_package("powercut-verify")
        version = image[48:80].split(b"\0", 1)[0].decode("ascii")
        pending, info = _start_ota(ca, ui, blob, len(image))
        send_stream_image(ca, pending, image, info["max_frame"],
                          info["window"], timeout=45.0)
        # The complete image is durably acknowledged; verification/commit
        # starts in the next device poll. Cut VBUS without waiting for it.
        _power_cycle()
    ui = _open_usj_ui(timeout=25.0, max_uptime=25)
    try:
        other = "ota_1" if slot_before == "ota_0" else "ota_0"
        d = _assert_restored_vault_after_power_cut(ui, (slot_before, other))
        assert d["fw"] == version, d
        assert ui.find_rect("update_card") is None
    finally:
        ui.close()


def test_power_cut_after_ota_commit_boots_new_slot():
    slot_before = None
    with _composite_session() as (ca, ui):
        slot_before = _diag(ui)["fw_slot"]
        image, blob = _real_ota_package("powercut-commit")
        version = image[48:80].split(b"\0", 1)[0].decode("ascii")
        pending, info = _start_ota(ca, ui, blob, len(image))
        send_stream_image(ca, pending, image, info["max_frame"],
                          info["window"], timeout=45.0)
        installed = poll_until(
            ca, pending,
            lambda d: d.startswith((b"OSM:FW_INSTALLED:", b"OSM:FW_ERROR:")),
            timeout=30.0, desc="FW_INSTALLED")
        assert installed == f"OSM:FW_INSTALLED:{version}:powercut-commit".encode(), installed
        # Cut power inside the 1.5 s delay before the scheduled restart so
        # the bootloader must boot and confirm the newly selected slot.
        _power_cycle()
    ui = _open_usj_ui(timeout=25.0, max_uptime=25)
    try:
        other = "ota_1" if slot_before == "ota_0" else "ota_0"
        d = _assert_restored_vault_after_power_cut(ui, (other,))
        assert d["fw"] == version, d
        assert ui.find_rect("update_card") is None
    finally:
        ui.close()


def test_power_cut_preserves_pin_cooldown():
    ui = _ensure_usj()
    try:
        if ui.lock_state()["locked"]:
            _unlock(ui)
        _home(ui)
        if ui.lock_state()["hosts"] > 0:
            _unpair_all(ui)
        ui.cmd("CMD:LOCK")
        ui.wait_for(lambda: ui.ui_state()["screen"] == "LOCK", timeout=5.0,
                    desc="LOCK before failures")
        for _ in range(5):
            ui.open_textarea("lock_pin_input")
            ui.type_text("000000")
            ui.tap_obj("unlock_btn", timeout=30.0)
            assert ui.ui_state()["screen"] == "LOCK"
        lk = ui.lock_state()
        assert lk["failed"] >= 5 and lk["cooldown"] > 0, lk
        _power_cycle()
    finally:
        try:
            ui.close()
        except Exception:
            pass
    ui = _open_usj_ui(timeout=25.0, max_uptime=25)
    try:
        d = _diag(ui)
        assert d["reset"] == "Power-on", d
        lk = ui.lock_state()
        assert lk["locked"] == 1 and lk["failed"] >= 5, lk
        assert lk["corrupt"] == 0 and lk["cooldown"] > 0, lk
        ui.open_textarea("lock_pin_input")
        ui.type_text(PIN)
        ui.tap_obj("unlock_btn", timeout=30.0)
        assert ui.ui_state()["screen"] == "LOCK"
        err = ui.text("lock_error")
        assert "Too many attempts" in err, err
        deadline = time.time() + 40.0
        while time.time() < deadline and ui.lock_state()["cooldown"] > 0:
            time.sleep(0.5)
        assert ui.lock_state()["cooldown"] == 0, ui.lock_state()
        ui.open_textarea("lock_pin_input")
        ui.type_text(PIN)
        ui.tap_obj("unlock_btn", timeout=30.0)
        ui.wait_for(lambda: ui.ui_state()["screen"] == "HOME", timeout=10.0,
                    desc="HOME after persisted cooldown")
        lk = ui.lock_state()
        assert lk["locked"] == 0 and lk["corrupt"] == 0, lk
        ui.cmd("CMD:LOCK")
    finally:
        ui.close()


@pytest.mark.skipif(os.environ.get("OSM_HARDWARE_POWER_FAULT_ERASE") != "1",
                    reason="set OSM_HARDWARE_POWER_FAULT_ERASE=1 for destructive erase/setup power cuts")
def test_power_cut_during_erase_and_pin_setup_recovers():
    ui = _ensure_usj()
    try:
        if ui.lock_state()["locked"]:
            _unlock(ui)
        _home(ui)
        assert ui.lock_state()["pin"] == 1
        ui.tap_obj("home_app_settings")
        ui.wait_for(lambda: ui.ui_state()["screen"] == "HOSTS", timeout=5.0,
                    desc="HOSTS before erase")
        ui.tap_obj("hosts_tab_settings")
        ui.tap_obj_scroll("erase_device_btn", top=132, bottom=476)
        assert ui.find_rect("erase_device_confirm_btn") is not None
        # The confirm callback runs the multi-second erase directly; stay in
        # the erase window and cut VBUS after the pending marker is staged.
        ui._send("CMD:TAP_OBJ:erase_device_confirm_btn")
        time.sleep(1.5)
        _power_cycle()
    finally:
        try:
            ui.close()
        except Exception:
            pass
    ui = _open_usj_ui(timeout=30.0, max_uptime=30)
    try:
        d = _diag(ui)
        assert d["reset"] == "Power-on", d
        st = ui.ui_state()
        lk = ui.lock_state()
        assert st["screen"] == "SETUP", st
        assert lk["pin"] == 0 and lk["locked"] == 0 and lk["corrupt"] == 0, lk

        # Start PIN vault creation on the recovered board and cut power while
        # PBKDF2 is still running, before lock/identity files are committed.
        ui.tap_obj("generate_keypair_btn", timeout=15.0)
        assert ui.find_rect("setup_continue_btn")
        ui.tap_obj("setup_continue_btn")
        ui.open_textarea("setup_pin_input")
        ui.type_text(PIN)
        ui.open_textarea("setup_pin_confirm")
        ui.type_text(PIN)
        ui._send("CMD:TAP_OBJ:setup_pin_save_btn")
        time.sleep(0.10)
        _power_cycle()
    finally:
        try:
            ui.close()
        except Exception:
            pass
    ui = _open_usj_ui(timeout=25.0, max_uptime=25)
    try:
        d = _diag(ui)
        assert d["reset"] == "Power-on", d
        st = ui.ui_state()
        lk = ui.lock_state()
        assert st["screen"] == "SETUP", st
        assert lk["pin"] == 0 and lk["locked"] == 0 and lk["corrupt"] == 0, lk

        # Normal setup + verify unlock completes after both interruptions.
        ui.tap_obj("generate_keypair_btn", timeout=15.0)
        assert ui.find_rect("setup_continue_btn")
        ui.tap_obj("setup_continue_btn")
        ui.open_textarea("setup_pin_input")
        ui.type_text(PIN)
        ui.open_textarea("setup_pin_confirm")
        ui.type_text(PIN)
        ui.tap_obj("setup_pin_save_btn", timeout=60.0)
        ui.wait_for(lambda: ui.ui_state()["screen"] == "HOME", timeout=10.0,
                    desc="HOME after recovered setup")
        lk = ui.lock_state()
        assert lk["pin"] == 1 and lk["identity"] == 1, lk
        assert lk["locked"] == 0 and lk["corrupt"] == 0, lk
        ui.cmd("CMD:LOCK")
        ui.wait_for(lambda: ui.ui_state()["screen"] == "LOCK", timeout=5.0,
                    desc="LOCK after recovered setup")
        ui.open_textarea("lock_pin_input")
        ui.type_text(PIN)
        ui.tap_obj("unlock_btn", timeout=60.0)
        ui.wait_for(lambda: ui.ui_state()["screen"] == "HOME", timeout=10.0,
                    desc="HOME after recovered unlock")
        lk = ui.lock_state()
        assert lk["locked"] == 0 and lk["corrupt"] == 0, lk
        ui.cmd("CMD:LOCK")
    finally:
        ui.close()
