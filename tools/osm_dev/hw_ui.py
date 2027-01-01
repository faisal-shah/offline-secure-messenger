"""Host-side driver for the debug-only firmware touch console.

The ESP32-S3 dev firmware exposes a line-oriented CMD:... interface on the
USB-Serial/JTAG console (CONFIG_OSM_DEBUG_UI=y, disabled in production
builds). This module talks to that console over a raw tty so tests can tap,
swipe, long-press and query widget state on real hardware.

Requires the firmware to be built/flashed from a dev config; see
docs/DEVELOPMENT.md ("Debug touch console") for the command reference.
"""
from __future__ import annotations

import argparse
import glob
import os
import select
import sys
import termios
import time
from typing import Callable, Any


OSM_USB_VID = 0x303A
OSM_USJ_PIDS = (0x1001, 0x1002)
OSM_COMPOSITE_PID = 0x8053
DEFAULT_SYSFS_TTY_ROOT = "/sys/class/tty"
DEFAULT_TTY_GLOB = "/dev/ttyACM*"


def _read_text(path: str) -> str:
    try:
        with open(path, "r", encoding="ascii", errors="replace") as f:
            return f.read().strip()
    except OSError:
        return ""


def usb_info_for_tty(tty: str, sysfs_root: str = DEFAULT_SYSFS_TTY_ROOT) -> dict | None:
    """Return VID/PID/serial/devpath/interface for a /dev/ttyACM* node."""
    name = os.path.basename(tty)
    dev_link = os.path.join(sysfs_root, name, "device")
    if not os.path.lexists(dev_link):
        return None
    cur = os.path.realpath(dev_link)
    if not cur or not os.path.exists(cur):
        return None
    interface = None
    usb_dir = None
    for _ in range(10):
        if interface is None:
            bnum = _read_text(os.path.join(cur, "bInterfaceNumber"))
            if bnum:
                try:
                    interface = int(bnum, 16)
                except ValueError:
                    pass
        if usb_dir is None:
            vid_s = _read_text(os.path.join(cur, "idVendor"))
            pid_s = _read_text(os.path.join(cur, "idProduct"))
            if vid_s and pid_s:
                try:
                    usb_dir = cur
                    info = {
                        "tty": tty,
                        "name": name,
                        "vid": int(vid_s, 16),
                        "pid": int(pid_s, 16),
                        "serial": _read_text(os.path.join(cur, "serial")),
                        "devpath": os.path.basename(cur),
                        "interface": interface,
                    }
                    return info
                except ValueError:
                    return None
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return None


def scan_osm_ttys(sysfs_root: str = DEFAULT_SYSFS_TTY_ROOT,
                  tty_glob: str = DEFAULT_TTY_GLOB) -> list[dict]:
    """Enumerate OSM USB CDC ttys (303a:1001/1002/8053) with diagnostics."""
    out = []
    for tty in sorted(glob.glob(tty_glob)):
        info = usb_info_for_tty(tty, sysfs_root)
        if not info:
            continue
        if info["vid"] == OSM_USB_VID and info["pid"] in (*OSM_USJ_PIDS,
                                                           OSM_COMPOSITE_PID):
            out.append(info)
    out.sort(key=lambda d: (d["pid"], -1 if d["interface"] is None else d["interface"],
                            d["tty"]))
    return out


def describe_ports(sysfs_root: str = DEFAULT_SYSFS_TTY_ROOT,
                   tty_glob: str = DEFAULT_TTY_GLOB) -> str:
    infos = scan_osm_ttys(sysfs_root, tty_glob)
    if infos:
        lines = ["Detected OSM USB serial ports:"]
        for i in infos:
            iface = "" if i["interface"] is None else f" iface={i['interface']}"
            serial = f" serial={i['serial']}" if i["serial"] else ""
            lines.append(
                f"  {i['tty']} {i['vid']:04x}:{i['pid']:04x} "
                f"usb={i['devpath']}{iface}{serial}")
        return "\n".join(lines)
    other = []
    for tty in sorted(glob.glob(tty_glob)):
        info = usb_info_for_tty(tty, sysfs_root)
        if info:
            other.append(f"  {tty} {info['vid']:04x}:{info['pid']:04x}")
    if other:
        return "No OSM USB serial port found. Other ACM ports:\n" + "\n".join(other)
    return "No /dev/ttyACM* ports found (is the board connected?)"


def default_port() -> str:
    env = os.environ.get("OSM_PORT")
    if env:
        return env
    for info in scan_osm_ttys():
        if info["pid"] in OSM_USJ_PIDS:
            return info["tty"]
    raise RuntimeError(
        "No ESP32-S3 USB-Serial/JTAG debug console (303a:1001) found.\n"
        + describe_ports()
        + "\nUse the composite debug client for 303a:8053 mode, or set OSM_PORT.")


def candidate_ttys(port_hint: str | None = None,
                   identity: dict | None = None,
                   sysfs_root: str = DEFAULT_SYSFS_TTY_ROOT,
                   tty_glob: str = DEFAULT_TTY_GLOB) -> list[str]:
    """Ordered tty candidates for opening/reopening a debug console.

    An explicit port hint restricts the search to that port only. When a USB
    identity is known (for example across a reboot), only ttys on that
    physical device are returned: exact VID/PID/serial/devpath/interface
    matches first, then same-devpath matches for USB mode switches whose
    descriptor differs (USJ vs composite). An explicit hint never falls back
    to an unrelated board on a multi-board bench.
    """
    out: list[str] = []
    infos = scan_osm_ttys(sysfs_root, tty_glob)

    def add(path: str | None) -> None:
        if path and path not in out and os.path.exists(path):
            out.append(path)

    if identity:
        if port_hint and os.path.exists(port_hint):
            hint = usb_info_for_tty(port_hint, sysfs_root)
            same_dev = (
                hint is not None and (
                    (identity.get("devpath") and hint.get("devpath") == identity["devpath"])
                    or (identity.get("serial") and hint.get("serial") == identity["serial"])))
            if hint is None or same_dev:
                add(port_hint)
        exact, same_devpath = [], []
        for info in infos:
            if info["vid"] != identity.get("vid"):
                continue
            if info["pid"] != identity.get("pid"):
                continue
            if identity.get("serial") and info.get("serial") != identity["serial"]:
                continue
            if identity.get("interface") is not None and info.get("interface") != identity["interface"]:
                continue
            if identity.get("devpath") and info.get("devpath") != identity["devpath"]:
                continue
            exact.append(info)
        if identity.get("devpath"):
            for info in infos:
                if info["vid"] != identity.get("vid"):
                    continue
                if info.get("devpath") == identity["devpath"]:
                    same_devpath.append(info)
        for group in (exact, same_devpath):
            group.sort(key=lambda i: (
                0 if identity.get("serial") and i.get("serial") == identity["serial"] else 1,
                i["tty"]))
            for info in group:
                add(info["tty"])
        return out

    if port_hint:
        # Explicit port selection must not silently drift to another board
        # when the requested node is missing or still resetting.
        return [port_hint]
    for info in infos:
        if info["pid"] in OSM_USJ_PIDS:
            add(info["tty"])
    return out


def wait_for_console(port_hint: str | None = None,
                     identity: dict | None = None,
                     timeout: float = 25.0,
                     ready_timeout: float = 3.0,
                     require_ready: bool = True) -> "FirmwareUi":
    """Open a debug console, retrying across USB reset/re-enumeration."""
    deadline = time.time() + timeout
    last: Exception | None = None
    while time.time() < deadline:
        candidates = candidate_ttys(port_hint, identity)
        if not candidates and port_hint is None and not identity:
            try:
                candidates = [default_port()]
            except RuntimeError as exc:
                last = exc
        for tty in candidates:
            ui = None
            try:
                ui = FirmwareUi(tty)
                if require_ready:
                    ui.wait_ready(ready_timeout)
                return ui
            except Exception as exc:  # noqa: BLE001 - retry until deadline
                last = exc
                if ui:
                    ui.close()
        time.sleep(0.25)
    raise RuntimeError(
        f"debug console did not become ready within {timeout:.0f}s: {last!r}\n"
        + describe_ports())


_READ_ONLY_COMMANDS = frozenset({
    "CMD:PING", "CMD:UI_STATE", "CMD:STATE", "CMD:DIAG", "CMD:LOCK_STATE",
    "CMD:POWER", "CMD:BUSY", "CMD:TIME", "CMD:BATTERY", "CMD:SD",
    "CMD:TOUCH_STATE", "CMD:BLE_STATE", "CMD:FW_STATE", "CMD:PEER_STATE",
    "CMD:USB_STATE", "CMD:FIDO_STATE", "CMD:PM_STATE", "CMD:TOTP_STATE",
    "CMD:HID_STATE", "CMD:RECOVERY_STATE", "CMD:PBKDF2_KAT",
    "CMD:PM:STATS", "CMD:PM:RAW", "CMD:LP:STATS", "CMD:LP:RESULT",
})
_READ_ONLY_PREFIXES = (
    "CMD:TEXT:", "CMD:FIND:", "CMD:FIND_SUB:", "CMD:FIND_NAME:",
    "CMD:KEYPOS:",
)


def _is_read_only_command(line: str) -> bool:
    return line in _READ_ONLY_COMMANDS or (
        line.startswith(_READ_ONLY_PREFIXES) and
        len(line) > line.find(":") + 1)


class FirmwareUi:
    """Serial client for the firmware debug touch console."""

    def __init__(self, port: str | None = None):
        self.requested_port = port
        self.fd = -1
        self.port = port or default_port()
        self.usb = usb_info_for_tty(self.port)
        try:
            fd = os.open(self.port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        except OSError as exc:
            raise RuntimeError(
                f"could not open debug console {self.port}: {exc}\n"
                + describe_ports()) from exc
        self.fd = fd
        try:
            attrs = termios.tcgetattr(fd)
            attrs[0] = 0  # iflag
            attrs[1] = 0  # oflag
            attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
            attrs[3] = 0  # lflag
            attrs[6][termios.VMIN] = 0
            attrs[6][termios.VTIME] = 0
            termios.tcsetattr(fd, termios.TCSANOW, attrs)
        except Exception:
            self.close()
            raise
        self.buf = b""
        self.log: list[bytes] = []
        self.raw_log = bytearray()
        self.kb_mode = "lower"
        time.sleep(0.15)
        self._drain(0.15)
        self.buf = b""

    def close(self) -> None:
        if self.fd >= 0:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = -1

    def reopen(self, timeout: float = 25.0,
               ready_timeout: float = 3.0) -> "FirmwareUi":
        """Close the stale fd and reconnect to the same physical board.

        Matches the stored USB identity (VID/PID/serial/interface) so a
        renamed /dev/ttyACM* after reset or re-enumeration is still found.
        """
        identity = dict(self.usb) if self.usb else None
        hint = self.requested_port or self.port
        self.close()
        fresh = wait_for_console(hint, identity, timeout=timeout,
                                 ready_timeout=ready_timeout)
        self.port = fresh.port
        self.fd = fresh.fd
        self.usb = fresh.usb
        self.buf = b""
        self.kb_mode = "lower"
        fresh.fd = -1  # ownership transferred to self
        return self

    def __enter__(self) -> "FirmwareUi":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _drain(self, duration: float) -> None:
        end = time.time() + duration
        while time.time() < end:
            r, _, _ = select.select([self.fd], [], [], 0.02)
            if not r:
                continue
            try:
                data = os.read(self.fd, 65536)
                if data:
                    self.log.append(data)
                    self.raw_log.extend(data)
            except BlockingIOError:
                pass

    def _send(self, line: str) -> None:
        data = (line + "\n").encode()
        off = 0
        deadline = time.time() + 2.0
        while off < len(data):
            try:
                off += os.write(self.fd, data[off:])
            except BlockingIOError:
                if time.time() >= deadline:
                    raise
                select.select([], [self.fd], [], 0.05)

    def _read_response(self, timeout: float) -> str:
        end = time.time() + timeout
        while time.time() < end:
            while b"\n" in self.buf:
                raw, self.buf = self.buf.split(b"\n", 1)
                text = raw.decode(errors="replace").rstrip("\r")
                if text.startswith("CMD:"):
                    return text
            r, _, _ = select.select([self.fd], [], [], 0.05)
            if r:
                try:
                    data = os.read(self.fd, 65536)
                    if data:
                        self.buf += data
                        self.raw_log.extend(data)
                except BlockingIOError:
                    pass
        raise TimeoutError(
            f"timeout waiting for debug console response; partial={self.buf!r} "
            f"raw_tail={bytes(self.raw_log[-256:])!r}"
        )

    def cmd(self, line: str, timeout: float = 8.0) -> str:
        attempts = 3 if _is_read_only_command(line) else 1
        last_exc: TimeoutError | None = None
        for attempt in range(attempts):
            self.buf = b""
            self._send(line)
            try:
                return self._read_response(timeout)
            except TimeoutError as exc:
                last_exc = exc
                if attempt + 1 >= attempts:
                    raise
                # The ESP32-S3 USB-Serial/JTAG console can silently drop a
                # response (no-connection window / TX FIFO timeout) while the
                # read-only query itself is safe to repeat. Clear any partial
                # bytes before retrying the query.
                self.buf = b""
                self._drain(0.02)
                self.buf = b""
                time.sleep(0.05)
        assert last_exc is not None
        raise last_exc

    def wait_ready(self, timeout: float = 10.0) -> str:
        """Wait for the debug console to answer CMD:PING."""
        end = time.time() + timeout
        last: Exception | None = None
        while time.time() < end:
            self.buf = b""
            self._drain(0.15)
            self.buf = b""
            try:
                resp = self.cmd("CMD:PING", 2.5)
                if resp.startswith("CMD:PONG:"):
                    self._drain(0.1)
                    self.buf = b""
                    return resp
            except TimeoutError as exc:
                last = exc
                time.sleep(0.15)
        raise TimeoutError(f"debug console not responding: {last}")

    def ping(self) -> str:
        return self.cmd("CMD:PING", 2.0)

    def expect_ok(self, line: str, timeout: float = 8.0) -> str:
        resp = self.cmd(line, timeout)
        if not resp.startswith("CMD:OK:"):
            raise RuntimeError(f"{line} -> {resp}")
        return resp

    def _parse_kv(self, resp: str, prefix: str) -> dict[str, Any]:
        if not resp.startswith(prefix):
            raise RuntimeError(resp)
        out: dict[str, Any] = {}
        for item in resp[len(prefix):].split(","):
            if "=" not in item:
                continue
            key, value = item.split("=", 1)
            if key == "label":
                out[key] = value
            else:
                try:
                    out[key] = int(value)
                except ValueError:
                    out[key] = value
        return out

    def ui_state(self) -> dict[str, Any]:
        resp = self.cmd("CMD:UI_STATE")
        if not resp.startswith("CMD:UI:"):
            raise RuntimeError(resp)
        out: dict[str, Any] = {}
        for item in resp[len("CMD:UI:"):].split(","):
            if "=" in item:
                key, value = item.split("=", 1)
                out[key] = value
        return out

    def lock_state(self) -> dict[str, int]:
        resp = self.cmd("CMD:LOCK_STATE")
        if not resp.startswith("CMD:LOCK_STATE:"):
            raise RuntimeError(resp)
        out: dict[str, int] = {}
        for item in resp[len("CMD:LOCK_STATE:"):].split(","):
            if "=" in item:
                key, value = item.split("=", 1)
                out[key] = int(value)
        return out

    def busy(self) -> dict[str, Any]:
        return self._parse_kv(self.cmd("CMD:BUSY"), "CMD:BUSY:")

    def power(self) -> dict[str, Any]:
        return self._parse_kv(self.cmd("CMD:POWER"), "CMD:POWER:")

    def reset_busy(self) -> None:
        self.expect_ok("CMD:RESET_BUSY")

    def clock(self) -> dict[str, Any] | None:
        resp = self.cmd("CMD:TIME")
        if not resp.startswith("CMD:TIME:"):
            return None
        parts = resp[len("CMD:TIME:"):].split(":")
        if len(parts) < 5:
            return None
        return {
            "epoch": int(parts[0]),
            "local": ":".join(parts[1:4]),
            "tz": int(parts[4]),
        }

    def text(self, name: str) -> str:
        resp = self.cmd("CMD:TEXT:" + name)
        if not resp.startswith("CMD:TEXT:"):
            raise RuntimeError(resp)
        return resp[len("CMD:TEXT:"):]

    def _parse_rect(self, resp: str) -> dict[str, int] | None:
        if resp == "CMD:ERR:not_found" or resp == "CMD:ERR:key_not_found":
            return None
        if not resp.startswith("CMD:RECT:"):
            raise RuntimeError(resp)
        p = list(map(int, resp[len("CMD:RECT:"):].split(":")))
        return {
            "cx": p[0], "cy": p[1],
            "x1": p[2], "y1": p[3], "x2": p[4], "y2": p[5],
        }

    def find_rect(self, query: str, mode: str = "name") -> dict[str, int] | None:
        if mode == "name":
            resp = self.cmd("CMD:FIND_NAME:" + query)
        elif mode == "sub":
            resp = self.cmd("CMD:FIND_SUB:" + query)
        else:
            resp = self.cmd("CMD:FIND:" + query)
        return self._parse_rect(resp)

    def key_pos(self, key: str) -> dict[str, int] | None:
        return self._parse_rect(self.cmd("CMD:KEYPOS:" + key))

    def tap(self, x: int, y: int, timeout: float = 8.0) -> str:
        return self.expect_ok(f"CMD:TAP:{x}:{y}", timeout)

    def tap_obj(self, name: str, timeout: float = 8.0) -> str:
        return self.expect_ok(f"CMD:TAP_OBJ:{name}", timeout)

    def tap_obj_scroll(self, name: str, top: int = 84, bottom: int = 472,
                       max_swipes: int = 8,
                       timeout: float = 8.0) -> str:
        """Scroll a flex panel until the named widget fits the viewport."""
        r = None
        for _ in range(max_swipes):
            r = self.find_rect(name)
            if not r:
                raise AssertionError(f"widget not found: {name}")
            if r["y1"] >= top and r["y2"] <= bottom:
                return self.tap_obj(name, timeout)
            if r["y2"] > bottom:
                self.swipe(160, 420, 160, 320, steps=6, step_ms=8)
            else:
                self.swipe(160, 240, 160, 340, steps=6, step_ms=8)
            time.sleep(0.15)
        r = self.find_rect(name)
        assert r and r["y1"] >= top and r["y2"] <= bottom, (name, r)
        return self.tap_obj(name, timeout)

    def tap_key(self, key: str, timeout: float = 8.0) -> str:
        return self.expect_ok(f"CMD:TAP_KEY:{key}", timeout)

    def touch_down(self, x: int, y: int) -> str:
        return self.expect_ok(f"CMD:TOUCH_DOWN:{x}:{y}")

    def touch_move(self, x: int, y: int) -> str:
        return self.expect_ok(f"CMD:TOUCH_MOVE:{x}:{y}")

    def touch_up(self) -> str:
        return self.expect_ok("CMD:TOUCH_UP")

    def swipe(self, x1: int, y1: int, x2: int, y2: int,
              steps: int = 8, step_ms: int = 8, timeout: float = 10.0) -> str:
        return self.expect_ok(
            f"CMD:SWIPE:{x1}:{y1}:{x2}:{y2}:{steps}:{step_ms}", timeout)

    def longpress(self, x: int, y: int, ms: int = 650,
                  timeout: float = 10.0) -> str:
        return self.expect_ok(f"CMD:LONGPRESS:{x}:{y}:{ms}", timeout)

    def long_press_obj(self, name: str, ms: int = 650) -> str:
        rect = self.find_rect(name)
        if not rect:
            raise AssertionError(f"widget not found: {name}")
        return self.longpress(rect["cx"], rect["cy"], ms)

    def swipe_right_on_obj(self, name: str, distance: int = 140,
                           steps: int = 8) -> str:
        rect = self.find_rect(name)
        if not rect:
            raise AssertionError(f"widget not found: {name}")
        x1 = max(20, rect["x1"] + 20)
        x2 = min(319, x1 + distance)
        return self.swipe(x1, rect["cy"], x2, rect["cy"], steps=steps)

    def wake_if_off(self, timeout: float = 3.0) -> bool:
        """Touch-wake the screen when off (first touch is consumed)."""
        try:
            if self.power().get("state") != "off":
                return False
            self.tap(160, 120)
            self.wait_for(lambda: self.power().get("state") != "off",
                          timeout=timeout, desc="screen wake")
            return True
        except Exception:
            return False

    def open_textarea(self, name: str) -> str:
        self.wake_if_off()
        self.tap_obj(name)
        st = self.ui_state()
        if st.get("keyboard") != "1" or st.get("ta") != name:
            raise AssertionError(f"keyboard did not open for {name}: {st}")
        if self.key_pos("q") is not None:
            self.kb_mode = "lower"
        elif self.key_pos("1") is not None:
            self.kb_mode = "num"
        else:
            self.kb_mode = "lower"
        return name

    def _ensure_letters(self) -> None:
        if self.kb_mode in ("lower", "upper"):
            return
        if self.kb_mode == "sym":
            self.tap_key("ABC")
            self.kb_mode = "lower"
        if self.kb_mode == "num":
            self.tap_key("#+=")
            self.kb_mode = "sym"
            self.tap_key("ABC")
            self.kb_mode = "lower"

    def _ensure_mode(self, want: str) -> None:
        if want in ("lower", "upper"):
            self._ensure_letters()
            if self.kb_mode != want:
                self.tap_key("Shift")
                self.kb_mode = want
        elif want == "num":
            if self.kb_mode in ("lower", "upper"):
                self.tap_key("123")
                self.kb_mode = "num"
            elif self.kb_mode == "sym":
                self.tap_key("ABC")
                self.kb_mode = "lower"
                self.tap_key("123")
                self.kb_mode = "num"
        elif want == "sym":
            if self.kb_mode in ("lower", "upper"):
                self.tap_key("123")
                self.kb_mode = "num"
                self.tap_key("#+=")
                self.kb_mode = "sym"
            elif self.kb_mode == "num":
                self.tap_key("#+=")
                self.kb_mode = "sym"

    def type_text(self, text: str) -> None:
        num_chars = "0123456789-_.,!?:;'\"()@#$%&*/\\"
        sym_chars = "[]{}<>+=~`^|"
        for ch in text:
            if ch == " ":
                self.tap_key("Space")
            elif ch.islower():
                self._ensure_mode("lower")
                self.tap_key(ch)
            elif ch.isupper():
                self._ensure_mode("upper")
                self.tap_key(ch)
            elif ch in num_chars:
                self._ensure_mode("num")
                self.tap_key(ch)
            elif ch in sym_chars:
                self._ensure_mode("sym")
                self.tap_key(ch)
            else:
                raise ValueError(f"unsupported character: {ch!r}")

    def backspace(self, count: int = 1) -> None:
        for _ in range(count):
            self.tap_key("BKSP")

    def wait_for(self, fn: Callable[[], Any], timeout: float = 5.0,
                 interval: float = 0.05, desc: str = "condition") -> Any:
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            last = fn()
            if last:
                return last
            time.sleep(interval)
        raise AssertionError(f"timeout waiting for {desc} (last={last!r})")

    def identity(self) -> str:
        resp = self.cmd("CMD:IDENTITY")
        if not resp.startswith("CMD:IDENTITY:"):
            raise RuntimeError(resp)
        return resp[len("CMD:IDENTITY:"):]

    def add_contact(self, name: str, status: int = 2,
                    pubkey_b64: str = "") -> str:
        return self.expect_ok(f"CMD:ADD_CONTACT:{name}:{status}:{pubkey_b64}")

    def send_message(self, name: str, text: str, timeout: float = 30.0) -> str:
        return self.expect_ok(f"CMD:SEND:{name}:{text}", timeout)

    def recv_count(self, name: str) -> int:
        resp = self.cmd("CMD:RECV_COUNT:" + name)
        if not resp.startswith("CMD:OK:recv_count:"):
            raise RuntimeError(resp)
        return int(resp.rsplit(":", 1)[1])

    def delete_contact(self, name: str) -> str:
        return self.expect_ok("CMD:DELETE:" + name)

    def lock_device(self) -> str:
        return self.expect_ok("CMD:LOCK")

    def unpair_all(self) -> str:
        return self.expect_ok("CMD:UNPAIR_ALL")

    def reset(self) -> str:
        return self.expect_ok("CMD:RESET", 5.0)


class RemoteDebugUi(FirmwareUi):
    """FirmwareUi-compatible console over another transport's debug_cmd.

    Used for the dev-only composite CDC debug channel, which is multiplexed
    with the OSM protocol on the same serial connection: pass
    ``UsbCdcClient.debug_cmd`` so protocol frames and debug text stay
    separated by the client's :class:`CdcMuxSocket`.
    """

    def __init__(self, cmd_fn: Callable[[str, float], str]):
        self.port = "<cdc-debug>"
        self.requested_port = None
        self.usb = None
        self.fd = -1
        self.buf = b""
        self.log = []
        self.raw_log = bytearray()
        self.kb_mode = "lower"
        self._cmd_fn = cmd_fn

    def cmd(self, line: str, timeout: float = 10.0) -> str:
        return self._cmd_fn(line, timeout)

    def close(self) -> None:
        pass

    def wait_ready(self, timeout: float = 10.0) -> str:
        end = time.time() + timeout
        last: Exception | None = None
        while time.time() < end:
            try:
                resp = self.cmd("CMD:PING", 2.5)
                if resp.startswith("CMD:PONG:"):
                    return resp
                last = AssertionError(resp)
            except Exception as exc:  # noqa: BLE001 - retry until timeout
                last = exc
            time.sleep(0.1)
        raise TimeoutError(f"remote debug console not ready: {last!r}")


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Talk to the OSM firmware debug touch console")
    p.add_argument("--port", default=None, help="serial port (default /dev/ttyACM*)")
    sub = p.add_subparsers(dest="command", required=True)
    for name in ("ping", "state", "lock-state", "busy", "reset-busy",
                 "identity"):
        sub.add_parser(name)
    p_text = sub.add_parser("text")
    p_text.add_argument("name")
    p_find = sub.add_parser("find")
    p_find.add_argument("query")
    p_find.add_argument("--sub", action="store_true")
    p_find.add_argument("--any", action="store_true", help="search labels too")
    p_tap = sub.add_parser("tap")
    p_tap.add_argument("x", type=int)
    p_tap.add_argument("y", type=int)
    p_tap_obj = sub.add_parser("tap-obj")
    p_tap_obj.add_argument("name")
    p_key = sub.add_parser("key")
    p_key.add_argument("key")
    p_type = sub.add_parser("type")
    p_type.add_argument("text")
    p_bs = sub.add_parser("backspace")
    p_bs.add_argument("count", nargs="?", type=int, default=1)
    p_open = sub.add_parser("open")
    p_open.add_argument("name")
    p_down = sub.add_parser("down")
    p_down.add_argument("x", type=int)
    p_down.add_argument("y", type=int)
    p_move = sub.add_parser("move")
    p_move.add_argument("x", type=int)
    p_move.add_argument("y", type=int)
    sub.add_parser("up")
    p_swipe = sub.add_parser("swipe")
    p_swipe.add_argument("x1", type=int)
    p_swipe.add_argument("y1", type=int)
    p_swipe.add_argument("x2", type=int)
    p_swipe.add_argument("y2", type=int)
    p_swipe.add_argument("--steps", type=int, default=8)
    p_lp = sub.add_parser("longpress")
    p_lp.add_argument("x", type=int)
    p_lp.add_argument("y", type=int)
    p_lp.add_argument("--ms", type=int, default=650)
    p_raw = sub.add_parser("cmd")
    p_raw.add_argument("line")
    p_add = sub.add_parser("add-contact")
    p_add.add_argument("name")
    p_add.add_argument("pubkey", nargs="?", default="")
    p_add.add_argument("--status", type=int, default=2)
    p_send = sub.add_parser("send")
    p_send.add_argument("name")
    p_send.add_argument("text")
    p_recv = sub.add_parser("recv-count")
    p_recv.add_argument("name")
    p_del = sub.add_parser("delete-contact")
    p_del.add_argument("name")
    sub.add_parser("lock")
    sub.add_parser("unpair-all")
    sub.add_parser("reset")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    with FirmwareUi(args.port) as ui:
        ui.wait_ready()
        if args.command == "ping":
            print(ui.ping())
        elif args.command == "state":
            print(ui.ui_state())
        elif args.command == "lock-state":
            print(ui.lock_state())
        elif args.command == "busy":
            print(ui.busy())
        elif args.command == "reset-busy":
            ui.reset_busy()
            print("OK")
        elif args.command == "text":
            print(ui.text(args.name))
        elif args.command == "find":
            mode = "sub" if args.sub else ("any" if args.any else "name")
            print(ui.find_rect(args.query, mode))
        elif args.command == "tap":
            print(ui.tap(args.x, args.y))
        elif args.command == "tap-obj":
            print(ui.tap_obj(args.name))
        elif args.command == "key":
            print(ui.tap_key(args.key))
        elif args.command == "type":
            ui.type_text(args.text)
            print("OK")
        elif args.command == "backspace":
            ui.backspace(args.count)
            print("OK")
        elif args.command == "open":
            print(ui.open_textarea(args.name))
        elif args.command == "down":
            print(ui.touch_down(args.x, args.y))
        elif args.command == "move":
            print(ui.touch_move(args.x, args.y))
        elif args.command == "up":
            print(ui.touch_up())
        elif args.command == "swipe":
            print(ui.swipe(args.x1, args.y1, args.x2, args.y2,
                           args.steps))
        elif args.command == "longpress":
            print(ui.longpress(args.x, args.y, args.ms))
        elif args.command == "cmd":
            print(ui.cmd(args.line, 60.0))
        elif args.command == "identity":
            print(ui.identity())
        elif args.command == "add-contact":
            print(ui.add_contact(args.name, args.status, args.pubkey))
        elif args.command == "send":
            print(ui.send_message(args.name, args.text))
        elif args.command == "recv-count":
            print(ui.recv_count(args.name))
        elif args.command == "delete-contact":
            print(ui.delete_contact(args.name))
        elif args.command == "lock":
            print(ui.lock_device())
        elif args.command == "unpair-all":
            print(ui.unpair_all())
        elif args.command == "reset":
            print(ui.reset())
    return 0


if __name__ == "__main__":
    sys.exit(main())
