"""Host-side USB CDC (TinyUSB composite) OSM transport client.

The firmware CDC-ACM interface carries the same transport frames as the TCP
and BLE transports: ``[u32 payload_len BE][u16 char_uuid BE][fragment]``.
This module adapts a serial port to the socket-like object expected by
``TcpClient`` so all OSM protocol v2 pairing/auth/TOTP/firmware-update test
helpers work unchanged over USB.
"""
from __future__ import annotations

import glob
import os
import time

from osm_touch_helpers import TcpClient

USB_VID = 0x303A
USB_PID = 0x8053
USB_CDC_BAUD = 115200


class SerialSocket:
    """Socket-compatible adapter over a pyserial-like stream."""

    def __init__(self, ser, read_timeout: float = 0.05):
        self.ser = ser
        self.read_timeout = read_timeout
        self.closed = False
        try:
            self.ser.timeout = read_timeout
        except Exception:
            pass

    def recv(self, n: int) -> bytes:
        if self.closed:
            raise OSError("serial port closed")
        # pyserial returns b"" on timeout; the caller expects nonblocking
        # sockets to raise BlockingIOError so it can poll.
        data = self.ser.read(min(int(n), 4096))
        if not data:
            raise BlockingIOError
        return bytes(data)

    def sendall(self, data: bytes) -> None:
        if self.closed:
            raise OSError("serial port closed")
        written = self.ser.write(data)
        if written is not None and written != len(data):
            raise OSError(f"short serial write {written}/{len(data)}")
        self.ser.flush()

    def setblocking(self, blocking: bool) -> None:
        if self.closed:
            raise OSError("serial port closed")
        self.ser.timeout = None if blocking else self.read_timeout

    def settimeout(self, timeout: float | None) -> None:
        if self.closed:
            raise OSError("serial port closed")
        self.ser.timeout = timeout

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            self.ser.close()
        except Exception:
            pass


class CdcMuxSocket(SerialSocket):
    """Serial socket that separates framed OSM binary data from debug lines.

    Dev firmware multiplexes the line-oriented debug console (plain
    ``CMD:...\\n`` replies) on the OSM protocol CDC interface: protocol frames
    are ``[u32 BE length <= 1024][u16 uuid][fragment]`` and therefore start
    with ``0x00``, while debug responses are ASCII lines. ``recv()`` returns
    only binary frames to TcpClient; ``debug_cmd()`` sends a debug line and
    waits for its plain-text reply while keeping any concurrent protocol
    frames queued for the next ``recv()``.
    """

    def __init__(self, ser, read_timeout: float = 0.05):
        super().__init__(ser, read_timeout)
        self._raw = bytearray()
        self._bin = bytearray()
        self._dbg: list[str] = []

    def _pump_one(self) -> bool:
        if not self._raw:
            return False
        if self._raw[0] == 0x00:
            if len(self._raw) < 4:
                return False
            length = int.from_bytes(self._raw[:4], "big")
            if length == 0 or length > 1024:
                # Let TcpClient's parser surface the framing error.
                self._bin.append(self._raw[0])
                del self._raw[:1]
                return True
            total = 6 + length
            if len(self._raw) < total:
                return False
            self._bin += self._raw[:total]
            del self._raw[:total]
            return True
        nl = self._raw.find(b"\n")
        if nl < 0:
            return False
        line = bytes(self._raw[:nl]).decode(errors="replace").rstrip("\r")
        del self._raw[:nl + 1]
        if line:
            self._dbg.append(line)
        return True

    def _pump(self) -> None:
        while self._pump_one():
            pass

    def _waiting(self) -> int:
        try:
            return int(self.ser.in_waiting)
        except Exception:
            return 0

    def _read_serial(self) -> bytes:
        waiting = self._waiting()
        try:
            if waiting > 0:
                data = self.ser.read(waiting)
                return bytes(data) if data else b""
            # Wait for the first byte (returns promptly once data arrives),
            # then grab anything else already queued.
            first = self.ser.read(1)
            if not first:
                return b""
            waiting = self._waiting()
            more = self.ser.read(waiting) if waiting > 0 else b""
            return bytes(first) + (bytes(more) if more else b"")
        except Exception:
            raise OSError("serial port closed")

    def recv(self, n: int) -> bytes:
        if self.closed:
            raise OSError("serial port closed")
        if not self._bin:
            data = self._read_serial()
            if data:
                self._raw.extend(data)
                self._pump()
        if not self._bin:
            raise BlockingIOError
        out = bytes(self._bin[:n])
        del self._bin[:n]
        return out

    def debug_cmd(self, line: str, timeout: float = 6.0) -> str:
        if self.closed:
            raise OSError("serial port closed")
        payload = (line if line.endswith("\n") else line + "\n").encode()
        try:
            written = self.ser.write(payload)
            if written is not None and written != len(payload):
                raise OSError(f"short serial write {written}/{len(payload)}")
            self.ser.flush()
        except Exception as exc:
            raise OSError(f"serial debug write failed: {exc}") from exc
        deadline = time.time() + timeout
        while True:
            if self._dbg:
                return self._dbg.pop(0)
            remaining = deadline - time.time()
            if remaining <= 0:
                raise TimeoutError(f"no debug response to {line!r}")
            old_timeout = getattr(self.ser, "timeout", None)
            try:
                if old_timeout is not None and remaining < old_timeout:
                    self.ser.timeout = max(remaining, 0.005)
                data = self._read_serial()
            finally:
                if old_timeout is not None:
                    try:
                        self.ser.timeout = old_timeout
                    except Exception:
                        pass
            if data:
                self._raw.extend(data)
                self._pump()

    def pending_debug_lines(self) -> list[str]:
        out = list(self._dbg)
        self._dbg.clear()
        return out


class UsbCdcClient(TcpClient):
    """TcpClient-compatible OSM host over a USB CDC serial port."""

    def __init__(self, port: str, name: str = "USB Host", host_id=None):
        super().__init__(port, name, host_id=host_id)
        self.port_path = port

    @classmethod
    def from_serial(cls, ser, name: str = "USB Host", host_id=None):
        """Wrap an already-open serial object (used by tests/mocks)."""
        obj = cls("", name, host_id=host_id)
        obj.sock = CdcMuxSocket(ser)
        return obj

    def open(self) -> bool:
        import serial  # imported lazily so unit tests do not need pyserial
        try:
            ser = serial.Serial(self.port_path, USB_CDC_BAUD,
                                timeout=0.05, write_timeout=2.0)
        except Exception as exc:
            self.last_error = str(exc)
            return False
        self.sock = CdcMuxSocket(ser)
        return True

    def debug_cmd(self, line: str, timeout: float = 6.0) -> str:
        """Send a dev-console CMD: line on the CDC port and return its reply."""
        sock = self.sock
        if sock is None or not hasattr(sock, "debug_cmd"):
            raise RuntimeError("CDC client is not open")
        return sock.debug_cmd(line, timeout=timeout)

    def _poll_new(self, timeout: float = 0.5):
        """Return as soon as frames arrive instead of waiting out timeout."""
        new_messages = []
        if not self.sock:
            return new_messages
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                raw = self.sock.recv(8192)
                if not raw:
                    break
                self._rxbuf.extend(raw)
                self._parse_frames(new_messages)
            except BlockingIOError:
                time.sleep(0.002)
            except OSError:
                break
            if new_messages:
                break
        self.received.extend(new_messages)
        return new_messages

    def debug_lines(self) -> list[str]:
        sock = self.sock
        if sock is None or not hasattr(sock, "pending_debug_lines"):
            return []
        return sock.pending_debug_lines()

    def connect(self, timeout: float = 5.0, pair: bool = True,
                host_name: str | None = None,
                wait_approval: bool = False) -> bool:
        if not self.open():
            return False
        if not pair:
            return True
        if self.token:
            if not self.hello(host_name=host_name, timeout=timeout):
                self.disconnect()
                return False
            return True
        if wait_approval:
            self.pair_request(host_name=host_name)
            ok = self._wait_auth(b"OSM:PAIR_OK:", timeout)
        else:
            ok = self.pair(host_name=host_name, timeout=timeout)
        if not ok:
            self.disconnect()
            return False
        return True


def _usb_ids_for_tty(tty_path: str) -> tuple[int, int] | None:
    dev = os.path.realpath(f"/sys/class/tty/{os.path.basename(tty_path)}/device")
    for _ in range(8):
        vid_path = os.path.join(dev, "idVendor")
        pid_path = os.path.join(dev, "idProduct")
        if os.path.isfile(vid_path) and os.path.isfile(pid_path):
            try:
                return (int(open(vid_path).read().strip(), 16),
                        int(open(pid_path).read().strip(), 16))
            except (OSError, ValueError):
                return None
        parent = os.path.dirname(dev)
        if parent == dev:
            break
        dev = parent
    return None


def find_usb_cdc_port() -> str | None:
    """Return the /dev/ttyACM* node for the OSM USB-OTG composite device."""
    env = os.environ.get("OSM_USB_PORT")
    if env:
        return env
    for tty in sorted(glob.glob("/dev/ttyACM*")):
        if _usb_ids_for_tty(tty) == (USB_VID, USB_PID):
            return tty
    for by_id in sorted(glob.glob("/dev/serial/by-id/*")):
        if "OSM" in os.path.basename(by_id):
            return os.path.realpath(by_id)
    return None


def wait_for_cdc_port(timeout: float = 15.0) -> str:
    deadline = time.time() + timeout
    while time.time() < deadline:
        port = find_usb_cdc_port()
        if port and os.path.exists(port):
            return port
        time.sleep(0.2)
    raise AssertionError(
        "No OSM USB CDC composite device (/dev/ttyACM* 303a:8053) found")
