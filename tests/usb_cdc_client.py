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


class UsbCdcClient(TcpClient):
    """TcpClient-compatible OSM host over a USB CDC serial port."""

    def __init__(self, port: str, name: str = "USB Host", host_id=None):
        super().__init__(port, name, host_id=host_id)
        self.port_path = port

    @classmethod
    def from_serial(cls, ser, name: str = "USB Host", host_id=None):
        """Wrap an already-open serial object (used by tests/mocks)."""
        obj = cls("", name, host_id=host_id)
        obj.sock = SerialSocket(ser)
        return obj

    def open(self) -> bool:
        import serial  # imported lazily so unit tests do not need pyserial
        try:
            ser = serial.Serial(self.port_path, USB_CDC_BAUD,
                                timeout=0.05, write_timeout=2.0)
        except Exception as exc:
            self.last_error = str(exc)
            return False
        self.sock = SerialSocket(ser)
        return True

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
