#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = ["pyusb"]
# ///
"""Power-cycle the OSM board through its upstream USB hub port.

The bench setup uses a Plugable USBC-HUB7BC. Its 7 ports come from two
cascaded VIA Labs hub controllers per USB speed (USB2 2109:2817, USB3
2109:0817); each physical port's VBUS is only cut when PORT_POWER is cleared
on both the USB2 and USB3 hub controllers, so this helper always toggles the
matched pair of hub ports.

The hub reference is discovered from the OSM device's sysfs path while the
board is attached, then kept for power-off/power-on. A full power-on reset
needs a >=6 s power-off window (the dev board's rail capacitors hold it up for
a few seconds). The VIA hubs keep the old USB device node in sysfs while the
port is unpowered and only signal disconnect/reconnect when power returns.

CLI:
    uv run --with pyusb --no-project python3 tools/osm_dev/usb_power.py list
    ... usb_power.py status [--tty /dev/ttyACM1 | --serial CC:68:C7:8D:F3:BC |
                             --devpath 1-1.3.3]
    ... usb_power.py off    [target | --hub-path 1-1.3 --port 3]
    ... usb_power.py on     [target | --hub-path 1-1.3 --port 3]
    ... usb_power.py cycle  [target | --hub-path 1-1.3 --port 3] [--seconds 6]

With one OSM board attached, target options are optional. With multiple boards
attached, pass one of --tty, --serial or --devpath (or an explicit
--hub-path/--port pair, which also works while that port is powered off).

Library:
    from osm_dev.usb_power import HubPort, find_hub_port, find_tty_for_usb
    port = find_hub_port(tty="/dev/ttyACM1")
    port.power_off(); port.power_on()
"""
from __future__ import annotations

import argparse
import glob
import os
import sys
import time
from dataclasses import dataclass, field

OSM_VID = 0x303A
OSM_PIDS = (0x1001, 0x8053)  # dev USB-Serial/JTAG console, OTG composite
HUB_VID = 0x2109
HUB_PIDS = (0x2817, 0x0817)

PORT_POWER = 8
REQ_SET_FEATURE = 0x03
REQ_CLEAR_FEATURE = 0x01
POWER_BIT_USB2 = 1 << 8
POWER_BIT_USB3 = 1 << 9


def _read(path: str) -> str:
    with open(path, "r", encoding="ascii", errors="replace") as f:
        return f.read().strip()


def _read_bytes(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def _container_id(dev_sysfs: str) -> str | None:
    try:
        data = _read_bytes(os.path.join(dev_sysfs, "bos_descriptors"))
    except OSError:
        return None
    if len(data) < 5:
        return None
    pos = 5
    while pos + 3 <= len(data):
        blen = data[pos]
        btype = data[pos + 1]
        cap = data[pos + 2]
        if blen < 3:
            break
        if btype == 16 and cap == 4 and blen >= 20:
            return data[pos + 4:pos + 20].hex()
        pos += blen
    return None


def _usb_version(dev_sysfs: str) -> float:
    try:
        # " 2.00" or " 3.00"
        return float(_read(os.path.join(dev_sysfs, "version")))
    except (OSError, ValueError):
        return 2.0


@dataclass
class HubRef:
    hub_path: str
    port: int
    power_bit: int
    vid: int = HUB_VID
    pid: int = 0

    def _sysfs(self) -> str:
        return f"/sys/bus/usb/devices/{self.hub_path}"

    def _resolve(self) -> tuple[int, int, int, int]:
        sysfs = self._sysfs()
        return (
            int(_read(f"{sysfs}/busnum")),
            int(_read(f"{sysfs}/devnum")),
            int(_read(f"{sysfs}/idVendor"), 16),
            int(_read(f"{sysfs}/idProduct"), 16),
        )

    def _device(self):
        import usb.core

        bus, addr, vid, pid = self._resolve()
        dev = usb.core.find(bus=bus, address=addr, idVendor=vid,
                            idProduct=pid)
        if dev is None:
            raise RuntimeError(
                f"USB hub {vid:04x}:{pid:04x} at {self.hub_path} "
                f"(bus {bus} addr {addr}) not found")
        return dev

    def status_word(self) -> int:
        """Return the hub port status word (retrying transient errors)."""
        last: Exception | None = None
        for _ in range(25):
            try:
                data = self._device().ctrl_transfer(
                    0xA3, 0x00, 0, self.port, 4, timeout=1000)
                return int.from_bytes(data, "little")
            except Exception as exc:  # noqa: BLE001 - transient hub EPIPE
                last = exc
                time.sleep(0.1)
        raise RuntimeError(f"port {self.hub_path}:{self.port} status failed: "
                           f"{last!r}")

    def status_dict(self) -> dict:
        word = self.status_word()
        return {
            "hub": self.hub_path,
            "port": self.port,
            "raw": word,
            "powered": bool(word & self.power_bit),
            "connected": bool(word & 0x0001),
            "enabled": bool(word & 0x0002),
            "overcurrent": bool(word & 0x0008),
        }

    def set_power(self, on: bool) -> None:
        req = REQ_SET_FEATURE if on else REQ_CLEAR_FEATURE
        last: Exception | None = None
        for _ in range(25):
            try:
                self._device().ctrl_transfer(0x23, req, PORT_POWER, self.port,
                                             0, timeout=1000)
                return
            except Exception as exc:  # noqa: BLE001 - transient hub EPIPE
                last = exc
                time.sleep(0.1)
        raise RuntimeError(
            f"PORT_POWER {'on' if on else 'off'} failed on "
            f"{self.hub_path}:{self.port}: {last!r}")


def _hub_chain_rel(devpath: str) -> list[int]:
    """Hub port chain below the root port, e.g. 1-1.3 -> [3], 1-1 -> []."""
    chain = devpath.split("-", 1)[1]
    return [int(part) for part in chain.split(".")[1:]]


def _all_via_hubs() -> list[str]:
    hubs = []
    for path in sorted(glob.glob("/sys/bus/usb/devices/*")):
        try:
            vid = int(_read(f"{path}/idVendor"), 16)
            pid = int(_read(f"{path}/idProduct"), 16)
        except (OSError, ValueError):
            continue
        if vid == HUB_VID and pid in HUB_PIDS:
            hubs.append(os.path.basename(path))
    return hubs


def companion_hub_paths(hub_path: str) -> list[str]:
    """Return the opposite-speed hub path(s) for the same physical hub stage."""
    hubs = _all_via_hubs()
    if hub_path not in hubs:
        return []
    sysfs = f"/sys/bus/usb/devices/{hub_path}"
    own_version = _usb_version(sysfs)
    own_rel = _hub_chain_rel(hub_path)
    own_cid = _container_id(sysfs)
    matches = []
    for cand in hubs:
        if cand == hub_path:
            continue
        cpath = f"/sys/bus/usb/devices/{cand}"
        cver = _usb_version(cpath)
        if (own_version >= 3.0) == (cver >= 3.0):
            continue
        if _hub_chain_rel(cand) != own_rel:
            continue
        if own_cid and _container_id(cpath) != own_cid:
            continue
        matches.append(cand)
    if len(matches) > 1:
        raise RuntimeError(
            f"ambiguous companion hubs for {hub_path}: {matches}")
    return matches


def _hub_ref(hub_path: str, port: int) -> HubRef:
    sysfs = f"/sys/bus/usb/devices/{hub_path}"
    if not os.path.isdir(sysfs):
        raise RuntimeError(f"hub {hub_path} not present in sysfs")
    vid = int(_read(f"{sysfs}/idVendor"), 16)
    pid = int(_read(f"{sysfs}/idProduct"), 16)
    if vid != HUB_VID or pid not in HUB_PIDS:
        raise RuntimeError(f"unexpected hub {hub_path} id {vid:04x}:{pid:04x}")
    is_usb3 = _usb_version(sysfs) >= 3.0
    return HubRef(hub_path=hub_path, port=port,
                  power_bit=POWER_BIT_USB3 if is_usb3 else POWER_BIT_USB2,
                  vid=vid, pid=pid)


@dataclass
class HubPort:
    primary: HubRef
    companions: list[HubRef] = field(default_factory=list)

    @property
    def hub_path(self) -> str:
        return self.primary.hub_path

    @property
    def port(self) -> int:
        return self.primary.port

    @property
    def refs(self) -> list[HubRef]:
        return [self.primary, *self.companions]

    def port_status(self) -> int:
        return self.primary.status_word()

    def status_dict(self) -> dict:
        out = self.primary.status_dict()
        if self.companions:
            out["companions"] = [c.status_dict() for c in self.companions]
        return out

    def power_off(self, timeout: float = 3.0) -> None:
        for ref in self.refs:
            ref.set_power(False)
        deadline = time.time() + timeout
        while time.time() < deadline:
            if all(not (ref.status_word() & ref.power_bit) for ref in self.refs):
                return
            time.sleep(0.05)
        raise RuntimeError(
            "hub port(s) did not report powered-off: "
            f"{[r.status_dict() for r in self.refs]}")

    def power_on(self, timeout: float = 12.0) -> None:
        for ref in self.refs:
            ref.set_power(True)
        deadline = time.time() + timeout
        while time.time() < deadline:
            statuses = [ref.status_word() for ref in self.refs]
            ok = True
            for i, ref in enumerate(self.refs):
                word = statuses[i]
                if not (word & ref.power_bit):
                    ok = False
                # Only the primary (USB2 for the OSM board) carries the data
                # connection; USB3 port-power is cleared for VBUS but its
                # SuperSpeed lane has no device attached.
                if i == 0 and (not (word & 0x0001) or not (word & 0x0002)):
                    ok = False
            if ok:
                return
            time.sleep(0.05)
        raise RuntimeError(
            "hub port(s) did not recover: "
            f"{[r.status_dict() for r in self.refs]}")

    def cycle(self, off_seconds: float = 6.0) -> None:
        self.power_off()
        time.sleep(off_seconds)
        self.power_on()


def find_hub_port_for_devpath(devpath: str) -> HubPort:
    if "." in devpath:
        parent, port_s = devpath.rsplit(".", 1)
    elif "-" in devpath:
        parent, port_s = devpath.rsplit("-", 1)
    else:
        raise RuntimeError(f"unexpected USB device path {devpath!r}")
    port = int(port_s)
    primary = _hub_ref(parent, port)
    companions = [_hub_ref(h, port) for h in companion_hub_paths(parent)]
    return HubPort(primary=primary, companions=companions)


def _osm_usb_info(devpath: str) -> dict | None:
    """Return id/serial for one sysfs USB device path if it is an OSM board."""
    path = os.path.join("/sys/bus/usb/devices", devpath)
    try:
        vid = int(_read(os.path.join(path, "idVendor")), 16)
        pid = int(_read(os.path.join(path, "idProduct")), 16)
    except (OSError, ValueError):
        return None
    if vid != OSM_VID or pid not in OSM_PIDS:
        return None
    return {
        "devpath": devpath,
        "vid": vid,
        "pid": pid,
        "serial": _read(os.path.join(path, "serial")),
    }


def _usb_devpath_for_tty(tty: str) -> str:
    """Resolve /dev/ttyACM* to its parent USB sysfs devpath."""
    if not tty:
        raise RuntimeError("empty tty path")
    if not os.path.exists(tty):
        raise RuntimeError(f"tty not found: {tty}")
    name = os.path.basename(os.path.realpath(tty))
    dev_link = os.path.join("/sys/class/tty", name, "device")
    cur = os.path.realpath(dev_link)
    if not os.path.exists(cur):
        raise RuntimeError(f"tty {tty} has no sysfs USB parent ({dev_link})")
    for _ in range(10):
        if (os.path.isfile(os.path.join(cur, "idVendor")) and
                os.path.isfile(os.path.join(cur, "idProduct"))):
            return os.path.basename(cur)
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    raise RuntimeError(f"could not find USB parent for tty {tty}")


def _ttys_for_devpath(devpath: str, tty_glob: str = "/dev/ttyACM*") -> list[str]:
    out = []
    for tty in sorted(glob.glob(tty_glob)):
        try:
            if _usb_devpath_for_tty(tty) == devpath:
                out.append(tty)
        except RuntimeError:
            continue
    return out


def list_osm_devices() -> list[dict]:
    """Return attached OSM USB devices with tty(s) and hub port information."""
    out = []
    for path in sorted(glob.glob("/sys/bus/usb/devices/*")):
        info = _osm_usb_info(os.path.basename(path))
        if not info:
            continue
        info["ttys"] = _ttys_for_devpath(info["devpath"])
        try:
            hub = find_hub_port_for_devpath(info["devpath"])
            info["hub_path"] = hub.hub_path
            info["port"] = hub.port
            info["hub"] = hub
        except RuntimeError as exc:
            info["hub_error"] = str(exc)
        out.append(info)
    return out


def resolve_osm_devpath(*, devpath: str | None = None,
                        tty: str | None = None,
                        serial: str | None = None) -> str | None:
    """Return the selected attached OSM board's sysfs devpath, or None if none.

    With no selector, exactly one OSM board must be attached; multiple boards
    are rejected so callers cannot accidentally power-cycle the wrong board.
    """
    selectors = [s for s in (devpath, tty, serial) if s is not None]
    if len(selectors) > 1:
        raise RuntimeError(
            "specify only one of --tty, --serial or --devpath")
    if devpath is not None:
        info = _osm_usb_info(devpath)
        if info is None:
            raise RuntimeError(
                f"OSM board not attached at USB devpath {devpath!r}")
        return devpath
    if tty is not None:
        dp = _usb_devpath_for_tty(tty)
        info = _osm_usb_info(dp)
        if info is None:
            raise RuntimeError(
                f"{tty} is USB device {dp}, not an OSM board")
        return dp
    if serial is not None:
        want = serial.upper()
        matches = [d for d in list_osm_devices()
                   if d["serial"].upper() == want]
        if not matches:
            have = ", ".join(d["serial"] or "<none>" for d in
                             list_osm_devices()) or "none"
            raise RuntimeError(
                f"no OSM board with serial {serial!r} (attached: {have})")
        if len(matches) > 1:
            raise RuntimeError(
                f"multiple OSM boards share serial {serial!r}")
        return matches[0]["devpath"]
    attached = list_osm_devices()
    if not attached:
        return None
    if len(attached) > 1:
        listing = ", ".join(
            f"{d['devpath']}({d['serial'] or '?'})" for d in attached)
        raise RuntimeError(
            "multiple OSM boards attached; select one with --tty, --serial "
            f"or --devpath ({listing})")
    return attached[0]["devpath"]


def find_osm_devpath() -> str | None:
    """Return the sysfs USB devpath when exactly one OSM board is attached."""
    return resolve_osm_devpath()


def find_hub_port(hub_path: str | None = None, port: int | None = None,
                  *, tty: str | None = None, serial: str | None = None,
                  devpath: str | None = None) -> HubPort:
    """Resolve a target board's hub port.

    Explicit --hub-path/--port can target a powered-off port while other
    boards remain attached. Otherwise target one board by tty/serial/devpath,
    or auto-select when exactly one board is attached.
    """
    if len([s for s in (tty, serial, devpath) if s is not None]) > 1:
        raise RuntimeError(
            "specify only one of --tty, --serial or --devpath")
    if hub_path is not None or port is not None:
        if hub_path is None or port is None:
            raise RuntimeError(
                "--hub-path and --port must be supplied together")
        explicit_devpath = f"{hub_path}.{port}"
        if tty is not None or serial is not None or devpath is not None:
            selected = resolve_osm_devpath(devpath=devpath, tty=tty,
                                           serial=serial)
            if selected is None:
                raise RuntimeError(
                    "selected OSM board is not attached; omit --tty/--serial/"
                    "--devpath to target an explicit powered-off port")
            if selected != explicit_devpath:
                raise RuntimeError(
                    f"selected OSM board is at {selected}, not "
                    f"{explicit_devpath}")
        return find_hub_port_for_devpath(explicit_devpath)
    selected = resolve_osm_devpath(devpath=devpath, tty=tty, serial=serial)
    if selected is None:
        raise RuntimeError(
            "OSM board not attached; pass --hub-path and --port while powered "
            "off, or select an attached board with --tty/--serial/--devpath")
    return find_hub_port_for_devpath(selected)


def _tty_candidates(vid: int, pid: int) -> list[tuple[int, str]]:
    candidates: list[tuple[int, str]] = []
    for tty in sorted(glob.glob("/dev/ttyACM*")):
        name = os.path.basename(tty)
        dev = os.path.realpath(f"/sys/class/tty/{name}/device")
        cur = dev
        for _ in range(8):
            if (os.path.isfile(os.path.join(cur, "idVendor")) and
                    os.path.isfile(os.path.join(cur, "idProduct"))):
                break
            parent = os.path.dirname(cur)
            if parent == cur:
                cur = ""
                break
            cur = parent
        if not cur:
            continue
        try:
            dvid = int(_read(os.path.join(cur, "idVendor")), 16)
            dpid = int(_read(os.path.join(cur, "idProduct")), 16)
        except (OSError, ValueError):
            continue
        if (dvid, dpid) != (vid, pid):
            continue
        iface = 0
        try:
            iface = int(os.path.basename(dev).rsplit(".", 1)[1])
        except (IndexError, ValueError):
            pass
        candidates.append((iface, tty))
    candidates.sort()
    return candidates


def find_tty_for_usb(vid: int, pid: int, interface: int | None = None) -> str | None:
    """Return the /dev/ttyACM* for a USB VID:PID.

    With ``interface=None`` returns the lowest-numbered ACM interface (the
    OSM protocol CDC for the composite device). Pass ``interface=4`` for the
    dev-only composite debug console.
    """
    for iface, tty in _tty_candidates(vid, pid):
        if interface is None or iface == interface:
            return tty
    return None


def wait_for_tty(vid: int, pid: int, timeout: float = 15.0,
                 interface: int | None = None) -> str:
    deadline = time.time() + timeout
    while time.time() < deadline:
        tty = find_tty_for_usb(vid, pid, interface=interface)
        if tty:
            return tty
        time.sleep(0.1)
    raise RuntimeError(
        f"USB {vid:04x}:{pid:04x} tty"
        f"{'' if interface is None else f' interface {interface}'} "
        f"not found within {timeout}s")


def _format_device(dev: dict, include_status: bool = True) -> str:
    ttys = ",".join(dev.get("ttys") or []) or "-"
    serial = dev.get("serial") or "?"
    base = f"{dev['devpath']} serial={serial} ttys={ttys}"
    if "hub_error" in dev:
        return f"{base} hub_error={dev['hub_error']}"
    base += f" hub={dev['hub_path']} port={dev['port']}"
    if include_status and "hub" in dev:
        st = dev["hub"].status_dict()
        base += (f" powered={int(st['powered'])} "
                 f"connected={int(st['connected'])} "
                 f"enabled={int(st['enabled'])}")
    return base


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("action",
                        choices=["list", "status", "off", "on", "cycle"])
    parser.add_argument("--tty", default=None,
                        help="target OSM debug tty (e.g. /dev/ttyACM1)")
    parser.add_argument("--serial", default=None,
                        help="target OSM USB serial (e.g. CC:68:C7:8D:F3:BC)")
    parser.add_argument("--devpath", default=None,
                        help="target OSM sysfs USB devpath (e.g. 1-1.3.3)")
    parser.add_argument("--hub-path", default=None,
                        help="USB2 sysfs hub devpath (e.g. 1-1.3); auto")
    parser.add_argument("--port", type=int, default=None,
                        help="hub port number; auto")
    parser.add_argument("--seconds", type=float, default=6.0,
                        help="power-off duration for cycle (default 6; the "
                             "board's rail capacitors hold power for ~3 s)")
    args = parser.parse_args(argv)
    if args.action == "list":
        devices = list_osm_devices()
        if not devices:
            print("No OSM USB devices attached")
            return 1
        for dev in devices:
            print(_format_device(dev))
        return 0
    port = find_hub_port(args.hub_path, args.port, tty=args.tty,
                         serial=args.serial, devpath=args.devpath)
    if args.action == "status":
        print(f"hub {port.hub_path} port {port.port}: {port.status_dict()}")
        return 0
    if args.action == "off":
        port.power_off()
    elif args.action == "on":
        port.power_on()
    else:
        port.power_off()
        time.sleep(args.seconds)
        port.power_on()
    print(f"hub {port.hub_path} port {port.port}: {port.status_dict()}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:  # noqa: BLE001
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1)
