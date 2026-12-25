# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "bleak",
# ]
# ///
"""TCP <-> BLE GATT proxy for hardware web-app E2E tests.

Exposes a real OSM ESP32-S3 BLE peripheral as a local TCP simulator endpoint
(19200-19209) so `companion-app/run_local.py` and the static web app can talk
to it through the same localhost bridge used by simulated firmware nodes.

Wire mapping (identical to the simulator TCP transport):
  TCP client -> proxy:  [u32 len][u16 char_uuid][payload bytes]
                        char_uuid 0xFE03 -> BLE RX characteristic (0000fe03)
                        char_uuid 0xFE06 -> BLE firmware-stream characteristic
                                             (0000fe06, binary update frames)
  BLE TX notifications (0000fe02) -> TCP client:
                        [u32 len][u16 0xfe02][fragment bytes]

This is test/debug tooling only; it requires a host BlueZ adapter and the
dev firmware (BLE radio is present in all firmware builds).
"""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import signal
import struct
import sys

from bleak import BleakClient, BleakScanner
from bleak.exc import BleakError

SERVICE_UUID = "0000fe00-0000-1000-8000-00805f9b34fb"
TX_UUID = "0000fe02-0000-1000-8000-00805f9b34fb"
RX_UUID = "0000fe03-0000-1000-8000-00805f9b34fb"
FW_UUID = "0000fe06-0000-1000-8000-00805f9b34fb"
CHAR_UUID_TX = 0xFE02
CHAR_UUID_RX = 0xFE03
CHAR_UUID_FW = 0xFE06
MAX_FRAME = 4096


async def find_osm(address: str | None, name: str | None,
                   timeout: float):
    def match(dev, adv) -> bool:
        if address and dev.address.upper() != address.upper():
            return False
        if name and (dev.name or "") != name:
            return False
        if address:
            return True
        uuids = [u.lower() for u in (adv.service_uuids or [])]
        return SERVICE_UUID.lower() in uuids

    return await BleakScanner.find_device_by_filter(match, timeout=timeout)


class BleTcpProxy:
    def __init__(self, port: int, *, address: str | None = None,
                 name: str | None = None, scan_timeout: float = 15.0,
                 verbose: bool = False):
        self.port = port
        self.address = address
        self.name = name
        self.scan_timeout = scan_timeout
        self.verbose = verbose
        self.tcp_clients: set[asyncio.StreamWriter] = set()
        self.write_lock = asyncio.Lock()
        self.disconnected = asyncio.Event()
        self.ble: BleakClient | None = None
        self.device_label = ""
        self.server: asyncio.AbstractServer | None = None

    def _on_notify(self, _sender, data: bytearray) -> None:
        payload = bytes(data)
        if not payload or len(payload) > MAX_FRAME:
            return
        frame = struct.pack("!IH", len(payload), CHAR_UUID_TX) + payload
        for writer in list(self.tcp_clients):
            try:
                writer.write(frame)
            except Exception:
                pass

    def _on_disconnect(self, _client) -> None:
        self.disconnected.set()

    async def _handle_tcp(self, reader: asyncio.StreamReader,
                          writer: asyncio.StreamWriter) -> None:
        if self.verbose:
            print("TCP client connected", flush=True)
        self.tcp_clients.add(writer)
        try:
            while True:
                header = await reader.readexactly(6)
                msg_len, char_uuid = struct.unpack("!IH", header)
                if msg_len == 0 or msg_len > MAX_FRAME:
                    break
                payload = await reader.readexactly(msg_len)
                if self.verbose:
                    print(f"TCP->BLE len={msg_len} uuid=0x{char_uuid:04x}",
                          flush=True)
                async with self.write_lock:
                    if not self.ble or not self.ble.is_connected:
                        if self.verbose:
                            print("BLE not connected; dropping write",
                                  flush=True)
                        break
                    try:
                        if char_uuid == CHAR_UUID_RX:
                            await self.ble.write_gatt_char(
                                RX_UUID, payload, response=False)
                            if self.verbose:
                                print("BLE write ok", flush=True)
                        elif char_uuid == CHAR_UUID_FW:
                            await self.ble.write_gatt_char(
                                FW_UUID, payload, response=False)
                            if self.verbose:
                                print(f"BLE stream write ok ({len(payload)} B)",
                                      flush=True)
                    except (BleakError, OSError) as exc:
                        print(f"BLE write failed: {exc}", file=sys.stderr,
                              flush=True)
                        break
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        finally:
            self.tcp_clients.discard(writer)
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    async def connect_ble(self) -> None:
        device = await find_osm(self.address, self.name, self.scan_timeout)
        if device is None:
            raise RuntimeError(
                "OSM BLE peripheral not found "
                f"(name={self.name!r}, address={self.address!r})")
        self.disconnected = asyncio.Event()
        client = BleakClient(device,
                             disconnected_callback=self._on_disconnect)
        await client.connect()
        try:
            await client.start_notify(TX_UUID, self._on_notify)
        except Exception:
            try:
                await client.disconnect()
            except Exception:
                pass
            raise
        self.ble = client
        self.device_label = f"{device.name} [{device.address}]"
        print(f"BLE connected: {self.device_label}", flush=True)

    async def ensure_server(self) -> None:
        if self.server is not None:
            return
        self.server = await asyncio.start_server(
            self._handle_tcp, "127.0.0.1", self.port)
        print(f"PROXY_READY 127.0.0.1:{self.port} {self.device_label}",
              flush=True)

    async def close(self) -> None:
        for writer in list(self.tcp_clients):
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
        self.tcp_clients.clear()
        if self.server is not None:
            self.server.close()
            with contextlib.suppress(Exception):
                await self.server.wait_closed()
            self.server = None
        if self.ble is not None:
            with contextlib.suppress(Exception):
                await self.ble.stop_notify(TX_UUID)
            with contextlib.suppress(Exception):
                await self.ble.disconnect()
            self.ble = None


async def run(args: argparse.Namespace) -> None:
    proxy = BleTcpProxy(args.port, address=args.address, name=args.name,
                        scan_timeout=args.scan_timeout, verbose=args.verbose)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop.set)
    try:
        while not stop.is_set():
            try:
                await proxy.connect_ble()
                await proxy.ensure_server()
                disc_task = asyncio.create_task(proxy.disconnected.wait())
                stop_task = asyncio.create_task(stop.wait())
                done, pending = await asyncio.wait(
                    {disc_task, stop_task},
                    return_when=asyncio.FIRST_COMPLETED)
                for task in pending:
                    task.cancel()
                if stop.is_set():
                    break
                if disc_task in done:
                    print("BLE disconnected; closing TCP sessions and retrying...",
                          flush=True)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                print(f"BLE proxy error: {exc}", file=sys.stderr, flush=True)
            # Existing bridge sessions see EOF and the web app can reconnect.
            for writer in list(proxy.tcp_clients):
                writer.close()
                with contextlib.suppress(Exception):
                    await writer.wait_closed()
            proxy.tcp_clients.clear()
            if proxy.ble is not None:
                with contextlib.suppress(Exception):
                    await proxy.ble.disconnect()
                proxy.ble = None
            if not stop.is_set():
                await asyncio.sleep(args.retry_delay)
    finally:
        await proxy.close()


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--port", type=int, default=19209,
                   help="virtual simulator TCP port (19200-19209)")
    p.add_argument("--address", default=None, help="BLE address filter")
    p.add_argument("--name", default="OSM-F3BC", help="BLE name filter")
    p.add_argument("--scan-timeout", type=float, default=15.0)
    p.add_argument("--retry-delay", type=float, default=1.0)
    p.add_argument("--verbose", action="store_true",
                   help="log TCP frames and BLE writes")
    args = p.parse_args(argv)
    if not 19200 <= args.port <= 19209:
        p.error("--port must be in 19200-19209 (run_local.py probe range)")
    try:
        asyncio.run(run(args))
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
