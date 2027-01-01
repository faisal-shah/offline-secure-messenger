/* Transport links (Web Bluetooth + local simulator bridge) and the shared
 * fragmentation/ACK connection wrapper. */
import {
  RX_CHAR_UUID, SERVICE_UUID, TX_CHAR_UUID,
  Reassembler, buildAckFragment, bytesToHex, fragmentMessage, sha512Short,
  utf8Decode, utf8Encode,
} from "./protocol.js";

export const FW_CHAR_UUID = "0000fe06-0000-1000-8000-00805f9b34fb";
export const USB_CDC_FW_CHAR_UUID = 0xFE06;

function bytesToBase64(bytes) {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

function base64ToBytes(b64) {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

/* Common connection wrapper: fragments outgoing envelopes, reassembles
 * incoming fragments, sends ACKs and exposes ACK notifications. */
export class OsmConnection {
  constructor(link, { onEnvelope, onAck, onDisconnect } = {}) {
    this.link = link;
    this.onEnvelope = onEnvelope;
    this.onAck = onAck;
    this.onDisconnect = onDisconnect;
    this.reassembler = new Reassembler();
    this.writeChain = Promise.resolve();
    this.inboundChain = Promise.resolve();
    this.inboundPending = 0;
    this._disconnectPending = false;
    this._pendingDisconnectFinish = null;
    this.closed = false;
    this.disconnected = false;

    link.onFragment = (fragment) => this._handleFragment(fragment);
    link.onDisconnect = () => this._handleDisconnect();
  }

  _queueTask(task) {
    const run = this.writeChain.then(task);
    /* Keep the chain usable after a failed write; callers still see the error. */
    this.writeChain = run.catch(() => {});
    return run;
  }

  async sendEnvelope(text, { msgId: precomputedMsgId = null, shouldAbort = null } = {}) {
    if (this.closed || this.disconnected) throw new Error("Connection is closed");
    const bytes = utf8Encode(text);
    if (bytes.length === 0) {
      const err = new Error("Empty envelope");
      err.local = true;
      throw err;
    }
    /* Outbox entries already persisted the SHA-512/8 ID used to match the
     * device ACK; reuse it instead of hashing the same envelope again. */
    let msgId = precomputedMsgId;
    if (typeof msgId !== "string" || !/^[0-9a-f]{16}$/.test(msgId)) {
      try {
        msgId = bytesToHex(await sha512Short(bytes));
      } catch (e) {
        const err = e instanceof Error ? e : new Error("Could not hash envelope");
        err.local = true;
        throw err;
      }
    }
    let fragments;
    try {
      fragments = fragmentMessage(bytes);
    } catch (e) {
      const err = e instanceof Error ? e : new Error("Invalid envelope");
      err.local = true;
      throw err;
    }
    /* Serialize the whole message as one queue task so ACKs or another send
     * cannot interleave fragments mid-reassembly. */
    await this._queueTask(async () => {
      if (this.closed || this.disconnected) throw new Error("Connection is closed");
      for (const frag of fragments) {
        if (shouldAbort?.()) {
          const err = new Error("Envelope send cancelled");
          err.cancelled = true;
          throw err;
        }
        await this.link.writeFragment(frag);
      }
    });
    return msgId;
  }

  /* Send one raw binary firmware-stream frame on the dedicated data-plane
   * characteristic/UUID. Frames are already bounded by the device's advertised
   * max_frame and flow control is negotiated at the firmware-update layer. */
  async sendStream(bytes) {
    if (this.closed || this.disconnected) throw new Error("Connection is closed");
    if (!(bytes instanceof Uint8Array) || bytes.length === 0)
      throw new Error("Empty firmware stream frame");
    return this._queueTask(() => {
      if (this.closed || this.disconnected) throw new Error("Connection is closed");
      return this.link.writeBulk(bytes);
    });
  }

  _handleFragment(fragment) {
    const result = this.reassembler.push(fragment);
    if (!result) return;
    if (result.kind === "ack") {
      this.onAck?.(bytesToHex(result.id));
      return;
    }
    if (result.kind === "message") {
      /* Once the transport has reported disconnect, only messages already
       * queued before that notification may finish processing. */
      if (this.closed || this.disconnected || this._disconnectPending) return;
      const data = result.data;
      const text = utf8Decode(data);
      /* Process complete messages strictly in arrival order and ACK only
       * after the application accepts (and durably saves) the envelope.
       * Hashing/ACKing independently can resolve out of order, and ACKing
       * before an async handler or failed localStorage save would make the
       * device clear an envelope this browser did not actually retain. */
      this.inboundPending++;
      this.inboundChain = this.inboundChain.then(async () => {
        if (this.closed || this.disconnected) return;
        let id = null;
        try {
          id = await sha512Short(data);
        } catch {
          return;
        }
        if (this.closed || this.disconnected) return;
        let accepted = false;
        try {
          const result = await this.onEnvelope?.(text, bytesToHex(id));
          accepted = result !== false;
        } catch {
          accepted = false;
        }
        if (!accepted || this.closed || this.disconnected) return;
        try {
          await this.sendRawFragment(buildAckFragment(id));
        } catch {
          /* ACK failure is handled by reconnect/resend. */
        }
      }).catch(() => {}).finally(() => {
        this.inboundPending = Math.max(0, this.inboundPending - 1);
        this._maybeFinishDisconnect();
      });
    }
  }

  async sendRawFragment(fragment) {
    return this._queueTask(() => this.link.writeFragment(fragment));
  }

  _maybeFinishDisconnect() {
    if (!this._disconnectPending || this.inboundPending > 0) return;
    this._disconnectPending = false;
    const finish = this._pendingDisconnectFinish;
    this._pendingDisconnectFinish = null;
    finish?.();
  }

  _handleDisconnect() {
    if (this.disconnected || this._disconnectPending) return;
    const finish = () => {
      if (this.disconnected) return;
      this.disconnected = true;
      this.closed = true;
      try { this.link.disconnect(); } catch { /* already torn down */ }
      this.onDisconnect?.();
    };
    /* A transport may deliver a final batch of complete messages and then
     * report closed in the same poll. Let those already-emitted messages
     * finish saving/ACKing before marking the connection closed so they are
     * not discarded by the inbound-chain closed check. */
    if (this.inboundPending > 0) {
      this._disconnectPending = true;
      this._pendingDisconnectFinish = finish;
      return;
    }
    finish();
  }

  close(beacon = false) {
    if (this.closed) return;
    this._disconnectPending = false;
    this._pendingDisconnectFinish = null;
    this.closed = true;
    this.disconnected = true;
    try {
      this.link.disconnect({ beacon });
    } catch {
      /* already closed */
    }
  }
}

/* ---- Web Bluetooth link ---- */

/* Chromium keeps delivering GATT notifications to the first
 * BluetoothRemoteGATTCharacteristic wrapper created for a device even after
 * reconnecting, while a freshly retrieved wrapper is required for
 * startNotifications()/writes. Keep the first TX listener alive per device and
 * route its fragments to whichever WebBluetoothLink is currently connected. */
const bluetoothNotifyHubs = new Map();

function getBluetoothHub(device) {
  const key = device?.id || device?.name || "bluetooth-device";
  let hub = bluetoothNotifyHubs.get(key);
  if (!hub) {
    hub = { firstTx: null, activeLink: null };
    bluetoothNotifyHubs.set(key, hub);
  }
  return hub;
}

export class WebBluetoothLink {
  constructor(btDevice) {
    this.btDevice = btDevice;
    this.onFragment = null;
    this.onDisconnect = null;
    this._disconnectBound = false;
    this.closed = false;
    this._hub = getBluetoothHub(btDevice);
  }

  get label() {
    return this.btDevice?.name || "Bluetooth device";
  }

  _assertOpen() {
    if (this.closed) throw new Error("Bluetooth connection was cancelled.");
  }

  async connect() {
    if (!this.btDevice?.gatt) throw new Error("Bluetooth device is unavailable");
    this.closed = false;
    this._onGattDisconnected = () => this.onDisconnect?.();
    this.btDevice.addEventListener("gattserverdisconnected", this._onGattDisconnected);
    this._disconnectBound = true;
    try {
      await this._connectInner();
    } catch (err) {
      this.disconnect();
      throw err;
    }
  }

  async _connectInner() {
    const server = await this.btDevice.gatt.connect();
    this._assertOpen();
    const service = await server.getPrimaryService(SERVICE_UUID);
    this._assertOpen();
    const rx = await service.getCharacteristic(RX_CHAR_UUID);
    this._assertOpen();
    const tx = await service.getCharacteristic(TX_CHAR_UUID);
    this._assertOpen();
    this.rx = rx;
    this.tx = tx;
    /* Dedicated binary firmware-stream characteristic, required by current
     * firmware and the only image transfer path. */
    try {
      this.fw = await service.getCharacteristic(FW_CHAR_UUID);
    } catch (err) {
      if (this.closed) throw err;
      throw new Error("Firmware stream characteristic is unavailable.");
    }
    this._assertOpen();
    const hub = this._hub;
    let receiver = null;
    if (!hub.firstTx) {
      receiver = (event) => {
        const value = event.target.value;
        if (!value) return;
        const bytes = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
        if (hub.activeLink && !hub.activeLink.closed) hub.activeLink.onFragment?.(bytes);
      };
      tx.addEventListener("characteristicvaluechanged", receiver);
    }
    try {
      await tx.startNotifications();
      this._assertOpen();
    } catch (err) {
      if (receiver) {
        try { tx.removeEventListener("characteristicvaluechanged", receiver); } catch {}
      }
      try { await tx.stopNotifications?.(); } catch {}
      throw err;
    }
    if (receiver) hub.firstTx = tx;
    hub.activeLink = this;
  }

  async writeFragment(bytes) {
    if (!this.rx) throw new Error("RX characteristic not available");
    await this.rx.writeValueWithoutResponse(bytes);
  }

  async writeBulk(bytes) {
    if (!this.fw) throw new Error("Firmware stream characteristic is unavailable.");
    await this.fw.writeValueWithoutResponse(bytes);
  }

  disconnect() {
    this.closed = true;
    if (this._disconnectBound) {
      try { this.btDevice.removeEventListener("gattserverdisconnected", this._onGattDisconnected); } catch {}
    }
    this._disconnectBound = false;
    const hub = this._hub;
    const wasActive = hub.activeLink === this;
    if (wasActive) hub.activeLink = null;
    // A failed/cancelled replacement attempt on a shared GATT connection must
    // not tear down the still-active link that owns it.
    if (!wasActive && hub.activeLink && !hub.activeLink.closed) return;
    try {
      if (this.btDevice?.gatt?.connected) this.btDevice.gatt.disconnect();
    } catch {
      /* ignore */
    }
  }
}

/* ---- Local simulator bridge link (companion-app/run_local.py) ---- */

export class LocalBridgeLink {
  constructor(port, label) {
    this.port = port;
    this.bridgeLabel = label || `Simulator :${port}`;
    this.session = null;
    this.seq = 0;
    this.closed = false;
    this.onFragment = null;
    this.onDisconnect = null;
    this._disconnectNotified = false;
  }

  get label() {
    return this.bridgeLabel;
  }

  async connect() {
    const res = await fetch("./api/connect", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ port: this.port }),
    });
    if (!res.ok) {
      let msg = `Could not open simulator on port ${this.port}`;
      try { msg = (await res.json()).error || msg; } catch {}
      throw new Error(msg);
    }
    const data = await res.json();
    if (!data || typeof data.session !== "string" || !data.session) {
      throw new Error("Bridge returned no session");
    }
    if (this.closed) {
      /* Handshake was abandoned while /api/connect was in flight. */
      fetch(`./api/session/${encodeURIComponent(data.session)}/disconnect`, {
        method: "POST",
        keepalive: true,
        headers: { "Content-Type": "application/json" },
        body: "{}",
      }).catch(() => {});
      return;
    }
    this.session = data.session;
    this._pollLoop();
  }

  async _pollLoop() {
    let failures = 0;
    while (!this.closed && this.session) {
      try {
        const res = await fetch(
          `./api/session/${encodeURIComponent(this.session)}/poll?after=${this.seq}&timeout=8`,
          { cache: "no-store" });
        if (!res.ok) break;
        const data = await res.json();
        failures = 0;
        if (this.closed) break;
        if (data.overflow) {
          this._disconnectNotified = true;
          try { this.onDisconnect?.(); } catch { /* ignore */ }
          this.disconnect();
          return;
        }
        for (const evt of data.events || []) {
          if (typeof evt.seq !== "number" || evt.seq <= this.seq) continue;
          if (evt.data) this.onFragment?.(base64ToBytes(evt.data));
          this.seq = evt.seq;
        }
        if (data.closed) break;
      } catch {
        if (this.closed) return;
        failures++;
        if (failures >= 5) break;
        await new Promise((r) => setTimeout(r, 400));
      }
    }
    if (!this.closed && !this._disconnectNotified) {
      this._disconnectNotified = true;
      this.onDisconnect?.();
    }
  }

  async _writeUuid(bytes, uuid) {
    if (!this.session) throw new Error("Bridge session is not connected");
    const res = await fetch(
      `./api/session/${encodeURIComponent(this.session)}/send`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ data: bytesToBase64(bytes), uuid }),
      });
    if (!res.ok) throw new Error("Simulator bridge write failed");
    /* Drain the tiny {"ok":true} body. Leaving fetch response streams
     * unread in a long upload accumulates native memory in Chromium. */
    await res.arrayBuffer();
  }

  async writeFragment(bytes) {
    return this._writeUuid(bytes, USB_CDC_RX_CHAR_UUID);
  }

  async writeBulk(bytes) {
    return this._writeUuid(bytes, USB_CDC_FW_CHAR_UUID);
  }

  disconnect({ beacon = false } = {}) {
    if (this.closed && !this.session) return;
    this.closed = true;
    const session = this.session;
    this.session = null;
    if (session) {
      const url = `./api/session/${encodeURIComponent(session)}/disconnect`;
      let sent = false;
      if (beacon && typeof navigator !== "undefined" && navigator.sendBeacon) {
        try {
          sent = navigator.sendBeacon(url, new Blob(["{}"], { type: "application/json" }));
        } catch { sent = false; }
      }
      if (!sent) {
        fetch(url, {
          method: "POST",
          keepalive: true,
          headers: { "Content-Type": "application/json" },
          body: "{}",
        }).then((res) => res.body?.cancel?.()).catch(() => {});
      }
    }
  }
}

/* ---- USB CDC-ACM Web Serial link (TinyUSB composite firmware) ---- */

export const USB_SERIAL_VENDOR_ID = 0x303A;
export const USB_SERIAL_PRODUCT_ID = 0x8053;
export const USB_SERIAL_FILTERS = Object.freeze([
  { usbVendorId: USB_SERIAL_VENDOR_ID, usbProductId: USB_SERIAL_PRODUCT_ID },
]);
export const USB_CDC_HEADER_BYTES = 6;
export const USB_CDC_MAX_FRAME = 4096;
export const USB_CDC_RX_CHAR_UUID = 0xFE03;
export const USB_CDC_TX_CHAR_UUID = 0xFE02;

/* CDC framing matches the firmware OSM transport frames:
 *   [4-byte big-endian payload length][2-byte big-endian char UUID][payload]
 * A USB bulk transfer may split or coalesce frames. Incoming bytes are
 * appended once per push and frames are consumed through a read cursor so a
 * chunk containing many frames does not re-copy the remaining tail per frame. */
export class UsbCdcFrameDecoder {
  constructor({ onFragment, onError } = {}) {
    this.onFragment = onFragment;
    this.onError = onError;
    this.buffer = new Uint8Array(0);
    this.start = 0;
    this.end = 0;
    this.failed = false;
  }

  push(chunk) {
    if (this.failed || !chunk || chunk.length === 0) return;
    const unread = this.end - this.start;
    const needed = unread + chunk.length;
    if (needed > this.buffer.length) {
      const next = new Uint8Array(Math.max(needed, this.buffer.length * 2, 64));
      if (unread) next.set(this.buffer.subarray(this.start, this.end), 0);
      this.buffer = next;
    } else if (unread && this.start !== 0) {
      this.buffer.copyWithin(0, this.start, this.end);
    }
    this.start = 0;
    this.end = unread;
    this.buffer.set(chunk, this.end);
    this.end += chunk.length;

    while (this.end - this.start >= USB_CDC_HEADER_BYTES) {
      const at = this.start;
      const view = new DataView(
        this.buffer.buffer, this.buffer.byteOffset + at, USB_CDC_HEADER_BYTES);
      const len = view.getUint32(0, false);
      const uuid = view.getUint16(4, false);
      if (len === 0 || len > USB_CDC_MAX_FRAME) {
        this.failed = true;
        this.buffer = new Uint8Array(0);
        this.start = 0;
        this.end = 0;
        this.onError?.(new Error("Invalid USB CDC frame length"));
        return;
      }
      if (this.end - at < USB_CDC_HEADER_BYTES + len) break;
      const payload = this.buffer.slice(
        at + USB_CDC_HEADER_BYTES, at + USB_CDC_HEADER_BYTES + len);
      /* Consume the frame before invoking the callback so a throw cannot
       * replay it on the next push. */
      this.start = at + USB_CDC_HEADER_BYTES + len;
      // Firmware emits transport fragments on TX (0xFE02); ignore a frame
      // addressed to another characteristic rather than feeding it to the
      // fragment reassembler.
      if (uuid === USB_CDC_TX_CHAR_UUID) this.onFragment?.(payload);
    }
    if (this.start === this.end) {
      this.start = 0;
      this.end = 0;
    }
  }
}

export function encodeUsbCdcFrame(uuid, payload) {
  if (!payload || payload.length === 0 || payload.length > USB_CDC_MAX_FRAME)
    throw new Error("Invalid USB CDC payload");
  const frame = new Uint8Array(USB_CDC_HEADER_BYTES + payload.length);
  const view = new DataView(frame.buffer);
  view.setUint32(0, payload.length, false);
  view.setUint16(4, uuid & 0xFFFF, false);
  frame.set(payload, USB_CDC_HEADER_BYTES);
  return frame;
}

/* SerialPort is exclusive: disconnect() shuts the port down asynchronously.
 * Track the in-flight shutdown per port so an immediate reconnect cannot call
 * port.open() while the previous link is still closing it. */
const serialPortShutdowns = new WeakMap();

export class WebSerialLink {
  constructor(port, label = "") {
    this.port = port;
    this.serialLabel = label;
    this.onFragment = null;
    this.onDisconnect = null;
    this.closed = false;
    this.opened = false;
    this.reader = null;
    this.writer = null;
    this.decoder = null;
    this._readLoopPromise = null;
    this._shutdownPromise = null;
    this._openPromise = null;
    this._disconnectNotified = false;
  }

  get label() {
    return this.serialLabel || "USB serial device";
  }

  async connect() {
    if (!this.port) throw new Error("USB serial port is unavailable");
    const priorShutdown = serialPortShutdowns.get(this.port);
    if (priorShutdown) {
      try { await priorShutdown; } catch { /* previous close errors */ }
    }
    if (this.closed) throw new Error("USB connection was cancelled.");
    try {
      const opening = this.port.open({ baudRate: 115200 });
      this._openPromise = opening;
      await opening;
      this._openPromise = null;
      this.opened = true;
      if (this.closed) throw new Error("USB connection was cancelled.");
      if (!this.port.readable || !this.port.writable)
        throw new Error("USB serial streams are unavailable");
      this.decoder = new UsbCdcFrameDecoder({
        onFragment: (payload) => {
          if (!this.closed) this.onFragment?.(payload);
        },
        onError: () => this._handleLinkLoss(),
      });
      this.reader = this.port.readable.getReader();
      this.writer = this.port.writable.getWriter();
      this._readLoopPromise = this._readLoop();
    } catch (err) {
      this._openPromise = null;
      this.closed = true;
      await this._startShutdown();
      throw err;
    }
  }

  async _readLoop() {
    try {
      while (!this.closed) {
        const { value, done } = await this.reader.read();
        if (done) break;
        if (this.closed) break;
        if (value && value.length) this.decoder.push(value);
        if (this.decoder.failed) break;
      }
    } catch {
      /* Unplug/close errors are surfaced as a single disconnect event. */
    }
    if (this.closed) return;
    this._handleLinkLoss();
  }

  _handleLinkLoss() {
    if (this.closed) return;
    if (!this._disconnectNotified) {
      this._disconnectNotified = true;
      try { this.onDisconnect?.(); } catch { /* listener error */ }
    }
    /* OsmConnection's onDisconnect normally calls link.disconnect(); when no
     * listener consumes the event, make sure the port is still released. */
    if (!this.closed) queueMicrotask(() => { void this._startShutdown(); });
  }

  async _startShutdown() {
    if (this._shutdownPromise) return this._shutdownPromise;
    this.closed = true;
    const opening = this._openPromise;
    const previous = this.port ? serialPortShutdowns.get(this.port) : null;
    const shutdown = (async () => {
      /* Never replace an in-flight per-port shutdown barrier with a resolved
       * no-op: a cancelled reconnect that never opened the port must still
       * wait for the previous close before a later connect may open it. */
      if (previous && previous !== this._shutdownPromise) {
        try { await previous; } catch { /* previous close errors */ }
      }
      /* Keep the per-port shutdown barrier until an in-flight open settles
       * and its port is closed, so a quick reconnect cannot call open() on a
       * port that is still opening/closing. */
      if (opening) {
        try { await opening; } catch { /* open failed/cancelled */ }
      }
      if (this.reader) {
        try { await this.reader.cancel(); } catch { /* already closed */ }
      }
      if (this._readLoopPromise) {
        try { await this._readLoopPromise; } catch { /* ignored */ }
      }
      if (this.reader) {
        try { this.reader.releaseLock(); } catch { /* ignored */ }
        this.reader = null;
      }
      if (this.writer) {
        try { await this.writer.close(); } catch { /* ignored */ }
        try { this.writer.releaseLock(); } catch { /* ignored */ }
        this.writer = null;
      }
      if (this.opened) {
        this.opened = false;
        try { await this.port.close(); } catch { /* already closed */ }
      }
    })();
    this._shutdownPromise = shutdown;
    if (this.port) {
      serialPortShutdowns.set(this.port, shutdown);
      shutdown.finally(() => {
        if (serialPortShutdowns.get(this.port) === shutdown)
          serialPortShutdowns.delete(this.port);
      }).catch(() => {});
    }
    return shutdown;
  }

  async _writeFrame(uuid, bytes) {
    if (this.closed || !this.writer)
      throw new Error("USB serial connection is closed");
    const frame = encodeUsbCdcFrame(uuid, bytes);
    await this.writer.write(frame);
  }

  async writeFragment(bytes) {
    return this._writeFrame(USB_CDC_RX_CHAR_UUID, bytes);
  }

  async writeBulk(bytes) {
    return this._writeFrame(USB_CDC_FW_CHAR_UUID, bytes);
  }

  disconnect() {
    void this._startShutdown();
  }
}

export function isWebSerialSupported() {
  return typeof navigator !== "undefined" && !!navigator.serial &&
    typeof navigator.serial.requestPort === "function";
}

export async function requestSerialPort() {
  if (!isWebSerialSupported())
    throw new Error("Web Serial is not available in this browser.");
  return navigator.serial.requestPort({ filters: USB_SERIAL_FILTERS });
}

export async function getPermittedSerialPorts() {
  if (typeof navigator === "undefined" || !navigator.serial?.getPorts) return [];
  try {
    return await navigator.serial.getPorts();
  } catch {
    return [];
  }
}

export function describeSerialPort(port) {
  const info = typeof port?.getInfo === "function" ? port.getInfo() : {};
  if (typeof info?.usbVendorId === "number" &&
      typeof info?.usbProductId === "number") {
    const vid = info.usbVendorId.toString(16).padStart(4, "0");
    const pid = info.usbProductId.toString(16).padStart(4, "0");
    return `USB ${vid}:${pid}`;
  }
  return "USB serial device";
}

export function isWebBluetoothSupported() {
  return typeof navigator !== "undefined" && !!navigator.bluetooth &&
    typeof navigator.bluetooth.requestDevice === "function";
}

export async function requestBluetoothDevice() {
  return navigator.bluetooth.requestDevice({
    filters: [{ services: [SERVICE_UUID] }],
    optionalServices: [SERVICE_UUID],
  });
}

export async function getPermittedBluetoothDevices() {
  if (!navigator.bluetooth?.getDevices) return [];
  try {
    return await navigator.bluetooth.getDevices();
  } catch {
    return [];
  }
}
