/* Transport links (Web Bluetooth + local simulator bridge) and the shared
 * fragmentation/ACK connection wrapper. */
import {
  RX_CHAR_UUID, SERVICE_UUID, TX_CHAR_UUID, INFO_CHAR_UUID,
  Reassembler, buildAckFragment, bytesToHex, fragmentMessage, sha512Short,
  utf8Decode, utf8Encode,
} from "./protocol.js";

export function bytesToBase64(bytes) {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

export function base64ToBytes(b64) {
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

  async sendEnvelope(text) {
    if (this.closed || this.disconnected) throw new Error("Connection is closed");
    const bytes = utf8Encode(text);
    if (bytes.length === 0) throw new Error("Empty envelope");
    const msgId = bytesToHex(await sha512Short(bytes));
    const fragments = fragmentMessage(bytes);
    /* Serialize the whole message as one queue task so ACKs or another send
     * cannot interleave fragments mid-reassembly. */
    await this._queueTask(async () => {
      if (this.closed || this.disconnected) throw new Error("Connection is closed");
      for (const frag of fragments) await this.link.writeFragment(frag);
    });
    return msgId;
  }

  async sendRequest(text) {
    return this.sendEnvelope(text);
  }

  _handleFragment(fragment) {
    const result = this.reassembler.push(fragment);
    if (!result) return;
    if (result.kind === "ack") {
      this.onAck?.(bytesToHex(result.id));
      return;
    }
    if (result.kind === "message") {
      const data = result.data;
      const text = utf8Decode(data);
      /* Process complete messages strictly in arrival order. Hashing/ACKing
       * each message independently can resolve out of order (WebCrypto digest
       * and the serialized ACK write), which would deliver OSM:KEY before
       * PAIR_OK during pairing and let the handshake discard it after ACKing. */
      this.inboundChain = this.inboundChain.then(async () => {
        let id = null;
        try {
          id = await sha512Short(data);
          await this.sendRawFragment(buildAckFragment(id));
        } catch {
          /* ACK failure is handled by reconnect/resend. */
        }
        if (id && !this.closed && !this.disconnected) {
          this.onEnvelope?.(text, bytesToHex(id));
        }
      }).catch(() => {});
    }
  }

  async sendRawFragment(fragment) {
    return this._queueTask(() => this.link.writeFragment(fragment));
  }

  _handleDisconnect() {
    if (this.disconnected) return;
    this.disconnected = true;
    this.closed = true;
    try { this.link.disconnect(); } catch { /* already torn down */ }
    this.onDisconnect?.();
  }

  close(beacon = false) {
    if (this.closed) return;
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
    try {
      const info = await service.getCharacteristic(INFO_CHAR_UUID);
      this._assertOpen();
      const value = await info.readValue();
      this._assertOpen();
      this.infoName = utf8Decode(new Uint8Array(value.buffer, value.byteOffset, value.byteLength));
    } catch (err) {
      if (this.closed) throw err;
      this.infoName = "";
    }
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
    if (typeof this.rx.writeValueWithoutResponse === "function") {
      await this.rx.writeValueWithoutResponse(bytes);
    } else {
      await this.rx.writeValue(bytes);
    }
  }

  disconnect() {
    this.closed = true;
    if (this._disconnectBound) {
      try { this.btDevice.removeEventListener("gattserverdisconnected", this._onGattDisconnected); } catch {}
    }
    this._disconnectBound = false;
    if (this._hub.activeLink === this) this._hub.activeLink = null;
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

  async writeFragment(bytes) {
    if (!this.session) throw new Error("Bridge session is not connected");
    const res = await fetch(
      `./api/session/${encodeURIComponent(this.session)}/send`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ data: bytesToBase64(bytes) }),
      });
    if (!res.ok) throw new Error("Simulator bridge write failed");
    /* Drain the tiny {"ok":true} body. Leaving fetch response streams
     * unread in a long upload accumulates native memory in Chromium. */
    await res.arrayBuffer();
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
