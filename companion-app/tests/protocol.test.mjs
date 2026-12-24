import test from "node:test";
import assert from "node:assert/strict";
import {
  Reassembler, b64urlDecode, b64urlEncode, buildAckFragment, buildHelloEnvelope,
  buildPairEnvelope, buildTimeSyncEnvelope, buildUnpairEnvelope, bytesToHex,
  formatBytes, formatKilobytes, formatUptime, fragmentMessage, isValidHostName,
  MAX_ENVELOPE_SIZE, normalizeOutboundPaste, parseEnvelope, sha512Short,
  utf8Encode,
} from "../protocol.js";
import { LocalBridgeLink, OsmConnection, WebBluetoothLink } from "../transports.js";

test("base64url round-trip for unicode names", () => {
  for (const s of ["Laptop", "Work Chrome", "Büro", "Phone 2"]) {
    assert.equal(b64urlDecode(b64urlEncode(s)), s);
  }
  assert.ok(!b64urlEncode("hello?").includes("="));
});

test("pair/hello/unpair/time envelope builders", () => {
  assert.equal(buildPairEnvelope("host-1", "My Laptop"), "OSM:PAIR:host-1:TXkgTGFwdG9w");
  assert.match(buildHelloEnvelope("host-1", "abc123", "Laptop"), /^OSM:HELLO:host-1:abc123:/);
  assert.equal(buildUnpairEnvelope("host-1", "abc123"), "OSM:UNPAIR:host-1:abc123");
  const timeMs = 1966632000 * 1000;
  const tzMinutes = -new Date(timeMs).getTimezoneOffset();
  assert.equal(buildTimeSyncEnvelope(timeMs), `OSM:TIME:1966632000:${tzMinutes}`);
});

test("parse pairing and metadata envelopes", () => {
  const name = b64urlEncode("Living Room");
  const name2 = b64urlEncode("Alice");
  const pair = parseEnvelope(`OSM:PAIR_OK:OSM-AABBCCDDEEFF:${name}:tok123:host-1:0.2.0:abc1234`);
  assert.deepEqual(pair, {
    type: "pair_ok", deviceId: "OSM-AABBCCDDEEFF", deviceName: "Living Room",
    token: "tok123", hostId: "host-1", version: "0.2.0", buildId: "abc1234",
  });
  const hello = parseEnvelope(`OSM:HELLO_OK:OSM-AABBCCDDEEFF:${name}:0.2.0:abc1234`);
  assert.equal(hello.type, "hello_ok");
  assert.equal(hello.deviceName, "Living Room");
  assert.equal(hello.buildId, "abc1234");

  const msg = parseEnvelope(`OSM:MSG:${name2}:Q0lQSEVSVEVYVA==`);
  assert.equal(msg.type, "data");
  assert.equal(msg.kind, "msg");
  assert.equal(msg.recipient, "Alice");
  assert.equal(msg.copyText, "OSM:MSG:Q0lQSEVSVEVYVA==");
  const legacy = parseEnvelope("OSM:MSG:Q0lQSEVSVEVYVA==");
  assert.equal(legacy.recipient, "");
  assert.equal(legacy.copyText, "OSM:MSG:Q0lQSEVSVEVYVA==");
  const key = parseEnvelope(`OSM:KEY:${name}:UFVCS0VZ`);
  assert.equal(key.kind, "key");
  assert.equal(key.recipient, "Living Room");
  assert.equal(key.copyText, "OSM:KEY:UFVCS0VZ");
  assert.equal(parseEnvelope("OSM:UNPAIRED:host-1:removed").reason, "removed");
  assert.deepEqual(parseEnvelope("OSM:PAIR_DENIED:locked"),
    { type: "pair_denied", reason: "locked" });
  assert.deepEqual(parseEnvelope("OSM:PAIR_DENIED:denied"),
    { type: "pair_denied", reason: "denied" });
  assert.deepEqual(parseEnvelope("OSM:PAIR_FULL"), { type: "pair_full" });
  assert.equal(parseEnvelope("OSM:DEV_NAME:" + name).name, "Living Room");
  const diag = parseEnvelope(`OSM:DIAG:{"fw":"0.2.0","reset":"Power-on"}`);
  assert.equal(diag.type, "diag");
  assert.equal(diag.data.reset, "Power-on");
  assert.deepEqual(parseEnvelope("OSM:FW_DENIED:no_sd"),
    { type: "fw_denied", reason: "no_sd" });
  assert.deepEqual(parseEnvelope("OSM:FW_ERROR:bad_signature"),
    { type: "fw_error", code: "bad_signature" });
  assert.deepEqual(parseEnvelope("OSM:FW_READY:3000:4096"),
    { type: "fw_ready", chunkMax: 3000, imageSize: 4096 });
  assert.deepEqual(parseEnvelope("OSM:FW_ACK:1234"),
    { type: "fw_ack", received: 1234 });
  assert.deepEqual(parseEnvelope("OSM:FW_STATUS:installing:42"),
    { type: "fw_status", stage: "installing", value: 42 });
  assert.deepEqual(parseEnvelope("OSM:FW_STATUS:verifying"),
    { type: "fw_status", stage: "verifying", value: null });
  assert.deepEqual(parseEnvelope("OSM:FW_INSTALLED:0.2.1:abc123"),
    { type: "fw_installed", version: "0.2.1", build: "abc123" });
  assert.equal(parseEnvelope("OSM:FW_READY:bad:1").type, "invalid");
  assert.equal(parseEnvelope("OSM:FW_ACK:-1").type, "invalid");
});

test("outbound paste normalization", () => {
  assert.deepEqual(normalizeOutboundPaste("OSM:MSG:abc=="), { ok: true, envelope: "OSM:MSG:abc==" });
  assert.deepEqual(normalizeOutboundPaste("OSM:KEY:abc"), { ok: true, envelope: "OSM:KEY:abc" });
  assert.deepEqual(normalizeOutboundPaste("abc=="), { ok: true, envelope: "OSM:MSG:abc==" });
  assert.equal(normalizeOutboundPaste("   ").ok, false);
  assert.equal(normalizeOutboundPaste("has spaces").ok, false);
  assert.equal(normalizeOutboundPaste("OSM:MSG:abc def").ok, false);
  assert.equal(normalizeOutboundPaste("OSM:MSG:abc\ndef").ok, false);
  assert.equal(normalizeOutboundPaste("OSM:TIME:1:2").ok, false);
});

test("fragmentation round-trip and ACK id", async () => {
  const payload = utf8Encode("OSM:MSG:" + "A".repeat(500));
  const frags = fragmentMessage(payload);
  assert.ok(frags.length >= 3);
  assert.ok(frags.every((f) => f.length <= 200));
  const r = new Reassembler();
  let got = null;
  for (const f of frags) {
    const out = r.push(f);
    if (out && out.kind === "message") got = out.data;
  }
  assert.deepEqual(Array.from(got), Array.from(payload));
  const id = await sha512Short(payload);
  assert.equal(bytesToHex(id).length, 16);
  const ack = buildAckFragment(id);
  assert.equal(ack[0], 0x04);
  const out = r.push(ack);
  assert.equal(out.kind, "ack");
  assert.equal(bytesToHex(out.id), bytesToHex(id));
  /* 4096-byte max envelope is allowed; 4097 rejected by fragmenter */
  assert.throws(() => fragmentMessage(new Uint8Array(4097)));
});

test("formatters", () => {
  assert.equal(formatBytes(512), "512 B");
  assert.equal(formatBytes(2048), "2.0 KB");
  assert.equal(formatBytes(2 * 1024 * 1024), "2.00 MB");
  assert.equal(formatBytes(128 * 1024 * 1024 * 1024), "128.00 GB");
  assert.equal(formatKilobytes(0), "0 KB");
  assert.equal(formatKilobytes(1024), "1 KB");
  assert.equal(formatKilobytes(1048576), "1024 KB");
  assert.equal(formatKilobytes(1399760), "1367 KB");
  assert.equal(formatUptime(90061), "1d 01:01:01");
});


test("host name validation matches device byte limits", () => {
  assert.equal(isValidHostName("Living Room"), true);
  assert.equal(isValidHostName("A".repeat(63)), true);
  assert.equal(isValidHostName("A".repeat(64)), false);
  assert.equal(isValidHostName("é".repeat(31)), true);  // 62 UTF-8 bytes
  assert.equal(isValidHostName("é".repeat(32)), false); // 64 UTF-8 bytes
  assert.equal(isValidHostName(""), false);
  assert.equal(isValidHostName("bad\"name"), false);
  assert.equal(isValidHostName("bad\\name"), false);
  assert.equal(isValidHostName("bad\u007f"), false);
  assert.equal(isValidHostName("bad\nname"), false);
});

test("malformed metadata envelopes do not throw", () => {
  for (const raw of [
    null, undefined, 42, "",
    "OSM:PAIR_OK:dev:!!!bad:tok:host",
    "OSM:PAIR_OK:dev:%%%%:tok:host",
    "OSM:HELLO_OK:dev:!!!bad",
    "OSM:DEV_NAME:%%%",
    "OSM:PAIR_DENIED:locked",
    "OSM:PAIR_FULL:extra",
  ]) {
    const parsed = parseEnvelope(raw);
    assert.ok(parsed && typeof parsed.type === "string");
  }
  assert.deepEqual(parseEnvelope("OSM:PAIR_DENIED:locked"),
    { type: "pair_denied", reason: "locked" });
  assert.deepEqual(parseEnvelope("OSM:PAIR_FULL:extra"), { type: "pair_full" });
});

test("outbound paste validates device envelope limits and characters", () => {
  assert.equal(normalizeOutboundPaste("OSM:MSG:").ok, false);
  assert.equal(normalizeOutboundPaste("OSM:KEY:").ok, false);
  const prefix = "OSM:MSG:";
  assert.equal(MAX_ENVELOPE_SIZE, 2047);
  assert.equal(
    normalizeOutboundPaste(prefix + "A".repeat(MAX_ENVELOPE_SIZE - prefix.length)).ok,
    true);
  assert.equal(
    normalizeOutboundPaste(prefix + "A".repeat(MAX_ENVELOPE_SIZE - prefix.length + 1)).ok,
    false);
  assert.equal(normalizeOutboundPaste("A".repeat(MAX_ENVELOPE_SIZE - prefix.length)).ok, true);
  assert.equal(normalizeOutboundPaste("A".repeat(MAX_ENVELOPE_SIZE - prefix.length + 1)).ok, false);
  assert.equal(normalizeOutboundPaste('OSM:MSG:has"quote').ok, false);
  assert.equal(normalizeOutboundPaste("OSM:MSG:has\\slash").ok, false);
  // Device rejects non-ASCII envelopes; multi-byte input is still rejected.
  assert.equal(normalizeOutboundPaste("é".repeat(10)).ok, false);
  // Huge pasted input is rejected cheaply instead of encoding megabytes.
  const huge = normalizeOutboundPaste("A".repeat(2 * 1024 * 1024));
  assert.equal(huge.ok, false);
  assert.match(huge.error, /too long/);
  assert.equal(normalizeOutboundPaste(null).ok, false);
});

test("reassembler enforces declared total length and malformed START", () => {
  const r = new Reassembler();
  const start = (total, payload) => {
    const b = new Uint8Array(5 + payload.length);
    b[0] = 0x01;
    b[3] = total & 0xff;
    b[4] = (total >> 8) & 0xff;
    b.set(payload, 5);
    return b;
  };
  const cont = (seq, flags, payload) => {
    const b = new Uint8Array(3 + payload.length);
    b[0] = flags;
    b[1] = seq & 0xff;
    b[2] = (seq >> 8) & 0xff;
    b.set(payload, 3);
    return b;
  };
  // Truncated declared message is rejected, not delivered.
  assert.equal(r.push(start(5, utf8Encode("ab"))), null);
  assert.equal(r.push(cont(1, 0x02, utf8Encode("c"))), null);
  // Malformed START without length must not leave reassembly active.
  assert.equal(r.push(new Uint8Array([0x01, 0, 0])), null);
  assert.equal(r.push(cont(0, 0x02, utf8Encode("x"))), null);
  // Valid message still works after malformed/truncated attempts.
  assert.equal(r.push(start(3, utf8Encode("ab"))), null);
  const msg = r.push(cont(1, 0x02, utf8Encode("c")));
  assert.equal(msg.kind, "message");
  assert.equal(utf8Encode("abc").length, msg.data.length);
  assert.equal(Array.from(msg.data).join(","), Array.from(utf8Encode("abc")).join(","));
  // START+END with total 0 is accepted as empty message.
  assert.equal(r.push(new Uint8Array([0x03, 0, 0, 0, 0])).kind, "message");
  // Payload exceeding declared total is rejected.
  assert.equal(r.push(start(1, utf8Encode("too long"))), null);
});

test("OsmConnection recovers its write queue after a failed write", async () => {
  const link = {
    onFragment: null,
    onDisconnect: null,
    writes: [],
    failNext: true,
    async writeFragment(frag) {
      if (this.failNext) { this.failNext = false; throw new Error("simulated"); }
      this.writes.push(Array.from(frag));
    },
    disconnect() {},
  };
  const conn = new OsmConnection(link, { onEnvelope() {} });
  await assert.rejects(() => conn.sendEnvelope("OSM:DIAG_REQ"), /simulated/);
  await conn.sendEnvelope("OSM:DIAG_REQ");
  assert.equal(link.writes.length, 1);
  conn.close();
  await assert.rejects(() => conn.sendEnvelope("OSM:DIAG_REQ"), /closed/);
});


test("OsmConnection serializes concurrent multi-fragment sends", async () => {
  const writes = [];
  const link = {
    onFragment: null,
    onDisconnect: null,
    async writeFragment(frag) {
      await new Promise((r) => setTimeout(r, 2));
      writes.push(Array.from(frag));
    },
    disconnect() {},
  };
  const conn = new OsmConnection(link, { onEnvelope() {} });
  const msgA = "A".repeat(300);
  const msgB = "B".repeat(300);
  await Promise.all([conn.sendEnvelope(msgA), conn.sendEnvelope(msgB)]);
  assert.equal(writes.length, 4);
  const groups = [];
  let current = null;
  for (const frag of writes) {
    if (frag[0] & 0x01) {
      current = { total: frag[3] | (frag[4] << 8), seqs: [], bytes: [] };
      groups.push(current);
      current.seqs.push(frag[1] | (frag[2] << 8));
      current.bytes.push(...frag.slice(5));
    } else {
      assert.ok(current, "continuation without START");
      current.seqs.push(frag[1] | (frag[2] << 8));
      current.bytes.push(...frag.slice(3));
    }
  }
  assert.equal(groups.length, 2);
  for (const g of groups) {
    assert.equal(g.total, 300);
    assert.deepEqual(g.seqs, [0, 1]);
    assert.equal(g.bytes.length, 300);
    assert.ok(g.bytes.every((b) => b === g.bytes[0]), "fragments from two sends interleaved");
  }
  assert.ok(groups[0].bytes[0] !== groups[1].bytes[0]);
  conn.close();
});


test("OsmConnection handles messages arriving back-to-back in order", async () => {
  const writes = [];
  const link = {
    onFragment: null,
    onDisconnect: null,
    async writeFragment(frag) { writes.push(Array.from(frag)); },
    disconnect() {},
  };
  const seen = [];
  const conn = new OsmConnection(link, { onEnvelope(text) { seen.push(text); } });
  const pairText = "OSM:PAIR_OK:OSM-TEST:HOST:token:host:0.2.0:build";
  const keyText = "OSM:KEY:ZmFpc2Fs:cHVibGlj";
  const fragPair = fragmentMessage(utf8Encode(pairText))[0];
  const fragKey = fragmentMessage(utf8Encode(keyText))[0];
  const subtle = globalThis.crypto.subtle;
  const hadOwn = Object.prototype.hasOwnProperty.call(subtle, "digest");
  const originalDescriptor = Object.getOwnPropertyDescriptor(subtle, "digest");
  const realDigest = subtle.digest.bind(subtle);
  let calls = 0;
  Object.defineProperty(subtle, "digest", {
    configurable: true,
    value: async (alg, data) => {
      calls++;
      if (calls === 1) await new Promise((r) => setTimeout(r, 20));
      return realDigest(alg, data);
    },
  });
  try {
    link.onFragment(fragPair);
    link.onFragment(fragKey);
    await new Promise((r) => setTimeout(r, 80));
  } finally {
    if (hadOwn && originalDescriptor) Object.defineProperty(subtle, "digest", originalDescriptor);
    else delete subtle.digest;
  }
  assert.deepEqual(seen, [pairText, keyText]);
  assert.equal(writes.length, 2, "each message should be ACKed once");
  conn.close();
});

test("OsmConnection tears down the link and refuses sends after disconnect", async () => {
  let disconnects = 0;
  let disconnectCallbacks = 0;
  const link = {
    onFragment: null,
    onDisconnect: null,
    async writeFragment() { throw new Error("should not be called"); },
    disconnect() { disconnects++; },
  };
  const conn = new OsmConnection(link, {
    onEnvelope() {},
    onDisconnect() { disconnectCallbacks++; },
  });
  link.onDisconnect();
  assert.equal(disconnects, 1);
  assert.equal(disconnectCallbacks, 1);
  await assert.rejects(() => conn.sendEnvelope("OSM:DIAG_REQ"), /closed/);
  link.onDisconnect();
  assert.equal(disconnectCallbacks, 1);
  conn.close();
  assert.equal(disconnects, 1);
});

function fakeBluetoothDevice(id, { failFirstStart = false } = {}) {
  const state = {
    failFirstStart,
    startCalls: 0,
    chars: [],
    connected: true,
    disconnectCalls: 0,
  };
  function makeChar(uuid) {
    const char = {
      uuid,
      properties: { notify: true },
      listeners: new Set(),
      addEventListener(type, fn) {
        if (type === "characteristicvaluechanged") this.listeners.add(fn);
      },
      removeEventListener(type, fn) {
        if (type === "characteristicvaluechanged") this.listeners.delete(fn);
      },
      async startNotifications() {
        state.startCalls++;
        if (state.failFirstStart && state.startCalls === 1) {
          throw new Error("simulated notification failure");
        }
        return char;
      },
      async writeValueWithoutResponse() {},
      async writeValue() {},
      async readValue() { return new DataView(new TextEncoder().encode("OSM").buffer); },
      emit(bytes) {
        const value = new DataView(new Uint8Array(bytes).buffer);
        for (const fn of [...this.listeners]) fn({ target: { value } });
      },
    };
    state.chars.push(char);
    return char;
  }
  let rx, tx;
  const server = {
    async getPrimaryService() {
      return {
        async getCharacteristic(uuid) {
          if (uuid.endsWith("fe03-0000-1000-8000-00805f9b34fb") ||
              uuid === "0000fe03-0000-1000-8000-00805f9b34fb") return rx;
          if (uuid === "0000fe02-0000-1000-8000-00805f9b34fb") return tx;
          throw new Error("unknown characteristic");
        },
      };
    },
  };
  const device = {
    id,
    name: "OSM-Test",
    addEventListener() {},
    removeEventListener() {},
    gatt: {
      get connected() { return state.connected; },
      async connect() {
        state.connected = true;
        rx = makeChar("0000fe03-0000-1000-8000-00805f9b34fb");
        tx = makeChar("0000fe02-0000-1000-8000-00805f9b34fb");
        return server;
      },
      disconnect() {
        state.disconnectCalls++;
        state.connected = false;
      },
    },
    state,
  };
  return device;
}

test("WebBluetoothLink routes Chromium notifications to the active reconnect", async () => {
  const device = fakeBluetoothDevice("bt-reconnect");
  const link1 = new WebBluetoothLink(device);
  const seen1 = [];
  link1.onFragment = (b) => seen1.push(Array.from(b));
  await link1.connect();
  const firstTx = device.state.chars[1];
  assert.ok(firstTx.listeners.size > 0, "first TX wrapper should have a listener");
  firstTx.emit([1, 2, 3]);
  assert.deepEqual(seen1, [[1, 2, 3]]);

  link1.disconnect();
  // Chromium keeps delivering notifications to the first characteristic
  // wrapper even after reconnecting with a freshly retrieved wrapper.
  const link2 = new WebBluetoothLink(device);
  const seen2 = [];
  link2.onFragment = (b) => seen2.push(Array.from(b));
  await link2.connect();
  const secondTx = device.state.chars[device.state.chars.length - 1];
  assert.notEqual(firstTx, secondTx);
  assert.equal(secondTx.listeners.size, 0);
  firstTx.emit([4, 5, 6]);
  assert.deepEqual(seen1, [[1, 2, 3]]);
  assert.deepEqual(seen2, [[4, 5, 6]]);
  link2.disconnect();
});

test("WebBluetoothLink failed first startNotifications does not poison reconnect", async () => {
  const device = fakeBluetoothDevice("bt-failed-start", { failFirstStart: true });
  const bad = new WebBluetoothLink(device);
  await assert.rejects(() => bad.connect(), /simulated notification failure/);
  const good = new WebBluetoothLink(device);
  const seen = [];
  good.onFragment = (b) => seen.push(Array.from(b));
  await good.connect();
  const tx = device.state.chars[device.state.chars.length - 1];
  assert.ok(tx.listeners.size > 0);
  tx.emit([9]);
  assert.deepEqual(seen, [[9]]);
  good.disconnect();
});

test("LocalBridgeLink drains bridge write response bodies", async () => {
  const link = new LocalBridgeLink(19200);
  link.session = "sess";
  const oldFetch = globalThis.fetch;
  let url = null;
  let drained = false;
  globalThis.fetch = async (target, opts) => {
    url = String(target);
    assert.equal(opts.method, "POST");
    return {
      ok: true,
      async arrayBuffer() {
        drained = true;
        return new ArrayBuffer(0);
      },
    };
  };
  try {
    await link.writeFragment(new Uint8Array([1, 2, 3]));
  } finally {
    globalThis.fetch = oldFetch;
  }
  assert.equal(drained, true, "write response body must be consumed");
  assert.match(url, /\/api\/session\/sess\/send$/);
});
