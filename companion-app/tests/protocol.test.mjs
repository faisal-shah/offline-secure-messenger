import test from "node:test";
import assert from "node:assert/strict";
import {
  Reassembler, b64urlDecode, b64urlEncode, buildAckFragment,
  buildAuthRequestEnvelope, buildAuthResponseEnvelope,
  buildFirmwareFrame,
  buildPair2Envelope, buildTimeSyncEnvelope,
  buildUnpairEnvelope, bytesToHex, computeAuthMac, concatBytes,
  createPairingKeypair, decryptPairingPayload, decryptTotpGrant, formatBytes,
  formatKilobytes, formatUptime, fragmentMessage, isValidHostName,
  MAX_ENVELOPE_SIZE, normalizeOutboundPaste, parseEnvelope, sha512Short,
  utf8Encode, b64urlToBytes,
} from "../protocol.js";
import {
  FW_CHAR_UUID, LocalBridgeLink, OsmConnection, USB_CDC_FW_CHAR_UUID,
  USB_CDC_RX_CHAR_UUID, USB_CDC_TX_CHAR_UUID,
  UsbCdcFrameDecoder, WebBluetoothLink, WebSerialLink, describeSerialPort,
  encodeUsbCdcFrame, USB_SERIAL_FILTERS,
} from "../transports.js";

test("base64url round-trip for unicode names", () => {
  for (const s of ["Laptop", "Work Chrome", "Büro", "Phone 2"]) {
    assert.equal(b64urlDecode(b64urlEncode(s)), s);
  }
  assert.ok(!b64urlEncode("hello?").includes("="));
});

test("unpair and time envelope builders", () => {
  assert.equal(buildUnpairEnvelope("host-1"), "OSM:UNPAIR:host-1");
  const timeMs = 1966632000 * 1000;
  const tzMinutes = -new Date(timeMs).getTimezoneOffset();
  assert.equal(buildTimeSyncEnvelope(timeMs), `OSM:TIME:1966632000:${tzMinutes}`);
});

test("parse metadata and data envelopes", () => {
  const name = b64urlEncode("Living Room");
  const name2 = b64urlEncode("Alice");

  const msg = parseEnvelope(`OSM:MSG:${name2}:Q0lQSEVSVEVYVA==`);
  assert.equal(msg.type, "data");
  assert.equal(msg.kind, "msg");
  assert.equal(msg.recipient, "Alice");
  assert.equal(msg.copyText, "OSM:MSG:Q0lQSEVSVEVYVA==");
  const bare = parseEnvelope("OSM:MSG:Q0lQSEVSVEVYVA==");
  assert.equal(bare.recipient, "");
  assert.equal(bare.copyText, "OSM:MSG:Q0lQSEVSVEVYVA==");
  const key = parseEnvelope(`OSM:KEY:${name}:UFVCS0VZ`);
  assert.equal(key.kind, "key");
  assert.equal(key.recipient, "Living Room");
  assert.equal(key.copyText, "OSM:KEY:UFVCS0VZ");
  assert.equal(parseEnvelope("OSM:UNPAIRED:host-1:removed").reason, "removed");
  assert.equal(parseEnvelope("OSM:UNPAIRED::removed").type, "invalid");
  assert.equal(parseEnvelope("OSM:UNPAIRED:host-1").type, "invalid");
  assert.equal(parseEnvelope("OSM:UNPAIRED:host 1:removed").type, "invalid");
  assert.deepEqual(parseEnvelope("OSM:PAIR_DENIED:locked"),
    { type: "pair_denied", reason: "locked" });
  assert.deepEqual(parseEnvelope("OSM:PAIR_DENIED:denied"),
    { type: "pair_denied", reason: "denied" });
  assert.deepEqual(parseEnvelope("OSM:PAIR_FULL"), { type: "pair_full" });
  assert.equal(parseEnvelope("OSM:DEV_NAME:" + name).name, "Living Room");
  const diag = parseEnvelope(`OSM:DIAG:{"fw":"0.2.0","reset":"Power-on"}`);
  assert.equal(diag.type, "diag");
  assert.equal(diag.data.reset, "Power-on");
  assert.deepEqual(parseEnvelope("OSM:FW_DENIED:busy"),
    { type: "fw_denied", reason: "busy" });
  assert.deepEqual(parseEnvelope("OSM:FW_ERROR:bad_signature"),
    { type: "fw_error", code: "bad_signature" });
  assert.deepEqual(parseEnvelope("OSM:FW_READY:2:1024:32768:1597120"),
    { type: "fw_ready", maxFrame: 1024,
      windowSize: 32768, imageSize: 1597120 });
  assert.equal(parseEnvelope("OSM:FW_READY:3000:4096").type, "invalid");
  assert.equal(parseEnvelope("OSM:FW_READY:3:1024:32768:1").type, "invalid");
  assert.equal(parseEnvelope("OSM:FW_READY:2:4:32768:1").type, "invalid");
  assert.equal(parseEnvelope("OSM:FW_READY:2:1024:0:1").type, "invalid");
  assert.equal(parseEnvelope("OSM:FW_READY:2:1024:32768:1:extra").type, "invalid");
  assert.deepEqual(parseEnvelope("OSM:FW_REGION:local"), { type: "unknown", raw: "OSM:FW_REGION:local" });
  assert.deepEqual(Array.from(buildFirmwareFrame(0x12345678, new Uint8Array([9, 8]))),
    [0x78, 0x56, 0x34, 0x12, 9, 8]);
  // Reusable frame buffer returns a correctly sized view.
  const scratch = new Uint8Array(16);
  const reused = buildFirmwareFrame(7, new Uint8Array([1, 2, 3, 4, 5]), scratch);
  assert.equal(reused.length, 9);
  assert.equal(reused.buffer, scratch.buffer);
  assert.deepEqual(Array.from(reused), [7, 0, 0, 0, 1, 2, 3, 4, 5]);
  assert.throws(() => buildFirmwareFrame(0, new Uint8Array([1, 2]), new Uint8Array(5)),
    /frame buffer/);
  assert.deepEqual(parseEnvelope("OSM:FW_ACK:1234"),
    { type: "fw_ack", received: 1234 });
  assert.equal(parseEnvelope("OSM:FW_ACK:0").received, 0);
  for (const bad of [
    "OSM:FW_ACK:", "OSM:FW_ACK:-1", "OSM:FW_ACK:1.5", "OSM:FW_ACK:1e3",
    "OSM:FW_ACK: 12", "OSM:FW_ACK:0x10", "OSM:FW_ACK:9007199254740992",
    "OSM:FW_ACK:12x",
  ]) {
    assert.equal(parseEnvelope(bad).type, "invalid", bad);
  }
  assert.deepEqual(parseEnvelope("OSM:FW_STATUS:installing:42"),
    { type: "fw_status", stage: "installing", value: 42 });
  assert.deepEqual(parseEnvelope("OSM:FW_STATUS:verifying"),
    { type: "fw_status", stage: "verifying", value: null });
  for (const bad of [
    "OSM:FW_STATUS:", "OSM:FW_STATUS:unknown", "OSM:FW_STATUS:installing:",
    "OSM:FW_STATUS:installing:abc", "OSM:FW_STATUS:installing:-1",
    "OSM:FW_STATUS:installing:1.5", "OSM:FW_STATUS:installing:42:extra",
  ]) {
    assert.equal(parseEnvelope(bad).type, "invalid", bad);
  }
  assert.deepEqual(parseEnvelope("OSM:FW_INSTALLED:0.2.1:abc123"),
    { type: "fw_installed", version: "0.2.1", build: "abc123" });
  assert.equal(parseEnvelope("OSM:FW_READY:bad:1").type, "invalid");
  assert.equal(parseEnvelope("OSM:FW_READY:2:1024.0:32768:1").type, "invalid");
  assert.equal(parseEnvelope("OSM:FW_READY:2:1024:32768:9007199254740992").type, "invalid");
  // Malformed recipient metadata invalidates the data envelope instead of
  // silently dropping the recipient tag.
  assert.equal(parseEnvelope("OSM:MSG:!!!:Q0lQ").type, "invalid");
  assert.equal(parseEnvelope("OSM:KEY:%%%:UFVCS0VZ").type, "invalid");
  assert.equal(parseEnvelope("OSM:MSG::Q0lQ").recipient, "");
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
  assert.equal(isValidHostName("   "), false);
  assert.equal(isValidHostName("bad\uD800name"), false);
  assert.equal(isValidHostName("bad\uDC00name"), false);
  assert.equal(isValidHostName("ok \uD83D\uDE00"), true);
});

test("malformed metadata envelopes do not throw", () => {
  for (const raw of [
    null, undefined, 42, "",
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

test("reassembler handles multi-fragment streams, ordering and ACKs", () => {
  const r = new Reassembler();
  const payload = utf8Encode("OSM:MSG:" + "xyz".repeat(500));
  const frags = fragmentMessage(payload);
  assert.ok(frags.length >= 6);
  // Interleaved ACKs do not disturb an in-progress message.
  assert.equal(r.push(frags[0]), null);
  const ack = buildAckFragment(new Uint8Array(8).fill(0x5a));
  const ackResult = r.push(ack);
  assert.equal(ackResult.kind, "ack");
  assert.equal(ackResult.id.length, 8);
  // A wrong sequence aborts the active message and must not continue it.
  assert.equal(r.push(frags[1]), null);
  assert.equal(r.push(frags[1]), null);
  assert.equal(r.push(frags[2]), null);
  // START restarts cleanly from sequence zero.
  let got = null;
  for (const frag of frags) {
    const out = r.push(frag);
    if (out?.kind === "message") got = out.data;
  }
  assert.ok(got, "message should complete after restart");
  assert.deepEqual(Array.from(got), Array.from(payload));
  // Continuation without START, START with non-zero seq, and missing END
  // payload boundaries are rejected without throwing.
  const contOnly = new Uint8Array([0x02, 0, 0, 65]);
  assert.equal(r.push(contOnly), null);
  const badSeqStart = new Uint8Array([0x01, 1, 0, 2, 0, 65]);
  assert.equal(r.push(badSeqStart), null);
  // START+END that delivers fewer bytes than declared is rejected.
  assert.equal(r.push(new Uint8Array([0x03, 0, 0, 2, 0, 65])), null);
  // Complete START+END message works.
  assert.equal(r.push(new Uint8Array([0x03, 0, 0, 1, 0, 65])).kind, "message");
  // Too-large declared length (> 4096) is rejected.
  assert.equal(r.push(new Uint8Array([0x01, 0, 0, 0x01, 0x10])), null);
  // Short END fragment (claimed total 2, delivered 1) is rejected.
  assert.equal(r.push(new Uint8Array([0x01, 0, 0, 2, 0, 0x61])), null);
  assert.equal(r.push(new Uint8Array([0x02, 1, 0])), null);
  // Subsequent valid message still reassembles after all failures.
  const okFrags = fragmentMessage(utf8Encode("ok"));
  assert.equal(r.push(okFrags[0]).kind, "message");
});

test("OsmConnection reuses a precomputed message ID without rehashing", async () => {
  const link = {
    onFragment: null,
    onDisconnect: null,
    writes: [],
    async writeFragment(frag) { this.writes.push(Array.from(frag)); },
    disconnect() {},
  };
  const conn = new OsmConnection(link, { onEnvelope() {} });
  const computed = await conn.sendEnvelope("OSM:DIAG_REQ");
  assert.match(computed, /^[0-9a-f]{16}$/);
  const subtle = globalThis.crypto.subtle;
  const hadOwn = Object.prototype.hasOwnProperty.call(subtle, "digest");
  const originalDescriptor = Object.getOwnPropertyDescriptor(subtle, "digest");
  const realDigest = subtle.digest.bind(subtle);
  let calls = 0;
  Object.defineProperty(subtle, "digest", {
    configurable: true,
    value: async (alg, data) => {
      calls++;
      return realDigest(alg, data);
    },
  });
  try {
    const returned = await conn.sendEnvelope("OSM:DIAG_REQ", { msgId: computed });
    assert.equal(returned, computed);
    assert.equal(calls, 0);
    // Invalid precomputed IDs fall back to a fresh digest.
    const fallback = await conn.sendEnvelope("OSM:DIAG_REQ", { msgId: "bad" });
    assert.equal(fallback, computed);
    assert.equal(calls, 1);
  } finally {
    if (hadOwn && originalDescriptor) Object.defineProperty(subtle, "digest", originalDescriptor);
    else delete subtle.digest;
  }
  assert.equal(link.writes.length, 3);
  conn.close();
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


test("OsmConnection aborts a multi-fragment envelope when cancelled", async () => {
  const writes = [];
  let cancelled = false;
  let signalFirst;
  const firstWrite = new Promise((r) => { signalFirst = r; });
  const link = {
    onFragment: null,
    onDisconnect: null,
    async writeFragment(frag) {
      writes.push(Array.from(frag));
      if (writes.length === 1) signalFirst();
    },
    disconnect() {},
  };
  const conn = new OsmConnection(link, { onEnvelope() {} });
  const pending = conn.sendEnvelope("A".repeat(300), {
    shouldAbort: () => cancelled,
  });
  await firstWrite;
  cancelled = true;
  await assert.rejects(pending, (err) => err.cancelled === true);
  await new Promise((r) => setTimeout(r, 5));
  assert.equal(writes.length, 1, "no further fragments after cancellation");
  // The write queue stays usable for the next envelope.
  cancelled = false;
  await conn.sendEnvelope("OSM:DIAG_REQ");
  assert.equal(writes.length, 2);
  conn.close();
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
  const pairText = "OSM:PAIR_OK2:OSM-TEST:HOST:0.4.0:build:host:grant";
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

test("OsmConnection finishes queued inbound before disconnect", async () => {
  let release;
  let disconnects = 0;
  let callbacks = 0;
  const writes = [];
  const link = {
    onFragment: null,
    onDisconnect: null,
    async writeFragment(frag) { writes.push(Array.from(frag)); },
    disconnect() { disconnects++; },
  };
  const seen = [];
  const conn = new OsmConnection(link, {
    onEnvelope(text) {
      seen.push(text);
      return new Promise((resolve) => { release = resolve; });
    },
    onDisconnect() { callbacks++; },
  });
  const payload = "OSM:MSG:final-batch";
  link.onFragment(fragmentMessage(utf8Encode(payload))[0]);
  await waitFor(() => seen.length === 1);
  link.onDisconnect();
  assert.equal(disconnects, 0, "disconnect waits for queued inbound");
  assert.equal(callbacks, 0);
  release(true);
  await waitFor(() => callbacks === 1 && disconnects === 1);
  assert.deepEqual(seen, [payload]);
  assert.equal(writes.length, 1, "ACK attempted before teardown");
  assert.equal(conn.disconnected, true);
  conn.close();
});

test("OsmConnection deliberate close cancels deferred disconnect callback", async () => {
  let release;
  let disconnects = 0;
  let callbacks = 0;
  const link = {
    onFragment: null,
    onDisconnect: null,
    async writeFragment() {},
    disconnect() { disconnects++; },
  };
  const seen = [];
  const conn = new OsmConnection(link, {
    onEnvelope(text) {
      seen.push(text);
      return new Promise((resolve) => { release = resolve; });
    },
    onDisconnect() { callbacks++; },
  });
  link.onFragment(fragmentMessage(utf8Encode("OSM:MSG:close-race"))[0]);
  await waitFor(() => seen.length === 1);
  link.onDisconnect();
  assert.equal(callbacks, 0);
  conn.close();
  assert.equal(disconnects, 1, "deliberate close tears the link down now");
  release(true);
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(callbacks, 0, "deliberate close must not fire onDisconnect later");
  assert.equal(disconnects, 1, "teardown happens once");
});

test("OsmConnection ignores new messages after disconnect notification", async () => {
  let release;
  let callbacks = 0;
  const seen = [];
  const link = {
    onFragment: null,
    onDisconnect: null,
    async writeFragment() {},
    disconnect() {},
  };
  const conn = new OsmConnection(link, {
    onEnvelope(text) {
      seen.push(text);
      return new Promise((resolve) => { release = resolve; });
    },
    onDisconnect() { callbacks++; },
  });
  link.onFragment(fragmentMessage(utf8Encode("OSM:MSG:before"))[0]);
  await waitFor(() => seen.length === 1);
  link.onDisconnect();
  link.onFragment(fragmentMessage(utf8Encode("OSM:MSG:after"))[0]);
  release(true);
  await waitFor(() => callbacks === 1);
  assert.deepEqual(seen, ["OSM:MSG:before"]);
});

test("LocalBridgeLink closed poll batch delivers messages before disconnect", async () => {
  const payload = "OSM:MSG:final-poll-batch";
  const frag = fragmentMessage(utf8Encode(payload))[0];
  const b64 = Buffer.from(frag).toString("base64");
  const order = [];
  let polls = 0;
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, opts = {}) => {
    const u = String(url);
    if (u.includes("/api/connect")) {
      return new Response(JSON.stringify({ session: "s1" }),
        { status: 200, headers: { "Content-Type": "application/json" } });
    }
    if (u.includes("/poll")) {
      polls++;
      return new Response(JSON.stringify({
        events: polls === 1 ? [{ seq: 1, data: b64 }] : [],
        closed: true,
        overflow: false,
      }), { status: 200, headers: { "Content-Type": "application/json" } });
    }
    return new Response("{}", { status: 200 });
  };
  try {
    const link = new LocalBridgeLink(19200);
    const conn = new OsmConnection(link, {
      onEnvelope(text) {
        order.push("envelope");
        assert.equal(text, payload);
        return new Promise((resolve) => setTimeout(() => resolve(true), 10));
      },
      onDisconnect() { order.push("disconnect"); },
    });
    await link.connect();
    await waitFor(() => order.length === 2);
    assert.deepEqual(order, ["envelope", "disconnect"]);
    assert.equal(conn.disconnected, true);
    conn.close();
  } finally {
    globalThis.fetch = origFetch;
  }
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

function fakeBluetoothDevice(id, { failFirstStart = false, missingFw = false } = {}) {
  const state = {
    failFirstStart,
    missingFw,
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
      writes: [],
      async writeValueWithoutResponse(bytes) {
        this.writes.push(Array.from(bytes));
      },
      emit(bytes) {
        const value = new DataView(new Uint8Array(bytes).buffer);
        for (const fn of [...this.listeners]) fn({ target: { value } });
      },
    };
    state.chars.push(char);
    return char;
  }
  let rx, tx, fw;
  const server = {
    async getPrimaryService() {
      return {
        async getCharacteristic(uuid) {
          if (uuid === "0000fe03-0000-1000-8000-00805f9b34fb") return rx;
          if (uuid === "0000fe02-0000-1000-8000-00805f9b34fb") return tx;
          if (uuid === FW_CHAR_UUID) {
            if (state.missingFw) throw new Error("unknown characteristic");
            return fw;
          }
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
        if (!state.missingFw) fw = makeChar(FW_CHAR_UUID);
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
  const txUuid = "0000fe02-0000-1000-8000-00805f9b34fb";
  const firstTx = device.state.chars.find((c) => c.uuid === txUuid);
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
  const txChars = device.state.chars.filter((c) => c.uuid === txUuid);
  const secondTx = txChars[txChars.length - 1];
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
  const tx = device.state.chars
    .filter((c) => c.uuid === "0000fe02-0000-1000-8000-00805f9b34fb")
    .pop();
  assert.ok(tx.listeners.size > 0);
  tx.emit([9]);
  assert.deepEqual(seen, [[9]]);
  good.disconnect();
});

test("WebBluetoothLink writes binary stream frames to the FW characteristic", async () => {
  const device = fakeBluetoothDevice("bt-fw-stream");
  const link = new WebBluetoothLink(device);
  await link.connect();
  const conn = new OsmConnection(link, { onEnvelope() {} });
  const frame = buildFirmwareFrame(64, new Uint8Array([1, 2, 3, 4]));
  await conn.sendStream(frame);
  const fw = device.state.chars.find((c) => c.uuid === FW_CHAR_UUID);
  assert.ok(fw);
  assert.deepEqual(fw.writes, [Array.from(frame)]);
  await conn.sendEnvelope("OSM:DIAG_REQ");
  const rx = device.state.chars.find(
    (c) => c.uuid === "0000fe03-0000-1000-8000-00805f9b34fb");
  assert.ok(rx.writes.length >= 1);
  conn.close();
});

test("WebBluetoothLink requires the firmware stream characteristic", async () => {
  const device = fakeBluetoothDevice("bt-missing-fw", { missingFw: true });
  const link = new WebBluetoothLink(device);
  await assert.rejects(() => link.connect(), /Firmware stream characteristic/);
  assert.equal(device.state.disconnectCalls, 1);

  const unconnected = new WebBluetoothLink(fakeBluetoothDevice("bt-unconnected"));
  await assert.rejects(() => unconnected.writeBulk(new Uint8Array([1, 2])),
    /Firmware stream characteristic/);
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
  let body = null;
  try {
    await link.writeFragment(new Uint8Array([1, 2, 3]));
  } finally {
    globalThis.fetch = oldFetch;
  }
  assert.equal(drained, true, "write response body must be consumed");
  assert.match(url, /\/api\/session\/sess\/send$/);

  const seen = [];
  globalThis.fetch = async (target, opts) => {
    seen.push(JSON.parse(opts.body));
    return {
      ok: true,
      async arrayBuffer() { return new ArrayBuffer(0); },
    };
  };
  try {
    await link.writeBulk(new Uint8Array([7, 8]));
  } finally {
    globalThis.fetch = oldFetch;
  }
  assert.equal(seen[0].uuid, USB_CDC_FW_CHAR_UUID);
  assert.deepEqual(Array.from(Buffer.from(seen[0].data, "base64")), [7, 8]);
});


test("protocol v2 auth envelope builders and parser boundaries", () => {
  assert.match(buildAuthRequestEnvelope("host-1234", "Laptop"),
    /^OSM:AUTH_REQ:host-1234:/);
  assert.match(buildAuthResponseEnvelope("host-1234", "nonce", "mac"),
    /^OSM:AUTH_RESPONSE:host-1234:nonce:mac$/);
  assert.equal(buildUnpairEnvelope("host-1234"), "OSM:UNPAIR:host-1234");
  const hostPub = new Uint8Array(65); hostPub[0] = 0x04; hostPub[64] = 1;
  assert.match(buildPair2Envelope("host-1", "Laptop", hostPub),
    /^OSM:PAIR2:host-1:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+$/);
  assert.throws(() => buildPair2Envelope("host-1", "Laptop", new Uint8Array(64)));

  const chal = parseEnvelope(`OSM:AUTH_CHALLENGE:OSM-AABBCCDDEEFF:host-1:${b64urlEncode(new Uint8Array(16).fill(3))}`);
  assert.equal(chal.type, "auth_challenge");
  assert.equal(chal.deviceId, "OSM-AABBCCDDEEFF");
  assert.equal(chal.hostId, "host-1");
  assert.equal(chal.nonceBytes.length, 16);
  assert.deepEqual(parseEnvelope("OSM:HELLO_ERR:storage"),
    { type: "hello_err", code: "storage" });
  for (const raw of [
    "OSM:AUTH_CHALLENGE:bad:host-1:AAAA",
    "OSM:AUTH_CHALLENGE:OSM-AABBCCDDEEFF:host-1:short",
    "OSM:HELLO_ERR:Bad!",
    "OSM:PAIR_OK2:OSM-AABBCCDDEEFF:!!!bad:1:2:host-1:AAAA:AAAA:AAAA",
    "OSM:PAIR_OK2:OSM-AABBCCDDEEFF:HOST:1:2:host-1:AAAA:AAAA",
    "OSM:HELLO_OK2:OSM-AABBCCDDEEFF:HOST:1:2:host-1:AAAA",
  ]) {
    assert.equal(parseEnvelope(raw).type, "invalid", raw);
  }
});

test("protocol v2 pairing payload round-trips through WebCrypto ECDH", async () => {
  const host = await createPairingKeypair();
  const devKeys = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const devPub = new Uint8Array(await crypto.subtle.exportKey("raw", devKeys.publicKey));
  const hostPubKey = await crypto.subtle.importKey(
    "raw", host.pubBytes, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits(
    { name: "ECDH", public: hostPubKey }, devKeys.privateKey, 256));
  const keyBytes = new Uint8Array(await crypto.subtle.digest("SHA-256",
    concatBytes([utf8Encode("OSM:PAIR-KEY-V2:"), shared,
      host.pubBytes, devPub])));
  const token = "0123456789abcdef0123456789abcdef";
  const totpKey = "ab".repeat(32);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const key = await crypto.subtle.importKey(
    "raw", keyBytes, { name: "AES-GCM" }, false, ["encrypt"]);
  const aad = utf8Encode("OSM:PAIR2:1:host-1:OSM-AABBCCDDEEFF");
  const cipher = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
    key, utf8Encode(`${token}:${totpKey}`)));
  const envelope = `OSM:PAIR_OK2:OSM-AABBCCDDEEFF:${b64urlEncode("OSM Test")}:` +
    `0.4.0:abc123:host-1:${b64urlEncode(devPub)}:` +
    `${b64urlEncode(nonce)}:${b64urlEncode(cipher)}`;
  const parsed = parseEnvelope(envelope);
  assert.equal(parsed.type, "pair_ok2");
  assert.equal(parsed.deviceName, "OSM Test");
  assert.equal(parsed.hostId, "host-1");
  const payload = await decryptPairingPayload({
    privateKey: host.privateKey, hostPubBytes: host.pubBytes,
    devicePubBytes: parsed.devicePub, hostId: "host-1",
    deviceId: parsed.deviceId, nonceBytes: parsed.nonce,
    cipherBytes: parsed.cipher,
  });
  assert.equal(payload, `${token}:${totpKey}`);
  // Wrong device ID changes the AAD and must fail authentication.
  await assert.rejects(() => decryptPairingPayload({
    privateKey: host.privateKey, hostPubBytes: host.pubBytes,
    devicePubBytes: parsed.devicePub, hostId: "host-1",
    deviceId: "OSM-111122223333", nonceBytes: parsed.nonce,
    cipherBytes: parsed.cipher,
  }));
});

test("protocol v2 challenge MAC and TOTP grant round-trip", async () => {
  const token = "0123456789abcdef0123456789abcdef";
  const hostId = "host-1", deviceId = "OSM-AABBCCDDEEFF", nonce = "ABCDEFGHIJKL";
  const mac = await computeAuthMac(token, hostId, deviceId, nonce);
  const { createHmac, createHash } = await import("node:crypto");
  const expected = createHmac("sha256", Buffer.from(token, "hex"))
    .update(`OSM:AUTH-V1:${hostId}:${deviceId}:${nonce}`).digest("base64url");
  assert.equal(mac, expected);

  const totpKey = "cd".repeat(32);
  const grantKey = new Uint8Array(createHash("sha256")
    .update(`OSM:TOTP-GRANT-V1:${token}:${hostId}:${deviceId}`).digest());
  const iv = new Uint8Array(12).fill(5);
  const aes = await crypto.subtle.importKey(
    "raw", grantKey, { name: "AES-GCM" }, false, ["encrypt"]);
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv,
      additionalData: utf8Encode(`OSM:TOTP-GRANT-V1:${hostId}:${deviceId}`),
      tagLength: 128 }, aes, utf8Encode(totpKey)));
  const grant = new Uint8Array(12 + ct.length);
  grant.set(iv, 0); grant.set(ct, 12);
  const okEnvelope = `OSM:HELLO_OK2:${deviceId}:${b64urlEncode("OSM Test")}:` +
    `0.4.0:abc123:${hostId}:${b64urlEncode(grant)}`;
  const parsed = parseEnvelope(okEnvelope);
  assert.equal(parsed.type, "hello_ok2");
  assert.equal(await decryptTotpGrant(token, hostId, deviceId, parsed.grant), totpKey);
  // Wrong token fails authentication.
  await assert.rejects(() => decryptTotpGrant("f".repeat(32), hostId, deviceId, parsed.grant));
  assert.equal(parseEnvelope(okEnvelope.replace(/\.([A-Za-z0-9_-])/, ".A")).grant instanceof Uint8Array, true);
});


test("USB CDC frame decoder handles split/coalesced frames and rejects bad lengths", () => {
  const got = [];
  const decoder = new UsbCdcFrameDecoder({
    onFragment: (payload) => got.push(Array.from(payload)),
  });
  const f1 = encodeUsbCdcFrame(USB_CDC_TX_CHAR_UUID, new Uint8Array([1, 2, 3, 4]));
  const f2 = encodeUsbCdcFrame(USB_CDC_TX_CHAR_UUID, new Uint8Array([9, 8]));
  const other = encodeUsbCdcFrame(0x1234, new Uint8Array([7, 7]));
  const all = new Uint8Array(f1.length + other.length + f2.length);
  all.set(f1, 0); all.set(other, f1.length); all.set(f2, f1.length + other.length);
  decoder.push(all.slice(0, 2));
  assert.deepEqual(got, []);
  decoder.push(all.slice(2, 11));
  assert.deepEqual(got, [[1, 2, 3, 4]]);
  decoder.push(all.slice(11));
  assert.deepEqual(got, [[1, 2, 3, 4], [9, 8]]);
  assert.equal(decoder.failed, false);

  for (const len of [0, 4097]) {
    let err = null;
    const bad = new UsbCdcFrameDecoder({ onError: (e) => { err = e; } });
    const buf = new Uint8Array(6);
    new DataView(buf.buffer).setUint32(0, len, false);
    bad.push(buf);
    assert.ok(err instanceof Error);
    assert.equal(bad.failed, true);
  }
  assert.deepEqual(USB_SERIAL_FILTERS, [{ usbVendorId: 0x303A, usbProductId: 0x8053 }]);
});

test("USB CDC frame decoder handles byte-split, max-frame and failure edges", () => {
  const got = [];
  const errors = [];
  const decoder = new UsbCdcFrameDecoder({
    onFragment: (payload) => got.push(Array.from(payload)),
    onError: (e) => errors.push(e),
  });
  const maxPayload = new Uint8Array(4096);
  for (let i = 0; i < maxPayload.length; i++) maxPayload[i] = i & 0xff;
  const f1 = encodeUsbCdcFrame(USB_CDC_TX_CHAR_UUID, maxPayload);
  const f2 = encodeUsbCdcFrame(USB_CDC_TX_CHAR_UUID, new Uint8Array([0xaa]));
  // Byte-by-byte delivery must reassemble the maximum-sized frame, then
  // coalesced frames in one push must not drop or duplicate payloads.
  for (let i = 0; i < f1.length; i++) decoder.push(f1.slice(i, i + 1));
  assert.equal(got.length, 1);
  assert.equal(got[0].length, 4096);
  assert.equal(got[0][0], 0);
  assert.equal(got[0][4095], 4095 & 0xff);
  decoder.push(new Uint8Array(0));
  const both = new Uint8Array(f1.length + f2.length);
  both.set(f1, 0); both.set(f2, f1.length);
  decoder.push(both);
  assert.equal(got.length, 3);
  assert.deepEqual(got[2], [0xaa]);
  assert.equal(errors.length, 0);
  assert.equal(decoder.failed, false);
  // A valid frame followed by a malformed length delivers the valid frame
  // first, reports one error, and ignores later pushes.
  const badLen = new Uint8Array(6);
  new DataView(badLen.buffer).setUint32(0, 4097, false);
  const mixed = new Uint8Array(f2.length + badLen.length);
  mixed.set(f2, 0); mixed.set(badLen, f2.length);
  decoder.push(mixed);
  assert.equal(got.length, 4);
  assert.equal(errors.length, 1);
  assert.equal(decoder.failed, true);
  decoder.push(encodeUsbCdcFrame(USB_CDC_TX_CHAR_UUID, new Uint8Array([1])));
  assert.equal(got.length, 4);
  assert.equal(errors.length, 1);
});

function mockSerialPort() {
  let controller;
  let opened = false;
  let closeCount = 0;
  const writes = [];
  let writable;
  const readable = new ReadableStream({
    start(c) { controller = c; },
  });
  const port = {
    readable,
    get writable() { return writable; },
    async open(opts) { opened = true; port.openOpts = opts; },
    async close() { closeCount++; port.isClosed = true; },
    getInfo() { return { usbVendorId: 0x303A, usbProductId: 0x8053 }; },
    get opened() { return opened; },
    get closeCount() { return closeCount; },
    writes,
    push(bytes) { controller.enqueue(new Uint8Array(bytes)); },
  };
  writable = new WritableStream({
    write(chunk) { writes.push(new Uint8Array(chunk)); },
  });
  return port;
}

async function waitFor(cond, ms = 500) {
  const deadline = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > deadline) throw new Error("timed out waiting for condition");
    await new Promise((r) => setTimeout(r, 5));
  }
}

test("WebSerialLink frames writes and decodes incoming USB CDC fragments", async () => {
  const port = mockSerialPort();
  const link = new WebSerialLink(port, "OSM USB");
  const fragments = [];
  link.onFragment = (bytes) => fragments.push(Array.from(bytes));
  await link.connect();
  assert.equal(port.openOpts.baudRate, 115200);
  assert.equal(link.label, "OSM USB");
  assert.equal(describeSerialPort(port), "USB 303a:8053");

  const tx = encodeUsbCdcFrame(USB_CDC_TX_CHAR_UUID, new Uint8Array([4, 5, 6]));
  port.push(tx.slice(0, 4));
  await new Promise((r) => setTimeout(r, 10));
  assert.deepEqual(fragments, []);
  port.push(tx.slice(4));
  await waitFor(() => fragments.length === 1);
  assert.deepEqual(fragments, [[4, 5, 6]]);

  await link.writeFragment(new Uint8Array([0xaa, 0xbb]));
  await waitFor(() => port.writes.length === 1);
  assert.deepEqual(Array.from(port.writes[0]),
    [0, 0, 0, 2, 0xfe, USB_CDC_RX_CHAR_UUID & 0xff, 0xaa, 0xbb]);
  await link.writeBulk(buildFirmwareFrame(5, new Uint8Array([7, 8])));
  await waitFor(() => port.writes.length === 2);
  assert.deepEqual(Array.from(port.writes[1]),
    [0, 0, 0, 6, 0xfe, USB_CDC_FW_CHAR_UUID & 0xff,
      5, 0, 0, 0, 7, 8]);

  link.disconnect();
  await waitFor(() => port.isClosed === true);
  await assert.rejects(() => link.writeFragment(new Uint8Array([1])));
  assert.equal(port.closeCount, 1);
});

test("WebSerialLink notifies once and releases the port on malformed/lost link", async () => {
  const port = mockSerialPort();
  const link = new WebSerialLink(port);
  let disconnects = 0;
  link.onDisconnect = () => {
    disconnects++;
    link.disconnect();
  };
  await link.connect();
  const bad = new Uint8Array([0, 0, 0, 0, 0xfe, 2]);
  port.push(bad);
  await waitFor(() => disconnects === 1 && port.isClosed === true);
  assert.equal(disconnects, 1);
  await assert.rejects(() => link.writeFragment(new Uint8Array([1])));
});

test("OsmConnection ACKs only after async onEnvelope accepts", async () => {
  const writes = [];
  const link = {
    onFragment: null,
    onDisconnect: null,
    async writeFragment(frag) { writes.push(Array.from(frag)); },
    disconnect() {},
  };
  let release;
  const seen = [];
  const conn = new OsmConnection(link, {
    onEnvelope(text, msgId) {
      seen.push({ text, msgId });
      return new Promise((resolve) => { release = resolve; });
    },
  });
  const payload = "OSM:MSG:Q0lQSEVS";
  const frag = fragmentMessage(utf8Encode(payload))[0];
  const id = bytesToHex(await sha512Short(utf8Encode(payload)));
  link.onFragment(frag);
  await waitFor(() => seen.length === 1);
  assert.equal(seen[0].text, payload);
  assert.equal(seen[0].msgId, id);
  assert.equal(writes.length, 0, "no ACK before acceptance resolves");
  release(true);
  await waitFor(() => writes.length === 1);
  assert.equal(writes[0][0], 0x04);
  assert.deepEqual(writes[0].slice(3), Array.from(utf8Encode(payload).slice(0, 0)).concat(
    bytesToHex(await sha512Short(utf8Encode(payload))).match(/../g).map((h) => parseInt(h, 16))));
  conn.close();
});

test("OsmConnection withholds ACK on rejection/throw and keeps processing", async () => {
  const writes = [];
  const link = {
    onFragment: null,
    onDisconnect: null,
    async writeFragment(frag) { writes.push(Array.from(frag)); },
    disconnect() {},
  };
  const seen = [];
  const conn = new OsmConnection(link, {
    onEnvelope(text) {
      seen.push(text);
      if (seen.length === 1) return false;
      if (seen.length === 2) throw new Error("storage full");
      return true;
    },
  });
  for (const payload of ["OSM:MSG:first", "OSM:MSG:second", "OSM:MSG:third"]) {
    link.onFragment(fragmentMessage(utf8Encode(payload))[0]);
  }
  await waitFor(() => writes.length === 1);
  await new Promise((r) => setTimeout(r, 30));
  assert.deepEqual(seen, ["OSM:MSG:first", "OSM:MSG:second", "OSM:MSG:third"]);
  assert.equal(writes.length, 1, "only the accepted third message is ACKed");
  const expectedId = bytesToHex(await sha512Short(utf8Encode("OSM:MSG:third")));
  assert.equal(bytesToHex(new Uint8Array(writes[0].slice(3))), expectedId);
  conn.close();
});

test("OsmConnection serializes async inbound acceptance in arrival order", async () => {
  const writes = [];
  const link = {
    onFragment: null,
    onDisconnect: null,
    async writeFragment(frag) { writes.push(Array.from(frag)); },
    disconnect() {},
  };
  const seen = [];
  let releaseFirst;
  const conn = new OsmConnection(link, {
    onEnvelope(text) {
      seen.push(text);
      if (seen.length === 1)
        return new Promise((resolve) => { releaseFirst = resolve; });
      return true;
    },
  });
  link.onFragment(fragmentMessage(utf8Encode("OSM:MSG:one"))[0]);
  link.onFragment(fragmentMessage(utf8Encode("OSM:MSG:two"))[0]);
  await waitFor(() => seen.length === 1);
  await new Promise((r) => setTimeout(r, 20));
  assert.deepEqual(seen, ["OSM:MSG:one"], "second waits for first acceptance/ACK");
  assert.equal(writes.length, 0);
  releaseFirst(true);
  await waitFor(() => writes.length === 2);
  assert.deepEqual(seen, ["OSM:MSG:one", "OSM:MSG:two"]);
  conn.close();
});

test("old WebBluetoothLink disconnect does not clear the active reconnect", async () => {
  const device = fakeBluetoothDevice("bt-old-link-cleanup");
  const link1 = new WebBluetoothLink(device);
  const seen1 = [];
  link1.onFragment = (b) => seen1.push(Array.from(b));
  await link1.connect();
  const link2 = new WebBluetoothLink(device);
  const seen2 = [];
  link2.onFragment = (b) => seen2.push(Array.from(b));
  await link2.connect();
  link1.disconnect();
  assert.equal(device.state.connected, true,
    "closing the stale link must not disconnect the shared active GATT link");
  assert.equal(device.state.disconnectCalls, 0);
  const txUuid = "0000fe02-0000-1000-8000-00805f9b34fb";
  const firstTx = device.state.chars.find((c) => c.uuid === txUuid);
  firstTx.emit([7, 8, 9]);
  assert.deepEqual(seen2, [[7, 8, 9]], "notifications still route to the new link");
  assert.deepEqual(seen1, []);
  link2.disconnect();
  assert.equal(device.state.connected, false);
  assert.equal(device.state.disconnectCalls, 1);
  firstTx.emit([1, 2]);
  assert.deepEqual(seen2, [[7, 8, 9]], "closed active link receives nothing");
});

test("failed Bluetooth replacement attempt preserves the active GATT link", async () => {
  const device = fakeBluetoothDevice("bt-failed-replacement");
  const link1 = new WebBluetoothLink(device);
  const seen1 = [];
  link1.onFragment = (b) => seen1.push(Array.from(b));
  await link1.connect();
  const tx = device.state.chars.find(
    (c) => c.uuid === "0000fe02-0000-1000-8000-00805f9b34fb");
  const bad = new WebBluetoothLink(device);
  bad.disconnect();
  assert.equal(device.state.connected, true);
  assert.equal(device.state.disconnectCalls, 0);
  tx.emit([3, 4]);
  assert.deepEqual(seen1, [[3, 4]]);
  link1.disconnect();
  assert.equal(device.state.connected, false);
  assert.equal(device.state.disconnectCalls, 1);
});


test("WebSerialLink rejects connect cancelled during a pending port.open", async () => {
  let resolveOpen;
  let openCalls = 0;
  let closeCalls = 0;
  const port = {
    open() { openCalls++; return new Promise((r) => { resolveOpen = r; }); },
    async close() { closeCalls++; },
  };
  const link = new WebSerialLink(port);
  const connecting = link.connect();
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(openCalls, 1);
  link.disconnect();
  let settled = false;
  connecting.then(() => { settled = true; }, () => { settled = true; });
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(settled, false, "connect must stay pending until open settles");
  resolveOpen();
  await assert.rejects(connecting, /cancelled/i);
  assert.equal(closeCalls, 1, "cancelled open must release the port");
});

test("WebSerialLink quick reconnect waits for cancelled open to close", async () => {
  let resolveOpen1, resolveOpen2, resolveClose1;
  let openCalls = 0;
  let closeCalls = 0;
  const port = {
    open() {
      openCalls++;
      if (openCalls === 1)
        return new Promise((r) => { resolveOpen1 = r; });
      return new Promise((r) => { resolveOpen2 = r; });
    },
    close() {
      closeCalls++;
      if (closeCalls === 1)
        return new Promise((r) => { resolveClose1 = r; });
      return Promise.resolve();
    },
  };
  const link1 = new WebSerialLink(port);
  const p1 = link1.connect().catch((e) => e);
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(openCalls, 1);
  link1.disconnect();
  resolveOpen1();
  await new Promise((r) => setTimeout(r, 5));
  assert.equal(closeCalls, 1, "port close started for cancelled link");
  const link2 = new WebSerialLink(port);
  const p2 = link2.connect().catch((e) => e);
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(openCalls, 1, "second open must wait for first close");
  resolveClose1();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(openCalls, 2, "second open starts only after shutdown barrier");
  const err1 = await p1;
  assert.ok(err1 instanceof Error && /cancelled/i.test(err1.message));
  // Cancel link2 while its open is still pending; let it settle cleanly.
  link2.disconnect();
  resolveOpen2();
  const err2 = await p2;
  assert.ok(err2 instanceof Error && /cancelled/i.test(err2.message));
});

test("cancelled WebSerial reconnect keeps the previous shutdown barrier", async () => {
  let resolveOpen1, resolveOpen3, resolveClose1;
  let openCalls = 0;
  let closeCalls = 0;
  const readable = new ReadableStream({ start() {} });
  const writable = new WritableStream({ write() {} });
  const port = {
    readable,
    get writable() { return writable; },
    open() {
      openCalls++;
      if (openCalls === 1)
        return new Promise((r) => { resolveOpen1 = r; });
      return new Promise((r) => { resolveOpen3 = r; });
    },
    close() {
      closeCalls++;
      if (closeCalls === 1)
        return new Promise((r) => { resolveClose1 = r; });
      return Promise.resolve();
    },
  };
  const link1 = new WebSerialLink(port);
  const p1 = link1.connect();
  await new Promise((r) => setTimeout(r, 0));
  resolveOpen1();
  await p1;
  link1.disconnect();
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(closeCalls, 1, "first close pending");

  // Reconnect link2 starts waiting for link1's in-flight close, then is
  // cancelled before it can open.
  const link2 = new WebSerialLink(port);
  const p2 = link2.connect().catch((e) => e);
  await new Promise((r) => setTimeout(r, 0));
  link2.disconnect();
  await new Promise((r) => setTimeout(r, 0));

  // A third connect must still wait for link1's real close, not a resolved
  // barrier installed by the cancelled link2.
  const link3 = new WebSerialLink(port);
  const p3 = link3.connect().catch((e) => e);
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(openCalls, 1, "link3 must wait for the actual previous close");
  resolveClose1();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(openCalls, 2, "only link3 opens after link1 finishes closing");
  resolveOpen3();
  await p3;
  const err2 = await p2;
  assert.ok(err2 instanceof Error && /cancelled/i.test(err2.message));
  link3.disconnect();
});

