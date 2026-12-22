import test from "node:test";
import assert from "node:assert/strict";
import {
  Reassembler, b64urlDecode, b64urlEncode, buildAckFragment, buildHelloEnvelope,
  buildPairEnvelope, buildTimeSyncEnvelope, buildUnpairEnvelope, bytesToHex,
  formatBytes, formatUptime, fragmentMessage, normalizeOutboundPaste,
  parseEnvelope, sha512Short, utf8Encode,
} from "../protocol.js";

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
  assert.equal(buildTimeSyncEnvelope(1966632000 * 1000), "OSM:TIME:1966632000:-300");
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
});

test("outbound paste normalization", () => {
  assert.deepEqual(normalizeOutboundPaste("OSM:MSG:abc=="), { ok: true, envelope: "OSM:MSG:abc==" });
  assert.deepEqual(normalizeOutboundPaste("OSM:KEY:abc"), { ok: true, envelope: "OSM:KEY:abc" });
  assert.deepEqual(normalizeOutboundPaste("abc=="), { ok: true, envelope: "OSM:MSG:abc==" });
  assert.equal(normalizeOutboundPaste("   ").ok, false);
  assert.equal(normalizeOutboundPaste("has spaces").ok, false);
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
  assert.equal(formatUptime(90061), "1d 01:01:01");
});
