import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { inflateSync } from "node:zlib";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import {
  buildTotpProvisionEnvelope, buildTotpProvisionPlaintext, computeHotp,
  computeTotp, decodeBase32, decryptTotpProvisionEnvelope,
  deriveTotpTitle, encodeBase32, maskTotpSecret, parseOtpauthUri,
  parseTotpInput, totpRemainingSeconds, validateTotpEntry,
} from "../totp.js";
import { parseEnvelope } from "../protocol.js";

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const jsQR = require("../vendor/jsQR.js");

const RFC_SECRETS = {
  SHA1: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
  SHA256: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA",
  SHA512: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA",
};
const RFC_6238 = {
  SHA1: {
    59: "94287082", 1111111109: "07081804", 1111111111: "14050471",
    1234567890: "89005924", 2000000000: "69279037", 20000000000: "65353130",
  },
  SHA256: {
    59: "46119246", 1111111109: "68084774", 1111111111: "67062674",
    1234567890: "91819424", 2000000000: "90698825", 20000000000: "77737706",
  },
  SHA512: {
    59: "90693936", 1111111109: "25091201", 1111111111: "99943326",
    1234567890: "93441116", 2000000000: "38618901", 20000000000: "47863826",
  },
};

test("leading-space otpauth issuer cannot derive an invisible title", () => {
  const issuer = " ".repeat(50) + "A";
  const uri = `otpauth://totp/${encodeURIComponent(issuer)}:alice`
    + "?secret=JBSWY3DPEHPK3PXP";
  const parsed = parseOtpauthUri(uri);
  assert.equal(parsed.ok, false, parsed);
  assert.match(parsed.error, /visible chars/);
  const viaInput = parseTotpInput({ text: uri });
  assert.equal(viaInput.ok, false);
  assert.match(viaInput.error, /visible chars/);
});

test("RFC 4226 HOTP and RFC 6238 TOTP vectors", async () => {
  const hotpExpected = ["755224", "287082", "359152", "969429", "338314",
    "254676", "287922", "162583", "399871", "520489"];
  const entry = {
    title: "RFC", issuer: "", account: "", secret: RFC_SECRETS.SHA1,
    algorithm: "SHA1", digits: 6, period: 30,
  };
  for (let i = 0; i < hotpExpected.length; i++) {
    assert.equal(await computeHotp(entry, i), hotpExpected[i]);
  }
  for (const [algorithm, times] of Object.entries(RFC_6238)) {
    const e = {
      title: "RFC", issuer: "", account: "", secret: RFC_SECRETS[algorithm],
      algorithm, digits: 8, period: 30,
    };
    for (const [ts, code] of Object.entries(times)) {
      assert.equal(await computeTotp(e, Number(ts)), code, `${algorithm}@${ts}`);
    }
  }
  assert.equal(totpRemainingSeconds(59, 30), 1);
  assert.equal(totpRemainingSeconds(60, 30), 30);
  assert.equal(totpRemainingSeconds(61, 30), 29);
});

test("Base32 normalization, padding and invalid secrets", () => {
  const canonical = "JBSWY3DPEHPK3PXP";
  for (const variant of [
    canonical.toLowerCase(), "jbsw y3dp ehpk 3pxp", "JBSW-Y3DP-EHPK-3PXP",
  ]) {
    const out = decodeBase32(variant);
    assert.equal(out.ok, true, variant);
    assert.equal(out.canonical, canonical);
  }
  // 11-byte secret encodes to 18 Base32 chars (mod 8 == 2), padded with 6 '='.
  const eleven = new Uint8Array(11).fill(7);
  const padded = `${encodeBase32(eleven)}======`;
  assert.equal(padded.length % 8, 0);
  const outPadded = decodeBase32(padded);
  assert.equal(outPadded.ok, true, outPadded.error);
  assert.equal(outPadded.canonical, encodeBase32(eleven));
  assert.equal(decodeBase32(canonical).bytes.length, 10);
  assert.equal(decodeBase32("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").bytes.length, 20);
  for (const bad of [
    "", "   ", "JBSWY3DP1HPK3PXP", "JBSWY3DP0HPK3PXP", "JBSWY3DP8HPK3PXP",
    "JBSWY3DP9HPK3PXP", "JBSWY3DP=HPK3PXP", "JBSWY3DP", "JBSWY3DPE",
    "JBSWY3DPEHPK3PXP=", "JBSWY3DPEHPK3PXP======", "A", "AA=======",
    "!!!!",
  ]) {
    assert.equal(decodeBase32(bad).ok, false, bad);
  }
  assert.match(decodeBase32("JBSWY3DP").error, /10-64 bytes/);
  assert.match(decodeBase32("JBSWY3DP1HPK3PXP").error, /Base32/);
});

test("otpauth URI parsing, percent decoding, defaults and validation", () => {
  const uri = "otpauth://totp/ACME%20Co:alice%2Bops%40example.com" +
    "?secret=jbsw%20y3dp%20ehpk%203pxp&issuer=ACME%20Co" +
    "&algorithm=sha256&digits=8&period=60";
  const parsed = parseOtpauthUri(uri);
  assert.equal(parsed.ok, true, parsed.error);
  assert.equal(parsed.entry.issuer, "ACME Co");
  assert.equal(parsed.entry.account, "alice+ops@example.com");
  assert.equal(parsed.entry.title, "ACME Co: alice+ops@example.com");
  assert.equal(parsed.entry.secret, "JBSWY3DPEHPK3PXP");
  assert.equal(parsed.entry.algorithm, "SHA256");
  assert.equal(parsed.entry.digits, 8);
  assert.equal(parsed.entry.period, 60);

  const prefixOnly = parseOtpauthUri(
    "otpauth://totp/Bank%3A%20Ops:bob?secret=JBSWY3DPEHPK3PXP");
  assert.equal(prefixOnly.ok, true, prefixOnly.error);
  assert.equal(prefixOnly.entry.issuer, "Bank: Ops");
  assert.equal(prefixOnly.entry.account, "bob");

  const queryIssuer = parseOtpauthUri(
    "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&issuer=Example");
  assert.equal(queryIssuer.entry.issuer, "Example");
  assert.equal(queryIssuer.entry.account, "alice");

  const defaults = parseOtpauthUri(
    "OTPAUTH://TOTP/alice?SECRET=JBSWY3DPEHPK3PXP".replace("SECRET", "secret"));
  assert.equal(defaults.ok, true, defaults.error);
  assert.equal(defaults.entry.algorithm, "SHA1");
  assert.equal(defaults.entry.digits, 6);
  assert.equal(defaults.entry.period, 30);

  const bad = [
    ["otpauth://hotp/Example:alice?secret=JBSWY3DPEHPK3PXP&counter=1",
      /HOTP is not supported/],
    ["otpauth://steam/alice?secret=JBSWY3DPEHPK3PXP", /Unsupported otpauth type/],
    ["https://totp/alice?secret=JBSWY3DPEHPK3PXP", /Not an otpauth/],
    ["otpauth://totp/alice", /Missing secret/],
    ["otpauth://totp/alice?issuer=Example", /Missing secret/],
    ["otpauth://totp/alice?secret=", /Missing secret/],
    ["otpauth://totp/alice?secret=not-base32!", /Base32/],
    ["otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&secret=JBSWY3DPEHPK3PXP",
      /Unsupported or duplicate URI parameter/],
    ["otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&foo=bar",
      /Unsupported or duplicate URI parameter/],
    ["otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
      /Unsupported algorithm/],
    ["otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&digits=5",
      /Digits must be 6, 7 or 8/],
    ["otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&period=0",
      /Period must be 1-300/],
    ["otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&period=301",
      /Period must be 1-300/],
    ["otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Other",
      /does not match/],
    ["otpauth://totp/alice?secret=%ZZ", /percent-encoding/],
    ["otpauth://totp/:alice?secret=JBSWY3DPEHPK3PXP", /Missing account label/],
    ["otpauth://totp/?secret=JBSWY3DPEHPK3PXP", /Missing account label/],
    ["otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP#frag",
      /Unsupported or duplicate URI parameter/],
    [`otpauth://totp/${"a".repeat(64)}?secret=JBSWY3DPEHPK3PXP`,
      /Account must be 1-63/],
    [`otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&issuer=${"i".repeat(64)}`,
      /Issuer must be 1-63/],
  ];
  for (const [input, re] of bad) {
    const out = parseOtpauthUri(input);
    assert.equal(out.ok, false, input);
    assert.match(out.error, re, input);
  }
});

test("raw Base32 input defaults, optional metadata and limits", () => {
  const raw = parseTotpInput({
    text: "jbsw y3dp ehpk 3pxp", name: "My Account", issuer: "ACME",
    account: "alice@example.com", algorithm: "SHA512", digits: "7",
    period: "45",
  });
  assert.equal(raw.ok, true, raw.error);
  assert.deepEqual(
    { ...raw.entry, secretBytes: undefined },
    {
      title: "My Account",
      issuer: "ACME",
      account: "alice@example.com",
      secret: "JBSWY3DPEHPK3PXP",
      algorithm: "SHA512",
      digits: 7,
      period: 45,
      secretBytes: undefined,
    });
  const defaults = parseTotpInput({ text: "JBSWY3DPEHPK3PXP" });
  assert.equal(defaults.ok, true, defaults.error);
  assert.equal(defaults.entry.title, "TOTP entry");
  assert.equal(defaults.entry.issuer, "");
  assert.equal(defaults.entry.account, "");
  assert.equal(defaults.entry.algorithm, "SHA1");
  assert.equal(defaults.entry.digits, 6);
  assert.equal(defaults.entry.period, 30);

  const derived = parseTotpInput({
    text: "JBSWY3DPEHPK3PXP", issuer: "ACME", account: "alice",
  });
  assert.equal(derived.entry.title, "ACME: alice");
  assert.equal(deriveTotpTitle("A".repeat(63), "B".repeat(63)).length <= 47, true);

  assert.match(parseTotpInput({ text: "" }).error, /Enter an otpauth/);
  assert.match(parseTotpInput({ text: "JBSWY3DPEHPK3PXP", name: "x".repeat(48) }).error,
    /1-47/);
  assert.match(parseTotpInput({ text: "JBSWY3DPEHPK3PXP", issuer: "i".repeat(64) }).error,
    /1-63/);
  assert.match(parseTotpInput({ text: "JBSWY3DPEHPK3PXP", account: "a".repeat(64) }).error,
    /1-63/);
  assert.match(parseTotpInput({ text: "JBSWY3DPEHPK3PXP", digits: "9" }).error,
    /6, 7 or 8/);
  assert.match(parseTotpInput({ text: "JBSWY3DPEHPK3PXP", period: "0" }).error,
    /1-300/);
  assert.match(parseTotpInput({ text: "not base32!" }).error, /Base32/);
  assert.match(parseTotpInput({ text: "https://example.com/a" }).error,
    /Not an otpauth/);
  assert.equal(validateTotpEntry(parseTotpInput({ text: "JBSWY3DPEHPK3PXP" }).entry).ok, true);
  assert.equal(maskTotpSecret({ secret: "JBSWY3DPEHPK3PXP" }).includes("JBSWY3DP"), false);
  // Non-BMP emoji are valid UTF-8 and pass through JSON literally; lone
  // surrogates cannot be encoded by the device's JSON parser and are rejected.
  const emoji = parseTotpInput({
    text: "JBSWY3DPEHPK3PXP", name: "📱 Phone", issuer: "ACME 📱",
  });
  assert.equal(emoji.ok, true, emoji.error);
  assert.equal(emoji.entry.title, "📱 Phone");
  assert.equal(/\\u[dD][89a-fA-F][0-9a-fA-F]{2}/
    .test(buildTotpProvisionPlaintext(emoji.entry)), false);
  for (const bad of ["\ud800", "ACME \udfff"]) {
    assert.match(parseTotpInput({
      text: "JBSWY3DPEHPK3PXP", name: bad,
    }).error, /Title must be/);
    assert.match(parseTotpInput({
      text: "JBSWY3DPEHPK3PXP", issuer: bad, account: "alice",
    }).error, /without control chars/);
    assert.match(parseTotpInput({
      text: "JBSWY3DPEHPK3PXP", account: bad,
    }).error, /without control chars/);
  }
});

test("protocol parses TOTP ACK/error envelopes safely", () => {
  assert.deepEqual(parseEnvelope("OSM:LOCKED"), { type: "locked" });
  assert.deepEqual(parseEnvelope("OSM:TOTP_OK:3"),
    { type: "totp_ok", entryId: 3 });
  assert.deepEqual(parseEnvelope("OSM:TOTP_ERR:locked"),
    { type: "totp_err", code: "locked" });
  assert.equal(parseEnvelope("OSM:TOTP_OK:0").type, "invalid");
  assert.equal(parseEnvelope("OSM:TOTP_OK:abc").type, "invalid");
  assert.equal(parseEnvelope("OSM:TOTP_ERR:").type, "invalid");
  assert.equal(parseEnvelope("OSM:TOTP_ERR:Bad-Code!").type, "invalid");
});

test("TOTP v2 provisioning envelope encrypts and binds host/device", async () => {
  const totpKey = "ab".repeat(32);
  const hostId = "host-1234";
  const deviceId = "OSM-AABBCCDDEEFF";
  const entry = parseTotpInput({
    text: "otpauth://totp/ACME%20Co:alice%40example.com" +
      "?secret=JBSWY3DPEHPK3PXP&issuer=ACME%20Co&algorithm=SHA1&digits=6&period=30",
  }).entry;
  assert.equal(entry.title, "ACME Co: alice@example.com");
  const plain = JSON.parse(buildTotpProvisionPlaintext(entry));
  assert.deepEqual(Object.keys(plain),
    ["v", "title", "issuer", "account", "secret", "algorithm", "digits", "period"]);
  assert.equal(plain.secret, "JBSWY3DPEHPK3PXP");

  const nonce = new Uint8Array(12).fill(7);
  const envelope = await buildTotpProvisionEnvelope({
    totpKey, hostId, deviceId, entry, nonce,
  });
  assert.match(envelope, /^OSM:TOTP:2:host-1234:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+$/);
  assert.equal(envelope.includes("JBSWY3DPEHPK3PXP"), false);
  assert.ok(envelope.length <= 2047);
  const decrypted = await decryptTotpProvisionEnvelope(envelope, {
    totpKey, hostId, deviceId,
  });
  assert.equal(decrypted.v, 1);
  assert.equal(decrypted.title, "ACME Co: alice@example.com");
  assert.equal(decrypted.issuer, "ACME Co");
  assert.equal(decrypted.account, "alice@example.com");
  assert.equal(decrypted.secret, "JBSWY3DPEHPK3PXP");
  assert.equal(decrypted.algorithm, "SHA1");
  assert.equal(decrypted.digits, 6);
  assert.equal(decrypted.period, 30);

  // The independent TOTP key is the only decryption input; wrong keys,
  // different device IDs (AAD) and tampered ciphertext all fail closed.
  await assert.rejects(
    () => decryptTotpProvisionEnvelope(envelope, {
      totpKey: "cd".repeat(32), hostId, deviceId,
    }), /Could not decrypt/);
  await assert.rejects(
    () => decryptTotpProvisionEnvelope(envelope, {
      totpKey, hostId, deviceId: "OSM-111122223333",
    }), /Could not decrypt/);
  await assert.rejects(
    () => decryptTotpProvisionEnvelope(envelope, {
      totpKey, hostId: "other-host", deviceId,
    }), /host ID mismatch/);
  const parts = envelope.split(":");
  const ct = parts[4];
  const flipped = (ct[5] === "A" ? "B" : "A");
  parts[4] = ct.slice(0, 5) + flipped + ct.slice(6);
  await assert.rejects(
    () => decryptTotpProvisionEnvelope(parts.join(":"), {
      totpKey, hostId, deviceId,
    }), /Could not decrypt/);
  await assert.rejects(
    () => decryptTotpProvisionEnvelope(
      envelope.replace("OSM:TOTP:2:", "OSM:TOTP:3:"), {
        totpKey, hostId, deviceId,
      }), /Malformed TOTP provisioning envelope/);
  await assert.rejects(
    () => buildTotpProvisionEnvelope({
      totpKey: "short", hostId, deviceId, entry,
    }), /Invalid TOTP key/);
  await assert.rejects(
    () => buildTotpProvisionEnvelope({
      totpKey, hostId: "bad:id", deviceId, entry,
    }), /Invalid host ID/);
  await assert.rejects(
    () => buildTotpProvisionEnvelope({
      totpKey, hostId, deviceId: "bad:id", entry,
    }), /Invalid device ID/);
  await assert.rejects(
    () => buildTotpProvisionEnvelope({
      totpKey, hostId, deviceId, entry: { ...entry, title: "" },
    }), /Title must be/);
  await assert.rejects(
    () => buildTotpProvisionEnvelope({
      totpKey, hostId, deviceId, entry, nonce: new Uint8Array(8),
    }), /nonce must be 12 bytes/);
});

/* Minimal 8-bit non-interlaced PNG reader for the committed QR fixtures. */
function readPng(path) {
  const buf = readFileSync(path);
  assert.deepEqual(Array.from(buf.subarray(0, 8)),
    [137, 80, 78, 71, 13, 10, 26, 10]);
  let offset = 8;
  let width = 0, height = 0, bitDepth = 0, colorType = 0;
  const idat = [];
  while (offset < buf.length) {
    const len = buf.readUInt32BE(offset);
    const type = buf.toString("ascii", offset + 4, offset + 8);
    const data = buf.subarray(offset + 8, offset + 8 + len);
    if (type === "IHDR") {
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      bitDepth = data[8];
      colorType = data[9];
      assert.equal(data[12], 0, "fixture must not be interlaced");
    } else if (type === "IDAT") {
      idat.push(data);
    } else if (type === "IEND") {
      break;
    }
    offset += 12 + len;
  }
  assert.equal(bitDepth, 8);
  const channels = { 0: 1, 2: 3, 4: 2, 6: 4 }[colorType];
  assert.ok(channels, `unsupported PNG color type ${colorType}`);
  const raw = inflateSync(Buffer.concat(idat));
  const stride = width * channels;
  const pixels = new Uint8Array(height * stride);
  for (let y = 0; y < height; y++) {
    const filter = raw[y * (stride + 1)];
    const row = raw.subarray(y * (stride + 1) + 1, (y + 1) * (stride + 1));
    for (let x = 0; x < stride; x++) {
      const a = x >= channels ? pixels[y * stride + x - channels] : 0;
      const b = y > 0 ? pixels[(y - 1) * stride + x] : 0;
      const c = (x >= channels && y > 0)
        ? pixels[(y - 1) * stride + x - channels] : 0;
      let pred = 0;
      if (filter === 1) pred = a;
      else if (filter === 2) pred = b;
      else if (filter === 3) pred = Math.floor((a + b) / 2);
      else if (filter === 4) {
        const p = a + b - c;
        const pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c);
        pred = pa <= pb && pa <= pc ? a : (pb <= pc ? b : c);
      }
      pixels[y * stride + x] = (row[x] + pred) & 0xff;
    }
  }
  const rgba = new Uint8ClampedArray(width * height * 4);
  for (let i = 0; i < width * height; i++) {
    const r = pixels[i * channels];
    const g = channels >= 3 ? pixels[i * channels + 1] : r;
    const b = channels >= 3 ? pixels[i * channels + 2] : r;
    const alpha = channels === 4 ? pixels[i * channels + 3] : 255;
    rgba[i * 4] = r;
    rgba[i * 4 + 1] = g;
    rgba[i * 4 + 2] = b;
    rgba[i * 4 + 3] = alpha;
  }
  return { width, height, data: rgba };
}

test("vendored jsQR decodes generated QR PNG fixtures", () => {
  const fixtures = join(here, "fixtures");
  const sha1 = readPng(join(fixtures, "totp_qr_sha1.png"));
  const qr1 = jsQR(sha1.data, sha1.width, sha1.height);
  assert.ok(qr1);
  assert.match(qr1.data, /^otpauth:\/\/totp\//);
  const parsed1 = parseOtpauthUri(qr1.data);
  assert.equal(parsed1.ok, true, parsed1.error);
  assert.equal(parsed1.entry.issuer, "ACME Co");
  assert.equal(parsed1.entry.account, "alice+ops@example.com");
  assert.equal(parsed1.entry.secret, "JBSWY3DPEHPK3PXP");

  const sha256 = readPng(join(fixtures, "totp_qr_sha256.png"));
  const qr2 = jsQR(sha256.data, sha256.width, sha256.height);
  const parsed2 = parseOtpauthUri(qr2.data);
  assert.equal(parsed2.ok, true, parsed2.error);
  assert.equal(parsed2.entry.issuer, "Cloud Ops");
  assert.equal(parsed2.entry.account, "bob@example.com");
  assert.equal(parsed2.entry.algorithm, "SHA256");
  assert.equal(parsed2.entry.digits, 8);
  assert.equal(parsed2.entry.period, 60);
  assert.equal(parsed2.entry.secret, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");

  const hotpImg = readPng(join(fixtures, "totp_qr_invalid_hotp.png"));
  const qr3 = jsQR(hotpImg.data, hotpImg.width, hotpImg.height);
  assert.match(qr3.data, /^otpauth:\/\/hotp\//);
  const parsed3 = parseOtpauthUri(qr3.data);
  assert.equal(parsed3.ok, false);
  assert.match(parsed3.error, /HOTP is not supported/);

  const plain = readPng(join(fixtures, "totp_not_qr.png"));
  assert.equal(jsQR(plain.data, plain.width, plain.height), null);
});


test("TOTP provisioning uses deterministic AES-GCM for identical key/nonce", async () => {
  const totpKey = "ab".repeat(32);
  const hostId = "host-1234";
  const deviceId = "OSM-AABBCCDDEEFF";
  const entry = parseTotpInput({
    text: "otpauth://totp/ACME%20Co:alice%40example.com" +
      "?secret=JBSWY3DPEHPK3PXP&issuer=ACME%20Co",
  }).entry;
  const nonce = new Uint8Array(12).fill(9);
  const first = await buildTotpProvisionEnvelope({
    totpKey, hostId, deviceId, entry, nonce,
  });
  const second = await buildTotpProvisionEnvelope({
    totpKey, hostId, deviceId, entry, nonce,
  });
  assert.equal(first, second);
  assert.match(first, /^OSM:TOTP:2:host-1234:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+$/);
});
