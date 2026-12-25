import test from "node:test";
import assert from "node:assert/strict";
import {
  FW_HEADER_SIZE, firmwareDeniedMessage,
  firmwareErrorMessage, firmwareHeaderB64Url, firmwarePackagesForDevice,
  isValidCatalogFile, normalizeFirmwareCatalog, parseFirmwareHeader,
  streamFirmwareImage, verifyFirmwarePackage,
} from "../firmware.js";

async function makePackage({
  version = "0.2.1", build = "abc123", board = "es3c35p",
  secureVersion = 1, imageSize = 1024, badHash = false,
} = {}) {
  const image = new Uint8Array(imageSize);
  image[0] = 0xe9;
  image[42] = 0x5a;
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-512", image));
  if (badHash) image[10] ^= 0xff;
  const out = new Uint8Array(FW_HEADER_SIZE + image.length);
  const view = new DataView(out.buffer);
  out.set([0x4f, 0x53, 0x4d, 0x46, 0x57, 0x31, 0x00, 0x00], 0);
  view.setUint32(8, 1, true);
  view.setUint32(12, image.length, true);
  view.setUint32(16, secureVersion, true);
  view.setUint32(20, 0, true);
  const enc = new TextEncoder();
  out.set(enc.encode(board), 0x18);
  out.set(enc.encode(version), 0x38);
  out.set(enc.encode(build), 0x58);
  out.set(digest, 0x78);
  out.set(image, FW_HEADER_SIZE);
  return out;
}

test("firmware package header parse/verify and base64url helpers", async () => {
  const pkgBytes = await makePackage();
  const pkg = await verifyFirmwarePackage(pkgBytes);
  assert.equal(pkg.version, "0.2.1");
  assert.equal(pkg.build, "abc123");
  assert.equal(pkg.board, "es3c35p");
  assert.equal(pkg.imageSize, 1024);
  assert.equal(pkg.secureVersion, 1);
  assert.equal(pkg.imageBytes.length, 1024);
  // Parsed fields are views into the package buffer, avoiding a full image copy.
  assert.equal(pkg.imageBytes.buffer, pkgBytes.buffer);
  assert.equal(pkg.imageBytes.byteOffset, FW_HEADER_SIZE);
  assert.equal(pkg.headerBytes.buffer, pkgBytes.buffer);
  const header = firmwareHeaderB64Url(pkg);
  assert.equal(header.length, 342);
  assert.match(header, /^[A-Za-z0-9_-]+$/);
  assert.ok(!header.includes("="));
});

test("firmware package rejects tampering and malformed headers", async () => {
  const tampered = await makePackage({ badHash: true });
  await assert.rejects(() => verifyFirmwarePackage(tampered), /SHA-512/);
  const tooSmall = new Uint8Array(12);
  assert.throws(() => parseFirmwareHeader(tooSmall), /too small/);
  const badMagic = await makePackage();
  badMagic[0] = 0;
  assert.throws(() => parseFirmwareHeader(badMagic), /Not an OSM/);
  const truncated = (await makePackage()).subarray(0, 300);
  await assert.rejects(() => verifyFirmwarePackage(truncated), /does not match/);
  const badBoard = await makePackage();
  badBoard.fill(0, 0x18, 0x38);
  assert.throws(() => parseFirmwareHeader(badBoard), /board field/);
});

test("firmware error/denial messages cover current protocol codes", () => {
  assert.match(firmwareDeniedMessage("locked"), /Unlock/);
  assert.match(firmwareDeniedMessage("busy"), /already in progress/);
  assert.match(firmwareDeniedMessage("board"), /board/);
  assert.match(firmwareDeniedMessage("security"), /security/);
  assert.match(firmwareDeniedMessage("size"), /too large/);
  assert.match(firmwareDeniedMessage("format"), /header/);
  assert.match(firmwareDeniedMessage("unsupported"), /support/);
  assert.match(firmwareDeniedMessage("user"), /declined/);
  assert.match(firmwareDeniedMessage("cancelled"), /cancelled/);
  assert.match(firmwareErrorMessage("hash_mismatch"), /SHA-512/);
  assert.match(firmwareErrorMessage("bad_signature"), /signature/);
  assert.match(firmwareErrorMessage("bad_image"), /not valid/);
  assert.match(firmwareErrorMessage("bad_frame"), /frame/);
  assert.match(firmwareErrorMessage("ota_failed"), /install/);
  assert.match(firmwareErrorMessage("low_battery"), /battery is too low/i);
  assert.match(firmwareErrorMessage("timeout"), /timed out/);
  assert.match(firmwareErrorMessage("not_receiving"), /not ready/);
  assert.match(firmwareErrorMessage("weird"), /weird/);
});


test("firmware package rejects tiny images and zero security version", async () => {
  const tiny = await makePackage({ imageSize: 256 });
  assert.throws(() => parseFirmwareHeader(tiny), /too small/);
  const zeroSec = await makePackage({ secureVersion: 0 });
  assert.throws(() => parseFirmwareHeader(zeroSec), /security version/);
});

test("catalog helpers accept stable release paths and filter safely", () => {
  for (const good of [
    "osm_firmware-dev.osmfw",
    "releases/v0.2.0/osm_firmware-dev.osmfw",
    "a-b/c.d_e-1/x.osmfw",
  ]) assert.equal(isValidCatalogFile(good), true, good);
  for (const bad of [
    "", "../secret", "releases/../x", "/abs", "a//b", "a/./b",
    "releases/v0.2.0/", "bad space.osmfw", "a\\b", null, 12,
  ]) assert.equal(isValidCatalogFile(bad), false, String(bad));

  const packages = normalizeFirmwareCatalog({
    schema: 2,
    packages: [
      {
        profile: "dev", key: "dev", board: "es3c35p", version: "0.2.1",
        build: "b1", release: "v0.2.1", released_at: "2026-12-24T00:00:00Z",
        file: "releases/v0.2.1/osm_firmware-dev.osmfw", size: 1024,
        sha256: "a".repeat(64),
      },
      {
        profile: "prod", key: "prod", board: "es3c35p", version: "0.2.1",
        build: "b1", release: "v0.2.1", released_at: "2026-12-24T00:00:00Z",
        file: "releases/v0.2.1/osm_firmware-prod.osmfw", size: 2048,
        sha256: "b".repeat(64),
      },
      { // unsafe traversal path is dropped
        profile: "dev", board: "es3c35p", version: "0.2.2",
        file: "../evil.osmfw", sha256: "c".repeat(64),
      },
      { // missing/invalid sha256 and board are dropped
        profile: "dev", board: "es3c35p", version: "0.2.3",
        file: "x.osmfw", sha256: "not-a-hash",
      },
      { profile: "dev", version: "0.2.4", file: "y.osmfw", sha256: "d".repeat(64) },
      {
        profile: "dev", key: "dev", board: "other", version: "0.2.5",
        build: "b5", release: "v0.2.5", file: "z.osmfw", size: 99,
        sha256: "e".repeat(64),
      },
    ],
  });
  assert.equal(packages.length, 3);
  assert.equal(packages[0].release, "v0.2.1");
  assert.equal(packages[0].key, "dev");
  assert.deepEqual(
    firmwarePackagesForDevice(packages, "es3c35p", "dev").map((p) => p.version),
    ["0.2.1"]);
  assert.deepEqual(
    firmwarePackagesForDevice(packages, "es3c35p", "prod").map((p) => p.profile),
    ["prod"]);
  assert.deepEqual(
    firmwarePackagesForDevice(packages, "other", "dev").map((p) => p.version),
    ["0.2.5"]);
  assert.deepEqual(firmwarePackagesForDevice(packages, "missing", "dev"), []);
  // Schema 1 and malformed manifests are rejected; schema 2 fields are validated.
  assert.deepEqual(normalizeFirmwareCatalog({
    schema: 1,
    packages: [{
      profile: "dev", board: "es3c35p", version: "0.2.0", build: "old",
      file: "osm_firmware-dev.osmfw", size: 99, sha256: "f".repeat(64),
    }],
  }), []);
  assert.deepEqual(normalizeFirmwareCatalog({}), []);
  assert.deepEqual(normalizeFirmwareCatalog(null), []);
  assert.deepEqual(normalizeFirmwareCatalog({
    schema: 2,
    packages: [{
      profile: "dev", key: "prod", board: "es3c35p", version: "0.2.1",
      release: "v0.2.1", file: "a.osmfw", size: 10, sha256: "a".repeat(64),
    }],
  }), []);
  assert.deepEqual(normalizeFirmwareCatalog({
    schema: 2,
    packages: [{
      profile: "dev", key: "dev", board: "es3c35p", version: "0.2.1",
      release: "v0.2.1", file: "a.osmfw", size: "bad",
      sha256: "a".repeat(64),
    }],
  }), []);
});

test("firmware upload flow control obeys frame and small-window limits", async () => {
  const image = new Uint8Array(1000);
  for (let i = 0; i < image.length; i++) image[i] = i & 0xff;
  const maxFrame = 104;      // 100 bytes payload per frame
  const windowSize = 250;    // 2.5 payload frames in flight
  let sent = 0;
  let acked = 0;
  let maxOutstanding = 0;
  let ackTimer = null;
  const waiters = [];
  const offsets = [];
  const progress = [];

  const resolveWaiters = () => {
    for (const waiter of waiters.splice(0)) {
      if (acked >= waiter.expected) waiter.resolve();
      else waiters.push(waiter);
    }
  };
  const scheduleAck = () => {
    if (ackTimer) return;
    ackTimer = setTimeout(() => {
      ackTimer = null;
      // Device durably accepts everything received so far.
      acked = sent;
      resolveWaiters();
    }, 1);
  };

  await streamFirmwareImage({
    image,
    imageSize: image.length,
    maxFrame,
    windowSize,
    getAcked: () => acked,
    waitForAck: (expected) => {
      if (acked >= expected) return Promise.resolve();
      return new Promise((resolve, reject) => waiters.push({ expected, resolve, reject }));
    },
    sendFrame: async (frame) => {
      assert.ok(frame.length <= maxFrame);
      const view = new DataView(frame.buffer, frame.byteOffset, 4);
      const offset = view.getUint32(0, true);
      assert.equal(offset, sent, "frames must cover the image in order");
      const payload = frame.subarray(4);
      assert.deepEqual(Array.from(payload), Array.from(image.subarray(offset, offset + payload.length)));
      offsets.push([offset, payload.length]);
      sent += payload.length;
      assert.ok(sent - acked <= windowSize, "in-flight bytes exceeded window");
      maxOutstanding = Math.max(maxOutstanding, sent - acked);
      scheduleAck();
    },
    onProgress: (pct, done, total) => progress.push([pct, done, total]),
  });
  assert.equal(sent, image.length);
  assert.equal(maxOutstanding, windowSize);
  assert.ok(offsets.length > 5);
  assert.equal(progress[progress.length - 1][0], 100);
  assert.equal(progress[progress.length - 1][1], image.length);
  for (let i = 1; i < progress.length; i++) {
    assert.ok(progress[i][0] >= progress[i - 1][0]);
  }
});

test("firmware upload rejects invalid parameters and stops cleanly", async () => {
  const image = new Uint8Array(300);
  const base = {
    image, imageSize: image.length, maxFrame: 104, windowSize: 250,
    getAcked: () => 0, waitForAck: async () => {}, sendFrame: async () => {},
  };
  await assert.rejects(
    () => streamFirmwareImage({ ...base, imageSize: 301 }),
    /parameters are invalid/);
  await assert.rejects(
    () => streamFirmwareImage({ ...base, maxFrame: 4 }),
    /parameters are invalid/);
  await assert.rejects(
    () => streamFirmwareImage({ ...base, windowSize: 0 }),
    /parameters are invalid/);

  let sentBytes = 0;
  let frames = 0;
  await streamFirmwareImage({
    ...base,
    sendFrame: async (frame) => {
      frames++;
      sentBytes += frame.length - 4;
    },
    isStopped: () => frames >= 1,
  });
  assert.equal(frames, 1);
  assert.equal(sentBytes, 100);
});
