import test from "node:test";
import assert from "node:assert/strict";
import {
  FW_HEADER_SIZE, firmwareChunkB64Url, firmwareDeniedMessage,
  firmwareErrorMessage, firmwareHeaderB64Url, firmwarePackagesForDevice,
  isValidCatalogFile, normalizeFirmwareCatalog, parseFirmwareHeader,
  verifyFirmwarePackage,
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
  const header = firmwareHeaderB64Url(pkg);
  assert.equal(header.length, 342);
  assert.match(header, /^[A-Za-z0-9_-]+$/);
  assert.ok(!header.includes("="));
  assert.equal(firmwareChunkB64Url(new Uint8Array([1, 2, 3])), "AQID");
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

test("firmware error/denial messages cover protocol codes", () => {
  assert.match(firmwareDeniedMessage("no_sd"), /microSD/);
  assert.match(firmwareDeniedMessage("locked"), /Unlock/);
  assert.match(firmwareErrorMessage("bad_signature"), /signature/);
  assert.match(firmwareErrorMessage("bad_frame"), /frame/);
  assert.match(firmwareErrorMessage("bad_chunk"), /legacy/);
  assert.match(firmwareErrorMessage("ota_failed"), /install/);
  assert.match(firmwareErrorMessage("low_battery"), /battery is too low/i);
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
        build: "b1", release: "v0.2.1",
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
        profile: "dev", board: "other", version: "0.2.5",
        file: "z.osmfw", sha256: "e".repeat(64),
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
  // schema 1 local catalog still parses; release is empty and key defaults dev
  const legacy = normalizeFirmwareCatalog({
    schema: 1,
    packages: [{
      profile: "dev", board: "es3c35p", version: "0.2.0", build: "old",
      file: "osm_firmware-dev.osmfw", size: 99, sha256: "f".repeat(64),
    }],
  });
  assert.equal(legacy.length, 1);
  assert.equal(legacy[0].key, "dev");
  assert.equal(legacy[0].release, "");
  assert.deepEqual(normalizeFirmwareCatalog({}), []);
  assert.deepEqual(normalizeFirmwareCatalog(null), []);
});
