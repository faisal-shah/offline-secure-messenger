import test from "node:test";
import assert from "node:assert/strict";
import {
  FW_HEADER_SIZE, firmwareChunkB64Url, firmwareDeniedMessage,
  firmwareErrorMessage, firmwareHeaderB64Url, parseFirmwareHeader,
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
