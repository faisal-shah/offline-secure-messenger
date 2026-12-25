/* OSM signed firmware package (.osmfw) parsing and helpers.
 * Layout matches tools/osm_dev/fw_pack.py and osm/src/fw_update.c:
 *   0x00  magic "OSMFW1\0\0" (8)
 *   0x08  header version u32 LE (1)
 *   0x0c  image size u32 LE
 *   0x10  minimum security version u32 LE
 *   0x14  flags u32 LE (0)
 *   0x18  board[32] ASCII NUL padded
 *   0x38  version[32]
 *   0x58  build[32]
 *   0x78  image SHA-512[64]
 *   0xb8  reserved[8] zero
 *   0xc0  Ed25519 signature[64] (verified on-device)
 *   0x100 ESP32-S3 application image bytes
 */
export const FW_HEADER_SIZE = 256;
export const FW_PREFIX_SIZE = 192;
export const FW_MAGIC = [0x4f, 0x53, 0x4d, 0x46, 0x57, 0x31, 0x00, 0x00];

const decoder = new TextDecoder();
const encoder = new TextEncoder();

function asciiField(view, offset, length, name) {
  const bytes = new Uint8Array(view.buffer, view.byteOffset + offset, length);
  let end = bytes.indexOf(0);
  if (end < 0) throw new Error(`Invalid ${name} field`);
  if (end === 0) throw new Error(`Empty ${name} field`);
  for (let i = 0; i < end; i++) {
    if (bytes[i] < 0x20 || bytes[i] > 0x7e) throw new Error(`Invalid ${name} field`);
  }
  for (let i = end; i < length; i++) {
    if (bytes[i] !== 0) throw new Error(`Invalid ${name} field`);
  }
  return decoder.decode(bytes.subarray(0, end));
}

export function parseFirmwareHeader(bytes) {
  const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (data.length < FW_HEADER_SIZE) throw new Error("File is too small to be an OSM firmware package.");
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  for (let i = 0; i < FW_MAGIC.length; i++) {
    if (data[i] !== FW_MAGIC[i]) throw new Error("Not an OSM firmware package (.osmfw).");
  }
  const headerVersion = view.getUint32(8, true);
  if (headerVersion !== 1) throw new Error(`Unsupported update package version (${headerVersion}).`);
  const imageSize = view.getUint32(12, true);
  const secureVersion = view.getUint32(16, true);
  const flags = view.getUint32(20, true);
  if (flags !== 0) throw new Error("Unsupported update package flags.");
  for (let i = 0; i < 8; i++) {
    if (data[0xb8 + i] !== 0) throw new Error("Invalid update package header.");
  }
  if (imageSize === 0 || data.length !== FW_HEADER_SIZE + imageSize) {
    throw new Error("Update package size does not match its header (file is truncated or corrupt).");
  }
  if (imageSize < 512) throw new Error("Update image is too small.");
  if (secureVersion < 1) throw new Error("Update package security version is invalid.");
  const board = asciiField(view, 0x18, 32, "board");
  const version = asciiField(view, 0x38, 32, "version");
  const build = asciiField(view, 0x58, 32, "build");
  const imageSha512 = data.slice(0x78, 0x78 + 64);
  const signature = data.slice(0xc0, 0xc0 + 64);
  return {
    headerBytes: data.slice(0, FW_HEADER_SIZE),
    imageBytes: data.slice(FW_HEADER_SIZE),
    headerVersion,
    imageSize,
    secureVersion,
    flags,
    board,
    version,
    build,
    imageSha512,
    signature,
  };
}

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function verifyFirmwarePackage(bytes) {
  const pkg = parseFirmwareHeader(bytes);
  if (!globalThis.crypto?.subtle) {
    throw new Error("This browser cannot verify firmware hashes (WebCrypto unavailable).");
  }
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-512", pkg.imageBytes));
  if (digest.length !== pkg.imageSha512.length) throw new Error("Firmware hash check failed.");
  let diff = 0;
  for (let i = 0; i < digest.length; i++) diff |= digest[i] ^ pkg.imageSha512[i];
  if (diff !== 0) throw new Error("Firmware image SHA-512 does not match the package header.");
  return pkg;
}

export function bytesToBase64Url(bytes) {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function firmwareHeaderB64Url(pkg) {
  return bytesToBase64Url(pkg.headerBytes);
}

export function firmwareChunkB64Url(chunk) {
  return bytesToBase64Url(chunk);
}

const CATALOG_FILE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*(?:\/[A-Za-z0-9][A-Za-z0-9._-]*)*$/;

/* Validate a catalog package path. Paths are relative to ./firmware/ and may
 * include a release directory (releases/v0.2.0/osm_firmware-dev.osmfw). */
export function isValidCatalogFile(file) {
  if (typeof file !== "string" || !CATALOG_FILE_RE.test(file)) return false;
  return !file.split("/").some((segment) => segment === "." || segment === "..");
}

/* Normalize schema 1 (single build catalog) and schema 2 (stable GitHub
 * Release catalog) manifests into package entries safe for the UI to use. */
export function normalizeFirmwareCatalog(data) {
  if (!data || typeof data !== "object" || !Array.isArray(data.packages)) {
    return [];
  }
  const out = [];
  for (const raw of data.packages) {
    if (!raw || typeof raw !== "object") continue;
    if (typeof raw.file !== "string" || !isValidCatalogFile(raw.file)) continue;
    if (typeof raw.version !== "string" || !raw.version.trim()) continue;
    if (typeof raw.board !== "string" || !raw.board.trim()) continue;
    if (typeof raw.sha256 !== "string" ||
        !/^[0-9a-fA-F]{64}$/.test(raw.sha256)) continue;
    if (raw.size != null && !Number.isFinite(Number(raw.size))) continue;
    const profile = typeof raw.profile === "string" ? raw.profile :
                    (typeof raw.key === "string" ? raw.key : "dev");
    out.push({
      ...raw,
      profile,
      key: typeof raw.key === "string" ? raw.key : profile,
      release: typeof raw.release === "string" ? raw.release :
               (typeof raw.tag === "string" ? raw.tag : ""),
      channel: typeof raw.channel === "string" ? raw.channel : "",
    });
  }
  return out;
}

export function firmwarePackagesForDevice(packages, board, key) {
  if (!Array.isArray(packages)) return [];
  const wantBoard = board || "es3c35p";
  const wantKey = key || "dev";
  return packages.filter((pkg) => pkg.board === wantBoard &&
                                 (pkg.key || pkg.profile || "dev") === wantKey);
}

export function firmwareDeniedMessage(reason) {
  switch (reason) {
    case "locked": return "Unlock the OSM device before updating firmware.";
    case "busy": return "Another firmware update is already in progress on the OSM device.";
    case "no_sd": return "No microSD card is mounted on the OSM device. Insert a card and try again.";
    case "no_space": return "The microSD card on the OSM device does not have enough free space.";
    case "board": return "This update package is for a different board model.";
    case "security": return "The OSM device refuses updates with a lower security version.";
    case "size": return "The update image is too large for the OSM device's OTA slot.";
    case "format": return "The update package header is not valid for this device.";
    case "unsupported": return "This OSM firmware does not support signed firmware updates.";
    case "user": return "The firmware update was declined on the OSM device.";
    case "cancelled": return "The firmware update request was cancelled.";
    default: return `The OSM device rejected the update (${reason || "denied"}).`;
  }
}

export function firmwareErrorMessage(code) {
  switch (code) {
    case "hash_mismatch": return "Verification failed: the update image is corrupt (SHA-512 mismatch).";
    case "bad_signature": return "Verification failed: the update signature is not valid for this device.";
    case "bad_image": return "The update image is not valid firmware for this device.";
    case "bad_frame": return "The OSM device rejected a firmware data frame (transfer protocol error).";
    case "bad_chunk": return "The OSM device rejected a data chunk (legacy transfer protocol error).";
    case "sd_write": return "The OSM device could not write the update to its microSD card.";
    case "sd": return "The OSM device could not access its microSD card.";
    case "no_sd": return "No microSD card is mounted on the OSM device.";
    case "no_space": return "Not enough free space on the OSM device's microSD card.";
    case "ota_failed": return "The OSM device could not install the update (flash write or validation failed).";
    case "timeout": return "The update timed out. Keep the device nearby and try again.";
    case "disconnected": return "The update was cancelled because the connection was lost.";
    case "aborted": return "The update was cancelled.";
    case "locked": return "The OSM device was locked during the update.";
    case "not_receiving": return "The OSM device was not ready to receive firmware data.";
    case "low_battery": return "The OSM device battery is too low. Connect power before updating.";
    default: return `Firmware update failed on the OSM device (${code || "error"}).`;
  }
}

export function isFirmwareEnvelope(payload) {
  return typeof payload === "string" && payload.startsWith("OSM:FW_");
}
