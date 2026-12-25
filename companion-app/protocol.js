/* OSM wire protocol helpers: envelopes, base64url metadata, fragmentation. */

export const SERVICE_UUID = "0000fe00-0000-1000-8000-00805f9b34fb";
export const TX_CHAR_UUID = "0000fe02-0000-1000-8000-00805f9b34fb";
export const RX_CHAR_UUID = "0000fe03-0000-1000-8000-00805f9b34fb";
export const INFO_CHAR_UUID = "0000fe05-0000-1000-8000-00805f9b34fb";
export const STATUS_CHAR_UUID = "0000fe04-0000-1000-8000-00805f9b34fb";

export const FRAG_FLAG_START = 0x01;
export const FRAG_FLAG_END = 0x02;
export const FRAG_FLAG_ACK = 0x04;
export const MTU = 200;
export const MAX_MSG_SIZE = 4096;
/* Device-side envelope buffer is MAX_CIPHER_LEN=2048 including NUL. */
export const MAX_ENVELOPE_SIZE = 2047;
export const ACK_ID_LEN = 8;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function utf8Encode(text) {
  return encoder.encode(text);
}

export function utf8Decode(bytes) {
  return decoder.decode(bytes);
}

export function b64urlEncode(text) {
  const bytes = typeof text === "string" ? utf8Encode(text) : text;
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function b64urlDecode(value) {
  if (typeof value !== "string") throw new TypeError("base64url value must be a string");
  if (!/^[A-Za-z0-9_-]*$/.test(value) || value.length % 4 === 1) {
    throw new Error("invalid base64url");
  }
  const b64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return utf8Decode(bytes);
}

export function b64urlToBytes(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]*$/.test(value) ||
      value.length % 4 === 1) {
    throw new Error("invalid base64url");
  }
  const b64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 ||
      !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("invalid hex");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++)
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function isValidHostName(name) {
  if (typeof name !== "string") return false;
  const bytes = utf8Encode(name).length;
  if (bytes < 1 || bytes > 63) return false;
  for (const ch of name) {
    const cp = ch.codePointAt(0);
    if (cp < 0x20 || cp === 0x7f || ch === '"' || ch === "\\") return false;
  }
  return true;
}

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function concatBytes(parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

/* First 8 bytes of SHA-512, used as the transport ACK message ID. */
export async function sha512Short(bytes) {
  const digest = await crypto.subtle.digest("SHA-512", bytes);
  return new Uint8Array(digest, 0, ACK_ID_LEN);
}

/* ---- Envelopes ---- */

export function buildPairEnvelope(hostId, hostName) {
  return `OSM:PAIR:${hostId}:${b64urlEncode(hostName)}`;
}

export function buildHelloEnvelope(hostId, token, hostName) {
  return `OSM:HELLO:${hostId}:${token}:${b64urlEncode(hostName)}`;
}

export function buildUnpairEnvelope(hostId, token = null) {
  if (token) return `OSM:UNPAIR:${hostId}:${token}`;
  return `OSM:UNPAIR:${hostId}`;
}

/* Protocol v2: encrypted pairing, challenge-HMAC reconnect auth. */
export function buildPair2Envelope(hostId, hostName, hostPubBytes) {
  if (!(hostPubBytes instanceof Uint8Array) || hostPubBytes.length !== 65 ||
      hostPubBytes[0] !== 0x04) {
    throw new Error("Invalid pairing public key");
  }
  return `OSM:PAIR2:${hostId}:${b64urlEncode(hostName)}:${b64urlEncode(hostPubBytes)}`;
}

export function buildAuthRequestEnvelope(hostId, hostName) {
  return `OSM:AUTH_REQ:${hostId}:${b64urlEncode(hostName)}`;
}

export function buildAuthResponseEnvelope(hostId, nonce, macB64url) {
  return `OSM:AUTH_RESPONSE:${hostId}:${nonce}:${macB64url}`;
}

/* Browser-side P-256 ECDH and HMAC helpers (WebCrypto). */
export async function createPairingKeypair() {
  if (!globalThis.crypto?.subtle) throw new Error("WebCrypto unavailable");
  const keyPair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const pubBytes = new Uint8Array(
    await crypto.subtle.exportKey("raw", keyPair.publicKey));
  if (pubBytes.length !== 65 || pubBytes[0] !== 0x04) {
    throw new Error("Unexpected P-256 public key encoding");
  }
  return { privateKey: keyPair.privateKey, publicKey: keyPair.publicKey, pubBytes };
}

export async function derivePairingKey(privateKey, hostPubBytes, devicePubBytes) {
  if (!privateKey || !(hostPubBytes instanceof Uint8Array) ||
      hostPubBytes.length !== 65 || !(devicePubBytes instanceof Uint8Array) ||
      devicePubBytes.length !== 65) {
    throw new Error("Invalid pairing key material");
  }
  const deviceKey = await crypto.subtle.importKey(
    "raw", devicePubBytes, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits(
    { name: "ECDH", public: deviceKey }, privateKey, 256));
  if (shared.length !== 32) throw new Error("Invalid ECDH shared secret");
  const transcript = concatBytes([
    utf8Encode("OSM:PAIR-KEY-V2:"), shared, hostPubBytes, devicePubBytes,
  ]);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", transcript));
}

export async function decryptPairingPayload({
  privateKey, hostPubBytes, devicePubBytes, hostId, deviceId,
  nonceBytes, cipherBytes,
}) {
  if (!(nonceBytes instanceof Uint8Array) || nonceBytes.length !== 12 ||
      !(cipherBytes instanceof Uint8Array) || cipherBytes.length < 16) {
    throw new Error("Invalid pairing payload");
  }
  const keyBytes = await derivePairingKey(privateKey, hostPubBytes, devicePubBytes);
  const key = await crypto.subtle.importKey(
    "raw", keyBytes, { name: "AES-GCM" }, false, ["decrypt"]);
  const aad = utf8Encode(`OSM:PAIR2:1:${hostId}:${deviceId}`);
  const pt = new Uint8Array(await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: nonceBytes, additionalData: aad, tagLength: 128 },
    key, cipherBytes));
  return utf8Decode(pt);
}

export async function computeAuthMac(token, hostId, deviceId, nonce) {
  if (typeof token !== "string" || !/^[0-9a-f]{32}$/.test(token)) {
    throw new Error("Invalid host token");
  }
  const key = await crypto.subtle.importKey(
    "raw", hexToBytes(token), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const msg = utf8Encode(`OSM:AUTH-V1:${hostId}:${deviceId}:${nonce}`);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg));
  return b64urlEncode(mac);
}

export async function decryptTotpGrant(token, hostId, deviceId, grantBytes) {
  if (typeof token !== "string" || !/^[0-9a-f]{32}$/.test(token)) {
    throw new Error("Invalid host token");
  }
  if (!(grantBytes instanceof Uint8Array) || grantBytes.length !== 92) {
    throw new Error("Invalid TOTP grant");
  }
  const material = utf8Encode(`OSM:TOTP-GRANT-V1:${token}:${hostId}:${deviceId}`);
  const keyBytes = new Uint8Array(await crypto.subtle.digest("SHA-256", material));
  const key = await crypto.subtle.importKey(
    "raw", keyBytes, { name: "AES-GCM" }, false, ["decrypt"]);
  const nonce = grantBytes.slice(0, 12);
  const cipher = grantBytes.slice(12);
  const aad = utf8Encode(`OSM:TOTP-GRANT-V1:${hostId}:${deviceId}`);
  const pt = new Uint8Array(await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
    key, cipher));
  const totpKey = utf8Decode(pt);
  if (!/^[0-9a-f]{64}$/.test(totpKey)) throw new Error("Invalid TOTP key");
  return totpKey;
}

export function buildTimeSyncEnvelope(nowMs = Date.now()) {
  const epoch = Math.floor(nowMs / 1000);
  const tzMinutes = -new Date(nowMs).getTimezoneOffset();
  return `OSM:TIME:${epoch}:${tzMinutes}`;
}

export const DIAG_REQUEST = "OSM:DIAG_REQ";

/*
 * Parse a payload received from the OSM device.
 * Returns a typed object; unknown envelopes are { type: "unknown" }.
 */
export function parseEnvelope(payload) {
  if (payload == null) return { type: "invalid", raw: payload };
  if (typeof payload !== "string") {
    try {
      payload = utf8Decode(payload);
    } catch {
      return { type: "invalid", raw: payload };
    }
  }

  if (payload.startsWith("OSM:PAIR_OK2:")) {
    const parts = payload.slice("OSM:PAIR_OK2:".length).split(":");
    if (parts.length !== 8) return { type: "invalid", raw: payload };
    const [deviceId, nameB64, version, buildId, hostId, devPubB64,
      nonceB64, cipherB64] = parts;
    if (!/^OSM-[0-9A-Fa-f]{12}$/.test(deviceId) || !hostId ||
        hostId.length > 39) {
      return { type: "invalid", raw: payload };
    }
    let deviceName, devicePub, nonce, cipher;
    try {
      deviceName = b64urlDecode(nameB64);
      devicePub = b64urlToBytes(devPubB64);
      nonce = b64urlToBytes(nonceB64);
      cipher = b64urlToBytes(cipherB64);
    } catch {
      return { type: "invalid", raw: payload };
    }
    if (devicePub.length !== 65 || devicePub[0] !== 0x04 ||
        nonce.length !== 12 || cipher.length < 16 || cipher.length > 256) {
      return { type: "invalid", raw: payload };
    }
    return {
      type: "pair_ok2", deviceId, deviceName, version, buildId, hostId,
      devicePub, nonce, cipher,
    };
  }
  if (payload.startsWith("OSM:HELLO_OK2:")) {
    const parts = payload.slice("OSM:HELLO_OK2:".length).split(":");
    if (parts.length !== 6) return { type: "invalid", raw: payload };
    const [deviceId, nameB64, version, buildId, hostId, grantB64] = parts;
    if (!/^OSM-[0-9A-Fa-f]{12}$/.test(deviceId) || !hostId ||
        hostId.length > 39) {
      return { type: "invalid", raw: payload };
    }
    let deviceName, grant;
    try {
      deviceName = b64urlDecode(nameB64);
      grant = b64urlToBytes(grantB64);
    } catch {
      return { type: "invalid", raw: payload };
    }
    if (grant.length !== 92) return { type: "invalid", raw: payload };
    return {
      type: "hello_ok2", deviceId, deviceName, version, buildId, hostId, grant,
    };
  }
  if (payload.startsWith("OSM:HELLO_ERR:")) {
    const code = payload.slice("OSM:HELLO_ERR:".length);
    if (!/^[a-z_]+$/.test(code)) return { type: "invalid", raw: payload };
    return { type: "hello_err", code };
  }
  if (payload.startsWith("OSM:AUTH_CHALLENGE:")) {
    const parts = payload.slice("OSM:AUTH_CHALLENGE:".length).split(":");
    if (parts.length !== 3) return { type: "invalid", raw: payload };
    const [deviceId, hostId, nonce] = parts;
    if (!/^OSM-[0-9A-Fa-f]{12}$/.test(deviceId) || !hostId ||
        hostId.length > 39) {
      return { type: "invalid", raw: payload };
    }
    let nonceBytes;
    try { nonceBytes = b64urlToBytes(nonce); } catch {
      return { type: "invalid", raw: payload };
    }
    if (nonceBytes.length !== 16) return { type: "invalid", raw: payload };
    return { type: "auth_challenge", deviceId, hostId, nonce, nonceBytes };
  }
  if (payload.startsWith("OSM:PAIR_OK:")) {
    const parts = payload.slice("OSM:PAIR_OK:".length).split(":");
    if (parts.length < 4) return { type: "invalid", raw: payload };
    let deviceName;
    try {
      deviceName = b64urlDecode(parts[1]);
    } catch {
      return { type: "invalid", raw: payload };
    }
    return {
      type: "pair_ok",
      deviceId: parts[0],
      deviceName,
      token: parts[2],
      hostId: parts[3],
      version: parts[4] || "",
      buildId: parts[5] || "",
    };
  }
  if (payload.startsWith("OSM:HELLO_OK:")) {
    const parts = payload.slice("OSM:HELLO_OK:".length).split(":");
    if (parts.length < 2) return { type: "invalid", raw: payload };
    let deviceName;
    try {
      deviceName = b64urlDecode(parts[1]);
    } catch {
      return { type: "invalid", raw: payload };
    }
    return {
      type: "hello_ok",
      deviceId: parts[0],
      deviceName,
      version: parts[2] || "",
      buildId: parts[3] || "",
    };
  }
  if (payload.startsWith("OSM:UNPAIRED:")) {
    const parts = payload.slice("OSM:UNPAIRED:".length).split(":");
    return { type: "unpaired", hostId: parts[0] || "", reason: parts[1] || "unknown" };
  }
  if (payload.startsWith("OSM:PAIR_DENIED:")) {
    return { type: "pair_denied", reason: payload.slice("OSM:PAIR_DENIED:".length) };
  }
  if (payload === "OSM:PAIR_FULL" || payload.startsWith("OSM:PAIR_FULL:")) {
    return { type: "pair_full" };
  }
  if (payload.startsWith("OSM:DEV_NAME:")) {
    try {
      return { type: "device_name", name: b64urlDecode(payload.slice("OSM:DEV_NAME:".length)) };
    } catch {
      return { type: "invalid", raw: payload };
    }
  }
  if (payload.startsWith("OSM:DIAG:")) {
    try {
      return { type: "diag", data: JSON.parse(payload.slice("OSM:DIAG:".length)) };
    } catch {
      return { type: "invalid", raw: payload };
    }
  }
  if (payload.startsWith("OSM:MSG:")) {
    return parseDataEnvelope(payload, "OSM:MSG:", "msg");
  }
  if (payload.startsWith("OSM:KEY:")) {
    return parseDataEnvelope(payload, "OSM:KEY:", "key");
  }
  if (payload.startsWith("OSM:FW_DENIED:")) {
    return { type: "fw_denied", reason: payload.slice("OSM:FW_DENIED:".length) };
  }
  if (payload.startsWith("OSM:FW_ERROR:")) {
    return { type: "fw_error", code: payload.slice("OSM:FW_ERROR:".length) };
  }
  if (payload.startsWith("OSM:FW_READY:")) {
    const parts = payload.slice("OSM:FW_READY:".length).split(":");
    /* Protocol 2 uses a dedicated binary stream:
     * OSM:FW_READY:2:<max_frame>:<window>:<image_size>.
     * The two-field form is kept for old firmware so a new companion can
     * still install the first protocol-2 release over the legacy chunk path. */
    if (parts.length === 4) {
      if (parts[0] !== "2") return { type: "invalid", raw: payload };
      const maxFrame = Number(parts[1]);
      const windowSize = Number(parts[2]);
      const imageSize = Number(parts[3]);
      if (!Number.isInteger(maxFrame) || maxFrame <= 4 || maxFrame > 4096 ||
          !Number.isInteger(windowSize) || windowSize <= 0 || windowSize > 1048576 ||
          !Number.isInteger(imageSize) || imageSize <= 0) {
        return { type: "invalid", raw: payload };
      }
      return {
        type: "fw_ready", protocol: 2, maxFrame, windowSize, imageSize,
      };
    }
    if (parts.length !== 2) return { type: "invalid", raw: payload };
    const chunkMax = Number(parts[0]);
    const imageSize = Number(parts[1]);
    if (!Number.isInteger(chunkMax) || chunkMax <= 0 || chunkMax > 4096 ||
        !Number.isInteger(imageSize) || imageSize <= 0) {
      return { type: "invalid", raw: payload };
    }
    return { type: "fw_ready", chunkMax, imageSize };
  }
  if (payload.startsWith("OSM:FW_ACK:")) {
    const received = Number(payload.slice("OSM:FW_ACK:".length));
    if (!Number.isInteger(received) || received < 0) {
      return { type: "invalid", raw: payload };
    }
    return { type: "fw_ack", received };
  }
  if (payload.startsWith("OSM:FW_STATUS:")) {
    const parts = payload.slice("OSM:FW_STATUS:".length).split(":");
    const stage = parts[0] || "";
    let value = null;
    if (parts.length > 1 && parts[1] !== "") {
      const n = Number(parts[1]);
      value = Number.isFinite(n) ? n : parts[1];
    }
    return { type: "fw_status", stage, value };
  }
  if (payload.startsWith("OSM:FW_INSTALLED:")) {
    const parts = payload.slice("OSM:FW_INSTALLED:".length).split(":");
    return {
      type: "fw_installed",
      version: parts[0] || "",
      build: parts.slice(1).join(":") || "",
    };
  }
  if (payload.startsWith("OSM:TOTP_OK:")) {
    const raw = payload.slice("OSM:TOTP_OK:".length);
    if (!/^[0-9]+$/.test(raw)) return { type: "invalid", raw: payload };
    const entryId = Number(raw);
    if (!Number.isSafeInteger(entryId) || entryId <= 0) {
      return { type: "invalid", raw: payload };
    }
    return { type: "totp_ok", entryId };
  }
  if (payload.startsWith("OSM:TOTP_ERR:")) {
    const code = payload.slice("OSM:TOTP_ERR:".length);
    if (!/^[a-z_]+$/.test(code)) return { type: "invalid", raw: payload };
    return { type: "totp_err", code };
  }
  return { type: "unknown", raw: payload };
}

function parseDataEnvelope(payload, prefix, kind) {
  const rest = payload.slice(prefix.length);
  const sep = rest.indexOf(":");
  let recipient = "";
  let body = rest;
  if (sep >= 0) {
    const encodedRecipient = rest.slice(0, sep);
    body = rest.slice(sep + 1);
    try {
      recipient = b64urlDecode(encodedRecipient);
    } catch {
      recipient = "";
    }
  }
  return {
    type: "data",
    kind,
    recipient,
    body,
    /* Canonical copy text shared between peers (recipient metadata stripped). */
    copyText: `${prefix}${body}`,
    raw: payload,
  };
}

/*
 * Normalize text pasted by the user before sending it to the OSM.
 * Accepts OSM:MSG:/OSM:KEY: envelopes as-is; wraps bare ciphertext.
 */
export function normalizeOutboundPaste(text) {
  if (typeof text !== "string") text = text == null ? "" : String(text);
  /* Reject obviously oversized clipboard contents before trim/UTF-8 encoding
   * so a multi-megabyte paste cannot freeze the page. */
  if (text.length > MAX_ENVELOPE_SIZE * 2 + 1024) {
    return { ok: false, error: "Envelope is too long." };
  }
  const trimmed = text.trim();
  if (!trimmed) return { ok: false, error: "Paste a ciphertext or key envelope first." };
  if (/[\s\u0000-\u001f\u007f]/.test(trimmed)) {
    return { ok: false, error: "Envelope must not contain whitespace or control characters." };
  }
  if (/[^\x21-\x7e]/.test(trimmed) || trimmed.includes('"') || trimmed.includes("\\")) {
    return { ok: false, error: "Envelope contains unsupported characters." };
  }
  if (trimmed.startsWith("OSM:MSG:") || trimmed.startsWith("OSM:KEY:")) {
    if (trimmed === "OSM:MSG:" || trimmed === "OSM:KEY:") {
      return { ok: false, error: "Envelope has no payload." };
    }
    if (utf8Encode(trimmed).length > MAX_ENVELOPE_SIZE) {
      return { ok: false, error: "Envelope is too long for the OSM device." };
    }
    return { ok: true, envelope: trimmed };
  }
  if (/^OSM:[A-Z_]+:/.test(trimmed)) {
    return { ok: false, error: "Only OSM:MSG: or OSM:KEY: envelopes can be sent to the device." };
  }
  const envelope = `OSM:MSG:${trimmed}`;
  if (utf8Encode(envelope).length > MAX_ENVELOPE_SIZE) {
    return { ok: false, error: "Envelope is too long for the OSM device." };
  }
  return { ok: true, envelope };
}

/* Binary firmware-stream frame: [u32 LE image offset][raw image bytes]. */
export function buildFirmwareFrame(offset, chunk) {
  if (!Number.isInteger(offset) || offset < 0 ||
      !(chunk instanceof Uint8Array) || chunk.length === 0) {
    throw new Error("Invalid firmware stream frame");
  }
  const frame = new Uint8Array(4 + chunk.length);
  new DataView(frame.buffer).setUint32(0, offset, true);
  frame.set(chunk, 4);
  return frame;
}

/* ---- Fragmentation / reassembly ---- */

export function fragmentMessage(data) {
  if (data.length > MAX_MSG_SIZE) throw new Error("Message exceeds maximum size");
  const maxPayload = MTU - 3; /* flags(1) + seq(2) */
  const fragments = [];
  let offset = 0;
  let seq = 0;
  while (offset < data.length) {
    const isStart = offset === 0;
    const overhead = isStart ? 2 : 0;
    const chunk = Math.min(data.length - offset, maxPayload - overhead);
    const isEnd = offset + chunk >= data.length;
    const frag = new Uint8Array(3 + overhead + chunk);
    frag[0] = (isStart ? FRAG_FLAG_START : 0) | (isEnd ? FRAG_FLAG_END : 0);
    frag[1] = seq & 0xff;
    frag[2] = (seq >> 8) & 0xff;
    let p = 3;
    if (isStart) {
      frag[p++] = data.length & 0xff;
      frag[p++] = (data.length >> 8) & 0xff;
    }
    frag.set(data.subarray(offset, offset + chunk), p);
    fragments.push(frag);
    offset += chunk;
    seq++;
  }
  return fragments;
}

export function buildAckFragment(msgId) {
  const frag = new Uint8Array(3 + ACK_ID_LEN);
  frag[0] = FRAG_FLAG_ACK;
  return frag.map((v, i) => (i === 0 ? v : i >= 3 ? msgId[i - 3] : 0));
}

export class Reassembler {
  constructor() {
    this.buf = new Uint8Array(0);
    this.expectedSeq = 0;
    this.expectedLen = 0;
    this.active = false;
  }

  /* Feed one fragment; returns {kind:"ack",id} | {kind:"message",data}|null */
  push(fragment) {
    if (fragment.length < 3) return null;
    const flags = fragment[0];
    const seq = fragment[1] | (fragment[2] << 8);
    let payload = fragment.subarray(3);

    if (flags & FRAG_FLAG_ACK) {
      if (payload.length < ACK_ID_LEN) return null;
      return { kind: "ack", id: payload.slice(0, ACK_ID_LEN) };
    }

    if (flags & FRAG_FLAG_START) {
      this.buf = new Uint8Array(0);
      this.expectedSeq = 0;
      this.expectedLen = 0;
      this.active = false;
      if (payload.length < 2) return null;
      const total = payload[0] | (payload[1] << 8);
      if (total > MAX_MSG_SIZE) return null;
      this.expectedLen = total;
      this.active = true;
      payload = payload.subarray(2);
    }

    if (!this.active || seq !== this.expectedSeq) {
      this.active = false;
      return null;
    }

    if (this.buf.length + payload.length > this.expectedLen ||
        this.buf.length + payload.length > MAX_MSG_SIZE) {
      this.active = false;
      this.buf = new Uint8Array(0);
      return null;
    }

    const merged = new Uint8Array(this.buf.length + payload.length);
    merged.set(this.buf, 0);
    merged.set(payload, this.buf.length);
    this.buf = merged;
    this.expectedSeq++;

    if (flags & FRAG_FLAG_END) {
      if (this.buf.length !== this.expectedLen) {
        this.buf = new Uint8Array(0);
        this.active = false;
        return null;
      }
      const data = this.buf;
      this.buf = new Uint8Array(0);
      this.active = false;
      return { kind: "message", data };
    }
    return null;
  }
}

/* ---- Small formatting helpers shared by UI/tests ---- */

export function formatBytes(n) {
  if (n == null || Number.isNaN(n)) return "—";
  if (n >= 1024 * 1024 * 1024) return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${n} B`;
}

/* Whole-kilobyte progress for slow firmware transfers: one decimal KB or MB
 * hides 10 KB+ steps on BLE 4.0 links, so show integer KB throughout. */
export function formatKilobytes(n) {
  if (n == null || Number.isNaN(Number(n))) return "—";
  return `${Math.round(Math.max(0, Number(n)) / 1024)} KB`;
}

export function formatUptime(seconds) {
  if (seconds == null) return "—";
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = Math.floor(seconds % 60);
  return `${d}d ${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}
