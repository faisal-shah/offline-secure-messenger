/* TOTP (RFC 6238 / RFC 4226) parsing, validation, code generation and
 * authenticated provisioning envelope helpers for the Companion App.
 * No runtime dependencies; uses WebCrypto only. */

export const TOTP_MAX_SECRET_BYTES = 64;
export const TOTP_MIN_SECRET_BYTES = 10;
export const TOTP_MAX_TITLE_BYTES = 47;
export const TOTP_MAX_ISSUER_BYTES = 63;
export const TOTP_MAX_ACCOUNT_BYTES = 63;
export const TOTP_MAX_URI_LEN = 1024;
export const TOTP_PERIOD_MIN = 1;
export const TOTP_PERIOD_MAX = 300;
export const TOTP_DEFAULT_PERIOD = 30;
export const TOTP_DEFAULT_DIGITS = 6;
export const TOTP_ALGORITHMS = ["SHA1", "SHA256", "SHA512"];
export const MAX_TOTP_ENVELOPE = 2047;

const B32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function err(message) {
  return { ok: false, error: message };
}

function utf8Len(text) {
  return new TextEncoder().encode(text).length;
}

function hasControl(text) {
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp < 0x20 || cp === 0x7f) return true;
  }
  return false;
}

function visibleText(text) {
  if (typeof text !== "string" || !text) return false;
  for (const ch of text) {
    if (ch !== " ") return true;
  }
  return false;
}

export function isValidTotpTitle(title) {
  return typeof title === "string" && visibleText(title) &&
    !hasControl(title) && utf8Len(title) <= TOTP_MAX_TITLE_BYTES;
}

export function isValidTotpIssuer(issuer) {
  if (typeof issuer !== "string") return false;
  if (issuer === "") return true;
  return visibleText(issuer) && !hasControl(issuer) &&
    utf8Len(issuer) <= TOTP_MAX_ISSUER_BYTES;
}

export function isValidTotpAccount(account) {
  if (typeof account !== "string") return false;
  if (account === "") return false;
  return visibleText(account) && !hasControl(account) &&
    utf8Len(account) <= TOTP_MAX_ACCOUNT_BYTES;
}

export function truncateUtf8(text, maxBytes) {
  let out = "";
  let bytes = 0;
  for (const ch of text) {
    const n = utf8Len(ch);
    if (bytes + n > maxBytes) break;
    out += ch;
    bytes += n;
  }
  return out;
}

export function deriveTotpTitle(issuer, account, maxBytes = TOTP_MAX_TITLE_BYTES) {
  const iss = issuer || "";
  const acc = account || "";
  let title;
  if (iss && acc) title = `${iss}: ${acc}`;
  else if (acc) title = acc;
  else if (iss) title = iss;
  else title = "TOTP entry";
  title = truncateUtf8(title, maxBytes);
  return title || "TOTP entry";
}

export function encodeBase32(bytes) {
  let out = "";
  let acc = 0;
  let bits = 0;
  for (const b of bytes) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += B32_ALPHABET[(acc >> bits) & 0x1f];
    }
  }
  if (bits > 0) out += B32_ALPHABET[(acc << (5 - bits)) & 0x1f];
  return out;
}

export function decodeBase32(input) {
  if (typeof input !== "string") return err("Secret is not valid Base32 (use A-Z and 2-7)");
  if (input.length > 512) return err("Secret is not valid Base32 (use A-Z and 2-7)");
  let clean = "";
  for (const raw of input) {
    if (raw === " " || raw === "\t" || raw === "\r" || raw === "\n" || raw === "-") continue;
    let ch = raw;
    if (ch >= "a" && ch <= "z") ch = String.fromCharCode(ch.charCodeAt(0) - 32);
    clean += ch;
  }
  if (!clean) return err("Missing secret parameter");
  let pad = 0;
  let end = clean.length;
  while (end > 0 && clean[end - 1] === "=") {
    end--;
    pad++;
  }
  if (pad > 6) return err("Secret is not valid Base32 (use A-Z and 2-7)");
  const body = clean.slice(0, end);
  if (!body) return err("Secret is not valid Base32 (use A-Z and 2-7)");
  for (const ch of body) {
    if (B32_ALPHABET.indexOf(ch) < 0) {
      return err("Secret is not valid Base32 (use A-Z and 2-7)");
    }
  }
  const mod = body.length % 8;
  if (pad > 0) {
    if ((body.length + pad) % 8 !== 0) {
      return err("Secret is not valid Base32 (use A-Z and 2-7)");
    }
    if (mod !== 2 && mod !== 4 && mod !== 5 && mod !== 7) {
      return err("Secret is not valid Base32 (use A-Z and 2-7)");
    }
  } else if (mod === 1 || mod === 3 || mod === 6) {
    return err("Secret is not valid Base32 (use A-Z and 2-7)");
  }
  const need = Math.floor((body.length * 5) / 8);
  if (need < TOTP_MIN_SECRET_BYTES || need > TOTP_MAX_SECRET_BYTES) {
    return err("Secret must decode to 10-64 bytes");
  }
  const bytes = new Uint8Array(need);
  let acc = 0;
  let bits = 0;
  let j = 0;
  for (const ch of body) {
    const v = B32_ALPHABET.indexOf(ch);
    acc = (acc << 5) | v;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes[j++] = (acc >> bits) & 0xff;
    }
  }
  if (bits > 0 && (acc & ((1 << bits) - 1)) !== 0) {
    return err("Secret is not valid Base32 (use A-Z and 2-7)");
  }
  return {
    ok: true,
    bytes: bytes.slice(0, j),
    canonical: encodeBase32(bytes.slice(0, j)),
  };
}

function percentDecode(raw) {
  try {
    const value = decodeURIComponent(raw);
    if (value.includes("\u0000")) return err("Invalid percent-encoding in URI");
    return { ok: true, value };
  } catch {
    return err("Invalid percent-encoding in URI");
  }
}

function parseAlgorithm(value) {
  const upper = String(value).toUpperCase();
  if (TOTP_ALGORITHMS.includes(upper)) return { ok: true, value: upper };
  return err("Unsupported algorithm (use SHA1, SHA256 or SHA512)");
}

export function parseOtpauthUri(uri) {
  const text = String(uri ?? "").trim();
  if (!text) return err("Enter an otpauth:// URI or Base32 secret");
  if (utf8Len(text) > TOTP_MAX_URI_LEN) return err("Value is too long");
  if (!/^otpauth:\/\//i.test(text)) return err("Not an otpauth:// URI");
  if (text.includes("#")) return err("Unsupported or duplicate URI parameter");
  const rest = text.slice(10);
  const slash = rest.indexOf("/");
  const qmark = rest.indexOf("?");
  if (slash < 0 || (qmark >= 0 && qmark < slash)) {
    return err("Missing account label in otpauth URI");
  }
  const type = rest.slice(0, slash);
  if (!type) return err("Unsupported otpauth type (only totp)");
  if (/^hotp$/i.test(type)) return err("HOTP is not supported; only TOTP");
  if (!/^totp$/i.test(type)) return err("Unsupported otpauth type (only totp)");
  const after = rest.slice(slash + 1);
  const qpos = after.indexOf("?");
  if (qpos < 0) return err("Missing secret parameter");
  const rawLabel = after.slice(0, qpos);
  if (!rawLabel) return err("Missing account label in otpauth URI");
  const query = after.slice(qpos + 1);
  if (!query) return err("Missing secret parameter");

  let issuerParam = null;
  let algorithm = "SHA1";
  let digits = TOTP_DEFAULT_DIGITS;
  let period = TOTP_DEFAULT_PERIOD;
  let secretText = null;
  const seen = new Set();
  for (const seg of query.split("&")) {
    if (!seg) return err("Unsupported or duplicate URI parameter");
    const eq = seg.indexOf("=");
    if (eq <= 0) return err("Unsupported or duplicate URI parameter");
    const key = seg.slice(0, eq);
    if (key.length > 23) return err("Unsupported or duplicate URI parameter");
    const decoded = percentDecode(seg.slice(eq + 1));
    if (!decoded.ok) return decoded;
    if (seen.has(key) || !["secret", "issuer", "algorithm", "digits", "period"].includes(key)) {
      return err("Unsupported or duplicate URI parameter");
    }
    seen.add(key);
    const value = decoded.value;
    if (key === "secret") {
      secretText = value;
    } else if (key === "issuer") {
      if (!value || !isValidTotpIssuer(value)) {
        return err("Issuer must be 1-63 chars without control chars");
      }
      issuerParam = value;
    } else if (key === "algorithm") {
      const alg = parseAlgorithm(value);
      if (!alg.ok) return alg;
      algorithm = alg.value;
    } else if (key === "digits") {
      if (!/^[0-9]+$/.test(value)) return err("Digits must be 6, 7 or 8");
      const n = Number(value);
      if (![6, 7, 8].includes(n)) return err("Digits must be 6, 7 or 8");
      digits = n;
    } else if (key === "period") {
      if (!/^[0-9]+$/.test(value)) return err("Period must be 1-300 seconds");
      const n = Number(value);
      if (!Number.isInteger(n) || n < TOTP_PERIOD_MIN || n > TOTP_PERIOD_MAX) {
        return err("Period must be 1-300 seconds");
      }
      period = n;
    }
  }
  if (secretText == null) return err("Missing secret parameter");
  if (secretText === "") return err("Missing secret parameter");
  const secret = decodeBase32(secretText);
  if (!secret.ok) return secret;

  let prefixIssuer = null;
  let account;
  const colon = rawLabel.indexOf(":");
  if (colon >= 0) {
    if (colon === 0 || colon === rawLabel.length - 1) {
      return err("Missing account label in otpauth URI");
    }
    const prefixDec = percentDecode(rawLabel.slice(0, colon));
    if (!prefixDec.ok) return prefixDec;
    if (!prefixDec.value || !isValidTotpIssuer(prefixDec.value)) {
      return err("Issuer must be 1-63 chars without control chars");
    }
    const accountDec = percentDecode(rawLabel.slice(colon + 1));
    if (!accountDec.ok) return accountDec;
    prefixIssuer = prefixDec.value;
    account = accountDec.value;
  } else {
    const accountDec = percentDecode(rawLabel);
    if (!accountDec.ok) return accountDec;
    account = accountDec.value;
  }
  if (!isValidTotpAccount(account)) {
    return err("Account must be 1-63 chars without control chars");
  }
  if (issuerParam !== null && prefixIssuer !== null && issuerParam !== prefixIssuer) {
    return err("Issuer parameter does not match label issuer");
  }
  const issuer = issuerParam !== null ? issuerParam : (prefixIssuer || "");
  const title = deriveTotpTitle(issuer, account);
  return {
    ok: true,
    entry: {
      title,
      issuer,
      account,
      secret: secret.canonical,
      secretBytes: secret.bytes,
      algorithm,
      digits,
      period,
    },
  };
}

export function parseTotpInput({
  text = "", name = "", issuer = "", account = "",
  algorithm = "SHA1", digits = TOTP_DEFAULT_DIGITS,
  period = TOTP_DEFAULT_PERIOD,
} = {}) {
  const raw = String(text ?? "").trim();
  if (!raw) return err("Enter an otpauth:// URI or Base32 secret");
  if (/^otpauth:/i.test(raw) || raw.includes("://")) {
    return parseOtpauthUri(raw);
  }
  const secret = decodeBase32(raw);
  if (!secret.ok) return secret;

  const titleIn = String(name ?? "").trim();
  const issuerIn = String(issuer ?? "").trim();
  const accountIn = String(account ?? "").trim();
  if (issuerIn && !isValidTotpIssuer(issuerIn)) {
    return err("Issuer must be 1-63 chars without control chars");
  }
  if (accountIn && !isValidTotpAccount(accountIn)) {
    return err("Account must be 1-63 chars without control chars");
  }
  let title;
  if (titleIn) {
    if (!isValidTotpTitle(titleIn)) {
      return err("Title must be 1-47 visible chars, not only spaces");
    }
    title = titleIn;
  } else {
    title = deriveTotpTitle(issuerIn, accountIn);
  }
  const alg = parseAlgorithm(algorithm);
  if (!alg.ok) return alg;
  const digitsNum = Number(digits);
  if (!Number.isInteger(digitsNum) || ![6, 7, 8].includes(digitsNum)) {
    return err("Digits must be 6, 7 or 8");
  }
  const periodNum = Number(period);
  if (!Number.isInteger(periodNum) || periodNum < TOTP_PERIOD_MIN ||
      periodNum > TOTP_PERIOD_MAX) {
    return err("Period must be 1-300 seconds");
  }
  return {
    ok: true,
    entry: {
      title,
      issuer: issuerIn,
      account: accountIn,
      secret: secret.canonical,
      secretBytes: secret.bytes,
      algorithm: alg.value,
      digits: digitsNum,
      period: periodNum,
    },
  };
}

export function validateTotpEntry(entry) {
  if (!entry || typeof entry !== "object") return err("Invalid authenticator entry");
  if (!isValidTotpTitle(entry.title)) {
    return err("Title must be 1-47 visible chars, not only spaces");
  }
  if (!isValidTotpIssuer(entry.issuer || "")) {
    return err("Issuer must be 1-63 chars without control chars");
  }
  if (entry.account && !isValidTotpAccount(entry.account)) {
    return err("Account must be 1-63 chars without control chars");
  }
  const alg = parseAlgorithm(entry.algorithm || "SHA1");
  if (!alg.ok) return alg;
  const digitsNum = Number(entry.digits ?? TOTP_DEFAULT_DIGITS);
  if (!Number.isInteger(digitsNum) || ![6, 7, 8].includes(digitsNum)) {
    return err("Digits must be 6, 7 or 8");
  }
  const periodNum = Number(entry.period ?? TOTP_DEFAULT_PERIOD);
  if (!Number.isInteger(periodNum) || periodNum < TOTP_PERIOD_MIN ||
      periodNum > TOTP_PERIOD_MAX) {
    return err("Period must be 1-300 seconds");
  }
  const secret = decodeBase32(entry.secret);
  if (!secret.ok) return secret;
  return {
    ok: true,
    entry: {
      title: entry.title,
      issuer: entry.issuer || "",
      account: entry.account || "",
      secret: secret.canonical,
      secretBytes: secret.bytes,
      algorithm: alg.value,
      digits: digitsNum,
      period: periodNum,
    },
  };
}

export function maskTotpSecret(entry) {
  const secret = String(entry?.secret ?? "");
  return `${"\u2022".repeat(8)} (${secret.length} Base32 chars)`;
}

/* ---- RFC 6238 code generation (for tests/preview; device displays codes) ---- */

export async function computeHotp(entry, counter) {
  const valid = validateTotpEntry(entry);
  if (!valid.ok) throw new Error(valid.error);
  const e = valid.entry;
  const hash = { SHA1: "SHA-1", SHA256: "SHA-256", SHA512: "SHA-512" }[e.algorithm];
  if (!globalThis.crypto?.subtle) throw new Error("WebCrypto unavailable");
  const key = await crypto.subtle.importKey(
    "raw", e.secretBytes, { name: "HMAC", hash }, false, ["sign"]);
  const msg = new Uint8Array(8);
  new DataView(msg.buffer).setBigUint64(0, BigInt(counter));
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg));
  const offset = mac[mac.length - 1] & 0x0f;
  const bin = ((mac[offset] & 0x7f) << 24) |
    ((mac[offset + 1] & 0xff) << 16) |
    ((mac[offset + 2] & 0xff) << 8) |
    (mac[offset + 3] & 0xff);
  const code = bin % (10 ** e.digits);
  return String(code).padStart(e.digits, "0");
}

export async function computeTotp(entry, timestamp) {
  const valid = validateTotpEntry(entry);
  if (!valid.ok) throw new Error(valid.error);
  const counter = Math.floor(timestamp / valid.entry.period);
  return computeHotp(valid.entry, counter);
}

export function totpRemainingSeconds(timestamp, period = TOTP_DEFAULT_PERIOD) {
  const p = Number(period) || TOTP_DEFAULT_PERIOD;
  const rem = timestamp % p;
  return p - rem;
}

/* ---- Provisioning ciphertext/envelope ---- */

function bytesToB64url(bytes) {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function b64urlToBytes(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]*$/.test(value) ||
      value.length % 4 === 1) {
    throw new Error("Invalid base64url value");
  }
  const b64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

async function deriveProvisionKey(token) {
  if (typeof token !== "string" || !/^[0-9a-fA-F]{32}$/.test(token)) {
    throw new Error("Invalid host pairing token");
  }
  if (!globalThis.crypto?.subtle) throw new Error("WebCrypto unavailable");
  const material = new TextEncoder().encode(`OSM:TOTP-KEY-V1:${token}`);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", material));
}

async function deriveProvisionKeyV2(totpKey) {
  if (typeof totpKey !== "string" || !/^[0-9a-f]{64}$/.test(totpKey)) {
    throw new Error("Invalid TOTP key");
  }
  if (!globalThis.crypto?.subtle) throw new Error("WebCrypto unavailable");
  const material = new TextEncoder().encode(`OSM:TOTP-KEY-V2:${totpKey}`);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", material));
}

function validateIds(hostId, deviceId) {
  if (typeof hostId !== "string" || !hostId || hostId.includes(":") ||
      hasControl(hostId)) {
    throw new Error("Invalid host ID for provisioning");
  }
  if (typeof deviceId !== "string" || !deviceId || deviceId.includes(":") ||
      hasControl(deviceId)) {
    throw new Error("Invalid device ID for provisioning");
  }
}

export function buildTotpProvisionPlaintext(entry) {
  const valid = validateTotpEntry(entry);
  if (!valid.ok) throw new Error(valid.error);
  const e = valid.entry;
  return JSON.stringify({
    v: 1,
    title: e.title,
    issuer: e.issuer,
    account: e.account,
    secret: e.secret,
    algorithm: e.algorithm,
    digits: e.digits,
    period: e.period,
  });
}

export async function buildTotpProvisionEnvelope({
  token = null, totpKey = null, hostId, deviceId, entry, nonce = null,
}) {
  validateIds(hostId, deviceId);
  const version = totpKey ? 2 : 1;
  const keyBytes = version === 2
    ? await deriveProvisionKeyV2(totpKey)
    : await deriveProvisionKey(token);
  const plaintext = buildTotpProvisionPlaintext(entry);
  let iv;
  if (nonce) {
    iv = nonce instanceof Uint8Array ? nonce : new Uint8Array(nonce);
  } else {
    iv = new Uint8Array(12);
    crypto.getRandomValues(iv);
  }
  if (iv.length !== 12) throw new Error("AES-GCM nonce must be 12 bytes");
  const key = await crypto.subtle.importKey(
    "raw", keyBytes, { name: "AES-GCM" }, false, ["encrypt"]);
  const aad = new TextEncoder().encode(
    `OSM:TOTP:${version}:${hostId}:${deviceId}`);
  const cipher = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
    key, new TextEncoder().encode(plaintext)));
  const envelope = `OSM:TOTP:${version}:${hostId}:${bytesToB64url(iv)}:${bytesToB64url(cipher)}`;
  if (utf8Len(envelope) > MAX_TOTP_ENVELOPE) {
    throw new Error("Provisioning envelope is too large for the OSM device.");
  }
  return envelope;
}

export async function decryptTotpProvisionEnvelope(envelope, {
  token = null, totpKey = null, hostId, deviceId,
}) {
  validateIds(hostId, deviceId);
  const match = /^OSM:TOTP:([12]):([^:]+):([A-Za-z0-9_-]+):([A-Za-z0-9_-]+)$/.exec(String(envelope));
  if (!match) throw new Error("Malformed TOTP provisioning envelope");
  if (match[2] !== hostId) throw new Error("Envelope host ID mismatch");
  const version = Number(match[1]);
  const iv = b64urlToBytes(match[3]);
  const cipher = b64urlToBytes(match[4]);
  if (iv.length !== 12 || cipher.length < 16) {
    throw new Error("Invalid TOTP provisioning ciphertext");
  }
  const keyBytes = version === 2
    ? await deriveProvisionKeyV2(totpKey)
    : await deriveProvisionKey(token);
  const key = await crypto.subtle.importKey(
    "raw", keyBytes, { name: "AES-GCM" }, false, ["decrypt"]);
  const aad = new TextEncoder().encode(
    `OSM:TOTP:${version}:${hostId}:${deviceId}`);
  try {
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 }, key, cipher);
    return JSON.parse(new TextDecoder().decode(pt));
  } catch {
    throw new Error("Could not decrypt/authenticate TOTP provisioning envelope");
  }
}
