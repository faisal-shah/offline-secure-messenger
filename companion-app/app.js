/* OSM Companion — static web app (Web Bluetooth + local simulator bridge). */
import {
  DIAG_REQUEST, b64urlEncode, buildAuthRequestEnvelope,
  buildAuthResponseEnvelope,
  buildPair2Envelope, buildTimeSyncEnvelope, buildUnpairEnvelope,
  bytesToHex, computeAuthMac,
  createPairingKeypair, decryptPairingPayload, decryptTotpGrant,
  formatBytes, formatKilobytes, formatUptime, isValidHostName,
  normalizeOutboundPaste, parseEnvelope, sha512Short, utf8Encode,
} from "./protocol.js";
import {
  LocalBridgeLink, OsmConnection, WebBluetoothLink, WebSerialLink,
  describeSerialPort, getPermittedBluetoothDevices,
  getPermittedSerialPorts, isWebBluetoothSupported, isWebSerialSupported,
  requestBluetoothDevice, requestSerialPort,
} from "./transports.js";
import {
  firmwareDeniedMessage, firmwareErrorMessage,
  firmwareHeaderB64Url, firmwarePackagesForDevice, isValidCatalogFile,
  normalizeFirmwareCatalog, streamFirmwareImage, verifyFirmwarePackage,
} from "./firmware.js";
import {
  buildTotpProvisionEnvelope, maskTotpSecret, parseTotpInput,
} from "./totp.js";

const STORAGE_KEY = "osm.companion.v1";
const DEVICE_ID_RE = /^OSM-[0-9A-Fa-f]{12}$/;
const HOST_TOKEN_RE = /^[0-9a-f]{32}$/;
const MAX_NAME_LEN = 63;
const MAX_FROM_DEVICE = 200;
let storageWarning = "";

/* Validate a persisted outbound queue envelope using the same contract as
 * user-entered envelopes; stored items must already be in final form. */
function isValidStoredEnvelope(envelope) {
  if (typeof envelope !== "string" || !envelope) return false;
  const norm = normalizeOutboundPaste(envelope);
  return norm.ok && norm.envelope === envelope;
}
const isLocalHost = ["localhost", "127.0.0.1", "::1", ""].includes(location.hostname);

/* ---- DOM references ---- */
const $ = (id) => document.getElementById(id);
const el = {
  hostSettingsBtn: $("host-settings-btn"),
  hostAvatar: $("host-avatar"),
  hostNameChip: $("host-name-chip"),
  modePill: $("mode-pill"),
  sdChip: $("sd-chip"),
  batteryChip: $("battery-chip"),
  batteryChipText: $("battery-chip-text"),
  unsupportedBanner: $("unsupported-banner"),
  pairBtn: $("pair-btn"),
  pairUsbBtn: $("pair-usb-btn"),
  deviceList: $("device-list"),
  simPanel: $("sim-panel"),
  simCount: $("sim-count"),
  simList: $("sim-list"),
  emptyState: $("empty-state"),
  devicePanel: $("device-panel"),
  devName: $("dev-name"),
  devState: $("dev-state"),
  devId: $("dev-id"),
  devVersion: $("dev-version"),
  devConnectBtn: $("dev-connect-btn"),
  unpairedBanner: $("unpaired-banner"),
  repairBtn: $("repair-btn"),
  removeUnpairedBtn: $("remove-unpaired-btn"),
  tabs: document.querySelector(".tabs"),
  tabQueue: $("tab-queue"),
  tabSend: $("tab-send"),
  tabTotp: $("tab-totp"),
  tabDevice: $("tab-device"),
  queueCount: $("queue-count"),
  panelQueue: $("panel-queue"),
  panelSend: $("panel-send"),
  panelTotp: $("panel-totp"),
  panelDevice: $("panel-device"),
  queueList: $("queue-list"),
  pasteInput: $("paste-input"),
  sendBtn: $("send-btn"),
  sendHint: $("send-hint"),
  outboxSection: $("outbox-section"),
  outboxList: $("outbox-list"),
  diagRefreshBtn: $("diag-refresh-btn"),
  diagEmpty: $("diag-empty"),
  diagContent: $("diag-content"),
  diagSummary: $("diag-summary"),
  diagTasks: $("diag-tasks"),
  diagUpdated: $("diag-updated"),
  fwCheckBtn: $("fw-check-btn"),
  fwLatest: $("fw-latest"),
  fwLatestText: $("fw-latest-text"),
  fwReleaseSelect: $("fw-release-select"),
  fwLatestBtn: $("fw-latest-btn"),
  fwFile: $("fw-file"),
  fwChooseBtn: $("fw-choose-btn"),
  fwFileName: $("fw-file-name"),
  fwInfo: $("fw-info"),
  fwNote: $("fw-note"),
  fwInstallBtn: $("fw-install-btn"),
  pairingInfo: $("pairing-info"),
  unpairBtn: $("unpair-btn"),
  totpInput: $("totp-input"),
  totpNameInput: $("totp-name-input"),
  totpIssuerInput: $("totp-issuer-input"),
  totpAccountInput: $("totp-account-input"),
  totpAlgorithmSelect: $("totp-algorithm-select"),
  totpDigitsSelect: $("totp-digits-select"),
  totpPeriodInput: $("totp-period-input"),
  totpError: $("totp-error"),
  totpPreview: $("totp-preview"),
  totpPreviewName: $("totp-preview-name"),
  totpPreviewIssuer: $("totp-preview-issuer"),
  totpPreviewAccount: $("totp-preview-account"),
  totpPreviewAlgorithm: $("totp-preview-algorithm"),
  totpPreviewDigits: $("totp-preview-digits"),
  totpPreviewPeriod: $("totp-preview-period"),
  totpPreviewSecret: $("totp-preview-secret"),
  totpStatus: $("totp-status"),
  totpSendBtn: $("totp-send-btn"),
  totpDrop: $("totp-drop"),
  totpQrInput: $("totp-qr-input"),
  totpQrStatus: $("totp-qr-status"),
  modalRoot: $("modal-root"),
  toast: $("toast"),
};

/* ---- Persistent state ---- */
function randomId() {
  if (globalThis.crypto?.randomUUID) return crypto.randomUUID();
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function validDeviceName(value, fallback) {
  if (typeof value !== "string") return fallback;
  const trimmed = value.trim();
  return isValidHostName(trimmed) ? trimmed : fallback;
}

function createDeviceRecord(id) {
  return {
    id,
    name: id,
    token: "",
    totpKey: "",
    paired: true,
    btId: "",
    bridgePort: null,
    usb: false,
    usbLabel: "",
    fw: "",
    build: "",
    fromDevice: [],
    toDevice: [],
    diag: null,
    diagUpdated: null,
  };
}

function normalizeState(raw) {
  const host = raw.host && typeof raw.host === "object" ? raw.host : {};
  const storedHostId = typeof host.id === "string" ? host.id : "";
  const storedHostName = typeof host.name === "string" ? host.name.trim() : "";
  const out = {
    version: 1,
    host: {
      id: /^[A-Za-z0-9_-]{8,39}$/.test(storedHostId) ? storedHostId : randomId(),
      name: isValidHostName(storedHostName) ? storedHostName : "Web App",
    },
    devices: [],
    selectedDeviceId: typeof raw.selectedDeviceId === "string" ? raw.selectedDeviceId : null,
  };
  for (const d of Array.isArray(raw.devices) ? raw.devices : []) {
    if (!d || typeof d.id !== "string" || !DEVICE_ID_RE.test(d.id)) continue;
    const rec = createDeviceRecord(d.id);
    rec.name = typeof d.name === "string" && d.name ? d.name : d.id;
    rec.token = typeof d.token === "string" ? d.token : "";
    rec.totpKey = typeof d.totpKey === "string" && /^[0-9a-f]{64}$/.test(d.totpKey)
      ? d.totpKey : "";
    rec.btId = typeof d.btId === "string" ? d.btId : "";
    rec.bridgePort = Number.isInteger(d.bridgePort) &&
      d.bridgePort >= 19200 && d.bridgePort <= 19209 ? d.bridgePort : null;
    rec.usb = d.usb === true;
    rec.usbLabel = typeof d.usbLabel === "string" ? d.usbLabel : "";
    rec.paired = d.paired !== false && HOST_TOKEN_RE.test(rec.token);
    rec.fw = typeof d.fw === "string" ? d.fw : "";
    rec.build = typeof d.build === "string" ? d.build : "";
    let diag = d.diag && typeof d.diag === "object" && !Array.isArray(d.diag) ? d.diag : null;
    if (diag) {
      diag = { ...diag };
      delete diag.tasks;
    }
    rec.diag = diag;
    rec.diagUpdated = typeof d.diagUpdated === "number" ? d.diagUpdated : null;
    rec.fromDevice = Array.isArray(d.fromDevice)
      ? d.fromDevice.filter((item) => item && typeof item === "object" &&
          typeof item.id === "string" && typeof item.copyText === "string")
          .map((item) => ({
            id: item.id,
            msgId: typeof item.msgId === "string" ? item.msgId : "",
            kind: item.kind === "key" ? "key" : "msg",
            recipient: typeof item.recipient === "string" ? item.recipient : "",
            copyText: item.copyText,
            ts: typeof item.ts === "number" ? item.ts : Date.now(),
          })).slice(0, MAX_FROM_DEVICE)
      : [];
    rec.toDevice = Array.isArray(d.toDevice)
      ? d.toDevice.filter((item) => item && typeof item === "object" &&
          typeof item.id === "string" &&
          isValidStoredEnvelope(item.envelope))
          .map((item) => ({
            id: item.id,
            msgId: typeof item.msgId === "string" ? item.msgId : "",
            envelope: item.envelope,
            ts: typeof item.ts === "number" ? item.ts : Date.now(),
          }))
      : [];
    out.devices.push(rec);
  }
  if (!out.selectedDeviceId || !out.devices.some((d) => d.id === out.selectedDeviceId)) {
    out.selectedDeviceId = out.devices[0]?.id || null;
  }
  return out;
}

let corruptPayloadPendingBackup = null;

function backupCorruptPayload() {
  if (corruptPayloadPendingBackup == null) return true;
  try {
    localStorage.setItem(`${STORAGE_KEY}.corrupt`, corruptPayloadPendingBackup);
    corruptPayloadPendingBackup = null;
    return true;
  } catch (e) {
    storageWarning = `Saved local data was corrupt and could not be backed up (${e?.message || "storage unavailable"}); the original data was left untouched.`;
    return false;
  }
}

function loadState() {
  let raw = null;
  try {
    raw = localStorage.getItem(STORAGE_KEY);
  } catch (e) {
    storageWarning = `Could not read local data: ${e?.message || "storage unavailable"}.`;
  }
  if (raw) {
    try {
      const parsed = JSON.parse(raw);
      if (!parsed || parsed.version !== 1 || !parsed.host) {
        throw new Error("unrecognized local data format");
      }
      return normalizeState(parsed);
    } catch (e) {
      /* Preserve the original payload for manual recovery instead of
       * silently overwriting paired tokens and queued ciphertext. */
      try {
        localStorage.setItem(`${STORAGE_KEY}.corrupt`, raw);
        storageWarning = "Saved local data was corrupt; a backup was kept as osm.companion.v1.corrupt and a fresh host was created.";
      } catch (backupError) {
        corruptPayloadPendingBackup = raw;
        storageWarning = `Saved local data was corrupt and could not be backed up (${backupError?.message || "storage unavailable"}); the original data was left untouched.`;
      }
    }
  }
  const fresh = {
    version: 1,
    host: { id: randomId(), name: "Web App" },
    devices: [],
    selectedDeviceId: null,
  };
  if (corruptPayloadPendingBackup == null) {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(fresh));
    } catch (e) {
      storageWarning = storageWarning || `Could not save local data: ${e?.message || "storage unavailable"}.`;
    }
  }
  return fresh;
}

let state = loadState();
let selectedDeviceId = state.selectedDeviceId;
let activeTab = "queue";

function saveState() {
  state.selectedDeviceId = selectedDeviceId;
  if (!backupCorruptPayload()) {
    showToast(storageWarning, "error");
    return false;
  }
  try {
    /* Per-task diagnostics rows are live-only; the summary snapshot stays so
     * an offline device still shows its last known state without bloating
     * localStorage on every update. */
    localStorage.setItem(STORAGE_KEY, JSON.stringify(state,
      (key, value) => (key === "tasks" ? undefined : value)));
    return true;
  } catch (e) {
    showToast(`Could not save local data: ${e?.message || "storage unavailable"}.`, "error");
    return false;
  }
}

function snapshotState() {
  let json = null;
  try { json = JSON.stringify(state); } catch {}
  return { json, selected: selectedDeviceId };
}

function restoreStateSnapshot(snap) {
  if (!snap || !snap.json) return;
  try {
    const parsed = JSON.parse(snap.json);
    for (const key of Object.keys(state)) delete state[key];
    Object.assign(state, parsed);
    selectedDeviceId = snap.selected;
    state.selectedDeviceId = snap.selected;
  } catch { /* keep current in-memory state */ }
}

function findDevice(id) {
  return state.devices.find((d) => d.id === id) || null;
}

function currentDevice() {
  return selectedDeviceId ? findDevice(selectedDeviceId) : null;
}

/* ---- Runtime connection state ---- */
const runtime = new Map(); // deviceId -> { conn, link, status, sent:Set }
const pendingUnpairs = new Map();
const unpairingDevices = new Set();
const sendingDevices = new Set();
let pasteDraftRevision = 0;

/* ---- Authenticator provisioning state (memory only, never persisted) ---- */
let totpPreview = null;
const totpSendTokens = new Map();
let totpQrDecodeSeq = 0;
const pendingTotp = new Map();
const totpStatusByDevice = new Map();
function totpBusy(deviceId) {
  return totpSendTokens.has(deviceId) || pendingTotp.has(deviceId);
}

/* ---- Firmware update state ---- */
let selectedFirmware = null;
let fwSelectSeq = 0;
let fwFileError = "";
let fwManifestPackages = null;
let fwManifestSeq = 0;
let fwSelectedFile = "";
let updateSession = null;

function getRuntime(id) {
  let r = runtime.get(id);
  if (!r) {
    r = { conn: null, link: null, status: "disconnected", sent: new Set(), ackTimers: new Map() };
    runtime.set(id, r);
  }
  return r;
}

function deviceStatus(dev) {
  if (!dev) return "offline";
  if (!dev.paired) return "unpaired";
  const r = runtime.get(dev.id);
  if (r?.status === "connected") return "connected";
  if (r?.status === "connecting") return "connecting";
  return "offline";
}

/* ---- Bridge discovery ---- */
const bridge = { available: false, devices: [], checked: false };
let bridgeRefreshSeq = 0;

async function refreshBridge() {
  const seq = ++bridgeRefreshSeq;
  let nextAvailable = false;
  let nextDevices = [];
  try {
    const res = await fetch("./api/devices", { cache: "no-store" });
    if (!res.ok) throw new Error("no bridge");
    const data = await res.json();
    if (!Array.isArray(data.devices)) throw new Error("bad bridge response");
    nextAvailable = true;
    nextDevices = data.devices;
  } catch {
    nextAvailable = false;
    nextDevices = [];
  }
  if (seq !== bridgeRefreshSeq) return;
  const changed = nextAvailable !== bridge.available ||
    JSON.stringify(nextDevices) !== JSON.stringify(bridge.devices);
  bridge.available = nextAvailable;
  bridge.devices = nextDevices;
  bridge.checked = true;
  if (changed) {
    updateCompatibilityUI();
    renderSimPanel();
  }
}

function updateCompatibilityUI() {
  const bt = isWebBluetoothSupported();
  const serial = isWebSerialSupported();
  el.unsupportedBanner.classList.toggle("hidden", bt || serial || bridge.available);
  el.modePill.classList.toggle("hidden", !bridge.available);
  el.pairBtn.disabled = !bt;
  el.pairBtn.title = bt ? "Pair a device over Web Bluetooth" : "Web Bluetooth is unavailable in this browser";
  el.pairUsbBtn.classList.toggle("hidden", !serial);
  el.pairUsbBtn.disabled = !serial;
  el.pairUsbBtn.title = serial
    ? "Pair a device over USB serial (Web Serial)"
    : "Web Serial is unavailable in this browser";
}

/* ---- Toast ---- */
let toastTimer = null;
function showToast(message, kind = "info") {
  el.toast.textContent = message;
  el.toast.setAttribute("role", kind === "error" ? "alert" : "status");
  el.toast.setAttribute("aria-live", kind === "error" ? "assertive" : "polite");
  el.toast.classList.toggle("error", kind === "error");
  el.toast.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.toast.classList.add("hidden"), 3400);
}

/* ---- Modal helpers ---- */
let modalSeq = 0;

function openModal({ title, icon = "i-info", narrow = false, dismissible = true, onClose = null, build }) {
  const overlay = document.createElement("div");
  overlay.className = "modal-overlay";
  const card = document.createElement("div");
  card.className = `modal-card${narrow ? " narrow" : ""}`;
  card.setAttribute("role", "dialog");
  card.setAttribute("aria-modal", "true");
  overlay.appendChild(card);

  const titleEl = document.createElement("h2");
  titleEl.className = "modal-title";
  const iconSvg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  iconSvg.setAttribute("class", "icon");
  const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
  use.setAttribute("href", `#${icon}`);
  iconSvg.appendChild(use);
  titleEl.appendChild(iconSvg);
  const titleSpan = document.createElement("span");
  titleSpan.id = `modal-title-${++modalSeq}`;
  titleSpan.textContent = title;
  titleEl.appendChild(titleSpan);
  card.setAttribute("aria-labelledby", titleSpan.id);
  card.appendChild(titleEl);

  const body = document.createElement("div");
  body.className = "modal-body";
  card.appendChild(body);

  const actions = document.createElement("div");
  actions.className = "modal-actions";
  card.appendChild(actions);

  const previousFocus = document.activeElement instanceof HTMLElement
    ? document.activeElement : null;
  let closed = false;
  const close = (triggerOnClose = true) => {
    if (closed) return;
    closed = true;
    overlay.remove();
    window.removeEventListener("keydown", onKey);
    if (previousFocus && previousFocus.isConnected) {
      try { previousFocus.focus(); } catch { /* trigger removed */ }
    }
    if (triggerOnClose && onClose) onClose();
  };
  const focusableInCard = () => Array.from(card.querySelectorAll(
    'button:not([disabled]), a[href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
  )).filter((node) => !node.disabled && node.tabIndex >= 0 &&
    node.getClientRects().length > 0);
  const onKey = (e) => {
    if (e.key === "Escape" && dismissible) {
      close();
      return;
    }
    if (e.key !== "Tab") return;
    const nodes = focusableInCard();
    if (!nodes.length) {
      e.preventDefault();
      return;
    }
    const first = nodes[0], last = nodes[nodes.length - 1];
    const active = document.activeElement;
    if (e.shiftKey && (active === first || !card.contains(active))) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && (active === last || !card.contains(active))) {
      e.preventDefault();
      first.focus();
    }
  };
  window.addEventListener("keydown", onKey);
  overlay.addEventListener("mousedown", (e) => {
    if (e.target === overlay && dismissible) close();
  });

  const modal = { overlay, card, body, actions, close, dismissible };
  build?.({ body, actions, close, modal });
  el.modalRoot.appendChild(overlay);
  const focusTarget = card.querySelector("input, textarea, button.primary, button");
  if (focusTarget) {
    setTimeout(() => {
      if (!closed && card.isConnected) focusTarget.focus();
    }, 0);
  }
  return modal;
}

function makeButton(label, { kind = "", icon = null, small = false, onClick = null, title = null } = {}) {
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = `btn${small ? " small" : ""}${kind ? ` ${kind}` : ""}`;
  if (title) {
    btn.title = title;
    if (!label) btn.setAttribute("aria-label", title);
  }
  if (icon) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("class", "icon");
    const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
    use.setAttribute("href", `#${icon}`);
    svg.appendChild(use);
    btn.appendChild(svg);
  }
  if (label) {
    const span = document.createElement("span");
    span.textContent = label;
    btn.appendChild(span);
  }
  if (onClick) btn.addEventListener("click", onClick);
  return btn;
}

function showConfirm({ title, message, confirmLabel = "Confirm", danger = false, onConfirm }) {
  openModal({
    title, icon: danger ? "i-trash" : "i-info", narrow: true,
    build: ({ body, actions, close }) => {
      const p = document.createElement("p");
      p.textContent = message;
      body.appendChild(p);
      const cancel = makeButton("Cancel", { onClick: () => close() });
      const confirm = makeButton(confirmLabel, {
        kind: danger ? "danger" : "primary",
        onClick: async () => {
          close();
          try { await onConfirm(); } catch (e) { showToast(e.message || "Action failed.", "error"); }
        },
      });
      actions.append(cancel, confirm);
    },
  });
}

function showPairingModalUI(mode, label, onCancel) {
  return openModal({
    title: mode === "pair" ? "Pair device" : "Reconnect device",
    icon: "i-bt", narrow: true, dismissible: true,
    onClose: onCancel,
    build: ({ body, actions, close }) => {
      const visual = document.createElement("div");
      visual.className = "pairing-visual";
      const spinner = document.createElement("div");
      spinner.className = "spinner";
      visual.appendChild(spinner);
      body.appendChild(visual);
      const p = document.createElement("p");
      p.style.textAlign = "center";
      p.textContent = mode === "pair"
        ? `Approve the pairing request on ${label}.`
        : `Connecting to ${label}…`;
      body.appendChild(p);
      if (mode === "pair") {
        const hint = document.createElement("p");
        hint.style.textAlign = "center";
        hint.textContent = "Check the OSM device screen and approve this browser.";
        body.appendChild(hint);
        const hostBox = document.createElement("div");
        hostBox.className = "pairing-host-box";
        const lock = document.createElementNS("http://www.w3.org/2000/svg", "svg");
        lock.setAttribute("class", "icon");
        const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
        use.setAttribute("href", "#i-lock");
        lock.appendChild(use);
        hostBox.appendChild(lock);
        const span = document.createElement("span");
        span.append("It will appear on the device as ");
        const strong = document.createElement("strong");
        strong.textContent = state.host.name;
        span.appendChild(strong);
        hostBox.appendChild(span);
        body.appendChild(hostBox);
      }
      const cancel = makeButton("Cancel", { onClick: () => close() });
      actions.appendChild(cancel);
    },
  });
}

/* ---- Clipboard ---- */
async function copyText(text) {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {}
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    return ok;
  } catch {
    return false;
  }
}

/* ---- Pairing / handshake ---- */
let currentHandshake = null;
let handshakeSeq = 0;

function performPairing({ link, mode, existing = null, label, btId = null, bridgePort = null, usb = false }) {
  if (currentHandshake) {
    return Promise.reject(new Error("Another pairing is already in progress."));
  }
  return new Promise((resolve, reject) => {
    let settled = false;
    let timer = null;
    let conn = null;
    let deviceId = null;
    let modal = null;
    let pairKey = null;
    const handshakeId = ++handshakeSeq;
    const applyTransport = (dev) => {
      if (usb) {
        dev.usb = true;
        dev.usbLabel = label || dev.usbLabel || "";
        dev.btId = "";
        dev.bridgePort = null;
      } else if (bridgePort != null) {
        dev.usb = false;
        dev.bridgePort = bridgePort;
        dev.btId = "";
      } else if (btId) {
        dev.usb = false;
        dev.btId = btId;
        dev.bridgePort = null;
      }
    };

    const clearTimers = () => {
      if (timer) { clearTimeout(timer); timer = null; }
    };
    const fail = (message) => {
      if (settled) return;
      settled = true;
      clearTimers();
      if (currentHandshake?.id === handshakeId) currentHandshake = null;
      try { conn?.close(); } catch {}
      modal?.close(false);
      reject(new Error(message));
    };
    const finishPair2 = async (msg) => {
      if (settled) return false;
      let snap = null;
      try {
        if (!pairKey || msg.hostId !== state.host.id ||
            (mode !== "pair" && existing && msg.deviceId !== existing.id)) {
          throw new Error("Unexpected pairing response");
        }
        const payload = await decryptPairingPayload({
          privateKey: pairKey.privateKey,
          hostPubBytes: pairKey.pubBytes,
          devicePubBytes: msg.devicePub,
          hostId: state.host.id,
          deviceId: msg.deviceId,
          nonceBytes: msg.nonce,
          cipherBytes: msg.cipher,
        });
        const m = /^([0-9a-f]{32}):([0-9a-f]{64})$/.exec(payload);
        if (!m) throw new Error("Malformed pairing secrets");
        if (settled) return false;
        // Snapshot after the async decrypt/verification so concurrent state
        // mutations (another device's inbound envelope, diagnostics, queue
        // updates) that happened while awaiting are preserved on rollback.
        snap = snapshotState();
        let dev = findDevice(msg.deviceId);
        if (!dev) {
          dev = createDeviceRecord(msg.deviceId);
          state.devices.push(dev);
        }
        let replacedId = null;
        let replacedRuntime = null;
        let replacedSelected = false;
        if (existing && existing.id !== dev.id) {
          replacedId = existing.id;
          replacedRuntime = runtime.get(replacedId);
          replacedSelected = selectedDeviceId === replacedId;
          const queuedCount =
            (Array.isArray(existing.fromDevice) ? existing.fromDevice.length : 0) +
            (Array.isArray(existing.toDevice) ? existing.toDevice.length : 0);
          if (queuedCount > 0) {
            /* Keep the old device's queued ciphertext/history under its own
             * (unpaired) archive record instead of silently discarding it or
             * sending it to the newly paired device. Detach its transport so
             * simulator rows and reconnect flows target the new pairing. */
            existing.paired = false;
            existing.token = "";
            existing.totpKey = "";
            existing.bridgePort = null;
            existing.btId = "";
            existing.usb = false;
            existing.usbLabel = "";
          } else {
            state.devices = state.devices.filter((d) => d.id !== replacedId);
          }
          if (replacedSelected) selectedDeviceId = dev.id;
        }
        dev.name = validDeviceName(msg.deviceName, dev.name || msg.deviceId);
        dev.token = m[1];
        dev.totpKey = m[2];
        dev.paired = true;
        dev.fw = msg.version || dev.fw || "";
        dev.build = msg.buildId || dev.build || "";
        applyTransport(dev);
        if (!finishSuccess(dev)) {
          restoreStateSnapshot(snap);
          if (!settled) fail("Could not save pairing data in this browser.");
          return false;
        }
        if (replacedId) {
          if (fwAbortDrain && fwAbortDrain.deviceId === replacedId)
            finishFwAbortDrain();
          if (updateSession && updateSession.deviceId === replacedId &&
              !updateSession.done && !updateSession.failed) {
            failFirmwareUpdate(updateSession,
              "Device was replaced while a firmware update was in progress.");
          }
          rejectPendingTotp(replacedId,
            "Device was replaced before it confirmed the authenticator entry.");
          totpStatusByDevice.delete(replacedId);
          if (replacedRuntime) {
            for (const pending of replacedRuntime.ackTimers?.values() || [])
              clearTimeout(pending);
            replacedRuntime.ackTimers?.clear();
            replacedRuntime.sent?.clear();
            if (replacedRuntime.conn && replacedRuntime.conn !== conn) {
              try { replacedRuntime.conn.close(); } catch { /* ignore */ }
            }
            runtime.delete(replacedId);
          }
        }
        if (replacedSelected) clearDeviceDrafts();
        return true;
      } catch {
        if (!settled) {
          if (snap) restoreStateSnapshot(snap);
          fail("Could not verify the encrypted pairing response.");
        }
        return false;
      }
    };
    const finishHello2 = async (msg) => {
      if (settled) return false;
      let snap = null;
      try {
        if (!existing || msg.deviceId !== existing.id ||
            msg.hostId !== state.host.id) {
          throw new Error("Unexpected auth response");
        }
        const totpKey = await decryptTotpGrant(
          existing.token, state.host.id, msg.deviceId, msg.grant);
        if (settled) return false;
        snap = snapshotState();
        const dev = existing;
        dev.name = validDeviceName(msg.deviceName, dev.name || dev.id);
        dev.fw = msg.version || dev.fw || "";
        dev.build = msg.buildId || dev.build || "";
        dev.totpKey = totpKey;
        dev.paired = true;
        applyTransport(dev);
        if (!finishSuccess(dev)) {
          restoreStateSnapshot(snap);
          if (!settled) fail("Could not save authentication data in this browser.");
          return false;
        }
        return true;
      } catch {
        if (!settled) {
          if (snap) restoreStateSnapshot(snap);
          fail("Could not verify the OSM device auth response.");
        }
        return false;
      }
    };
    const finishSuccess = (dev) => {
      if (settled) return false;
      const prevSelected = selectedDeviceId;
      if (!selectedDeviceId || !findDevice(selectedDeviceId))
        selectedDeviceId = dev.id;
      if (!saveState()) {
        selectedDeviceId = prevSelected;
        state.selectedDeviceId = prevSelected;
        return false;
      }
      if (selectedDeviceId !== prevSelected) clearDeviceDrafts();
      settled = true;
      clearTimers();
      if (currentHandshake?.id === handshakeId) currentHandshake = null;
      deviceId = dev.id;
      if (pendingTotp.has(dev.id)) {
        rejectPendingTotp(dev.id,
          "Connection replaced before the OSM device confirmed the entry.");
      }
      const old = runtime.get(dev.id);
      if (old?.conn && old.conn !== conn) {
        if (fwAbortDrain && fwAbortDrain.deviceId === dev.id &&
            fwAbortDrain.conn === old.conn) {
          finishFwAbortDrain();
        }
        if (updateSession && updateSession.deviceId === dev.id &&
            updateSession.conn === old.conn && !updateSession.done &&
            !updateSession.failed) {
          failFirmwareUpdate(updateSession, "Connection replaced during firmware update.");
        }
        old.sent?.clear();
        for (const pending of old.ackTimers?.values() || []) clearTimeout(pending);
        old.ackTimers?.clear();
        try { old.conn.close(); } catch {}
      }
      runtime.set(dev.id, { conn, link, status: "connected", sent: new Set(), ackTimers: new Map() });
      totpStatusByDevice.delete(dev.id);
      modal?.close(false);
      renderAll();
      setTimeout(async () => {
        if (runtime.get(dev.id)?.conn !== conn) return;
        try { await conn.sendEnvelope(buildTimeSyncEnvelope()); } catch {}
        try { await flushOutbox(dev.id); } catch {}
        try { await requestDiagnostics(dev.id, true); } catch {}
      }, 0);
      resolve(dev);
      return true;
    };
    const sendAuthResponse = async (msg) => {
      if (settled) return false;
      if (!existing || msg.deviceId !== existing.id ||
          msg.hostId !== state.host.id) {
        fail("Unexpected response from the OSM device.");
        return false;
      }
      try {
        const mac = await computeAuthMac(
          existing.token, state.host.id, msg.deviceId, msg.nonce);
        if (settled) return false;
        await conn.sendEnvelope(
          buildAuthResponseEnvelope(state.host.id, msg.nonce, mac));
        return !settled;
      } catch {
        if (!settled) fail("Could not authenticate with the OSM device.");
        return false;
      }
    };
    const onEnvelope = async (text, msgId) => {
      const msg = parseEnvelope(text);
      if (msg.type === "invalid") return false;
      if (!settled) {
        switch (msg.type) {
        case "pair_ok2":
          return await finishPair2(msg);
        case "hello_ok2":
          return await finishHello2(msg);
        case "auth_challenge":
          return await sendAuthResponse(msg);
        case "hello_err":
          fail(msg.code === "storage"
            ? "The OSM device could not save the pairing. Try again."
            : "The OSM device could not authenticate this browser.");
          return true;
        case "pair_denied":
          fail(msg.reason === "locked"
            ? "The OSM device is locked. Unlock it on the device and try again."
            : "Pairing was denied on the OSM device.");
          return true;
        case "pair_full":
          fail("The OSM already has the maximum of 8 paired hosts.");
          return true;
        case "unpaired":
          if (msg.hostId !== state.host.id) {
            fail("Unexpected response from the OSM device.");
            return true;
          }
          if (msg.reason === "expired") {
            fail("Authentication timed out. Try connecting again.");
            return true;
          }
          if (existing) markUnpaired(existing.id, msg.reason, false);
          fail(msg.reason === "unknown"
            ? "The OSM no longer recognizes this browser. Pair again."
            : "The OSM unpaired this browser.");
          return true;
        default:
          return false;
        }
      }
      if (deviceId) return await handleEnvelope(deviceId, conn, msg, msgId);
      return false;
    };

    currentHandshake = {
      id: handshakeId,
      cancel: () => fail("Pairing cancelled."),
    };
    modal = showPairingModalUI(mode, label, () => fail("Pairing cancelled."));
    timer = setTimeout(
      () => fail(mode === "pair"
        ? "Pairing timed out waiting for confirmation from the OSM device. Check its screen and try again."
        : "Reconnect timed out waiting for the OSM device."),
      mode === "pair" ? 90000 : 15000,
    );

    (async () => {
      try {
        conn = new OsmConnection(link, {
          onEnvelope,
          onAck: (msgId) => {
            if (settled && deviceId) handleAck(deviceId, msgId);
          },
          onDisconnect: () => {
            if (!settled) {
              return fail("Connection closed before pairing completed. "
                + "Make sure the OSM device is unlocked and nearby.");
            }
            if (deviceId) handleConnectionClosed(deviceId, conn);
          },
        });
        await link.connect();
        if (settled) return;
        if (mode === "pair") {
          pairKey = await createPairingKeypair();
          await conn.sendEnvelope(
            buildPair2Envelope(state.host.id, state.host.name, pairKey.pubBytes));
        } else {
          if (!existing?.token) throw new Error("Pair this device again.");
          await conn.sendEnvelope(
            buildAuthRequestEnvelope(state.host.id, state.host.name));
        }
      } catch (e) {
        if (!settled) fail(e?.message || "Connection failed.");
      }
    })();
  });
}

class ChooserCancelledError extends Error {}

async function pickBluetoothDevice() {
  try {
    return await requestBluetoothDevice();
  } catch (e) {
    if (e?.name === "NotFoundError") throw new ChooserCancelledError("cancelled");
    throw e;
  }
}

async function pickSerialPort() {
  try {
    return await requestSerialPort();
  } catch (e) {
    if (e?.name === "NotFoundError") throw new ChooserCancelledError("cancelled");
    throw e;
  }
}

function reportPairingError(e) {
  if (!e) return;
  if (e instanceof ChooserCancelledError) return; // chooser dismissed
  if (e.message === "Pairing cancelled.") return;
  showToast(e.message || "Pairing failed.", "error");
}

async function pairNewBluetooth() {
  if (currentHandshake) return;
  if (!isWebBluetoothSupported()) {
    showToast("Web Bluetooth is not available in this browser.", "error");
    return;
  }
  let btDevice;
  try {
    btDevice = await pickBluetoothDevice();
  } catch (e) {
    reportPairingError(e);
    return;
  }
  const alreadyConnected = state.devices.some((d) => {
    if (d.btId !== btDevice.id) return false;
    const r = runtime.get(d.id);
    return r && (r.status === "connected" || r.status === "connecting");
  });
  if (alreadyConnected) {
    showToast("This Bluetooth device is already connected. Disconnect it before pairing again.", "error");
    return;
  }
  try {
    const dev = await performPairing({
      link: new WebBluetoothLink(btDevice),
      mode: "pair",
      label: btDevice.name || "Bluetooth device",
      btId: btDevice.id,
    });
    showToast(`Paired with ${dev.name}.`);
  } catch (e) {
    reportPairingError(e);
  }
}

async function acquireSerialPort() {
  const ports = await getPermittedSerialPorts();
  if (ports.length === 1) return ports[0];
  if (ports.length > 1) {
    const inUse = new Set();
    for (const r of runtime.values()) {
      if (r?.link instanceof WebSerialLink && r.link.port) inUse.add(r.link.port);
    }
    const free = ports.filter((port) => !inUse.has(port));
    if (free.length === 1) return free[0];
  }
  return pickSerialPort();
}

async function pairNewUsb() {
  if (currentHandshake) return;
  if (!isWebSerialSupported()) {
    showToast("Web Serial is not available in this browser.", "error");
    return;
  }
  let port;
  try {
    port = await pickSerialPort();
  } catch (e) {
    reportPairingError(e);
    return;
  }
  const label = describeSerialPort(port);
  try {
    const dev = await performPairing({
      link: new WebSerialLink(port, label),
      mode: "pair",
      label,
      usb: true,
    });
    showToast(`Paired with ${dev.name}.`);
  } catch (e) {
    reportPairingError(e);
  }
}

async function pairSimulator(port) {
  if (currentHandshake) return;
  const label = `OSM simulator :${port}`;
  try {
    const dev = await performPairing({
      link: new LocalBridgeLink(port, label),
      mode: "pair",
      label,
      bridgePort: port,
    });
    showToast(`Paired with ${dev.name}.`);
  } catch (e) {
    reportPairingError(e);
  }
}

async function repairDevice(dev) {
  if (currentHandshake || !dev) return;
  try {
    let paired = null;
    if (dev.bridgePort != null) {
      const label = `OSM simulator :${dev.bridgePort}`;
      paired = await performPairing({
        link: new LocalBridgeLink(dev.bridgePort, label),
        mode: "pair", existing: dev, label, bridgePort: dev.bridgePort,
      });
    } else if (dev.usb) {
      if (!isWebSerialSupported())
        throw new Error("Web Serial is not available in this browser.");
      const port = await acquireSerialPort();
      const label = describeSerialPort(port);
      paired = await performPairing({
        link: new WebSerialLink(port, label),
        mode: "pair", existing: dev, label, usb: true,
      });
    } else {
      let btDevice = null;
      if (dev.btId && isWebBluetoothSupported()) {
        const permitted = await getPermittedBluetoothDevices();
        btDevice = permitted.find((d) => d.id === dev.btId) || null;
      }
      if (!btDevice) {
        if (!isWebBluetoothSupported()) throw new Error("Web Bluetooth is not available.");
        btDevice = await pickBluetoothDevice();
      }
      paired = await performPairing({
        link: new WebBluetoothLink(btDevice),
        mode: "pair", existing: dev,
        label: btDevice.name || dev.name, btId: btDevice.id,
      });
    }
    if (paired && paired.id !== dev.id) {
      const keptOld = findDevice(dev.id);
      showToast(keptOld
        ? `Paired with ${paired.name} (new device ID). Queued data for the previous device was kept under its old record.`
        : `Paired with ${paired.name} (new device ID). The previous device record was replaced.`,
        keptOld ? "info" : "error");
    } else {
      showToast(`Paired with ${paired?.name || dev.name}.`);
    }
  } catch (e) {
    reportPairingError(e);
    renderAll();
  }
}

async function connectDevice(dev) {
  if (!dev || currentHandshake) return;
  const r = getRuntime(dev.id);
  if (r.status === "connected" || r.status === "connecting") return;
  if (!dev.paired) {
    await repairDevice(dev);
    return;
  }
  r.status = "connecting";
  renderAll();
  try {
    let link;
    let label;
    let btId = null;
    let bridgePort = null;
    if (dev.bridgePort != null) {
      label = `OSM simulator :${dev.bridgePort}`;
      link = new LocalBridgeLink(dev.bridgePort, label);
      bridgePort = dev.bridgePort;
    } else if (dev.usb) {
      if (!isWebSerialSupported())
        throw new Error("Web Serial is not available in this browser.");
      const port = await acquireSerialPort();
      label = describeSerialPort(port);
      link = new WebSerialLink(port, label);
      await performPairing({
        link, mode: "hello", existing: dev, label, usb: true,
      });
      showToast(`Connected to ${dev.name}.`);
      return;
    } else {
      let btDevice = null;
      if (dev.btId) {
        const permitted = await getPermittedBluetoothDevices();
        btDevice = permitted.find((d) => d.id === dev.btId) || null;
      }
      if (!btDevice) {
        if (!isWebBluetoothSupported()) throw new Error("Web Bluetooth is not available in this browser.");
        btDevice = await pickBluetoothDevice();
      }
      label = btDevice.name || dev.name;
      btId = btDevice.id;
      link = new WebBluetoothLink(btDevice);
    }
    await performPairing({ link, mode: "hello", existing: dev, label, btId, bridgePort });
    showToast(`Connected to ${dev.name}.`);
  } catch (e) {
    r.status = "disconnected";
    renderAll();
    reportPairingError(e);
  }
}

function disconnectDevice(dev) {
  if (!dev) return;
  const r = runtime.get(dev.id);
  if (r?.conn) {
    const conn = r.conn;
    try { conn.close(); } catch {}
    handleConnectionClosed(dev.id, conn, "user");
  } else if (r) {
    r.status = "disconnected";
    setTotpStatus("", false, dev.id);
    renderAll();
  }
}

function handleConnectionClosed(deviceId, conn, reason = "lost") {
  const r = runtime.get(deviceId);
  if (!r) return;
  if (conn && r.conn && r.conn !== conn) return;
  if (fwAbortDrain && fwAbortDrain.deviceId === deviceId &&
      (!conn || fwAbortDrain.conn === conn)) {
    finishFwAbortDrain();
  }
  if (conn) {
    try { conn.close(); } catch { /* already closed */ }
  }
  rejectPendingTotp(deviceId, "Connection lost before the OSM device confirmed the entry.");
  if (reason === "user") {
    setTotpStatus("", false, deviceId);
  } else {
    setTotpStatus("Connection lost. Unlock the OSM device and reconnect.", true,
                  deviceId);
  }
  for (const timer of r.ackTimers?.values() || []) clearTimeout(timer);
  r.ackTimers?.clear();
  r.conn = null;
  r.link = null;
  r.status = "disconnected";
  r.sent?.clear();
  if (updateSession && updateSession.deviceId === deviceId &&
      updateSession.conn === conn && !updateSession.done &&
      !updateSession.failed) {
    failFirmwareUpdate(updateSession, "Connection lost during firmware update.");
  }
  renderAll();
}

/* ---- Envelope handling ---- */
function handleEnvelope(deviceId, conn, msg, msgId) {
  const dev = findDevice(deviceId);
  if (!dev) return false;
  const r = runtime.get(deviceId);
  if (conn && (!r || r.conn !== conn || r.status !== "connected"))
    return false;

  switch (msg.type) {
    case "data": {
      const prev = Array.isArray(dev.fromDevice) ? dev.fromDevice.slice() : undefined;
      if (!Array.isArray(dev.fromDevice)) dev.fromDevice = [];
      if (msgId && dev.fromDevice.some((item) => item.msgId === msgId))
        return true;
      dev.fromDevice.unshift({
        id: randomId(),
        msgId: msgId || "",
        kind: msg.kind,
        recipient: msg.recipient || "",
        copyText: msg.copyText,
        ts: Date.now(),
      });
      if (dev.fromDevice.length > MAX_FROM_DEVICE) {
        dev.fromDevice.length = MAX_FROM_DEVICE;
      }
      if (!saveState()) {
        if (prev === undefined) delete dev.fromDevice;
        else dev.fromDevice = prev;
        renderSidebarDevices();
        renderQueue();
        updateQueueBadge();
        return false;
      }
      renderSidebarDevices();
      renderQueue();
      updateQueueBadge();
      if (selectedDeviceId === deviceId) {
        const what = msg.kind === "key" ? "Key exchange" : "Message";
        showToast(msg.recipient ? `${what} for ${msg.recipient} received.` : `${what} received.`);
      }
      return true;
    }
    case "locked": {
      handleConnectionClosed(deviceId, conn, "locked");
      showToast("OSM device locked. Unlock it on the device, then reconnect.",
                "error");
      return true;
    }
    case "device_name": {
      const nextName = validDeviceName(msg.name, dev.name);
      if (nextName === dev.name) return true;
      const prevName = dev.name;
      dev.name = nextName;
      if (!saveState()) {
        dev.name = prevName;
        return false;
      }
      renderAll();
      showToast(`Device renamed to ${dev.name}.`);
      return true;
    }
    case "diag": {
      if (!msg.data || typeof msg.data !== "object" || Array.isArray(msg.data))
        return false;
      const prevDiag = dev.diag;
      const prevUpdated = dev.diagUpdated;
      dev.diag = msg.data;
      dev.diagUpdated = Date.now();
      if (!saveState()) {
        if (prevDiag === undefined) delete dev.diag;
        else dev.diag = prevDiag;
        if (prevUpdated === undefined) delete dev.diagUpdated;
        else dev.diagUpdated = prevUpdated;
        return false;
      }
      if (selectedDeviceId === deviceId) {
        renderDeviceHeader(dev);
        if (activeTab === "device") renderDeviceTab();
      }
      return true;
    }
    case "unpaired":
      if (msg.hostId !== state.host.id) return true;
      /* "ok" confirms this browser's own unpair request; unpairDevice()
       * removes the local record and reports success itself. */
      if (msg.reason === "ok") {
        const resolve = pendingUnpairs.get(deviceId);
        if (resolve) resolve(true);
        return true;
      }
      /* "expired" is a stale AUTH_RESPONSE challenge timeout; the device
       * still keeps this host record, so keep the pairing and let the user
       * reconnect instead of wiping the token/TOTP key. */
      if (msg.reason === "expired") return true;
      return markUnpaired(deviceId, msg.reason);
    case "fw_ready":
    case "fw_ack":
    case "fw_status":
    case "fw_installed":
    case "fw_error":
    case "fw_denied":
      handleFirmwareEnvelope(deviceId, msg);
      return true;
    case "totp_ok":
    case "totp_err":
      handleTotpResponse(deviceId, msg);
      return true;
    default:
      return false;
  }
}

function markUnpaired(deviceId, reason, notify = true) {
  const dev = findDevice(deviceId);
  if (!dev) return false;
  const prevPaired = dev.paired;
  const prevToken = dev.token;
  const prevTotp = dev.totpKey;
  dev.paired = false;
  dev.token = "";
  dev.totpKey = "";
  const saved = saveState();
  if (!saved) {
    dev.paired = prevPaired;
    dev.token = prevToken;
    dev.totpKey = prevTotp;
  }
  const r = runtime.get(deviceId);
  if (r?.conn) {
    const conn = r.conn;
    if (fwAbortDrain && fwAbortDrain.deviceId === deviceId &&
        fwAbortDrain.conn === conn) {
      finishFwAbortDrain();
    }
    if (updateSession && updateSession.deviceId === deviceId &&
        updateSession.conn === conn && !updateSession.done &&
        !updateSession.failed) {
      failFirmwareUpdate(updateSession, "Device unpaired during firmware update.");
    }
    r.conn = null;
    r.link = null;
    r.status = "disconnected";
    try { conn.close(); } catch {}
  }
  rejectPendingTotp(deviceId, "This device is no longer paired.");
  totpStatusByDevice.delete(deviceId);
  const pendingUnpair = pendingUnpairs.get(deviceId);
  if (pendingUnpair) pendingUnpair(true);
  renderAll();
  if (notify) {
    if (!saved) {
      showToast("Could not save the unpair status in this browser.", "error");
    } else {
      showToast(reason === "removed"
        ? "Unpaired on the OSM device."
        : "The OSM no longer recognizes this browser.", "error");
    }
  }
  return saved;
}

function handleAck(deviceId, msgId) {
  const dev = findDevice(deviceId);
  if (!dev) return;
  const r = runtime.get(deviceId);
  const prev = dev.toDevice;
  const acked = prev.filter((item) => item.msgId === msgId);
  if (acked.length === 0) return;
  dev.toDevice = prev.filter((item) => item.msgId !== msgId);
  if (!saveState()) {
    dev.toDevice = prev;
    renderOutbox();
    return;
  }
  for (const item of acked) {
    const timer = r?.ackTimers?.get(item.id);
    if (timer) clearTimeout(timer);
    r?.ackTimers?.delete(item.id);
    r?.sent?.delete(item.id);
  }
  renderOutbox();
}

async function flushOutbox(deviceId) {
  const dev = findDevice(deviceId);
  const r = runtime.get(deviceId);
  if (!dev || !r?.conn || r.status !== "connected" || !dev.paired) return;
  if (!r.sent) r.sent = new Set();
  if (!r.ackTimers) r.ackTimers = new Map();
  for (const item of [...dev.toDevice]) {
    if (r.sent.has(item.id)) continue;
    if (!dev.paired) break;
    if (!dev.toDevice.some((x) => x.id === item.id)) continue;
    if (!isValidStoredEnvelope(item.envelope)) {
      const prev = dev.toDevice;
      dev.toDevice = prev.filter((x) => x.id !== item.id);
      if (!saveState()) {
        dev.toDevice = prev;
        renderOutbox();
        break;
      }
      renderOutbox();
      showToast("Discarded an invalid queued envelope.", "error");
      continue;
    }
    r.sent.add(item.id);
    const isCancelled = () => !r.sent?.has(item.id) ||
      !dev.toDevice.some((x) => x.id === item.id);
    let sentMsgId;
    try {
      sentMsgId = await r.conn.sendEnvelope(item.envelope, {
        msgId: item.msgId,
        shouldAbort: isCancelled,
      });
    } catch (err) {
      r.sent.delete(item.id);
      if (err?.cancelled) continue;
      if (err?.local) {
        showToast(`Cannot send queued envelope: ${err?.message || "invalid data"}.`, "error");
        break;
      }
      const conn = r.conn;
      if (conn) handleConnectionClosed(dev.id, conn);
      showToast(`Send failed: ${err?.message || "connection lost"}. Queued until reconnect.`, "error");
      break;
    }
    if (isCancelled()) {
      r.sent.delete(item.id);
      continue;
    }
    if (/^[0-9a-f]{16}$/.test(sentMsgId) && item.msgId !== sentMsgId) {
      item.msgId = sentMsgId;
      saveState();
    }
    /* No transport ACK means transient rejection (device queue full) or a
     * lost ACK; allow a retry after a delay. Duplicate deliveries are
     * ignored by the device's ciphertext replay check. */
    const retry = setTimeout(() => {
      r.ackTimers?.delete(item.id);
      r.sent?.delete(item.id);
      if (runtime.get(dev.id) === r && r.status === "connected" &&
          dev.toDevice.some((x) => x.id === item.id))
        flushOutbox(dev.id).catch(() => {});
    }, 8000);
    r.ackTimers.set(item.id, retry);
  }
  renderOutbox();
}

async function queueOutbound(deviceId, envelope) {
  const dev = findDevice(deviceId);
  if (!dev) return false;
  let msgId;
  try {
    msgId = bytesToHex(await sha512Short(utf8Encode(envelope)));
  } catch (e) {
    showToast(`Could not prepare envelope: ${e?.message || "hashing unavailable"}.`, "error");
    return false;
  }
  const item = { id: randomId(), msgId, envelope, ts: Date.now() };
  dev.toDevice.push(item);
  if (!saveState()) {
    dev.toDevice = dev.toDevice.filter((x) => x !== item);
    renderOutbox();
    return false;
  }
  renderOutbox();
  const r = runtime.get(deviceId);
  if (r?.status === "connected") {
    await flushOutbox(deviceId);
  } else {
    showToast("Device offline. Queued until it reconnects.");
  }
  return true;
}

async function requestDiagnostics(deviceId, silent = false) {
  const r = runtime.get(deviceId);
  if (!r?.conn || r.status !== "connected") {
    if (!silent) showToast("Connect the device to refresh diagnostics.", "error");
    renderDeviceTab();
    return;
  }
  try {
    await r.conn.sendEnvelope(DIAG_REQUEST);
  } catch {
    if (!silent) showToast("Diagnostics request failed.", "error");
  }
}

async function unpairDevice(deviceId) {
  const dev = findDevice(deviceId);
  if (!dev || unpairingDevices.has(deviceId)) return;
  unpairingDevices.add(deviceId);
  if (selectedDeviceId === deviceId) renderDeviceHeader(dev);
  const r = runtime.get(deviceId);
  try {
    const canNotify = r?.status === "connected" && r.conn && dev.paired && dev.token;
    let confirmed = false;
    if (canNotify) {
      try {
        confirmed = await new Promise((resolve) => {
          let timer = setTimeout(() => {
            if (pendingUnpairs.get(deviceId) === done)
              pendingUnpairs.delete(deviceId);
            resolve(false);
          }, 2000);
          const done = (ok) => {
            clearTimeout(timer);
            if (pendingUnpairs.get(deviceId) === done)
              pendingUnpairs.delete(deviceId);
            resolve(ok);
          };
          pendingUnpairs.set(deviceId, done);
          r.conn.sendEnvelope(buildUnpairEnvelope(state.host.id))
            .catch(() => done(false));
        });
      } catch { /* device offline or link failed */ }
    }
    const prevDevices = state.devices;
    const prevSelected = selectedDeviceId;
    state.devices = prevDevices.filter((d) => d.id !== deviceId);
    if (selectedDeviceId === deviceId) {
      selectedDeviceId = state.devices[0]?.id || null;
    }
    if (!saveState()) {
      state.devices = prevDevices;
      selectedDeviceId = prevSelected;
      state.selectedDeviceId = prevSelected;
      renderAll();
      showToast("Could not save the unpair in this browser. The device record was kept.", "error");
      return;
    }
    if (selectedDeviceId !== prevSelected) clearDeviceDrafts();
    if (fwAbortDrain && fwAbortDrain.deviceId === deviceId) {
      finishFwAbortDrain();
    }
    if (updateSession && updateSession.deviceId === deviceId &&
        !updateSession.done && !updateSession.failed) {
      failFirmwareUpdate(updateSession, "Device was unpaired during firmware update.");
    }
    if (r?.conn) {
      try { r.conn.close(); } catch {}
    }
    for (const timer of r?.ackTimers?.values() || []) clearTimeout(timer);
    r?.ackTimers?.clear();
    r?.sent?.clear();
    rejectPendingTotp(deviceId,
      "This device was unpaired before it confirmed the authenticator entry.");
    totpStatusByDevice.delete(deviceId);
    runtime.delete(deviceId);
    renderAll();
    showToast(confirmed
      ? "Unpaired from the OSM device."
      : (canNotify
        ? "Device did not confirm unpair; removed locally. Unpair this host on the OSM device too."
        : "Removed locally. Unpair this host on the OSM device too."));
  } finally {
    unpairingDevices.delete(deviceId);
    const remaining = findDevice(deviceId);
    if (remaining && selectedDeviceId === deviceId) renderDeviceHeader(remaining);
  }
}

function confirmUnpairDevice(dev) {
  if (!dev || unpairingDevices.has(dev.id)) return;
  const r = runtime.get(dev.id);
  const connected = r?.status === "connected" && r.conn && dev.paired && dev.token;
  showConfirm({
    title: `Unpair ${dev.name}?`,
    message: connected
      ? "This removes the pairing from this browser and asks the OSM device to forget this host. Queued ciphertext on this browser will be deleted."
      : "The device is offline, so this removes the pairing from this browser only. The OSM device will keep this host until you unpair it on the device. Queued ciphertext on this browser will be deleted.",
    confirmLabel: "Unpair device",
    danger: true,
    onConfirm: async () => {
      await unpairDevice(dev.id);
    },
  });
}

function confirmRemoveLocal(dev) {
  if (!dev) return;
  showConfirm({
    title: `Remove ${dev.name}?`,
    message: "The device is already unpaired. This deletes its local record and queued ciphertext.",
    confirmLabel: "Remove device",
    danger: true,
    onConfirm: async () => {
      const prevDevices = state.devices;
      const prevSelected = selectedDeviceId;
      state.devices = prevDevices.filter((d) => d.id !== dev.id);
      if (selectedDeviceId === dev.id) selectedDeviceId = state.devices[0]?.id || null;
      if (!saveState()) {
        state.devices = prevDevices;
        selectedDeviceId = prevSelected;
        state.selectedDeviceId = prevSelected;
        renderAll();
        return;
      }
      if (selectedDeviceId !== prevSelected) clearDeviceDrafts();
      rejectPendingTotp(dev.id,
        "This device was removed before it confirmed the authenticator entry.");
      totpStatusByDevice.delete(dev.id);
      runtime.delete(dev.id);
      renderAll();
    },
  });
}

/* ---- Host settings ---- */
function openHostSettings() {
  openModal({
    title: "This browser",
    icon: "i-settings", narrow: true,
    build: ({ body, actions, close }) => {
      const p = document.createElement("p");
      p.textContent = "The name below is shown on every OSM device you pair with. It helps identify which web app is sending a message.";
      body.appendChild(p);

      const field = document.createElement("div");
      field.className = "modal-field";
      const label = document.createElement("label");
      label.textContent = "Name on OSM devices";
      label.htmlFor = "host-name-input";
      const input = document.createElement("input");
      input.id = "host-name-input";
      input.maxLength = MAX_NAME_LEN;
      input.value = state.host.name;
      input.autocomplete = "off";
      const hint = document.createElement("span");
      hint.className = "field-hint";
      hint.textContent = "Up to 63 UTF-8 bytes. Synced to connected devices when saved.";
      field.append(label, input, hint);
      body.appendChild(field);

      const error = document.createElement("div");
      error.className = "modal-error";
      error.setAttribute("role", "alert");
      body.appendChild(error);
      input.addEventListener("input", () => { error.textContent = ""; });

      const idRow = document.createElement("div");
      idRow.className = "host-id-row";
      const idLabel = document.createElement("span");
      idLabel.textContent = "Host ID";
      const idCode = document.createElement("code");
      idCode.className = "mono";
      idCode.textContent = state.host.id;
      idRow.append(idLabel, idCode);
      body.appendChild(idRow);

      const cancel = makeButton("Cancel", { onClick: () => close() });
      const save = makeButton("Save name", {
        kind: "primary",
        onClick: () => {
          const name = input.value.trim();
          if (!isValidHostName(name)) {
            error.textContent = "Enter 1-63 UTF-8 bytes without control characters, quotes or backslashes.";
            input.focus();
            return;
          }
          const previousName = state.host.name;
          state.host.name = name;
          if (!saveState()) {
            state.host.name = previousName;
            error.textContent = "Could not save the browser name in this browser.";
            input.focus();
            return;
          }
          renderHostChip();
          const cur = currentDevice();
          if (cur) renderDeviceHeader(cur);
          close();
          for (const dev of state.devices) {
            const r = runtime.get(dev.id);
            if (r?.conn && r.status === "connected" && dev.paired && dev.token) {
              r.conn.sendEnvelope(`OSM:HOST_NAME:${b64urlEncode(name)}`).catch(() => {});
            }
          }
          showToast("Browser name updated.");
        },
      });
      actions.append(cancel, save);
      input.addEventListener("keydown", (e) => {
        if (e.key === "Enter") { e.preventDefault(); save.click(); }
      });
    },
  });
}


/* ---- Firmware update UI/flow ---- */
function fwSetNote(text, kind = "error") {
  el.fwNote.textContent = text || "";
  el.fwNote.classList.toggle("hidden", !text);
  el.fwNote.classList.toggle("error", kind !== "info");
  el.fwNote.classList.toggle("info", kind === "info");
}

function renderFirmwareLatest(dev) {
  const list = firmwarePackagesForDevice(
    fwManifestPackages, dev?.diag?.board, dev?.diag?.update_key);
  if (!list.length) {
    el.fwLatest.classList.add("hidden");
    el.fwReleaseSelect.replaceChildren();
    el.fwReleaseSelect.classList.add("hidden");
    fwSelectedFile = "";
    return;
  }
  if (!list.some((p) => p.file === fwSelectedFile)) fwSelectedFile = list[0].file;
  const selectedIdx = Math.max(0, list.findIndex((p) => p.file === fwSelectedFile));
  const pkg = list[selectedIdx];
  const releaseLabel = pkg.release || `v${pkg.version}`;
  const size = Number(pkg.size) || 0;
  el.fwLatestText.textContent =
    `${selectedIdx === 0 ? "Latest stable release" : "Selected stable release"} ` +
    `${releaseLabel} · v${pkg.version} (build ${pkg.build || "?"})` +
    (size ? ` · ${formatKilobytes(size)}` : "");
  const select = el.fwReleaseSelect;
  select.replaceChildren();
  if (list.length > 1) {
    list.forEach((p, idx) => {
      const option = document.createElement("option");
      option.value = p.file;
      const rel = p.release || `v${p.version}`;
      const date = typeof p.released_at === "string" && p.released_at.length >= 10
        ? ` · ${p.released_at.slice(0, 10)}` : "";
      option.textContent =
        `${idx === 0 ? "Latest · " : ""}${rel} · v${p.version} ` +
        `(build ${p.build || "?"})${date}`;
      select.appendChild(option);
    });
    select.value = pkg.file;
    select.classList.remove("hidden");
  } else {
    select.classList.add("hidden");
  }
  el.fwLatestBtn.dataset.file = pkg.file || "";
  el.fwLatestBtn.dataset.sha256 = typeof pkg.sha256 === "string" ? pkg.sha256 : "";
  el.fwLatestBtn.disabled = !!updateSession || !!fwAbortDrain;
  el.fwLatestBtn.textContent = selectedIdx === 0 ? "Use latest" : "Use selected";
  el.fwLatest.classList.remove("hidden");
}

async function loadFirmwareManifest(showErrors = false) {
  const seq = ++fwManifestSeq;
  try {
    const res = await fetch("./firmware/manifest.json", { cache: "no-store" });
    if (!res.ok) throw new Error("no catalog");
    const data = await res.json();
    const pkgs = normalizeFirmwareCatalog(data);
    if (seq !== fwManifestSeq) return;
    fwManifestPackages = pkgs.length ? pkgs : null;
    fwSelectedFile = "";
  } catch {
    if (seq !== fwManifestSeq) return;
    if (showErrors) {
      showToast("No stable firmware release catalog is available at this site.", "error");
    }
  }
  if (seq !== fwManifestSeq) return;
  renderFirmwareCard();
}

async function useLatestFirmware() {
  if (updateSession || fwAbortDrain) return;
  const file = el.fwLatestBtn.dataset.file || "";
  const expectedSha = (el.fwLatestBtn.dataset.sha256 || "").toLowerCase();
  if (!file) return;
  if (!isValidCatalogFile(file)) {
    showToast("Invalid firmware catalog file name.", "error");
    return;
  }
  if (!/^[0-9a-f]{64}$/.test(expectedSha)) {
    showToast("Invalid firmware catalog checksum.", "error");
    return;
  }
  /* Capture the catalog entry before the async download/refresh race so the
   * package's update-key/profile metadata cannot be lost mid-flight. */
  const meta = Array.isArray(fwManifestPackages)
    ? fwManifestPackages.find((p) => p.file === file) || null
    : null;
  const seq = ++fwSelectSeq;
  el.fwLatestBtn.disabled = true;
  try {
    const url = `./firmware/${file.split("/").map(encodeURIComponent).join("/")}`;
    const res = await fetch(url, { cache: "no-store" });
    if (!res.ok) throw new Error(`Could not download firmware (HTTP ${res.status}).`);
    const buf = await res.arrayBuffer();
    if (seq !== fwSelectSeq) return;
    if (buf.byteLength > 4 * 1024 * 1024) {
      throw new Error("Downloaded firmware file is too large.");
    }
    if (!globalThis.crypto?.subtle) throw new Error("WebCrypto unavailable for download verification.");
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", buf));
    if (seq !== fwSelectSeq) return;
    if (bytesToHex(digest) !== expectedSha) {
      throw new Error("Downloaded firmware does not match the catalog SHA-256.");
    }
    await selectFirmwareArrayBuffer(buf, file, seq, meta);
  } catch (e) {
    if (seq !== fwSelectSeq) return;
    fwFileError = e?.message || "Could not load latest firmware.";
    selectedFirmware = null;
    renderFirmwareCard();
    showToast(fwFileError, "error");
  } finally {
    if (seq === fwSelectSeq)
      el.fwLatestBtn.disabled = !!updateSession || !!fwAbortDrain;
  }
}

async function selectFirmwareArrayBuffer(buffer, name, seq, meta = null) {
  try {
    if (!buffer || buffer.byteLength < 256 || buffer.byteLength > 4 * 1024 * 1024) {
      throw new Error("Unsupported firmware file size.");
    }
    const pkg = await verifyFirmwarePackage(new Uint8Array(buffer));
    if (seq !== fwSelectSeq) return;
    selectedFirmware = { ...pkg, name: name || "update.osmfw" };
    if (meta) {
      selectedFirmware.profile = meta.profile;
      selectedFirmware.key = meta.key;
      selectedFirmware.release = meta.release;
    }
    fwFileError = "";
    renderFirmwareCard();
    showToast(`Selected firmware v${pkg.version} for ${pkg.board}. Image hash verified; signature is checked on the device after approval.`);
  } catch (e) {
    if (seq !== fwSelectSeq) return;
    selectedFirmware = null;
    fwFileError = e?.message || "Could not read firmware package.";
    renderFirmwareCard();
    showToast(fwFileError, "error");
  }
}

function renderFirmwareCard() {
  const dev = currentDevice();
  const r = dev ? runtime.get(dev.id) : null;
  const connected = !!(dev && r?.status === "connected" && r.conn);
  const diag = dev?.diag || null;
  renderFirmwareLatest(dev);
  el.fwFileName.textContent = selectedFirmware
    ? selectedFirmware.name
    : (fwFileError ? "No valid update file selected" : "No file selected");
  el.fwChooseBtn.disabled = !!updateSession || !!fwAbortDrain;
  if (!selectedFirmware) {
    el.fwInfo.classList.add("hidden");
    el.fwInfo.textContent = "";
    el.fwInstallBtn.disabled = true;
    fwSetNote(fwFileError || (updateSession
      ? "A firmware update is in progress."
      : (fwAbortDrain ? "Finishing previous update cancellation…" : "")));
    return;
  }
  const blockers = [];
  if (fwAbortDrain) blockers.push("Finishing previous update cancellation…");
  if (updateSession) blockers.push("A firmware update is already in progress.");
  if (!dev) {
    blockers.push("Select and connect an OSM device to install.");
  } else {
    if (!connected) blockers.push("Connect the OSM device to install the update.");
    if (!diag) blockers.push("Waiting for device diagnostics…");
    else {
      if (diag.ota_supported === 0) blockers.push("This OSM firmware does not support signed updates.");
      if (diag.locked === 1) blockers.push("Unlock the OSM device before installing.");
      if (diag.board && diag.board !== selectedFirmware.board) {
        blockers.push(`Package is for board ${selectedFirmware.board}, but the device is ${diag.board}.`);
      }
      if (selectedFirmware.key && diag.update_key &&
          selectedFirmware.key !== diag.update_key) {
        blockers.push(`Package is signed for the "${selectedFirmware.key}" update key, but this device uses "${diag.update_key}".`);
      }
    }
  }
  const lines = [
    `Package: v${selectedFirmware.version} · build ${selectedFirmware.build}`,
    `Board: ${selectedFirmware.board} · ${formatBytes(selectedFirmware.imageSize)}`,
    `Security version: ${selectedFirmware.secureVersion}`,
    `SHA-512: ${bytesToHex(selectedFirmware.imageSha512).slice(0, 24)}…`,
    "Signature: checked on the OSM device after approval",
  ];
  if (diag && diag.fw) {
    lines.push(`Device firmware: v${diag.fw}${diag.build ? ` (${diag.build})` : ""}`);
  }
  el.fwInfo.textContent = lines.join("\n");
  el.fwInfo.classList.remove("hidden");
  if (blockers.length) {
    fwSetNote(blockers.join(" "), "error");
    el.fwInstallBtn.disabled = true;
  } else {
    fwSetNote("", "error");
    el.fwInstallBtn.disabled = false;
  }
}

function setUpdateProgress(update, pct, status, detail) {
  if (!update) return;
  const p = Math.max(0, Math.min(100, Math.round(Number(pct) || 0)));
  if (update.statusEl && status != null) update.statusEl.textContent = status;
  if (update.detailEl && detail != null) update.detailEl.textContent = detail;
  if (update.pctEl) update.pctEl.textContent = `${p}%`;
  if (update.fillEl) update.fillEl.style.width = `${p}%`;
}

function finishFirmwareModal(update) {
  if (!update) return;
  if (update.beginTimer) clearTimeout(update.beginTimer);
  if (update.ackTimer) clearTimeout(update.ackTimer);
  update.beginTimer = null;
  update.ackTimer = null;
  const modal = update.modal;
  update.modal = null;
  if (modal) modal.close();
  if (updateSession === update) updateSession = null;
  renderFirmwareCard();
}

function noteLateFirmwareInstalled(version) {
  selectedFirmware = null;
  fwFileError = "";
  if (el.fwFile) el.fwFile.value = "";
  showToast(`Firmware ${version} installed on the device. Device restarting…`);
  renderFirmwareCard();
}

function failFirmwareUpdate(update, message) {
  if (!update || update.failed || update.done || update.completed) return;
  update.failed = true;
  update.completed = true;
  update.phase = "error";
  if (update.beginTimer) clearTimeout(update.beginTimer);
  if (update.ackTimer) clearTimeout(update.ackTimer);
  update.beginTimer = null;
  update.ackTimer = null;
  if (update.ackReject) {
    const reject = update.ackReject;
    update.ackReject = null;
    update.ackResolve = null;
    try { reject(new Error(message)); } catch { /* ignore */ }
  }
  if (update.statusEl) {
    update.statusEl.textContent = "Update failed";
    update.statusEl.classList.remove("ok");
    update.statusEl.classList.add("failed");
  }
  if (update.detailEl) update.detailEl.textContent = message || "Firmware update failed.";
  if (update.barEl) update.barEl.classList.add("failed");
  if (update.pctEl) update.pctEl.classList.add("hidden");
  if (update.cancelBtn) {
    update.cancelBtn.remove();
    update.cancelBtn = null;
  }
  if (!update.doneBtn && update.actionsEl) {
    update.doneBtn = makeButton("Close", {
      kind: "primary",
      onClick: () => finishFirmwareModal(update),
    });
    update.actionsEl.appendChild(update.doneBtn);
  }
  showToast(message || "Firmware update failed.", "error");
  renderFirmwareCard();
}

let fwAbortDrain = null;
let pendingFwAbort = Promise.resolve();

function finishFwAbortDrain(state = fwAbortDrain) {
  if (!state || fwAbortDrain !== state) return;
  fwAbortDrain = null;
  state.resolve();
  renderFirmwareCard();
}

function beginFwAbortDrain(deviceId, conn) {
  if (fwAbortDrain) finishFwAbortDrain();
  let resolve;
  const promise = new Promise((r) => { resolve = r; });
  const state = { deviceId, conn, resolve };
  /* Wait for the device's terminal abort response (or connection loss /
     replacement, which finishes the drain elsewhere). A fixed short timer
     could let a new update start while a slow preparing/erase abort reply is
     still in flight, letting the stale reply corrupt the next session. */
  fwAbortDrain = state;
  // Preserve pendingFwAbort as the drain promise for callers that await it.
  pendingFwAbort = promise;
  return state;
}

function abortFirmwareTransfer(update) {
  const conn = update?.conn;
  if (!conn || conn.closed || conn.disconnected) return false;
  let sent;
  try {
    sent = conn.sendEnvelope("OSM:FW_ABORT");
  } catch {
    return false;
  }
  const drain = beginFwAbortDrain(update.deviceId, conn);
  Promise.resolve(sent).catch(() => finishFwAbortDrain(drain));
  return true;
}

function cancelFirmwareUpdate(update) {
  if (!update || update.completed || update.failed || update.done) return;
  if (update.finalAck ||
      !["begin", "preparing", "uploading"].includes(update.phase)) return;
  update.completed = true;
  update.phase = "cancelled";
  if (update.beginTimer) clearTimeout(update.beginTimer);
  if (update.ackTimer) clearTimeout(update.ackTimer);
  update.beginTimer = null;
  update.ackTimer = null;
  if (update.ackReject) {
    const reject = update.ackReject;
    update.ackReject = null;
    update.ackResolve = null;
    try { reject(new Error("Firmware update cancelled.")); } catch { /* ignore */ }
  }
  abortFirmwareTransfer(update);
  finishFirmwareModal(update);
  showToast("Firmware update cancelled.");
}

function waitForFwAck(update, expected) {
  if (update.lastAck >= expected) return Promise.resolve();
  if (update.completed || update.failed) {
    return Promise.reject(new Error("Firmware update cancelled."));
  }
  return new Promise((resolve, reject) => {
    update.ackExpected = expected;
    update.ackResolve = () => {
      if (update.lastAck >= update.ackExpected) {
        if (update.ackTimer) clearTimeout(update.ackTimer);
        update.ackTimer = null;
        update.ackResolve = null;
        update.ackReject = null;
        resolve();
      }
    };
    update.ackReject = reject;
    update.ackTimer = setTimeout(() => {
      abortFirmwareTransfer(update);
      failFirmwareUpdate(update, "Timed out waiting for the OSM device to acknowledge firmware data.");
    }, 30000);
  });
}

async function uploadFirmwareStream(update) {
  try {
    await streamFirmwareImage({
      image: update.pkg.imageBytes,
      imageSize: update.pkg.imageSize,
      maxFrame: update.maxFrame,
      windowSize: update.windowSize,
      getAcked: () => update.lastAck,
      waitForAck: (expected) => waitForFwAck(update, expected),
      sendFrame: (frame) => update.conn.sendStream(frame),
      isStopped: () => update.failed || update.completed ||
        updateSession !== update,
      onProgress: (pct, sent, total) => {
        setUpdateProgress(update, pct, "Sending update…",
          `${formatKilobytes(sent)} of ${formatKilobytes(total)} sent.`);
      },
    });
    if (!update.failed && !update.completed && updateSession === update) {
      /* The final ACK means every byte is durable on the device; cancellation
       * is no longer safe (the device ignores FW_ABORT while verifying). */
      update.phase = "verifying";
      update.finalAck = true;
      if (update.cancelBtn) {
        update.cancelBtn.remove();
        update.cancelBtn = null;
      }
      setUpdateProgress(update, 100, "Verifying update on device…",
        "Waiting for the OSM device to verify hash, signature and image.");
    }
  } catch (e) {
    if (!update.failed && !update.completed && updateSession === update) {
      abortFirmwareTransfer(update);
      failFirmwareUpdate(update, e?.message || "Firmware transfer failed.");
    }
  }
}

function createFirmwareUpdateSession(dev, pkg) {
  const update = {
    deviceId: dev.id,
    conn: runtime.get(dev.id)?.conn || null,
    pkg,
    modal: null,
    statusEl: null,
    detailEl: null,
    pctEl: null,
    fillEl: null,
    barEl: null,
    actionsEl: null,
    cancelBtn: null,
    doneBtn: null,
    phase: "begin",
    maxFrame: 0,
    windowSize: 0,
    lastAck: 0,
    ackExpected: -1,
    ackResolve: null,
    ackReject: null,
    ackTimer: null,
    beginTimer: null,
    failed: false,
    done: false,
    completed: false,
    finalAck: false,
  };
  update.modal = openModal({
    title: "Firmware update",
    icon: "i-shield",
    narrow: true,
    dismissible: false,
    build: ({ body, actions }) => {
      const step = document.createElement("p");
      step.className = "fw-step";
      step.textContent = "Preparing update…";
      const detail = document.createElement("p");
      detail.className = "fw-detail";
      detail.textContent = `v${pkg.version} · ${pkg.board} · ${formatKilobytes(pkg.imageSize)}`;
      const progress = document.createElement("div");
      progress.className = "fw-progress";
      const fill = document.createElement("div");
      fill.className = "fw-progress-fill";
      progress.appendChild(fill);
      const pct = document.createElement("p");
      pct.className = "fw-detail";
      pct.textContent = "0%";
      body.append(step, detail, progress, pct);
      const cancel = makeButton("Cancel", {
        onClick: () => cancelFirmwareUpdate(update),
      });
      actions.appendChild(cancel);
      update.statusEl = step;
      update.detailEl = detail;
      update.pctEl = pct;
      update.fillEl = fill;
      update.barEl = progress;
      update.actionsEl = actions;
      update.cancelBtn = cancel;
    },
  });
  return update;
}

function installSelectedFirmware() {
  const dev = currentDevice();
  const pkg = selectedFirmware;
  if (!dev || !pkg || updateSession || fwAbortDrain) return;
  const r = runtime.get(dev.id);
  if (!r || r.status !== "connected" || !r.conn) {
    showToast("Connect the OSM device first.", "error");
    return;
  }
  const diag = dev.diag || {};
  if (diag.ota_supported === 0 || diag.locked === 1 ||
      (diag.board && diag.board !== pkg.board) ||
      (pkg.key && diag.update_key && pkg.key !== diag.update_key)) {
    renderFirmwareCard();
    showToast("Resolve the firmware update requirements first.", "error");
    return;
  }
  const update = createFirmwareUpdateSession(dev, pkg);
  updateSession = update;
  renderFirmwareCard();
  setUpdateProgress(update, 0, "Waiting for approval…",
    "Confirm the firmware update on the OSM device screen.");
  update.beginTimer = setTimeout(() => {
    failFirmwareUpdate(update,
      "Timed out waiting for the OSM device to accept the update request.");
  }, 130000);
  (async () => {
    try {
      await pendingFwAbort;
      if (updateSession !== update || update.failed || update.completed) return;
      await update.conn.sendEnvelope(`OSM:FW_BEGIN:${firmwareHeaderB64Url(pkg)}`);
    } catch (e) {
      failFirmwareUpdate(update, e?.message || "Could not send the update request.");
    }
  })();
}

function handleFirmwareEnvelope(deviceId, msg) {
  if (fwAbortDrain && fwAbortDrain.deviceId === deviceId) {
    /* A cancel sent while the last bytes were still in flight may race the
     * device leaving RECEIVING and entering verify/install, where FW_ABORT is
     * ignored. Keep draining until the transaction actually terminates so
     * stale verify/install/installed messages cannot leak into a new update,
     * and surface a late successful install or verification failure. */
    const terminal = msg.type === "fw_denied" || msg.type === "fw_error" ||
      msg.type === "fw_installed";
    if (terminal) {
      finishFwAbortDrain();
      if (msg.type === "fw_installed") {
        noteLateFirmwareInstalled(msg.version);
      } else if (msg.type === "fw_error") {
        if (msg.code !== "aborted")
          showToast(firmwareErrorMessage(msg.code), "error");
      } else if (msg.reason && msg.reason !== "cancelled") {
        showToast(firmwareDeniedMessage(msg.reason), "error");
      }
    }
    /* Drain every other firmware message from the cancelled transaction so
       nothing can leak into a later update session. */
    return;
  }
  const update = updateSession;
  if (!update || update.deviceId !== deviceId) {
    if (msg.type === "fw_installed") noteLateFirmwareInstalled(msg.version);
    else if (msg.type === "fw_error")
      showToast(firmwareErrorMessage(msg.code), "error");
    return;
  }
  if (update.failed || update.done || update.completed) return;
  if (msg.type === "fw_status") {
    if (msg.stage === "prompt") {
      if (update.phase !== "begin") return;
      setUpdateProgress(update, 0, "Waiting for approval…",
        "Confirm the firmware update on the OSM device screen.");
    } else if (msg.stage === "preparing") {
      if (update.phase !== "begin") return;
      update.phase = "preparing";
      setUpdateProgress(update, 0, "Preparing update…",
        "Preparing the inactive firmware slot. Do not power off.");
    } else if (msg.stage === "verifying") {
      if (update.phase !== "uploading" && update.phase !== "preparing" &&
          update.phase !== "verifying") return;
      update.phase = "verifying";
      if (update.cancelBtn) { update.cancelBtn.remove(); update.cancelBtn = null; }
      setUpdateProgress(update, 100, "Verifying update…",
        "Checking the image hash, signature and firmware metadata.");
    } else if (msg.stage === "installing") {
      if (update.phase !== "verifying") return;
      update.phase = "installing";
      if (update.cancelBtn) { update.cancelBtn.remove(); update.cancelBtn = null; }
      const pct = Number.isFinite(msg.value) ? msg.value : 0;
      setUpdateProgress(update, pct, "Installing update…",
        "Do not power off the OSM device.");
    }
    return;
  }
  if (msg.type === "fw_ready") {
    if (update.phase !== "begin" && update.phase !== "preparing") return;
    if (update.beginTimer) clearTimeout(update.beginTimer);
    update.beginTimer = null;
    if (Number(msg.imageSize) !== update.pkg.imageSize) {
      abortFirmwareTransfer(update);
      failFirmwareUpdate(update, "Device reported a different firmware image size.");
      return;
    }
    update.phase = "uploading";
    setUpdateProgress(update, 0, "Sending update…",
      `${formatKilobytes(0)} of ${formatKilobytes(update.pkg.imageSize)} sent.`);
    update.maxFrame = msg.maxFrame;
    update.windowSize = msg.windowSize;
    uploadFirmwareStream(update);
    return;
  }
  if (msg.type === "fw_ack") {
    if (update.phase !== "uploading") return;
    update.lastAck = Math.max(update.lastAck, msg.received);
    if (update.pkg && update.lastAck >= update.pkg.imageSize) {
      update.finalAck = true;
      if (update.cancelBtn) {
        update.cancelBtn.remove();
        update.cancelBtn = null;
      }
    }
    if (update.ackResolve) update.ackResolve();
    return;
  }
  if (msg.type === "fw_error") {
    failFirmwareUpdate(update, firmwareErrorMessage(msg.code));
    return;
  }
  if (msg.type === "fw_denied") {
    failFirmwareUpdate(update, firmwareDeniedMessage(msg.reason));
    return;
  }
  if (msg.type === "fw_installed") {
    if (msg.version !== update.pkg.version ||
        (msg.build && update.pkg.build && msg.build !== update.pkg.build)) {
      failFirmwareUpdate(update, "Device reported installed firmware that does not match the selected package.");
      return;
    }
    if (update.beginTimer) clearTimeout(update.beginTimer);
    if (update.ackTimer) clearTimeout(update.ackTimer);
    update.beginTimer = null;
    update.ackTimer = null;
    update.done = true;
    update.completed = true;
    update.phase = "installed";
    if (update.cancelBtn) { update.cancelBtn.remove(); update.cancelBtn = null; }
    setUpdateProgress(update, 100, "Update installed",
      `v${msg.version}${msg.build ? ` · build ${msg.build}` : ""}\nThe OSM device will restart to finish.`);
    if (update.statusEl) update.statusEl.classList.add("ok");
    if (!update.doneBtn && update.actionsEl) {
      update.doneBtn = makeButton("Done", {
        kind: "primary",
        onClick: () => finishFirmwareModal(update),
      });
      update.actionsEl.appendChild(update.doneBtn);
    }
    selectedFirmware = null;
    fwFileError = "";
    el.fwFile.value = "";
    showToast("Firmware installed. Device restarting…");
    renderFirmwareCard();
  }
}

/* ---- Authenticator provisioning ---- */
function totpErrorMessage(code) {
  switch (code) {
    case "locked": return "Unlock the OSM device before provisioning authenticator entries.";
    case "unauth": return "This browser is not authenticated with the OSM device. Pair or reconnect and try again.";
    case "bad_crypto": return "The OSM device could not verify this encrypted provisioning message.";
    case "invalid": return "The OSM device rejected the authenticator entry (invalid or unsupported fields).";
    case "full": return "The authenticator on the OSM device is full (16 entries).";
    case "storage": return "The OSM device could not save the entry to encrypted storage.";
    default: return `The OSM device rejected the authenticator entry (${code || "error"}).`;
  }
}

function setTotpStatus(text, isError = false, deviceId = selectedDeviceId) {
  const id = deviceId || selectedDeviceId;
  if (id) {
    if (text) totpStatusByDevice.set(id, { text: String(text), error: !!isError });
    else totpStatusByDevice.delete(id);
  }
  if (!id || id === selectedDeviceId) {
    const cur = id ? totpStatusByDevice.get(id) : null;
    el.totpStatus.textContent = cur?.text || "";
    el.totpStatus.style.color = cur?.error ? "var(--red)" : "";
  }
}

function clearDeviceDrafts() {
  pasteDraftRevision++;
  el.pasteInput.value = "";
  el.sendHint.classList.remove("error");
  el.sendHint.textContent = "";
  totpQrDecodeSeq++;
  el.totpQrStatus.textContent = "";
  el.totpQrStatus.style.color = "";
  el.totpInput.value = "";
  el.totpNameInput.value = "";
  el.totpIssuerInput.value = "";
  el.totpAccountInput.value = "";
  totpPreview = null;
  el.totpPreview.classList.add("hidden");
  showTotpError("");
  updateTotpSendButton();
}

function updateTotpSendButton() {
  const dev = currentDevice();
  const r = dev ? runtime.get(dev.id) : null;
  const connected = !!(dev && dev.paired && r?.status === "connected" && r.conn);
  const busy = !!(dev && totpBusy(dev.id));
  for (const node of [
    el.totpInput, el.totpNameInput, el.totpIssuerInput, el.totpAccountInput,
    el.totpAlgorithmSelect, el.totpDigitsSelect, el.totpPeriodInput,
    el.totpQrInput,
  ]) {
    if (node) node.disabled = busy;
  }
  if (el.totpDrop) {
    el.totpDrop.classList.toggle("disabled", busy);
    el.totpDrop.setAttribute("aria-disabled", busy ? "true" : "false");
  }
  el.totpSendBtn.disabled = !(totpPreview && connected && !busy);
  let title = "";
  if (!totpPreview) title = "Enter a valid otpauth URI or Base32 secret first";
  else if (!dev) title = "Select a paired device";
  else if (!dev.paired) title = "Pair this device first";
  else if (!connected) title = "Connect the device before provisioning";
  else if (busy) title = "Waiting for the OSM device response";
  el.totpSendBtn.title = title;
  const span = el.totpSendBtn.querySelector("span");
  if (span) span.textContent = busy ? "Sending…" : "Send to OSM device";
}

function showTotpError(message) {
  if (message) {
    el.totpError.textContent = message;
    el.totpError.classList.remove("hidden");
  } else {
    el.totpError.textContent = "";
    el.totpError.classList.add("hidden");
  }
}

function refreshTotpPreview() {
  const res = parseTotpInput({
    text: el.totpInput.value,
    name: el.totpNameInput.value,
    issuer: el.totpIssuerInput.value,
    account: el.totpAccountInput.value,
    algorithm: el.totpAlgorithmSelect.value || "SHA1",
    digits: el.totpDigitsSelect.value || "6",
    period: el.totpPeriodInput.value || "30",
  });
  if (!res.ok) {
    totpPreview = null;
    el.totpPreview.classList.add("hidden");
    showTotpError(el.totpInput.value.trim() ? res.error : "");
    updateTotpSendButton();
    return;
  }
  totpPreview = res.entry;
  showTotpError("");
  el.totpPreviewName.textContent = res.entry.title;
  el.totpPreviewIssuer.textContent = res.entry.issuer || "—";
  el.totpPreviewAccount.textContent = res.entry.account || "—";
  el.totpPreviewAlgorithm.textContent = res.entry.algorithm;
  el.totpPreviewDigits.textContent = String(res.entry.digits);
  el.totpPreviewPeriod.textContent = `${res.entry.period} s`;
  el.totpPreviewSecret.textContent = maskTotpSecret(res.entry);
  el.totpPreview.classList.remove("hidden");
  updateTotpSendButton();
}

function renderTotpPanel() {
  const cur = selectedDeviceId
    ? totpStatusByDevice.get(selectedDeviceId)
    : null;
  el.totpStatus.textContent = cur?.text || "";
  el.totpStatus.style.color = cur?.error ? "var(--red)" : "";
  updateTotpSendButton();
}

async function decodeQrImageFile(file) {
  if (!file || !String(file.type || "").startsWith("image/")) {
    throw new Error("Choose an image file containing a QR code.");
  }
  if (file.size > 8 * 1024 * 1024) {
    throw new Error("QR image is too large (maximum 8 MB).");
  }
  if (typeof globalThis.jsQR !== "function") {
    throw new Error("QR decoder is unavailable.");
  }
  let bitmap = null;
  let img = null;
  let url = "";
  try {
    if (typeof createImageBitmap === "function") {
      bitmap = await createImageBitmap(file);
    } else {
      url = URL.createObjectURL(file);
      img = new Image();
      await new Promise((resolve, reject) => {
        img.onload = resolve;
        img.onerror = () => reject(new Error("Could not read that image."));
        img.src = url;
      });
    }
    const source = bitmap || img;
    const sw = bitmap ? bitmap.width : img.naturalWidth;
    const sh = bitmap ? bitmap.height : img.naturalHeight;
    if (!sw || !sh) throw new Error("Image has no dimensions.");
    const maxDim = 1400;
    const scale = Math.min(1, maxDim / Math.max(sw, sh));
    const w = Math.max(1, Math.round(sw * scale));
    const h = Math.max(1, Math.round(sh * scale));
    const canvas = document.createElement("canvas");
    canvas.width = w;
    canvas.height = h;
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    if (!ctx) throw new Error("Could not create image decoder canvas.");
    ctx.fillStyle = "#fff";
    ctx.fillRect(0, 0, w, h);
    ctx.drawImage(source, 0, 0, w, h);
    const imageData = ctx.getImageData(0, 0, w, h);
    const result = globalThis.jsQR(imageData.data, w, h, { inversionAttempts: "attemptBoth" });
    if (!result || typeof result.data !== "string" || !result.data) {
      throw new Error("No QR code found in that image.");
    }
    return result.data;
  } finally {
    if (bitmap && typeof bitmap.close === "function") {
      try { bitmap.close(); } catch {}
    }
    if (url) URL.revokeObjectURL(url);
  }
}

async function handleTotpQrFile(file) {
  if (!file) return;
  const dev = currentDevice();
  if (dev && totpBusy(dev.id)) return;
  const seq = ++totpQrDecodeSeq;
  el.totpQrStatus.style.color = "";
  el.totpQrStatus.textContent = "Decoding QR image…";
  try {
    const text = await decodeQrImageFile(file);
    if (seq !== totpQrDecodeSeq) return;
    const busyDev = currentDevice();
    if (busyDev && totpBusy(busyDev.id)) {
      el.totpQrStatus.textContent = "QR scan ignored while sending.";
      el.totpQrStatus.style.color = "";
      return;
    }
    /* Validate the decoded text against the current form settings before
     * replacing an existing valid input. */
    const probe = parseTotpInput({
      text,
      name: el.totpNameInput.value,
      issuer: el.totpIssuerInput.value,
      account: el.totpAccountInput.value,
      algorithm: el.totpAlgorithmSelect.value || "SHA1",
      digits: el.totpDigitsSelect.value || "6",
      period: el.totpPeriodInput.value || "30",
    });
    if (!probe.ok) {
      const base = probe.error || "QR code did not contain a valid TOTP URI.";
      const existing = !!(el.totpInput.value.trim() || totpPreview);
      if (!existing) showTotpError(base);
      const msg = existing ? `${base} Existing input was left unchanged.` : base;
      el.totpQrStatus.textContent = msg;
      el.totpQrStatus.style.color = "var(--red)";
      showToast(msg, "error");
      return;
    }
    el.totpInput.value = text;
    refreshTotpPreview();
    el.totpQrStatus.textContent = "QR decoded — review the preview and send.";
    showToast("QR code decoded.");
  } catch (err) {
    if (seq !== totpQrDecodeSeq) return;
    const busyDev = currentDevice();
    if (busyDev && totpBusy(busyDev.id)) {
      el.totpQrStatus.textContent = "QR scan ignored while sending.";
      el.totpQrStatus.style.color = "";
      return;
    }
    const base = err?.message || "Could not decode QR image.";
    const existing = !!(el.totpInput.value.trim() || totpPreview);
    const msg = existing ? `${base} Existing input was left unchanged.` : base;
    el.totpQrStatus.textContent = msg;
    el.totpQrStatus.style.color = "var(--red)";
    showToast(msg, "error");
  }
}

function silentTotpError(message) {
  const err = new Error(message);
  err.silent = true;
  return err;
}

function rejectPendingTotp(deviceId, message) {
  const pending = pendingTotp.get(deviceId);
  totpSendTokens.delete(deviceId);
  if (pending) {
    clearTimeout(pending.timer);
    pendingTotp.delete(deviceId);
    pending.reject(silentTotpError(message));
  }
  updateTotpSendButton();
}

function handleTotpResponse(deviceId, msg) {
  const pending = pendingTotp.get(deviceId);
  if (pending) {
    clearTimeout(pending.timer);
    pendingTotp.delete(deviceId);
    totpSendTokens.delete(deviceId);
    updateTotpSendButton();
  }
  if (msg.type === "totp_ok") {
    if (pending) {
      pending.resolve({ entry: pending.entry, entryId: msg.entryId });
    } else {
      showToast(`Authenticator entry #${msg.entryId} saved on the OSM device.`);
    }
    return;
  }
  const message = totpErrorMessage(msg.code);
  if (pending) {
    pending.reject(new Error(message));
  } else {
    setTotpStatus(message, true, deviceId);
    showToast(message, "error");
  }
}

async function sendTotpProvision(dev, entry) {
  if (!dev || !dev.paired) {
    throw new Error("Pair this device before provisioning authenticator entries.");
  }
  const r = runtime.get(dev.id);
  if (!r || r.status !== "connected" || !r.conn) {
    throw new Error("Connect the OSM device before sending.");
  }
  const conn = r.conn;
  const envelope = await buildTotpProvisionEnvelope({
    totpKey: dev.totpKey,
    hostId: state.host.id,
    deviceId: dev.id,
    entry,
  });
  if (!dev.paired || runtime.get(dev.id) !== r ||
      r.status !== "connected" || r.conn !== conn) {
    throw silentTotpError(
      "Connection lost before the OSM device confirmed the entry.");
  }
  return new Promise((resolve, reject) => {
    const existing = pendingTotp.get(dev.id);
    if (existing) {
      clearTimeout(existing.timer);
      pendingTotp.delete(dev.id);
      existing.reject(silentTotpError("Superseded by a new provisioning request."));
    }
    const pending = { entry, resolve, reject, timer: null };
    pending.timer = setTimeout(() => {
      if (pendingTotp.get(dev.id) !== pending) return;
      pendingTotp.delete(dev.id);
      totpSendTokens.delete(dev.id);
      updateTotpSendButton();
      reject(new Error("Timed out waiting for the OSM device."));
    }, 15000);
    pendingTotp.set(dev.id, pending);
    const failSend = (err) => {
      if (pendingTotp.get(dev.id) !== pending) return;
      clearTimeout(pending.timer);
      pendingTotp.delete(dev.id);
      totpSendTokens.delete(dev.id);
      updateTotpSendButton();
      reject(new Error(err?.message || "Could not send provisioning envelope."));
    };
    try {
      conn.sendEnvelope(envelope).catch(failSend);
    } catch (err) {
      failSend(err);
    }
  });
}

async function onTotpSendClick() {
  const dev = currentDevice();
  if (!dev || !totpPreview || totpBusy(dev.id)) return;
  const r = runtime.get(dev.id);
  if (!dev.paired || !r?.conn || r.status !== "connected") {
    setTotpStatus("Connect a paired OSM device before sending.", true);
    updateTotpSendButton();
    return;
  }
  const entry = totpPreview;
  const targetId = dev.id;
  const token = {};
  totpSendTokens.set(targetId, token);
  setTotpStatus("Encrypting and sending to the OSM device…", false, targetId);
  updateTotpSendButton();
  try {
    const result = await sendTotpProvision(dev, entry);
    setTotpStatus(`Saved on device (entry #${result.entryId}).`, false,
                  targetId);
    showToast(`Authenticator entry #${result.entryId} saved on ${dev.name}.`);
  } catch (err) {
    // Connection close, unpair/removal, replacement and supersession already
    // update or clear the per-device status; do not let their pending-send
    // rejection microtask overwrite the parent-owned status or emit a toast.
    if (!err?.silent) {
      const message = err?.message || "Provisioning failed.";
      setTotpStatus(message, true, targetId);
      showToast(`${dev.name}: ${message}`, "error");
    }
  } finally {
    if (totpSendTokens.get(targetId) === token)
      totpSendTokens.delete(targetId);
    updateTotpSendButton();
  }
}

/* ---- Rendering ---- */
function renderHostChip() {
  el.hostNameChip.textContent = state.host.name;
  const first = Array.from(state.host.name.trim())[0] || "W";
  el.hostAvatar.textContent = first.toUpperCase();
}

function selectDevice(id, { queueAlways = false } = {}) {
  if (!findDevice(id)) return false;
  const changed = selectedDeviceId !== id;
  if (!changed) {
    if (queueAlways) activeTab = "queue";
    renderAll();
    return true;
  }
  const prevSelected = selectedDeviceId;
  const prevStateSelected = state.selectedDeviceId;
  const prevTab = activeTab;
  selectedDeviceId = id;
  state.selectedDeviceId = id;
  activeTab = "queue";
  if (!saveState()) {
    selectedDeviceId = prevSelected;
    state.selectedDeviceId = prevStateSelected;
    activeTab = prevTab;
    renderAll();
    return false;
  }
  clearDeviceDrafts();
  renderAll();
  return true;
}

function renderSidebarDevices() {
  el.deviceList.replaceChildren();
  if (state.devices.length === 0) {
    const empty = document.createElement("div");
    empty.className = "device-list-empty";
    empty.textContent = "No paired devices yet. Pair an OSM to get started.";
    el.deviceList.appendChild(empty);
    return;
  }
  for (const dev of state.devices) {
    const status = deviceStatus(dev);
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `device-item${dev.id === selectedDeviceId ? " selected" : ""}`;
    btn.dataset.deviceId = dev.id;
    btn.title = `${dev.name} (${dev.id})`;

    const dot = document.createElement("span");
    dot.className = `status-dot ${status}`;
    btn.appendChild(dot);

    const main = document.createElement("div");
    main.className = "device-item-main";
    const name = document.createElement("div");
    name.className = "device-item-name";
    name.textContent = dev.name;
    const sub = document.createElement("div");
    sub.className = "device-item-sub";
    const idTail = document.createElement("span");
    idTail.className = "mono";
    idTail.textContent = dev.id.replace(/^OSM-/, "");
    sub.appendChild(idTail);
    if (dev.bridgePort != null) {
      const tag = document.createElement("span");
      tag.textContent = `sim :${dev.bridgePort}`;
      sub.appendChild(tag);
    } else if (dev.usb) {
      const tag = document.createElement("span");
      tag.textContent = "usb";
      sub.appendChild(tag);
    } else if (status === "unpaired") {
      const tag = document.createElement("span");
      tag.textContent = "unpaired";
      sub.appendChild(tag);
    }
    main.append(name, sub);
    btn.appendChild(main);

    const count = dev.fromDevice?.length || 0;
    if (count > 0) {
      const badge = document.createElement("span");
      badge.className = "queue-badge";
      badge.textContent = count > 99 ? "99+" : String(count);
      btn.appendChild(badge);
    }
    el.deviceList.appendChild(btn);
  }
}

function renderSimPanel() {
  el.simPanel.classList.toggle("hidden", !bridge.available);
  if (!bridge.available) return;
  el.simCount.textContent = String(bridge.devices.length);
  el.simList.replaceChildren();
  if (bridge.devices.length === 0) {
    const empty = document.createElement("div");
    empty.className = "sim-empty";
    empty.textContent = "No simulators running on 19200-19209.";
    el.simList.appendChild(empty);
    return;
  }
  for (const sim of bridge.devices) {
    const row = document.createElement("div");
    row.className = "sim-row";
    const rec = state.devices.find((d) => d.bridgePort === sim.port);
    const label = document.createElement("span");
    label.textContent = rec ? rec.name : sim.label;
    const btn = makeButton(
      rec ? (deviceStatus(rec) === "connected" ? "Open" : rec.paired ? "Connect" : "Pair") : "Pair",
      {
        small: true,
        kind: rec ? "" : "primary",
        onClick: async () => {
          if (rec) {
            if (!selectDevice(rec.id, { queueAlways: true })) return;
            if (deviceStatus(rec) === "connected") return;
            if (rec.paired) await connectDevice(rec);
            else await repairDevice(rec);
          } else {
            await pairSimulator(sim.port);
          }
        },
      },
    );
    btn.dataset.simPort = String(sim.port);
    row.append(label, btn);
    el.simList.appendChild(row);
  }
}

function updateQueueBadge() {
  const dev = currentDevice();
  const count = dev?.fromDevice?.length || 0;
  el.queueCount.textContent = count > 99 ? "99+" : String(count);
  el.queueCount.classList.toggle("hidden", count === 0);
}

function renderBatteryChip(dev) {
  const d = dev?.diag;
  const valid = d && (d.battery_valid === 1 || d.battery_valid === true);
  if (!valid) {
    el.batteryChip.classList.add("hidden");
    return;
  }
  const pct = Math.max(0, Math.min(100, Number(d.battery_pct) || 0));
  const mv = Number(d.battery_mv) || 0;
  el.batteryChipText.textContent = `${pct}%`;
  el.batteryChip.title = mv > 0
    ? `OSM battery ${pct}% (${(mv / 1000).toFixed(2)} V)`
    : `OSM battery ${pct}%`;
  el.batteryChip.classList.remove("hidden", "low", "medium");
  if (pct <= 15) el.batteryChip.classList.add("low");
  else if (pct <= 35) el.batteryChip.classList.add("medium");
}

function renderSdChip(dev) {
  const d = dev?.diag;
  const mounted = d && (d.sd_mounted === 1 || d.sd_mounted === true);
  if (!mounted) {
    el.sdChip.classList.add("hidden");
    return;
  }
  const total = Math.max(0, Number(d.sd_total) || 0);
  const free = Math.max(0, Math.min(
    total || Number.MAX_SAFE_INTEGER, Number(d.sd_free) || 0));
  const detail = total > 0
    ? `${formatBytes(free)} free of ${formatBytes(total)}`
    : `${formatBytes(free)} free`;
  el.sdChip.title = `microSD mounted · ${detail}`;
  el.sdChip.setAttribute("aria-label", `microSD card mounted, ${detail}`);
  el.sdChip.classList.remove("hidden");
}

function renderDeviceHeader(dev) {
  const status = deviceStatus(dev);
  el.devName.textContent = dev.name;
  el.devId.textContent = `ID ${dev.id}`;
  renderSdChip(dev);
  renderBatteryChip(dev);
  const versionBits = [];
  if (dev.fw) versionBits.push(`v${dev.fw}`);
  if (dev.build) versionBits.push(`build ${dev.build}`);
  el.devVersion.textContent = versionBits.join(" · ");

  const stateLabels = {
    connected: "Connected",
    connecting: "Connecting…",
    offline: "Offline",
    unpaired: "Unpaired",
  };
  el.devState.textContent = stateLabels[status];
  el.devState.className = `pill ${status === "offline" ? "" : status}`;

  el.unpairedBanner.classList.toggle("hidden", dev.paired);
  el.devConnectBtn.classList.toggle("hidden", !dev.paired);
  if (status === "connected") {
    el.devConnectBtn.textContent = "Disconnect";
    el.devConnectBtn.disabled = false;
  } else if (status === "connecting") {
    el.devConnectBtn.textContent = "Connecting…";
    el.devConnectBtn.disabled = true;
  } else {
    el.devConnectBtn.textContent = "Connect";
    const transportReady = dev.bridgePort != null ||
      (dev.usb ? isWebSerialSupported() : isWebBluetoothSupported());
    el.devConnectBtn.disabled = !dev.paired || !transportReady;
  }
  const transportText = dev.bridgePort != null
    ? `Local simulator on port ${dev.bridgePort}.`
    : dev.usb
      ? `USB serial${dev.usbLabel ? ` (${dev.usbLabel})` : ""} via Web Serial.`
      : "Connected over Web Bluetooth.";
  el.pairingInfo.textContent = dev.paired
    ? `Paired with host "${state.host.name}" (${state.host.id.slice(0, 8)}…). ${transportText}`
    : "This device is not paired with this browser.";
  el.unpairBtn.disabled = !dev.paired || unpairingDevices.has(dev.id);
  el.unpairBtn.classList.toggle("hidden", !dev.paired);
}

function switchTab(tab) {
  activeTab = tab;
  switchTabVisualOnly(tab);
  if (tab === "totp") {
    renderTotpPanel();
  }
  if (tab === "device") {
    renderDeviceTab();
    const dev = currentDevice();
    const r = dev ? runtime.get(dev.id) : null;
    if (dev && r?.status === "connected" && (!dev.diag || Date.now() - (dev.diagUpdated || 0) > 15000)) {
      requestDiagnostics(dev.id, true);
    }
  }
}

function renderQueue() {
  const dev = currentDevice();
  el.queueList.replaceChildren();
  if (!dev) return;
  const items = dev.fromDevice || [];
  if (items.length === 0) {
    const empty = document.createElement("div");
    empty.className = "queue-empty";
    const strong = document.createElement("strong");
    strong.textContent = "No encrypted messages yet";
    const p = document.createElement("p");
    p.textContent = "Send a message on your OSM device. Its ciphertext will appear here tagged with the recipient.";
    empty.append(strong, p);
    el.queueList.appendChild(empty);
    return;
  }
  for (const item of items) {
    const card = document.createElement("article");
    card.className = "queue-card";
    card.dataset.itemId = item.id;

    const top = document.createElement("div");
    top.className = "queue-card-top";
    const group = document.createElement("div");
    group.className = "recipient-group";
    const pill = document.createElement("span");
    pill.className = `recipient-pill${item.kind === "key" ? " key" : ""}`;
    pill.textContent = item.recipient
      ? (item.kind === "key" ? `Key exchange for ${item.recipient}` : `For ${item.recipient}`)
      : (item.kind === "key" ? "Key exchange" : "No recipient tag");
    group.appendChild(pill);
    const kind = document.createElement("span");
    kind.className = "kind-tag";
    kind.textContent = item.kind === "key" ? "Key" : "Message";
    group.appendChild(kind);
    top.appendChild(group);
    const time = document.createElement("span");
    time.className = "queue-time";
    const d = new Date(item.ts);
    const sameDay = d.toDateString() === new Date().toDateString();
    time.textContent = sameDay
      ? d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
      : d.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
    top.appendChild(time);
    card.appendChild(top);

    const cipher = document.createElement("pre");
    cipher.className = "cipher-box";
    cipher.textContent = item.copyText;
    card.appendChild(cipher);

    const actions = document.createElement("div");
    actions.className = "queue-card-actions";
    const dismiss = makeButton("", {
      small: true, icon: "i-trash", title: "Remove from queue",
      onClick: () => {
        const devNow = currentDevice();
        if (!devNow) return;
        const prev = devNow.fromDevice;
        devNow.fromDevice = prev.filter((x) => x.id !== item.id);
        if (!saveState()) {
          devNow.fromDevice = prev;
          renderSidebarDevices();
          renderQueue();
          updateQueueBadge();
          return;
        }
        renderSidebarDevices();
        renderQueue();
        updateQueueBadge();
      },
    });
    const copy = makeButton("Copy", {
      small: true, kind: "primary", icon: "i-copy",
      onClick: async (ev) => {
        const btn = ev.currentTarget;
        const ok = await copyText(item.copyText);
        if (!ok) {
          showToast("Clipboard access was blocked by the browser.", "error");
          return;
        }
        btn.querySelector("span").textContent = "Copied";
        clearTimeout(btn._copyTimer);
        btn._copyTimer = setTimeout(() => {
          if (btn.isConnected) btn.querySelector("span").textContent = "Copy";
        }, 1600);
        showToast(item.recipient ? `Copied ciphertext for ${item.recipient}.` : "Copied ciphertext.");
      },
    });
    actions.append(dismiss, copy);
    card.appendChild(actions);
    el.queueList.appendChild(card);
  }
}

function renderOutbox() {
  const dev = currentDevice();
  if (!dev) return;
  const items = dev.toDevice || [];
  el.outboxSection.classList.toggle("hidden", items.length === 0);
  el.outboxList.replaceChildren();
  const r = runtime.get(dev.id);
  const connected = r?.status === "connected";
  for (const item of items) {
    const row = document.createElement("div");
    row.className = "outbox-item";
    const main = document.createElement("div");
    main.className = "outbox-main";
    const env = document.createElement("div");
    env.className = "outbox-envelope";
    env.textContent = item.envelope;
    const status = document.createElement("div");
    status.className = "outbox-status";
    status.textContent = connected
      ? (r.sent?.has(item.id) ? "Sending — waiting for device ACK…" : "Sending…")
      : "Queued until the device connects.";
    main.append(env, status);
    row.appendChild(main);
    const remove = makeButton("", {
      small: true, icon: "i-trash", title: "Discard queued envelope",
      onClick: () => {
        const devNow = currentDevice();
        if (!devNow) return;
        const prev = devNow.toDevice;
        devNow.toDevice = prev.filter((x) => x.id !== item.id);
        if (!saveState()) {
          devNow.toDevice = prev;
          renderOutbox();
          return;
        }
        const rNow = runtime.get(devNow.id);
        const timer = rNow?.ackTimers?.get(item.id);
        if (timer) clearTimeout(timer);
        rNow?.ackTimers?.delete(item.id);
        rNow?.sent?.delete(item.id);
        renderOutbox();
      },
    });
    row.appendChild(remove);
    el.outboxList.appendChild(row);
  }
  const sendHint = dev.paired
    ? (connected ? "Envelope is sent encrypted to the OSM device." : "Device offline — sending will queue until it reconnects.")
    : "Pair this device again before sending.";
  if (!el.sendHint.classList.contains("error")) el.sendHint.textContent = sendHint;
  el.sendBtn.disabled = !dev.paired || sendingDevices.has(dev.id);
}

function renderDeviceTab() {
  const dev = currentDevice();
  if (!dev) return;
  renderFirmwareCard();
  el.diagRefreshBtn.disabled = deviceStatus(dev) !== "connected";
  const d = dev.diag;
  if (!d) {
    el.diagEmpty.classList.remove("hidden");
    el.diagContent.classList.add("hidden");
    el.diagEmpty.textContent = deviceStatus(dev) === "connected"
      ? "Waiting for diagnostics from the device…"
      : "Connect to the device to query diagnostics.";
    return;
  }
  el.diagEmpty.classList.add("hidden");
  el.diagContent.classList.remove("hidden");
  el.diagSummary.replaceChildren();

  const addStat = (label, value, sub = "", mono = false) => {
    const card = document.createElement("div");
    card.className = "stat-card";
    const l = document.createElement("div");
    l.className = "stat-label";
    l.textContent = label;
    const v = document.createElement("div");
    v.className = `stat-value${mono ? " mono" : ""}`;
    v.textContent = value;
    card.append(l, v);
    if (sub) {
      const s = document.createElement("div");
      s.className = "stat-sub";
      s.textContent = sub;
      card.appendChild(s);
    }
    el.diagSummary.appendChild(card);
  };

  addStat("Firmware", `v${d.fw || "—"}`, d.built ? `Built ${d.built}` : "");
  addStat("Build", d.build || "—", "Git revision", true);
  addStat("Last reset", d.reset || "—");
  addStat("Uptime", formatUptime(d.uptime));
  addStat(
    "Internal heap",
    `${formatBytes(d.heap_free)} free`,
    `of ${formatBytes(d.heap_total)} · min ${formatBytes(d.heap_min)}`,
  );
  addStat(
    "PSRAM",
    d.psram_total ? `${formatBytes(d.psram_free)} free` : "Not present",
    d.psram_total ? `of ${formatBytes(d.psram_total)}` : "",
  );
  addStat(
    "Flash — app",
    d.app_total ? `${formatBytes(d.app_used)} / ${formatBytes(d.app_total)}` : "—",
    d.app_total ? "Running app partition" : "",
  );
  addStat(
    "Flash — storage",
    d.storage_total ? `${formatBytes(d.storage_used)} / ${formatBytes(d.storage_total)}` : "—",
    d.storage_total ? "LittleFS data partition" : "",
  );
  addStat(
    "Device lock",
    d.locked === 1 ? "Locked" : d.locked === 0 ? "Unlocked" : "—",
    "PIN vault / at-rest encryption",
  );
  if (d.crash_limit != null || d.safe_mode != null) {
    const crashCount = Math.max(0, Number(d.crash_count) || 0);
    const crashLimit = Math.max(1, Number(d.crash_limit) || 3);
    addStat(
      "Crash guard",
      `${crashCount} / ${crashLimit} resets`,
      d.safe_mode ? "Safe mode active" : "Clears after 30 s healthy boot",
    );
  }
  const sdKnown = d && (d.sd_mounted === 1 || d.sd_mounted === 0 ||
    d.sd_mounted === true || d.sd_mounted === false);
  const sdMounted = d && (d.sd_mounted === 1 || d.sd_mounted === true);
  const sdTotal = Math.max(0, Number(d.sd_total) || 0);
  const sdFree = Math.max(0, Math.min(
    sdTotal || Number.MAX_SAFE_INTEGER, Number(d.sd_free) || 0));
  const sdUsed = Math.max(0, sdTotal - sdFree);
  addStat(
    "microSD",
    sdMounted
      ? `${formatBytes(sdFree)} free`
      : sdKnown ? "Not mounted" : "—",
    sdMounted
      ? (sdTotal > 0
        ? `Mounted · ${formatBytes(sdUsed)} used / ${formatBytes(sdTotal)} · encrypted mirror`
        : "Mounted · encrypted message mirror")
      : sdKnown
        ? "Internal encrypted history in use"
        : "SD status not reported",
  );
  const batteryValid = d.battery_valid === 1 || d.battery_valid === true;
  addStat(
    "Battery",
    batteryValid ? `${Number(d.battery_pct) || 0}%` : "Not detected",
    batteryValid
      ? `${(Number(d.battery_mv || 0) / 1000).toFixed(2)} V · GPIO8 ADC`
      : "Battery sense on GPIO8",
  );

  el.diagTasks.replaceChildren();
  const tasks = (Array.isArray(d.tasks) ? d.tasks : [])
    .filter((t) => t && typeof t === "object" && !Array.isArray(t));
  if (tasks.length === 0) {
    const empty = document.createElement("div");
    empty.className = "task-empty";
    empty.textContent = "No task statistics reported.";
    el.diagTasks.appendChild(empty);
  } else {
    const head = document.createElement("div");
    head.className = "task-row head";
    for (const txt of ["Task", "Prio", "Min free stack"]) {
      const c = document.createElement("span");
      c.textContent = txt;
      head.appendChild(c);
    }
    el.diagTasks.appendChild(head);
    for (const t of tasks) {
      const row = document.createElement("div");
      row.className = "task-row";
      const name = document.createElement("span");
      name.className = "mono";
      name.textContent = t.name;
      const prio = document.createElement("span");
      prio.textContent = String(t.prio ?? "—");
      const stack = document.createElement("span");
      stack.className = "mono";
      if (t.stack_free > 0) {
        stack.textContent = t.stack_total > 0
          ? `${formatBytes(t.stack_free)} / ${formatBytes(t.stack_total)}`
          : formatBytes(t.stack_free);
      } else {
        stack.textContent = "—";
      }
      row.append(name, prio, stack);
      el.diagTasks.appendChild(row);
    }
  }
  el.diagUpdated.textContent = dev.diagUpdated
    ? `Updated ${new Date(dev.diagUpdated).toLocaleTimeString()}${deviceStatus(dev) === "connected" ? "" : " · device offline, showing last snapshot"}`
    : "";
}

function renderMain() {
  const dev = currentDevice();
  if (!dev) {
    renderSdChip(null);
    renderBatteryChip(null);
    el.emptyState.classList.remove("hidden");
    el.devicePanel.classList.add("hidden");
    return;
  }
  el.emptyState.classList.add("hidden");
  el.devicePanel.classList.remove("hidden");
  renderDeviceHeader(dev);
  updateQueueBadge();
  renderQueue();
  renderOutbox();
  renderDeviceTab();
  renderTotpPanel();
  switchTabVisualOnly(activeTab);
}

function switchTabVisualOnly(tab) {
  for (const [name, btn, panel] of [
    ["queue", el.tabQueue, el.panelQueue],
    ["send", el.tabSend, el.panelSend],
    ["totp", el.tabTotp, el.panelTotp],
    ["device", el.tabDevice, el.panelDevice],
  ]) {
    const active = name === tab;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
    panel.classList.toggle("active", active);
  }
}

function renderAll() {
  renderHostChip();
  renderSidebarDevices();
  renderSimPanel();
  renderMain();
  updateCompatibilityUI();
}

/* ---- Event wiring ---- */
el.pairBtn.addEventListener("click", pairNewBluetooth);
el.pairUsbBtn.addEventListener("click", pairNewUsb);
el.hostSettingsBtn.addEventListener("click", openHostSettings);
el.tabs.addEventListener("click", (e) => {
  const btn = e.target.closest(".tab");
  if (!btn) return;
  switchTab(btn.dataset.tab);
});
el.deviceList.addEventListener("click", (e) => {
  const item = e.target.closest(".device-item");
  if (!item) return;
  selectDevice(item.dataset.deviceId);
});
el.devConnectBtn.addEventListener("click", async () => {
  const dev = currentDevice();
  if (!dev) return;
  if (deviceStatus(dev) === "connected") disconnectDevice(dev);
  else await connectDevice(dev);
});
el.repairBtn.addEventListener("click", async () => {
  const dev = currentDevice();
  if (dev) await repairDevice(dev);
});
el.removeUnpairedBtn.addEventListener("click", () => {
  confirmRemoveLocal(currentDevice());
});
el.unpairBtn.addEventListener("click", () => confirmUnpairDevice(currentDevice()));
el.sendBtn.addEventListener("click", async () => {
  const dev = currentDevice();
  if (!dev || sendingDevices.has(dev.id)) return;
  const raw = el.pasteInput.value;
  const revision = pasteDraftRevision;
  const norm = normalizeOutboundPaste(raw);
  if (!norm.ok) {
    el.sendHint.textContent = norm.error;
    el.sendHint.classList.add("error");
    el.pasteInput.focus();
    return;
  }
  el.sendHint.classList.remove("error");
  sendingDevices.add(dev.id);
  renderOutbox();
  try {
    const queued = await queueOutbound(dev.id, norm.envelope);
    if (queued && selectedDeviceId === dev.id &&
        pasteDraftRevision === revision &&
        el.pasteInput.value === raw) {
      el.pasteInput.value = "";
      pasteDraftRevision++;
    }
  } finally {
    sendingDevices.delete(dev.id);
    if (selectedDeviceId === dev.id) renderOutbox();
  }
});
el.pasteInput.addEventListener("input", () => {
  pasteDraftRevision++;
  el.sendHint.classList.remove("error");
  const dev = currentDevice();
  if (!dev) return;
  const connected = deviceStatus(dev) === "connected";
  el.sendHint.textContent = dev.paired
    ? (connected ? "Envelope is sent encrypted to the OSM device." : "Device offline — sending will queue until it reconnects.")
    : "Pair this device again before sending.";
});
el.diagRefreshBtn.addEventListener("click", () => {
  const dev = currentDevice();
  if (dev) requestDiagnostics(dev.id, false);
});
el.fwCheckBtn.addEventListener("click", () => loadFirmwareManifest(true));
el.fwChooseBtn.addEventListener("click", () => {
  if (!updateSession) el.fwFile.click();
});
el.fwFile.addEventListener("change", async (e) => {
  const file = e.target.files && e.target.files[0];
  el.fwFile.value = "";
  if (!file) return;
  const seq = ++fwSelectSeq;
  try {
    if (file.size > 4 * 1024 * 1024) throw new Error("Firmware file is too large.");
    const buffer = await file.arrayBuffer();
    if (seq !== fwSelectSeq) return;
    await selectFirmwareArrayBuffer(buffer, file.name, seq);
  } catch (err) {
    if (seq !== fwSelectSeq) return;
    selectedFirmware = null;
    fwFileError = err?.message || "Could not read firmware file.";
    renderFirmwareCard();
    showToast(fwFileError, "error");
  }
});
el.fwInstallBtn.addEventListener("click", installSelectedFirmware);
el.fwLatestBtn.addEventListener("click", useLatestFirmware);
el.fwReleaseSelect.addEventListener("change", () => {
  fwSelectedFile = el.fwReleaseSelect.value;
  renderFirmwareLatest(currentDevice());
});

/* ---- Authenticator provisioning wiring ---- */
for (const node of [
  el.totpInput, el.totpNameInput, el.totpIssuerInput, el.totpAccountInput,
  el.totpAlgorithmSelect, el.totpDigitsSelect, el.totpPeriodInput,
]) {
  node.addEventListener("input", () => {
    totpQrDecodeSeq++;
    el.totpQrStatus.textContent = "";
    el.totpQrStatus.style.color = "";
    setTotpStatus("");
    refreshTotpPreview();
  });
  node.addEventListener("change", () => {
    totpQrDecodeSeq++;
    setTotpStatus("");
    refreshTotpPreview();
  });
}
refreshTotpPreview();
el.totpSendBtn.addEventListener("click", onTotpSendClick);
el.totpDrop.addEventListener("click", () => {
  const dev = currentDevice();
  if (dev && totpBusy(dev.id)) return;
  el.totpQrInput.click();
});
el.totpDrop.addEventListener("keydown", (e) => {
  if (e.key === "Enter" || e.key === " ") {
    e.preventDefault();
    const dev = currentDevice();
    if (dev && totpBusy(dev.id)) return;
    el.totpQrInput.click();
  }
});
for (const type of ["dragenter", "dragover"]) {
  el.totpDrop.addEventListener(type, (e) => {
    e.preventDefault();
    if (e.dataTransfer) e.dataTransfer.dropEffect = "copy";
    el.totpDrop.classList.add("dragover");
  });
}
el.totpDrop.addEventListener("dragleave", () => {
  el.totpDrop.classList.remove("dragover");
});
el.totpDrop.addEventListener("drop", (e) => {
  e.preventDefault();
  el.totpDrop.classList.remove("dragover");
  const dev = currentDevice();
  if (dev && totpBusy(dev.id)) return;
  const file = e.dataTransfer?.files?.[0];
  if (file) handleTotpQrFile(file);
});
for (const type of ["dragover", "drop"]) {
  window.addEventListener(type, (e) => {
    if (e.target instanceof Element && e.target.closest("#totp-drop")) return;
    e.preventDefault();
    if (type !== "drop" || activeTab !== "totp") return;
    const file = e.dataTransfer?.files?.[0];
    if (file) handleTotpQrFile(file);
  });
}
el.totpQrInput.addEventListener("change", () => {
  const file = el.totpQrInput.files?.[0];
  el.totpQrInput.value = "";
  if (file) handleTotpQrFile(file);
});
document.addEventListener("paste", (e) => {
  if (activeTab !== "totp" || !currentDevice()) return;
  const items = Array.from(e.clipboardData?.items || []);
  for (const item of items) {
    if (item.kind === "file" && String(item.type || "").startsWith("image/")) {
      const file = item.getAsFile();
      if (file) {
        e.preventDefault();
        handleTotpQrFile(file);
        break;
      }
    }
  }
});

/* ---- Offline shell (PWA) ---- */
function registerOfflineShell() {
  if (!("serviceWorker" in navigator)) return;
  try {
    navigator.serviceWorker.register("./sw.js", { updateViaCache: "none" })
      .catch(() => { /* Service workers unavailable; app still works online. */ });
  } catch {
    /* Insecure context or disabled storage; app still works online. */
  }
}

function closeAllConnectionsOnUnload() {
  for (const r of runtime.values()) {
    try { r.conn?.close(true); } catch { /* ignore */ }
  }
}
window.addEventListener("pagehide", closeAllConnectionsOnUnload);
window.addEventListener("beforeunload", closeAllConnectionsOnUnload);

/* ---- Boot ---- */
if (storageWarning) showToast(storageWarning, "error");
renderAll();
registerOfflineShell();
refreshBridge();
loadFirmwareManifest(false);
if (isLocalHost) {
  setInterval(refreshBridge, 2500);
}
setInterval(() => {
  const dev = currentDevice();
  if (!dev) return;
  const r = runtime.get(dev.id);
  if (r?.status === "connected" &&
      (!dev.diag || Date.now() - (dev.diagUpdated || 0) > 30000)) {
    requestDiagnostics(dev.id, true);
  }
}, 15000);
