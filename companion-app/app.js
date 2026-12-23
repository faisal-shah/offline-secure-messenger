/* OSM Companion — static web app (Web Bluetooth + local simulator bridge). */
import {
  DIAG_REQUEST, b64urlEncode, buildHelloEnvelope, buildPairEnvelope,
  buildTimeSyncEnvelope, buildUnpairEnvelope, bytesToHex, formatBytes,
  formatUptime, isValidHostName, normalizeOutboundPaste, parseEnvelope,
  sha512Short, utf8Encode,
} from "./protocol.js";
import {
  LocalBridgeLink, OsmConnection, WebBluetoothLink,
  getPermittedBluetoothDevices, isWebBluetoothSupported, requestBluetoothDevice,
} from "./transports.js";

const STORAGE_KEY = "osm.companion.v1";
const MAX_NAME_LEN = 63;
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
  tabDevice: $("tab-device"),
  queueCount: $("queue-count"),
  panelQueue: $("panel-queue"),
  panelSend: $("panel-send"),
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
  pairingInfo: $("pairing-info"),
  unpairBtn: $("unpair-btn"),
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
    paired: true,
    btId: "",
    bridgePort: null,
    fw: "",
    build: "",
    lastSeen: null,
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
    if (!d || typeof d.id !== "string" || !/^OSM-[0-9A-Fa-f]{12}$/.test(d.id)) continue;
    const rec = { ...createDeviceRecord(d.id), ...d };
    rec.id = d.id;
    rec.name = typeof d.name === "string" && d.name ? d.name : d.id;
    rec.token = typeof d.token === "string" ? d.token : "";
    rec.btId = typeof d.btId === "string" ? d.btId : "";
    rec.bridgePort = Number.isInteger(d.bridgePort) &&
      d.bridgePort >= 19200 && d.bridgePort <= 19209 ? d.bridgePort : null;
    rec.paired = d.paired !== false && /^[0-9a-f]{32}$/.test(rec.token);
    rec.fw = typeof d.fw === "string" ? d.fw : "";
    rec.build = typeof d.build === "string" ? d.build : "";
    rec.lastSeen = typeof d.lastSeen === "number" ? d.lastSeen : null;
    rec.diag = d.diag && typeof d.diag === "object" && !Array.isArray(d.diag) ? d.diag : null;
    rec.diagUpdated = typeof d.diagUpdated === "number" ? d.diagUpdated : null;
    rec.fromDevice = Array.isArray(d.fromDevice)
      ? d.fromDevice.filter((item) => item && typeof item === "object" &&
          typeof item.id === "string" && typeof item.copyText === "string")
          .map((item) => ({
            ...item,
            kind: item.kind === "key" ? "key" : "msg",
            recipient: typeof item.recipient === "string" ? item.recipient : "",
            msgId: typeof item.msgId === "string" ? item.msgId : "",
            preview: typeof item.preview === "string" ? item.preview : "",
            ts: typeof item.ts === "number" ? item.ts : Date.now(),
          }))
      : [];
    rec.toDevice = Array.isArray(d.toDevice)
      ? d.toDevice.filter((item) => item && typeof item === "object" &&
          typeof item.id === "string" && typeof item.envelope === "string")
          .map((item) => ({
            ...item,
            msgId: typeof item.msgId === "string" ? item.msgId : "",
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

function loadState() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (parsed && parsed.version === 1 && parsed.host) return normalizeState(parsed);
    }
  } catch {
    /* Corrupt or unavailable storage: start fresh. */
  }
  const fresh = {
    version: 1,
    host: { id: randomId(), name: "Web App" },
    devices: [],
    selectedDeviceId: null,
  };
  try { localStorage.setItem(STORAGE_KEY, JSON.stringify(fresh)); } catch {}
  return fresh;
}

let state = loadState();
let selectedDeviceId = state.selectedDeviceId;
let activeTab = "queue";

function saveState() {
  state.selectedDeviceId = selectedDeviceId;
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
  } catch (e) {
    showToast(`Could not save local data: ${e.message}`, "error");
  }
}

function findDevice(id) {
  return state.devices.find((d) => d.id === id) || null;
}

function currentDevice() {
  return selectedDeviceId ? findDevice(selectedDeviceId) : null;
}

/* ---- Runtime connection state ---- */
const runtime = new Map(); // deviceId -> { conn, link, status, sent:Set }

function getRuntime(id) {
  let r = runtime.get(id);
  if (!r) {
    r = { conn: null, link: null, status: "disconnected", sent: new Set() };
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

async function refreshBridge() {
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
  el.unsupportedBanner.classList.toggle("hidden", bt || bridge.available);
  el.modePill.classList.toggle("hidden", !bridge.available);
  el.pairBtn.disabled = !bt;
  el.pairBtn.title = bt ? "Pair a device over Web Bluetooth" : "Web Bluetooth is unavailable in this browser";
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
let activeModal = null;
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
    if (activeModal?.overlay === overlay) activeModal = null;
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
  activeModal = modal;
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

function closeActiveModal() {
  if (activeModal) activeModal.close();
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

function performPairing({ link, mode, existing = null, label, btId = null, bridgePort = null }) {
  if (currentHandshake) {
    return Promise.reject(new Error("Another pairing is already in progress."));
  }
  return new Promise((resolve, reject) => {
    let settled = false;
    let timer = null;
    let conn = null;
    let deviceId = null;
    let modal = null;
    const handshakeId = ++handshakeSeq;

    const fail = (message) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (currentHandshake?.id === handshakeId) currentHandshake = null;
      try { conn?.close(); } catch {}
      modal?.close(false);
      reject(new Error(message));
    };

    const onEnvelope = (text, msgId) => {
      const msg = parseEnvelope(text);
      if (!settled) {
        if (msg.type === "pair_ok") return finishPair(msg);
        if (msg.type === "hello_ok") return finishHello(msg);
        if (msg.type === "pair_denied") {
          return fail(msg.reason === "locked"
            ? "The OSM device is locked. Unlock it on the device and try again."
            : "Pairing was denied on the OSM device.");
        }
        if (msg.type === "pair_full") return fail("The OSM already has the maximum of 8 paired hosts.");
        if (msg.type === "unpaired") {
          return fail(msg.reason === "unknown"
            ? "The OSM no longer recognizes this browser. Pair again."
            : "The OSM unpaired this browser.");
        }
        return;
      }
      if (deviceId) handleEnvelope(deviceId, conn, msg, msgId);
    };

    const finishSuccess = (dev) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (currentHandshake?.id === handshakeId) currentHandshake = null;
      deviceId = dev.id;
      const old = runtime.get(dev.id);
      if (old?.conn && old.conn !== conn) {
        try { old.conn.close(); } catch {}
      }
      runtime.set(dev.id, { conn, link, status: "connected", sent: new Set() });
      if (!selectedDeviceId || !findDevice(selectedDeviceId)) selectedDeviceId = dev.id;
      saveState();
      modal?.close(false);
      renderAll();
      setTimeout(async () => {
        if (runtime.get(dev.id)?.conn !== conn) return;
        try { await conn.sendEnvelope(buildTimeSyncEnvelope()); } catch {}
        try { await flushOutbox(dev.id); } catch {}
        try { await requestDiagnostics(dev.id, true); } catch {}
      }, 0);
      resolve(dev);
    };

    const finishPair = (msg) => {
      if (settled) return;
      let dev = findDevice(msg.deviceId);
      if (!dev) {
        dev = createDeviceRecord(msg.deviceId);
        state.devices.push(dev);
      }
      dev.name = msg.deviceName || dev.name || msg.deviceId;
      dev.token = msg.token;
      dev.paired = true;
      dev.fw = msg.version || dev.fw || "";
      dev.build = msg.buildId || dev.build || "";
      if (btId) dev.btId = btId;
      if (bridgePort != null) dev.bridgePort = bridgePort;
      dev.lastSeen = Date.now();
      finishSuccess(dev);
    };

    const finishHello = (msg) => {
      if (settled) return;
      let dev = findDevice(msg.deviceId) || existing;
      if (!dev) return fail("Unexpected response from the device.");
      if (existing && dev.id !== existing.id) {
        return fail("Connected to a different OSM device.");
      }
      dev.name = validDeviceName(msg.deviceName, dev.name || dev.id);
      dev.fw = msg.version || dev.fw || "";
      dev.build = msg.buildId || dev.build || "";
      dev.paired = true;
      dev.lastSeen = Date.now();
      if (btId) dev.btId = btId;
      if (bridgePort != null) dev.bridgePort = bridgePort;
      finishSuccess(dev);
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
            if (!settled) return fail("Connection closed before pairing completed.");
            if (deviceId) handleConnectionClosed(deviceId, conn);
          },
        });
        await link.connect();
        if (settled) return;
        const envelope = mode === "pair"
          ? buildPairEnvelope(state.host.id, state.host.name)
          : buildHelloEnvelope(state.host.id, existing.token, state.host.name);
        await conn.sendEnvelope(envelope);
      } catch (e) {
        if (!settled) fail(e?.message || "Connection failed.");
      }
    })();
  });
}

function reportPairingError(e) {
  if (!e) return;
  if (e.name === "NotFoundError") return; // chooser dismissed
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
    btDevice = await requestBluetoothDevice();
  } catch (e) {
    reportPairingError(e);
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
    if (dev.bridgePort != null) {
      const label = `OSM simulator :${dev.bridgePort}`;
      await performPairing({
        link: new LocalBridgeLink(dev.bridgePort, label),
        mode: "pair", existing: dev, label, bridgePort: dev.bridgePort,
      });
    } else {
      let btDevice = null;
      if (dev.btId && isWebBluetoothSupported()) {
        const permitted = await getPermittedBluetoothDevices();
        btDevice = permitted.find((d) => d.id === dev.btId) || null;
      }
      if (!btDevice) {
        if (!isWebBluetoothSupported()) throw new Error("Web Bluetooth is not available.");
        btDevice = await requestBluetoothDevice();
      }
      await performPairing({
        link: new WebBluetoothLink(btDevice),
        mode: "pair", existing: dev,
        label: btDevice.name || dev.name, btId: btDevice.id,
      });
    }
    showToast(`Paired with ${dev.name}.`);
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
    } else {
      let btDevice = null;
      if (dev.btId) {
        const permitted = await getPermittedBluetoothDevices();
        btDevice = permitted.find((d) => d.id === dev.btId) || null;
      }
      if (!btDevice) {
        if (!isWebBluetoothSupported()) throw new Error("Web Bluetooth is not available in this browser.");
        btDevice = await requestBluetoothDevice();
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
    handleConnectionClosed(dev.id, conn);
  } else if (r) {
    r.status = "disconnected";
    renderAll();
  }
}

function handleConnectionClosed(deviceId, conn) {
  const r = runtime.get(deviceId);
  if (!r) return;
  if (conn && r.conn && r.conn !== conn) return;
  if (conn) {
    try { conn.close(); } catch { /* already closed */ }
  }
  r.conn = null;
  r.link = null;
  r.status = "disconnected";
  r.sent?.clear();
  renderAll();
}

/* ---- Envelope handling ---- */
function handleEnvelope(deviceId, conn, msg, msgId) {
  const dev = findDevice(deviceId);
  if (!dev) return;
  const r = runtime.get(deviceId);
  if (r && conn && r.conn && r.conn !== conn) return;

  switch (msg.type) {
    case "data": {
      if (!Array.isArray(dev.fromDevice)) dev.fromDevice = [];
      if (msgId && dev.fromDevice.some((item) => item.msgId === msgId)) return;
      dev.fromDevice.unshift({
        id: randomId(),
        msgId: msgId || "",
        kind: msg.kind,
        recipient: msg.recipient || "",
        copyText: msg.copyText,
        preview: msg.body.slice(0, 140),
        ts: Date.now(),
      });
      saveState();
      renderSidebarDevices();
      renderQueue();
      updateQueueBadge();
      if (selectedDeviceId === deviceId) {
        const what = msg.kind === "key" ? "Key exchange" : "Message";
        showToast(msg.recipient ? `${what} for ${msg.recipient} received.` : `${what} received.`);
      }
      break;
    }
    case "device_name": {
      const nextName = validDeviceName(msg.name, dev.name);
      if (nextName === dev.name && msg.name !== nextName) break;
      dev.name = nextName;
      saveState();
      renderAll();
      showToast(`Device renamed to ${dev.name}.`);
      break;
    }
    case "hello_ok":
      dev.name = validDeviceName(msg.deviceName, dev.name);
      if (msg.version) dev.fw = msg.version;
      if (msg.buildId) dev.build = msg.buildId;
      dev.paired = true;
      saveState();
      renderAll();
      break;
    case "diag":
      if (!msg.data || typeof msg.data !== "object" || Array.isArray(msg.data)) break;
      dev.diag = msg.data;
      dev.diagUpdated = Date.now();
      saveState();
      if (selectedDeviceId === deviceId) {
        renderDeviceHeader(dev);
        if (activeTab === "device") renderDeviceTab();
      }
      break;
    case "unpaired":
      /* "ok" confirms this browser's own unpair request; unpairDevice()
       * removes the local record and reports success itself. */
      if (msg.reason === "ok") break;
      markUnpaired(deviceId, msg.reason);
      break;
    case "pair_denied":
    case "pair_full":
    case "pair_ok":
      break;
    default:
      break;
  }
}

function markUnpaired(deviceId, reason) {
  const dev = findDevice(deviceId);
  if (!dev) return;
  dev.paired = false;
  dev.token = "";
  saveState();
  const r = runtime.get(deviceId);
  if (r?.conn) {
    const conn = r.conn;
    r.conn = null;
    r.link = null;
    r.status = "disconnected";
    try { conn.close(); } catch {}
  }
  renderAll();
  showToast(reason === "removed"
    ? "Unpaired on the OSM device."
    : "The OSM no longer recognizes this browser.", "error");
}

function handleAck(deviceId, msgId) {
  const dev = findDevice(deviceId);
  if (!dev) return;
  const before = dev.toDevice.length;
  dev.toDevice = dev.toDevice.filter((item) => item.msgId !== msgId);
  if (dev.toDevice.length !== before) {
    saveState();
    renderOutbox();
  }
}

async function flushOutbox(deviceId) {
  const dev = findDevice(deviceId);
  const r = runtime.get(deviceId);
  if (!dev || !r?.conn || r.status !== "connected" || !dev.paired) return;
  if (!r.sent) r.sent = new Set();
  for (const item of [...dev.toDevice]) {
    if (r.sent.has(item.id)) continue;
    if (!dev.paired) break;
    r.sent.add(item.id);
    try {
      await r.conn.sendEnvelope(item.envelope);
    } catch (err) {
      r.sent.delete(item.id);
      const conn = r.conn;
      if (conn) handleConnectionClosed(dev.id, conn);
      showToast(`Send failed: ${err?.message || "connection lost"}. Queued until reconnect.`, "error");
      break;
    }
  }
  renderOutbox();
}

async function queueOutbound(deviceId, envelope) {
  const dev = findDevice(deviceId);
  if (!dev) return;
  const msgId = bytesToHex(await sha512Short(utf8Encode(envelope)));
  dev.toDevice.push({ id: randomId(), msgId, envelope, ts: Date.now() });
  saveState();
  renderOutbox();
  const r = runtime.get(deviceId);
  if (r?.status === "connected") {
    await flushOutbox(deviceId);
  } else {
    showToast("Device offline. Queued until it reconnects.");
  }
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
  if (!dev) return;
  const r = runtime.get(deviceId);
  const canNotify = r?.status === "connected" && r.conn && dev.paired && dev.token;
  let notified = false;
  if (canNotify) {
    try {
      await r.conn.sendEnvelope(buildUnpairEnvelope(state.host.id, dev.token));
      await new Promise((resolve) => setTimeout(resolve, 140));
      notified = true;
    } catch { /* device offline or link failed */ }
  }
  if (r?.conn) {
    try { r.conn.close(); } catch {}
  }
  runtime.delete(deviceId);
  state.devices = state.devices.filter((d) => d.id !== deviceId);
  if (selectedDeviceId === deviceId) {
    selectedDeviceId = state.devices[0]?.id || null;
  }
  saveState();
  renderAll();
  showToast(notified
    ? "Unpair request sent to the OSM device."
    : "Removed locally. Unpair this host on the OSM device too.");
}

function confirmUnpairDevice(dev) {
  if (!dev) return;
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
      state.devices = state.devices.filter((d) => d.id !== dev.id);
      if (selectedDeviceId === dev.id) selectedDeviceId = state.devices[0]?.id || null;
      runtime.delete(dev.id);
      saveState();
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
          state.host.name = name;
          saveState();
          renderHostChip();
          close();
          for (const dev of state.devices) {
            const r = runtime.get(dev.id);
            if (r?.conn && r.status === "connected" && dev.paired && dev.token) {
              r.conn.sendEnvelope(buildHelloEnvelope(state.host.id, dev.token, name)).catch(() => {});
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

/* ---- Rendering ---- */
function renderHostChip() {
  el.hostNameChip.textContent = state.host.name;
  const first = Array.from(state.host.name.trim())[0] || "W";
  el.hostAvatar.textContent = first.toUpperCase();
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
            selectedDeviceId = rec.id;
            activeTab = "queue";
            saveState();
            renderAll();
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
  const r = runtime.get(dev.id);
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
    el.devConnectBtn.disabled = !dev.paired || (dev.bridgePort == null && !isWebBluetoothSupported());
  }
  el.pairingInfo.textContent = dev.paired
    ? `Paired with host "${state.host.name}" (${state.host.id.slice(0, 8)}…). ` +
      (dev.bridgePort != null ? `Local simulator on port ${dev.bridgePort}.` : "Connected over Web Bluetooth.")
    : "This device is not paired with this browser.";
  el.unpairBtn.disabled = !dev.paired;
  el.unpairBtn.classList.toggle("hidden", !dev.paired);
  if (r && r.status === "connecting") el.devConnectBtn.textContent = "Connecting…";
}

function switchTab(tab) {
  activeTab = tab;
  for (const [name, btn, panel] of [
    ["queue", el.tabQueue, el.panelQueue],
    ["send", el.tabSend, el.panelSend],
    ["device", el.tabDevice, el.panelDevice],
  ]) {
    const active = name === tab;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
    panel.classList.toggle("active", active);
  }
  const dev = currentDevice();
  if (tab === "device") {
    renderDeviceTab();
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
        devNow.fromDevice = devNow.fromDevice.filter((x) => x.id !== item.id);
        saveState();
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
        devNow.toDevice = devNow.toDevice.filter((x) => x.id !== item.id);
        saveState();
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
  el.sendBtn.disabled = !dev.paired;
}

function renderDeviceTab() {
  const dev = currentDevice();
  if (!dev) return;
  renderDeviceHeader(dev);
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
  const items = dev.fromDevice || [];
  el.queueCount.textContent = items.length > 99 ? "99+" : String(items.length);
  el.queueCount.classList.toggle("hidden", items.length === 0);
  renderQueue();
  renderOutbox();
  renderDeviceTab();
  switchTabVisualOnly(activeTab);
  if (activeTab === "device") renderDeviceTab();
}

function switchTabVisualOnly(tab) {
  for (const [name, btn, panel] of [
    ["queue", el.tabQueue, el.panelQueue],
    ["send", el.tabSend, el.panelSend],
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
el.hostSettingsBtn.addEventListener("click", openHostSettings);
el.tabs.addEventListener("click", (e) => {
  const btn = e.target.closest(".tab");
  if (!btn) return;
  switchTab(btn.dataset.tab);
});
el.deviceList.addEventListener("click", (e) => {
  const item = e.target.closest(".device-item");
  if (!item) return;
  const id = item.dataset.deviceId;
  if (!findDevice(id)) return;
  const changed = selectedDeviceId !== id;
  selectedDeviceId = id;
  if (changed) {
    activeTab = "queue";
    el.pasteInput.value = "";
    el.sendHint.classList.remove("error");
    el.sendHint.textContent = "";
  }
  saveState();
  renderAll();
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
  if (!dev) return;
  const norm = normalizeOutboundPaste(el.pasteInput.value);
  if (!norm.ok) {
    el.sendHint.textContent = norm.error;
    el.sendHint.classList.add("error");
    el.pasteInput.focus();
    return;
  }
  el.sendHint.classList.remove("error");
  el.pasteInput.value = "";
  await queueOutbound(dev.id, norm.envelope);
});
el.pasteInput.addEventListener("input", () => {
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
el.queueList.addEventListener("click", () => { /* handled per-button */ });

function closeAllConnectionsOnUnload() {
  for (const r of runtime.values()) {
    try { r.conn?.close(true); } catch { /* ignore */ }
  }
}
window.addEventListener("pagehide", closeAllConnectionsOnUnload);
window.addEventListener("beforeunload", closeAllConnectionsOnUnload);

/* ---- Boot ---- */
renderAll();
refreshBridge();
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
