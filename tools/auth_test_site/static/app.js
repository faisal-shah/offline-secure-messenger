/* Local OSM Auth Test Site frontend: password + TOTP + WebAuthn. */
const $ = (id) => document.getElementById(id);

const el = {
  signedOut: $("signed-out"),
  signedIn: $("signed-in"),
  sessionChip: $("session-chip"),
  registerForm: $("register-form"),
  registerStatus: $("register-status"),
  loginForm: $("login-form"),
  loginUsername: $("login-username"),
  loginPassword: $("login-password"),
  loginTotp: $("login-totp"),
  loginStatus: $("login-status"),
  loginKeyBtn: $("login-key-btn"),
  signedUser: $("signed-user"),
  accountSummary: $("account-summary"),
  logoutBtn: $("logout-btn"),
  totpSetup: $("totp-setup"),
  totpSecret: $("totp-secret"),
  totpUri: $("totp-uri"),
  totpConfirmForm: $("totp-confirm-form"),
  totpConfirmInput: $("totp-confirm-input"),
  totpStatus: $("totp-status"),
  totpEnabled: $("totp-enabled"),
  registerKeyBtn: $("register-webauthn-btn"),
  registerResidentKey: $("register-resident-key"),
  webauthnStatus: $("webauthn-status"),
  credentialList: $("credential-list"),
};

let currentUser = null;

function setStatus(node, text, kind = "") {
  node.textContent = text || "";
  node.classList.toggle("error", kind === "error");
  node.classList.toggle("ok", kind === "ok");
}

async function api(path, body) {
  const opts = { method: "GET", headers: { "Accept": "application/json" }, cache: "no-store" };
  if (body !== undefined) {
    opts.method = "POST";
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(path, opts);
  let data = null;
  try { data = await res.json(); } catch { /* ignore */ }
  if (!res.ok) {
    const err = new Error((data && data.error) || `Request failed (${res.status})`);
    err.status = res.status;
    throw err;
  }
  return data;
}

function b64urlToBuf(value) {
  if (typeof value !== "string") throw new Error("Invalid base64url field");
  const b64 = value.replace(/-/g, "+").replace(/_/g, "/") +
    "===".slice((value.length + 3) % 4);
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out.buffer;
}

function bufToB64url(value) {
  const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function webauthnSupported() {
  return !!(window.PublicKeyCredential && navigator.credentials &&
            typeof navigator.credentials.create === "function");
}

function friendlyError(err) {
  if (err?.name === "NotAllowedError") {
    return "Security key request was cancelled or timed out (or user presence was not confirmed).";
  }
  if (err?.name === "InvalidStateError") {
    return "That security key credential is already registered.";
  }
  if (err?.name === "SecurityError") {
    return "WebAuthn rejected this origin/RP ID. Open the site at http://localhost:<port>/.";
  }
  return err?.message || String(err);
}

function renderCredentials() {
  el.credentialList.replaceChildren();
  const creds = currentUser?.credentials || [];
  if (!creds.length) {
    const li = document.createElement("li");
    li.textContent = "No security keys registered.";
    el.credentialList.appendChild(li);
    return;
  }
  for (const c of creds) {
    const li = document.createElement("li");
    const kind = c.resident ? "discoverable FIDO2" : "non-discoverable U2F-style";
    li.textContent = `${c.id} (${kind}, sign count ${c.sign_count})`;
    el.credentialList.appendChild(li);
  }
}

async function loadTotpSetup() {
  if (!currentUser || currentUser.totp_enabled) return;
  try {
    const data = await api("/api/totp/setup");
    el.totpSecret.textContent = data.secret;
    el.totpUri.textContent = data.otpauth_uri;
    el.totpSetup.classList.remove("hidden");
  } catch (err) {
    setStatus(el.totpStatus, friendlyError(err), "error");
  }
}

function render() {
  const signed = !!currentUser;
  el.signedOut.classList.toggle("hidden", signed);
  el.signedIn.classList.toggle("hidden", !signed);
  el.sessionChip.textContent = signed ? `Signed in as ${currentUser.username}` : "Not signed in";
  if (!signed) return;
  el.signedUser.textContent = currentUser.username;
  el.accountSummary.textContent =
    `TOTP ${currentUser.totp_enabled ? "enabled" : "not enabled yet"} · ` +
    `${currentUser.credential_count} security key(s) registered`;
  el.totpEnabled.classList.toggle("hidden", !currentUser.totp_enabled);
  el.totpSetup.classList.toggle("hidden", currentUser.totp_enabled);
  if (!currentUser.totp_enabled) void loadTotpSetup();
  renderCredentials();
}

async function refreshMe() {
  try {
    const data = await api("/api/me");
    currentUser = data.user;
  } catch (err) {
    currentUser = null;
  }
  render();
}

el.registerForm.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  setStatus(el.registerStatus, "Creating account...");
  const fd = new FormData(el.registerForm);
  try {
    const data = await api("/api/register", {
      username: String(fd.get("username") || "").trim(),
      password: String(fd.get("password") || ""),
    });
    currentUser = data.user;
    el.registerForm.reset();
    setStatus(el.registerStatus, "Account created. Set up TOTP to finish.", "ok");
    render();
  } catch (err) {
    setStatus(el.registerStatus, err.message, "error");
  }
});

el.loginForm.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  setStatus(el.loginStatus, "Signing in...");
  try {
    const data = await api("/api/login/password", {
      username: el.loginUsername.value.trim(),
      password: el.loginPassword.value,
      code: el.loginTotp.value.trim(),
    });
    currentUser = data.user;
    el.loginPassword.value = "";
    el.loginTotp.value = "";
    setStatus(el.loginStatus, "Signed in with password.", "ok");
    render();
  } catch (err) {
    setStatus(el.loginStatus, err.message, "error");
  }
});

el.loginKeyBtn.addEventListener("click", async () => {
  if (!webauthnSupported()) {
    setStatus(el.loginStatus, "WebAuthn is unavailable in this browser.", "error");
    return;
  }
  setStatus(el.loginStatus, "Waiting for security key...");
  try {
    const username = el.loginUsername.value.trim();
    const options = await api("/api/webauthn/login/options",
      username ? { username } : {});
    const pk = options.publicKey;
    pk.challenge = b64urlToBuf(pk.challenge);
    pk.allowCredentials = (pk.allowCredentials || []).map((c) => ({
      type: "public-key", id: b64urlToBuf(c.id),
      transports: c.transports || undefined,
    }));
    const assertion = await navigator.credentials.get({ publicKey: pk });
    const response = assertion.response;
    const credential = {
      id: assertion.id,
      rawId: bufToB64url(assertion.rawId),
      type: assertion.type,
      response: {
        clientDataJSON: bufToB64url(response.clientDataJSON),
        authenticatorData: bufToB64url(response.authenticatorData),
        signature: bufToB64url(response.signature),
        userHandle: response.userHandle ? bufToB64url(response.userHandle) : undefined,
      },
    };
    const data = await api("/api/webauthn/login/verify", {
      flow_id: options.flow_id, credential,
    });
    currentUser = data.user;
    el.loginPassword.value = "";
    el.loginTotp.value = "";
    setStatus(el.loginStatus, "Signed in with security key.", "ok");
    render();
  } catch (err) {
    setStatus(el.loginStatus, friendlyError(err), "error");
  }
});

el.logoutBtn.addEventListener("click", async () => {
  try { await api("/api/logout", {}); } catch { /* ignore */ }
  currentUser = null;
  el.loginKeyBtn.disabled = false;
  setStatus(el.loginStatus, "Signed out.");
  render();
});

el.totpConfirmForm.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  setStatus(el.totpStatus, "Checking TOTP code...");
  try {
    const data = await api("/api/totp/confirm", {
      code: el.totpConfirmInput.value.trim(),
    });
    currentUser = data.user;
    el.totpConfirmInput.value = "";
    setStatus(el.totpStatus, "TOTP enabled.", "ok");
    render();
  } catch (err) {
    setStatus(el.totpStatus, err.message, "error");
  }
});

el.registerKeyBtn.addEventListener("click", async () => {
  if (!webauthnSupported()) {
    setStatus(el.webauthnStatus, "WebAuthn is unavailable in this browser.", "error");
    return;
  }
  el.registerKeyBtn.disabled = true;
  const resident = el.registerResidentKey.checked;
  setStatus(
    el.webauthnStatus,
    resident
      ? "Waiting for security key (tap/approve on device)..."
      : "Waiting for security key (non-discoverable; tap/approve on device)...",
  );
  try {
    const options = await api("/api/webauthn/register/options", {
      resident_key: resident,
    });
    const pk = options.publicKey;
    pk.challenge = b64urlToBuf(pk.challenge);
    pk.user.id = b64urlToBuf(pk.user.id);
    pk.excludeCredentials = (pk.excludeCredentials || []).map((c) => ({
      type: "public-key", id: b64urlToBuf(c.id),
      transports: c.transports || undefined,
    }));
    const credential = await navigator.credentials.create({ publicKey: pk });
    const response = credential.response;
    const payload = {
      flow_id: options.flow_id,
      credential: {
        id: credential.id,
        rawId: bufToB64url(credential.rawId),
        type: credential.type,
        response: {
          clientDataJSON: bufToB64url(response.clientDataJSON),
          attestationObject: bufToB64url(response.attestationObject),
          transports: response.getTransports ? response.getTransports() : [],
        },
      },
    };
    const data = await api("/api/webauthn/register/verify", payload);
    currentUser = data.user;
    setStatus(el.webauthnStatus, "Security key registered.", "ok");
    render();
  } catch (err) {
    setStatus(el.webauthnStatus, friendlyError(err), "error");
  } finally {
    el.registerKeyBtn.disabled = false;
  }
});

void refreshMe();
