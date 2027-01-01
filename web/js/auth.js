/**
 * tiddl-web — authentication module
 *
 * Implements the TIDAL device-code OAuth2 flow (TV client), the PKCE flow
 * (mobile client, stereo streams), token storage in
 * localStorage, and automatic token refresh.
 *
 * All HTTP calls now go through robustFetch (from http.js) so they have
 * proper timeouts, retry with back-off, and normalized error types.
 */

import { AUTH_URL, API_URL, getClientId, getClientSecret, proxied } from "./config.js";
import { robustFetch, AUTH_TIMEOUT_MS } from "./http.js";

const STORAGE_KEY = "tiddl_auth";

// ─── Storage helpers ───────────────────────────────────────────────────────

export function loadAuth() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

export function saveAuth(data) {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(data));
}

export function clearAuth() {
  localStorage.removeItem(STORAGE_KEY);
}

export function isLoggedIn() {
  const auth = loadAuth();
  return !!(auth && auth.token);
}

export function isTokenExpired(earlyExpireSecs = 60) {
  const auth = loadAuth();
  if (!auth || !auth.expires_at) return true;
  return Date.now() / 1000 >= auth.expires_at - earlyExpireSecs;
}

// ─── Custom error ─────────────────────────────────────────────────────────

/**
 * Wraps a Tidal auth HTTP error so callers get a proper Error with a stack
 * trace while still being able to inspect `.status` and `.error` (OAuth error
 * code such as "authorization_pending").
 */
class TidalAuthError extends Error {
  constructor(status, json) {
    super(json.error_description || json.error || `HTTP ${status}`);
    this.name = "TidalAuthError";
    this.status = status;
    // Copy all fields from the JSON response (e.g. error, error_description)
    Object.assign(this, json);
  }
}

// ─── HTTP helpers ──────────────────────────────────────────────────────────

/**
 * POST an application/x-www-form-urlencoded body through the CORS proxy.
 * Uses robustFetch so the call has a timeout and automatic retry.
 */
async function postFormRaw(url, params, extraHeaders = {}) {
  const body = new URLSearchParams(params).toString();
  const res  = await robustFetch(proxied(url), {
    method:  "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      ...extraHeaders,
    },
    body,
    credentials: "omit",
  }, { timeoutMs: AUTH_TIMEOUT_MS, retries: 2 });

  let json = {};
  try { json = await res.json(); } catch { /* malformed or empty response body */ }
  if (!res.ok) throw new TidalAuthError(res.status, json);
  return json;
}

async function postForm(url, params) {
  return postFormRaw(url, params);
}

async function postFormWithBasicAuth(url, params, clientId, clientSecret) {
  const credentials = btoa(`${clientId}:${clientSecret}`);
  return postFormRaw(url, params, { Authorization: `Basic ${credentials}` });
}

// ─── Device-code flow ─────────────────────────────────────────────────────

/**
 * Step 1 — request a device code.
 * Returns { deviceCode, userCode, verificationUri, verificationUriComplete, expiresIn, interval }
 */
export async function getDeviceAuth() {
  return postForm(`${AUTH_URL}/device_authorization`, {
    client_id: getClientId(),
    scope: "r_usr+w_usr+w_sub",
  });
}

/**
 * Step 2 — exchange device code for tokens.
 * Throws with .error === "authorization_pending" while user hasn't confirmed.
 */
export async function pollDeviceAuth(deviceCode) {
  return postFormWithBasicAuth(
    `${AUTH_URL}/token`,
    {
      client_id: getClientId(),
      device_code: deviceCode,
      grant_type: "urn:ietf:params:oauth:grant-type:device_code",
      scope: "r_usr+w_usr+w_sub",
    },
    getClientId(),
    getClientSecret()
  );
}

// ─── Mobile client (PKCE) flow ─────────────────────────────────────────────

/**
 * Tidal's Android hi-res client. Unlike the default TV client it does not
 * advertise Dolby Atmos support, so Tidal sends stereo streams to it. It is a
 * public client: it signs in with the PKCE authorization-code flow and has no
 * client secret.
 */
export const MOBILE_CLIENT_ID = "6BDSRdpK9hqEBTgU";
const MOBILE_REDIRECT_URI = "https://tidal.com/android/login/auth";
const MOBILE_LOGIN_URL = "https://login.tidal.com/authorize";
const PKCE_STORAGE_KEY = "tiddl_mobile_pkce";

function base64Url(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function randomBytes(n) {
  return crypto.getRandomValues(new Uint8Array(n));
}

/**
 * Step 1 — build the login.tidal.com URL for the mobile client and remember
 * the PKCE verifier for step 2.
 */
export async function getMobileLoginUrl() {
  const codeVerifier = base64Url(randomBytes(32));
  const challenge = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(codeVerifier)));
  const clientUniqueKey = Array.from(randomBytes(8), (b) => b.toString(16).padStart(2, "0")).join("");
  sessionStorage.setItem(PKCE_STORAGE_KEY, JSON.stringify({ codeVerifier, clientUniqueKey }));
  const params = new URLSearchParams({
    response_type: "code",
    redirect_uri: MOBILE_REDIRECT_URI,
    client_id: MOBILE_CLIENT_ID,
    lang: "EN",
    appMode: "android",
    client_unique_key: clientUniqueKey,
    code_challenge: base64Url(challenge),
    code_challenge_method: "S256",
    restrict_signup: "true",
  });
  return `${MOBILE_LOGIN_URL}?${params}`;
}

/**
 * Step 2 — exchange the code from the pasted redirect URL for tokens.
 * Accepts the full redirect URL or just the code.
 */
export async function completeMobileLogin(pasted) {
  const stored = JSON.parse(sessionStorage.getItem(PKCE_STORAGE_KEY) || "null");
  if (!stored) throw new Error("Start the mobile sign-in again — the login session was lost.");
  const text = String(pasted || "").trim();
  let code = text;
  try {
    code = new URL(text).searchParams.get("code") || "";
  } catch { /* not a URL — treat the text as the code itself */ }
  if (!code) throw new Error("No code found in the pasted address.");
  const json = await postForm(`${AUTH_URL}/token`, {
    code,
    client_id: MOBILE_CLIENT_ID,
    grant_type: "authorization_code",
    redirect_uri: MOBILE_REDIRECT_URI,
    scope: "r_usr+w_usr+w_sub",
    code_verifier: stored.codeVerifier,
    client_unique_key: stored.clientUniqueKey,
  });
  sessionStorage.removeItem(PKCE_STORAGE_KEY);
  return json;
}

// ─── Token refresh ─────────────────────────────────────────────────────────

export async function refreshToken() {
  const auth = loadAuth();
  if (!auth?.refresh_token) throw new Error("No refresh token stored");

  // Refresh with the client that issued the tokens.
  const json = auth.client === "mobile"
    ? await postForm(`${AUTH_URL}/token`, {
        client_id: MOBILE_CLIENT_ID,
        refresh_token: auth.refresh_token,
        grant_type: "refresh_token",
        scope: "r_usr+w_usr+w_sub",
      })
    : await postFormWithBasicAuth(
        `${AUTH_URL}/token`,
        {
          client_id: getClientId(),
          refresh_token: auth.refresh_token,
          grant_type: "refresh_token",
          scope: "r_usr+w_usr+w_sub",
        },
        getClientId(),
        getClientSecret()
      );

  const updated = {
    ...auth,
    token: json.access_token,
    expires_at: Math.floor(Date.now() / 1000) + json.expires_in,
  };
  saveAuth(updated);
  return updated;
}

// ─── Logout ────────────────────────────────────────────────────────────────

export async function logout() {
  const auth = loadAuth();
  if (auth?.token) {
    try {
      await robustFetch(proxied(`${API_URL}/logout`), {
        method:  "POST",
        headers: { Authorization: `Bearer ${auth.token}` },
      }, { timeoutMs: AUTH_TIMEOUT_MS, retries: 1 });
    } catch {
      /* best-effort */
    }
  }
  clearAuth();
}

// ─── Token accessor (auto-refresh) ─────────────────────────────────────────

export async function getValidToken() {
  if (!isLoggedIn()) return null;
  if (isTokenExpired()) {
    const updated = await refreshToken();
    return updated.token;
  }
  return loadAuth().token;
}
