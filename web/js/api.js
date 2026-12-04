/* Capiba PWA — Cliente HTTP JSON (autenticação por cookie HttpOnly same-origin ou cross-origin configurado) */

import { CAPIBA_RUNTIME_CONFIG } from "./runtime-config.js";

const API_BASE_STORAGE_KEY = "capiba_api_base_url";

export function normalizeApiBaseUrl(raw) {
  const trimmed = String(raw || "").trim();
  if (!trimmed) return "";
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return "";
    }
    return parsed.toString().replace(/\/+$/, "");
  } catch {
    return "";
  }
}

export function getApiBaseUrl() {
  try {
    const override = window.localStorage.getItem(API_BASE_STORAGE_KEY);
    const normalizedOverride = normalizeApiBaseUrl(override);
    if (normalizedOverride) return normalizedOverride;
  } catch {
    // Ignora falhas de acesso ao localStorage em contextos restritos
  }
  return normalizeApiBaseUrl(CAPIBA_RUNTIME_CONFIG?.apiBaseUrl);
}

export function resolveApiUrl(path) {
  const rawPath = String(path || "");
  if (/^https?:\/\//i.test(rawPath)) {
    return rawPath;
  }
  const base = getApiBaseUrl();
  if (!base) {
    return rawPath;
  }
  const suffix = rawPath.startsWith("/") ? rawPath : `/${rawPath}`;
  return `${base}${suffix}`;
}

export function getLocalPseudonymId() {
  const key = "capiba_citizen_token";
  let token = window.localStorage.getItem(key);
  if (!token) {
    const rand = Math.random().toString(36).slice(2, 10);
    token = `cidadao-recife-${Date.now().toString(36)}-${rand}`;
    window.localStorage.setItem(key, token);
  }
  return token;
}

export function buildApiHeaders(options = {}) {
  return {
    Accept: "application/json",
    ...(options.body ? { "Content-Type": "application/json" } : {}),
    ...(options.headers || {})
  };
}

export async function apiRequest(path, options = {}) {
  const targetUrl = resolveApiUrl(path);
  let isCrossOrigin = false;
  try {
    const resolved = new URL(targetUrl, window.location.href);
    isCrossOrigin = resolved.origin !== window.location.origin;
  } catch {
    isCrossOrigin = false;
  }

  const headers = buildApiHeaders(options);
  const fetchOptions = {
    method: options.method || "GET",
    credentials: options.credentials || (isCrossOrigin ? "include" : "same-origin"),
    headers,
    ...(options.body ? { body: JSON.stringify(options.body) } : {})
  };

  const response = await fetch(targetUrl, fetchOptions);
  const contentType = response.headers.get("content-type") || "";
  const data = contentType.includes("application/json")
    ? await response.json()
    : await response.text();

  if (!response.ok) {
    const err = new Error(
      typeof data === "object" && data && data.detail
        ? String(data.detail)
        : `Erro HTTP ${response.status}`
    );
    err.status = response.status;
    err.payload = data;
    throw err;
  }
  return data;
}
