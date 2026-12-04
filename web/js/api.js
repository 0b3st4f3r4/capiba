/* Capiba PWA — Cliente HTTP JSON + headers de autenticação e pseudônimo local */

import { state } from "./state.js";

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
  const headers = {
    Accept: "application/json",
    ...(options.body ? { "Content-Type": "application/json" } : {}),
    ...(options.headers || {})
  };
  if (state.authToken) {
    headers.Authorization = `Bearer ${state.authToken}`;
  }
  return headers;
}

export async function apiRequest(path, options = {}) {
  const headers = buildApiHeaders(options);
  const fetchOptions = {
    method: options.method || "GET",
    headers,
    ...(options.body ? { body: JSON.stringify(options.body) } : {})
  };

  const response = await fetch(path, fetchOptions);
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
