/* Capiba PWA — Resilient JSON HTTP client (same-origin HttpOnly cookie or configured cross-origin) */

import { CAPIBA_RUNTIME_CONFIG } from "./runtime-config.js";

const API_BASE_STORAGE_KEY = "capiba_api_base_url";
const slotControllers = new Map();
let runtimeJsonConfig = null;

export async function loadRuntimeConfigJson(url = "./runtime-config.json") {
  if (typeof fetch !== "function") return null;
  try {
    const resp = await fetch(url, { cache: "no-cache" });
    if (!resp || !resp.ok) return null;
    const data = await resp.json();
    if (!data || typeof data !== "object") return null;
    const apiBaseUrl =
      typeof data.apiBaseUrl === "string" ? normalizeApiBaseUrl(data.apiBaseUrl) : "";
    runtimeJsonConfig = { apiBaseUrl };
    return runtimeJsonConfig;
  } catch {
    return null;
  }
}

export class ApiClientError extends Error {
  constructor(message, { status = 0, kind = "server_error", payload = null, retryAfter = null } = {}) {
    super(message);
    this.name = "ApiClientError";
    this.status = status;
    this.kind = kind;
    this.payload = payload;
    this.retryAfter = retryAfter;
  }
}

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
    // Ignore localStorage access failures in restricted contexts
  }
  const jsonBase = normalizeApiBaseUrl(runtimeJsonConfig?.apiBaseUrl);
  if (jsonBase) return jsonBase;
  return normalizeApiBaseUrl(CAPIBA_RUNTIME_CONFIG?.apiBaseUrl);
}

export function setApiBaseUrlOverride(rawUrl) {
  const normalized = normalizeApiBaseUrl(rawUrl);
  try {
    if (normalized) {
      window.localStorage.setItem(API_BASE_STORAGE_KEY, normalized);
    } else {
      window.localStorage.removeItem(API_BASE_STORAGE_KEY);
    }
  } catch {
    // Optional storage
  }
  return normalized;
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
    const bytes = new Uint8Array(12);
    if (globalThis.crypto && typeof globalThis.crypto.getRandomValues === "function") {
      globalThis.crypto.getRandomValues(bytes);
    } else if (typeof globalThis.crypto?.randomUUID === "function") {
      token = `cidadao-br-${globalThis.crypto.randomUUID()}`;
      window.localStorage.setItem(key, token);
      return token;
    }
    const randHex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    token = `cidadao-br-${Date.now().toString(36)}-${randHex}`;
    window.localStorage.setItem(key, token);
  }
  return token;
}

export function clearLocalPseudonymId() {
  try {
    window.localStorage.removeItem("capiba_citizen_token");
  } catch {
    // Optional storage
  }
}

export function buildApiHeaders(options = {}) {
  return {
    Accept: "application/json",
    ...(options.body ? { "Content-Type": "application/json" } : {}),
    ...(options.headers || {})
  };
}

export function abortSlot(slotName) {
  if (!slotName) return;
  const prev = slotControllers.get(slotName);
  if (prev) {
    prev.abort();
    slotControllers.delete(slotName);
  }
}

export function createSlotSignal(slotName) {
  abortSlot(slotName);
  const controller = new AbortController();
  slotControllers.set(slotName, controller);
  return controller.signal;
}

function classifyHttpError(status, data, contentType, path) {
  if (status === 401) return "auth_required";
  if (status === 403) return "forbidden_territory";
  if (status === 422) return "privacy_blocked";
  if (status === 429) return "rate_limited";
  if (status === 503) return "offline";
  if ((status === 404 || status === 405) && String(path).startsWith("/api/") && !contentType.includes("application/json")) {
    return "static_no_api";
  }
  return "server_error";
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

  const timeoutMs = Number(options.timeoutMs || 12000);
  const controller = new AbortController();
  let timedOut = false;

  const externalSignal = options.signal;
  const onExternalAbort = () => controller.abort();
  if (externalSignal) {
    if (externalSignal.aborted) {
      throw new ApiClientError("Requisição cancelada.", { kind: "aborted" });
    }
    externalSignal.addEventListener("abort", onExternalAbort, { once: true });
  }

  const timer = window.setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);

  const headers = buildApiHeaders(options);
  const fetchOptions = {
    method: options.method || "GET",
    credentials: options.credentials || (isCrossOrigin ? "include" : "same-origin"),
    headers,
    signal: controller.signal,
    ...(options.body ? { body: JSON.stringify(options.body) } : {})
  };

  try {
    const response = await fetch(targetUrl, fetchOptions);
    const contentType = (response.headers.get("content-type") || "").toLowerCase();
    const isJson = contentType.includes("application/json");
    const data = isJson ? await response.json() : await response.text();

    if (response.ok && String(path).startsWith("/api/") && !isJson) {
      throw new ApiClientError("Servidor retornou HTML/texto em vez de JSON para rota de API.", {
        status: response.status,
        kind: "static_no_api",
        payload: data
      });
    }

    if (!response.ok) {
      const retryAfterRaw = response.headers.get("retry-after");
      const retryAfter = retryAfterRaw ? Number(retryAfterRaw) : null;
      const kind = classifyHttpError(response.status, data, contentType, path);
      const message =
        typeof data === "object" && data && data.detail
          ? String(data.detail)
          : kind === "static_no_api"
            ? "Modo estático sem servidor capiba-api conectado."
            : `Erro HTTP ${response.status}`;
      throw new ApiClientError(message, {
        status: response.status,
        kind,
        payload: data,
        retryAfter: Number.isFinite(retryAfter) ? retryAfter : null
      });
    }
    return data;
  } catch (err) {
    if (err instanceof ApiClientError) {
      throw err;
    }
    if (err?.name === "AbortError") {
      if (timedOut) {
        throw new ApiClientError("Tempo limite de conexão esgotado.", { kind: "timeout" });
      }
      throw new ApiClientError("Requisição cancelada.", { kind: "aborted" });
    }
    if (typeof navigator !== "undefined" && navigator.onLine === false) {
      throw new ApiClientError("Sem conexão com a internet.", { kind: "offline" });
    }
    throw new ApiClientError("Falha de rede ao contactar o servidor Capiba.", { kind: "offline" });
  } finally {
    window.clearTimeout(timer);
    if (externalSignal) {
      externalSignal.removeEventListener("abort", onExternalAbort);
    }
  }
}

export async function probeApiHealth(timeoutMs = 6000) {
  try {
    const data = await apiRequest("/api/health", { timeoutMs });
    return { ok: true, mode: "online", data };
  } catch (err) {
    if (err?.kind === "static_no_api") {
      return { ok: false, mode: "static_only", error: err };
    }
    return { ok: false, mode: "offline", error: err };
  }
}

export async function fetchRegions({ level = "", meshId = "" } = {}) {
  const qs = new URLSearchParams();
  if (level) qs.set("level", String(level));
  if (meshId) qs.set("mesh_id", String(meshId));
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  return apiRequest(`/api/regions${suffix}`);
}

export async function fetchRegionRollup(
  regionId,
  { meshId = "ibge_macro_5", year = null, metric = "saneamento_adequado_pct" } = {}
) {
  const qs = new URLSearchParams();
  qs.set("mesh_id", String(meshId));
  if (year !== null && year !== undefined && String(year).trim() !== "") {
    qs.set("year", String(year));
  }
  qs.set("metric", String(metric));
  return apiRequest(`/api/regions/${encodeURIComponent(regionId)}/rollup?${qs.toString()}`);
}

export async function fetchRegionDrilldown(
  regionId,
  { meshId = "ibge_macro_5", year = null, metric = "saneamento_adequado_pct" } = {}
) {
  const qs = new URLSearchParams();
  qs.set("mesh_id", String(meshId));
  if (year !== null && year !== undefined && String(year).trim() !== "") {
    qs.set("year", String(year));
  }
  qs.set("metric", String(metric));
  return apiRequest(`/api/regions/${encodeURIComponent(regionId)}/drilldown?${qs.toString()}`);
}

export async function fetchTerritoryContractedSubjects(
  territoryId,
  policyDomainCode = "",
  options = {}
) {
  const tid = String(territoryId || "").trim();
  if (!tid) {
    return {
      territory_id: "",
      policy_domain_filter: null,
      municipal_contracts: [],
      state_or_consortium_contracts: [],
      federal_local_contracts: [],
      concession_operators: [],
      total_count: 0
    };
  }
  const qs = new URLSearchParams();
  if (policyDomainCode && String(policyDomainCode).trim()) {
    qs.set("policy_domain_code", String(policyDomainCode).trim());
  }
  const basePath = `/api/territories/${encodeURIComponent(tid)}/contracted-subjects`;
  const qsStr = qs.toString();
  return apiRequest(qsStr ? `${basePath}?${qsStr}` : basePath, options);
}

export async function fetchLakehouseRegionalOverlap(meshId, territoryIds = [], options = {}) {
  const qs = new URLSearchParams();
  if (meshId && String(meshId).trim()) {
    qs.set("mesh_id", String(meshId).trim());
  }
  if (Array.isArray(territoryIds)) {
    const cleaned = territoryIds.map((id) => String(id || "").trim()).filter(Boolean);
    if (cleaned.length) {
      qs.set("territory_ids", cleaned.join(","));
    }
  } else if (territoryIds && String(territoryIds).trim()) {
    qs.set("territory_ids", String(territoryIds).trim());
  }
  const basePath = "/api/lakehouse/graph/regional-overlap";
  const qsStr = qs.toString();
  return apiRequest(qsStr ? `${basePath}?${qsStr}` : basePath, options);
}

export async function fetchLakehouseHistoricalBridge(territoryId, metricCode = "", options = {}) {
  const qs = new URLSearchParams();
  if (territoryId && String(territoryId).trim()) {
    qs.set("territory_id", String(territoryId).trim());
  }
  if (metricCode && String(metricCode).trim()) {
    qs.set("metric_code", String(metricCode).trim());
  }
  const basePath = "/api/lakehouse/historical/ibge-1989-2017";
  const qsStr = qs.toString();
  return apiRequest(qsStr ? `${basePath}?${qsStr}` : basePath, options);
}

export async function fetchLakehousePointLayers(layerKind = "", territoryId = "", options = {}) {
  const qs = new URLSearchParams();
  if (layerKind && String(layerKind).trim()) {
    qs.set("layer_kind", String(layerKind).trim());
  }
  if (territoryId && String(territoryId).trim()) {
    qs.set("territory_id", String(territoryId).trim());
  }
  const basePath = "/api/lakehouse/geo/point-layers";
  const qsStr = qs.toString();
  return apiRequest(qsStr ? `${basePath}?${qsStr}` : basePath, options);
}

export async function evaluateParticipatoryValidation(payload = {}, options = {}) {
  return apiRequest("/api/curation/participatory-validation/evaluate", {
    ...options,
    method: "POST",
    body: payload
  });
}

export async function exportCitizenData(options = {}) {
  return apiRequest("/api/auth/export", {
    ...options,
    method: "GET"
  });
}

export async function deleteCitizenAccount(options = {}) {
  return apiRequest("/api/auth/me", {
    ...options,
    method: "DELETE"
  });
}

export async function sendSafeChannelApiPacket(packet, options = {}) {
  const targetUrl = resolveApiUrl("/api/safe-channel/messages");
  const resp = await fetch(targetUrl, {
    method: "POST",
    cache: "no-store",
    credentials: "omit",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(packet),
    ...(options.signal ? { signal: options.signal } : {})
  });
  if (!resp.ok) {
    throw new ApiClientError(`Falha ao enviar pacote no Canal Seguro (HTTP ${resp.status}).`, {
      status: resp.status,
      kind: classifyHttpError(resp.status, null, resp.headers.get("content-type") || "", "/api/safe-channel/messages")
    });
  }
  return resp.json();
}

export async function fetchSafeChannelApiFeed(bucket, { afterSeq = 0, limit = 16 } = {}) {
  const qs = new URLSearchParams({
    bucket: String(Math.trunc(Number(bucket) || 0)),
    after_seq: String(Math.max(0, Math.trunc(Number(afterSeq) || 0))),
    limit: String(Math.min(64, Math.max(1, Math.trunc(Number(limit) || 16))))
  });
  const targetUrl = resolveApiUrl(`/api/safe-channel/feed?${qs.toString()}`);
  const resp = await fetch(targetUrl, {
    method: "GET",
    cache: "no-store",
    credentials: "omit",
    headers: { Accept: "application/json" }
  });
  if (!resp.ok) {
    throw new ApiClientError(`Falha ao ler Canal Seguro (HTTP ${resp.status}).`, {
      status: resp.status,
      kind: "server_error"
    });
  }
  return resp.json();
}

export async function submitSignal(signalPayload = {}, options = {}) {
  const body = {
    territory_id: signalPayload.territory_id,
    facility_id: signalPayload.facility_id ?? null,
    policy_domain_code: signalPayload.policy_domain_code ?? null,
    demand_nature: signalPayload.demand_nature,
    federative_sphere: signalPayload.federative_sphere ?? null,
    severity: signalPayload.severity,
    summary: signalPayload.summary,
    external_protocol_channel: signalPayload.external_protocol_channel ?? null,
    external_protocol_code: signalPayload.external_protocol_code ?? null
  };

  for (const field of [
    "target_subject_kind",
    "contract_id",
    "contractor_id",
    "contractor_cnpj",
    "cnpj_root_8",
    "concession_id",
    "protective_mode",
    "carcara_collected",
    "carcara_verbal_consent",
    "eligibility_pass",
    "ephemeral_pubkey_hex",
    "nonce",
    "signature_hex",
    "device_lat",
    "device_lon",
    "device_accuracy_m"
  ]) {
    if (signalPayload[field] !== undefined && signalPayload[field] !== null && signalPayload[field] !== "") {
      body[field] = signalPayload[field];
    }
  }

  return apiRequest("/api/signals", {
    ...options,
    method: "POST",
    body
  });
}
