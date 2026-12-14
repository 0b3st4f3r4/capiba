/* Capiba PWA — Vital DTN Offline Queue in IndexedDB with Priority Protection (len/64, Zero-build ES Module)
 * Stores exclusively sanitized collective signals when the device is offline
 * or the network fails. NEVER persists raw GPS coordinates or CPF.
 */

import { sha256Hex } from "./js/device-crypto.js";
import { getSignalTerm } from "./js/uf-theme.js";

export const MAX_QUEUE_ITEMS = 64;
export const VITAL_DOMAINS = new Set([
  "saude",
  "infancia_juventude",
  "infraestrutura_saneamento_habitacao",
  "meio_ambiente_defesa_civil",
  "assistencia_social"
]);

const DB_NAME = "capiba_offline_db";
const DB_VERSION = 1;
const STORE_NAME = "pending_signals";

const memoryFallbackQueue = [];
let memoryNextId = 1;

function hasIndexedDb() {
  return typeof window !== "undefined" && "indexedDB" in window;
}

function openQueueDb() {
  return new Promise((resolve, reject) => {
    if (!hasIndexedDb()) {
      reject(new Error("IndexedDB indisponível neste ambiente."));
      return;
    }
    const req = window.indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME, { keyPath: "id", autoIncrement: true });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error("Falha ao abrir IndexedDB."));
  });
}

export function sanitizeOfflineSignalPayload(rawPayload) {
  const src = rawPayload?.payload ? rawPayload.payload : rawPayload || {};
  const sev = Math.min(5, Math.max(1, Math.trunc(Number(src.severity) || 3)));
  // Guarantees by construction that raw GPS, CPF, and passwords never enter the local queue or DTN bundles.
  return {
    territory_id: String(src.territory_id || "").trim(),
    facility_id: src.facility_id ? String(src.facility_id).trim() : null,
    policy_domain_code: src.policy_domain_code ? String(src.policy_domain_code).trim() : null,
    demand_nature: String(src.demand_nature || "service_or_infrastructure_gap").trim(),
    federative_sphere: src.federative_sphere ? String(src.federative_sphere).trim() : null,
    severity: sev,
    summary: String(src.summary || "").trim(),
    external_protocol_channel: src.external_protocol_channel
      ? String(src.external_protocol_channel).trim()
      : null,
    external_protocol_code: src.external_protocol_code
      ? String(src.external_protocol_code).trim()
      : null,
    ...(src.carcara_collected
      ? {
          carcara_collected: true,
          carcara_verbal_consent: Boolean(src.carcara_verbal_consent)
        }
      : {}),
    ...(src.target_subject_kind
      ? { target_subject_kind: String(src.target_subject_kind).trim() }
      : {}),
    ...(src.contract_id ? { contract_id: String(src.contract_id).trim() } : {}),
    ...(src.contractor_id ? { contractor_id: String(src.contractor_id).trim() } : {}),
    ...(src.contractor_cnpj ? { contractor_cnpj: String(src.contractor_cnpj).trim() } : {}),
    ...(src.cnpj_root_8 ? { cnpj_root_8: String(src.cnpj_root_8).trim() } : {}),
    ...(src.concession_id ? { concession_id: String(src.concession_id).trim() } : {})
  };
}

export function hasValidSignedEnvelope(item) {
  if (!item || item.envelope_expired) return false;
  const env = item.signed_envelope;
  return Boolean(
    env &&
      typeof env === "object" &&
      String(env.ephemeral_pubkey_hex || "").trim() &&
      String(env.nonce || "").trim() &&
      String(env.signature_hex || "").trim() &&
      env.eligibility_pass
  );
}

function sanitizeSignedEnvelope(rawEnvelope) {
  if (!rawEnvelope || typeof rawEnvelope !== "object") return null;
  const pub = String(rawEnvelope.ephemeral_pubkey_hex || "").trim().toLowerCase();
  const nonce = String(rawEnvelope.nonce || "").trim();
  const sig = String(rawEnvelope.signature_hex || "").trim().toLowerCase();
  if (!pub || !nonce || !sig) return null;
  return {
    ephemeral_pubkey_hex: pub,
    nonce,
    signature_hex: sig,
    eligibility_pass: rawEnvelope.eligibility_pass || null
  };
}

export function isVitalSignal(itemOrPayload) {
  const payload = itemOrPayload?.payload ? itemOrPayload.payload : itemOrPayload || {};
  const severity = Number(payload.severity) || 3;
  const domain = String(payload.policy_domain_code || "").trim();
  return severity === 5 || VITAL_DOMAINS.has(domain);
}

export function compareSignalPriority(a, b) {
  const aVital = isVitalSignal(a) ? 1 : 0;
  const bVital = isVitalSignal(b) ? 1 : 0;
  if (aVital !== bVital) return bVital - aVital;

  const aSev = Number(a?.payload?.severity ?? a?.severity ?? 3);
  const bSev = Number(b?.payload?.severity ?? b?.severity ?? 3);
  if (aSev !== bSev) return bSev - aSev;

  const aTime = Date.parse(a?.queued_at || "") || 0;
  const bTime = Date.parse(b?.queued_at || "") || 0;
  if (aTime !== bTime) return aTime - bTime;

  return Number(a?.id || 0) - Number(b?.id || 0);
}

function computeDtnId(payload, queuedAt, explicitId = null) {
  if (explicitId && typeof explicitId === "string" && explicitId.trim()) {
    return explicitId.trim();
  }
  const canonical = `${queuedAt}|${payload.territory_id}|${payload.policy_domain_code || ""}|${payload.severity}|${payload.summary}`;
  return sha256Hex(canonical);
}

function makeDedupeKey(item) {
  const p = item?.payload || {};
  return `${p.territory_id || ""}|${p.policy_domain_code || ""}|${p.severity || 3}|${p.summary || ""}`;
}

async function readAllRaw() {
  if (!hasIndexedDb()) {
    return memoryFallbackQueue.map((item) => ({ ...item, payload: { ...item.payload } }));
  }
  const db = await openQueueDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readonly");
    const req = tx.objectStore(STORE_NAME).getAll();
    req.onsuccess = () => resolve(Array.isArray(req.result) ? req.result : []);
    req.onerror = () => reject(req.error);
    tx.oncomplete = () => db.close();
  });
}

async function insertRaw(record) {
  if (!hasIndexedDb()) {
    const id = memoryNextId++;
    const stored = { id, ...record };
    memoryFallbackQueue.push(stored);
    return { ...stored };
  }
  const db = await openQueueDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readwrite");
    const store = tx.objectStore(STORE_NAME);
    const req = store.add(record);
    req.onsuccess = () => resolve({ id: req.result, ...record });
    req.onerror = () =>
      reject(req.error || new Error(`Falha ao enfileirar ${getSignalTerm().singular} offline.`));
    tx.oncomplete = () => db.close();
  });
}

async function updatePendingSignal(record) {
  if (!hasIndexedDb()) {
    const idx = memoryFallbackQueue.findIndex((item) => item.id === record.id);
    if (idx >= 0) {
      memoryFallbackQueue[idx] = { ...record };
    }
    return { ...record };
  }
  const db = await openQueueDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readwrite");
    const store = tx.objectStore(STORE_NAME);
    const req = store.put(record);
    req.onsuccess = () => resolve({ ...record });
    req.onerror = () =>
      reject(req.error || new Error(`Falha ao atualizar ${getSignalTerm().singular} offline.`));
    tx.oncomplete = () => db.close();
  });
}

function selectVitalQueueVictim(existingItems, incomingRecord) {
  const incomingVital = isVitalSignal(incomingRecord);
  const incomingSeverity = Number(incomingRecord.payload?.severity ?? 3);

  // Sort victim candidates from lowest priority to highest (lowest severity first, then oldest)
  const sortVictimAsc = (a, b) => {
    const aSev = Number(a?.payload?.severity ?? 3);
    const bSev = Number(b?.payload?.severity ?? 3);
    if (aSev !== bSev) return aSev - bSev;
    const aTime = Date.parse(a?.queued_at || "") || 0;
    const bTime = Date.parse(b?.queued_at || "") || 0;
    if (aTime !== bTime) return aTime - bTime;
    return Number(a?.id || 0) - Number(b?.id || 0);
  };

  // Expired envelopes yield space first before evicting non-expired signals (`CAP-47-5`)
  const expired = existingItems.filter((item) => Boolean(item?.envelope_expired));
  if (expired.length > 0) {
    expired.sort(sortVictimAsc);
    return { shedIncoming: false, victim: expired[0] };
  }

  const nonVital = existingItems.filter((item) => !isVitalSignal(item));

  if (nonVital.length > 0) {
    nonVital.sort(sortVictimAsc);
    const lowestNonVital = nonVital[0];
    const victimSeverity = Number(lowestNonVital?.payload?.severity ?? 3);
    if (incomingVital || incomingSeverity > victimSeverity) {
      return { shedIncoming: false, victim: lowestNonVital };
    }
    return { shedIncoming: true, victim: null };
  }

  // All 64 existing items are vital: protect already-queued vital items
  if (!incomingVital) {
    return { shedIncoming: true, victim: null };
  }

  const vitalCandidates = [...existingItems].sort(sortVictimAsc);
  const lowestVital = vitalCandidates[0];
  const lowestVitalSeverity = Number(lowestVital?.payload?.severity ?? 3);
  if (incomingSeverity > lowestVitalSeverity) {
    return { shedIncoming: false, victim: lowestVital };
  }
  return { shedIncoming: true, victim: null };
}

export async function enqueueSignal(rawPayload, options = {}) {
  const payload = sanitizeOfflineSignalPayload(rawPayload);
  const queuedAt = options.queued_at || rawPayload?.queued_at || new Date().toISOString();
  const signedEnvelope = sanitizeSignedEnvelope(
    options.signed_envelope || rawPayload?.signed_envelope
  );
  const record = {
    dtn_id: computeDtnId(payload, queuedAt, options.dtn_id || rawPayload?.dtn_id),
    payload,
    ...(signedEnvelope ? { signed_envelope: signedEnvelope } : {}),
    queued_at: queuedAt,
    last_error: null
  };

  let existing = await readAllRaw();
  let shedCount = 0;

  while (existing.length >= MAX_QUEUE_ITEMS) {
    const decision = selectVitalQueueVictim(existing, record);
    if (decision.shedIncoming || !decision.victim) {
      return {
        id: null,
        enqueued: false,
        shed: true,
        shed_reason: isVitalSignal(record)
          ? "dtn_vital_queue_full"
          : "dtn_backpressure_protected_higher_priority",
        shed_count: shedCount,
        ...record
      };
    }
    await removePendingSignal(decision.victim.id);
    shedCount += 1;
    existing = existing.filter((item) => item.id !== decision.victim.id);
  }

  const inserted = await insertRaw(record);
  return {
    ...inserted,
    enqueued: true,
    shed: false,
    shed_count: shedCount
  };
}

export async function listPendingSignals() {
  try {
    const items = await readAllRaw();
    return items.slice().sort(compareSignalPriority);
  } catch {
    return [];
  }
}

export async function countPendingSignals() {
  const items = await listPendingSignals();
  return items.length;
}

export async function getQueueStats() {
  const items = await listPendingSignals();
  const vital = items.filter((item) => isVitalSignal(item)).length;
  const signedReady = items.filter((item) => hasValidSignedEnvelope(item)).length;
  const expiredCount = items.filter((item) => Boolean(item?.envelope_expired)).length;
  const unsignedCount = Math.max(0, items.length - signedReady - expiredCount);
  const utilizationPct = Math.round((items.length / MAX_QUEUE_ITEMS) * 100);
  const queuePressureLevel =
    utilizationPct >= 85 ? "critical" : utilizationPct >= 50 ? "elevated" : "nominal";
  let oldestQueuedAt = null;
  for (const item of items) {
    if (item?.queued_at && (!oldestQueuedAt || item.queued_at < oldestQueuedAt)) {
      oldestQueuedAt = item.queued_at;
    }
  }
  return {
    total: items.length,
    vital,
    non_vital: items.length - vital,
    signed_ready: signedReady,
    unsigned_count: unsignedCount,
    expired_count: expiredCount,
    max_items: MAX_QUEUE_ITEMS,
    occupancy_label: `${items.length}/${MAX_QUEUE_ITEMS}`,
    utilization_pct: utilizationPct,
    rho_pct: utilizationPct,
    queue_pressure_level: queuePressureLevel,
    // Alias preserved for backward compatibility with signals.js / Phase 4 contract.
    kingman_pressure_level: queuePressureLevel,
    shed_risk: utilizationPct >= 80,
    oldest_queued_at: oldestQueuedAt
  };
}

export async function removePendingSignal(id) {
  if (!hasIndexedDb()) {
    const idx = memoryFallbackQueue.findIndex((item) => item.id === id);
    if (idx >= 0) memoryFallbackQueue.splice(idx, 1);
    return;
  }
  const db = await openQueueDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readwrite");
    const req = tx.objectStore(STORE_NAME).delete(id);
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error);
    tx.oncomplete = () => db.close();
  });
}

export async function clearPendingSignals() {
  if (!hasIndexedDb()) {
    memoryFallbackQueue.length = 0;
    return;
  }
  const db = await openQueueDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readwrite");
    const req = tx.objectStore(STORE_NAME).clear();
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error);
    tx.oncomplete = () => db.close();
  });
}

export async function syncPendingSignals(submitFn) {
  const pending = await listPendingSignals();
  const result = {
    total: pending.length,
    synced: 0,
    failed: 0,
    blocked: 0,
    errors: []
  };

  const t = getSignalTerm();
  for (const item of pending) {
    if (item?.envelope_expired) {
      result.blocked += 1;
      result.errors.push(
        `${t.Singular} #${item.id}: envelope assinado expirado ou revogado (preservado sem reassinatura).`
      );
      continue;
    }
    try {
      await submitFn(item.payload, item);
      await removePendingSignal(item.id);
      result.synced += 1;
    } catch (err) {
      // 409 Conflict = idempotent delivery already consolidated by another DTN node/mule (`CAP-47-5`)
      if (err && err.status === 409) {
        await removePendingSignal(item.id);
        result.synced += 1;
      } else if (err && err.status === 422) {
        // Permanent privacy errors (422) remove item with a clear warning
        await removePendingSignal(item.id);
        result.blocked += 1;
        result.errors.push(`${t.Singular} #${item.id} ${t.bloqueado} por ECA/LGPD: ${err.message}`);
      } else if (err && (err.status === 401 || err.status === 403)) {
        // Never delete item or clear `signed_envelope` (protects logged-out citizen and third-party origin in DTN mule)
        if (item.signed_envelope) {
          await updatePendingSignal({
            ...item,
            envelope_expired: true,
            last_error: err.message || "envelope_auth_rejected"
          });
          result.blocked += 1;
          result.errors.push(
            `${t.Singular} #${item.id}: envelope assinado rejeitado (${err.status}); preservado sem reassinatura.`
          );
        } else {
          result.failed += 1;
          result.errors.push(
            `${t.Singular} #${item.id}: autenticação necessária (${err.status}); mantido na fila offline.`
          );
        }
      } else {
        result.failed += 1;
        result.errors.push(`${t.Singular} #${item.id}: ${err?.message || "falha de rede"}`);
      }
    }
  }

  return result;
}

export async function exportDtnBundleJson() {
  const pending = await listPendingSignals();
  const items = pending.map((item) => {
    const payload = sanitizeOfflineSignalPayload(item.payload);
    const queuedAt = item.queued_at || new Date().toISOString();
    const env = sanitizeSignedEnvelope(item.signed_envelope);
    return {
      dtn_id: computeDtnId(payload, queuedAt, item.dtn_id),
      queued_at: queuedAt,
      vital: isVitalSignal(payload),
      payload,
      ...(env ? { signed_envelope: env } : {})
    };
  });
  const bundleSha256 = sha256Hex(JSON.stringify(items));
  return JSON.stringify(
    {
      schema: "capiba:dtn-bundle:v1",
      exported_at: new Date().toISOString(),
      max_queue_items: MAX_QUEUE_ITEMS,
      item_count: items.length,
      bundle_sha256: bundleSha256,
      items
    },
    null,
    2
  );
}

function parseDtnBundleEntries(rawJson) {
  const parsed = typeof rawJson === "string" ? JSON.parse(rawJson) : rawJson;
  if (!parsed || typeof parsed !== "object") {
    throw new Error("Pacote DTN inválido: JSON malformado.");
  }

  let incomingItems;
  let shaVerified = false;
  if (Array.isArray(parsed)) {
    incomingItems = parsed;
  } else {
    if (parsed.schema && parsed.schema !== "capiba:dtn-bundle:v1") {
      throw new Error(`Esquema DTN não suportado: ${parsed.schema}`);
    }
    if (!Array.isArray(parsed.items)) {
      throw new Error("Pacote DTN inválido: campo 'items' ausente.");
    }
    if (parsed.bundle_sha256) {
      const recomputed = sha256Hex(JSON.stringify(parsed.items));
      if (recomputed !== String(parsed.bundle_sha256).trim().toLowerCase()) {
        throw new Error("Pacote DTN rejeitado: digest SHA-256 divergente (adulteração detectada).");
      }
      shaVerified = true;
    }
    incomingItems = parsed.items;
  }

  const normalized = [];
  let invalid = 0;
  for (let i = 0; i < incomingItems.length; i += 1) {
    const entry = incomingItems[i];
    const payload = sanitizeOfflineSignalPayload(entry?.payload || entry);
    if (!payload.territory_id || !payload.summary) {
      invalid += 1;
      continue;
    }
    const queuedAt = entry?.queued_at || new Date().toISOString();
    const dtnId = computeDtnId(payload, queuedAt, entry?.dtn_id);
    const signedEnvelope = sanitizeSignedEnvelope(entry?.signed_envelope);
    normalized.push({ dtn_id: dtnId, queued_at: queuedAt, payload, signed_envelope: signedEnvelope });
  }
  normalized.sort(compareSignalPriority);
  return {
    total: incomingItems.length,
    invalid,
    bundle_sha256_verified: shaVerified,
    entries: normalized
  };
}

export async function previewDtnBundleJson(rawJson) {
  const { total, invalid, bundle_sha256_verified, entries } = parseDtnBundleEntries(rawJson);
  const existing = await listPendingSignals();
  const seenIds = new Set(existing.map((item) => item.dtn_id).filter(Boolean));
  const seenKeys = new Set(existing.map((item) => makeDedupeKey(item)));

  let duplicates = 0;
  const freshEntries = [];
  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];
    const dedupeKey = makeDedupeKey(entry);
    if (seenIds.has(entry.dtn_id) || seenKeys.has(dedupeKey)) {
      duplicates += 1;
      continue;
    }
    seenIds.add(entry.dtn_id);
    seenKeys.add(dedupeKey);
    freshEntries.push(entry);
  }

  return {
    total,
    valid: freshEntries.length,
    signed_count: freshEntries.filter((entry) => hasValidSignedEnvelope(entry)).length,
    duplicates,
    invalid,
    bundle_sha256_verified,
    previewItems: freshEntries.map((entry) => ({
      dtn_id: entry.dtn_id,
      territory_id: entry.payload.territory_id,
      policy_domain_code: entry.payload.policy_domain_code,
      severity: entry.payload.severity,
      summary: entry.payload.summary.slice(0, 120),
      pre_signed: hasValidSignedEnvelope(entry),
      carcara_collected: Boolean(entry.payload.carcara_collected)
    }))
  };
}

export async function importDtnBundleJson(rawJson) {
  const { entries: sortedIncoming } = parseDtnBundleEntries(rawJson);
  const existing = await listPendingSignals();
  const seenIds = new Set(existing.map((item) => item.dtn_id).filter(Boolean));
  const seenKeys = new Set(existing.map((item) => makeDedupeKey(item)));

  let imported = 0;
  let skippedDuplicates = 0;
  let shed = 0;

  for (const entry of sortedIncoming) {
    const dedupeKey = makeDedupeKey(entry);
    if (seenIds.has(entry.dtn_id) || seenKeys.has(dedupeKey)) {
      skippedDuplicates += 1;
      continue;
    }
    const res = await enqueueSignal(entry.payload, {
      dtn_id: entry.dtn_id,
      queued_at: entry.queued_at,
      signed_envelope: entry.signed_envelope
    });
    if (res.enqueued) {
      imported += 1;
      seenIds.add(entry.dtn_id);
      seenKeys.add(dedupeKey);
      shed += Number(res.shed_count || 0);
    } else {
      shed += 1;
    }
  }

  const totalInQueue = await countPendingSignals();
  return {
    imported,
    skipped_duplicates: skippedDuplicates,
    shed,
    total_in_queue: totalInQueue
  };
}

export async function purgeSafeChannelDrafts() {
  for (let i = memoryFallbackQueue.length - 1; i >= 0; i -= 1) {
    const item = memoryFallbackQueue[i];
    if (item?.protective_mode || item?.channel === "safe_channel") {
      memoryFallbackQueue.splice(i, 1);
    }
  }
  if (!hasIndexedDb()) return { purged: 0 };
  const items = await listPendingSignals();
  let purged = 0;
  for (const item of items) {
    if (item?.protective_mode || item?.channel === "safe_channel") {
      await removePendingSignal(item.id);
      purged += 1;
    }
  }
  return { purged };
}
