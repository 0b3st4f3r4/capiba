/* Capiba PWA — Fila Offline em IndexedDB (Zero-build ES Module)
 * Armazena exclusivamente sinais coletivos sanitizados quando o dispositivo
 * está offline ou a rede falha. NUNCA persiste coordenadas GPS brutas nem CPF.
 */

import { getSignalTerm } from "./js/uf-theme.js";

const DB_NAME = "capiba_offline_db";
const DB_VERSION = 1;
const STORE_NAME = "pending_signals";

function openQueueDb() {
  return new Promise((resolve, reject) => {
    if (typeof window === "undefined" || !("indexedDB" in window)) {
      reject(new Error("IndexedDB indisponível neste navegador."));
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

function sanitizeOfflineSignalPayload(rawPayload) {
  // Garante por construção que GPS bruto, CPF e senhas nunca entram no IndexedDB.
  return {
    territory_id: rawPayload.territory_id || "",
    facility_id: rawPayload.facility_id || null,
    policy_domain_code: rawPayload.policy_domain_code || null,
    demand_nature: rawPayload.demand_nature || "service_or_infrastructure_gap",
    federative_sphere: rawPayload.federative_sphere || null,
    severity: Number(rawPayload.severity) || 3,
    summary: String(rawPayload.summary || "").trim(),
    external_protocol_channel: rawPayload.external_protocol_channel || null,
    external_protocol_code: rawPayload.external_protocol_code || null
  };
}

export async function enqueueSignal(rawPayload) {
  const db = await openQueueDb();
  const record = {
    payload: sanitizeOfflineSignalPayload(rawPayload),
    queued_at: new Date().toISOString(),
    last_error: null
  };
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readwrite");
    const store = tx.objectStore(STORE_NAME);
    const req = store.add(record);
    req.onsuccess = () => resolve({ id: req.result, ...record });
    req.onerror = () => reject(req.error || new Error(`Falha ao enfileirar ${getSignalTerm().singular} offline.`));
    tx.oncomplete = () => db.close();
  });
}

export async function listPendingSignals() {
  try {
    const db = await openQueueDb();
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readonly");
      const req = tx.objectStore(STORE_NAME).getAll();
      req.onsuccess = () => resolve(Array.isArray(req.result) ? req.result : []);
      req.onerror = () => reject(req.error);
      tx.oncomplete = () => db.close();
    });
  } catch {
    return [];
  }
}

export async function countPendingSignals() {
  const items = await listPendingSignals();
  return items.length;
}

export async function removePendingSignal(id) {
  const db = await openQueueDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, "readwrite");
    const req = tx.objectStore(STORE_NAME).delete(id);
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
    try {
      await submitFn(item.payload);
      await removePendingSignal(item.id);
      result.synced += 1;
    } catch (err) {
      // Erros permanentes de privacidade (422) ou validação (400) removem ou retêm com aviso claro
      if (err && err.status === 422) {
        await removePendingSignal(item.id);
        result.blocked += 1;
        result.errors.push(`${t.Singular} #${item.id} ${t.bloqueado} por ECA/LGPD: ${err.message}`);
      } else {
        result.failed += 1;
        result.errors.push(`${t.Singular} #${item.id}: ${err?.message || "falha de rede"}`);
      }
    }
  }

  return result;
}
