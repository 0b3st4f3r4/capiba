/* Capiba PWA — Helper ESM de Pass-Broker Primeiro-Partido (IdP <-> S1 Regional)
 *
 * Preserva integralmente `SameSite=Strict` no IdP e `CSP: connect-src 'self'` no PWA:
 * - Em origem IdP (`Primary`/`Idp`), emite passe via `POST /api/auth/pass-broker/issue`
 *   com `credentials: "same-origin"` (nunca envia cookies cross-origin).
 * - Em origem regional S1, comunica-se com janela/aba de primeiro partido no IdP via
 *   `window.postMessage` validando estritamente `event.origin` contra `trustedIdpOrigins`.
 */

import { currentEpochDay, getOrCreateEphemeralKeypair } from "./device-crypto.js";

const BROKER_PASS_PREFIX = "capiba_broker_pass_v1:";
const PASS_BROKER_MSG_TYPE = "capiba:pass-broker:issued:v1";

export function normalizeBrokerOrigin(raw) {
  const trimmed = String(raw || "").trim();
  if (!trimmed) return "";
  try {
    const u = new URL(trimmed);
    if (u.protocol !== "http:" && u.protocol !== "https:") return "";
    return u.origin;
  } catch {
    return "";
  }
}

export function isTrustedBrokerOrigin(origin, trustedOrigins = []) {
  const norm = normalizeBrokerOrigin(origin);
  if (!norm) return false;
  return trustedOrigins.some((candidate) => normalizeBrokerOrigin(candidate) === norm);
}

export async function fetchPassBrokerInfo() {
  const resp = await fetch("/api/auth/pass-broker/info", {
    method: "GET",
    credentials: "same-origin",
    headers: { Accept: "application/json" }
  });
  if (!resp.ok) {
    throw new Error(`Falha ao consultar pass-broker info (${resp.status}).`);
  }
  return resp.json();
}

export async function issuePassViaFirstPartyBroker({
  territoryId,
  ephemeralPubkeyHex,
  epochDay = currentEpochDay(),
  returnOrigin = ""
}) {
  const normalizedTerritory = String(territoryId || "").trim();
  if (!normalizedTerritory) {
    throw new Error("territoryId obrigatório para emissão no pass-broker.");
  }
  let pkHex = String(ephemeralPubkeyHex || "").trim();
  if (!pkHex) {
    const kp = await getOrCreateEphemeralKeypair(normalizedTerritory, epochDay);
    pkHex = kp.publicKeyHex;
  }

  const body = {
    territory_id: normalizedTerritory,
    ephemeral_pubkey_hex: pkHex,
    epoch_day: epochDay,
    ...(returnOrigin ? { return_origin: normalizeBrokerOrigin(returnOrigin) } : {})
  };

  const resp = await fetch("/api/auth/pass-broker/issue", {
    method: "POST",
    credentials: "same-origin",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/json"
    },
    body: JSON.stringify(body)
  });

  const payload = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(payload?.detail || `Falha no pass-broker (${resp.status}).`);
  }
  cacheBrokeredPass(normalizedTerritory, payload.pass, epochDay);
  return payload;
}

export function cacheBrokeredPass(territoryId, pass, epochDay = currentEpochDay()) {
  if (!pass || !territoryId) return;
  try {
    const key = `${BROKER_PASS_PREFIX}${territoryId}:${epochDay}`;
    window.sessionStorage?.setItem(key, JSON.stringify(pass));
  } catch {
    // Storage opcional em modo restrito
  }
}

export function getCachedBrokeredPass(territoryId, epochDay = currentEpochDay()) {
  if (!territoryId) return null;
  try {
    const raw = window.sessionStorage?.getItem(`${BROKER_PASS_PREFIX}${territoryId}:${epochDay}`);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

export function buildPassBrokerAuthorizeUrl({
  idpOrigin,
  territoryId,
  ephemeralPubkeyHex,
  returnOrigin = typeof window !== "undefined" ? window.location.origin : "",
  epochDay = currentEpochDay()
}) {
  const base = normalizeBrokerOrigin(idpOrigin);
  if (!base) {
    throw new Error("idpOrigin inválido para fluxo de pass-broker.");
  }
  const url = new URL("/pass-broker.html", base);
  url.searchParams.set("territory_id", String(territoryId || "").trim());
  url.searchParams.set("ephemeral_pubkey_hex", String(ephemeralPubkeyHex || "").trim());
  url.searchParams.set("epoch_day", String(epochDay));
  if (returnOrigin) {
    url.searchParams.set("return_origin", normalizeBrokerOrigin(returnOrigin));
  }
  return url.toString();
}

export function receivePassBrokerMessage(event, trustedIdpOrigins = []) {
  if (!event || !isTrustedBrokerOrigin(event.origin, trustedIdpOrigins)) {
    return null;
  }
  const data = event.data;
  if (!data || data.type !== PASS_BROKER_MSG_TYPE || !data.pass) {
    return null;
  }
  if (data.pass.territory_id) {
    cacheBrokeredPass(data.pass.territory_id, data.pass, data.pass.epoch_day);
  }
  return data;
}

export function postIssuedPassToOpener({ pass, issuerPublicKey, returnOrigin, brokerNodeId }) {
  const targetOrigin = normalizeBrokerOrigin(returnOrigin);
  if (!targetOrigin || typeof window === "undefined" || !window.opener) {
    return false;
  }
  window.opener.postMessage(
    {
      type: PASS_BROKER_MSG_TYPE,
      pass,
      issuer_public_key: issuerPublicKey || null,
      broker_node_id: brokerNodeId || null
    },
    targetOrigin
  );
  return true;
}
