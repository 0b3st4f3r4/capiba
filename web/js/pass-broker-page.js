/* Capiba PWA — First-Party Pass-Broker Authorization Page Controller */

import {
  fetchPassBrokerInfo,
  isTrustedBrokerOrigin,
  issuePassViaFirstPartyBroker,
  normalizeBrokerOrigin,
  postIssuedPassToOpener
} from "./pass-broker.js";

function byId(id) {
  return document.getElementById(id);
}

function setStatus(message, { isError = false } = {}) {
  const el = byId("broker-status");
  if (!el) return;
  el.textContent = message;
  el.classList.toggle("error-box", Boolean(isError));
}

async function initPassBrokerPage() {
  const params = new URLSearchParams(window.location.search);
  const territoryId = String(params.get("territory_id") || "").trim();
  const ephemeralPubkeyHex = String(params.get("ephemeral_pubkey_hex") || "").trim();
  const rawEpochDay = params.get("epoch_day");
  const epochDay = rawEpochDay !== null && rawEpochDay !== "" && Number.isFinite(Number(rawEpochDay))
    ? Math.trunc(Number(rawEpochDay))
    : undefined;
  const rawReturnOrigin = String(params.get("return_origin") || "").trim();
  const normalizedReturnOrigin = rawReturnOrigin
    ? normalizeBrokerOrigin(rawReturnOrigin)
    : window.location.origin;

  const terrEl = byId("broker-territory-id");
  const originEl = byId("broker-return-origin");
  const nodeEl = byId("broker-node-id");
  const authBtn = byId("btn-broker-authorize");
  const cancelBtn = byId("btn-broker-cancel");

  if (terrEl) terrEl.textContent = territoryId || "ausente";
  if (originEl) originEl.textContent = normalizedReturnOrigin || rawReturnOrigin || "inválida";

  cancelBtn?.addEventListener("click", () => {
    if (window.opener && !window.opener.closed) {
      window.close();
    } else {
      setStatus("Autorização cancelada pelo usuário.");
    }
  });

  if (!territoryId) {
    if (nodeEl) nodeEl.textContent = "bloqueado";
    setStatus("territory_id obrigatório para emissão de passe territorial.", { isError: true });
    return;
  }

  if (rawReturnOrigin && !normalizedReturnOrigin) {
    if (nodeEl) nodeEl.textContent = "bloqueado";
    setStatus("return_origin inválido: apenas esquema, host e porta HTTP(S) são aceitos.", {
      isError: true
    });
    return;
  }

  let info = null;
  try {
    info = await fetchPassBrokerInfo();
  } catch (err) {
    if (nodeEl) nodeEl.textContent = "indisponível";
    setStatus(err?.message || "Falha ao consultar informações do broker.", { isError: true });
    return;
  }

  if (nodeEl) {
    nodeEl.textContent = info?.node_id ? `${info.node_id} (${info.role || "idp"})` : "desconhecido";
  }

  if (!info?.pass_issuer_enabled) {
    setStatus("Este nó não está habilitado como emissor de passes territoriais (Primary/IdP).", {
      isError: true
    });
    return;
  }

  const allowedOrigins = Array.isArray(info.allowed_origins) ? info.allowed_origins : [];
  const sameOrigin = normalizedReturnOrigin === window.location.origin;
  if (!sameOrigin && !isTrustedBrokerOrigin(normalizedReturnOrigin, allowedOrigins)) {
    setStatus(
      `Origem de retorno '${normalizedReturnOrigin}' não autorizada na lista confiável deste IdP.`,
      { isError: true }
    );
    return;
  }

  setStatus("Pronto para emitir passe territorial cego para sua sessão atual.");
  if (authBtn) {
    authBtn.disabled = false;
    authBtn.addEventListener("click", async () => {
      authBtn.disabled = true;
      setStatus("Emitindo passe territorial cego…");
      try {
        const payload = await issuePassViaFirstPartyBroker({
          territoryId,
          ephemeralPubkeyHex,
          ...(epochDay !== undefined ? { epochDay } : {}),
          returnOrigin: normalizedReturnOrigin
        });
        const posted = postIssuedPassToOpener({
          pass: payload.pass,
          issuerPublicKey: payload.issuer_public_key,
          returnOrigin: payload.return_origin || normalizedReturnOrigin,
          brokerNodeId: payload.broker_node_id
        });
        setStatus(
          posted
            ? "Passe emitido e entregue à janela de origem. Esta aba pode ser fechada."
            : "Passe emitido e armazenado localmente nesta sessão."
        );
        if (posted) {
          window.setTimeout(() => window.close(), 250);
        }
      } catch (err) {
        setStatus(err?.message || "Falha ao emitir passe territorial cego.", { isError: true });
        authBtn.disabled = false;
      }
    });
  }
}

initPassBrokerPage();
