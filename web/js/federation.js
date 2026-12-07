/* Capiba PWA — HyParView/FROST Federation, Level1Cue (8 bits/cue), Lakehouse ForkManifest, CSR Graph & RehabLattice CRDT */

import { $, nav, renderErrorState, renderPaginatedList, renderSkeletonRows, showToast, state } from "./state.js";
import { escapeHtml, formatMathHtml, formatNumber, shortHash } from "./format.js";
import { apiRequest, createSlotSignal, getApiBaseUrl } from "./api.js";
import {
  decodeLevel1PackedByte,
  wasmDiagnoseTrajectory,
  wasmSha256Hex
} from "./wasm-verifier.js";

const REHAB_PHASE_BADGE = {
  active: { label: "Ativa", cls: "badge-success" },
  canary: { label: "Canário", cls: "badge-gold" },
  pharmacovigilance: { label: "Farmacovigilância", cls: "badge-primary" },
  quarantined: { label: "Quarentena", cls: "badge-danger" }
};

let latestForkManifest = null;

function ppmToPctStr(ppm) {
  if (ppm === null || ppm === undefined) return "—";
  return `${(Number(ppm) / 10000).toFixed(1)}%`;
}

function centsToBrlStr(cents) {
  if (cents === null || cents === undefined) return "—";
  return formatNumber(Number(cents) / 100, "brl");
}

function regimeBadgeClass(regimeNameOrTag) {
  const key = String(regimeNameOrTag || "").toLowerCase();
  if (key.includes("buffered") || key === "0") return "badge-success";
  if (key.includes("probe") || key.includes("inward") || key === "1" || key === "2") {
    return "badge-gold";
  }
  if (key.includes("halt") || key.includes("quarantine") || key === "3" || key === "4") {
    return "badge-danger";
  }
  return "badge-muted";
}

function resolveTilesUrl() {
  const base = getApiBaseUrl();
  if (base) {
    return `${base.replace(/\/$/, "")}/api/tiles/br.pmtiles`;
  }
  return "/api/tiles/br.pmtiles";
}

async function renderFederationCard(statusRes, cueRes, drillRes) {
  const card = $("#federation-status-card");
  if (!card) return;

  if (statusRes.status !== "fulfilled") {
    renderErrorState(card, {
      title: "Erro ao consultar estado da Federação",
      message: statusRes.reason?.message || "Endpoint de federação indisponível.",
      kind: statusRes.reason?.kind || "",
      onRetry: loadFederationAndLakehousePanel
    });
    return;
  }

  const st = statusRes.value;
  const cuePayload = cueRes.status === "fulfilled" ? cueRes.value : null;
  const drillPayload = drillRes.status === "fulfilled" ? drillRes.value : null;

  let decodedCue = null;
  if (cuePayload?.cue?.packed_byte !== undefined && cuePayload?.cue?.packed_byte !== null) {
    try {
      decodedCue = decodeLevel1PackedByte(cuePayload.cue.packed_byte);
    } catch {
      decodedCue = null;
    }
  }

  const epochState = cuePayload?.leontief_epoch_state || null;
  let trajReport = null;
  let wasmMultiDiag = null;
  if (state.activeMunicipality?.id) {
    try {
      trajReport = await apiRequest(
        `/api/lakehouse/trajectories/${encodeURIComponent(state.activeMunicipality.id)}`,
        { signal: createSlotSignal("fed-traj") }
      );
    } catch {
      trajReport = null;
    }
  }
  const trajPoints = Array.isArray(trajReport?.points) ? trajReport.points : [];
  const trajSpanLabel = trajPoints.length
    ? `${trajPoints[0].valid_year}..${trajPoints[trajPoints.length - 1].valid_year} (${trajPoints.length} ${trajPoints.length === 1 ? "ano" : "anos"})`
    : null;
  const latestTrajPoint = trajPoints.length ? trajPoints[trajPoints.length - 1] : null;
  if (trajPoints.length >= 2) {
    wasmMultiDiag = await wasmDiagnoseTrajectory(
      trajPoints.map((pt) => ({
        s_epi: pt.s_epi_ppm ?? null,
        s_vital: pt.absorbed ? null : (pt.s_vital_ppm ?? null),
        s_gov: pt.s_gov_ppm ?? null,
        theta_basin: pt.theta_basin_ppm ?? null,
        absorbed: Boolean(pt.absorbed),
        reserve: pt.reserve_known ? (pt.reserve_i64 ?? 0) : 0
      }))
    );
  }

  const custody = drillPayload?.level2_audit_drilldown?.custody_heads || st.custody || {};
  const retro = drillPayload?.level2_audit_drilldown?.retrospective_audit || null;

  card.innerHTML = `
    <div class="item-head">
      <div>
        <h2 class="card-title u-mb-xs">Federação HyParView · Custódia Bitemporal · FROST ${escapeHtml(st.frost?.threshold ?? "?")}/${escapeHtml(st.frost?.total_signers ?? "?")}</h2>
        <p class="card-subtitle u-m-0">
          Esquema <code>${escapeHtml(st.frost?.scheme || "frost-ed25519+ml-dsa-65")}</code> · Linhagem <code>${escapeHtml(st.fork_lineage?.protocol || "ForkLocalLineage/r2-refuse")}</code>
        </p>
      </div>
      <span class="badge ${st.fork_lineage?.peaceful_fork_supported ? "badge-success" : "badge-muted"}">
        ${st.fork_lineage?.peaceful_fork_supported ? "Fork Pacífico Ativo (delta_status_zero)" : "Fork Local"}
      </span>
    </div>

    ${
      cuePayload?.cue
        ? `
      <section class="level1-cue-panel" aria-label="Level1Cue da Federação (8 bits/cue)">
        <div class="level1-cue-header">
          <strong>Level1Cue da Federação (8 bits/cue &le; 10 bits/s)</strong>
          <span class="badge badge-primary mono">packed_byte: 0x${Number(cuePayload.cue.packed_byte).toString(16).padStart(2, "0")}</span>
        </div>
        <div class="level1-cue-grid">
          <div class="level1-cue-item">
            <span class="level1-cue-label">Regime (3 bits)</span>
            <strong class="level1-cue-value">
              <span class="badge ${regimeBadgeClass(decodedCue?.regime || cuePayload.cue.regime)}">${escapeHtml(decodedCue?.regime || cuePayload.cue.regime)}</span>
            </strong>
          </div>
          <div class="level1-cue-item">
            <span class="level1-cue-label">Eixo Limitante (2 bits)</span>
            <strong class="level1-cue-value">${escapeHtml(decodedCue?.binding_axis || cuePayload.cue.binding_axis)}</strong>
          </div>
          <div class="level1-cue-item">
            <span class="level1-cue-label">Algedônico (1 bit)</span>
            <strong class="level1-cue-value">
              <span class="badge ${(decodedCue?.algedonic ?? cuePayload.cue.algedonic) ? "badge-danger" : "badge-success"}">
                ${(decodedCue?.algedonic ?? cuePayload.cue.algedonic) ? "Bypass Algedônico Ativo" : "Fluxo Normal"}
              </span>
            </strong>
          </div>
          <div class="level1-cue-item">
            <span class="level1-cue-label">Codd Status (2 bits)</span>
            <strong class="level1-cue-value">${escapeHtml(decodedCue?.codd_status || cuePayload.cue.codd_status)}</strong>
          </div>
        </div>
      </section>
    `
        : ""
    }

    <div class="metrics-grid u-mt-md">
      <div class="metric-box">
        <span class="metric-label">Overlay HyParView</span>
        <span class="metric-value">${escapeHtml(st.hyparview?.active_count ?? 0)} ativos · ${escapeHtml(st.hyparview?.passive_count ?? 0)} passivos</span>
        <span class="metric-meta">Locks 2PC: ${escapeHtml(st.hyparview?.active_locks_count ?? 0)}</span>
      </div>
      <div class="metric-box">
        <span class="metric-label">Watchdog Solar</span>
        <span class="metric-value">${escapeHtml(st.solar_watchdog?.mode || "nominal")}</span>
        <span class="metric-meta">κ energia: ${escapeHtml(ppmToPctStr(st.solar_watchdog?.energy_kappa_scale_millionths))}</span>
      </div>
      <div class="metric-box">
        <span class="metric-label">Quórum FROST PQC</span>
        <span class="metric-value">${escapeHtml(st.frost?.threshold ?? 0)}-de-${escapeHtml(st.frost?.total_signers ?? 0)}</span>
        <span class="metric-meta">${escapeHtml(st.frost?.scheme || "frost-ed25519+ml-dsa-65")}</span>
      </div>
    </div>

    <details class="level2-drilldown">
      <summary class="level2-drilldown-summary">
        <span>Nível 2 — Auditoria da Custódia Bitemporal (redb) &amp; Diagnóstico WASM</span>
        <span class="badge badge-muted">seq #${escapeHtml(custody.control_active_seq ?? 0)}</span>
      </summary>
      <div class="level2-drilldown-body">
        <div class="chip-list u-m-0">
          <span class="badge badge-primary">Controle ativo seq #${escapeHtml(custody.control_active_seq ?? 0)} (${escapeHtml(custody.control_total_sealed ?? 0)} selados)</span>
          <span class="badge badge-muted">Contingência seq #${escapeHtml(custody.contingency_active_seq ?? 0)} (${escapeHtml(custody.contingency_total_sealed ?? 0)} selados)</span>
          <span class="badge ${(custody.reopen_total ?? 0) > 0 ? "badge-gold" : "badge-muted"}">Reaberturas: ${escapeHtml(custody.reopen_total ?? 0)}</span>
          <span class="badge badge-muted">CareLedger / S3*: ${escapeHtml(st.fork_lineage?.protocol || "r2-refuse")}</span>
        </div>
        ${
          custody.tip_hash
            ? `<p class="mono u-mt-xs u-mb-xs u-break-anywhere">Tip SHA-256 redb: ${escapeHtml(custody.tip_hash)}</p>`
            : ""
        }
        ${
          epochState
            ? `<p class="item-meta u-mt-xs u-mb-xs">
                Época Leontief #${escapeHtml(epochState.epoch)} — Piso: <strong>${escapeHtml(ppmToPctStr(epochState.leontief_floor))}</strong>
                (${formatMathHtml("S_epi:")} ${escapeHtml(ppmToPctStr(epochState.min_s_epi))} · ${formatMathHtml("S_vital:")} ${escapeHtml(ppmToPctStr(epochState.min_s_vital))} · ${formatMathHtml("S_gov:")} ${escapeHtml(ppmToPctStr(epochState.min_s_gov))})
              </p>`
            : ""
        }
        ${
          wasmMultiDiag && wasmMultiDiag.ok
            ? `<div class="chip-list u-mt-xs">
                <span class="badge ${wasmMultiDiag.verified_by === "wasm" ? "badge-success" : "badge-muted"}">
                  WASM Trajetória (${escapeHtml(trajSpanLabel || "multi-ano")}): ${escapeHtml(wasmMultiDiag.binding_axis || "None")}${wasmMultiDiag.absorbed ? ` · Absorvido passo ${escapeHtml(wasmMultiDiag.ruinStep ?? "?")}` : ""} (${wasmMultiDiag.verified_by === "wasm" ? `ABI v${escapeHtml(wasmMultiDiag.abi_version)}` : "JS Fallback"})
                </span>
                ${latestTrajPoint ? `<span class="badge badge-muted">Bitemporal ${escapeHtml(latestTrajPoint.valid_year)}: ex_ante ${escapeHtml(ppmToPctStr(latestTrajPoint.bitemporal_ex_ante_ppm))} · kairos ${escapeHtml(ppmToPctStr(latestTrajPoint.bitemporal_kairos_ppm))} · ex_post ${escapeHtml(ppmToPctStr(latestTrajPoint.bitemporal_ex_post_ppm))}</span>` : ""}
                ${retro ? `<span class="badge badge-muted">Servidor retroativo: ${escapeHtml(retro.binding_axis || "None")}</span>` : ""}
              </div>`
            : `<div class="chip-list u-mt-xs">
                ${
                  trajPoints.length >= 2
                    ? `<span class="badge badge-danger">Erro diagnóstico WASM (${escapeHtml(wasmMultiDiag?.error || "falha no contrato ABI")})</span>`
                    : `<span class="badge badge-muted">Diagnóstico longitudinal WASM pendente (&lt; 2 anos reais no Lakehouse — sem teatro de 1 passo${trajSpanLabel ? ` · ${escapeHtml(trajSpanLabel)}` : ""})</span>`
                }
                ${retro ? `<span class="badge badge-muted">Servidor retroativo: ${escapeHtml(retro.binding_axis || "None")}</span>` : ""}
              </div>`
        }
      </div>
    </details>
  `;
}

async function renderLakehouseCard(manifestRes) {
  const card = $("#lakehouse-manifest-card");
  if (!card) return;

  if (manifestRes.status !== "fulfilled") {
    renderErrorState(card, {
      title: "Erro ao consultar manifesto do Lakehouse",
      message: manifestRes.reason?.message || "Manifesto indisponível.",
      kind: manifestRes.reason?.kind || "",
      onRetry: loadFederationAndLakehousePanel
    });
    return;
  }

  const m = manifestRes.value;
  latestForkManifest = m;
  const localHash = await wasmSha256Hex(JSON.stringify(m));
  const tables = Array.isArray(m.iceberg_tables) ? m.iceberg_tables : [];
  const vectorCols = Object.entries(m.vector_collections || {});

  card.innerHTML = `
    <div class="item-head">
      <div>
        <h2 class="card-title u-mb-xs">Lakehouse Estocológico — Manifesto de Fork Pacífico (v${escapeHtml(m.format_version)})</h2>
        <p class="card-subtitle u-m-0">
          Bronze CAS · Iceberg v2 Bitemporal · Geo/PMTiles · Grafo CSR · Vetorial Híbrido
        </p>
      </div>
      <div class="chip-list u-m-0">
        <span class="badge ${m.zero_float_policy ? "badge-success" : "badge-danger"}">Zero Float Normativo: ${m.zero_float_policy ? "OK" : "Falha"}</span>
        <span class="badge ${m.codd_4state_policy ? "badge-success" : "badge-danger"}">Codd 4 Estados: ${m.codd_4state_policy ? "OK" : "Falha"}</span>
      </div>
    </div>

    <div class="metrics-grid u-mt-sm">
      <div class="metric-box">
        <span class="metric-label">Bronze CAS</span>
        <span class="metric-value">${escapeHtml(m.bronze_objects_count)} objeto(s)</span>
        <span class="metric-meta mono">${escapeHtml(shortHash(m.bronze_root_sha256_hex))}</span>
      </div>
      <div class="metric-box">
        <span class="metric-label">Tabelas Iceberg v2</span>
        <span class="metric-value">${escapeHtml(tables.length)} tabela(s)</span>
        <span class="metric-meta mono">${escapeHtml(shortHash(m.manifest_sha256_hex))}</span>
      </div>
      <div class="metric-box">
        <span class="metric-label">Coleções Vetoriais</span>
        <span class="metric-value">${escapeHtml(vectorCols.length)} coleção(ões)</span>
        <span class="metric-meta">${escapeHtml(vectorCols.reduce((acc, [, n]) => acc + Number(n || 0), 0))} chunk(s)</span>
      </div>
    </div>

    <p class="mono u-mt-sm u-mb-xs u-break-anywhere">
      manifest_sha256_hex: ${escapeHtml(m.manifest_sha256_hex)} · Payload SHA-256 local (${escapeHtml(localHash.verified_by)}): ${escapeHtml(shortHash(localHash.sha256_hex))}
    </p>

    <div class="chip-list">
      <span class="badge badge-muted">PMTiles SHA-256: ${m.pmtiles_sha256_hex ? escapeHtml(shortHash(m.pmtiles_sha256_hex)) : "Não compilado"}</span>
      <span class="badge badge-muted">Grafo CSR SHA-256: ${m.graph_sha256_hex ? escapeHtml(shortHash(m.graph_sha256_hex)) : "Vazio"}</span>
    </div>

    ${
      tables.length
        ? `<ul class="item-list u-mt-sm">
            ${tables
              .map(
                (t) => `
              <li class="item-row">
                <div class="item-head">
                  <strong class="mono">${escapeHtml(t.table_name)}</strong>
                  <span class="badge badge-primary">snapshot #${escapeHtml(t.current_snapshot_id)} · v${escapeHtml(t.metadata_version)} (${escapeHtml(t.snapshot_count)} snapshots)</span>
                </div>
              </li>
            `
              )
              .join("")}
          </ul>`
        : ""
    }

    <div class="btn-row">
      <button type="button" id="btn-download-fork-manifest" class="btn btn-primary btn-sm">
        Baixar ForkManifest (.json)
      </button>
      <button type="button" id="btn-probe-pmtiles" class="btn btn-secondary btn-sm">
        Testar PMTiles Range (HTTP 206)
      </button>
    </div>
    <p id="pmtiles-probe-status" class="item-meta u-mt-xs u-mb-0" aria-live="polite"></p>
  `;

  $("#btn-download-fork-manifest")?.addEventListener("click", () => {
    if (!latestForkManifest) return;
    const blob = new Blob([JSON.stringify(latestForkManifest, null, 2)], {
      type: "application/json;charset=utf-8"
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `capiba-fork-manifest-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showToast("ForkManifest (.json) baixado para espelhamento/auditoria.");
  });

  $("#btn-probe-pmtiles")?.addEventListener("click", async () => {
    const statusEl = $("#pmtiles-probe-status");
    if (statusEl) statusEl.textContent = "Consultando faixa byte 0-126 em /api/tiles/br.pmtiles…";
    try {
      const resp = await fetch(resolveTilesUrl(), {
        headers: { Range: "bytes=0-126" }
      });
      if (resp.status === 206) {
        const bytes = new Uint8Array(await resp.arrayBuffer());
        const magic = String.fromCharCode(...bytes.slice(0, 7));
        if (statusEl) {
          statusEl.textContent = `HTTP 206 Partial Content (${bytes.length} bytes recebidos · assinatura "${magic}") — Content-Range: ${resp.headers.get("content-range") || "ok"}.`;
        }
      } else if (resp.status === 404) {
        if (statusEl) {
          statusEl.textContent = "HTTP 404 — Arquivo PMTiles ainda não compilado neste nó.";
        }
      } else {
        if (statusEl) {
          statusEl.textContent = `Resposta HTTP ${resp.status} do endpoint /api/tiles/br.pmtiles.`;
        }
      }
    } catch (err) {
      if (statusEl) {
        statusEl.textContent = `Falha ao sondar /api/tiles/br.pmtiles: ${err.message}`;
      }
    }
  });
}

async function runCsrGraphInspection(ev) {
  if (ev) ev.preventDefault();
  const outEl = $("#csr-graph-result");
  if (!outEl) return;
  const kind = $("#csr-entity-kind")?.value || "contractor";
  const entityId = ($("#csr-entity-id")?.value || "").trim();
  const maxHops = Math.min(4, Math.max(1, Number($("#csr-max-hops")?.value || 3)));
  if (!entityId) {
    showToast("Informe o identificador da entidade para consultar o grafo CSR.");
    return;
  }

  renderSkeletonRows(outEl, 2);
  try {
    const report = await apiRequest(
      `/api/lakehouse/graph/${encodeURIComponent(kind)}/${encodeURIComponent(entityId)}?max_hops=${maxHops}`,
      { signal: createSlotSignal("csr-graph") }
    );
    const rings = report.shared_partner_rings || [];
    const chains = report.amendment_to_contractor_chains || [];
    const matches = report.nominal_mandate_matches || [];

    outEl.innerHTML = `
      <div class="chip-list u-mt-0">
        <span class="badge badge-primary">Raiz: ${escapeHtml(report.root?.label || report.root?.entity_id || entityId)}</span>
        <span class="badge badge-muted">Saltos: ${escapeHtml(report.hops_explored)} · Nós visitados: ${escapeHtml(report.visited_nodes_count)}</span>
        <span class="badge badge-muted">Volume ligado: ${escapeHtml(centsToBrlStr(report.total_linked_cents))}</span>
        ${
          report.homonymy_verification_required
            ? `<span class="badge badge-gold">homonymy_verification_required: conferência documental obrigatória contra homonímia</span>`
            : ""
        }
      </div>
      <div class="metrics-grid u-mt-sm">
        <div class="metric-box">
          <span class="metric-label">Anéis de Sócios Compartilhados</span>
          <span class="metric-value">${escapeHtml(rings.length)}</span>
        </div>
        <div class="metric-box">
          <span class="metric-label">Rotas Emenda &rarr; Contratada</span>
          <span class="metric-value">${escapeHtml(chains.length)}</span>
        </div>
        <div class="metric-box">
          <span class="metric-label">Coincidências Nominais (TSE)</span>
          <span class="metric-value">${escapeHtml(matches.length)}</span>
        </div>
      </div>
      ${
        rings.length || chains.length || matches.length
          ? `<ul class="item-list u-mt-sm">
              ${rings.map((r) => `<li class="item-row"><strong>Anel QSA:</strong> ${escapeHtml(r)}</li>`).join("")}
              ${chains.map((c) => `<li class="item-row"><strong>Rota Emenda:</strong> ${escapeHtml(c)}</li>`).join("")}
              ${matches.map((n) => `<li class="item-row"><strong>Coincidência nominal (exige verificação de homônimo):</strong> ${escapeHtml(n)}</li>`).join("")}
            </ul>`
          : `<p class="empty-state u-mt-sm">Nenhum vínculo societário ou de emenda de risco encontrado neste raio.</p>`
      }
      <p class="mono u-mt-xs u-mb-0">CSR SHA-256: ${escapeHtml(shortHash(report.graph_sha256_hex))}</p>
    `;
  } catch (err) {
    if (err?.kind === "aborted") return;
    renderErrorState(outEl, {
      title: "Consulta ao Grafo CSR",
      message: err.message,
      kind: err?.kind || "",
      onRetry: () => runCsrGraphInspection()
    });
  }
}

async function renderRehabLatticeCard(orgsRes) {
  const card = $("#rehab-lattice-card");
  if (!card) return;

  if (orgsRes.status !== "fulfilled") {
    renderErrorState(card, {
      title: "Erro ao carregar OSCs (RehabLattice)",
      message: orgsRes.reason?.message || "Lista de organizações indisponível.",
      kind: orgsRes.reason?.kind || "",
      onRetry: loadFederationAndLakehousePanel
    });
    return;
  }

  const allOrgs = Array.isArray(orgsRes.value) ? orgsRes.value : [];
  if (!allOrgs.length) {
    card.innerHTML = `
      <h2 class="card-title u-mb-xs">Governança Comunitária — RehabLattice CRDT</h2>
      <p class="empty-state">Nenhuma organização popular cadastrada no recorte selecionado.</p>
    `;
    return;
  }

  const drawRehabPage = async (pageNum) => {
    const pageSize = 8;
    const totalPages = Math.max(1, Math.ceil(allOrgs.length / pageSize));
    const safePage = Math.min(Math.max(1, pageNum), totalPages);
    const start = (safePage - 1) * pageSize;
    const pageOrgs = allOrgs.slice(start, start + pageSize);

    const rehabSettled = await Promise.allSettled(
      pageOrgs.map((org) =>
        apiRequest(`/api/community-orgs/${encodeURIComponent(org.id)}/rehab`, {
          signal: createSlotSignal(`rehab-${org.id}`)
        })
      )
    );
    const rehabById = new Map();
    pageOrgs.forEach((org, idx) => {
      rehabById.set(
        org.id,
        rehabSettled[idx]?.status === "fulfilled" ? rehabSettled[idx].value : null
      );
    });

    card.innerHTML = `
      <div class="item-head">
        <div>
          <h2 class="card-title u-mb-xs">Governança de OSCs — Reticulado RehabLattice (CRDT)</h2>
          <p class="card-subtitle u-m-0">
            Estado monótono de quarentena, canário, farmacovigilância e teto de condutância sem expor dados pessoais.
          </p>
        </div>
        <span class="badge badge-muted">${escapeHtml(allOrgs.length)} OSC(s)</span>
      </div>
      <div class="item-list-paginated js-rehab-orgs-slot u-mt-sm"></div>
    `;
    const slotEl = card.querySelector(".js-rehab-orgs-slot");
    renderPaginatedList(slotEl, allOrgs, {
      pageSize,
      page: safePage,
      ariaLabel: "Paginação de organizações no RehabLattice",
      renderItem: (org) => {
        const r = rehabById.get(org.id) || null;
        const phaseInfo = REHAB_PHASE_BADGE[r?.phase] || {
          label: r?.phase || org.verification_status || "Pendente",
          cls: "badge-muted"
        };
        return `
          <article class="item-row">
            <div class="item-head">
              <strong>${escapeHtml(org.name)}</strong>
              <span class="badge ${phaseInfo.cls}">${escapeHtml(phaseInfo.label)}</span>
            </div>
            <div class="item-meta">
              ID: <span class="mono">${escapeHtml(org.id)}</span> · Tipo: ${escapeHtml(org.org_type)}
            </div>
            ${
              r
                ? `<div class="chip-list u-mt-xs">
                    <span class="badge badge-primary">Geração ${escapeHtml(r.generation)}</span>
                    <span class="badge badge-muted">Condutância máx.: ${escapeHtml(ppmToPctStr(r.conductance_cap_millionths))}</span>
                    <span class="badge ${r.has_witness_power ? "badge-success" : "badge-danger"}">
                      Poder de testemunho: ${r.has_witness_power ? "Ativo" : "Suspenso"}
                    </span>
                    <span class="badge ${r.attested_fraud_count > 0 ? "badge-danger" : "badge-muted"}">
                      Fraudes atestadas: ${escapeHtml(r.attested_fraud_count)} · Vigília: ${escapeHtml(r.vigil_ticks)}
                    </span>
                  </div>`
                : `<p class="item-meta u-mt-xs u-mb-0">Estado RehabLattice indisponível.</p>`
            }
          </article>
        `;
      },
      onPageChange: (nextPage) => {
        drawRehabPage(nextPage);
      }
    });
  };
  await drawRehabPage(1);
}

export async function loadFederationAndLakehousePanel(options = {}) {
  const opts = options && typeof options === "object" && !(options instanceof Event) ? options : {};
  const manual = Boolean(opts.manual);

  const refreshBtn = $("#btn-refresh-federation-panel");
  const statusCard = $("#federation-status-card");
  const manifestCard = $("#lakehouse-manifest-card");
  const rehabCard = $("#rehab-lattice-card");
  if (statusCard) renderSkeletonRows(statusCard, 3);
  if (manifestCard) renderSkeletonRows(manifestCard, 3);
  if (rehabCard) renderSkeletonRows(rehabCard, 3);

  if (refreshBtn) {
    refreshBtn.disabled = true;
    refreshBtn.setAttribute("aria-busy", "true");
    refreshBtn.classList.add("is-loading");
  }

  try {
    const munId = state.activeMunicipality?.id || "";
    const orgsPath = munId
      ? `/api/community-orgs?territory_id=${encodeURIComponent(munId)}`
      : "/api/community-orgs";

    const results = await Promise.allSettled([
      apiRequest("/api/federation/status", { signal: createSlotSignal("fed-status") }),
      apiRequest("/api/federation/cue", { signal: createSlotSignal("fed-cue") }),
      apiRequest("/api/federation/audit-drilldown", { signal: createSlotSignal("fed-drilldown") }),
      apiRequest("/api/lakehouse/manifest", { signal: createSlotSignal("lh-manifest") }),
      apiRequest(orgsPath, { signal: createSlotSignal("fed-orgs") })
    ]);
    const [statusRes, cueRes, drillRes, manifestRes, orgsRes] = results;

    await Promise.all([
      renderFederationCard(statusRes, cueRes, drillRes),
      renderLakehouseCard(manifestRes),
      renderRehabLatticeCard(orgsRes)
    ]);

    if (manual) {
      const anyOk = results.some((r) => r.status === "fulfilled");
      showToast(
        anyOk
          ? "Federação e Lakehouse atualizados."
          : "Não foi possível atualizar Federação e Lakehouse."
      );
    }
  } finally {
    if (refreshBtn) {
      refreshBtn.disabled = false;
      refreshBtn.removeAttribute("aria-busy");
      refreshBtn.classList.remove("is-loading");
    }
  }
}

export function bindFederationEvents() {
  $("#btn-refresh-federation-panel")?.addEventListener("click", () => {
    loadFederationAndLakehousePanel({ manual: true });
  });
  $("#csr-graph-form")?.addEventListener("submit", runCsrGraphInspection);
}
