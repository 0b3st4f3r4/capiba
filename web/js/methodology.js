/* Capiba PWA — Methodological Catalog & Inverse-Reporting Bias Badges (`EVO-C05`)
 * Links rendered indicators and citizen-reporting channels to Plain Language glossary entries
 * without altering deterministic core scores or adding external dependencies.
 */

import { escapeHtml } from "./format.js";

const DEFAULT_METHODOLOGY = Object.freeze({
  glossaryId: "indicadores-oficiais",
  whatItMeasures: "Registro oficial agregado no recorte selecionado.",
  whatItDoesNotMeasure: "Dinâmicas locais fora do período de referência ou não captadas pela fonte.",
  reportingBiasDirection: "neutra",
  denominatorNote: "Consulte o ano-base e a escala territorial do indicador.",
  ecologicalScope: "municipal",
  inverseReportingRisk: false
});

export const INDICATOR_METHODOLOGY = Object.freeze({
  falabr: {
    glossaryId: "subnotificacao-inversa",
    whatItMeasures: "Pedidos e manifestações formalmente protocolados na ouvidoria (Fala.BR/LAI).",
    whatItDoesNotMeasure: "Problemas não protocolados em áreas sem acesso à internet ou sob receio de retaliação.",
    reportingBiasDirection: "subnotificacao_inversa",
    denominatorNote: "Mais registros costumam indicar ouvidoria mais acessível e menor sombra digital.",
    ecologicalScope: "municipal",
    inverseReportingRisk: true
  },
  sipia: {
    glossaryId: "subnotificacao-inversa",
    whatItMeasures: "Violações registradas pelos Conselhos Tutelares no SIPIA.",
    whatItDoesNotMeasure: "Incidência real de violações onde o Conselho Tutelar opera sem estrutura ou conectividade.",
    reportingBiasDirection: "subnotificacao_inversa",
    denominatorNote: "Crescimento nos registros pode refletir maior capacidade do conselho atuante, não piora.",
    ecologicalScope: "municipal",
    inverseReportingRisk: true
  },
  inss_aeat: {
    glossaryId: "subnotificacao-inversa",
    whatItMeasures: "Acidentes e doenças ocupacionais notificados entre trabalhadores com vínculo formal RGPS.",
    whatItDoesNotMeasure: "Acidentes no trabalho informal, agricultura familiar ou trabalho por conta própria.",
    reportingBiasDirection: "subnotificacao_inversa",
    denominatorNote: "Taxa incide apenas sobre o emprego formal; baixa cobertura oculta subnotificação.",
    ecologicalScope: "municipal",
    inverseReportingRisk: true
  },
  mte_trabalho_escravo: {
    glossaryId: "subnotificacao-inversa",
    whatItMeasures: "Autuações concluídas em fiscalizações trabalhistas do MTE (Lista Suja).",
    whatItDoesNotMeasure: "Ocorrências não fiscalizadas por déficit de auditores ou barreiras geográficas.",
    reportingBiasDirection: "subnotificacao_inversa",
    denominatorNote: "Ausência de autuações não prova inexistência de violações (depende de fiscalização).",
    ecologicalScope: "municipal",
    inverseReportingRisk: true
  },
  srag_infodengue: {
    glossaryId: "subnotificacao-inversa",
    whatItMeasures: "Notificações hospitalares/ambulatoriais na vigilância epidemiológica (SRAG/InfoDengue).",
    whatItDoesNotMeasure: "Sub-registro em territórios sem cobertura de atenção básica ou testagem.",
    reportingBiasDirection: "subnotificacao_inversa",
    denominatorNote: "Leitura conjunta com equipes ESF, CNES e conectividade local.",
    ecologicalScope: "municipal",
    inverseReportingRisk: true
  },
  algedonic_signals: {
    glossaryId: "subnotificacao-inversa",
    whatItMeasures: "Relatos cívicos enviados pela comunidade e confirmados coletivamente no Capiba.",
    whatItDoesNotMeasure: "Demandas em zonas com sombra digital ou silêncio forçado (`0 relatos != ausência`).",
    reportingBiasDirection: "subnotificacao_inversa",
    denominatorNote: "Interprete junto à conectividade (Anatel) e à estrutura local (IBGE MUNIC).",
    ecologicalScope: "local",
    inverseReportingRisk: true
  },
  ideb_anos_iniciais: {
    glossaryId: "indicadores-oficiais",
    whatItMeasures: "Fluxo escolar e proficiência média na rede pública dos anos iniciais (INEP/SAEB).",
    whatItDoesNotMeasure: "Trajetória individual de estudantes ou desigualdades internas entre turnos/bairros.",
    reportingBiasDirection: "media_agregada",
    denominatorNote: "Compara contra meta PNE/INEP no mesmo ano-base.",
    ecologicalScope: "municipal",
    inverseReportingRisk: false
  },
  ideb_anos_finais: {
    glossaryId: "indicadores-oficiais",
    whatItMeasures: "Fluxo escolar e proficiência média dos anos finais do ensino fundamental (INEP/SAEB).",
    whatItDoesNotMeasure: "Evasão fora da amostra SAEB ou diferenças intramunicipais.",
    reportingBiasDirection: "media_agregada",
    denominatorNote: "Compara contra meta PNE/INEP no mesmo ano-base.",
    ecologicalScope: "municipal",
    inverseReportingRisk: false
  },
  taxa_mortalidade_infantil: {
    glossaryId: "indicadores-oficiais",
    whatItMeasures: "Óbitos de menores de 1 ano por mil nascidos vivos (SIM/SINASC/IBGE).",
    whatItDoesNotMeasure: "Variações anuais estáveis quando há menos de 100 nascidos vivos (`small_live_births_lt_100`).",
    reportingBiasDirection: "variancia_pequeno_n",
    denominatorNote: "Denominador: nascidos vivos; interpretar com ressalva em municípios pequenos.",
    ecologicalScope: "municipal",
    inverseReportingRisk: false
  },
  saneamento_adequado_pct: {
    glossaryId: "falacia-ecologica",
    whatItMeasures: "Percentual de domicílios com abastecimento, esgotamento e coleta adequados (Censo/SNISA).",
    whatItDoesNotMeasure: "Déficits pontuais em ocupações, palafitas ou setores sem regularização.",
    reportingBiasDirection: "media_agregada",
    denominatorNote: "Em bairros sem dado próprio, o valor é herdado do município (`municipal_fallback`).",
    ecologicalScope: "municipal",
    inverseReportingRisk: false
  }
});

export function getMethodologyForKey(rawKey) {
  const k = String(rawKey || "").trim().toLowerCase();
  if (!k) return DEFAULT_METHODOLOGY;
  if (INDICATOR_METHODOLOGY[k]) return INDICATOR_METHODOLOGY[k];
  if (k.includes("falabr")) return INDICATOR_METHODOLOGY.falabr;
  if (k.includes("sipia")) return INDICATOR_METHODOLOGY.sipia;
  if (k.includes("inss") || k.includes("aeat")) return INDICATOR_METHODOLOGY.inss_aeat;
  if (k.includes("mte") || k.includes("trabalho_escravo") || k.includes("lista_suja")) {
    return INDICATOR_METHODOLOGY.mte_trabalho_escravo;
  }
  if (k.includes("srag") || k.includes("infodengue")) return INDICATOR_METHODOLOGY.srag_infodengue;
  if (k.includes("signal") || k.includes("algedon")) return INDICATOR_METHODOLOGY.algedonic_signals;
  if (k.includes("emenda") || k.includes("capag") || k.includes("fpm") || k.includes("fundeb") || k.includes("loa")) {
    return {
      ...DEFAULT_METHODOLOGY,
      glossaryId: "federalismo-fiscal",
      whatItMeasures: "Receitas, transferências constitucionais ou dotações orçamentárias (STN/CGU/SICONFI).",
      whatItDoesNotMeasure: "Autonomia real sem separar FPM/FUNDEB obrigatórios de emendas discricionárias."
    };
  }
  return DEFAULT_METHODOLOGY;
}

export function renderMethodologyBadgeHtml(rawKey, opts = {}) {
  const meta = getMethodologyForKey(rawKey);
  const glossaryId = opts.glossaryId || meta.glossaryId || "indicadores-oficiais";
  const label = opts.inverseOnly || meta.inverseReportingRisk ? "Viés de registro (subnotificação)" : "Ficha metodológica";
  const badgeClass = meta.inverseReportingRisk ? "badge-gold" : "badge-muted";
  const contextParts = [
    `Mede: ${meta.whatItMeasures}`,
    `Não mede: ${meta.whatItDoesNotMeasure}`,
    meta.denominatorNote
  ];
  if (opts.hasDigitalShadow) {
    contextParts.push("Alerta: município em zona de sombra digital (Anatel) — risco elevado de subnotificação.");
  }
  const titleText = contextParts.join(" | ");
  const fallbackChip = opts.municipalFallback
    ? `<span class="badge badge-gold" title="Valor herdado do município; não atribuir automaticamente ao bairro (risco de falácia ecológica).">Escala: municipal (herdado) <button type="button" class="glossary-btn" data-glossary-term="falacia-ecologica" aria-label="Explicar escala municipal e falácia ecológica">?</button></span>`
    : "";
  return `
    ${fallbackChip}
    <span class="badge ${badgeClass}" title="${escapeHtml(titleText)}">${escapeHtml(label)} <button type="button" class="glossary-btn" data-glossary-term="${escapeHtml(glossaryId)}" aria-label="Abrir ficha metodológica no glossário">?</button></span>
  `;
}
