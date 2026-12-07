# Parte VII — *The Superposed Aim* (`part-vii-introduction.md`, `93`–`99`, `part-vii-conclusion.md`)

**Escopo:** Capítulos `93`–`99` (mais abertura e conclusão da Parte VII) em cadência **capítulo-a-capítulo** (`INDEX.md:13`), sob **Adversariedade Tri-Família (`DEC-006`)**:
- **Gemini** (`@stoch-reader`) — leitura integral do `book-src/`, `crates/stoch-*` e provas `formal/` (Lean);
- **Claude Opus** (`@capiba-architect` e `@cross-verifier`) — auditoria arquitetural de módulos limpos do `capiba` (pós-Wave 6 `895d2b1`), detecção de regressões, poda e arbitragem cruzada;
- **DeepSeek** (`deepseek-flash`) — 3º juiz adversarial caçando consensos prematuros, falhas algébricas e armadilhas operacionais.

---

## Unidade VII.1 — `part-vii-introduction.md` + `Cap. 93` (*Fracturing the Frame Before the Seal*)

**Foco estocológico:** $T_1 \oplus T_2 \oplus T_6 \oplus T_7$ · horizonte $t < t_{\mathrm{disp}}$ · indecidibilidade pré-selo da moldura ($\mathrm{PRI}$, Teorema 1), resgate externo multi-lista + legitimidade testemunhal ($\delta_{\mathrm{status}}=0$), diluição finita de Lakatos $E_T / (K_{\max}+1)$ e reabertura contra-indutiva atestada (`CounterInductiveReopen`, `REOPEN_LOG`) subordinada ao **Regime III-B (`AlgedonicHalt`)**.

**Fontes de auditoria:**
- Gemini (`@stoch-reader`, `#319`): `/home/silvano-neto/.gemini/antigravity/brain/aa047109-78bb-49da-9a94-3a7df3ac49a7/scratch/parte7_u1_cap93_stoch_reader.md`
- Claude (`@capiba-architect`, `#320`; `@cross-verifier`, `#322`): `scratch/parte7_u1_cap93_capiba_architect.md` e `/home/silvano-neto/.gemini/antigravity/brain/8874d535-8ae4-4bf0-8c4a-77b1bba06bdc/scratch/parte7_u1_cap93_cross_verifier.md`
- DeepSeek (`deepseek-flash`): `/home/silvano-neto/.gemini/antigravity/brain/e5a36407-c7ea-4cee-8039-543182db7c6b/scratch/parte7_u1_cap93_deepseek_out.txt`

### Lente 1 — O que aprendemos / o que ressoa
1. **Selos criptográficos pós-despacho nunca auditam amputação pré-selo (`Teorema 1`, `93:27-39`):** $\mathcal{M}_{\mathrm{HMAC}}(\mathcal{I}_{\mathrm{disp}})$ prova ausência de adulteração após $t_{\mathrm{disp}}$, mas permanece observacionalmente equivalente para qualquer fração omitida $\alpha_{\mathrm{PRI}} \in [0, 1)$. No Capiba, a separação entre integridade de digest pós-selo (`routes/vault.rs`) e completude epistêmica (`OfficialOutcomeIndexOut`, `EpistemicBlindSpotOut`, `delta_status_zero`) reflete exatamente esse limite.
2. **Preempção de `AlgedonicHalt` (`Regime III-B`) sobre `CounterInductiveReopen` (`93:66, 72`):** alinhamento já fechado na Wave 6 (`capiba-stoch/src/core/step.rs` + `stoch-core/src/step.rs` `664e136c`) — `gov_corrupt` ou `TTS < TTR_eff` prevalece sobre reabertura e incompletude de instrumentos.
3. **Semântica `CoddValue::NotAskable` ($\pi_i \equiv 0$, `93:47`):** já tipada como aniquilador em `capiba-core`/`capiba-stoch`/`capiba-lakehouse` (`paraconsistent.rs:165-169`, `disclosure.rs:120`, `iceberg.rs:35, 55, 67`), impedindo zeros sintéticos em populações estruturalmente fora de consulta.

### Lente 2 — O que não cabe no Capiba (`PODA` implacável)
1. **Nenhum estimador numérico de `PRI` / $\alpha_{\mathrm{PRI}}$ em runtime (`DEC-154`):** $w_{\mathrm{true}}$ e $D_{\mathrm{true}}$ são não-observáveis no vault selado; `PRI` permanece estritamente conceitual e *ex post* (`part-vii-introduction.md:49`).
2. **Zero motor `Chao1`/`Chao2`, $M_{th}$ ou imputação bayesiana `Manrique-Vallier` no runtime (`93:48-60`):** exigiria *linkage* nominais individuais entre listas públicas, violando Zero-PII; o resgate multi-lista no Capiba opera por cruzamento institucional agregado em `ibge7` (`handoff-etl-parte7.md` §1).
3. **Zero tesouraria financeira / *clawback* `W_claw`, `q_claw` ou exponencial ilimitada em `u64` (`93:80`):** orçamentos públicos municipais não operam *staking* financeiro; usa-se exclusivamente caução lógica auditável anti-churn na cadeia `REOPEN_LOG`.
4. **Zero motor runtime contínuo de *e*-process / *e*-CUSUM / diluição `Lakatos` em censos anuais (`93:51, 57`).**
5. **Backlog não-regressivo preservado:** manter `DEC-025` em `algedonia_repo.rs` (`resolved_confirmed`) e adiar `NotAskable`/`ContestationRecord` fora da Wave 7.

### Lente 3 — O que avançamos no Capiba (aprovado em `DEC-154` para Wave 7, módulos limpos)
1. **`[P1]` Guardas anti-*frame-laundering* em `REOPEN_LOG` (`crates/capiba-federation/src/custody/mod.rs:597-671` + `crates/capiba-api/src/routes/federation.rs:1847-1948`):**
   - Exigir `rationale` não-vazio / não-whitespace (`400 BadRequest`, eliminando `""` silencioso em `routes/federation.rs:1906`);
   - Exigir causalidade bitemporal contra o selo reaberto: `valid_ts >= prior_control.valid_ts && tx_ts >= prior_control.tx_ts` (`400 BadRequest`);
   - Bloquear `"append"` com `409 Conflict` durante `local_halt_active || SolarState::PreLvdShutdown` (mesmo padrão de `emergency_lease_handler`, mantendo `"list"` disponível para auditoria);
   - Substituir a aceitação plana `escrow_deposit == 1` por piso anti-churn **por `prior_control_seq`** limitado a `min_escrow = 1_u64 << r_same_seal.min(20)` (evita tanto reabertura trivial a custo `1` quanto overflow/DoS em `u64` apontado pelo DeepSeek `C.1`, mantendo selos novos com piso `1` e preservando todos os testes existentes) + expor `next_min_escrow`.
2. **`[P2]` Visibilidade de reaberturas na verificação do Cofre Temporal (`crates/capiba-api/src/routes/vault.rs:122-184`):**
   - Em `CustodyCheck::Mirrored(seq, ..)`, expor `reopen_count` e `reopen_seqs` das entradas em `REOPEN_LOG` com `prior_control_seq == seq`, sem invalidar `valid: true` (a verificação criptográfica pós-selo segue válida, porém transparente quanto a reaberturas da moldura).

### Lente 4 — O que questionamos e enfileiramos no `stochology` (`DEC-155`)
1. **`[P2-EDITORIAL]` Unificação notacional em `book-src/93-fracturing-the-frame-before-the-seal.md:72`:** alinhar `B_{\mathrm{eff}}(\rho_{\mathrm{buf}})` para `B_{\mathrm{eff}}(\rho_{\mathrm{queue}})` em sincronia com `part-vi-conclusion.md:31` (já unificado em `664e136c`), `91:34` e `98`.
2. **Paridade de custódia em `crates/host-workspace/stoch-custody/src/lib.rs:510-585`:** espelhar os guardas puros de `append_counter_inductive_reopen` (`!rationale.is_empty()`, monotonicidade bitemporal contra `prior_control`, e dobra limitada `1_u64 << r_same_seal.min(20)`).
3. **Ataques refutados (`100% PODA` no DeepSeek):** `B.1` ($K_{\max}$ já é explicitamente *pre-enumerated/fixed* em `93:57` e $k > K_{\max}$ cai em `BudgetExceeded`), `B.2` (`93:78` já exige $\mathbb{E}_{H_0}[E^{(m)} \mid \mathcal{F}_{t_{m-1}}] \le 1$ pela lei da torre), `B.3` ($w_{\min} \le 1/H_{\mathrm{mix}}$ já decorre da janela finita), `B.4` (mesma moeda do ledger em $q_{\mathrm{claw}}$) e `B.5` ($\tau_{\mathrm{reopen}}(r)$ já explicitado $\ne$ latências $\tau$ em `93:80`).

### Lente 5 — O que verificamos sobre dados & pontos cegos (`handoff-etl-parte7.md` §1, `DEC-156`)
- **`cnes.rs:80-145, 871-918, 1115-1308` (`[P1]`):** o filtro atual descarta `CONCLA 2xxx` conveniado ao SUS, amputando leitos/UTI contratados — mas liberar `2xxx` sem filtro inflaria clínicas privadas para `"ubs"`; arbitrada a esfera `"private_sus_contracted"` com critério restrito (`qt_sus > 0` ou vínculo SUS em `{5,7,20,21,36,39,62,70,73}`, vedando `tp_unidade == 22` e vedando mapeamento para `"ubs"`).
- **`facility_geo.rs:550-635` & `suas.rs:34-84, 360-402` (`[P2]`):** expor contadores de coordenadas ausentes/inválidas sem sobrescrever `updated_at` nem coagir unidades desconhecidas para `"CRAS"`.
- **Oportunidades Zero-PII (`Fase 7B`):** *Censo SUAS Unidades de Acolhimento* (`P1`, estritamente municipal sem geocodificação de abrigos sigilosos), *IBGE Censo 2022 Domicílios Coletivos* (`P2`, fora de `populacao_total`) e *SENAPPEN SISDEPEN* (`P2`, com rótulo explícito de município-sede do estabelecimento); *CNJ SNA* **podado** por mismatch comarca $\ne$ `ibge7` e risco Zero-PII em células pequenas ($n < 5$).

---

## Unidade VII.2 — `Cap. 94` (*Yesterday's Crosswind in the String*)

**Foco estocológico:** $T_2 \oplus T_3 \oplus T_4 \oplus T_5$ · horizonte $t \in (t_{\mathrm{disp}}, t_0)$ · *pushforward* não-compensatório ($R_t, O_t, Q_t, W_{\mathrm{allostatic},t}, \Theta_{\mathrm{basin},t}$), quarentena de bandas invertidas ($L > U$, Stoye `94:53`), viés de suporte / truncamento *anti-Gettier* (`94:57-82`) e limites exatos de Manski vs. contrafactuais sintéticos (`94:95-106`).

**Fontes de auditoria:**
- Gemini (`@stoch-reader`, `#324`): `/home/silvano-neto/.gemini/antigravity/brain/aa047109-78bb-49da-9a94-3a7df3ac49a7/scratch/parte7_u2_cap94_stoch_reader.md`
- Claude (`@capiba-architect`, `#325`; `@cross-verifier`, `#327`): `scratch/parte7_u2_cap94_capiba_architect.md` e `/home/silvano-neto/.gemini/antigravity/brain/8874d535-8ae4-4bf0-8c4a-77b1bba06bdc/scratch/parte7_u2_cap94_cross_verifier.md`
- DeepSeek (`deepseek-flash`): `/home/silvano-neto/.gemini/antigravity/brain/e5a36407-c7ea-4cee-8039-543182db7c6b/scratch/parte7_u2_cap94_deepseek_out.txt`

### Lente 1 — O que aprendemos / o que ressoa
1. **Recusa Stage-1 de extensões invertidas e exaustão (`capiba-stoch/src/core/accept.rs:4-7, 257` & `math/mod.rs:166-170`):** o núcleo estocológico recusa `L > U`, `R_res < 0` e `C <= 0`, impedindo que intervalos invertidos sejam promovidos ao interior admissível (`94:39`).
2. **Guarda de censura à direita de Peterson (`capiba-core/src/reputation.rs:269-286`, `DEC-075`):** protege sinais dentro do SLA contra `Collapse` prematuro e impede `Interior` sem resposta material oficial.
3. **Desgaste alostático e *pushforward* longitudinal (`capiba-federation/src/governance.rs:473-624`, `capiba-lakehouse/src/iceberg.rs:946-1110`):** `AllostaticCareLedger` persiste $W_{\mathrm{allostatic},t}$ em `CustodyLedger`, enquanto a dobra Iceberg preserva `trajectory_hiatus_years`, `fiscal_liquidity_deficit`, guarda de colapso provisório e `theta_basin_ppm` ex-post fora da tríade.

### Lente 2 — O que não cabe no Capiba (`PODA` implacável)
1. **Zero inversor paramétrico de Pareto truncado ($(\alpha, y_0, y_{\mathrm{cens}})$) ou motor de alavancagem Kelly (`f*`, `f_0`, `f_solv`, `94:67-93`) em runtime:** dados municipais públicos não operam como difusão contínua de portfólio.
2. **Zero injeção online de tempestades contrafactuais sintéticas ($\varepsilon_{\mathrm{cf}}, y_{\mathrm{cf}}$) ou DRO Wasserstein-1/$\phi$-divergência (`94:95-106`):** violaria o invariante *Zero Dado Sintético* se misturado a escores públicos.
3. **Zero estimador pseudoverdadeiro $\theta^\ast$ de Stoye (`94:53`) e zero otimizador monetário $p^\ast_{\mathrm{CL}}(L_{\mathrm{affected}})$ (`94:51`, `DEC-013`).**
4. **Podada a interpolação de hiatos em `iceberg.rs:1054-1071`:** arbitragem verificou que `br-pe-gap` (`iceberg.rs:2516-2539`, `P2-4B2`) asserziona explicitamente que hiatos (`2020->2024`) não sintetizam `liquidity_tail_ruin_risk`.

### Lente 3 — O que avançamos no Capiba (`DEC-157` + espelho `DEC-158` para Wave 7, módulos limpos)
1. **`[P1]` Quarentena de bandas invertidas em `evaluate_triad_bands` (`crates/capiba-core/src/reputation.rs:448-487` × `official_index.rs:1134-1174`):**
   - Detectar `lo_ppm > hi_ppm`, expor `inverted_axes: Vec<&'static str>`, forçar `binding_axis_inconclusive = true` e `min_lo_ppm = None, min_hi_ppm = None` quando `!inverted_axes.is_empty()`, preservando `independently_breached_axes` e incluindo eixos invertidos em `tied_or_overlapping_axes` (+ teste unitário `lo_ppm > hi_ppm`). Verificado em `official_index.rs:1162-1226` que `None` não infla `base_outcome_ppm`/`final_score_ppm` (refutando o receio `C3` do DeepSeek).
2. **`[P1 — redesenho aditivo evitando regressão C1/C2]` Transparência de censura de suporte em `diagnostics.rs:545-655` (`MurphyBrierReport`):**
   - Manter `beats_climatology` intacto (preserva o teste `n = 8` em `diagnostics.rs:1010-1019` e impede travamento permanente quando `public_contracts.updated_at` cresce em refreshes rotineiros de `lakehouse_sync.rs:2642`), adicionando campos aditivos em `i128` sobre `n + excl >= 1`: `excluded_share_ppm`, `brier_manski_lower_ppm`, `brier_manski_upper_ppm` e `support_censoring_warning = lookahead_excluded_n > 0 && excluded_share_ppm >= 200_000`.
3. **`[P2 — escopado apenas a lakehouse_sync.rs:1268]` Exposição assinada de super-empenho no fallback LOA:**
   - Remover `.max(0)` usando diferença assinada `((i128::from(loa_auth) - i128::from(loa_comm)) / 100) as i64` para expor `loa_comm > loa_auth` como `fiscal_liquidity_deficit = true` (preservando `br-pe-crossyr` `:3616` e mantendo `iceberg.rs:1054-1071` intocado).
4. **`[P2-DOC]` Sincronia de rustdoc em `crates/capiba-stoch/src/core/step.rs:88-90`:** atualizar o comentário do módulo em espelho com `stochology` (`DEC-158`) para refletir `gov_corrupt` verificado antes de `Incomplete`/`reopen_sealed`.

### Lente 4 — O que questionamos e enfileiramos no `stochology` (`DEC-158`)
1. **`book-src/94-yesterdays-crosswind-in-the-string.md` 100% `KEEP-CLEAN`:** oráculos CI (`check_style_and_citations`, `check_crossrefs`, `check_notation`, `check_symbolic_math` 13/13) aprovados e ataques `A1`–`A6` do DeepSeek 100% refutados contra o texto em `#327` (`X = g_gross - Y`, `W_0 = 1`, guarda literal `y_max > g_gross - r` em `94:87`, clamp `m_{vital,2} = 0` em `94:42`, $\varepsilon_{\mathrm{cf}}$ externo em `94:103` e pesos $\sigma$ de Stoye em `94:53`).
2. **`[P2-DOC]` `crates/stoch-core/src/step.rs:88-90` (espelhado em `capiba-stoch`):** atualizar rustdoc defasado (`"incomplete instrumentation quarantines, followed by channel integrity"`) após `664e136c` ter movido `gov_corrupt` (`:165-169`) para antes de `Incomplete`/`reopen_sealed`.

### Lente 5 — O que verificamos sobre dados & pontos cegos (`handoff-etl-parte7.md` §2, `DEC-159`)
- **Fase 7A:** `infodengue.rs:130-165, 316-370` (`[P1]` persistir acumulado anual sem cauda provisória + pico anual `1..=4` + snapshot semanal separado e validar `min <= max`), `registro_civil.rs:4-9, 44-59, 336-360` (`[P1]` `parse_sidra_count_value` mapeando `"-"` -> `Some(0.0)` estritamente para contagens, mantendo `".."/"..."/"X"` -> `None`), `anatel.rs:251-265` (`[P2]` último `(yr, mes)` por município com `reference_period = "YYYY-MM"` e `is_provisional = 1`, sem limiar mágico `80%`).
- **Fase 7B (`Zero-PII`, `ibge7`, fora dos eixos):** **STN `SADIPEM/PVL`** (`[P1]`, selo lateral proibido de somar com SICONFI RGF DCL / `reserve_i64`), **IBGE `PAM 5457`** (`[P2]`, `area_plantada > 0`, última safra `is_provisional = 1`, fora de `s_vital_ppm`) e **BACEN `SICOR/PROAGRO`** (`[P3 — opcional]`, estritamente auditoria cruzada `T3×T6` contra `S2iD`+`PAM`, vedado em `m_vital`/solvência pública).
