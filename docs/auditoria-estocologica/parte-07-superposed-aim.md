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

---

## Unidade VII.3 — `Cap. 95` (*Collision at Ten Bits per Second*)

**Foco estocológico:** $\bigoplus_{j=1}^7 T_j$ · horizonte $t_0$ · gargalo cognitivo de $10\text{ bits/s}$, fila $GI/G/1$/$M/M/1$ e *Compliance DoS* ($B_{\mathrm{audit}}^{(\varepsilon)}$, $\rho_{\mathrm{cog}}^{(\varepsilon)}$), *fluent wrongness* vs *opaque correctness*, fronteira chanfrada $\mathrm{Vol}_{\mathrm{chamfer}}(\tau)$, frequências naturais inteiras, preempção lexicográfica (`Regime III-B`) e desgaste alostático ($W_{\mathrm{allostatic},t}$ com $\Delta W_{\mathrm{rest},t} > 0$).

**Fontes de auditoria:**
- Gemini (`@stoch-reader`, `#329`): `/home/silvano-neto/.gemini/antigravity/brain/aa047109-78bb-49da-9a94-3a7df3ac49a7/scratch/parte7_u3_cap95_stoch_reader.md`
- Claude (`@capiba-architect`, `#330`; `@cross-verifier`, `#332`): `/home/silvano-neto/.gemini/antigravity/brain/ce56e06d-404e-429a-8829-d536ce61378c/scratch/parte7_u3_cap95_capiba_architect.md` e `/home/silvano-neto/.gemini/antigravity/brain/8874d535-8ae4-4bf0-8c4a-77b1bba06bdc/scratch/parte7_u3_cap95_cross_verifier.md`
- DeepSeek (`deepseek-flash`): `/home/silvano-neto/.gemini/antigravity/brain/e5a36407-c7ea-4cee-8039-543182db7c6b/scratch/parte7_u3_cap95_deepseek_out.txt`

### Lente 1 — O que aprendemos / o que ressoa
1. **Preempção lexicográfica `T5` e custódia de relógios (`capiba-stoch/src/core/step.rs:139-180`, `algedonia.rs:103-146`, `routes/federation.rs:1536-1565`):** relógios ausentes ou negativos caem em `Quarantine(T5)`, `TTS < TTR_eff` dispara `AlgedonicHalt` à frente de incompletude/`reopen_sealed`, e `DEC-144` bloqueia supressão de `PreLvdShutdown` via `req.tts` inflado (`95:77-79`).
2. **Divulgação `Level1Cue` de 8 bits e frequências naturais (`disclosure.rs:146-196`, `routes/federation.rs:700-780`, `routes/reputation.rs:65-71`):** emissão lock-free abaixo de $10\text{ bits/s}$ por evento e contagens naturais inteiras alinhadas a `Gigerenzer & Hoffrage (1995)` (`95:73`).
3. **Saturação de API e descanso alostático (`security.rs:113-136, 251-365`, `capiba-federation/src/governance.rs:610-655`):** `RateLimiter` por categoria (`assistant=12/min`, `write=60/min`), isolamento de `flagged_anomaly` fora do `LIMIT 50` (`capiba-store/src/lib.rs:2654-2666`), `AllostaticCareLedger` já equipado com `record_rest_recovery` + histerese Schmitt (`CAP-47-3`) e pré-compilação offline no lakehouse.

### Lente 2 — O que não cabe no Capiba (`PODA` implacável)
1. **Zero solver live $M/M/1$ / $GI/G/1$ de Kingman** (`B_audit^(eps)`, $\rho_{\mathrm{cog}}^{(\varepsilon)}$, `ln(1/eps)`, `95:35-45`) em rotas síncronas.
2. **Zero integrador de volume chanfrado** (`Vol_chamfer(\tau)`, $\Delta_{\mathrm{cut}}$, $|\det J_\psi|$, `95:53-67`).
3. **Zero `DPP` repulsivo online, *e*-CUSUM / mixture *e*-process em rotas HTTP (`95:73-75`), estimador Pinsker–Wald KL (`95:47`), ODE de Seneca (`Bardi`) ou ABM `ROC(t)` (`Schunck`, `95:85`).**

### Lente 3 — O que avançamos no Capiba (`DEC-160` para Wave 7, módulos limpos)
1. **`[P1]` OR monotônico no desgaste alostático em `solar_reading_handler` (`crates/capiba-api/src/routes/federation.rs:1518-1520`):**
   - Substituir `req.vital_floor_breached.unwrap_or_else(|| rt_ref.care_ledger.vital_floor_breached(200_000))` por `req.vital_floor_breached.unwrap_or(false) || rt_ref.care_ledger.vital_floor_breached(200_000)`, impedindo que `Some(false)` mascare exaustão persistida no ledger; **ataque `B1` refutado** pelo próprio código (`capiba-federation/src/governance.rs:610-655` + `POST /api/federation/care-ledger` `recovery_units` já desarmam o latch após descanso auditado), com **teste unitário de 3 fases** (esgotar `care_ledger` -> `solar` com `Some(false)` mantém `true` -> `care-ledger` `recovery_units` desarma para `false`).
2. **`[P2]` Teto cognitivo aditivo em `verify_llm_output` (`crates/capiba-api/src/harness.rs:70-108, 1230, 1488-1526`):**
   - Incorporando a crítica `B2` (renomeado de `opaque_correctness_warning`), expor de forma aditiva (`#[serde(default)]`) em `HarnessReport`: `answer_word_count: usize` e `cognitive_budget_exceeded: bool` (`answer_word_count > 250 || evidential_claims.len() > 8`, ancorado no contrato `"máx. ~220 palavras"` de `:1230`), sem quebrar nenhum teste existente.
3. **`[P2]` Limite anti-*flood* cross-domínio com guardas `B3` (`crates/capiba-store/src/algedonia_repo.rs:380-411` + `crates/capiba-store/src/postgres_adapter/signals.rs:488-525`):**
   - Aplicar `let limit = cfg.burst_max_unverified_signals.max(1);` (evita `>= 0` degenerado) e teto cross-domínio estritamente por remetente `same_reporter_territory_cnt >= limit.saturating_mul(3)` (`= 15` sinais não-corroborados em `60 min` no mesmo território), preservando emergências multi-setoriais legítimas e mantendo intacta a regra multi-remetente `DEC-028` (`lib.rs:2097-2155`).
4. **`[P2-DOC]` Documentação precisa de `within_10bps_ceiling` (`routes/federation.rs:769`, `routes/reputation.rs:91`):** manter booleano intacto (`true`, asserzionado por 3 testes contratuais) e documentar explicitamente que certifica tamanho de pacote síncrono (`8 bits <= 10 bits/s` a `<= 1 cue/s`), não taxa de requisições HTTP.

### Lente 4 — O que questionamos e enfileiramos no `stochology` (`DEC-161`)
1. **`book-src/95-collision-at-ten-bits-per-second.md` 100% `KEEP-CLEAN`:** oráculos CI (`PASS`, `check_symbolic_math` `13/13`), SymPy e arbitragem `#332` refutaram 100% dos ataques `A1`–`A4` do DeepSeek (`S_{\mathrm{delib}} \sim \mathrm{Exp}(\mu - \lambda) \implies \mathbb{P}(S_{\mathrm{delib}} > T_{\mathrm{rem}}^{\mathrm{delib}}) = e^{-1}` exato em $\tau_{\mathrm{delib}} = T_{\mathrm{rem}}^{\mathrm{delib}}$ para todo $\lambda > 0$; $(1-\tau)^2(1 - B_{\mathrm{gov},\min}/\kappa_{\mathrm{gov}})$ tem grau 3 nas 3 arestas; $\tau \in (0, 1)$ aberto com `iff` de inviabilidade; Lema 1 de Kaufmann et al. 2016 exato sem supor igualdade de *overshoot*).
2. **`[P2-PARIDADE OPCIONAL]` `crates/host-workspace/stoch-host/src/governance.rs:151-195`:** espelhar `record_rest_recovery` (com histerese Schmitt de `capiba-federation/src/governance.rs:610-655`) no lote consolidado da Parte VII, fechando a lacuna `A5` / Advisory #1 sobre $\Delta W_{\mathrm{rest},t} > 0$ (`95:89`).

### Lente 5 — O que verificamos sobre dados & pontos cegos (`handoff-etl-parte7.md` §3, `DEC-162`)
- **Fase 7A:** `eixo_f_ouvidorias.rs:1486-1600` (`[P1]` LAI e-SIC com `lai_pedidos_abertos`, `lai_taxa_censura_pct`, `lai_pedidos_acima_30d` e `lai_tempo_p90_resposta_dias` p/ `n >= 10`) e `amendments.rs:307-377` (`[P1]` `ob_complete = false` em erro HTTP/JSON e teto de páginas + paginação `offset` por bloco de 50 planos + `acc.is_complete &= ob_complete`).
- **Fase 7B (`Zero-PII`, `ibge7`, fora dos eixos):** **IBGE `MUNIC` `Recursos Humanos`** (`[P1]`, Adm. Direta vs Indireta separadas, `reference_year` exato), **IBGE `MUNIC` `Gestão de Riscos / COMPDEC`** (`[P1]`, flags separadas com `reference_year` exato, sem média de Stevens, rótulo de autodeclaração p/ `FdeState::Both`), e **`CNES` Bulk `SAMU 192`** (`[P2]`, `tp_unidade = 42, 76`, dedup `(co_cnes, competencia)`, rotulado estritamente como infraestrutura/frota sediada — ausência local = `Inapplicable`, jamais afirmando "cobertura municipal 192").

---

## Unidade VII.4 — `Cap. 96` (*Arrows That Bend the Strata*)

**Foco estocológico:** $T_4 \oplus T_3 \oplus T_5 \oplus T_6$ · horizonte $(t_0, t_1)$ · causalidade descendente e mapa acoplado recorrente $\Phi(H_t, \eta_t)$, transferência de variância de Jensen ($\Delta_J$) e bifurcação em dobra ($\Delta_{\mathrm{fold}}$), disjuntores sacrificiais (*nilpotent islanding* vs *subcritical contractive damping*, Wirtinger–RCC / Anderson–Morley, histerese *half-open* canária + *sunsets* Brake 3), *shell-splitting* / *veil-piercing*, e limite anti-Pitagórico ($P=3, n=7, \binom{7}{3}=35$, processos trans-estratificados sem 4º eixo).

**Fontes de auditoria:**
- Gemini (`@stoch-reader`, `#334`): `/home/silvano-neto/.gemini/antigravity/brain/aa047109-78bb-49da-9a94-3a7df3ac49a7/scratch/parte7_u4_cap96_stoch_reader.md`
- Claude (`@capiba-architect`, `#335`; `@cross-verifier`, `#337`): `/home/silvano-neto/.gemini/antigravity/brain/ce56e06d-404e-429a-8829-d536ce61378c/scratch/parte7_u4_cap96_capiba_architect.md` e `/home/silvano-neto/.gemini/antigravity/brain/8874d535-8ae4-4bf0-8c4a-77b1bba06bdc/scratch/parte7_u4_cap96_cross_verifier.md`
- DeepSeek (`deepseek-flash`): `/home/silvano-neto/.gemini/antigravity/brain/e5a36407-c7ea-4cee-8039-543182db7c6b/scratch/parte7_u4_cap96_deepseek_out.txt`

### Lente 1 — O que aprendemos / o que ressoa
1. **Paridade estrita *kernel-only* (`DEC-104`, `capiba-stoch/src/math/mod.rs:252-317, 555-585`):** `thm3_max_delay` (com $\rho_{\mathrm{sec}}$ bruto, Doppler e $\sqrt{2}$ basal) e `anderson_morley_utilization` (orçamento global uniforme $B$ com arredondamento `div_ceil`) preservam paridade exata com `stoch-math` sem vazar controle espectral ao runtime HTTP (`96:79`).
2. ***Sacrificial breaker*, histerese *half-open* e *sunsets* Brake 3 (`solar.rs:246-260, 331-342`, `governance.rs:35-165`, `routes/federation.rs:1256-1355`):** debounce de 2 ticks + `CONTINGENCY_TAPE` + recuperação gradual impedindo salto direto de `PreLvdShutdown` a `Nominal`, combinados ao teto de 30 dias e *cooldown* de 1h em `EmergencyLease` (`96:81`).
3. **Fracionamento `cnpj_root_8` + anti-Gatecrasher `P1-3B2` + limite anti-Pitagórico (`diagnostics.rs:269-430`, `graph.rs:499-504, 1821-1836`, `official_index.rs`):** 3 eixos nucleares com `theta_basin_ppm` estritamente *ex post* e sem 4º eixo sintético (`96:83, 89-101`).

### Lente 2 — O que não cabe no Capiba (`PODA` implacável)
1. **Zero simulador live de mapa acoplado recorrente $\Phi(H_t, \eta_t)$ (`96:39`), solver de bifurcação $\Delta_{\mathrm{fold}}$/Jacobiano (`96:63-67`) ou amplificador $(1 - J(\bar d_-)^2)^{-1}$.**
2. **Zero controlador topológico Wirtinger–RCC / Anderson–Morley fora do espelho *kernel-only* (`DEC-104`).**
3. **Zero 4º eixo de Leontief, 36º estrato ou motor falimentar de subordinação societária (`96:81-83, 89-101`).**
4. **Podas técnicas da arbitragem (`B1`–`B4`, `C4`, `C7`):** podadas arestas clique `SameCnpjRoot` $O(k^2)$/`weight=0` (`B1`–`B3`), guarda `#[cfg(test)]` em `routes/federation.rs` (`B4`), `tcu_group_root8_exposure` em `compras_pgfn_tcu.rs:1892-1915` (`C4`) e `ANA CNARH` (`C7`).

### Lente 3 — O que avançamos no Capiba (`DEC-163` para Wave 7, módulos limpos)
1. **`[P1]` Índice $O(N)$ de grupos econômicos `cnpj_root_8` no `CsrCivicGraph` (`crates/capiba-lakehouse/src/graph.rs:127-135, 1013-1172`):**
   - Incorporando `B1`–`B3` sem criar cliques $O(k^2)$ nem mutar `GraphEdgeKind`/`graph_sha256_hex`, manter índice auxiliar `root8_to_contractors: BTreeMap<String, Vec<u32>>` em `CsrInner` e popular `#[serde(default)] pub shared_cnpj_root_branches: Vec<String>` em `GraphRiskReport` (priorizando irmãs com `SanctionedBy`, `.take(32)` + contagem excedente, sem contaminar `sanctioned_entities` / `P1-3B2`).
2. **`[P1]` Runtime puro anti-bypass de relógio futuro em `emergency_lease_handler` (`crates/capiba-api/src/routes/federation.rs:1241, 1311-1345`):**
   - Incorporando `B4` (pois `tests/cybernetics_multi_instance.rs:1360` compila sem `#[cfg(test)]`): em `"issue"`, executar o loop `existing_leases` primeiro checando `existing.is_active(server_now) || existing.is_active(now_epoch) || server_now < existing.sunset_epoch.saturating_add(MIN_LEASE_COOLDOWN_SECS) || signed.lease.issued_epoch < existing.sunset_epoch.saturating_add(MIN_LEASE_COOLDOWN_SECS)` (preservando `StoreError::Conflict` em `:2349-2363`), e logo após o loop rejeitar pré-emissão futura `signed.lease.issued_epoch > server_now.saturating_add(60)` com `BadRequest`, mantendo `"renew"` (`:1360`) intacto.
3. **`[P2]` Limpeza + contador de omissão em `detect_contract_splitting` (`crates/capiba-lakehouse/src/diagnostics.rs:288-326`):**
   - Ignorar `authority_unit_id.trim().is_empty()` na agregação por unidade gestora (evitando falso-positivo legal do art. 75 §1º I) **e** expor `#[serde(default)] pub unattributed_authority_unit_contracts_n: usize` em `GoldDiagnosticsReport` (`B6`).

### Lente 4 — O que questionamos e enfileiramos no `stochology` (`DEC-164`)
1. **`[P2-EDITORIAL]` `book-src/96-arrows-that-bend-the-strata.md:67` (`A1` calibrado em `#337`):** explicitar `whenever \Delta_{\mathrm{fold}} \ge 0` antes dos dois-pontos na caracterização de raízes reais em `[0, 1]` (`2a\gamma_{\mathrm{conv}} \ge 1 - a` e `L_{\mathrm{eff}} \ge 1 - a(1 + \gamma_{\mathrm{conv}})` exigem existência real $\Delta_{\mathrm{fold}} \ge 0 \iff L_{\mathrm{eff}} \le (1-a)^2/(4a\gamma_{\mathrm{conv}})$).
2. **Ataques `A3`–`A8` refutados & paridade `KEEP-CLEAN`:** $J(\bar d_+) = 1 + \sqrt{\Delta_{\mathrm{fold}}} > 1$ e `separatrix` já explicitados (`96:65-67`), `M_cyc` exato para 1 seta descendente (`96:29`), guardas interior/pré-clamp já impressas (`96:57-81`), paridade integral em `stoch-math/src/lib.rs:260-325` e `StochologyInvariants.lean:130, 180-184`.

### Lente 5 — O que verificamos sobre dados & pontos cegos (`handoff-etl-parte7.md` §4, `DEC-165`)
- **Fase 7A:** `cgu_sancoes.rs:613-718` (`[P1]` objeto idempotente `cgu_group_root8_exposure` com `"match_scope": "cnpj_root_8"` sem booleano de culpa herdada e limpeza pós-expiração + remover sobrescrita `updated_at = ?2` em `:708` sobre `public_facilities`); **podado (`C4`)** `tcu_group_root8_exposure` (`compras_pgfn_tcu.rs:1892-1915`).
- **Fase 7B (`Zero-PII`, `ibge7`, fora dos eixos):** **IBGE `MUNIC` `Consórcios Públicos`** (`[P1]`, binárias por área, `reference_year` exato, proibido somar municípios membros em contagem na UF `C5`), **MPT-OIT / INSS `SmartLab / AEAT`** (`[P1]`, `CAT` separada de **novas concessões** `B91` com caveat formal/estabelecimento `C6`), **IBGE `Censo Agro 2017` SIDRA `6898`** (`[P2]`, safra estática `2017`, proibida tendência vs 2006 `C8`); **podado (`C7`)** `ANA CNARH` (viés federal).

---

## Unidade VII.5 — `Cap. 97` (*The Hijacked Kairós and Exception*)

**Foco estocológico:** $T_5 \oplus T_1 \oplus T_6 \oplus T_7$ · horizonte $t_0^+$ · sabotagem algédonica perecível (Braço 1: dreno silencioso $\tau_{\mathrm{ruin}} = \lceil R_0/(hB) \rceil$, saturação de alarmes, bifurcação sentinela $m=1$ vs discricionários $\delta_{\mathrm{status}}=0$), captura schmittiana da exceção (Braço 2: $\rho_{\mathrm{buf}} > \rho_{\mathrm{buf,crit}}$, *care expenditure cliffs*, *moral injury* vs *burnout*), pré-compromisso constitucional (`Elster 1979`, Freio Reflexivo 3, 4 Invariantes) e co-reporte de violação de sobrevivência + corrupção de governança no dossiê $T_7$.

**Fontes de auditoria:**
- Gemini (`@stoch-reader`, `#339`): `/home/silvano-neto/.gemini/antigravity/brain/aa047109-78bb-49da-9a94-3a7df3ac49a7/scratch/parte7_u5_cap97_stoch_reader.md`
- Claude (`@capiba-architect`, `#340`; `@cross-verifier`, `#342`): `/home/silvano-neto/.gemini/antigravity/brain/ce56e06d-404e-429a-8829-d536ce61378c/scratch/parte7_u5_cap97_capiba_architect.md` e `/home/silvano-neto/.gemini/antigravity/brain/8874d535-8ae4-4bf0-8c4a-77b1bba06bdc/scratch/parte7_u5_cap97_cross_verifier.md`
- DeepSeek (`deepseek-flash`): `/home/silvano-neto/.gemini/antigravity/brain/e5a36407-c7ea-4cee-8039-543182db7c6b/scratch/parte7_u5_cap97_deepseek_out.txt`

### Lente 1 — O que aprendemos / o que ressoa
1. **Co-reporte `SurvivalAndGovernance` no núcleo (`capiba-stoch/src/core/step.rs:153-161`, `capiba-core/src/civic_stoch.rs:340, 600, 1182`):** `tts < ttr_eff && gov_corrupt` emite `HaltCause::SurvivalAndGovernance`, preemptando quarentena de incompletude e `reopen_sealed` (`97:137`).
2. **Bifurcação do Braço 1 sem quebrar anti-Sybil (`algedonia_repo.rs:122-142, 2148`, `harness.rs:426-455`):** denunciante grave isolado ($m = 1$, `severity = 4/5`) permanece visível como `"logged"` (`FdeState::Neither`) e dispara `vital_halt_triggered = true`, preservando quórum `>= 3` cidadãos ou `>= 1` OSC para promoção a `"alert_ready"` e reputação (`97:93-95`).
3. **Invariantes base do `EmergencyLease` (`governance.rs:35-276`, `routes/federation.rs:1227-1360`, `:1476`):** chaves separadas (`custodian_pk != external_forum_pk`), teto de 30d, *cooldown* 1h, renovação restrita a lease ativo (`renew_at`), bloqueio sob `local_halt_active || PreLvdShutdown`, e `require_mtls_for_p3` protegendo `solar_reading_handler` (`97:127-135`).

### Lente 2 — O que não cabe no Capiba (`PODA` implacável)
1. **Zero monitor diferencial contínuo de balanço de massa** ($D_{\mathrm{draw}}(t)$, $d_{\sup}(t)$, $\dot{b}_{\mathrm{cap}}$, $\mathrm{TTS}_{\mathrm{survival}}^{\mathrm{adj}}(t)$, `97:129`).
2. **Zero motor financeiro de *clawback escrow* / administração judicial** ($W_{\mathrm{claw}}, W_{\mathrm{escrow}}, m_{\mathrm{conc}}, \gamma_{\mathrm{select}}^{\mathrm{exc}}$, `97:135`).
3. **Zero controlador online *e*-CUSUM / mixture *e*-process e zero índice clínico de *moral injury*/TEPT (`97:95, 119-121`).**
4. **Podas cirúrgicas da arbitragem (`#342`):** podada a trava `SolarState::Nominal` em `!existing_leases.is_empty()` (`routes/federation.rs:1334-1345`, pois travaria leases legítimos futuros do fórum externo sob `Conserve`/`Caution`), podada a inserção de `m = 1` `'logged'` no feed `S3*` de `notifications_repo.rs:576-625` (vetor de flood Sybil expulsando alertas corroborados do `LIMIT 80`), e podada `TSE Eleições Suplementares` na Fase 7B.

### Lente 3 — O que avançamos no Capiba (`DEC-166` para Wave 7, módulos limpos)
1. **`[P1 — redirecionado para CONTROL_TAPE em borda de subida]` Co-reporte `T7` em `solar_reading_handler` (`crates/capiba-api/src/routes/federation.rs:1456-1601`):**
   - Evitada armadilha crítica em `CONTINGENCY_TAPE` (`solar.rs:160-176` exige estritamente payload de 16 bytes `(ema, soc)` em `heads.contingency_active_seq` para reidratar `PreLvdShutdown` no boot!): adicionar `#[serde(default)] pub gov_corrupt: Option<bool>` em `SolarReadingApiReq` (rota já protegida por `require_mtls_for_p3` em `:1476`), repassar a `Params::new`, expor `"halt_cause"` e `"gov_corrupt"` no JSON `local_emergency`, e gravar dossiê `T7` (`capiba:halt-docket:v1|...`) em **`CONTROL_TAPE`** **somente na borda de subida** (`!was_halt && is_halt` ou primeira transição `SurvivalAndGovernance`), mantendo `CONTINGENCY_TAPE` intacta (`97:137`).
2. **`[P1]` Travamento de exceção sobre equipe esgotada em `emergency_lease_handler` (`crates/capiba-api/src/routes/federation.rs:1285-1345`):**
   - Recusar `"issue"` e `"renew"` com `409 Conflict` quando `rt.care_ledger.vital_floor_breached(200_000)` (recuperável sem deadlock via `POST /api/federation/care-ledger` `recovery_units`, compatível com `routes/federation.rs:2207-2367` e `tests/cybernetics_multi_instance.rs:1280-1380`; `97:133`).

### Lente 4 — O que questionamos no `stochology` (`DEC-167`)
- **`book-src/97-the-hijacked-kairos-and-exception.md`, `crates/stoch-core/src/step.rs:139-161, 877-892` e `stoch-host` 100% `KEEP-CLEAN`:** oráculos CI (`PASS`), SymPy, dados `D:329–D:330` (`Kakouris`/`Williamson`/`Bornemann-Cimenti`) e texto literal refutaram integralmente os ataques do DeepSeek (`Inv 1` já declara `"the cap is <= 0"` e distingue $D_{\mathrm{draw}}(t)$ de $\dot{b}_{\mathrm{cap}}$; `Inv 4` imprime $W_{\max}<\infty$, $p_{\mathrm{audit}} \in [p_{\min},1]$ e `W_escrow - W_claw >= W_{reopen,min}`; `step.rs:139-148` preserva design intencional sem inventar `tts < ttr_eff` sob `clocks_missing`).

### Lente 5 — O que verificamos sobre dados & pontos cegos (`handoff-etl-parte7.md` §5, `DEC-168`)
- **Fase 7A:** `ibge_munic_sinisa_s2id.rs:1179-1188, 1285-1289` (`[P1]` *whitelist* estrita de reconhecimento federal + recusas explícitas `s2id_decretos_nao_reconhecidos` separadas de `"em analise"/"aguardando"` + `SE`/`ECP` só de coluna explícita) e `pncp.rs:550-615` + `compras_pgfn_tcu.rs:480-510` (`[P2]` `amparoLegal` `art_75_viii` + dedup `numero_controle_pncp` com `dispensas_valor_brl`/`inexigibilidades` sem somar com `pncp.rs`).
- **Fase 7B (`Zero-PII`, `ibge7`, fora dos eixos):** **MDS/SAGI `BPC`** (`[P1]`, Idosos normalizados por `pop_65_plus >= 100` Censo 2022 vs PCD, fora de `s_vital`), **FNDE `PNAE`** (`[P2]`, `Esfera = Municipal` estrita, `% AF` ausente = `NULL` Codd); **podado** `TSE Eleições Suplementares`.

---

## Unidade VII.6 — `Cap. 98` (*When the Target Draws Its Bow*)

**Foco estocológico:** $[T_1 \dots T_7]_A \otimes [T_1 \dots T_7]_B$ · horizonte $t_1$ · por que alteridade relacional não vira 4º plano $P_4$ nem 4º eixo em $M_{\mathrm{Leontief}}$ ($P=3, n=7, \binom{7}{3}=35$, $n(4)=13, \binom{13}{3}=286$), Teorema da Externalização Inter-Triádica de Dois Arqueiros ($B_A^{\mathrm{crit}}$, $\Theta_{\mathrm{basin}}^{(B)} = 0$ com $M_{\mathrm{Leontief}}^{(A)} > \tau$), duplo fracasso da precificação unilateral ($B_{\mathrm{solvency}}$, $p_{\mathrm{inst}}^\ast / p_{\mathrm{affected}}^\ast$), externalização do cuidado e *selective labels* (`Robust RRM`), Quinto Falsificador $F_5$ e acoplamento policêntrico `CARE`/`FPIC`.

**Fontes de auditoria:**
- Gemini (`@stoch-reader`, `#344`): `/home/silvano-neto/.gemini/antigravity/brain/aa047109-78bb-49da-9a94-3a7df3ac49a7/scratch/parte7_u6_cap98_stoch_reader.md`
- Claude (`@capiba-architect`, `#345`; `@cross-verifier`, `#347`): `/home/silvano-neto/.gemini/antigravity/brain/ce56e06d-404e-429a-8829-d536ce61378c/scratch/parte7_u6_cap98_capiba_architect.md` e `/home/silvano-neto/.gemini/antigravity/brain/8874d535-8ae4-4bf0-8c4a-77b1bba06bdc/scratch/parte7_u6_cap98_cross_verifier.md`
- DeepSeek (`deepseek-flash`): `/home/silvano-neto/.gemini/antigravity/brain/e5a36407-c7ea-4cee-8039-543182db7c6b/scratch/parte7_u6_cap98_deepseek_out.txt`

### Lente 1 — O que aprendemos / o que ressoa
1. **Isolamento estrito dos 3 planos e 3 eixos (`capiba-lakehouse/src/iceberg.rs:946-1110, 1787-1820`, `iceberg_parquet.rs:90, 125`):** `theta_basin_ppm` permanece estritamente ex-post fora de `min(s_epi_ppm, s_vital_ppm, s_gov_ppm)` (`theta_basin_ppm = 0` não rebaixa a tríade nem aciona `AlgedonicHalt`), e Silver/Gold no Parquet já persistem `theta_basin_source` (`98:91-95`).
2. **Recusa Ética $R_1$ / Zero-PII CARE (`capiba-core/src/privacy.rs:1-230`):** bloqueio prévio de PII e relatos individuais infantis antes de gravação ou LLM (`98:131`).
3. **Transparência de *selective labels* (`comparison_repo.rs:25-120`, `diagnostics.rs:646`):** exposição de `coverage_ppm`, `tail_p05_p95_mnar_saturated`, `kish_deff_ppm`, `mixed_vintages` e `verification_bias_warning` (`98:123`).

### Lente 2 — O que não cabe no Capiba (`PODA` implacável)
1. **Zero 4º plano ($P_4$ Alteridade) ou 4º eixo de Leontief (`98:91-95`).**
2. **Zero motor de precificação unilateral ($B_{\mathrm{solvency}} = E_{\mathrm{harm}}\gamma_{\mathrm{consent}}\gamma_{\mathrm{voice}}$, `98:109-111`, `DEC-013`).**
3. **Zero simulador bilateral de dois arqueiros ($B_A^{\mathrm{crit}}$, dinâmica $d_{B,t}$), zero motor online do Quinto Falsificador $F_5$ (`98:127`) e zero `Robust RRM` / escore judicial (`98:123`).**
4. **Poda ETL (`C6`):** podado IBGE Censo 2022 `% Responsável Feminino` por viés urbano/renda anti-correlacionado com déficit público de cuidado.

### Lente 3 — O que avançamos no Capiba (`DEC-169` para Wave 7, módulos limpos)
1. **`[P1]` Proveniência de $\Theta_{\mathrm{basin}}$ em trajetórias multi-ano (`crates/capiba-lakehouse/src/iceberg.rs:351-383, 1310-1495`):**
   - Refutada a crítica Parquet `B5` (`iceberg_parquet.rs:90, 125` já persiste `theta_basin_source`) e incorporada `B4`: propagar `#[serde(default)] pub theta_basin_source: Option<String>` em `TrajectoryPoint` (origem exata de cada ano) e `TerritoryTrajectoryReport` (`Some(s)` quando homogênea nos anos com leitura e `Some("mixed")` quando misturar `"direct_environmental"` e `"uf_sanitation_proxy*"`).
2. **`[P1]` Multissatélite + *carry-forward* com *vintage* em `compute_external_theta` (`crates/capiba-etl/src/lakehouse_sync.rs:932-988`):**
   - Refutadas `B1`–`B2` no código real (`ipea_inpe.rs:419` grava escala `x10000` -> `v * 100` em ppm, e `:958` calcula folga `1_000_000 - risk_ppm`, onde `.min` seleciona o pior risco) e incorporado `B3`: incluir `queimadas_risco_fogo_multisat_medio` (+ `*_pico_anual`) na dobra `.min(c)` e buscar `src_yr` mais recente em `(yr - 3)..=yr` (`>= 3` pares) em `uf_saneamento_by_year`, mantendo `"uf_sanitation_proxy"` quando `src_yr == yr` e carimbando `format!("uf_sanitation_proxy_as_of_{src_yr}")` quando defasado.
3. **`[P2]` Aviso perimetral lateral no harness sem falácia ecológica (`crates/capiba-api/src/harness.rs:956-1065`):**
   - Incorporada `B6`, estritamente fora de `site_scores` e `M_Leontief`: emitir aviso de degradação perimetral (`theta_basin_ppm < 500_000`) **somente quando `theta_basin_source == Some("direct_environmental")`**; quando iniciar por `"uf_sanitation_proxy"`, registrar apenas em `archive_gaps` que falta telemetria ambiental direta (nunca atribuindo déficit estadual ao município).

### Lente 4 — O que questionamos no `stochology` (`DEC-170`)
- **`book-src/98-when-the-target-draws-its-bow.md`, `diagnose.rs`, `stoch-vectors/tests/separation.rs:259-289` e `Lean` 100% `KEEP-CLEAN`:** ataques `A1`–`A6` do DeepSeek refutados literalmente em `#347` (`98:105` fixa explicitamente $d_B$ estático no Teorema antes de `:107, 133`; `:111` fixa `"at equal \gamma >= 1"` e $p_{\mathrm{inst}}^\ast / p_{\mathrm{affected}}^\ast > 1$ prova exatamente que $A$ exige probabilidade maior para agir; `:123` estipula $L_G < 1$; `:127` combina margem determinística $\Delta_{\mathrm{sel}}(\bar\rho)$ com erro amostral).

### Lente 5 — O que verificamos sobre dados & pontos cegos (`handoff-etl-parte7.md` §6, `DEC-171`)
- **Fase 7A:** `ipea_inpe.rs:382-449` (`[P1]` proibido renomear chaves existentes `C1`; adicionar chaves aditivas `queimadas_risco_fogo_pico_anual` e `queimadas_risco_fogo_multisat_pico_anual` via `MAX(...)` com filtro `[0, 1]`) e `ibge.rs:22, 185-235` (`[P2]` 2ª chamada `N6[all]` SIDRA `9514` para `8` faixas `65+` abaixo do teto de células + razão oficial `(pop_0_14 + pop_65_mais)/pop_15_64 * 100` `C3`).
- **Fase 7B (`Zero-PII`, `ibge7`, fora dos eixos):** **DATASUS `SIH/SUS` Matriz Origem × Destino (`MUNIC_RES × MUNIC_MOV`) pareado obrigatoriamente com IBGE `REGIC 2018`** (`[P1]`, separando evasão `ICSAP` de média/alta complexidade pactuada em polos `REGIC` `C4`, `as_of_competencia` + `is_provisional = 1` `C5`, fora de `s_vital`); **podado** `Censo 2022 % Responsável Feminino` (`C6`).

---

## Unidade VII.7 — `Cap. 99` (*Unsealing the Vault After Impact*) + `part-vii-conclusion.md`

**Foco estocológico:** $T_7 \oplus \bigoplus_{j=1}^6 T_j$ · horizonte $t > t_1$ · impasses binários de omissão letal vs recusa irreversível (`Manski 2026`, `Montiel Olea, Qiu & Stoye 2025`, `Aradillas Fernández et al. 2025`), limite de não-identificabilidade de Macondo ($\mathrm{LR} = 1$, $W_{\mathrm{deciban}} = 0$), desgaste alostático cumulativo $W_{\mathrm{allostatic},t}$ compatível com $R_1$ (`Huang et al. 2026`), abertura constitucional em dois passos, dobra pré-absorção $\mathcal{T}_{\mathrm{pre}}$, matriz de interferência ex-post $\Lambda_{ab}$ em $\mathcal{D}_{\mathrm{diag}}^{\mathrm{eff}}$ sob Freio Reflexivo 4, e fechamento da Parte VII (`Kant 1790`, `Adorno 1966`).

**Fontes de auditoria:**
- Gemini (`@stoch-reader`, `#349`): `/home/silvano-neto/.gemini/antigravity/brain/aa047109-78bb-49da-9a94-3a7df3ac49a7/scratch/parte7_u7_cap99_stoch_reader.md`
- Claude (`@capiba-architect`, `#350`; `@cross-verifier`, `#352`): `/home/silvano-neto/.gemini/antigravity/brain/ce56e06d-404e-429a-8829-d536ce61378c/scratch/parte7_u7_cap99_capiba_architect.md` e `/home/silvano-neto/.gemini/antigravity/brain/8874d535-8ae4-4bf0-8c4a-77b1bba06bdc/scratch/parte7_u7_cap99_cross_verifier.md`
- DeepSeek (`deepseek-flash`): `/home/silvano-neto/.gemini/antigravity/brain/e5a36407-c7ea-4cee-8039-543182db7c6b/scratch/parte7_u7_cap99_deepseek_out.txt`

### Lente 1 — O que aprendemos / o que ressoa
1. **Dobra pré-absorção $\mathcal{T}_{\mathrm{pre}}$ e `Diagnosis` opaco (`capiba-stoch/src/core/diagnose.rs:187-208, 254-295`, `iceberg.rs:1440-1496`):** `s_vital` dobra exclusivamente sobre passos não absorvidos sem sintetizar zeros pós-absorção, e `absorbed`/`ruin_step`/`terminal_reserve` permanecem separados sob Freio Reflexivo 4 (`99:121-139`).
2. **Separação sem moeda aleatória (`capiba-stoch/src/core/step.rs:198-214`):** `HaltCause::LethalOmissionImpasse` vs `HaltCause::IrreversibleProbeRefused` (`99:79-87`).
3. **Imutabilidade PQC + histerese Schmitt (`vault_repo.rs:119-420`, `routes/vault.rs`, `governance.rs:517-652`):** assinatura híbrida + espelhamento em custódia (com `reopen_count`/`reopen_seqs` em `DEC-154`) e `AllostaticCareLedger` com recuperação assimétrica (`99:89-103`).

### Lente 2 — O que não cabe no Capiba (`PODA` implacável)
1. **Zero matriz de interferência $\Lambda_{ab}$ / $\lambda_{a \to \mathrm{basin}}$ / $\mathcal{D}_{\mathrm{diag}}^{\mathrm{eff}}$ em runtime (`99:121-139`), zero motor aleatorizado $\Gamma$-MMR / $\Gamma$-PER (`99:87`), zero `W_deciban` / `LR` (`99:91`) e zero vigilância biométrica/individual (`$R_1$`, `99:99`).**
2. **Podas cirúrgicas da arbitragem (`#352`):**
   - Podada rejeição `400` para `recovery_units > ledger.r0_care` (`record_shift_wear` acumula `w_allostatic` acima de `r0_care` e `saturating_sub` já limita `s_vital_care() <= r0_care`);
   - Podada `VaultVerificationOut.verification_scope` constante estática (redundante frente a `reason` e `DEC-154` `reopen_count`/`reopen_seqs`);
   - Podados microdados nominais `RAIS`/`CAGED`/`SIAPE` burnout e `SINAN` Transtornos Mentais do Trabalho na Fase 7B.

### Lente 3 — O que avançamos no Capiba (`DEC-172` para Wave 7, módulos limpos)
1. **`[P1 — redesenho em memória O(1)]` Multi-chave de `AllostaticCareLedger` (`routes/federation.rs:803-828, 1409-1443, 1518-1520`, `state.rs:372, 485-504`, `custody/mod.rs:1080-1120`, `governance.rs:506-652`):**
   - `CARE_LEDGER_STATE` já é um mapa mutável `key -> snapshot HMAC`, mas `care_ledger_handler` só sincroniza `rt.care_ledger` quando `key == "default"`.
   - Hidratar `pub care_ledgers: BTreeMap<String, AllostaticCareLedger>` **1× no boot** via `load_all_from_custody`, impor `key.len() <= 128` e `MAX_CARE_LEDGER_KEYS = 256`, manter `rt.care_ledgers` sincronizado em `care_ledger_handler`, e avaliar `rt.any_care_floor_breached(200_000)` em memória (zero `redb`/HMAC por request) em `solar_reading_handler`, `emergency_lease_handler` e `federation_audit_handler` (expondo aditivamente `active_ledger_keys` e `breached_ledger_keys_count`).

### Lente 4 — O que questionamos e enfileiramos no `stochology` (`DEC-173`)
1. **`book-src/99-unsealing-the-vault-after-impact.md` 100% `KEEP-CLEAN`:** todos os 6 ataques `BLOCO A #1–#6` refutados em `#352` e paridade integral confirmada com `diagnose.rs:188-297`, `stoch-custody` e `Lean`.
2. **`[P2-EDITORIAL]` `book-src/part-vii-conclusion.md:25`:** linkar `(Appendix B)`..`(Appendix G)` aos alvos de `SUMMARY.md:202-207`, zerando os 6 Advisories de `check_crossrefs.py`.

### Lente 5 — O que verificamos sobre dados & pontos cegos (`handoff-etl-parte7.md` §7, `DEC-174`)
- **Fase 7A (`[P2]`):** `cnes.rs:924, 1376-1441, 1672-1692` (`tbCargaHorariaSus` em ZIP único: filtro anti-sentinela rejeitando `"0"`/`"000000"`/`"NA"`, digest SHA-256 128-bit efêmero, chaves aditivas `cnes_carga_horaria_outros_h` / `cnes_carga_horaria_sus_total_h` e `cnes_horas_sus_por_profissional_local` para `>= 10` profissionais válidos distintos, fora de `s_vital_ppm`).
- **Fase 7B:** **INEP `Indicadores Educacionais Municipais` (`IRD`, `AFD`, `ATU`, `ICG`)** exclusivamente na planilha oficial `ibge7` (`Dependência = Municipal`), fatiada por etapa e sob `ScaleKind::Ordinal`, fora de `s_epi_ppm`; podados `RAIS`/`SINAN` burnout.
