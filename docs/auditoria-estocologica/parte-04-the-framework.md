# Parte IV — The Framework: Loop Sequencial, Filtros & Reflexividade

**Escopo desta parte no `stochology`:** `part-iv-introduction.md`, `42`–`50`, `part-iv-conclusion.md`.  
**Modo de auditoria:** Capítulo-a-capítulo tri-família (`DEC-006`: Gemini × Claude `@cross-verifier` × DeepSeek via `deepseek_critic.py`), 100% *read-only* até decisão `/grill-me`, respeitando `DEC-007`.

---

## 1. Intro & Cap. 42 — Sequential Loop & Naive Agent (`part-iv-introduction.md` + `42-sequential-loop-naive-agent.md`)

**Fontes cruzadas:** `@stoch-reader` (`#192`) × `@capiba-architect` (`#193`) × `@cross-verifier` Claude (`#195`) × DeepSeek (`parte4_cap42_deepseek.md`).  
**Decisões `/grill-me` aprovadas:** `DEC-067` (enfileirar 4 `P2` limpos para Wave 4A), `DEC-068` (manter `harness`/`civic_stoch` em turno único), `DEC-069` (micro-clarificações no lote consolidado da Parte IV no `stochology`), `DEC-070` (abrir `handoff-etl-parte4.md`).

### Lente 1 — O que ressoa no Capiba
- Kernel TCB determinístico `capiba-stoch/src/core/{mod.rs, step.rs, accept.rs, diagnose.rs}` materializando a separação estrita `step`/`accept` (por turno) vs. `diagnose(&Trajectory)` (ex post opaco com `ruin_step` e `terminal_reserve`, usado multi-ano em `crates/capiba-lakehouse/src/iceberg.rs:855`).
- Fila offline DTN no frontend (`web/js/signals.js:166-193`) preservando prioridade vital em descarte de capacidade e `routes/search.rs:429-442` preemptando prompts com risco iminente (ECA/LGPD/violência) antes de acionar LLM remoto.
- `StoreCarryQueue` (`crates/capiba-stoch/src/crdt/mod.rs:964-998` × `crates/capiba-api/src/sync.rs:493-502, 608-641`): mantendo apenas `urgent: true` na fila rápida, preserva FIFO estrito sem pulo de `seq` e sem *head-of-line blocking*.

### Lente 2 — O que não cabe (`PODA` e armadilhas evitadas)
- **Bloqueio global de LLM por `vital_halt_triggered` (`routes/search.rs:471` — REJEITADO):** `@cross-verifier` demonstrou (`harness.rs:188-270`) que basta 1 único sinal aberto `sev >= 4` com `active_sla_days = 15` para ligar `bundle.vital_halt_triggered = true` no território inteiro. Curto-circuitar `invoke_llm` ali causaria *Compliance Denial-of-Service* em todas as perguntas cívicas do município (`DEC-067`).
- **Mudança em `harness.rs:725-730` (`Instrument::Incomplete`):** mantida como proteção deliberada de `DEC-056` contra constantes sintéticas `t1..t7`.
- **Persistência multi-turno no `harness` e simuladores sintéticos (`DEC-068`):** sem simulador sintético de Kingman/desgaste alostático, sem Kafka/NATS sobre `StoreCarryQueue` e sem acoplamento de estado multi-turno no `harness` (a trajetória multi-ano já vive no Iceberg em `iceberg.rs:855`).

### Lente 3 — Candidatos enfileirados para Wave 4A no `capiba` (`DEC-067`, `DEC-068` — `0 P0 / 0 P1 / 4 P2`)
1. **`CAP-42-1` (`web/js/omnibox.js:918-985` + `routes/search.rs:471-485`):** exibir no Omnibox `vital_halt_triggered`, `survival_clock` (`tts_seconds`/`ttr_seconds`), `epistemic_blind_spot`, `equivocation_certificates` e `h.archive_gaps`, removendo o rótulo fixo `"SQLite"` na `:935`; e em `routes/search.rs:471-480`, degradar graciosamente retornando o `HarnessReport` determinístico se `invoke_llm` falhar por rede/timeout (sem bloquear Q&A territorial).
2. **`CAP-42-2` (`crates/capiba-api/src/scheduler.rs:434, 486, 525, 621, 694`):** aplicar `.set_missed_tick_behavior(MissedTickBehavior::Delay)` nos 5 `tokio::time::interval` para evitar rajadas sem folga ($\Delta W_{\mathrm{rest}} = 0$) sob contenção ($\rho \to 1^-$).
3. **`CAP-42-3` (`crates/capiba-core/src/algedonia.rs:115` + `crates/capiba-core/src/civic_stoch.rs:504, 577, 587-616, 947`):** alinhar relógio negativo `< 0` em `algedonia.rs:115` para `Regime::Quarantine(T5)` (coerente com `SurvivalOutcome::Uncalibrated` e `core::step:139`); exigir `band_width_ppm > 0` em `seal:504`; trocar `NoAction` defensivo (`:594, :616`) por `Quarantine`; distinguir `IrreversibleProbeRefused`/`LethalOmissionImpasse` (`:609-611`); expor parâmetro `reversible` sem hardcode `true` (`:577`); e renomear `civic_stoch::diagnose` (`:947`) para `observe_turn` (`DEC-068`).
4. **`CAP-42-4` (`crates/capiba-etl/src/lakehouse_sync.rs:1223-1228`):** substituir/complementar `reserve_i64` (hoje folga orçamentária `(loa_auth - loa_comm)/100`) por liquidez via `siconfi_dca_caixa_equivalentes_brl` (já ingerido em `siconfi.rs:1453`) e passivo circulante quando disponíveis, respeitando segregação de disponibilidade livre vs. vinculada.

### Lente 4 — Fila editorial do `stochology` (`DEC-069` — consolidar ao fim da Parte IV)
Todos os oráculos CI estão **`PASS`** (`0 Blocking, 0 Advisory` em `part-iv-introduction.md` e `42-sequential-loop-naive-agent.md`). Ficam enfileiradas 3 micro-clarificações:
1. `book-src/42-sequential-loop-naive-agent.md:164`: citação inline `(Sterling & Eyer 1988; McEwen 1998)` na primeira ocorrência de *allostatic wear* (já em `appendix-c`/`appendix-d` e no Cap. 47).
2. `book-src/42-sequential-loop-naive-agent.md:260`: frase explicitando que o cenário de 1 surto $\Delta$ sobre $T$ turnos é contraexemplo didático mínimo para isolar custo de carregamento $h$ em regime calmo (enquanto surtos cumulativos ocorrem sob caudas pesadas $\alpha \le 2$ do §1.1).
3. `book-src/42-sequential-loop-naive-agent.md:234-238`: explicitar que a codificação triádica `(0,0,0)/(1,1,0)/(1,1,1)` é formalização do livro inspirada nos regimes institucionais de Ostrom (2010).

### Lente 5 — Handoff ETL (`DEC-070`) & Próximos passos
- Aberto [handoff-etl-parte4.md](handoff-etl-parte4.md) com o **`P1/ETL-BUG` inédito** em `cnes.rs:111-119, 745-753, 936-942, 984` (exclusão de Santas Casas / entidades `nat_jur 3xxx` na API e no Bulk ZIP) + oportunidade **DATASUS SIH/SUS × `cnes_leitos_sus`** (utilização $\rho_t$, com guarda de defasagem ~2 meses).
- Avançar para o **Cap. 43 (`43-inquiry-openness-multiverse.md`)**.

---

## 2. Cap. 43 — Inquiry Openness, Guard $T_1$ & Multiverse (`43-inquiry-openness-multiverse.md`)

**Fontes cruzadas:** `@stoch-reader` (`#198`) × `@capiba-architect` (`#199`) × `@cross-verifier` Claude (`#201`) × DeepSeek (`parte4_cap43_deepseek.md`).  
**Decisões `/grill-me` aprovadas:** `DEC-071` (`CAP-43-1..3` na Wave 4A), `DEC-072` (PODA + limites explícitos de conformidade), `DEC-073` (fila editorial do `stochology`), `DEC-074` (handoff ETL Cap. 43).

### Lente 1 — O que ressoa no Capiba
- `capiba-stoch/src/core/{step.rs:170-174, accept.rs:141-164, 333-346}` implementa `MissingSlot::T1`, `reopen_sealed` e `UnparsableReason::CounterInductiveReopen`, e `math/paraconsistent.rs` preserva `CoddValue::NotAskable` como aniquilador em `merge_claim`.
- `official_index.rs:1132-1147` (`DEC-064`) já expõe `olc_calibrated = false`, `binding_axis_inconclusive` e déficits nativos não agregados.

### Lente 2 — O que não cabe (`PODA` e limites explícitos de conformidade — `DEC-072`)
- **PODA de engines sintéticas:** não implementar motor genérico de `e-BH`, curva de especificação/multiverso, DRO (Wasserstein/$f$-divergência), `SEV` de Mayo, índice `C_prem` nem fabricação de `|p*_inst - p*_affected|`.
- **Conformidade mínima explícita (`DEC-056`, `DEC-072`):** o `harness.rs:725-730` mantém deliberadamente `T1/T2/T4/T7` sem constantes sintéticas (operando $T_1$ em quarentena explícita quando ausente), sem ocultar esse limite de escopo nem substituir $e$-BH por score sintético.

### Lente 3 — Candidatos enfileirados para Wave 4A no `capiba` (`DEC-071` — `0 P0 / 1 P1 / 3 P2`)
1. **`CAP-43-1` (`[P1]`, `crates/capiba-api/src/harness.rs:369, 425-448, 472`):**
   - **(a) Semântica Codd (`:427-448`):** mapear `"measured_zero"` -> `FdeState::True` (sem entrada em `archive_gaps`) e tratar `"inapplicable"` (Codd *I-mark*) em ramo próprio sem inflar `neither_gaps`/`archive_gaps`.
   - **(b) Truncamentos (`:369, :425, :472`):** remover `.take(12)` de `prov.sources` (evitando cortar os Eixos D/E/F ou esconder `"entity_omission_verified"` além da 12ª fonte); em `contracts.iter().take(6)`, ordenar `capital_divergence_alert == true` (`Both`) primeiro e registrar explicitamente `exibindo K de N` para contratos e indicadores (respeitando `DEC-056` e `DEC-067`).
2. **`CAP-43-2` (`[P2]`, `crates/capiba-core/src/civic_stoch.rs:656-662, 909-911`):** adicionar `UnparsableReason::CounterInductiveReopen` preservando a variante vinda de `core::accept` sem criar fluxo artificial de reabertura.
3. **`CAP-43-3` (`[P2]`, `crates/capiba-lakehouse/src/diagnostics.rs:21-22` + `crates/capiba-api/src/routes/reputation.rs:75-87`):** elevar `BUNCHING_MIN_QUORUM` (ex.: `5` → `20`, reduzindo falso positivo sob $H_0$ simétrico de $18{,}75\%$ para $5{,}77\%$ sem engine pesada de `e-BH`) e propagar `olc_calibrated` + `binding_axis_inconclusive` em `build_level1_disclosure`.

### Lente 4 — Fila editorial do `stochology` (`DEC-073` — consolidar ao fim da Parte IV)
`check_style_and_citations.py` passou (`0 Blocking`, `1 ADVISORY`), com álgebra 100% consistente (`43:282` ↔ `41:281`). Ficam enfileirados 3 micro-ajustes em `book-src/43-inquiry-openness-multiverse.md`:
1. `:290` e `:254`: reescrever abertura `ADVISORY` `"Moreover, specification-curve bounds..."` (`:290`) e `"Consequently, budget pruning..."` (`:254`).
2. `:156` / `:295`: explicitar em 1 frase que a reabertura abdutiva atestada de Peirce ($\mathcal{F}_t \subsetneq \mathcal{F}_{t+1}^\ast$) re-ancora/re-normaliza os limites de Cromwell $\varepsilon_{\mathrm{floor}}$ sobre a nova partição.
3. `:282`: acrescentar breve parêntese remetendo `[L_t, U_t]` à escala de perda evitável definida em `41:281` (distinta da demanda do Cap. 42).

### Lente 5 — Handoff ETL (`DEC-074`) & Próximos passos
- Estendido [handoff-etl-parte4.md](handoff-etl-parte4.md) com **`senado.rs:172-215`** (`P1/ETL-BUG` inédito: mandatos `'2023..2031'` hardcoded nos 54 senadores `2019–2027` + `DO UPDATE` sem datas + suplentes/licenciados), **`mapas_culturais.rs:468-476`** (`P2`: homônimos sem UF), **`oscs.rs:295-319`** (`P2`: bônus `lat/lon` + ordem CSV; `is_truncated = 1` já existe na `:734-745`), mais oportunidade **CadÚnico/Vis Data + população em Favelas/Comunidades Urbanas (Censo 2022)** para estratos *Not askable* ($T_1 \leftrightarrow T_3$).
- Avançar para o **Cap. 44 (`44-underdetermination-partial-identification.md`)**.

---

## 3. Cap. 44 — Underdetermination & Partial Identification (`44-underdetermination-partial-identification.md`)

**Fontes cruzadas:** `@stoch-reader` (`#204`) × `@capiba-architect` (`#205`) × `@cross-verifier` Claude (`#207`) × DeepSeek (`parte4_cap44_deepseek.md`).  
**Decisões `/grill-me` aprovadas:** `DEC-075` (`CAP-44-1..5` na Wave 4A), `DEC-076` (PODA econométrica + `DEC-056`), `DEC-077` (epônimos Kaplan–Meier 1958 & Roy 1951 em `appendix-c-sources.md`), `DEC-078` (handoff ETL Cap. 44).

### Lente 1 — O que ressoa no Capiba
- `capiba-stoch/src/math/{lib.rs, paraconsistent.rs}` já implementa `CoddValue` 4-estados (`Known`, `ApplicableUnknown`, `Inapplicable`, `NotAskable`) e `Interval`, enquanto `core/step.rs` + `accept.rs` roteiam Regimes I–III e `BoundsInverted`.
- Em `capital.rs:193-199`, `DEC-059` já garante que irregularidades $S_3^\star$ (`field_audit_irregularities > 0`) disparem `divergence_alert` mesmo sob `paid_value_cents == 0`.

### Lente 2 — O que não cabe (`PODA` e refutações — `DEC-076`)
- **PODA econométrica & sequencial:** não construir biblioteca de identificação parcial (`Lee 2009` *trimming*, `Roy`/`Heckman`, `Imbens–Manski` $c_\alpha$, `DRO` Wasserstein/$f$-divergência) nem *e*-processos/martingales de Ville sobre `diagnostics.rs` (apenas manter o rótulo honesto de *snapshot descritivo*). Manter integralmente `DEC-056` (`T2 = Missing` sem constantes sintéticas).
- **Falso positivo refutado (`[FP-44-1]`):** MANTER a trava `paid_c * 100 >= total_c * 80` em `EquivocationCertificate` (`capital_repo.rs:948`), pois `crdt/mod.rs:607` exige duas atestações oficiais contraditórias — nunca um `A-mark` ausente do PNCP.

### Lente 3 — Candidatos enfileirados para Wave 4A no `capiba` (`DEC-075` — `0 P0 / 2 P1 / 3 P2`)
1. **`CAP-44-1` (`[P1]`, `capital.rs:168-216` + `capital_repo.rs:297-309` + `postgres_adapter/capital.rs:38-57` + `web/js/capital.js:239, 307`):** modelar estado explícito `PaidDisbursementState` (ex.: `Measured` vs. `UnknownSourceOmitted` / `UnknownPncpOnly`, evitando `bool` solto) para: (a) alertar divergência qualificada quando `!paid_known` e houver sinais cidadãos corroborados (`>= 2` sinais e equipamentos), sem cair em `ActiveMonitored`; e (b) trocar strings `"0.0% já pago"` / `Pago: R$ 0,00 (0%)` por `"Desembolso não informado pela fonte"`, preservando a trava de `EquivocationCertificate` (`>= 80%`).
2. **`CAP-44-2` (`[P1]`, `reputation.rs:207-262` + `reputation_repo.rs:1208-1240`):** sob censura à direita de Peterson (`44:189-190`), preservar `res_ppm` ($S_{\mathrm{lower}}$) intacto e expor `open_within_sla_signals` (derivando a largura diretamente de `sla_ppm - res_ppm`), limitando o veredito a **`ReputationVerdict::Boundary`** (em vez de falso `Collapse`) sempre que `res_ppm < 500_000 <= sla_ppm` e nenhuma coordenada não-censurada (`sla_ppm`, `int_ppm`) violar `500_000`.
3. **`CAP-44-3` (`[P2]`, `capital_repo.rs:183-205` + `postgres_adapter/capital.rs:82-108`):** alinhar `resolve_territory_silence_threshold` à Wave 3C (`ORDER BY MAX(COALESCE(is_provisional, 0)) ASC, fiscal_year DESC` e `"mixed_basis"`).
4. **`CAP-44-4` (`[P2]`, `reputation_repo.rs:1168-1206` + `postgres_adapter/territory.rs:1302-1378`):** respeitar `DEFAULT_MIN_QUORUM` e expor `observed_coverage_ppm` + aviso de subidentificação quando subunidades estiverem sem sinal em ambos os adapters (SQLite + PG).
5. **`CAP-44-5` (`[P2]`, `capital_repo.rs:260-285` + `postgres_adapter/capital.rs:60-80`):** derivar `facility_linkage_status` (`"linked" | "unlinked_no_match"`) a partir de `facilities.is_empty()` já em memória em `ContractAuditOut`, sem migração SQL.

### Lente 4 — Fila editorial do `stochology` (`DEC-077` — consolidar ao fim da Parte IV)
`check_style_and_citations.py` passou (`0 Blocking`, `0 ADVISORY`) e o texto já distingue Lee (`44:183`) e Peterson (`44:189-190`), enquanto `Phillips et al. (2000)` sem numeral (`44:268`) fica fora de `Appendix D` por regra (`PODA`). Fica enfileirado:
1. `book-src/appendix-c-sources.md`: acrescentar **Kaplan & Meier (1958)** e **Roy (1951)** para rastreabilidade bibliográfica dos epônimos citados em `44:192` e `44:208`.

### Lente 5 — Handoff ETL (`DEC-078`) & Próximos passos
- Estendido [handoff-etl-parte4.md](handoff-etl-parte4.md) com **`amendments.rs:170-272, 375-462`** (`P1/ETL-BUG` inédito com 4 defeitos verificados + endpoint **`ordem_pagamento_ordem_bancaria_especial`** do TransfereGov) e **`contract_links.rs:237-368`** (`P2`: cobertura/ambiguidade em `official_source_runs`).
- Avançar para o **Cap. 45 (`45-world-to-archive-big-data-paradox.md`)** — capítulo final de Filter I antes de abrir a execução da **Wave 4A**.

---

## 4. Cap. 45 — World to Archive & Big Data Paradox (`45-world-to-archive-big-data-paradox.md`)

**Fontes cruzadas:** `@stoch-reader` (`#210`) × `@capiba-architect` (`#211`) × `@cross-verifier` Claude (`#213`) × DeepSeek (`parte4_cap45_deepseek.md`).  
**Decisões `/grill-me` aprovadas:** `DEC-079` (`CAP-45-1..4` na Wave 4A), `DEC-080` (`combine_deff_additive` negativo-ICC `> 0` + disparo imediato da Wave 4A), `DEC-081` (fila editorial do `stochology` em `45:202` `"Moreover,"` + PODAs de `epistemic.rs`), `DEC-082` (handoff ETL `suas.rs` + SIDRA Sub-registro + vínculo `eixo_f_ouvidorias.rs:340`).

### Lente 1 — O que ressoa no Capiba
- `capiba-stoch/src/math/{mod.rs, epistemic.rs}` já provê `kish_design_effect`, `epistemic::effective_sample` e `Interval` para quantificar perda efetiva sob pesos heterogêneos de Hájek (`45:204-207`) sem depender de parâmetros não identificáveis $\rho_{R,Y}$.
- `iceberg.rs` já separa Bronze CAS imutável, Silver particionado por safra e Gold Pure-TCB zero-float, permitindo impor bitemporalidade estrita ($t_{\mathrm{disp}} \ge t_{\mathrm{ev}}$, `45:243`) e eleição não-otimista da safra selada (`45:251`).

### Lente 2 — O que não cabe (`PODA` & limpeza de ramo morto — `DEC-079`, `DEC-081`)
- **PODA em `epistemic.rs`:** não introduzir $n_{\mathrm{eff}}(\bar{\rho})$, $n_{\mathrm{Meng}}$ sintético, peso $V$ de Keynes, dimensionamento reverso, $f_w$, quantis MNAR, diagramas de seleção de Bareinboim–Pearl ($G_s$) nem mecanismo $(\varepsilon,\delta)$-DP artificial.
- **`CAP-45-3` (limpeza de ramo morto sem contorno):** removidos o bloco morto de alargamento pré-selagem via `meng_abs_bias_ppm` em `harness.rs:781-806` (mantendo `bounds` exatos dos sítios medidos) e a função morta `evaluate_archive_blind_spot` em `civic_stoch.rs` (preservando `safe_two_list_capture_recapture` da `DEC-034`).

### Lente 3 — Mudanças executadas no `capiba` na Wave 4A (`DEC-079`, `DEC-080`)
1. **`CAP-45-1` (`comparison_repo.rs` + `postgres_adapter/territory.rs`):** conectado `kish_design_effect` + `epistemic::effective_sample` no agregador estadual de Hájek (SQLite + PG), expondo `kish_deff_ppm` e `kish_effective_n` ao lado de `population_weighted_n`.
2. **`CAP-45-2` (`iceberg.rs` + `iceberg_parquet.rs` + `lakehouse_sync.rs`):** guarda bitemporal (`validate_silver_row_bitemporal` em `append_silver_rows_sync` e `overwrite_silver_partitions_sync`, aceitando contratos de dezembro em `Y+1` e normalizando `recorded_at < event_year` no sync), eleição da última safra selada `!is_provisional` preservando pisos de colapso/absorção de safras preliminares, colunas `is_provisional`/`population_n`/`n_obs` no Parquet (retrocompatível por nome com 21 colunas da Wave 3C), e paridade Wave 3C em `load_territory_trajectory_sync`.
3. **`CAP-45-4` (`official_index.rs:625`):** removida mistura de unidades `.max(vuln_markers)` em `build_epistemic_blind_spot_from_counts` (mantendo o *cliff* `signals_count == 0` documentado).
4. **`DEC-080` (`capiba-stoch/src/math/mod.rs`):** alinhada `combine_deff_additive` para aceitar `deff_cluster_scaled > 0` sob ICC negativo (`DEFF_Kish >= UNIT`, `45:192`), mantendo `epistemic::compose_design_effects >= UNIT`.

### Lente 4 — Fila editorial do `stochology` (`DEC-081` — consolidar ao fim da Parte IV)
- `45-world-to-archive-big-data-paradox.md`: reescrever a abertura `ADVISORY` em `45:202` (`"Moreover,"`); `45:221` (`"Crucially,"`) sem aviso e fórmulas/citações verificadas.

### Lente 5 — Handoff ETL (`DEC-082`) & Próximos passos
- Estendido [handoff-etl-parte4.md](handoff-etl-parte4.md) com **`suas.rs:34, 102-117, 410-455, 606, 736-758`** (`P2/ETL-BUG` inédito: paginação DisplayTag só na pág. 1 + falso `"measured_zero"` pós-truncamento), oportunidade **SIDRA Sub-registro IBGE (`Registro Civil × SINASC/SIM`)**, e vínculo de 1 linha para `eixo_f_ouvidorias.rs:340` em `handoff-etl-parte3.md §3.1`.
- Avançar agora para o **Filtro II — Cap. 46 (`46-non-identical-asymmetry-heavy-tails.md`)**.

---

## 5. Wave 4A — Recebimento e Recibo de Verificação (Filter I: Caps. 42–45)

**Commit local:** `132cf43` (`fix(audit): Wave 4A — Parte IV Filter I Caps. 42-45 (DEC-067..080)`, `21` arquivos, ZERO `git push`, `0` vazamentos de isolamento PEP).  
**Revisão Tri-Família Round 2:** `@cross-verifier` (`#215`) **`NO_P0_P1` — `[PASS]`** após correção dos `3× P1` da Round 1 (`P1-4A1` default `Measured` + filtro fonte PNCP/TransfereGov em `capital.js`/`harness.rs`; `P1-4A2` `validate_silver_row_bitemporal` em `overwrite_silver_partitions_sync` + `ensure_recorded_at`; `P1-4A3` paridade temporal exata Caixa − Passivo DCA I-AB sem imputar `0`) e hardening (`read_gold_snapshots_parquet` por nome + `tracing::warn!` seguro em `search.rs`).

### Evidências Verificadas em Worktree Limpo (`/tmp/capiba-wave4a-verify`, pós-edição final)
- `node --check web/js/omnibox.js web/js/capital.js`: **PASS**
- `cargo clippy --workspace --all-targets -- -D warnings`: **PASS** (0 warnings)
- `cargo clippy -p capiba-store --features postgres --all-targets -- -D warnings`: **PASS** (0 warnings)
- `cargo clippy -p capiba-lakehouse --features iceberg-arrow --all-targets -- -D warnings`: **PASS** (0 warnings)
- `cargo check -p capiba-wasm --target wasm32-unknown-unknown`: **PASS**
- `cargo test --workspace -- --test-threads=2`: **48 suites · 470 passed · 0 failed · 2 ignored** (`live_sovereign_proxy_parses_real_cities_without_false_positives`, `enrich_real_jatauba_local_db`)
- `cargo test -p capiba-lakehouse --features iceberg-arrow -- --test-threads=2`: **2 suites · 22 passed · 0 failed · 0 ignored**
- PostgreSQL 16 efêmero (`capiba-pg-4a`, `store` + `lakehouse` + `etl` + `api --test postgres_infra_e2e`, `-- --test-threads=1`): **5 suites · 7 passed · 0 failed · 0 ignored** (`store` `3/3`, `lakehouse` `1/1`, `etl` `1/1`, `api` `2/2`)

### Diferimentos Explícitos (Pós-merge de `capital_repo` — isolamento estrito da worktree)
Para manter zero vazamento sem editar arquivos em andamento (`crates/capiba-store/src/capital_repo.rs` e `crates/capiba-store/src/postgres_adapter/capital.rs`), ficam explicitamente diferidos para execução imediata pós-merge de `capital_repo`:
1. **`CAP-44-3` (`resolve_territory_silence_threshold`):** filtro `is_provisional = 0` + `"mixed_basis"` em `capital_repo.rs` e `postgres_adapter/capital.rs`.
2. **`CAP-44-5` (`facility_linkage_status`):** derivação `"linked" | "unlinked_no_match"` em `ContractAuditOut` (`capital_repo.rs` e `postgres_adapter/capital.rs`).
3. **`CAP-44-1` / `P1-4A1` Store DTO:** propagar `source_name` para `PaidDisbursementState::{Measured, UnknownSourceOmitted}` e expor `paid_disbursement_state` em `ContractAuditOut` (`capital_repo.rs` e `postgres_adapter/capital.rs`).

---

## 6. Cap. 46 — The Non-Identical, Scale Invariance, Convexity, and Heavy Tails (`46-non-identical-asymmetry-heavy-tails.md`)

**Fontes cruzadas:** `@stoch-reader` (`#216`) × `@capiba-architect` (`#217`) × `@cross-verifier` Claude (`#218`) × DeepSeek (`parte4_cap46_deepseek.md`).  
**Decisões `/grill-me` aprovadas:** `DEC-083` (Wave 4B = `CAP-46-1` + `CAP-46-3` diagnóstico + PODA EVT/`Hill`/cópulas), `DEC-084` (`CAP-46-2` diferido pós-merge `capital_repo` e ETL `contract_links.rs`), `DEC-085` (fila editorial do `stochology` em `46:197` e `46:225-226`), `DEC-086` (handoff ETL §§9–10 + adendo §2 + avanço ao Cap. 47).

### Lente 1 — O que ressoa no Capiba
- `capiba-stoch/src/math/mod.rs:177-191` (`ScaleKind`), `algedonia.rs:151-208` (codificação lexicográfica ordinal) e `official_index.rs:700-710` (CAPAG ordinal) preservam a hierarquia de Stevens (`46:147-154`) no núcleo Pure-TCB.
- `comparison_repo.rs` (SQLite + PG) já calcula `median` + `min..max` + `population_weighted_mean` + `kish_deff_ppm` / `kish_effective_n` (`Wave 4A`), permitindo reportar posição central, concentração de pesos e cauda sem assumir simetria gaussiana (`46:163`).

### Lente 2 — O que não cabe (`PODA` — `DEC-083`, `DEC-084`)
- **PODA de EVT & scoring contínuo:** não implementar estimador de Hill $\hat{\alpha}_{k,n}$ / platô $\chi^2_{2k_{\mathrm{eff}}}$ / $\hat{R}_{\mathrm{deb}}$ (`46:177-201`), GPD Pickands–Balkema–de Haan, CRPS com decomposição de Hersbach/Bröcker, cópulas Fréchet–Hoeffding, Mann–Whitney $\Delta_{\mathrm{MW}}$ nem expandir `capiba-stoch/src/math/vital.rs` (onde 7 de 8 funções permanecem sem caller de produção até avaliação temporal no Cap. 47).
- **Manter compatibilidade HTTP + evitar contaminação de índice:** `avg_ideb_iniciais`/`avg_renda_per_capita_brl` permanecem por compatibilidade (já subordinados a `median` em `map-br.js:186-208`); os 4 quantis de contratos (`CAP-46-2`: `contracts_value_median_brl`/`p90`/`p99`/`contracts_max_share_pct`) **não** entram em `official_index.rs` (ficam diferidos para `/api/capital/contracts` + `web/js/capital.js` após o merge de `capital_repo.rs` e correção ETL de `contract_links.rs`, `DEC-084`).

### Lente 3 — Candidatos aprovados para a **Wave 4B** no `capiba` (`DEC-083`)
1. **`CAP-46-1` (`comparison_repo.rs` + `postgres_adapter/territory.rs` + `web/js/map-br.js`):** adicionar `p05: Option<f64>` e `p95: Option<f64>` (`#[serde(default)]`) em `StateMetricSummaryOut` com quórum `n >= 20` (suprimidos em UFs pequenas como RR=15 e AP=16 para não disfarçar `min`/`max` como quantis), renderizar `kish_effective_n`/`kish_deff_ppm` (explicitamente associado à média ponderada) + `n / total_municipalities` + `P05..P95` em `web/js/map-br.js`.
2. **`CAP-46-3` (`official_index.rs`):** expor `threshold_penumbra_axes: Vec<String>` puramente diagnóstico (eixos dentro de `±50_000 ppm` em torno dos cortes `500_000`/`750_000 ppm`), rotulado explicitamente como banda de sensibilidade de limiar administrativo sem override automático do corte.

### Lente 4 — Fila editorial do `stochology` (`DEC-085` — consolidar ao fim da Parte IV)
`check_style_and_citations.py` passou (`PASS`, `0 Blocking / 0 Advisory`) com álgebra principal sólida (`46:169, 193-198, 242, 254-260`). Enfileiradas 2 qualificações cirúrgicas para o lote consolidado de fim da Parte IV:
1. **`46:197`:** explicitar que o intervalo pivotal $\chi^2_{2k_{\mathrm{eff}}}$ é exato apenas para $k$ fixado *a priori* (não selecionado no platô), e que $\hat{R}_{\mathrm{deb}}$ remove o viés até $O(1/k_{\mathrm{eff}}^2)$ (não exato em todas as ordens).
2. **`46:225-226`:** explicitar que em $\alpha \in (1, 2]$ $\mathrm{CVaR}_p$ é finito e coerente na população, porém seu estimador amostral ainda apresenta variância infinita.

### Lente 5 — Handoff ETL (`DEC-086`) & Próximos passos
- Estendido [handoff-etl-parte4.md](handoff-etl-parte4.md) com os 4 bugs inéditos em conectores (§9: `ibge_munic_sinisa_s2id.rs` MUNIC Stevens/Recusa + `"Inexistente"->1.0`, SALIC `max_items=500`/erro silencioso/`null->0.0` + nota S2iD, `contract_links.rs:372-464`, `ipea_inpe.rs:289-325, 480-509`), oportunidade **CEMADEN × ANA HIDROWEB/SNIRH** (§10) e adendo de cauda `P50/P90/P99` no SIH/SUS (§2).
- Avançar para o **Cap. 47 (`47-irreversible-time-vital-margin.md`)**.

---

## 7. Cap. 47 — Irreversible Time, Viability, and the Vital Margin (`47-irreversible-time-vital-margin.md`)

**Fontes cruzadas:** `@stoch-reader` (`#219`) × `@capiba-architect` (`#220`) × `@cross-verifier` Claude (`#221`) × DeepSeek (`parte4_cap47_deepseek.md`).  
**Decisões `/grill-me` aprovadas:** `DEC-087` (`CAP-47-1..5` + execução imediata da **Wave 4B** consolidando Filter II: Cap. 46 `DEC-083` + Cap. 47), `DEC-088` (opção **A2** diagnóstica `liquidity_tail_ruin_risk` em `iceberg.rs` sem disparo automático de `AlgedonicHalt`), `DEC-089` (lote editorial `stochology`: `vital.rs` fecha `DEC-022` + `47:267`), `DEC-090` (handoff ETL §§11–12: `siconfi.rs`, `ipca.rs`, ANEEL `DEC`/`FEC`).

### Lente 1 — O que ressoa no Capiba
- **Não-ergodicidade & crescimento em tempo real:** `capiba-stoch/src/math/vital.rs` já formaliza `volatility_drag`, `time_growth`, `non_ergodic_gap`, `recovery_time` por bisseção monótona e a tricotomia `SurvivalOutcome` (`RecoversInTime` / `CrossesAfterRuin` / `NoCrossingWithinHorizon`) alinhada a `47:135-171`.
- **Margem vital energética e alostática desacoplada:** `SolarWatchdogEngine` (`solar.rs`, histerese de Schmitt + debounce de 2 leituras `DEC-020` + mapeamento Codd de barramento sem tensão) e `AllostaticCareLedger` (`governance.rs`) implementam a fronteira entre sobrevivência física e fraude bizantina.
- **Fila DTN vital & relógio de sobrevivência:** `offline-queue.js` ordena e protege sinais vitais em fila finita (`MAX_QUEUE_ITEMS = 64`), enquanto `harness.rs` separa `backlog_age_alert` de `TTS < TTR` sem fallback sintético de 15 dias (`DEC-016`, `DEC-019`).

### Lente 2 — O que não cabe (`PODA`)
- **Sem expansão especulativa em tempo contínuo:** não adicionar equações diferenciais estocásticas (SDEs), fórmula de Feynman–Kac contínua, ou modelos de crédito estrutural de Merton para municípios (`capiba-stoch/src/math/vital.rs` permanece inteiro/ponto-fixo e determinístico).
- **`DEC-040(a)` preservado sobre reservas fiscais:** déficit de caixa (`reserve_brl < 0`) e fragilidade de cauda histórica (`liquidity_tail_ruin_risk`) no Gold/Lakehouse são sempre sinais diagnósticos — **jamais** promovem `absorbed = true` ou `RegimeTag::AlgedonicHalt` automático em série fiscal retrospectiva (`DEC-088`).

### Lente 3 — O que avançamos na **Wave 4B** (`DEC-087`, `DEC-088`)
1. **`CAP-47-1` (`crates/capiba-stoch/src/math/vital.rs` + `tests/operators.rs`):** corrigido `ruined_by_tail` de `< 0` para `<= 0` (fronteira absorvente em $R \le 0$), restringido `survival_condition` a `tts >= 0 && ttr >= 0 && tts >= ttr`, e documentada a premissa de variância finita ($\alpha > 2$) em `ReserveDynamics`/`volatility_drag`.
2. **`CAP-47-2` + `DEC-088` (`crates/capiba-lakehouse/src/iceberg.rs` + `iceberg_parquet.rs`):** removido o clamp `.max(0)` em `reserve_i64` ao construir passos e trajetórias; adicionados em `GoldTerritorySnapshot` (e no schema Arrow/Parquet com leitor retrocompatível para arquivos de 24 colunas) os campos diagnósticos `reserve_brl: Option<i64>`, `fiscal_liquidity_deficit: bool` e `liquidity_tail_ruin_risk: bool` (`max YoY drop` apenas em exercícios consecutivos `w[0].0 + 1 == w[1].0` avaliado com `vital::ruined_by_tail`, **sem** `AlgedonicHalt`).
3. **`CAP-47-3` (`governance.rs` + `solar.rs` + `state.rs` + `routes/federation.rs`):** adicionados `breached_latch` persistente e `record_rest_recovery[_and_persist]` sob histerese assimétrica (`wake_threshold > floor_threshold`) em `AllostaticCareLedger` (com mutação atômica pós-persistência em `custody_ledger` e suporte opcional na rota `POST /api/federation/care-ledger`); adicionado `SolarWatchdogEngine::new_hydrated_from_custody` em `solar.rs` + registro de saída de 16 bytes na `CONTINGENCY_TAPE` ao sair de `PreLvdShutdown` (`P1-4B1`) e hidratação no boot em `state.rs`.
4. **`CAP-47-4` (`sync.rs` + `scheduler.rs`):** adicionado `throttled_by_solar` e contenção energética em `S2` (`PreLvdShutdown` suspende pull rotineiro preservando `anchors_active` anterior e `unreachable_peers_ratio_ppm = 0` via `P1-4B2` — `Não sondado != Inacessível` — enquanto mantém escoamento urgente na fila DTN em lotes de 8; `Conserve` reduz pull `limit=50`/push `8`); orquestrador FROST periódico em `scheduler.rs` pausa quando `kappa == 0` (`Acquire`/`Release`).
5. **`CAP-47-5` (`harness.rs` + `web/offline-queue.js`):** expostos `ttr_source` (`empirical_p90` / `empirical_median_low_n` / `sla_nominal_fallback` / `none`) e `ttr_censored_underestimate_warning` (`censored_ratio_ppm >= 500_000 && backlog_age_alert`) em `SurvivalClockAssessment`; em `web/offline-queue.js`, respostas `409 Conflict` são consolidadas como entrega idempotente DTN, erros `401/403` nunca apagam o item nem removem/reassinam `signed_envelope` de terceiros (marcando `envelope_expired = true`), e a política de despejo descarta envelopes expirados antes de descartar sinais válidos.

### Lente 4 — Fila editorial do `stochology` (`DEC-089` — consolidar ao fim da Parte IV)
`check_style_and_citations.py` passou (`0 Blocking / 1 ADVISORY` em `47:267` `'Furthermore,'`):
1. **`crates/stoch-math/src/vital.rs` (fechamento de `DEC-022`):** replicar correções `ruined_by_tail <= 0`, `survival_condition` não-negativa e docstring de variância finita ($\alpha > 2$).
2. **`book-src/47-irreversible-time-vital-margin.md:267`:** remover `'Furthermore,'` (`ADVISORY`) e precisar `'shapes remain unbounded'` -> `'shapes remain unspecified inside [0, x_max]'`.

### Lente 5 — Handoff ETL (`DEC-090`)
- Registrados em [handoff-etl-parte4.md](handoff-etl-parte4.md) §§11–12 os conectores `siconfi.rs:850, 859-915` (`[P1]`), `ipca.rs:144-169, 222-265` (`[P2]`) e a oportunidade **ANEEL `DEC`/`FEC`** para calibração empírica de interrupção elétrica municipal.

---

## 8. Wave 4B — Recebimento e Recibo de Verificação (Filter II: Caps. 46–47)

**Commit local de código:** `996faae` (`fix(audit): Wave 4B — Parte IV Filter II Caps. 46-47 (DEC-083, DEC-087..088)`, `16` arquivos limpos, ZERO `git push`, `0` vazamentos de isolamento de branch / dirty files).  
**Revisão Tri-Família (DeepSeek + `@cross-verifier` Round 1 `#222` -> Round 2 `#224`):**
- DeepSeek (`task-7188`) validou os invariantes principais e motivou hardening adicional (persistência atômica pré-mutação em `governance.rs`, `Acquire`/`Release` em `solar_kappa_scale_millionths`, e teste retrocompatível Parquet de 24 colunas em `iceberg_parquet.rs`).
- `@cross-verifier` Claude Round 1 (`#222`) apontou `2× P1 + 2× P2` reais (`P1-4B1` latch eterno na `CONTINGENCY_TAPE` pós-recuperação solar; `P1-4B2` sobrescrita falsa `anchors_active = 0` / `s_epi = 0` durante `PreLvdShutdown`; `P2-4B1` exposição opcional de recuperação em `routes/federation.rs`; `P2-4B2` filtro `w[0].0 + 1 == w[1].0` contra hiatos plurianuais em `iceberg.rs`). Após todas as correções, o Round 2 (`#224`) assinou **`NO_P0_P1` — `[PASS]`**.

### Evidências Verificadas em Worktree Limpo (`/tmp/capiba-wave4b-verify`, pós-edição final, sob caps brandos `DEC-007`)
- Controles de máquina aplicados: `CARGO_BUILD_JOBS=2`, `nice -n 15 ionice -c 3`, `-- --test-threads=1`, container PG16 limitado a `--memory=512m --cpus=1`.
- `node --check web/js/map-br.js web/offline-queue.js`: **PASS**
- `cargo clippy --workspace --all-targets -- -D warnings`: **PASS** (0 warnings)
- `cargo clippy -p capiba-store --features postgres --all-targets -- -D warnings`: **PASS** (0 warnings)
- `cargo clippy -p capiba-lakehouse --features iceberg-arrow --all-targets -- -D warnings`: **PASS** (0 warnings)
- `cargo check -p capiba-wasm --target wasm32-unknown-unknown`: **PASS**
- `cargo test --workspace -- --test-threads=1`: **48 suites · 502 passed · 0 failed · 2 ignored**
- `cargo test -p capiba-lakehouse --features iceberg-arrow -- --test-threads=1`: **2 suites · 22 passed · 0 failed · 0 ignored**
- PostgreSQL 16 efêmero (`capiba-pg-4b`, `capiba-store` + `capiba-lakehouse` + `capiba-etl` + `capiba-api --test postgres_infra_e2e`, `-- --test-threads=1`): **8 suites · 209 passed · 0 failed · 0 ignored** (`store`: `50/50`, `lakehouse`: `21/21`, `etl`: `132/132 + 4/4`, `api postgres_infra_e2e`: `2/2`)

### Próximo Passo
- Avançar para o **Filter III** iniciando pelo **Cap. 48 (`48-reactive-worlds-performativity-goodhart.md`)**.

---

## 9. Cap. 48 — Reactive Worlds: Causal Invariance, Performativity, and Goodhart's Law (`48-reactive-worlds-performativity-goodhart.md`)

**Fontes cruzadas:** `@stoch-reader` (`#225`) × `@capiba-architect` (`#226`) × DeepSeek (`task-7402`) × `@cross-verifier` Claude (`#227`).  
**Decisões `/grill-me` aprovadas:** `DEC-091` (`CAP-48-1..5` completos na **Wave 4C** ao fim do Filter III + PODA de `Integrity`/`differential_sign` e 5 primitivas sem substrato), `DEC-092` (âncora `YYYY-MM|checkpoint_root` pós-assinatura + janela `audit_ym`/`prev_ym` + exposição UI `scopedSpots`), `DEC-093` (fila editorial do `stochology` em `48:307` e `appendix-c-sources.md`), `DEC-094` (handoff ETL §§13–14 + avanço ao Cap. 49).

### Lente 1 — O que ressoa no Capiba (Gate 1 ex-ante $g_{\text{ex-ante},t}$ · $T_6$ · $S_{\mathrm{gov}}$)
- **Separação auditoria × KPI operacional (`48:315-318`, análogo TAAS vs. NAEP):** `splitting_clusters`, `threshold_bunching` e `s3star_brier` já vivem em [diagnostics.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-lakehouse/src/diagnostics.rs) fora do cômputo de `s_gov_ppm` ([official_index.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-store/src/official_index.rs)), evitando transformar a métrica de auditoria em KPI imediato de ranking.
- **Guarda contra *lookahead* e quórum estatístico (`DEC-071`, `P1-3B3`):** `BUNCHING_MIN_QUORUM = 20` contém falsos positivos sob $H_0$ e `lakehouse_sync.rs:2588` já filtra contratos alterados após a vistoria (`lookahead_excluded_n`).

### Lente 2 — O que não cabe (`PODA` — `DEC-091`)
- **`crates/capiba-stoch/src/math/governance.rs:57-89, 123-150`:** apenas `Bitemporal` (`:13-53`) está ativo em produção ([iceberg.rs:1087, 1366](file:///home/silvano-neto/Documents/capiba/crates/capiba-lakehouse/src/iceberg.rs#L1087)); `Integrity`, `DifferentialSign`, `differential_sign` e `signed_differential` têm 0 callers em produção e **não** devem acoplar `reputation.rs` (preservando Codd `ApplicableUnknown`).
- **PODA de 5 primitivas teóricas no Capiba agora:** (1) Chow-$F$ ICP (`48:172-177`, premissas quebram sob $\varepsilon \ne 0$); (2) discrepância GP Kennedy–O'Hagan (`48:180-191`); (3) intervalos `PN`/`PS`/`PNS` de Tian–Pearl (`48:195-205`, exigem margens experimentais/RCTs); (4) otimizador/contrator performativo $\theta_{\mathrm{PS}}, \theta_{\mathrm{PO}}, \kappa_{\mathrm{RRM}}$ (`48:213-239`); e (5) validação cruzada CORP-PAV out-of-fold (`48:142-151`) enquanto a série histórica de vistorias S3* tiver $n < 200$ e preditores binários discretos.

### Lente 3 — Candidatos aprovados para a **Wave 4C** no `capiba` (`DEC-091`, `DEC-092`)
1. **`[P1]` `CAP-48-1` (`capital.rs`, `lakehouse_sync.rs`, `diagnostics.rs`, `web/js/capital.js`):**
   - Ancorar `epoch_key` de *spot-checks* a compromisso público pós-assinatura já persistido (`YYYY-MM|checkpoint_root`, fallback `YYYY-MM`) para torná-lo imprevisível no ato `t_sign` sem quebrar replay determinístico / `ForkManifest` nem a listagem pública em `web/js/capital.js` (conforme apontado por `#227` e DeepSeek contra falso "commit-reveal" sem estado secreto).
   - Corrigir o desalinhamento de alvo (`lakehouse_sync.rs:2620-2625` vs. `:2639`): usar época mensal `YYYY-MM` no relatório e avaliar `is_spot_check` no Brier aceitando `audit_ym` ou `prev_ym(audit_ym)`, além de exibir amostra dos `scopedSpots` no card de `web/js/capital.js:374`.
2. **`[P1]` `CAP-48-2` (`reputation_repo.rs:890-913, 1105-1123` + `postgres_adapter/territory.rs:458-484`):**
   - Eliminar o vetor de gaming cosmético $x_{\mathrm{game}}$ e seu bug espelhado (`#227`): selecionar `signal_id` nas queries SQLite e Postgres de `authority_events`, montar conjuntos `responded_signals` e `contested_signals`, computando `responses_total = responded.union(&contested).count()` e `contested_responses = contested.len()` (no máx. 1 voto por sinal, garantindo $0 \le C \le R_{\mathrm{total}}$ sem spam no mesmo `signal_id`).
3. **`[P1]` `CAP-48-3` (`lakehouse_sync.rs:2613-2636`, `diagnostics.rs:90-114, 329-410`, `web/js/capital.js:412`):**
   - Remover `ObservabilityStatus::UnverifiedHighValueSilence` de `ex_ante_alert` em `lakehouse_sync.rs:2615` (`A-mark` / ausência de vistoria não é previsão `forecast_ppm = 1_000_000`) e passar `PaidDisbursementState::UnknownSourceOmitted` quando `paid_cents == 0` no PNCP (`:2599`).
   - Expor `beats_climatology = brier_ppm < uncertainty_ppm && resolution_ppm > 0` (Brake 1, `48:151`) e métrica separada `spot_check_brier_ppm: Option<i64>` em `MurphyBrierReport`.
   - Reutilizar em `web/js/capital.js:412` o mesmo predicado da linha `:239` (exibindo `"Desembolso não informado pela fonte"` quando `paid_value_brl == 0` no PNCP).
4. **`[P2]` `CAP-48-4` (`diagnostics.rs:191-318`):** agrupar `detect_contract_splitting` por raiz `cnpj_root_8` (8 dígitos para CNPJs PJ de 14 dígitos) para conter evasão por filiais e calcular bunching territorial local quando `evaluated_band_n >= 20`.
5. **`[P2]` `CAP-48-5` (`harness.rs:582-635`):** injetar alertas do `GoldDiagnosticsReport` apenas como contexto lateral *read-only* (`archive_blind_spots` / `fde_conflicts`), sem alterar `t6_score` nem `s_gov_ppm`.

### Lente 4 — Fila editorial do `stochology` (`DEC-093` — consolidar ao fim da Parte IV)
`check_style_and_citations.py` passou (`0 Blocking / 1 ADVISORY` em `48:307` `'Moreover,'`; álgebra 100% exata — supostas "premissas silenciosas" de `#225` já constam explícitas em `48:172` e `48:229`, conforme refutado por `@cross-verifier` `#227`):
1. **`book-src/48-reactive-worlds-performativity-goodhart.md:307`:** substituir `'Moreover,'` (`ADVISORY`).
2. **`book-src/appendix-c-sources.md`:** adicionar os 3 epônimos sem ano ausentes (`Berkson` de `48:166,168`, `Chow` de `48:174,262` e `Black–Scholes` de `48:243`).

### Lente 5 — Handoff ETL (`DEC-094`) & Próximo Passo
- Registrados em [handoff-etl-parte4.md](handoff-etl-parte4.md) §§13–14 os conectores `compras_pgfn_tcu.rs:54, 469-475` (`[P1]` Pregão `6` somado em `dispensas_qtd`), `tce_captura.rs:1798-1895` (`[P1]` TCM-BA `1/12` meses com `is_truncated = false`), `eixo_f_ouvidorias.rs:813, 847, 868-872` (`[P2]` Querido Diário `2026` fixo / `"connector_pending"`) e a oportunidade **INEP SAEB Participação + Fluxo Escolar** (selo lateral fora de `s_epi_ppm`).
- Avançar para o **Cap. 49 (`49-moral-luck-apt-agency-institutions.md`)**.

---

## 10. Cap. 49 — Moral Luck, Apt Agency, and Institutional Design (`49-moral-luck-apt-agency-institutions.md`)

**Fontes cruzadas:** `@stoch-reader` (`#228`) × `@capiba-architect` (`#229`) × DeepSeek (`task-7471`) × `@cross-verifier` Claude (`#230`).  
**Decisões `/grill-me` aprovadas:** `DEC-095` (pacote limpo para **Wave 4C**: `CAP-49-2` + `CAP-49-4` + `CAP-49-5` + filtro SQLite/PG de escolas INEP fechadas + PODA das 5 primitivas pesadas), `DEC-096` (manter isolamento de branch e diferir `DEC-025`/`DEC-033` para lote imediato pós-merge de sinais com critérios objetivos de aceite/teste), `DEC-097` (manter `49-moral-luck-apt-agency-institutions.md` intacto e enfileirar `DEC-026` em `crates/stoch-math/src/governance.rs` no lote Parte IV), `DEC-098` (handoff ETL §§15–16 + avanço ao Cap. 50).

### Lente 1 — O que ressoa no Capiba (Gates 2 *kairós* & 3 *ex-post* · $T_7$ · $S_{\mathrm{gov}}$)
- **`Level1Cue` (10 bits/s, Zheng & Meister 2025), `AllostaticCareLedger` & `CustodyLedger` (`49:161, 260-275`):** a separação tripartite $\mathcal{O}_{\mathrm{gov}} = \min(g_{\text{ex-ante}}, g_{\mathrm{kairos}}, g_{\text{ex-post}})$ já espelha o `Level1Cue` em 1 byte + canal algedônico sem desconto + `CustodyLedger` em `redb` com checkpoints HMAC/PQC e `merkle_anchors`.
- **Cofre Temporal & Zero-PII (`web/js/vault.js:30-37`):** a PWA já gera semente Ed25519 efêmera CSPRNG por selo e `reporter_pseudonym_hash` já foi suprimido dos endpoints públicos (`/api/signals`, `/api/ledger/verify`), alinhando com a proteção pré-retaliação (`49:203`).

### Lente 2 — O que não cabe (`PODA` — `DEC-095`)
- **PODA de 5 primitivas teóricas sem substrato operacional no Capiba:** (1) fórmulas $\tau_{\mathrm{detect}}/\delta^\star/a^\star_{\mathrm{skill}}$ + *mixture e-process*/*e-CUSUM* (`49:195-199, 311-316`); (2) scores numéricos $\Delta_{\mathrm{scapegoat}}$ / $\mathrm{DB}_t$ (`49:218-222`); (3) paridade algébrica de Chouldechova por atributos demográficos sensíveis (proibida pelo desenho Zero-PII — manter apenas estratificação territorial aberta); (4) fila cognitiva $GI/G/1$ de Kingman (`49:264-270`); e (5) decibans Turing–Good $W$ / testes $\mathrm{LR}=1$ em amostras S3* reduzidas.
- **PODA de código morto:** `federation.rs:783-789, 821-836` (`build_drilldown_retrospective_audit(&[current_step])`) passa sempre fatia de tamanho `1` para função que exige `len >= 2`, retornando `None` em 100% das chamadas.

### Lente 3 — Candidatos aprovados para a **Wave 4C** (`DEC-095`) e Fila Pós-Merge (`DEC-096`)
1. **`[P1]` Filtro Anti-Wald INEP (`inep.rs:303` -> `official_index.rs:691` & `postgres_adapter/territory.rs:855` — LIMPOS):**
   - `inep.rs` já armazena `operational_status` (`paralisada`, `extinta`) em `metadata_json`, porém as queries de contagem em `public_facilities` somavam todas as escolas/creches como ativas, inflando `schools_per_10k_youth_x100` e `s_epi_ppm`.
   - **Guarda `[P0]` do `@cross-verifier` (`#230`):** sementes/testes e fontes não-INEP possuem `metadata_json = '{}'` (`NULL` na extração JSON), onde `NULL NOT IN (...)` zeraria todas essas escolas! Usar obrigatoriamente `COALESCE(CASE WHEN json_valid(metadata_json) THEN json_extract(metadata_json, '$.operational_status') END, 'ativa') NOT IN ('paralisada', 'extinta')` em SQLite e equivalente seguro (`metadata_json LIKE '{%' ... ::jsonb ->> 'operational_status'`) em Postgres.
2. **`[P1]` `CAP-49-2` (`DEC-026` — `iceberg.rs:1077-1098, 1338-1370` + `capiba-stoch/math/governance.rs` + `iceberg_parquet.rs` — LIMPOS):**
   - Desacoplar `s_gov_ppm` da sorte moral fiscal/truncamento PNCP: remover `(None, Some(bt)) => Some(bt)` e `g.min(bt)` em `iceberg.rs:1094-1096` (`let s_gov_ppm = s_gov_base;`), preservando `bitemporal_responsibility_ppm` + `bitemporal_ex_ante/kairos/ex_post_ppm` + novo `bitemporal_binding_phase: Option<String>` (`Bitemporal::binding_phase`) como diagnósticos ortogonais (inclusive na evolução retrocompatível do Parquet via `schema.index_of`).
   - Manter `bitemporal_kairos_ppm = None` quando `ctr_paid == 0` (sem imputar `SCALE`, Codd estrito).
3. **`[P1]` `CAP-49-4` (`DEC-037(b)` — `routes/vault.rs:22-77`, `vault_repo.rs`, `postgres_adapter/vault_notif_fed.rs` — LIMPOS):**
   - Sem tocar `SealVaultInput`/`dto.rs`/`conformance.rs:409` (`[P0-A]`): aceitar `valid_ts: Option<u64>` via struct local `#[serde(flatten)]` em `routes/vault.rs`, validar `eff_valid_ts <= now_ts` (HTTP `400` antes de consumir nonce), gravar `append_control(eff_valid_ts, now_ts, ...)` e retornar `custody_seq`/`valid_ts`/`tx_ts`.
   - Preservar `sealing_pubkey_hex` intacta para verificabilidade PQC pública (refutando hasheamento sugerido em `#229`); atualizar tanto `vault_repo.rs` quanto `postgres_adapter/vault_notif_fed.rs` (`[P0-B]`) com `externally_anchored: bool` (`ledger_checkpoints.external_anchor_ref IS NOT NULL`) + `custody_mirrored: bool` em `verify_vault_handler` mantendo `valid: bool` intacto (`conformance.rs:424`).
4. **`[P2]` `CAP-49-5` (`routes/federation.rs:783-836` + `web/js/capital.js:357-359` — LIMPOS):** podar ramo inalcançável de `RetrospectiveAudit` de 1 passo e adicionar contagens em frequências naturais de Gigerenzer (`49:278`) no painel de Brier S3* em `web/js/capital.js`.
5. **Fila Pós-Merge Obrigatória (`DEC-096` — `DEC-025` & `DEC-033`, depende de arquivos de sinais/schema atualmente em outra frente):**
   - `DEC-025`: habilitar `ReopenResolved` (`resolved_confirmed -> reopened`) com *cooldown*, nova evidência e quórum, acoplado em teste de integração real a `CustodyLedger::append_counter_inductive_reopen` (`REOPEN_LOG` não-vazio).
   - `DEC-033`: habilitar `trust_tier = "mediated_institutional"` (OSC/SUAS/Conselho Tutelar Ed25519 + rate-limit + custódia + guarda de `privacy.rs`), **exigindo teste anti-colusão** que proíba contar SUAS e Conselho Tutelar do mesmo município como fontes independentes sem corroboração cidadã/externa para `AlgedonicHalt` (atendendo crítica do DeepSeek `task-7471`).

### Lente 4 — Fila editorial do `stochology` (`DEC-097` — consolidar ao fim da Parte IV)
- `49-moral-luck-apt-agency-institutions.md:1-342` passou nos oráculos (`0 Blocking / 0 Advisory`, álgebra e citações `100%` exatas) e permanece **100% intacto**.
- **`DEC-026` (`crates/stoch-math/src/governance.rs:13-53`):** enfileirar método puro retrocompatível `Bitemporal::binding_phase(self) -> Option<BitemporalPhase>` (`None` em empate entre fases) + precisão na docstring de `ex_post()` explicitando custódia/distinguibilidade (`49:138`) em oposição a *outcome bias* ($Y_{t+1}$).

### Lente 5 — Handoff ETL (`DEC-098`) & Próximo Passo
- Registrados em [handoff-etl-parte4.md](handoff-etl-parte4.md) §§15–16 os conectores `camara.rs` (`[P1]` desativação escopada a `!is_truncated` + `uf_filter`), `ckan_federated.rs` (`[P2]`), a nota INEP -> store e as oportunidades **MTE "Lista Suja"** (`cnpj_root_8`, Zero-PII) e **MDHC Disque 100 / Ligue 180** (agregados `ibge7`, Zero-PII).
- Avançar para o **Cap. 50 (`50-methodological-families-reflexivity.md`)**.

---

## 11. Cap. 50 & Conclusão da Parte IV (`50-methodological-families-reflexivity.md` + `part-iv-conclusion.md`)

**Fontes cruzadas:** `@stoch-reader` (`#231`) × `@capiba-architect` (`#232`) × DeepSeek (`task-7524`) × `@cross-verifier` Claude (`#233`).  
**Decisões `/grill-me` aprovadas:** `DEC-099` (`CAP-50-1..3` completos na **Wave 4C** + PODA), `DEC-100` (executar **Wave 4C** Filter III consolidado + **Lote Consolidado da Parte IV no `stochology`** sob limites `DEC-007` antes de abrir a Parte V), `DEC-101` (manter `50` e `part-iv-conclusion.md` intactos e incluir os 4 epônimos `Karush–Kuhn–Tucker`, `Satterthwaite`, `Bonferroni`, `Occam` no `appendix-c-sources.md`), `DEC-102` (`handoff-etl-parte4.md` §§17–18).

### Lente 1 — O que ressoa no Capiba (Família 5, Freios 1–4 & Leontief)
- **Leontief puro sem ranking (`50:281-308` Freio 4):** `capiba-core/src/reputation.rs:570-752` compõe pelo `min_present` puro (nunca média compensatória) e `reputation_repo.rs:1483-1515, 1991` ordena exclusivamente por `diagnostic_priority_key` (urgência diagnóstica + alfabética, **nunca** por `final_score_ppm`).
- **`EmergencyLease` constitucional (`governance.rs:66-120`):** já implementa separação de poderes (`custodian_pk != external_forum_pk`) e janela limitada (`issued_epoch < sunset_epoch`).

### Lente 2 — O que não cabe (`PODA` — `DEC-099`)
- **PODA operacional em runtime:** rejeitar `Brake 2` (`W_welfare(R)` / hoarding ceiling $R^\ast$ — dispensado em auditoria descritiva por `50:400` e inadequado a municípios subfinanciados), cálculo numérico contínuo de decibans $W$ / Keynes $V$ com probabilidades subjetivas $(p_H, p_{\neg H})$, e implementação em runtime dos falsificadores $F_1$–$F_5$ / banda de inversão / prova de Lebesgue (`50:290-375`).

### Lente 3 — Candidatos aprovados para a **Wave 4C** (`DEC-099`, 100% arquivos LIMPOS)
1. **`[P1]` `CAP-50-1` (`crates/capiba-api/src/harness.rs:510-635, 1150-1262` — LIMPO):**
   - Deduplicar `kept_refs` por claim ($\Delta K_j = 0$ contra repetição de ecos) e expor `distinct_verified_refs_count` + `echo_claims_count` + `fde_conflict_omission_appended: bool` em `HarnessReport`.
   - Fechar *cherry-picking* sobre `FDE::Both` (`#232` + DeepSeek `task-7524` + `#233`): quando `unverified_citations_blocked == 0 && !bundle.fde_conflicts.is_empty()` e nenhuma claim verificada cobrir um `ref_id` em conflito / `contested_both`, anexar bloco determinístico com `bundle.fde_conflicts` e marca explícita de omissão na resposta (`fde_conflict_omission_appended = true`), preservando compatibilidade com os fixtures existentes (`verdict` não é forçado a `"unparsable"`).
2. **`[P1]` `CAP-50-2` (`crates/capiba-federation/src/governance.rs:86-110, 251-260` + `crates/capiba-api/src/routes/federation.rs:1230-1340, 1437-1538` — LIMPOS):**
   - Manter `renew` / `renew_and_persist` intactos para compatibilidade de `tests/federation_integration.rs` e adicionar `renew_at(now_epoch, new_sunset_epoch, sig)` + `renew_at_and_persist(...)` exigindo `self.ensure_active(now_epoch)?` (`LeaseViolation("emergency lease expired: escalate to Regime III-B")` — Freio 3 `50:278`).
   - Em `routes/federation.rs:1256`, bloquear relógio forjado no passado (`let server_now = unix_now_secs(); let now_epoch = req.now_epoch.map_or(server_now, |t| t.max(server_now));`), chamar `renew_at_and_persist` em `:1301` e expor contagem/status de `active_emergency_leases` e `expired_emergency_leases` em `audit-drilldown` e `solar_reading_handler`.
3. **`[P2]` `CAP-50-3` (`reputation_repo.rs:1949-1972` + `postgres_adapter/territory.rs:3635-3669` — LIMPOS):**
   - Na aba `contractor` (SQLite e Postgres), corrigir filtro `allowed_scope` para verificar **qualquer** contrato na lista (`contracts.iter().find(|c| allowed.contains(&c.territory_id))` em vez de só `.first()`) e substituir `"R$ 0,00 pago"` por `"desembolso não informado (PNCP)"` quando `paid_value_cents == 0` em fonte PNCP.
   - **Guarda `[P0]` do `@cross-verifier` (`#233`):** manter `EpistemicBlindSpotOut.debiased_level_ppm` (`official_index.rs:628, 648`) intocado (`tests/codd_and_leontief_reputation.rs:367-376` exige `.as_i64().unwrap() == observed` e `meng_abs_bias_ppm: None` já indica ausência de debiasing sintético).

### Lente 4 — Fechamento da Parte IV no `stochology` (`DEC-100`, `DEC-101`)
- `50-methodological-families-reflexivity.md:1-455` e `part-iv-conclusion.md:1-34` passaram com `0 Blocking / 0 Advisory`, álgebra `100%` exata vs `appendix-a:275-330` e `Gate 9` íntegro. Ambos os arquivos permanecem **100% intactos**; apenas os 4 epônimos sem ano (`Karush–Kuhn–Tucker`, `Satterthwaite`, `Bonferroni`, `Occam`) entram em `book-src/appendix-c-sources.md` junto com o lote consolidado da Parte IV (`DEC-069, 073, 077, 081, 085, 089, 093, 097, 101`).

### Lente 5 — Handoff ETL Final da Parte IV (`DEC-102`) & Execução Imediata
- Registrados em [handoff-etl-parte4.md](handoff-etl-parte4.md) §§17–18 os conectores `outcomes.rs` (`[P1]`), `anatel.rs` (`[P2]`), `ibge.rs:243-321` (`[P2/P1 Codd]`) e as oportunidades **ATRICON PNTP Radar** e **FNDE SIMEC Obras 2.0**.
- **Próximo passo (`DEC-100`):** executar agora a **Wave 4C** (Filter III consolidado: Caps. 48 + 49 + 50 + filtro INEP escolas fechadas no store) + o **Lote Consolidado da Parte IV no `stochology`** com verificação completa antes de abrir a Parte V (`51`–`85`).

---

## 12. Execução e Verificação da Wave 4C (`Filter III`) e Lote Consolidado da Parte IV no `stochology` (`DEC-069..101`)

### Lote Consolidado da Parte IV no `stochology` (`0c8766e4`, ZERO `git push`)
- Aplicadas todas as decisões editoriais e matemáticas da Parte IV em 10 arquivos: `book-src/{42,43,45,46,47,48}` (citações `Sterling & Eyer 1988; McEwen 1998`, formalização triádica inspirada em Ostrom, escopo didático do surto $h$, re-normalização de $\varepsilon_{\mathrm{floor}}' < 1/m'$ em $T_1$, refino $\chi^2_{2k_{\mathrm{eff}}}$ / resto $O(1/k_{\mathrm{eff}}^2)$ / amostra $\mathrm{CVaR}_p$ em $1<\alpha\le 2$, `[0, x_max]` em `47:267`, e substituição dos `ADVISORY` em `43:254,290`, `45:202`, `47:267`, `48:307`), `book-src/appendix-c-sources.md` (10 novas entradas cobrindo todos os 9 epônimos `DEC-077`/`093`/`101`: `Berkson 1946`, `Black & Scholes 1973`, `Bonferroni 1936`, `Chow 1960`, `Kaplan & Meier 1958`, `Karush 1939` + `Kuhn & Tucker 1951`, `Ockham (William of Occam)`, `Roy 1951`, `Satterthwaite 1946`) e `crates/stoch-math/src/{vital,governance}.rs` + `tests/operators.rs` (`DEC-089` paridade `ruined_by_tail <= 0` / `survival_condition >= 0` e `DEC-097` `BitemporalPhase` / `Bitemporal::binding_phase`).
- **Verificação pós-edição final no `stochology`:** `structure.py`, `surface.py`, `check_graphs.py`, `check_notation.py`, `check_symbolic_math.py`, `check_style_and_citations.py --markdown` (`0 Blocking / 8 Advisory`, `0` na Parte IV), `check_crossrefs.py`, `rumdl`, todos os hooks `pre-commit` e `cargo test --workspace -- --test-threads=1` (`100% PASS`, `0` falhas).

### Wave 4C — `Filter III` (`bc82fab` em `capiba`, 19 arquivos limpos, `0` ocorrências restritas, ZERO `git push`)
- **Escopo entregue:**
  - `CAP-48-1..5`: ancoragem `epoch_key` mensal (`YYYY-MM|root16`, constante no mês com último checkpoint `cym < ym`, normalização `norm_iso_19`, fallback `YYYY-MM`) e janela `audit_ym`/`prev_audit_ym` em `lakehouse_sync.rs` + amostra `scopedSpots` em `web/js/capital.js`; deduplicação por `signal_id` via `HashSet` em SQLite (`reputation_repo.rs`, preservando compatibilidade Codd com `lib.rs:2587` dirty sem editá-lo) e Postgres (`postgres_adapter/territory.rs`); remoção de `UnverifiedHighValueSilence` do `ex_ante_alert` + `PaidDisbursementState::UnknownSourceOmitted` PNCP + `beats_climatology` / `spot_check_brier_ppm` em `diagnostics.rs` + helper compartilhado `formatPaidDisbursementHtml` em `web/js/capital.js`; agrupamento por `cnpj_root_8` + `territorial_bunching` (`n >= 20`) em `diagnostics.rs`; contexto lateral read-only `enrich_bundle_with_gold_diagnostics` em `harness.rs` + `routes/search.rs` sem mutar `site_scores` nem vazar `bunching_alert` nacional a municípios `< 20`.
  - Filtro INEP JSON-safe em SQLite (`official_index.rs` com guarda `PRAGMA table_info(public_facilities)` para tabelas sintéticas mínimas) e Postgres (`postgres_adapter/territory.rs`), excluindo escolas `paralisada`/`extinta` e preservando `{}`.
  - `CAP-49-2/4/5`: paridade `BitemporalPhase` / `Bitemporal::binding_phase` em `capiba-stoch/src/math/governance.rs`; desacoplamento `s_gov_ppm = s_gov_base` + coluna/campo `bitemporal_binding_phase` em `iceberg.rs` e `iceberg_parquet.rs` (com teste Parquet legado retrocompatível); `SealVaultApiReq` (`valid_ts <= now_ts` antes de consumir nonce) + `custody_seq`/`valid_ts`/`tx_ts`/`custody_mirrored` em `routes/vault.rs` e `externally_anchored` em `vault_repo.rs` + `postgres_adapter/vault_notif_fed.rs` sem tocar `dto.rs`/`conformance.rs`; poda do ramo morto `build_drilldown_retrospective_audit` em `routes/federation.rs` e frequências naturais de Gigerenzer + escopo territorial no painel S3* de `web/js/capital.js`.
  - `CAP-50-1..3`: deduplicação de `kept_refs` + `distinct_verified_refs_count` / `echo_claims_count` / apêndice determinístico para omissões de conflito `FDE=both` (exigindo cobertura de todos os `both_ref_ids`) em `harness.rs`; `EmergencyLease::renew_at` / `renew_at_and_persist` (`governança.rs`), piso de relógio do servidor e contadores `emergency_leases` em `routes/federation.rs` + testes atualizados em `cybernetics_multi_instance.rs` e `temporal_vault_and_legal_packs.rs`; escopo multi-contrato e `"desembolso não informado (PNCP)"` na aba `contractor` (SQLite + Postgres), mantendo `debiased_level_ppm` intacto.
- **Revisão Adversarial Tri-Família (`scratch/wave4c.patch`):**
  - DeepSeek (`task-7833`) + Claude Opus 5.5 High `@cross-verifier` Rodada 1 (`#234` -> `[P1-4C1]`, `[P1-4C2]`, `[P2-4C1]`, `[P2-4C2]`) -> todos corrigidos, incluindo normalização `norm_iso_19`, âncora mensal `cym < ym`, isolamento territorial de `bunching_alert` em `harness.rs` e `capital.js`, cobertura completa de `both_ref_ids`, `now_epoch >= sunset_epoch` em `emergency_lease_counts`, e micro-deltas pós-testes (`contract marker` + `lib.rs:2587` + `PRAGMA table_info`).
  - `@cross-verifier` Rodada 2 (`#235`) + adendo final (`#236`) -> **`NO_P0_P1` `[PASS]`**.
- **Verificação completa pós-edição final (worktree isolado, `DEC-007`):**
  - `node --check web/js/capital.js` -> PASS; isolamento de branch verificado (`0` ocorrências restritas no patch e no índice staged).
  - `cargo clippy --workspace --all-targets -- -D warnings`, `capiba-store --features postgres`, `capiba-lakehouse --features iceberg-arrow` -> **0 warnings**; `cargo check -p capiba-wasm --target wasm32-unknown-unknown` -> **PASS**.
  - `cargo test --workspace -- --test-threads=1` + `cargo test -p capiba-lakehouse --features iceberg-arrow -- --test-threads=1` -> **50 registros de suíte, 528 aprovados, 0 falhos, 2 ignorados**.
  - Postgres 16 efêmero (`capiba-pg-4c`, `--memory=512m --cpus=1`, destruído após o teste): `capiba-store`, `capiba-lakehouse`, `capiba-etl` e `capiba-api --test postgres_infra_e2e` -> **8 registros de suíte, 211 aprovados, 0 falhos, 0 ignorados**.

**Parte IV (`42`–`50` + `part-iv-conclusion.md`) 100% fechada.** Pronta para abrir a **Parte V (`51`–`85`, 7 estratos × 5 layers)** em [parte-05-orders-of-knowledge.md](parte-05-orders-of-knowledge.md).
