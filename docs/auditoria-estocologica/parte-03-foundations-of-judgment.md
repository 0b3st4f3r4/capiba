# Parte III — Foundations of Judgment: Bloco A (`part-iii-introduction.md` + Caps. 27–32)

**Escopo auditado:** `/home/silvano-neto/Documents/stochology/book-src/` — `part-iii-introduction.md`, `27-what-judging-is.md`, `28-the-machine-and-the-deception.md`, `29-the-three-planes-and-the-seven-sites.md`, `30-probability-as-language.md`, `31-distribution-and-moment.md`, `32-the-question-before-the-data.md` — frente a `/home/silvano-neto/Documents/capiba` (`capiba-stoch`, `capiba-core`, `capiba-store`, `capiba-api`, `capiba-etl`, `web/js/`).

**Rastreio Tri-Família (`DEC-006`):**
- Leitura primária do livro (`Gemini`): `@stoch-reader` (`#161`)
- Auditoria primária do Capiba (`Gemini 4 Neon High`): `@capiba-architect` (`#160`)
- Verificação cruzada adversarial (`Gemini 4 Carbon High`): `@cross-verifier` (`#163`, `#165`, `#167`)
- 3º juiz adversarial externo (`DeepSeek`): `deepseek_critic.py` (`scratch/parte3_blocoA_deepseek.md`, `scratch/wave3a_deepseek.md`, `scratch/wave3a_round2_deepseek.md`)

---

## 1. Síntese nas 5 Lentes Estocológicas (Caps. 27–32)

### Lente 1 — O que aprendemos / o que ressoa no Capiba
- **Partição 3 / 2 / 2 e precedência não-comutativa (`Cap. 27`, `Cap. 29`):** O núcleo TCB (`crates/capiba-stoch/src/core/accept.rs`, `step.rs`) espelha fielmente os 7 sítios de guarda (`T1`–`T7`), os 4 vereditos (`Interior`, `Boundary`, `Collapse`, `Unparsable`) e a precedência estrita `Skeleton -> BudgetExceeded -> UnverifiedCitation -> AxialCoverage -> MarginMissing`.
- **Proteção contra alucinação de fluência e assimetria de risco (`Cap. 28`, `Cap. 30`):** O Harness Estocológico (`crates/capiba-api/src/harness.rs`) força JSON estruturado ancorado em `valid_ref_ids` determinísticos extraídos do SQLite/Postgres e bloqueia prosa livre fora de esquema, preservando o limite de banda humana (~10 bits/s) e o Filtro das 3 Perguntas.
- **Anti-média em caudas pesadas e perguntas pré-especificadas (`Cap. 31`, `Cap. 32`):** A Wave 1 (`DEC-016`, `DEC-017`) já havia substituído médias ingênuas de TTR por `p90` com guarda `n >= 5` e limitado concentração `C1/C3` a municípios com amostra suficiente, enquanto `e2e_brasil.rs` e `web/js/capital.js` expõem explicitamente truncamento e lacunas (`FdeState::Neither`/`Both`).

### Lente 2 — O que não cabe no Capiba
- **Overengineering estatístico sem massa de dados suficiente (`PODA` confirmada):** Não introduzir ajuste dinâmico de banda por hill/Pickands em tempo real (`T4`), nem re-pesar heuristicamente planos `P1/P2/P3` com fórmulas não ancoradas em séries multianuais. Manter `capiba-stoch` estritamente isomórfico ao TCB da prova Lean (`NOTICE`).

### Lente 3 — O que avançamos no Capiba (**Wave 3A — commit local `2d52b02`**)
A partir de `DEC-055` e `DEC-056`, corrigimos 6 superfícies reais em `7` arquivos (zero contaminação PEP):
1. **`P1-3A1` (`harness.rs`):** `seal_evidence_bundle(bundle, false)` passou a rodar também após `enrich_bundle_with_vector_lakehouse` (sem duplicar `[SYS:epistemic-widen]` nem `[SYS:seal-error]`), e `bundle.max_tools` expande dinamicamente (`DEFAULT_MAX_TOOLS = 8` + `active_cols.len()`) evitando falsos `BudgetExceeded` em buscas híbridas.
2. **`P1-3A2` (`harness.rs:217-244`):** `evaluate_survival_clock_inputs` alinhado à Wave 2C via `vital_domain_severity4_tts_secs(mapped)` (`21_600s` / `43_200s` / `86_400s`), eliminando subestimação de `TTS` em `saude`, `defesa_civil`, `saneamento` e `eca`.
3. **`P1-3A3` (`harness.rs:1027-1210`):** `verify_llm_output` torna `downside_asymmetry` e `archive_blind_spots` determinísticos imutáveis perante o JSON da LLM, bloqueia `claims: []` inclusive quando `answer` está vazia, e preserva precedência correta (`UnverifiedCitation` para resposta não-vazia sem lastro; `Skeleton` para `answer` vazia).
4. **`DEC-056` (`harness.rs`, `omnibox.js`, `e2e_brasil.rs`, `reputation.rs`, `official_index.rs`):**
   - Removidos todos os scores sintéticos hardcoded `T1..T7`; sítios sem instrumentação (`T1`, `T2`, `T4`, `T7`) permanecem `Score::Missing` (`Instrument::Incomplete` -> `Unparsable(MarginMissing)` exibido em âmbar `badge-gold` em `omnibox.js:848`, e `"Sítios T1–T7: parcialmente não medidos"` quando `leontief_fold_pct` é `null`).
   - Removidos `pncp_transparency_ppm` binário e `cultural_sports` esparso de `s_gov_ppm` em `reputation.rs` (`base_gov_ppm = loa_norm`).
   - Suprimido falso `critical_vital_alert` por mortalidade infantil volátil quando `small_live_births_lt_100 == true` (com propagação entre `official_index.rs`, `reputation.rs` e `lakehouse_sync.rs`).
5. **`P1-3A4` (`official_index.rs`, `lib.rs`):** Religadas chaves reais em `OFFICIAL_INDICATOR_KEYS` (com paridade SQLite + PostgreSQL): `registro_civil_nascidos_vivos`, `cnes_equipes_esf`, `capag_indicador_{1,2,3}_*` e `tesouro_{fpm,fundeb}_transferido_brl`.
6. **`P1-3A5` + Sanções PGFN/TCU (`lakehouse_sync.rs`):** Aplicado `compute_loa_material_floor` (`DEC-014`) + `COALESCE(b.loa_function_code, b.policy_domain_code)` no Gold Lakehouse, e expandidos os filtros Bronze e Vetorial (`SANC:{cid}`) para `pgfn_sanctions`, `pgfn_divida_ativa`, `tcu_sanctions` e `tcu_certidoes` via `has_active_sanction_as_of`/`extract_multi_issuer_sanctions_as_of`.

### Lente 4 — O que questionamos no `stochology` (`DEC-057`, enfileirado para fechamento da Parte III)
- `28-the-machine-and-the-deception.md:195` × `appendix-c-sources.md:835`: adicionar relatório **Rosenblatt (1957)** (Cornell Aeronautical Laboratory Report No. 85-460-1) além de Rosenblatt (1958).
- `27-what-judging-is.md:138` × `appendix-c-sources.md:795-810`: completar citação de *palíntonos* em **Plutarco** (*De Iside et Osiride* `369b` / *De tranquillitate animi* `473f`) e adicionar **Porfírio** (*De antro nympharum* `29`).
- `28-the-machine-and-the-deception.md:230`: remover travessão longo (`—`) do subtítulo.
- `appendix-d-claim-ledger.md`: adicionar âncoras enxutas faltantes (`Sosa 2015`, `Howard et al. 2021; Ramdas et al. 2023`, `Wang & Ramdas 2022`, `Peterson 1976`, `Kennedy & O'Hagan 2001`). *(Nota verificada: `McNeil 1997` já existe em `Appendix D:293` e não será duplicado).*
- `DEC-004` (`part-iii-introduction.md:59` × `stoch-core` `fold3` simétrico vs. camada dinâmica): **mantido adiado até o Cap. 41**.

### Lente 5 — O que esquecemos ou ocultamos de verificar
- O `e2e_brasil.rs:2116` revelou na verificação prática que eliminar `T1/T2/T4/T7` sintéticos torna todo município sem instrumentação de T1/T2/T4/T7 `Unparsable(MarginMissing)` mesmo quando a prosa LLM tem citações 100% válidas — decisão assumida explicitamente pela **Opção A** (`DEC-056`).
- Ficam registrados para o **2º Swarm de ETL** em [handoff-etl-parte3.md](handoff-etl-parte3.md): PGFN SIDA (`is_principal`/dedup/`ref_period`), TCE-RS (`DMAE/SAMAE/RPPS/fundos`), INEP agregado em `territory_indicators`, paginação TCE-CE e limites `capag.rs`/`anatel.rs`.
- Fica registrado no backlog **Wave 3B/Onda 3** (`P2`): ampliar cobertura de testes unitários para os caminhos de hard-zero em `t6_score` por equivocação/`prov_entity_omissions`, dados comparativos em `comparison_repo.rs` (`porte`/`cobertura`), e distinção UI de fallback estadual em `theta_ppm` (`web/js/reputation.js`).

---

## 2. Recibo de Verificação da Wave 3A (`capiba` commit local `2d52b02`)

Todas as checagens abaixo foram executadas **pós-edição final** em worktree limpo (`/tmp/capiba-wave3a-verify`, já removido) com `CARGO_BUILD_JOBS=3 nice -n 10` e zero contaminação PEP:

| Verificação | Resultado | Escopo / Observação |
| :--- | :--- | :--- |
| `cargo clippy --workspace --all-targets -- -D warnings` | **`PASS` (`exit 0`, `5,82s`)** | Workspace inteiro, zero warnings |
| `cargo check -p capiba-wasm --target wasm32-unknown-unknown` | **`PASS` (`exit 0`, `0,31s`)** | Fronteira WASM íntegra |
| `cargo test --workspace -- --test-threads=2` | **`48 suítes: 453 passed; 0 failed; 2 ignored`** | Inclui `e2e_brasil` (`10/10`) e cobertura real `sync_lakehouse` + `enrich_bundle_with_vector_lakehouse` |
| Postgres 16 efêmero (`capiba-pg-3a`, `CAPIBA_REQUIRE_PG_TESTS=1`) | **`7 passed; 0 failed`** | `capiba-store` (`3/3`), `capiba-lakehouse` (`1/1`), `capiba-etl` (`1/1`), `capiba-api --test postgres_infra_e2e` (`2/2`); `docker ps -a` vazio após remoção (SQL/store inalterados desde este passe até Round 2) |
| Revisão Adversarial Round 2 — Claude/Carbon (`@cross-verifier #167`) | **`[PASS]` (`0 P0 / 0 P1 / 0 P2`)** | Auditoria `read_file`-only após refinamento final de `harness.rs` |
| Revisão Adversarial Round 2 — DeepSeek (`deepseek_critic.py`) | **`[PASS]` (`0 P0 / 0 P1`)** | `scratch/wave3a_round2_deepseek.md` (4 `P2` + 5 `P3` registrados para Wave 3B) |

---

# Parte III — Foundations of Judgment: Bloco B (Caps. 33–37)

**Escopo auditado:** `/home/silvano-neto/Documents/stochology/book-src/` — `33-measuring-and-erring.md`, `34-sample-population-archive.md`, `35-inference-and-evidence.md`, `36-decision-loss-threshold.md`, `37-model-fit-and-error.md` — frente a `/home/silvano-neto/Documents/capiba` pós-Wave 3A (`2d52b02` / `b697893`).

**Rastreio Tri-Família (`DEC-006`):**
- Leitura primária do livro (`Gemini 4 Hydrogen High`): `@stoch-reader` (`#170`)
- Auditoria primária do Capiba (`Gemini 4 Neon High`): `@capiba-architect` (`#171`)
- Verificação cruzada adversarial (`Gemini 4 Carbon High`): `@cross-verifier` (`#173`, `#175`, `#177`)
- 3º juiz adversarial externo (`DeepSeek`): `scratch/parte3_blocoB_deepseek.md`, `scratch/wave3b_deepseek.md`, `scratch/wave3b_round2_deepseek.md`, `scratch/wave3b_round3_deepseek.md`

---

## 3. Síntese nas 5 Lentes Estocológicas (Caps. 33–37)

### Lente 1 — O que aprendemos / o que ressoa no Capiba
- **Metrologia, escalas e Codd (`Cap. 33`):** `CoddValue` (4 estados), `ScaleKind::Ordinal` e `FdeState` (`Neither`/`Both`) + `LPA2v` estão preservados no núcleo (`capiba-stoch`, `official_index.rs`, `algedonia.rs`).
- **Amostra × População × Arquivo (`Cap. 34`) & Decisão Sob Perda (`Cap. 36`):** O kernel TCB implementa `kish_design_effect`, `compose_deff_additive`, `meng_bias`, `chao2_two_list_lower_bound` (incluindo ramo contínuo `f_2 = 0`), custódia bitemporal Iceberg, divulgação compacta `Level1Cue` (`<= 10 bits/s` sem cues só-cor) e `probe_fraction = (U-C)/(U-L)` com guarda `den <= 0` verificada (`step.rs:64`).
- **Oráculos formais do livro (`check_symbolic_math.py`):** Executado em runtime (`13/13 PASS`), confirmando Meng (`M05`), composição aditiva DEFF (`M06`), Leontief (`M07`), Perdomo (`M09`) e Chouldechova (`M10`).

### Lente 2 — O que não cabe no Capiba (`PODA`, `DEC-060`)
- Manter `meng_abs_bias_ppm: None` honesto em `official_index.rs:521-531` até existir dupla lista/CV real, sem fabricar heurística nem podar o TCB `capiba-stoch`.
- Podar estimador Kaplan–Meier em Fala.BR (substituir por contagem/taxa de censura), DRO Wasserstein, `EVPI`/`EVSI` contínuo, Imbens–Manski $c_\alpha$, zoológico tabular ML, PAV/CORP contínuo sem massa de dados, e bitemporal completo de `public_contracts` (substituído por exclusão *as-of* de `pc.updated_at > f.created_at`).

### Lente 3 — O que avançamos no Capiba (**Wave 3B — commit local `7fc2f83`**)
A partir de `DEC-059` e `DEC-060`, corrigimos `11` arquivos limpos (zero contaminação PEP):
1. **`P1-3B1` (`iceberg.rs`, `reputation_repo.rs`, `routes/reputation.rs`, `temporal_vault_and_legal_packs.rs`):**
   - `compute_gold_snapshots_sync` (`iceberg.rs`) e `compute_level1_cue_from_profile` (`reputation_repo.rs`) passaram a eleger `binding_axis` pelo `argmin` real dos eixos presentes (impedindo `vital_alert` ou fronteiras `500k..750k` de sombrearem colapsos maiores como `s_gov_ppm = 0` ou `reputation.verdict == "collapse"`).
   - Removido fallback sintético `(450k, 800k)` + clonagem `3->7` em `iceberg.rs`, e restaurada a conformidade `DEC-040(a)`: indicadores censitários/SNIS/SIM retrospectivos emitem `RegimeTag::InwardAction` (`algedonic = false`), reservando `AlgedonicHalt` exclusivamente para violação vital ao vivo (`algedonia_repo`, `harness`, `federation`) e ruína absorvida em trajetória (`trajectory_absorbed` no Iceberg). Rótulo PT-BR de `InwardAction` (`routes/reputation.rs`) agora diferencia piso vital vs. governança/opacidade.
2. **`P1-3B2` (`graph.rs`):** Aplicado anti-Gatecrasher (`Cap. 35 §5`) em `extract_multi_issuer_sanctions_as_of` / `has_active_sanction_as_of`: rejeição de `match_scope == "cnpj_root_8"` e `is_principal == false`, inativação de `PARCELAD`/`NEGOCIAC`/`BAIXAD`/`QUITAD`/`SUSPENSA`, propagação segura dos filtros do objeto pai `pgfn_divida_ativa` sobre `pgfn_sanctions` sem metadado próprio, guarda anti-*lookahead* em inscrições sem `data_inscricao` (`checked_at`/`ref_period`), e correção de slice UTF-8 seguro em `today_ymd.get(..4)`.
3. **`P1-3B3` (`diagnostics.rs`, `lakehouse_sync.rs`):** Excluídos da calibração Murphy Brier S3\* contratos alterados após a vistoria (`pc.updated_at > f.created_at`, reportado em `lookahead_excluded_n`), alinhado `is_spot_check` ao corte `< thr && !ex_ante_alert`, e adicionados `positive_n`, `spot_check_n`, `targeted_n` e `verification_bias_warning`.
4. **`P1-3B4` (`capital.rs`):** Irregularidade S3\* confirmada em campo (`field_audit_irregularities > 0`) sempre dispara `DivergenceAlert` sem exigir `paid_ratio_ppm >= 60%`.
5. **`DEC-060` (`algedonia.rs`):** `alert_score_x100_threshold` ajustado para `301_500`, dando paridade de promoção a `"alert_ready"` em `severity = 3` com quórum cidadão independente `>= 3` mesmo em territórios sem OSC cadastrada.
6. **`P2-3B1` (`vector.rs`):** Deduplicação de tokens da query, IDF global da coleção (`all_records`), e guarda impedindo termos genéricos (`contrato`, `prefeitura`, etc.) em subconjuntos `< 3` de furar `min_cosine_threshold` (mantendo exceção para siglas cívicas de 3 letras como `sus`, `pix`, `upa`, `ubs`, `cgu`, `tcu`).
7. **`P2-3B2` (`web/js/capital.js`):** Cartão Murphy Brier S3\* formatado em `%` com frequência natural `positive_n/sample_n`, aviso de viés de seleção e contagem de exclusões por *lookahead*.

### Lente 4 — O que questionamos no `stochology` (`DEC-061`, enfileirado para fechamento da Parte III)
- `check_style_and_citations.py` (`0 Blocking`, `3 Advisory`): reescrever aberturas com clichê de transição em `34-sample-population-archive.md:212` (`Moreover,`), `35-inference-and-evidence.md:165` (`Moreover,`) e `35-inference-and-evidence.md:207` (`Furthermore,`).
- `.agents/scripts/check_symbolic_math.py`: atualizar rótulos `Ch. 30`/`Ch. 31` -> `Ch. 34` em `M05` (Meng) e `M06` (DEFF).
- Zero adições necessárias em `appendix-c-sources.md` (`100%` coberto) ou `appendix-d-claim-ledger.md` (`D:133-136`).

### Lente 5 — O que esquecemos ou ocultamos de verificar (Backlog pós-Bloco B)
- **Wave 3C / P2 (endurecimento de testes sinalizado pelo DeepSeek Round 3):** testar `mixed_prof` com `vital_alert && gov_collapse` quando `min_oi_pair` é `None`, formatos variados de `ref_period` PGFN (ex.: `"Q3/2026"`), filial legítima vs. `is_principal == false`, caso positivo de `specific_match` (`"sus upa"`) em subconjunto `< 3`, OSC isolada em `sev=3` em `algedonia.rs`, e parse RFC-3339 (`chrono::DateTime`) na comparação de `updated_at` em `lakehouse_sync.rs`.
- **2º Swarm ETL:** bugs e oportunidades em conectores consolidados em [handoff-etl-parte3.md](handoff-etl-parte3.md).

---

## 4. Recibo de Verificação da Wave 3B (`capiba` commit local `7fc2f83`)

Todas as verificações abaixo rodaram **pós-edição final** em worktree limpo (`/tmp/capiba-wave3b-verify` sobre `b697893`, já removido) com `CARGO_BUILD_JOBS=3 nice -n 10` e zero contaminação PEP:

| Verificação | Resultado | Escopo / Observação |
| :--- | :--- | :--- |
| `cargo clippy --workspace --all-targets -- -D warnings` | **`PASS` (`exit 0`, `7,40s`)** | Workspace inteiro, zero warnings |
| `cargo check -p capiba-wasm --target wasm32-unknown-unknown` | **`PASS` (`exit 0`, `0,36s`)** | Fronteira WASM íntegra |
| `cargo test --workspace -- --test-threads=2` | **`48 suítes: 458 passed; 0 failed; 2 ignored`** | Cobrindo `iceberg`, `reputation_repo`, `graph`, `diagnostics`, `vector`, `capital`, `algedonia`, `lakehouse_sync`, `e2e_brasil` (`10/10`) e `temporal_vault_and_legal_packs` |
| Postgres 16 efêmero (`capiba-pg-3b`, `CAPIBA_REQUIRE_PG_TESTS=1`) | **`7 passed; 0 failed`** | `capiba-store` (`3/3`), `capiba-lakehouse` (`1/1`), `capiba-etl` (`1/1`), `capiba-api --test postgres_infra_e2e` (`2/2`); `docker ps -a` vazio após remoção |
| Revisão Adversarial Round 2 — Claude/Carbon (`@cross-verifier #177`) | **`[PASS]` (`0 P0 / 0 P1 / 0 P2`)** | Auditoria `read_file`-only após correções `P1-A`/`P1-B` e `P2-1`/`P2-2` |
| Revisão Adversarial Round 3 — DeepSeek (`deepseek_critic.py`) | **`[PASS]` (`0 P0 / 0 P1`)** | `scratch/wave3b_round3_deepseek.md` (ressalvas `P2` de cobertura enfileiradas para Wave 3C) |

---

## 5. Bloco C — Tempo, Causa, Fatores, Consequências & Síntese (`38`–`41`, `part-iii-conclusion.md`) + `DEC-004`

**Fontes cruzadas (`DEC-006`):** `@stoch-reader` (`#180`) × `@capiba-architect` (`#181`) × `@cross-verifier` Claude (`#183`, `#187`, `#189`) × DeepSeek (`parte3_blocoC_deepseek.md`, `wave3c_round2_deepseek.md`, `wave3c_round3_deepseek.md`).
**Decisões `/grill-me` aplicadas:** `DEC-063`, `DEC-064`, `DEC-004` (Opção B), `DEC-065`, `DEC-066`.

### Lente 1 — O que ressoa no Capiba
- Separação constitucional **`step` × `accept` × `diagnose`** em `capiba-stoch` + `capiba-wasm`.
- Preempção de latência **`TTS < TTR`** em `step.rs` (`T5`) e recorte pré-absorção em `capiba-stoch/src/core/diagnose.rs` (`Cap. 38`, `Cap. 41`).
- TCB `vital.rs` (`volatility_drag`, `non_ergodic_gap`, `reserve_at`) e alerta `soft_budget_dependency_alert` (Kornai 1986) em `official_index.rs`.

### Lente 2 — O que não cabe (`PODA`)
- Difusão contínua de Itô / Merton–Kelly ($f^\ast=(\mu-r)/\sigma^2$), algoritmo combinatório completo de **ICP**, cotas experimentais de **Tian–Pearl**, agregador contínuo **CES** ($\rho_{\mathrm{CES}}$) em produção e regressão à média de servidores.
- Acoplamento sintético de `vital.rs` ou ativação artificial de `differential_sign` (`capiba-stoch/src/math/governance.rs:123`, `PODA-1` mantida enquanto `W_bonded`/cauções PNCP não existirem no esquema ETL), motor ARIMA/EWMA em `compute_temporal_deltas` (`PODA-3`) e econometria DiD/IV em `comparison_repo.rs` (`PODA-2`).
- Poda formal no Lean: sem teorema vácuo `rfl` em `StepState` (opacidade já garantida por `compile_fail` em `capiba-stoch`).

### Lente 3 — O que avançamos no `capiba` (Wave 3C — commit local `cbc0876`, 12 arquivos)
1. **`C1` (`lakehouse_sync.rs`):** `SilverRow::OfficialIndicator` retrospectivo anual agora grava `absorbed: false` (`DEC-040(a)`), preservando `s_vital` e `Axis::Vital` no Iceberg Gold sem aprisionamento perpétuo de municípios recuperados.
2. **`C2a` (`official_index.rs`, `postgres_adapter/territory.rs`, `lakehouse_sync.rs`):** paridade SQLite + Postgres + Lakehouse via `effective_loa_row_execution` e `summarize_loa_execution_rows` (aritmética `i128` contra overflow `> R$ 92 bi`, preferência por exercício encerrado não-provisório sobre bimestres `B1..B5`, fallback `liquidated_cents` em RREO `loa_authorized` sem DCA, exclusão de linhas `A-mark` `paid <= 0 && liq <= 0`, e marcação `"mixed_basis"` quando há mistura intra-função).
3. **`C2b` (`iceberg.rs`, `lakehouse_sync.rs`):** `SilverRow::BudgetLoa` marca linhas provisórias/sem medição com `codd_tag = 1` (ignoradas pelo rollup Gold), e `Bitemporal::ex_ante` + `kairos` exigem pagamento efetivo (`paid > 0`) e usam `.range(..=latest_year).next_back()`, impedindo que contratos PNCP sem coleta de pagamento colapsem `s_gov_ppm = 0`.
4. **`C3` (`reputation_repo.rs`, `postgres_adapter/territory.rs`):** proteção contra censura à direita (`partition_matured_delta_ids`), `TEMPORAL_DELTA_MIN_QUORUM = 3` (removendo divisão `2 vs 2` com quórum `1`), e carência de transição de posse `INHERITED_SLA_GRACE_DAYS = 15` (`effective_inherited_sla_and_grace`, `DEC-063`).
5. **`DEC-064` — Honestidade OLC (`capiba-core/src/reputation.rs`, `official_index.rs`, `routes/reputation.rs`):** exposição explícita de `olc_calibrated = false` e dos três déficits nativos não agregados (`vital_shortfall_ppm`, `epistemic_shortfall_ppm`, `governance_shortfall_ppm`) em `OfficialOutcomeIndexOut`, mantendo compatibilidade de contrato HTTP.
6. **`DEC-063` (`P2`s aprovados):** campos de vintages fiscais em `FiscalSolvencyOut` (`capag_rcl_reference_year`, `transfers_reference_year`, `mixed_fiscal_vintages`), controles de escala/porte/safra em `comparison_repo.rs` + Postgres (`population_total`, `population_size_tier`, `loa_paid_per_capita_brl` com guarda `loa_execution_ppm.is_some()`, `indicator_vintages`), trimestre PGFN `"Q3/2026"`/`"T3/2026"`/`"2026-Q3"` em `graph.rs`, corte de chave excedente no prompt de `harness.rs:1008` (preservando `LlmFilterIn`, `DEC-055`), e suíte de endurecimento `P2` (`algedonia.rs`, `vector.rs`, `reputation.rs`).

### Lente 4 — O que ajustamos e provamos no `stochology` (`DEC-057`, `DEC-061`, `DEC-004` Opção B, `DEC-065` — commit local `a3f691ec`)
Lote consolidado da Parte III commitado localmente em `stochology` (`a3f691ec`, `11` arquivos, `+75/-13`, zero `git push`):
- **Calibração e fontes históricas (`Bloco A` / `DEC-057`):** Rosenblatt (1957) em `28:195` e `appendix-c-sources.md`; precisão textual *palíntonos* em Plutarco (*De Iside et Osiride* `369b` / *De tranquillitate animi* `473f`) + Porfírio (*De antro nympharum* `29`) em `27:138` e `appendix-c`; remoção do travessão longo em `28:230`; 5 entradas em `appendix-d-claim-ledger.md` (`Sosa 2015`, `Howard et al. 2021; Ramdas et al. 2023`, `Wang & Ramdas 2022`, `Peterson 1976`, `Kennedy & O'Hagan 2001`).
- **Símbolos e estilo (`Bloco B/C` / `DEC-061`, `DEC-065`):** `.agents/scripts/check_symbolic_math.py` (`M05`, `M06` -> `Ch. 34`) e reescrita das 5 aberturas `ADVISORY` (`34:212`, `35:165`, `35:207`, `38:169`, `41:319`).
- **Fechamento de `DEC-004` (Opção B — zero edição em `AGENTS.md:107`):**
  - Mantida intacta a regra canônica do Gate 9 (`"not one reading among three"` em `AGENTS.md:107`, `24` ocorrências, `0` banidas).
  - Acrescentada cláusula de calibração em `book-src/41-the-triad-and-the-minimum.md:224` articulando a camada dinâmica ex-ante ($\gamma_{\mathrm{select}}$ neutralizado em $p_{\mathrm{audit}}q_{\mathrm{claw}} \ge c$) e a dobra retrospectiva ($\min(S_{\mathrm{epi}}, S_{\mathrm{vital}}, S_{\mathrm{gov}})$ com âncora em $\tau_{\mathrm{gov}}$).
  - Adicionados teoremas substantivos em `formal/lean/StochologyInvariants.lean` + verificados em `CheckAxioms.lean` (`pre_absorption_vital_ignores_absorbed`, `absorbed_never_binds_vital`, `differential_sign_trichotomy` com precondição `inBounds`), passando `lake build && lake env lean CheckAxioms.lean` (`0` warnings, `0` `sorry`, apenas axiomas padrão) além de `check_symbolic_math.py` (`13/13`), `check_crossrefs.py` (`129` arquivos), `check_notation.py` (`129` arquivos, `0` blocking) e `check_style_and_citations.py` (`0 Blocking, 0 Advisory` nos 8 arquivos alterados).

### Lente 5 — O que fica para depois / Backlog não bloqueante (`P2` + 2º Swarm ETL)
- **Backlog `P2` registrado (não bloqueante após DeepSeek Round 2/3):** documentar que `Bitemporal::ex_ante` retorna a última safra `<= latest_year` disponível; distinguir `paid = 0` explícito vs. não coletado no PNCP (`kairos`); tornar rastreável a restrição `absorbed = false` em `lakehouse_sync.rs` caso surja telemetria irreversível futura; remover leitura não utilizada `_snap_critical`; usar `min/max` explícito no cálculo de `mixed_fiscal_vintages` e `mixed_vintages` quando houver `None`; aceitar formato `"YYYY-Qn-DD"` em `graph.rs`; alinhar contagem de chaves na prosa de `harness.rs:1008`; e checar `chrono::DateTime` RFC-3339 na comparação `updated_at` em `lakehouse_sync.rs`.
- **2º Swarm ETL (`DEC-066`):** 5 bugs de conectores (`siconfi.rs`, `cgu_emendas.rs`, `qsa.rs`, `ibge_munic_sinisa_s2id.rs`, `tse.rs`) e 4 oportunidades (IPCA, Emendas Pix Transferegov, SICONFI `extrato_entregas` + RREO-01, `data_entrada_sociedade` QSA × posse) documentados em [handoff-etl-parte3.md](handoff-etl-parte3.md).

---

## 6. Recibo de Verificação da Wave 3C (`capiba` commit local `cbc0876`)

Todas as verificações abaixo rodaram **pós-edição final** em worktree limpo (`/tmp/capiba-wave3c-verify` sobre `5bea228`, já removido), `PATCH_BYTES=105822`, `CARGO_BUILD_JOBS=3 nice -n 10` e `0` contaminação com a frente externa:

| Verificação | Resultado | Escopo / Observação |
| :--- | :--- | :--- |
| `cargo clippy --workspace --all-targets -- -D warnings` | **`PASS` (`exit 0`, `6,40s`)** | Workspace inteiro, zero warnings |
| `cargo clippy -p capiba-store --features postgres --all-targets -- -D warnings` | **`PASS` (`exit 0`, `1,74s`)** | Adaptador PostgreSQL estrito sem warnings |
| `cargo check -p capiba-wasm --target wasm32-unknown-unknown` | **`PASS` (`exit 0`, `0,30s`)** | Fronteira WASM íntegra |
| `cargo test --workspace -- --test-threads=2` | **`48 suítes: 467 passed; 0 failed; 2 ignored`** | `capiba-store` (`47`), `capiba-stoch`, `capiba-core`, `capiba-lakehouse`, `capiba-etl`, `capiba-api` |
| Postgres 16 efêmero (`capiba-pg-3c`, `CAPIBA_REQUIRE_PG_TESTS=1`, `CAPIBA_TEST_POSTGRES_URL` + `CAPIBA_TEST_IDENTITY_POSTGRES_URL`) | **`7 passed; 0 failed`** | `capiba-store` (`3/3`), `capiba-lakehouse` (`1/1`), `capiba-etl` (`1/1`), `capiba-api --test postgres_infra_e2e` (`2/2`) |
| Revisão Adversarial Round 2/3 — Claude (`@cross-verifier #187`, `#189`) | **`[PASS]` (`0 P0 / 0 P1 / 0 P2`)** | Auditoria `read_file`-only na Patch Wave 3C e no delta final pós-Round 2 |
| Revisão Adversarial Round 3 — DeepSeek (`deepseek_critic.py`, `deepseek-flash`) | **`[PASS]` (`0 P0 / 0 P1`)** | `scratch/wave3c_round3_deepseek.md` confirmando resolução dos 2 P1s da Round 2 + 5 notas `P2` de backlog |
