# Parte II — Bloco A: Matemática (`part-ii-introduction.md` e Caps. `09`–`15`)

**Status:** `fechado` (`DEC-043` executado na **Onda 2A**, commit local `9f51af2`; `DEC-044`, `DEC-045`, `DEC-046` registrados).  
**Base auditada no `capiba`:** `HEAD` pós-Onda 1D (`aa51237`) + novos conectores do 2º swarm ETL; **Onda 2A** aterrada em `9f51af2`.  
**Triangulação Tri-Família (`DEC-006`):**
- Leitura primária do `stochology`: `@stoch-reader` (`#133`, Gemini 4 Hydrogen)
- Arquitetura primária do `capiba`: `@capiba-architect` (`#132`, Gemini 4 Neon)
- Juízes adversariais independentes: `@cross-verifier` (`#135`, `#137`, `#139`, Gemini 4 Carbon High) e `deepseek-flash` (`parte2_blocoA_deepseek.md`, `wave2a_deepseek.md`, `wave2a_round2_deepseek.md`)

---

## 1. Síntese das 5 Lentes (Caps. `09`–`15`)

### Lente 1 — O que aprendemos / o que ressoa no Capiba
- **Cap. 09 (`09-sets-relations-functions.md` — Conjuntos, Relações, Funções):** Funções parciais explícitas via semântica Codd 4-estados ([capiba-stoch/src/math/mod.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-stoch/src/math/mod.rs#L129-L153), [iceberg.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-lakehouse/src/iceberg.rs#L36-L73)); modelagem N:N em grafo determinístico CSR ([graph.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-lakehouse/src/graph.rs#L50-L59)) e vínculo territorial ponto-em-polígono ([facility_geo.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/facility_geo.rs#L105-L169)).
- **Cap. 10 (`10-numbers-order-bounds.md` — Números, Ordem e Limites):** Aritmética inteira `i64`/`i128` em `ppm` (`SCALE = 1_000_000`, zero float nos kernels normativos), ordem parcial via `RehabLattice`, bandas ordinais lexicográficas em algedonia e propagação intervalar em `reputation.rs`.
- **Caps. 11–13 (Continuidade, Convexidade, Acumulação):** Debounce determinístico de 2 leituras em `SolarWatchdogEngine`, trajetórias multianuais com barreira absorvente, Brier próprio em `diagnostics.rs` e acumulação anti-fracionamento (Lei 14.133) por exercício fiscal.
- **Caps. 14–15 (Álgebra Linear, Medida e Filtrações):** Busca híbrida vetorial + BM25 preservando `rank_ordinal` como `ScaleKind::Ordinal` fora do Leontief, e causalidade *ex-ante* (`s.created_at <= f.created_at`) na calibração S3\*.

### Lente 2 — O que não cabe no Capiba (Podas confirmadas em `DEC-044`)
- **Sem PAV isotônico em `compute_murphy_brier`:** os alertas `S3*` têm ground truth binário/discreto (`{0, SCALE}`); PAV sobre partição exata seria código morto.
- **Sem curvas convexas/não-lineares ad-hoc em `reputation.rs`:** manter normalizações lineares ancoradas em metas normativas legais (PNE/IDEB); a não-compensabilidade e concavidade estrutural já decorrem de `min_present`.
- **Sem beacons externos (`drand`/NIST) nem martingales de Ville contínuos em `spot_checks`:** dependência externa quebraria operação offline soberana; se necessário, hash pós-fechamento de lote resolve em 3 linhas offline.
- **Sem inflar `DeterministicHashEmbedder` (64 → 512 dims) como pseudossolução:** hash não é embedding semântico; tratá-lo como fallback de baixa confiança (`ScaleKind::Ordinal`) e usar `HttpEmbeddingAdapter` real quando configurado.
- **Preservar funções de referência testadas em `capiba-stoch/src/math/`** (`ScaleKind::permits_arithmetic_mean`, `lyapunov_horizon_scaled`, `thm3_max_delay`, `anderson_morley_utilization`) como espelho documental executável upstream.

### Lente 3 — O que avançamos no Capiba (`Onda 2A` — `9f51af2` + backlog `Onda 2` `DEC-044`)
- **Executado e verificado imediatamente na Onda 2A (`9f51af2`):**
  1. **`graph.rs` — Equivalência `pdoc_hash`, escopo QSA×TSE e fim da dupla contagem 2×:** `partner_to_contractors` indexado por `nu.id`/`nv.id` (`pdoc_hash`, nunca por string `label`); filtro territorial de homonímia exigindo `>= 2` tokens + interseção de `territory_id`, `UF` (com `resolve_uf_for_territory` via `parent_id`/`metadata_json` para RPAs/subdistritos) ou mandato federal sem UF; separação de `ContractInTerritory`/`AmendmentToTerritory` (`weight_cents = 0`), deduplicação por nó em BFS, e campos separados `linked_contract_flow_cents`, `linked_amendment_flow_cents` (`total_linked_cents` = fluxo) vs. `linked_sanction_stock_cents` (estoque).
  2. **`lakehouse_sync.rs` — Codd `dca_committed`, filtração *as-of* e homogeneidade longitudinal:** `SELECT` explícito de `budget_basis` com allowlist `if basis == "loa_authorized"` (eliminando falso `(0, true)` em `dca_committed`); remoção de `latest_pop_by_tid` em `compute_year_axes` (`pop_n` estritamente *as-of* `y <= yr`); `loa_exec_ppm` *as-of* `y <= yr`; carga causal *as-of* de `territory_data_provenance` (incluindo `is_truncated`) e `public_facilities` (com roll-up por `parent_id`) em `compute_year_axes`, somada a fallback estritamente **por eixo individual** em `yr == latest_yr && has_snapshot` para não fabricar `Quarantine` falso nem apagar `entity_omissions_verified`.
  3. **`main.rs` — Custódia PQC fail-closed em `--apply-corpus-bundle`:** remoção do `&[]` hardcoded; exige `--trusted-signer-pk-json` / `CAPIBA_TRUSTED_BUNDLE_SIGNERS_FILE` / `CAPIBA_TRUSTED_BUNDLE_SIGNERS_JSON`; `--allow-unsigned-dev-bundle` bloqueado em builds release (`!cfg!(debug_assertions)`) e em `CAPIBA_ENV=prod/production`, validado com teste E2E de rejeição criptográfica via `apply_corpus_bundle_db`.
- **Enfileirado para a Onda 2 (`DEC-044`):**
  - Substituir leitor de `LocalHybridVectorStore` por `ParquetVectorStore` único (eliminando dual-write JSONL), corrigir `valid_year: Some(2026)` hardcoded em `inds:{tid}`, deduplicar `query_tokens` no BM25, não deixar `bm25 > 0` contornar `min_cosine_threshold`, e tie-breaker determinístico (`chunk_id`).
  - Implementar tricotomia do Cap. 10 §5 em `official_index.rs:905-932` (`hi_ppm < tau` vs. zona *straddling* `lo_ppm < tau <= hi_ppm`), usar `recorded_at = max(ti.updated_at)` e *as-of* `y <= yr` em `uf_saneamento_by_year` no `lakehouse_sync.rs`, revisar `TemporalDeltas` ($\Delta t$) em `reputation_repo.rs:554-615`, e tratar `capag_nota_score` como estritamente ordinal.

### Lente 4 — O que questionamos no `stochology` (`DEC-045`, para lote da Parte II)
- **Gates CI do livro (`structure.py`, `check_symbolic_math.py`, `check_notation.py`, `check_crossrefs.py`, `check_style_and_citations.py`):** 0 erros matemáticos bloqueantes nos Caps. `09`–`15`. O questionamento inicial de `@stoch-reader` sobre `1.5` / `0.6` (`11:201-205`) foi refutado por `@cross-verifier` (`#135`: valores originais exatos de Peters 2019).
- **3 ajustes cirúrgicos confirmados para o lote da Parte II (`DEC-045`):**
  1. [10-numbers-order-bounds.md](file:///home/silvano-neto/Documents/stochology/book-src/10-numbers-order-bounds.md#L205): qualificar que `FP8` (`E5M2`/`E4M3`) segue a especificação OCP (Micikevicius et al. 2022 / OCP 2023) e que `E4M3` não possui $\pm\infty$ (satura/emite `NaN` acima de `±448`).
  2. [appendix-d-claim-ledger.md](file:///home/silvano-neto/Documents/stochology/book-src/appendix-d-claim-ledger.md#L184): co-citar `LaLonde (1986)` ao lado de `Dehejia & Wahba (1999)` e adicionar linhas enxutas para `Stevens (1946)`, `Artzner et al. (1999)`, `Gneiting (2011)`, `Peters (2019)` e `Hardt et al. (2016)`.
  3. [13-integrals-and-accumulation.md](file:///home/silvano-neto/Documents/stochology/book-src/13-integrals-and-accumulation.md#L210): remover transição mecânica `"Furthermore,"`.

### Lente 5 — O que esquecemos/ocultamos & Handoff ETL (`DEC-046`)
- Dois achados em conectores recentes + 4 frentes de dados empacotados em [handoff-etl-parte2.md](file:///home/silvano-neto/Documents/capiba/docs/auditoria-estocologica/handoff-etl-parte2.md).

---

## 2. Recibo de Execução e Verificação — Onda 2A (`capiba` `main`: `9f51af2`, zero push)
- **Revisão Adversarial Tri-Família (`DEC-006`) sobre `/tmp/capiba-wave2a-verify` + `wave2a_only.patch`:**
  - **Rodada 1 (`[FAIL]`):** `@cross-verifier #137` apontou `[P1-1]` falso `Quarantine` / perda de `entity_omissions_verified` em `compute_year_axes` + fallback tudo-ou-nada (`[P2-1]` allowlist `loa_authorized`, `[P2-2]` UF submunicipal em `graph.rs`); `deepseek-flash` apontou `[P1]` falta de trava release/prod em `--allow-unsigned-dev-bundle` + prova E2E de rejeição PQC e asserts fracos no teste de trajetória.
  - **Rodada 2 final:** **`[PASS]`** de ambos (`deepseek-flash` `0 P0, 0 P1` e `@cross-verifier #139` `0 P0, 0 P1, 0 P2`).
- **Checks finais em `/tmp/capiba-wave2a-verify` (worktree removido após commit; `CARGO_BUILD_JOBS=3`, `-- --test-threads=2`):**
  - `cargo clippy --workspace --all-targets -- -D warnings` → `exit 0`.
  - `cargo test --workspace -- --test-threads=2` → **48 suítes, `437 passed; 0 failed; 2 ignored`** (`live_sovereign_proxy_parses_real_cities_without_false_positives` e `enrich_real_jatauba_local_db`).
  - `cargo check -p capiba-wasm --target wasm32-unknown-unknown` → `exit 0`.
  - PostgreSQL 16 (`postgres:16-alpine` efêmero `capiba-pg-2a`, `CAPIBA_REQUIRE_PG_TESTS=1`): `capiba-lakehouse --features postgres graph::tests::postgres_csr_graph_rebuild_from_sql_works` (`1 passed; 0 failed`) + `capiba-etl --features postgres lakehouse_sync::tests::postgres_sync_lakehouse_from_db_works` (`1 passed; 0 failed`), `docker ps -a` vazio.

---

# Parte II — Bloco B: Filosofia & Epistemologia (Caps. `16`–`20`)

**Status:** `fechado` (`DEC-047` executado na **Onda 2B**, commit local `bc348e9`; `DEC-048`, `DEC-049`, `DEC-050` registrados).  
**Base auditada no `capiba`:** `HEAD` pós-Bloco A (`aff8aae`) + conectores do 2º swarm ETL; **Onda 2B** aterrada em `bc348e9`.  
**Triangulação Tri-Família (`DEC-006`):**
- Leitura primária do `stochology`: `@stoch-reader` (`#142`, Gemini 4 Hydrogen High)
- Arquitetura primária do `capiba`: `@capiba-architect` (`#143`, Gemini 4 Neon High)
- Juízes adversariais independentes: `@cross-verifier` (`#145`, `#151`, `#153`, Gemini 4 Carbon High) e `deepseek-flash` (`parte2_blocoB_deepseek.md`, `wave2b_deepseek.md`)

---

## 3. Síntese das 5 Lentes (Caps. `16`–`20`)

### Lente 1 — O que aprendemos / o que ressoa no Capiba
- **Cap. 16 (`16-what-knowledge-is.md` — Conhecimento, Falibilismo e Aptidão):** Conhecimento cívico exige lastro verificável (sem aprovar afirmações vazias de fontes), falibilismo com revisão sem destruir rastro histórico, e distinção entre risco tolerável off-shift e parada imediata antes de atos irreversíveis.
- **Cap. 17 (`17-justification-and-induction.md` — Justificação, Indução e Severidade):** Ausência de alerta automático não corrobora regularidade em campo (severidade de Mayo); protocolos de recebimento (`protocol_only`) jamais equivalem a resposta material nem suspendem cobrança de SLA.
- **Cap. 18 (`18-philosophy-of-science.md` — Filosofia da Ciência, Modelos e Pluralismo):** Lógica paraconsistente (`LPA2v` / `FdeState`) preserva conflitos entre fontes sem explosão nem constantes mágicas, mantendo o veredito honesto `"neither"` quando falta teste em campo ([civic_stoch.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-core/src/civic_stoch.rs#L208-L239)).
- **Cap. 19 (`19-ethics-and-the-imposition-of-risk.md` — Ética e Imposição de Risco):** Risco não-recíproco impõe dupla obrigação: proteger o denunciante contra retaliação/reidentificação e não impor estigma perpétuo a PMEs cuja sanção já expirou.
- **Cap. 20 (`20-legitimacy-and-institutions.md` — Legitimidade, Accountability e Instituições):** Legitimidade decorre de garantias procedurais — quórum imune a personificação, contestação sem perda de status (`delta_status_zero`), Saída pacífica (`ForkLocalLineage`) e teto de atenção humana (`10 bits/s`).

### Lente 2 — O que não cabe no Capiba (Podas confirmadas em `DEC-048`)
- Não materializar como colunas ou scores numéricos: `G(p,c)`/`I(p,c)` de Gettier (Cap. 16), `$B_{\mathrm{solvency}} \cdot \gamma_{\mathrm{consent}} \cdot \gamma_{\mathrm{voice}}$` ou razão de culpa `$b_{\mathrm{fl}}^{\mathrm{ctrl}}/v_{\mathrm{ctrl}}$` (Cap. 19), penalidade `$R_{\mathrm{Lakatos}}$` sobre consulta cívica livre no Lakehouse (Cap. 18), nem índice 0–100 para `Observability * Authority * Consequence * AntiClosure` ou decomposição de Frick (Cap. 20).
- Não embutir NER/LLM dentro do kernel `#![no_std]` [privacy.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-core/src/privacy.rs).
- Não criar `model_spec_version` decorativo no Gold sem consumidor efetivo, nem reescrever `official_index.rs` como motor `LPA2v` universal neste momento (cruzamento `SICONFI × TCE` e `PNCP × ComprasGov × QD` vai como oportunidade ETL).

### Lente 3 — O que avançamos no Capiba (`Onda 2B` — `bc348e9` + backlog `Onda 2` `DEC-048`)
- **Executado e verificado imediatamente na Onda 2B (`bc348e9`):**
  1. **`P1-B1` — Resposta oficial / SLA & `evidence_hash` ([routes/signals.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-api/src/routes/signals.rs#L1000-L1155), [algedonia_repo.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-store/src/algedonia_repo.rs#L1150-L1195), [postgres_adapter/signals.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-store/src/postgres_adapter/signals.rs#L2175-L2215)):** `respond_signal_handler` força qualquer sessão cidadã não autenticada por chave Ed25519 da autoridade/operador estritamente para `"protocol_only"` (`effective_evidence_hash = None`, bloqueando `substantive_response` e `evidence_hash` com `403` sem paralisar `signal_authority_targets.status` nem avançar `trust_tier`); `validate_substantive_evidence_hash` exige SHA-256 hex de 64 caracteres distinto de `sha256(clean_summary)` em SQLite e PostgreSQL.
  2. **`P1-B2` — Impersonação de `voter_org_id` & replay em votos OSC ([routes/territories.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-api/src/routes/territories.rs#L597-L760), [territory_repo.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-store/src/territory_repo.rs#L96-L185), [postgres_adapter/territory.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-store/src/postgres_adapter/territory.rs#L123-L135)):** exposto `public_key_pem` em `CommunityOrgOut` (SQLite + Postgres); `authorize_osc_governance_vote` exige assinatura Ed25519 registrada da própria OSC votante + capability anti-replay (`consume_capability`, `osc-gov|...`) ou assinatura de operador, bloqueando sessão cidadã avulsa com `403 Forbidden` mesmo com `operator_public_keys_hex` vazio.
  3. **`P1-B3/B4` — Harness LLM grounding & `Filter1Claim` honesto ([harness.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-api/src/harness.rs#L485-L535)):** contratos sem divergência e sem auditoria S3\* passam a emitir `FdeState::Neither` (`neither_gaps += 1`) em vez de `True`, mantendo `True` apenas para `verified_regular_s3star` / auditoria regular, e removendo `Some(250_000)` mágico do ramo divergente; `verify_llm_output` bloqueia `claims: []`, `source_refs: []` e texto livre fora de JSON (`verified = false`, `unverified_citations_blocked += 1`), e `final_answer` em quarentena omite prosa não verificada.
  4. **`P1-B6` — Filtro de vigência de sanções & causalidade Brier ([graph.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-lakehouse/src/graph.rs#L480-L595), [lakehouse_sync.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/lakehouse_sync.rs#L2185-L2225)):** `parse_sanction_date_ymd` (com guarda estrita `!b[..10].is_ascii()` antes de fatiar UTF-8), `is_sanction_expired_or_inactive` (status inativos/suspensos/cumpridos, `end_date < as_of_ymd` e `start_date > as_of_ymd`) e `has_active_sanction_as_of` filtram alertas vetoriais, grafo CSR e usam a data histórica da auditoria `f.created_at` na calibração `cal_rows` (`:2470-2532`).
- **Enfileirado para a Onda 2 (`DEC-048`, somando revisões de `#153` + `wave2b_deepseek.md`):**
  - Sanitizar `reporter_pseudonym_hash` e granularidade de timestamp/`facility_id` em payloads federados/corpus (`federation_sync_repo.rs:650,671`, `corpus_bundle.rs:1791`) + política de retenção e padrões extra em `privacy.rs`;
  - Janela anual (`valid_year == latest_year`) em `fav_max`/`unfav_max` de `iceberg.rs:801-816` + evento append-only de retratação do autor/OSC e fila de SLA/saída para `response_under_review`;
  - Reabertura S3\* por novo aditivo/pagamento (`capital_repo.rs:458`), remover fallback de nome nu sem UF em `city_wiki.rs:2019-2026`, filtro opt-in `include_anomalies=true` (`territory_repo.rs:338`), piso de `EvidenceProvenanceClass` no RRF (`harness.rs:880`), verificação de assinatura em `ForkManifest` receptor + `ContestationRecord` na replicação federada, e trava anti-SLAPP caso haja anexo `.gov.br` empresarial;
  - Refinamentos Wave 2B (`Onda 2`): payload binding em `authorize_osc_governance_vote` (`P2-B2a`), bloqueio de `claims: []` + `answer: ""` (`P2-D4`/`P2-B3a`), validação estrita de calendário em `parse_sanction_date_ymd` (`P2-D3`), `has_any_active_sanction` sem CNPJ dummy (`P2-D1`), parsing PEM real / erro explícito de OSC sem chave registrada, e guarda no repositório para `verified_by_authority`.

### Lente 4 — O que questionamos no `stochology` (`DEC-049`, para lote da Parte II)
- `appendix-c-sources.md`, `crates/` e `formal/` estão 100% íntegros nos Caps. `16`–`20`.
- **Ajustes enfileirados para o lote da Parte II (`DEC-049`):**
  1. [20-legitimacy-and-institutions.md](file:///home/silvano-neto/Documents/stochology/book-src/20-legitimacy-and-institutions.md#L181): remover `"Moreover,"` no início de frase.
  2. [appendix-d-claim-ledger.md](file:///home/silvano-neto/Documents/stochology/book-src/appendix-d-claim-ledger.md#L172): co-citar `Presidential Commission on the Space Shuttle Challenger Accident (1986)` em `D:172` (`18:211`) e `Michaels (2008)` em `D:283` (`17:195`), além de adicionar até 8 linhas enxutas das âncoras operacionais estocológicas (podando o cânone filosófico geral já coberto em `Appendix C`): `da Costa (1974) / Jaśkowski (1969 [1948])`, `Mikenberg, da Costa, & Chuaqui (1986) / da Costa & French (2003)`, `Hansson (2013)`, `Scanlon (1998)`, `Frick (2015)`, `Pettit (1997)`, `Elster (1979)`, `Near & Miceli (1996)` e `Jonas (1984 [1979])`.

### Lente 5 — Handoff ETL Bloco B (`DEC-050`)
- Dois bugs `P1` de conector (`compras_pgfn_tcu.rs:524-560` e `cgu_sancoes.rs:539-569`) + 3 frentes de dados (paraconsistência SICONFI×TCE/PNCP×QD, LAI/Fala.BR + Conselhos MUNIC, e baixas/CND/vigência CEIS-CNEP) anexados em [handoff-etl-parte2.md](file:///home/silvano-neto/Documents/capiba/docs/auditoria-estocologica/handoff-etl-parte2.md).

---

## 4. Recibo de Execução e Verificação — Onda 2B (`capiba` `main`: `bc348e9`, zero push)
- **Revisão Adversarial Tri-Família (`DEC-006`) sobre `/tmp/capiba-wave2b-verify` + `wave2b_only.patch`:**
  - **Rodada 1 (`#151` `[FAIL]`):** `@cross-verifier` detectou 1 `[P1]` panic UTF-8 em `parse_sanction_date_ymd` (sem checar `b[..10].is_ascii()`) + `P2-3` causalidade histórica `f.created_at` em `cal_rows` (`lakehouse_sync.rs:2468-2525`) + `start_date > today_ymd`. Corrigidos e re-verificados.
  - **Rodada 2 final:** **`[PASS]`** de ambos (`@cross-verifier #153`: `0 P0, 0 P1, 2 P2`; `deepseek-flash` em `wave2b_deepseek.md`: `0 P0, 0 P1, 10 P2` de backlog).
- **Checks finais em `/tmp/capiba-wave2b-verify` (16 arquivos alterados sem contaminação PEP; worktree removido após commit; `CARGO_BUILD_JOBS=3`, `-- --test-threads=2`):**
  - `cargo clippy --workspace --all-targets -- -D warnings` → `exit 0`.
  - `cargo check -p capiba-wasm --target wasm32-unknown-unknown` → `exit 0`.
  - `cargo test --workspace -- --test-threads=2` → **48 suítes, `441 passed; 0 failed; 2 ignored`** (`live_sovereign_proxy_parses_real_cities_without_false_positives` e `enrich_real_jatauba_local_db`).
  - PostgreSQL 16 (`postgres:16-alpine` efêmero `capiba-pg-2b`, `CAPIBA_REQUIRE_PG_TESTS=1`): `capiba-store --features postgres postgres_` (`3 passed; 0 failed`, incluindo suíte de conformidade OLTP + `IdentityStore`) + `capiba-lakehouse --features postgres graph::tests::postgres_csr_graph_rebuild_from_sql_works` (`1 passed; 0 failed`) + `capiba-etl --features postgres lakehouse_sync::tests::postgres_sync_lakehouse_from_db_works` (`1 passed; 0 failed`); `docker ps -a` vazio.

---

# Parte II — Bloco C: Física, Química & Biologia (`21`–`26` + `part-ii-conclusion.md`)

**Status:** `fechado` (`DEC-051` executado na **Onda 2C**, commit local `5223ea0`; lote `stochology` da Parte II aterrado em `a98bdc98`; `DEC-052`, `DEC-053`, `DEC-054` registrados).  
**Base auditada no `capiba`:** `HEAD` pós-Bloco B (`c251b75`) + conectores do 2º swarm ETL; **Onda 2C** aterrada em `5223ea0`.  
**Triangulação Tri-Família (`DEC-006`):**
- Leitura primária do `stochology`: `@stoch-reader` (`#149`, Gemini 4 Hydrogen High)
- Arquitetura primária do `capiba`: `@capiba-architect` (`#150`, Gemini 4 Neon High)
- Juízes adversariais independentes: `@cross-verifier` (`#153`, `#155`, `#157`, Gemini 4 Carbon High) e `deepseek-flash` (`parte2_blocoC_deepseek.md`, `wave2c_deepseek.md`, `wave2c_round2_deepseek.md`)

---

## 5. Síntese das 5 Lentes (Caps. `21`–`26` + `part-ii-conclusion.md`)

### Lente 1 — O que aprendemos / o que ressoa no Capiba
- **Caps. 21 & 23 (Mecânica, Caos e Física Estatística):** horizontes finitos de previsibilidade e rejeição da falácia do promotor (*Boettiger & Hastings 2012*) — em séries anuais curtas, o Capiba deve evitar ajuste de expoentes críticos e priorizar invariantes estruturais e sinais determinísticos.
- **Caps. 22 & 24 (Termodinâmica, Taxas & Buffers):** separação entre fluxo e estoque físico real (leitos UTI SUS separados de privados no CNES), limite rígido de memória/scan sob carga HTTP (`RateLimiter`) e entrega DTN urgente sem inanição na fila.
- **Caps. 25 & 26 + Conclusão (Evolução, Homeostase & Alostase):** defesa contra adaptação adversária de agentes ("empresa-fênix" QSA×CGU), recuperação homeostática reversível pós-brownout (sem *latch-up* permanente no cue de federação) e gestão alostática de carga de operadores/curadores humanos.

### Lente 2 — O que não cabe no Capiba (Podas confirmadas em `DEC-052`)
- **Podas unânimes:** vetar $\lambda_{\max}$ / taxas de Kramers / autocorrelação $\rho_1$ em séries anuais esparsas; vetar curvas paramétricas de Michaelis–Menten / Van Slyke ($pK_a, K_m, V_{\max}$); vetar replicador contínuo de Price; e vetar histerese automática em [algedonia.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-core/src/algedonia.rs#L173-L213) (contagens discretas já possuem rito auditável `respond -> confirm_resolution`).
- **Conflito entropia × QSA×CGU resolvido:** manter a poda de "score genérico de entropia municipal" (`22:243`), preservando na Onda 2 métricas discretas de concentração/dispersão de contratos entre CNPJs do mesmo sócio no escopo anti-Goodhart `QSA×CGU`.
- **Exposição de `ReserveDynamics` (`vital.rs`):** manter [vital.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-stoch/src/math/vital.rs#L10-L142) exclusivamente como espelho upstream documentado sem expor projeções de `ReserveDynamics` até o 2º swarm ETL preencher séries longitudinais homogêneas ($\ge 4$ anos completos).

### Lente 3 — O que avançamos no Capiba (`Onda 2C` — `5223ea0` + backlog `Onda 2` `DEC-051`/`DEC-052`)
- **Executado e verificado imediatamente na Onda 2C (`5223ea0`):**
  1. **`P1-C1` — Inversão `TTS × TTR` na emergência vital grau 4 ([algedonia.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-core/src/algedonia.rs#L68-L99), [algedonia_repo.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-store/src/algedonia_repo.rs#L111-L141), [state_machine_atomicity.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-api/tests/state_machine_atomicity.rs#L278-L520)):** `vital_domain_severity4_tts_secs` parametriza a janela `TTS` por `policy_domain_code` (`6h` agudos saúde/desastre/defesa civil/violência/energia, `12h` água/saneamento/infância, `24h` assistência social/segurança alimentar); `assess_signal_vital_halt` passa `(domain_tts, ttr)` com fail-safe `secs < 0 => i64::MAX` e `None => 172_800` (sem permitir supressão por `sla_due_at` estendido, mantendo `409` para SLA rápido `< domain_tts` e não-vitais), zero contaminação PEP.
  2. **`P1-C2` — `RateLimiter` Mutex Recovery, Bounded Eviction & Bucket Isolation ([security.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-api/src/security.rs#L54-L280), `:929-935`, `:1095-1195`):** `unwrap_or_else(|p| p.into_inner())` elimina o fail-open em mutex envenenado; evicção em lote (`max_tracked_keys / 8`) ordenada por `(entry.timestamps.len(), entry.last_seen)` mantém estritamente `map.len() <= MAX_TRACKED_KEYS` (`2048`) mesmo em `< 60s` preservando infratores reincidentes; e `classify_rate_limit_category` isola `"federation"` (`/api/federation/*`), `"static"` (`ServeDir`/PMTiles/PWA), `"read"` e `"write"`.
  3. **`P1-C3` — Cursor Persistente + Deduplicação + Re-Enqueue DTN S2 ([crdt/mod.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-stoch/src/crdt/mod.rs#L939-L944), [sync.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-api/src/sync.rs#L340-L415), `:484-500`, `:602-645`, `:706-855`):** `load_peers_and_outbox` filtra `WHERE urgent = 1 AND seq > ?1 ORDER BY seq ASC LIMIT 128` usando cursor persistente `URGENT_OUTBOX_CURSOR_KEY` (zero inanição após `seq = 128`, enquanto não-urgentes e pares recuperados sincronizam via pull incremental `GET /api/federation/events`); deduplica via `!dtn_queue.any(...)`; avança cursor em `delivered_to_any_peer`; e re-enfileira `popped_bundles` preservando `expiry_epoch` original quando todos os peers falham.
  4. **`P1-C4` — Deslatch de `GET /api/federation/cue` ([metrics.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-federation/src/metrics.rs#L22-L120), [emergency.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-federation/src/emergency.rs#L28-L38), [routes/federation.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-api/src/routes/federation.rs#L670-L735), `:1788-1915`):** separa `local_halt_active: AtomicBool` (`Ordering::Release` / `Acquire`) do contador monotônico histórico `local_halt_triggers_total`, exporta `stoch_local_halt_active` em OpenMetrics e desfaz o travamento eterno do `cue` após recuperação de histerese Schmitt (`lvd_recover`) no `SolarWatchdogEngine`.
- **Enfileirado para a Onda 2:** `MissedTickBehavior::Skip` nos 5 intervals de `scheduler.rs`, gate de `solar_kappa_scale_millionths <= 350_000` + rotação de plantão no `AllostaticCareLedger`, GC de snapshots Iceberg + poda de `consumed_capabilities` + tail-read de `merkle_anchors.jsonl`, determinismo (`BTreeMap` em `sync.rs:319`, `compute_fork_manifest_hash`, `epoch_key`, serialização Parquet), anti-Goodhart QSA×CGU ("empresa-fênix"), fallback além de DuckDuckGo em `web_search_handler`, aviso/escalonamento ativo de SLA vencido no scheduler e backlog granular (`domain` wildcard/logging, rota não-`/api/` no `RateLimiter`, ordering `Acquire`/`Release` na leitura de snapshot completo).

### Lente 4 — O que questionamos e aplicamos no `stochology` (Lote Consolidado da Parte II: `a98bdc98`)
- Executado o lote consolidado da **Parte II** (`DEC-045` Bloco A + `DEC-049` Bloco B + `DEC-053` Bloco C) no repositório local `stochology` (`a98bdc98`, **zero `git push`**):
  1. [10-numbers-order-bounds.md](file:///home/silvano-neto/Documents/stochology/book-src/10-numbers-order-bounds.md#L205): qualificado `FP8` (`E5M2`/`E4M3`), registrando que `E4M3` omite $\pm\infty$ (saturando ou emitindo `NaN` além de $\pm 448$).
  2. [13-integrals-and-accumulation.md](file:///home/silvano-neto/Documents/stochology/book-src/13-integrals-and-accumulation.md#L210) e [20-legitimacy-and-institutions.md](file:///home/silvano-neto/Documents/stochology/book-src/20-legitimacy-and-institutions.md#L181): removidos os conectivos mecânicos `"Furthermore,"` e `"Moreover,"`.
  3. [appendix-d-claim-ledger.md](file:///home/silvano-neto/Documents/stochology/book-src/appendix-d-claim-ledger.md#L172): co-citados `Presidential Commission on the Space Shuttle Challenger Accident (1986)` (`:172`), `LaLonde (1986)` (`:184`) e `Michaels (2008)` (`:283`), além de **17 novas entradas conceituais** (`Stevens 1946`, `Artzner et al. 1999`, `Gneiting 2011`, `Peters 2019`, `Hardt et al. 2016`, `da Costa 1974` + Jaśkowski, `Mikenberg/da Costa/Chuaqui 1986; da Costa & French 2003`, `Hansson 2013`, `Scanlon 1998`, `Frick 2015`, `Pettit 1997`, `Elster 1979`, `Near & Miceli 1996`, `Jonas 1984`, `Boettiger & Hastings 2012; Scheffer et al. 2009`, `Sterling & Eyer 1988; McEwen 1998`, `Fall 2003; LeBlanc et al. 2013`), aproveitando `Hutchings & Myers (1994)` já presente em `:194`.
- **Verificação CI `stochology` (todos `exit 0`):** `structure.py OK`, `check_symbolic_math.py` (`PASS 13/13`), `check_notation.py OK`, `check_crossrefs.py OK`, `check_style_and_citations.py` (`PASS | Files scanned: 141 | Blocking: 0 | DOIs/arXiv: 174/94`), e todos os hooks de pre-commit em `a98bdc98`.

### Lente 5 — Handoff ETL Bloco C (`DEC-054`)
- Bug `P1` em `cnes.rs:1035, 1170, 1220` (`leitos_uti_sus` vs. `leitos_uti_total`) e 4 oportunidades de dados (CNES carga horária/equipamentos/UTI, SINISA 2023 operacional, SICONFI RGF Anexo 5 + RREO Anexo 07, S2iD COBRADE/`DH_MORTOS`) anexados em [handoff-etl-parte2.md](file:///home/silvano-neto/Documents/capiba/docs/auditoria-estocologica/handoff-etl-parte2.md).

---

## 6. Recibo de Execução e Verificação — Onda 2C (`capiba` `main`: `5223ea0`, zero push)
- **Revisão Adversarial Tri-Família (`DEC-006`) sobre `/tmp/capiba-wave2c-verify` + `wave2c_only.patch`:**
  - **Rodada 1:** `@cross-verifier #155` retornou **`[PASS]`** (`0 P0, 0 P1, 2 P2`); `deepseek-flash` (`wave2c_deepseek.md`) retornou **`[FAIL]`** solicitando `i64::MAX` explícito em SLA vencido + teste para SLA padrão/nulo em `P1-C1`, teste pós-poison em chave nova e limite `max_tracked_keys = 1` em `P1-C2`, documentação da via pull de não-urgentes em `P1-C3`, e `Release`/`Acquire` em `local_halt_active` (`P1-C4`).
  - **Rodada 2 final:** **`[PASS]`** de ambos (`deepseek-flash` em `wave2c_round2_deepseek.md`: `0 P0, 0 P1, 5 P2`; `@cross-verifier #157`: `0 P0, 0 P1`).
- **Checks finais em `/tmp/capiba-wave2c-verify` (9 arquivos alterados sem contaminação PEP, `PEP_COUNT=0`; worktree removido após commit; `CARGO_BUILD_JOBS=3`, `-- --test-threads=2`):**
  - `cargo clippy --workspace --all-targets -- -D warnings` → `exit 0` (`6.99s`).
  - `cargo check -p capiba-wasm --target wasm32-unknown-unknown` → `exit 0` (`0.33s`).
  - `cargo test --workspace -- --test-threads=2` → **48 suítes, `452 passed; 0 failed; 2 ignored`** (`live_sovereign_proxy_parses_real_cities_without_false_positives` e `enrich_real_jatauba_local_db`).
  - PostgreSQL 16 (`postgres:16-alpine` efêmero `capiba-pg-2c`, `CAPIBA_REQUIRE_PG_TESTS=1`): `capiba-store --features postgres postgres_` (`3 passed; 0 failed`) + `capiba-lakehouse --features postgres graph::tests::postgres_csr_graph_rebuild_from_sql_works` (`1 passed; 0 failed`) + `capiba-etl --features postgres lakehouse_sync::tests::postgres_sync_lakehouse_from_db_works` (`1 passed; 0 failed`) + `capiba-api --features postgres --test postgres_infra_e2e` (`2 passed; 0 failed`) = **`7 passed; 0 failed`**; `docker ps -a` vazio.
