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
