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
