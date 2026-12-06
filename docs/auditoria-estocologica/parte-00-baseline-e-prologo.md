# Fase 0 — Baseline Estrutural do Capiba, Drift Técnico e Prólogo do Stochology

**Escopo:** Baseline arquitetural e de código de `/home/silvano-neto/Documents/capiba` (`8` crates, `sql/`, `web/`, `docs/`) × drift técnico contra `/home/silvano-neto/Documents/stochology` × leitura integral do Prólogo (`book-src/index.md` e `book-src/00-preface.md`, com checagem cruzada em `README.md`, `AGENTS.md`, `appendix-b`, `appendix-d`, `appendix-e` e `formal/lean/StochologyInvariants.lean`).  
**Status:** `grill_me_aberto`  
**Swarm:** `#5` (`stoch-reader`), `#6` (`capiba-architect`), `#7` (`cross-verifier`).

---

## 0. Inventário Factual do Baseline (`capiba`)

Verificado com `cargo check --workspace --all-targets` (`0.15s`), `cargo clippy --workspace --all-targets` (`0` warnings), `cargo check -p capiba-core -p capiba-wasm -p capiba-stoch --target wasm32-unknown-unknown` (OK) e `cargo test --workspace` (`39` runners OK, `2` testes `#[ignore]` dependentes de rede/GPKG).

| Camada / Crate | Arquivos / LOC | Dependências Workspace | Estado Real em Produção |
| :--- | :--- | :--- | :--- |
| `crates/capiba-stoch` | 13 `src/` (~7.3k LOC) + 6 `tests/` (~1.8k LOC) | 0 deps externas (`#![no_std]`) | **Parcialmente vivo:** `core`, `crdt`, `disclosure::Level1Cue`, partes de `math` em uso; **71 de 278** itens `pub` só existem em testes (núcleo ergódico/econômico de `vital.rs`, DEFF `kish`/`moulton`/`negative_icc`, `differential_sign`). |
| `crates/capiba-core` | 10 `src/` (~4.1k LOC) | `capiba-stoch` (`#![no_std]`) | **Vivo:** `cpf`, `geo`, `privacy`, `algedonia`, `reputation`, `capital`, `sha256`, `ledger`, `civic_stoch`. |
| `crates/capiba-wasm` | 2 `src/` (~1.3k LOC) + 3 `tests/` (~1k LOC) | `capiba-stoch`, `capiba-core` | **Vivo:** carregado em `web/app.js:715`. Não herda `[lints] workspace = true`; `abi.rs` usa `#![allow(unsafe_code)]` isolado. |
| `crates/capiba-store` | 22 `src/` (~23.3k LOC) | `capiba-core`, `capiba-stoch` (+ `postgres` opcional) | **Vivo (SQLite):** `postgres_adapter.rs` (2.794 LOC) e `IdentityVaultStore` têm quase zero uso nas rotas OLTP (`>90%` acoplado a `rusqlite::Connection`). |
| `crates/capiba-federation` | 14 `src/` (~5.7k LOC) + 2 `tests/` (~1.6k LOC) | `capiba-core`, `capiba-stoch` | **Misto / Passivo:** `CustodyLedger` (`redb`), `LockFreeMetrics`, `ForkManifest`, `HyParViewOverlay` vivos; **87 de 192** itens `pub` sem callers em produção; DKG/FROST distribuído, `solar.rs`, `emergency.rs`, `AllostaticCareLedger` são apenas handlers HTTP passivos sem cliente/daemon ativo. |
| `crates/capiba-lakehouse` | 9 `src/` (~5.7k LOC) | `capiba-core`, `capiba-stoch`, `capiba-store` | **Quase todo desconectado:** só `CsrCivicGraph` (`graph.rs`) é vivo via `/api/lakehouse/graph/{kind}/{id}`. Bronze, Iceberg/Parquet, PMTiles e Vector upsert têm **zero** gravação em produção (`/api/tiles/br.pmtiles` retorna `404`; busca vetorial consulta índice vazio). Features opcionais (`iceberg-arrow`, `lance-native`, `s3-object-store`, `mvt-pmtiles`) desligadas no `capiba-api`. |
| `crates/capiba-etl` | 35 `src/` (~25.3k LOC) | `capiba-core`, `capiba-store` | **Vivo:** CLI `--brasil`, 19 conectores, `ensure_national_foundation` em `state.rs:790`. |
| `crates/capiba-api` | 28 `src/` (~18.3k LOC) + 16 `tests/` (~9.4k LOC) | Todos os 6 crates não-WASM | **Vivo:** rotas Axum, hardening, scheduler, `sync.rs` (S2 SQLite + DTN), `city_wiki.rs` (3.062 LOC), `hero_image.rs` (1.219 LOC), `llm.rs` (643 LOC), `harness.rs` (1.320 LOC). |
| `sql/` + `web/` | `sql/`: 4 arq (~2k LOC, 37 tabelas + 5 triggers; 8 tabelas identity); `web/`: 37 arq (~25.4k LOC) | — | **Vivo:** `web/sw.js` em `capiba-shell-v62`, `web/css/` modularizado (sem `styles.css`), `24` módulos ES em `web/js/`. |

---

## 1. O que Aprendemos / O que Ressoado no Capiba

1. **Separação *télos* (dever interno ex-ante) vs. *skopós* (alvo externo sob ventos cruzados) (`00-preface.md:23,33,47`):**
   - Já encarnada nos **2 Índices Transparentes** (`README.md:17`, `docs/arquitetura.md:199-222`): Responsividade Cívica não penaliza falta de quórum (`insufficient_data` `< 3` sinais) e exibe o Selo de Carga Estrutural; o Índice de Resultado Oficial (`official_index.rs`) penaliza apenas `entity_omission_verified`, jamais `connector_pending` ou `source_unavailable`.
2. **Crítica à armadilha do espelho / Goodhart / legibilidade reificada (`00-preface.md:31,35-39`):**
   - Ressoa no mecanismo anti-maquiagem (`response_under_review` → exige `resolved_confirmed` em campo ou `contest`), no `shadow_masking_risk`, na fila de silêncio **Sistema 3\*** (`HIGH_VALUE_SILENCE_CENTS = 50_000_000`) e na vedação constitucional B2G (`docs/constituicao-e-modelo-de-negocio.md:13-22`).
3. **Precarização cognitiva, *fouled air* e algedonia (`00-preface.md:43-65`):**
   - Ressoa no canal algedônico com trava anti-flood (`60` min / `5` sinais não verificados), `audit_ledger` append-only (`sql/schema.sql:423-433`), desvio automático de `institutional_misconduct` na Matriz 3D para controle externo e blindagem societária (4 Cláusulas Pétreas, teto `<= 5%` por financiador, quarentena de 36 meses, escudo `AGPL-3.0-only`).
4. **Tríade Nuclear não-compensável & Qhipnayra/Sankofa (`00-preface.md:69-79`, `index.md:284,340`):**
   - Piso de Leontief em inteiros (`SCALE = 1_000_000`), política Zero Dado Sintético, `CoddValue`, Decisão 2-A (`responses_total == 0` trava em `Boundary`), custódia `L24` via hash-chain `SHA-256` + Merkle `ed25519+ml-dsa-65` + bitemporalidade, e proteção habitacional sem CEP (`unhoused_vulnerability` / `unhoused_nomadic_choice`).

---

## 2. O que NÃO Cabe no Capiba

1. **Ética interpessoal da intimidade e da recepção (`00-preface.md:31,33,39`):** Modelar "sinceridade" ou intenção subjetiva de cidadãos/agentes geraria vigilância comportamental, violando a Cláusula Pétrea II.
2. **Macro-teoria político-revolucionária e querela Estado vs. vanguarda/anarquismo (`00-preface.md:27,45,57-65`):** O Capiba é infraestrutura não-estatal que opera protocolarmente dentro do ordenamento administrativo/jurídico brasileiro (MOG 42/1999, Lei 13.800/2019, ECA/LGPD, Fala.BR, MP, TCE/TCU, TSE).
3. **Enciclopédia das 35 Ordens de Conhecimento (`index.md:153,448-453`):** Não mimetizar a taxonomia das 35 ordens nem ciências naturais no domínio cívico; manter apenas o subconjunto formal pertinente.
4. **Motor lógico paraconsistente genérico (`00-preface.md:37`):** Basta a marcação `CoddValue`/`FdeState` para distinguir silêncio de contradição de evidência.
5. **Repertório histórico-literário comparado no produto:** Permanecer ancorado na linguagem popular brasileira dos 10 macrocampos LOA na interface pública.

---

## 3. O que Podemos Avançar (e Podar) no Capiba

### A. Violações graves de segurança, privacidade e honestidade epistêmica descobertas já na Fase 0
1. **Bypass de segredos atrás de proxy reverso (`crates/capiba-api/src/security.rs:252`):** `validate_startup_secrets` libera `DEFAULT_DEV_SALT`, `DEFAULT_DEV_IDENTITY_PEPPER` e `DEFAULT_DEV_SIGNING_SEED` sempre que o bind for loopback (`127.0.0.1` / `::1`). Em deploy padrão atrás de Nginx/Caddy/Ingress (`CAPIBA_TRUST_PROXY=true`), o nó sobe em produção usando segredos públicos de desenvolvimento.
2. **Oráculo de inversão de `RawDeviceCoords` (`crates/capiba-store/src/geo_repo.rs:74-100`):** Apesar do tipo opaco impedir `Debug`/`Serialize`, `compute_bounding_box` chama `coords.distance_meters_to(...)` (`capiba-core/src/geo.rs:66-73`) em busca iterativa por grade para reconstruir lat/lon em `f64` na memória. Substituir por predicado fechado (`within_radius_m`) ou remover `distance_meters_to`.
3. **Fabricaçao silenciosa de estados/parâmetros (violação direta de Zero Dado Sintético):**
   - `crates/capiba-api/src/harness.rs:800-825`: se `SealedState::seal(...)` falha, engole o erro e injeta `Instrument::Sealed([600_000; 7])`, `Bounds { 500k, 800k, 400k }` e `gov_channel_ok = true`; linhas `764-768` fixam `deff = 1_500_000` e fazem `.clamp`/`.unwrap_or` silencioso.
   - `crates/capiba-store/src/official_index.rs:307-330`: para territórios vulneráveis com 0 sinais, fabrica `observed_level_ppm.unwrap_or(500_000)` e injeta parâmetros inventados (`rho = 600_000`, `sigma = 250_000`, `deff = 1_500_000`) dentro de `meng_bias` / `evaluate_archive_blind_spot`.
   - `crates/capiba-api/src/routes/federation.rs:717-744` (`federation_cue_handler`) ignora `capiba_stoch::core::step()` decidindo `RegimeTag` via `if/else` manual; `1438-1465` (`solar_reading_handler`) fabrica `Bounds::new(100, 300, 1000, 0)`, `Capacity::new(200, 0, MAX_ABS)` e `6/7` dos sítios em `SCALE`.
4. **Anti-Goodhart no PWA (`web/js/reputation.js:28,41,60`):** Exibe `/api/reputation/rankings` com `Piso {rep.leontief_floor_pct}%`, transformando o diagnóstico retrospectivo/protetivo em ranking percentual público.
5. **Brecha de imutabilidade no SQL (`sql/schema.sql:361-366`):** `signal_authority_targets` possui trigger `BEFORE DELETE`, mas **não** `BEFORE UPDATE` (permitindo alterar `assignment_origin` ou `status` via SQL direto); faltam também triggers de imutabilidade em `ledger_checkpoints`, `field_audits_s3star`, `equivocation_certificates` e `territory_data_provenance`.

### B. Poda Implácável (Teatro Arquitetural & Código Morto)
1. **Lakehouse & Postgres Adapter:** `capiba-lakehouse` tem ~5.7k LOC e `docs/arquitetura-lakehouse-estocologico.md` promete Iceberg v2 + Parquet + DataFusion + Lance, mas **zero** DataFusion, **zero** `.lance`, features desligadas no `capiba-api/Cargo.toml:21` e **zero** escrita em produção para Bronze/Silver/Gold/PMTiles/Vector. `postgres_adapter.rs` (2.794 LOC) e `IdentityVaultStore` têm uso quase nulo frente a 100+ chamadas `rusqlite::Connection` nas rotas. **Decisão pendente no `/grill-me`:** concluir o pipeline real ou podar a camada fantasma até haver demanda comprovada?
2. **`capiba-federation` & `capiba-stoch` mortos:** `71/278` itens `pub` de `capiba-stoch` e `87/192` itens `pub` de `capiba-federation` existem apenas em testes, além de restos mortos de módulos não portados (`OcapDenied`, `HsmFfi`, `hsm_fault_injections_total`, `ocap_violations_total`, `r0_rollbacks_total`) em `error.rs:24-28`, `metrics.rs:22-24,45-47,123-126` e `disclosure.rs:225-229`.
3. **Drift documental massivo a sanear:**
   - `README.md:11,68-81` e `docs/arquitetura.md:49` falam em 4 crates (são 8).
   - `NOTICE:12-20` omite `capiba-lakehouse` e `capiba-wasm`, além de não creditar `stoch-abi` / `stoch-vectors` / `stoch-proptest`.
   - `README.md:11` e `docs/arquitetura.md:3,42` dizem `#![forbid(unsafe_code)]` em todo workspace, mas `capiba-wasm` usa `#![allow(unsafe_code)]` em `abi.rs`.
   - `crates/capiba-etl/Cargo.toml:6` ainda descreve *"Recife open-data ETL"*.
   - `README.md:20` e `docs/arquitetura.md:21,67` citam 28 tabelas SQL (são 37 + 8).
   - `README.md:86` e `docs/arquitetura.md:32,243-244` citam `styles.css`, `capiba-shell-v27` e CSP sem `'wasm-unsafe-eval'` (`security.rs:39` tem `'wasm-unsafe-eval'`, `sw.js:1` é `v62`).
   - `docs/arquitetura.md:44` diz *"zero LLM no caminho crítico"* enquanto `routes/city_wiki.rs` (3.062 LOC), `routes/hero_image.rs` (1.219 LOC), `routes/search.rs` (470 LOC), `llm.rs` (643 LOC, 11 provedores) e `harness.rs` (1.320 LOC) operam em produção sem documentação equivalente.
   - `docs/arquitetura.md:211` diverge de `capiba-core/src/reputation.rs:246-248` em `shadow_masking_risk` (exige `eligible >= min_quorum` e `spread_ppm >= threshold && rapid_drop`).

### C. Lacunas Conceituais Abertas pelo Prólogo
1. **Cláusulas Pétreas I–III (Zero B2G, teto `<= 5%`, porta giratória) sem lastro em código:** puramente documentais em `docs/constituicao-e-modelo-de-negocio.md:13-51`.
2. **Desgaste alostático de auditores comunitários ($W_{\mathrm{allostatic},t}$)** e auditoria de cooptação das próprias **OSCs verificadas** (que têm peso `200` vs `50` do cidadão e limpam `flagged_anomaly`).
3. **Acoplamento interterritorial ($\Theta_{\mathrm{basin}}$):** isolamento estrito por município impede enxergar externalidades de bacias hidrográficas, barragens ou regionais de saúde.

---

## 4. O que Questionamos (Incluindo o Próprio `stochology`)

Estes achados são candidatos concretos a **ajuste provado no próprio `/home/silvano-neto/Documents/stochology`**:

1. **Contradição direta sobre `S_gov` entre `AGENTS.md` (concordância 3) e `stoch-core` / `Lean` / `index.md`:**
   - `AGENTS.md:107` proíbe afirmar que a governança entra como terceira leitura (*"not one reading among three"*), e `stoch-math/src/governance.rs:122-150` modela `differential_sign(governance, pivot)`.
   - Contudo, `AGENTS.md:17`, `index.md:340`, `appendix-b:169` e `formal/lean/StochologyInvariants.lean:51,123` (`non_compensatory_leontief` via `min3 e v g`) **colocam `S_gov`/`mGov` literalmente como a terceira leitura do mínimo**, sem conexão formal no Lean/core com `differential_sign`.
2. **Duplicidade não resolvida entre fold *per-step* e `EX-POST ONLY`:**
   - `index.md:284,343`, `part-i-introduction.md:45` e `AGENTS.md:25` proíbem usar Leontief como regra de controle ao vivo (*"strictly diagnostic, not a control law"*). Mas `appendix-b:169-170` roda `min` de Leontief em cada passo (Estágios 4–5 de $\mathcal{A}_{\mathrm{step}}$), induzindo sistemas consumidores como o Capiba a tratá-lo como placar contínuo.
3. **Cobertura real do Lean 4 estreita (`formal/lean/StochologyInvariants.lean`, 213 linhas):**
   - Prova apenas a ordem de estágios de `accept`, `contingency_invariance`, `min3`, contagem `J(7,3)` e 21 vetores; **não formaliza** `step()`, `diagnose()`, nenhum operador de `stoch-math`, `stoch-crdt` nem `stoch-custody`.
4. **Política anti-apparatus (`AGENTS.md:7,9,82,92`) em contradição performática:**
   - Declara *"The repository is a manuscript, not a program"*, mas contém `crates/`, `formal/lean/`, `adapters/`, `consumers/`, e `README.md`/`AGENTS.md` já citam caminhos como `book-src/` e `book-src/figures/`.
5. **Vocabulário filosófico-político sem lastro no `Claim Ledger` (`appendix-d-claim-ledger.md`):**
   - Quase todo o cânone político do Prólogo (Marx, Lenin, Mao, Bakunin, Kropotkin, Proudhon, Malatesta, Arendt, Freire, Adorno, Bateson, Girard, Scott) não aparece em `appendix-d-claim-ledger.md`, gerando risco de *Kitcher idling vocabulary* frente às operações reais de $\mathcal{A}_{\mathrm{step}}$. Além disso, `cognitive precarization` (`00-preface.md:61`, `appendix-e-lexicon.md:226`) não tem entrada na tabela técnica `§E.2`.

---

## 5. O que Esquecemos ou Ocultamos de Verificar (Próximas Superfícies)

1. Auditoria linha-a-linha de `routes/city_wiki.rs` (`3.062` LOC), `routes/hero_image.rs` (`1.219` LOC) e `llm.rs` (`643` LOC) — entender o quanto do Capiba atual depende de LLM/mídia e se há risco epistêmico ou custo operacional oculto.
2. Qualidade real dos `19` conectores em `capiba-etl/src/connectors/` e comportamento prático de `entity_omission_verified` vs `connector_pending` em municípios pequenos.
3. Alinhamento operacional de `docs/operacao-e-deploy.md`, `Dockerfile`, `docker-compose.yml` e Helm chart (`deploy/helm/capiba/`) — especialmente com `postgres_adapter.rs` e `capiba-lakehouse` em estado parcial.
4. Leitura integral dos capítulos posteriores do Stochology citados pelo Prólogo (`20`, `27`, `29`, `40`, `41`, `42–50`, `74`, `83`, `85`, `86–99`) ao longo da nossa jornada.

---

## 6. Fila de Perguntas para o `/grill-me` da Fase 0

1. **Poda vs. Conclusão (Lakehouse + Federação passiva + `postgres_adapter`):** cortamos/desacoplamos módulos sem produção ou priorizamos ligá-los?
2. **Honestidade epistêmica imediata (`harness.rs`, `official_index.rs`, `federation.rs`) + bug de segurança `validate_startup_secrets` + oráculo `distance_meters_to`:** autorizar onda cirúrgica P0 de correção no Capiba?
3. **Anti-Goodhart no PWA (`web/js/reputation.js`):** manter ranking percentual por `leontief_floor_pct` ou substituir por exibição diagnóstica sem placar competitivo?
4. **Ajuste provado no `stochology` (`S_gov` em `AGENTS.md`/Lean/core + duplicidade `EX-POST ONLY` + política anti-apparatus):** queremos abrir frentes concretas de revisão no `stochology` quando fecharmos os pontos correspondentes?
5. **Sanear drift documental (`README.md`, `NOTICE`, `docs/arquitetura.md`, `capiba-etl/Cargo.toml`, `city_wiki`/`llm`):** atualizar imediatamente na onda P0 ou ao fim da Parte I?

---

## 7. Log de Execução da Onda 0 & Síntese Adversarial Tri-Família (Gemini × Claude × DeepSeek)

### A. Entregas Integradas e Verificadas em `capiba` (`main`)
1. **Sub-onda 0A (`8584b9d`, `ad92314`, `505c15c`, `dfd9312`, `9cffa80`):**
   - `DEC-001`: `validate_startup_secrets` passa a rejeitar segredos de desenvolvimento em loopback quando `CAPIBA_TRUST_PROXY=true` ou `CAPIBA_HSTS_ENABLED=true`; `geo_repo`/`geo.rs` substituem o oráculo iterativo `compute_bounding_box` por `coarse_search_envelope_micro` (`0.1°`), `within_radius_m` e `coarse_distance_km` (`distance_meters_to` restrito a `#[cfg(test)]`); eliminados os fallbacks sintéticos de `harness.rs`, `official_index.rs` e `routes/federation.rs`; triggers `BEFORE UPDATE` em `signal_authority_targets` e append-only em `ledger_checkpoints` e `equivocation_certificates` (`10` triggers em `5` tabelas).
   - `DEC-003`: `web/js/reputation.js`, `web/index.html` e `reputation_repo.rs` convertidos para **Diagnóstico Territorial & de Entidades (Não-Comparativo)** com ordenação diagnóstica sem placar `Piso %`.
   - `DEC-002` (Parte 1 & 3) + `DEC-005`: `capiba-etl/src/lakehouse_sync.rs` conectado ao `--sync-lakehouse`, `--brasil` e `scheduler.rs` (Bronze CAS, Silver/Gold Iceberg+Parquet, PMTiles v3 e índice vetorial sanitizado); removido alias enganoso `lance-native`; `federation_client.rs` + `scheduler.rs` ativam orquestração distribuída FROST e poller solar; removidos contadores e erros mortos (`OcapDenied`, `HsmFfi`, `HsmFaultInjectionDetected`, `hsm_fault_injections_total`, `ocap_violations_total`, `r0_rollbacks_total`).
2. **Sub-onda 0B (`8f3b45c`, `ee8b23d`, auditada por Claude Opus 5.5 High contra `postgres:16-alpine` real):**
   - `CivicOltpStore` e `IdentityVaultStore` expandidos com implementações em `sqlite_adapter.rs` e `postgres_adapter/` (`7` módulos); eliminados `run_identity_db` e `run_dual_db` nas rotas; corrigidos `community_org_rehab_states`, `EXISTS` no dossiê, `::BIGINT`, `pg_advisory_xact_lock`, `UNIQUE(seq_start)` e atomicidade pré-commit do FROST (`36/36` testes PG e `323/323` SQL `PREPARE` ok).
3. **Sub-onda 0C (`28f137b`, `8afe967`, `2c5d44e`, `DEC-008`):**
   - `capiba-store/src/sql_db.rs`: `CivicSqlDb` dual SQLite/Postgres com tradutor `?N` -> `$N` e `FromSqlValue` explícito (erro em `NULL` não-`Option`).
   - `CsrCivicGraph`, `sync.rs`, `scheduler.rs`, `lakehouse_sync.rs`, todo `capiba-etl` (`connectors/*`, `national/*`, `maintenance.rs`, `corpus_bundle.rs`, `offline_fixture`, CLI `--postgres-url`) e `routes/auth.rs`/`territories.rs`/`lakehouse.rs` portados para `CivicSqlDb` — **zero** ocorrências de `run_db`/`run_identity_db`/`run_dual_db` em `crates/capiba-api/src/routes/`.
   - Job `postgres-parity` adicionado em `.github/workflows/ci.yml` + E2E `postgres_zero_sqlite_full_etl_lakehouse_and_api_e2e` validado contra `postgres:16-alpine` real (`capiba-store` `39/39`, `capiba-lakehouse` `7/7`, `capiba-etl` `48/48`, `capiba-api --test postgres_infra_e2e` `2/2`, `cargo test --workspace` verde).
4. **Sub-onda 0D (Saneamento Documental):**
   - `NOTICE` atualizado com `capiba-lakehouse`, `capiba-wasm`, `stoch-abi`, `stoch-vectors` e referência a `stoch-proptest` / Lean; `crates/capiba-etl/Cargo.toml` atualizado para descrição nacional; `README.md`, `docs/arquitetura.md` e `docs/arquitetura-lakehouse-estocologico.md` alinhados ao código real (preservando os novos guias visuais locais).

### B. Choque Adversarial Tri-Família sobre `DEC-004` (`stochology`) e Resíduos no `capiba`
- **Gemini + Claude (`#14`, `#19`):** Propuseram um diff apenas de prosa em `AGENTS.md:25,107`, `41-the-triad-and-the-minimum.md:221` e `appendix-b-architecture-verification.md:169` distinguindo o papel de `S_gov` na dinâmica de seleção competitiva vs. no mínimo de Leontief e distinguindo o fold sintático *per-step* de `accept` do diagnóstico *ex-post* $\mathcal{D}_{\mathrm{diag}}$. (`/home/silvano-neto/Documents/stochology` segue limpo sem edição.)
- **DeepSeek (`deepseek-flash`, 3º Juiz):** Contestou frontalmente o consenso Gemini+Claude: apontou que reescrever a prosa sem ligar `differential_sign` a `S_gov` em `accept.rs`/`StochologyInvariants.lean` é malabarismo verbal — enquanto `min3(e, v, g)` continuar no Lean e no código sem teorema ligando `differential_sign -> S_gov`, a contradição com `not one reading among three` permanece estrutural, e o mesmo `min3` continua em dois níveis (`accept` e `diagnose`) sem teorema `¬ (m_* -> action)` no Lean.
- **Resíduos cirúrgicos ainda abertos no `capiba` (para decisão antes ou em paralelo à Parte I):**
  1. **Crítico (SSRF / BYOK em `search.rs`, `security.rs`, `llm.rs`):** `Host: localhost` controlável pelo cliente quando `hsts=false && trust_proxy=false`; `validate_llm_base_url` ignora falha de `lookup_host` e sofre de TOCTOU DNS no `reqwest::Client`; `CAPIBA_ALLOW_LOCAL_LLM=true` permite sondar portas loopback via BYOK sem sessão.
  2. **Integridade (`city_wiki.rs`):** `.unwrap_or_else(|| "PE")` (`:1298`), coordenadas da capital via `uf_capital_fallback_coords` sem flag explícita de proveniência (`:1336,1369`), e `.unwrap_or((0, 0.0))` mascarando erro SQL em PNCP/LOA (`(contracts_count, contracts_brl)` / `(loa_auth_brl, loa_paid_brl)` — nota: *não* é coordenada geográfica como o DeepSeek supôs a partir do resumo, mas continua mascarando erro de DB como zero!).
  3. **Calibração (`harness.rs` / `federation_cue_handler`):** `harness.rs` é código vivo de produção (chamado por `/api/assistant/ask`), logo constantes como `t3_score = 600_000`, `t2_score = 600_000`, `Some(250_000)` e `(tts, ttr) = (1, 1)` em `federation_cue_handler` merecem explicitação como contrato documentado ou remoção de valores a priori.
