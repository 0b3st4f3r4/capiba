# Parte I — Thinking Under Uncertainty (`part-i-introduction.md` & Capítulos `01`–`08`)

**Cadência:** Capítulo-a-capítulo (`part-i-introduction.md` + `01`–`08` + `part-i-conclusion.md`).  
**Adversariedade (`DEC-006`):** `stoch-reader` (`gemini-4-hydrogen-high`) × `capiba-architect` (`gemini-4-neon-high`, após `429` em Claude Opus 5.5) × 3º Juiz (`deepseek-flash`).

---

## Capítulo 01 — Deciding Without Knowing (`part-i-introduction.md` + `01-deciding-without-knowing.md`)

**Status:** `fechado` (`DEC-010`..`DEC-013` executados e verificados; Cap. 01 encerrado)  
**Fontes do Swarm & DeepSeek:** `#56` (`stoch-reader`), `#57` (`capiba-architect`), `task-523` (`deepseek-flash`).

### 1. O que Aprendemos / O que Ressoado no Capiba

1. **Separação *what is the case* vs. *what to do* across World, Archive e Institution (`part-i-introduction.md:25`, `01-deciding-without-knowing.md:135,149`):**
   - **Archive (ausência ≠ zero, Meng 2018):** `official_index.rs:219-225,418-449` e `reputation.rs:211-216,254-258` separam `entity_omission_verified` de `connector_pending`, `measured_zero` e `inapplicable`, aplicando a Decisão 2-A (`ApplicableUnknown` trava em `Boundary` sem penalizar falta de quórum).
   - **Institution (assimetria de risco + anti-Goodhart):** `default_three_question_filter` (`crates/capiba-api/src/harness.rs:928-937`) explicita que o risco recai sobre moradores/usuários e nunca sobre o modelo; `diagnostic_priority_key` (`reputation_repo.rs:1033-1066`) e `web/js/reputation.js:113-169` eliminaram o placar `%` da listagem.
2. **Contenção de *alert fatigue* e *backpressure* (`01-deciding-without-knowing.md:178,204`):**
   - `algedonia.rs:16-31,169-223` impõe teto por cidadão (`citizen_score_cap = 10`), corte anti-enxurrada (`burst_max_unverified_signals = 5` em `60 min`) e `web/js/signals.js:166-183` prioriza sinais vitais na fila offline DTN sob fila de Kingman.

### 2. O que NÃO Cabe no Capiba

1. **Economia de utilidade esperada / seguros individuais do cidadão (`01-deciding-without-knowing.md:160,174,220`):** Não transformar exemplos pedagógicos domésticos em carteira financeira ou conselho individual no PWA.
2. **Triagem clínica individual (`01-deciding-without-knowing.md:184`):** O Capiba atua em infraestrutura/serviços coletivos e redireciona violações individuais de menores para Disque 100/190 (`harness.rs:1148-1211`).
3. **Motor escalar fictício de $p^\ast = C/(\eta L)$ (`capiba-architect` `#57` & `deepseek-flash`):** Embora `stoch-reader` (`#56`) tenha sugerido modelar `(C, L_affected, L_inst, η, p*)` na triagem de sinais/S3*, `capiba-architect` e `deepseek-flash` convergiram que sem medição empírica de `(C, L, η)` isso violaria Lente 2.3 e criaria código-teatro/calibragem inventada.

### 3. O que Podemos Avançar (e Podar) no Capiba — Candidatos à Onda 1

A auditoria cruzada revelou que **parte do "lastro" elogiado à primeira vista esconde teatro computacional e regressões de UX epistêmica**:

1. **UX Epistêmica P0 no PWA (descoberta por `capiba-architect` `#57`, confirmada nos arquivos e agravada pelo DeepSeek):**
   - **`Viés Meng: -0.0%` (`official_index.rs:285,299`, `web/js/territory.js:1491`, `web/js/reputation.js:372`):** Embora `official_index.rs:279` diga no texto que *"sem sinais observados não há estimativa empírica"*, ele grava `meng_abs_bias_ppm: 0` numérico, e o PWA imprime literalmente `Viés Meng: -0.0%` — o erro clássico de confundir *não estimável* com *zero medido* (`01-deciding-without-knowing.md:149,202`). Correção: tornar `meng_abs_bias_ppm: Option<i64>` (`None` quando `signals_count == 0`) e exibir `"não estimável (0 sinais)"`.
   - **Empty state falso no Sistema 3\* (`web/js/capital.js:169`):** Quando `/api/audit/silent-high-value` retorna `[]` (inclusive com **0 contratos PNCP ingeridos**), a UI afirma `"Todos os contratos de alto valor já possuem relatos ou vistorias em campo."` Correção: cruzar contagem de contratos PNCP/proveniência antes de renderizar o estado vazio.
   - **Badge verde falso + ocultação em cascata (`web/js/territory.js:1463-1470`, `web/js/reputation.js:316-318`):** Ambos exibem badge verde `"Sem Alerta Vital ou Opacidade"` mesmo quando `audited_metrics_count == 0`; em `territory.js:1463-1469`, `if/else if` oculta `opacity_alert` e `blind_spot_warning` sempre que `vital_alert` está ativo.
   - **Drilldown percentual residual (`web/js/reputation.js:385,393`, `territory.js:1505`):** Como destacou o DeepSeek, manter `%` em destaque nos cartões do perfil corre o risco de reintroduzir Goodhart com outro nome se não vier subordinado ao estado do arquivo e aos alertas não-compensáveis.
   - **Nota sobre "pós-Onda 0" (`deepseek-flash`):** A própria regressão `Viés Meng: -0.0%` surgiu da Onda 0 trocar `150_000` por `0` numérico em `official_index.rs:285` sem converter o campo em `Option<i64>` (`None` quando `signals_count == 0`).
   - **Limiar S3\* (`algedonia.rs:181` & `reputation_repo.rs:868-919`):** `algedonia.rs:181` mistura `ScaleKind::Ordinal` com multiplicação cardinal, e `reputation_repo.rs:868-919` invalida o certificado `within_10bps_ceiling` ao alimentá-lo com intervalos sintéticos.

2. **Poda de código-teatro em `core::step` / `algedonia.rs` / `harness.rs` (P0/P1):**
   - **`reputation_repo.rs:868-919` (`compute_level1_cue_from_profile`):** Fabrica `capacity_c = 750_000`, `(tts_ms, ttr_eff_ms) = (0,1)|(1000,100)`, `[INTERIOR_THRESHOLD_PPM; 7]` e reconverte strings já decididas (`"boundary"`, `"interior"`) em intervalos falsos `(450_000, 850_000)` / `(760_000, SCALE)` só para passar por `StochState::seal` + `stoch_core::step`! Como o DeepSeek apontou: se o input de `Level1Cue` é sintético, o certificado `within_10bps_ceiling` empacota ficção.
   - **`algedonia.rs:103-121` (`evaluate_vital_halt`):** Fabrica `Bounds::new(SCALE/2, SCALE, 1_000, 0)`, `Capacity::new(SCALE/4, 0, SCALE)` e `[SCALE; 7]` só para chamar `core::step` e decide via `|| tts_seconds < ttr_seconds` em Rust puro; além disso, `algedonia.rs:181` declara `ScaleKind::Ordinal` mas multiplica cardinalmente `(sev_weight * corr_x100 * sla_x100) / 100` (quando `algedonic_priority_key` lexicográfico já existe em `:149`).
   - **`harness.rs` (`158,169,207,243-249,593-602,634-654`) & `routes/federation.rs:732-777`:** `harness.rs:169` chama `evaluate_vital_halt` com relógios fictícios só para testar domínio vital (quando `is_vital_domain` já existe); mantém `t1=950_000`, `ttr=15d`, `tts>=30d` e `widen_before_seal` morto após `meng_abs_bias_ppm=0`; `federation_cue_handler` replica 3 leituras em 7 sítios com `Capacity(650k)` e `Thresholds(350k, 150k)` fixos.
   - **WASM de passo único (`web/js/reputation.js:265-276`, `territory.js:1422-1434`):** Alimentam `wasmDiagnoseTrajectory` com 1 passo único com `theta_basin: null` e `reserve: 0`.

3. **Limiar S3\* (`crates/capiba-core/src/capital.rs:13,112`):**
   - `HIGH_VALUE_SILENCE_CENTS = 50_000_000` (R$ 500k fixo nacional). Proposta de `capiba-architect`: relativizar à LOA municipal (`min(500k, % LOA)`). **Contra-ponto do DeepSeek:** `% LOA` sem calibração empírica também é arbitrário; decidir no `/grill-me` se mantemos corte fixo explícito por simplicidade auditável ou corte por faixa populacional/LOA.

### 4. O que Questionamos (Incluindo o Próprio `stochology`)

1. **Regra $p^\ast = \min(1, C/(\eta L))$ elevada a regra da Arena 1 apesar da invalidação por ruína (`01-deciding-without-knowing.md:160-178,202,214`):**
   - *Síntese tri-família:* `stoch-reader` (`#56`) e `capiba-architect` (`#57`) notaram que o capítulo usa $p^\ast$ derivado de caminhadas repetíveis (guarda-chuva) na enchente irreversível (`:214`). O **DeepSeek** aprofundou: o problema real está em **`:202`**, que eleva $p^\ast$ a regra geral da Arena 1 mesmo já sabendo (`:178`) que falha sob extremos convexos — e pergunta por que o livro recusa probabilidade pontual em `Archive` cego (`Meng 2018`) mas aceita $p^\ast$ escalar pontual no `World` irreversível como ponto de partida.
2. **Ingenuidade sociopolítica em `L_inst` (`01-deciding-without-knowing.md:216`):**
   - *"Raising L_inst to reflect the resident's true harm closes the gap without changing a single weather sensor"* trata `L_inst` como parâmetro ajustável; como apontaram `capiba-architect` e `deepseek-flash`, sob imunidade estatal `L_inst` é **endógeno ao poder e à barganha política** com custo não-monetário `C_citizen` sobre o denunciante.
3. **Descompasso com o `Claim Ledger` (`appendix-d-claim-ledger.md`):**
   - Fontes centrais do Cap. 01 (`Rudner 1953`, `Douglas 2000`, `Thompson & Brier 1955`, `Richardson 2000`, `Harding 1991`, `Breasted 1930`, `Bernoulli 1713`) constam na bibliografia (`appendix-c-sources.md`), mas **não** possuem entrada no `appendix-d-claim-ledger.md`.
4. **Eco de `DEC-004` em `part-i-introduction.md:45`:**
   - Repete *"strictly as an after-the-fact audit of what failed"* sem diferenciar o fold pós-selo (`accept`) do diagnóstico (`diagnose`).

### 5. O que Esquecemos ou Ocultamos de Verificar

1. **Custo real `C_citizen` do próprio Capiba:** Ainda não medimos se CPF único + exigência de quórum de 3 testemunhas com hash no S3\* (`web/js/capital.js:187-216`) inibe denúncias em municípios pequenos/capturados, alimentando o próprio `signals_count == 0`.
2. **Impacto real em `data/capiba_brasil.db`:** Quantos dos 5.571 municípios caem hoje em `Viés Meng: -0.0%` ou no badge verde falso `"Sem Alerta Vital ou Opacidade"`.
3. **Dependentes de `algedonia.rs:181`:** Quais rotas/testes dependem da fórmula multiplicativa `sev_weight * corr_x100 * sla_x100 / 100` antes de qualquer migração para `algedonic_priority_key`.
4. **Capítulos futuros (`02`–`04`, `36`):** Que prometem desmontar a linearidade e pontualidade de $p^\ast$.

---

### Fila de Perguntas `/grill-me` (Capítulo 01 — após fechar Sub-onda 0E)

1. **UX Epistêmica P0 (`Viés Meng: -0.0%`, empty state S3\*, badge verde falso e cascata de alertas) — `DEC-010`:** **Aprovado como hotfix P0 imediato (Onda 1A) antes do Cap. 02** (mantendo podas maiores para a Onda 1).
2. **Poda de código-teatro em `core::step` (`reputation_repo.rs:868-919`, `algedonia.rs:96-121,181`, `harness.rs`, `federation_cue_handler`, WASM 1-passo) — `DEC-011`:** **Aprovado para inclusão no hotfix imediato (Onda 1A) antes do Cap. 02** (derivando `Level1Cue` dos estados reais sem 7 sítios/relógios fabricados e migrando `algedonia.rs:181` para `algedonic_priority_key`).
3. **Limiar S3\* (`HIGH_VALUE_SILENCE_CENTS = 50_000_000`) & `C_citizen` (`web/js/capital.js:187-216`) — `DEC-012`:** **Aprovado parametrizar o limiar S3\* proporcionalmente à LOA/população municipal (`min(R$ 500k, % LOA)` quando disponível)** e **reduzir o quórum/atrito de denúncia no S3\*** (agrupável na Onda 1A/Onda 1 após calibragem empírica em `capiba_brasil.db`).
4. **Registro no `stochology` (`Claim Ledger` ausente no Cap. 01 + ressalva em `:202`/`:216` sobre $p^\ast$ e `L_inst` endógeno) — `DEC-013`:** **Aprovado e aplicado em `/home/silvano-neto/Documents/stochology`** (commit local `45bd09b3`), passando nos 6 oráculos de CI e hooks (`structure.py`, `check_graphs.py`, `check_notation.py`, `check_symbolic_math.py`, `check_style_and_citations.py`, `check_crossrefs.py`) sem push.

---

## Capítulo 02 — The Average Is Not the Story (`02-the-average-is-not-the-story.md`)

**Status:** `fechado` (`DEC-014`..`DEC-018` registrados para Onda 1 e lote Parte I)  

### 1. O que Aprendemos / O que Ressoado no Capiba

1. **Dobra não-compensatória de Leontief (`crates/capiba-core/src/reputation.rs:218-248,364-373,449-481`):**
   - Usa o mínimo estrito entre os eixos e dentro dos indicadores oficiais (`min_present`), mede `spread_ppm = max_ppm - floor_ppm`, marca `shadow_masking_risk` quando `spread_ppm` diverge e monitora `rapid_degradation_alert`.
2. **Bloqueio de soma/média inválida de razões intensivas (`crates/capiba-store/src/territory_repo.rs:1574-1621,1663`):**
   - `is_summable_indicator` bloqueia agregação aditiva de `%`, `taxa`, `rate`, `ratio`, `ideb`, `per_capita`, `media`/`avg` entre descendentes e pai.
3. **Semântica paraconsistente + dispersão já calculada no backend:**
   - `LPA2v` / `Filter 1` (`capiba-stoch/src/math/paraconsistent.rs:211`, `iceberg.rs:665-677`) preservam contradições sem tirá-las pela média; `reputation_repo.rs:719-786` e `postgres_adapter/territory.rs:1178-1252` já calculam `worst_subunit`, `worst_floor_pct`, `best_floor_pct`, `dispersion_pct` e `subunits_degraded`.

### 2. O que NÃO Cabe no Capiba

1. **Estimação paramétrica de índice de cauda (Hill 1975 / EVT `McNeil 1997`, `Embrechts et al. 1997`) e Expected Shortfall contínuo (`Acerbi & Tasche 2002`) sobre séries curtas (`02:189,213,219`):** Na maioria dos 5.571 municípios há poucas dezenas de contratos/sinais (`45` contratos PNCP no banco atual). Como recomenda `02:213,230` (Neth & Gigerenzer 2015 / Haldane & Madouros 2012), pisos estruturais simples, quantis conservadores e participação top-$k$ ($C_k$) com `n` explícito vencem estimadores de cauda frágeis.
2. **Desvio-padrão amostral $s$ (`02:197`) como métrica principal:** Em séries assimétricas ou *zero-inflated*, $s$ mistura desvios positivos/negativos e explode sob *outliers*; `min / mediana / p90 / max / C_k` em aritmética inteira preservam a leitura honesta.

### 3. O que Podemos Avançar (e Podar) no Capiba — Síntese Tri-Família

1. **P0 — Pooling da LOA mascara funções em colapso (`official_index.rs:180-191`, `iceberg.rs:615-616,740-748`):**
   - `load_latest_loa_execution` soma `SUM(paid_cents) / SUM(authorized_cents)` sobre todas as funções. Prova em `data/capiba_brasil.db`: `br-rn-mossoro` exibe **`88,70%`** agregado com `seguranca_ordem_publica` a **`0,00%`** (`R$ 612.473,91` autorizado, `R$ 0` pago); `br-sp-guarulhos` **`91,35%`** com `cultura_esporte_lazer` a **`26,31%`** (`R$ 12,32M`).
   - *Ajuste adversarial (`deepseek-flash`):* `#81` propôs Leontief puro sobre funções vitais; o DeepSeek alertou que **mínimo puro sem limiar de materialidade** pode caluniar por emenda tardia de dezembro ou crédito suplementar (`0,4%` da dotação) e incentivar *gaming* de rubrica. Saída recomendada: expor `worst_loa_function` com seu `% da dotação total` para transparência e só acionar impacto/alerta material acima de um piso (ex.: `>= 5%` da dotação autorizada).
2. **P0 — `AVG(...)` estadual sem distribuição nem escala (`comparison_repo.rs:334-365`, `postgres_adapter/territory.rs:2774-2798`, `web/js/map-br.js:194-195`):**
   - Média aritmética simples por estado (`SP` R$ 1.543,42 vs R$ 2.092,42 ponderada, amplitude `4,37×`; `PE` R$ 767,61 vs R$ 1.141,74, amplitude `7,15×`).
   - *Ajuste adversarial (`deepseek-flash`):* Trocar só pela **ponderada por população** cometeria o erro oposto (São Paulo capital com `11,4M` ou Recife `1,5M` apagariam os `600` municípios pequenos). O remédio alinhado ao Cap. 02 é expor **mediana + `min..max` + média ponderada claramente rotulada** no backend e em `map-br.js`.
3. **P0 — `ttr_seconds` pela mediana em `harness.rs:140-163`:**
   - Usa mediana de `response_latencies` (`[len/2]`) e mediana de SLA sem filtro de teto para timestamps ruins (`(r_dt - s_dt).num_seconds().max(60)`), mascarando caudas de chamados urgentes ignorados.
   - *Ajuste adversarial (`deepseek-flash`):* Usar `max` direto em `n < 10` arrisca `AlgedonicHalt` perpétuo por 1 registro legado corrompido. Saída equilibrada: filtro de sanidade temporal (`<= 365d`), `p90` para `n >= 5` e reporte explícito de `n` (sem fabricar estatística robusta quando `n < 5`).
4. **P1 — `subunit_dispersion` ocultada em `web/js/reputation.js:506-507` + ausência de $C_k$ (`02:201-205`) com contexto de cobertura:**
   - Backend já envia `worst_subunit`, `worst_floor_pct` e `dispersion_pct`, mas `reputation.js:507` só imprime contagem agregada.
   - Nos `45` contratos PNCP de `capiba_brasil.db`, média R$ 163,9k vs mediana R$ 7,72k (`21,23×`), `C_1 = 49,13%` e `C_3 = 90,45%` — mas calcular $C_k$ em municípios com `n = 1..3` sem exibir `n` e a cobertura PNCP gera *$C_k$-teatro*. Se incluído, $C_k$ exige `n` mínimo / rótulo explícito de amostra e cobertura.
5. **P1 — Mortalidade infantil linear até `40/1.000` (`capiba-core/src/reputation.rs:398-404`) + código morto em `capiba-stoch` (`vital.rs:54-111`, `cross_witness_median`):**
   - `18,84/1.000` cai acima do corte `500.000 ppm` ("Moderado"); avaliar rampa convexa/ODS vs explicitação de baseline linear, e decidir destino de `vital.rs` após cruzar com o Cap. 03.

### 4. O que Questionamos (Incluindo o Próprio `stochology`)

1. **`appendix-d-claim-ledger.md`:** `Canguilhem (1943/1966)` (estruturante para o conceito de norma vs. média no Cap. 02), `Acerbi & Tasche (2002)` e `Embrechts, Klüppelberg & Mikosch (1997)` constam em `appendix-c-sources.md`, mas faltam no `appendix-d-claim-ledger.md` (o DeepSeek destacou que `Canguilhem` é dano conceitual enquanto os outros dois são mais técnicos para Parte I *intuition-first*).
2. **Qualificações precisas em `02-the-average-is-not-the-story.md` (`#80` × `deepseek-flash`):**
   - **`:219` (zero-inflated):** `"even though a low cap pulls it below"` falha quando a mediana `M = 0` e `K > 0` → trocar por `"can pull it below"`.
   - **`:213` (existência do ES):** indicar que a média da pior fatia pressupõe média finita (cauda não-explosiva) e porta sem viés antes do fallback para pisos estruturais.
   - **`:189` ($\alpha \in (1,2]$ vs $\alpha \le 1$):** distinguir média de dano curvado divergente vs média amostral divergente.
   - **Agregação espacial / composição populacional (`#81` + `deepseek-flash`):** nomear em uma frase que médias entre unidades de tamanhos desiguais ou rubricas não-substituíveis sofrem o mesmo efeito de agregação.

### 5. O que Esquecemos ou Ocultamos de Verificar

1. **Crédito adicional tardio em `budget_execution_loa`:** `0%` pago pode resultar de dotação suplementar de dezembro tanto quanto de paralisação; precisamos checar se `budget_execution_loa` registra data de alteração ou apenas saldo consolidado anual.
2. **Indicadores intraurbanos em `territory_indicators`:** Verificar quantos municípios possuem dados em nível de bairro/setor vs apenas municipal.
3. **Alinhamento final de `vital.rs` (`capiba-stoch/src/math/vital.rs:54-111`):** Adiar decisão de poda para o Cap. 03 (`The Biggest Number in the Room`), que trata exatamente de ergodicidade/volatilidade/ruína.

---

### Fila de Perguntas `/grill-me` (Capítulo 02)

1. **Pooling da LOA (`official_index.rs:180-191`, `iceberg.rs:615,740`) — `DEC-014`:** **Aprovado para Onda 1** — expor `worst_loa_function` (`code`, execução `%` e `%` da dotação total) para transparência sem punir rubrica `< 5%`, e acionar Leontief/alerta material apenas em funções vitais com `>= 5%` da dotação autorizada.
2. **`AVG(...)` estadual (`comparison_repo.rs:334`, `map-br.js:194-195`) — `DEC-015`:** **Aprovado para Onda 1** — retornar mediana estadual + `min..max` (com município extremo e `n` medido) + média ponderada por população explicitamente rotulada.
3. **`ttr_seconds` em `harness.rs:140-163` — `DEC-016`:** **Aprovado para Onda 1** — filtro de sanidade temporal (`<= 365d`), `p90` para `n >= 5` (expondo `n` e mediana como referência) e sem `AlgedonicHalt` por cauda estatística quando `n < 5`.
4. **Dispersão de subunidades, concentração $C_1/C_3$, mortalidade infantil e código morto (`vital.rs`) — `DEC-017`:** **Aprovado para Onda 1 / Cap. 03** — exibir `worst_subunit`/`worst_floor_pct`/`dispersion_pct` com propagação de alerta em subunidade, adicionar $C_1/C_3$ em Capital somente com `n >= 5` + contexto de cobertura PNCP, manter mortalidade linear documentada e avaliar `vital.rs`/`cross_witness_median` no Cap. 03.
5. **Ajustes no `stochology` (Cap. 02 + `Canguilhem`/`Acerbi`/`Embrechts` no Claim Ledger) — `DEC-018`:** **Enfileirado para o lote de revisão ao final da Parte I (Cap. 08)** (`02:189,213,219`, agregação territorial/composicional e 3 entradas em `appendix-d-claim-ledger.md`).

---

## Capítulo 03 — The Biggest Number in the Room (`03-the-biggest-number-in-the-room.md`)

**Status:** `fechado` (`DEC-019`..`DEC-022` aprovados para Onda 1 c/ visão de lake enriquecido e lote Parte I)  

### 1. O que Aprendemos / O que Ressoado no Capiba

1. **Desigualdade de sobrevivência ($\mathrm{TTS} \ge \mathrm{TTR}$) sem teatro (`algedonia.rs:72-132`, `vital.rs:145-178`):**
   - `evaluate_vital_halt` e `survival_outcome` operam em aritmética inteira pós-Onda 1A (`RecoversInTime`, `CrossesAfterRuin`, `NoCrossingWithinHorizon`).
2. **Autonomia local sob partição e energia (`emergency.rs:20-35`, `solar.rs:163-174,200-207`):**
   - `LocalEmergencyController::evaluate_local_survival` (Regime III-B) não espera quórum FROST; `SolarWatchdogEngine::step_reading` mapeia `bus_powered == false` para `CoddValue::ApplicableUnknown` (`raw_vital_floor = 0`) e sela checkpoint 2PC ao entrar em `PreLvdShutdown`.
3. **Fila DTN offline protetora (`web/offline-queue.js:151-189`):**
   - Protege domínios vitais e severidade `5` contra descarte por enxame não-vital até o limite de 64 itens.

### 2. O que NÃO Cabe no Capiba

1. **Fórmula gaussiana/difusiva `volatility_drag = sigma^2 / (2 * UNIT)` (`capiba-stoch/src/math/vital.rs:54-61`):** Assume segundo momento finito ($\sigma^2 < \infty$), incompatível com eventos cívicos discretos e caudas pesadas $\alpha \le 2$ (`03:139`).
2. **Estimação paramétrica de cauda ($\hat{\alpha}_k$ / GPD $\hat{\xi}$, `03:137-139`) em séries municipais curtas (`n < 50`):** Como o caso McNeil (1997) no livro ilustra, 1 evento desloca $\hat{\xi}$ de `0.50` para `0.39`; em séries curtas municipais isso é ruído instável.

### 3. O que Podemos Avançar (e Podar) no Capiba — Síntese Tri-Família

1. **P0 — `TTR` mede só `authority_response`, ignora contestação/censura e fabrica `15d` (`sqlite_adapter.rs:1270`, `postgres_adapter/signals.rs:2746`, `harness.rs:140-163`):**
   - `get_survival_clock_inputs` consulta apenas `WHERE ae.event_kind = 'authority_response'`, ignorando se a resposta foi contestada (`response_contested_by_community`) ou confirmada em campo (`community_resolution_confirmed`), e descartando sinais abertos vencidos sem resposta (censura à direita, `03:160`), além de fabricar `15 * 86_400` (`harness.rs:158`) quando vazio.
   - *Ajuste adversarial (`deepseek-flash`):* `#85` propôs incluir idade de todos os sinais abertos e medir até `community_resolution_confirmed` com `p90`. O DeepSeek mostrou que (i) cidadãos satisfeitos raramente voltam ao app para confirmar (censura informativa MNAR), (ii) misturar fechados e abertos em `p90` bruto sem Kaplan–Meier é inválido, e (iii) 1 relato aberto há 400 dias sem corroboração travaria a cidade em `AlgedonicHalt` perpétuo. **Saída recomendada:** separar relógios em `ttr_authority` (excluindo respostas contestadas e expondo razão de censurados/sem resposta), `ttr_resolution` (só em sinais com quórum/confirmação ou contestação) e `backlog_age` aberto como alerta separado, retornando `Option<i64>` (`None` em vez de `15d` sintético).
2. **P0 — Lag de 7 ticks da EMA em `SolarWatchdogEngine` (`solar.rs:79-80,176-269`):**
   - Com EMA simétrica `alpha = 1/4`, `bus_powered = false` exige **7 ciclos** (`1M -> 133k < 150k`) para entrar em `PreLvdShutdown`. Porém `next_schmitt_state` (`:220-269`) recupera com EMA (`>= 220k`), logo bypass em 1 único tick de `bus_powered = false` provocaria *flapping* de checkpoints 2PC por glitch I2C (`deepseek-flash`).
   - **Saída recomendada:** debounce curto de **2 leituras consecutivas** com `bus_powered = false` ou `raw_vital_floor < lvd_enter` para corte rápido (reduz de 7 para 2 ciclos sem flapping de 1 leitura).
3. **P0 — `fleet_brownout_ratio_millionths` morto e ausência de diversidade de falha (`sync.rs:520-522`, `federation_client.rs`):**
   - `sync.rs` atualiza `anchors_active`, mas nunca preenche `fleet_brownout_ratio_millionths`. Porém, como alertou o DeepSeek, do ponto de vista de um nó que perdeu DNS/rede local, todos os 5 peers parecem offline (`ratio = 1.0`). Logo, expor `unreachable_peers_ratio` sem disparar `AlgedonicHalt` cego de governança (e modelar metadado de domínio/ASN para não concentrar `3-de-5` FROST em 1 provedor) é mais seguro.
4. **P1 — Poda/higienização em `vital.rs` / `civic_stoch.rs` & rótulo `"Contrapressão de Kingman"` (`web/offline-queue.js:151`):**
   - `capiba-stoch/src/math/vital.rs` tem 9/10 funções sem uso em produção (`volatility_drag`, `reserve_after_tail`, etc.), mas editar o crate espelho quebraria o alinhamento `NOTICE` com o `stochology` (`deepseek-flash`); convém manter `capiba-stoch` fiel ao upstream e podar apenas reexports não usados em `capiba-core/src/civic_stoch.rs` (`cross_witness_median`), além de trocar o rótulo teatral `"Contrapressão de Kingman"` em `offline-queue.js`/`signals.js` por `"Fila DTN com prioridade vital (ocupação len/64)"` e expor janela temporal observada (`MIN..MAX ano`) nos painéis para combater `"nunca aconteceu antes"`.

### 4. O que Questionamos (Incluindo o Próprio `stochology`)

1. **Contradição estrutural no repositório `stochology`: `stoch-math/src/vital.rs` (`volatility_drag = sigma^2/2`) vs. Cap. 03 (`\sigma^2 = \infty`):** O Cap. 03 demonstra que choques de cauda pesada ($\alpha \le 2$) invalidam segundo momento finito, mas o módulo `vital.rs` do próprio livro implementa `volatility_drag` quadrático e `reserve_after_tail(sigmas * tail_scale)`.
2. **`appendix-d-claim-ledger.md`:** `appendix-d:159` cita `Kingman (1961)` mas omite `1962` (`03:211`, `appendix-a:217`); faltam `Murra (1975)`, `Canguilhem (1943/1966)`, `Holling (1973)`, `Simchi-Levi et al. (2014)`, `Lundberg (1903)`, `Cramér (1930)`, `Embrechts et al. (1997)`.
3. **Qualificações precisas em `03-the-biggest-number-in-the-room.md`:**
   - **`:189`**: trocar `"expected (fluid) survival time"` por `"fluid survival time"` (identidade de Wald dá $\mathbb{E}[\tau_B] \ge B/(\lambda\mu)$) e explicitar que o decaimento exponencial de Cramér–Lundberg exige condição exponencial (excluindo distribuições subexponenciais como log-normal).
   - **`:215`**: suavizar a afirmação de que chegadas correlacionadas nunca tornam a espera média infinita em $\rho < 1$ (falso sob dependência de longo alcance).
   - **Notação/metáfora**: colisão pedagógica de `s` (`02` desvio-padrão vs `03:205` folga `1-\rho`) e limite da metáfora escalar $B/\dot{D}$ em domínios cívicos sem tanque físico.

### 5. O que Esquecemos ou Ocultamos de Verificar

1. **Reenvio da fila DTN em `sync.rs:525-547`:** Confirmar se falha total de `push` preserva expiração/idempotência ao recarregar do outbox SQLite/Postgres.
2. **Horizonte temporal efetivo em `data/capiba_brasil.db`:** Medir `MIN(reference_year)..MAX(reference_year)` por tabela (`budget_execution_loa`, `public_contracts`, `territory_indicators`, `algedonic_signals`) para calibrar o aviso de janela curta (`03:152-158`).

---

### Fila de Perguntas `/grill-me` (Capítulo 03)

1. **`TTR` e censura em `sqlite_adapter.rs:1270` / `postgres_adapter/signals.rs:2746` / `harness.rs:140-163` — `DEC-019`:** **Aprovado para Onda 1** — eliminar fallback sintético `15d` (`Option<i64>`), filtrar `response_contested_by_community` do TTR de autoridade expondo razão de censura, e separar `backlog_age` corroborado em alerta próprio sem `AlgedonicHalt` cego.
2. **`SolarWatchdogEngine` (`solar.rs`) + `fleet_brownout_ratio_millionths` (`sync.rs`) — `DEC-020`:** **Aprovado para Onda 1** — debounce de 2 leituras consecutivas em `SolarWatchdogEngine`; calcular `unreachable_peers_ratio` em `sync.rs` + metadado opcional de domínio/ASN sem `AlgedonicHalt` cego.
3. **Poda em `civic_stoch.rs` / `vital.rs` + rótulo `"Kingman"` + janela temporal + escala do lake — `DEC-021`:** **Aprovado e reajustado para Onda 1** — manter `crates/capiba-stoch/src/math/vital.rs` intacto como espelho upstream (preservando `recovery_time`/`reserve_at`/`cross_witness_median` para o lake enriquecido), podar apenas reexports mortos em `civic_stoch.rs`, corrigir rótulo de fila DTN em `offline-queue.js`/`signals.js` (`N/64`), exibir janela temporal observada (`MIN..MAX ano`) na UI e adicionar guardas de escala (`lakehouse_sync.rs:445` `LIMIT 300`, janela temporal em `get_survival_clock_inputs`, `wasmDiagnoseTrajectory` para `>= 2` snapshots reais e paginação/`p90`/QSA em Capital).
4. **Achados do Cap. 03 no `stochology` (`:189, :215`, `Kingman 1962`/ledger, e `volatility_drag` vs $\alpha \le 2$) — `DEC-022`:** **Enfileirado para o lote de revisão ao final da Parte I (Cap. 08)** (`:189`, `:215`, `Kingman 1961, 1962` + `Murra`/`Holling`/`Simchi-Levi`/`Lundberg`/`Cramér` no ledger; `stoch-math/vital.rs` adiado aos Caps. 31/47).

---

## Capítulo 04 — It Worked, So I Was Right (`04-it-worked-so-i-was-right.md`)

**Status:** `fechado` (`DEC-023`..`DEC-026` aprovados para Onda 1 c/ visão de lake enriquecido e lote Parte I)  

### 1. O que Aprendemos / O que Ressoado no Capiba

1. **Princípio da Informatividade de Holmström (`04:202`) via Carga Estrutural (`crates/capiba-core/src/reputation.rs:560-670`):**
   - `compute_structural_load_metrics` separa escassez estrutural (`v_struct`) de lacuna operacional (`v_op`), evitando responsabilizar a ponta por restrições exógenas de infraestrutura/orçamento.
2. **Selo pré-desfecho inviolável (`t_0 < t_1`, `04:212`) + trilha append-only:**
   - `audit_ledger` append-only (`sql/schema.sql:408-433`), checkpoints PQC, **Cofre Temporal Anti-Retaliação** (`crates/capiba-api/src/routes/vault.rs:24-75`) e `equivocation_certificates` (`sql/schema.sql:495`), além de `Iceberg` bitemporal (`valid_year` × `recorded_at`, `crates/capiba-lakehouse/src/iceberg.rs:398-540,700-775`).
3. **Anti-maquiagem no fechamento de sinais (`crates/capiba-store/src/algedonia_repo.rs:67-84`):**
   - `authority_response` move para `response_under_review` e aceita `ContestResponse` ou `ConfirmResolution` comunitária antes do fechamento.

### 2. O que NÃO Cabe no Capiba

1. **Pontuação punitiva / sorte moral sobre servidores individuais (`04:172`, `Nagel 1979`, `Williams 1981`):** O Capiba audita entes públicos, equipamentos, contratos e mandatos coletivos; nunca deve ranquear nem punir agentes individuais da ponta.
2. **Estimação de priors $\pi, s_h, s_l$ de "competência de gestores" (`04:187-194`) ou escores preditivos individuais (`Chouldechova 2017`, `04:210`):** As taxas-base distintas entre municípios reforçam a separação estrutural `v_struct` e a rejeição de placar único (`DEC-003`).

### 3. O que Podemos Avançar (e Podar) no Capiba — Síntese Tri-Família (Visão Lake Enriquecido)

1. **P0 — Atribuição atemporal de mandatos & viés de sobrevivência (`reputation_repo.rs:514-534,1329`, `official_index.rs:152`):**
   - `signal_ids_for_entity("mandate", ...)` consulta `WHERE mandate_id = ?1 OR authority_unit_id = ?2` **sem janela temporal**, fazendo um mandato novo herdar todo o histórico encerrado da gestão anterior; `get_reputation_rankings_scoped("mandate", ...)` filtra `WHERE m.status = 'active'` (viés de sobrevivência, `04:196`).
   - *Ajuste adversarial (`deepseek-flash`):* Filtrar estritamente `created_at BETWEEN term_start AND term_end` cometeria o erro oposto (isentar um novo gestor de 400 sinais abertos herdados e nunca resolvidos durante anos!). Saída correta: separar **`attribution_origin`** (`pre_term` vs `in_term`) de **`responsibility_window`** (`[term_start, min(term_end, now)]`), cobrar passivos ativos dentro da janela sem imputar eventos encerrados pré-posse, usar filtro explícito `status = active | ended | all` em vez de param ambíguo, e exibir `reference_year`/período de cada indicador oficial na UI.
2. **P0 — `reserve_i64` invertido em `lakehouse_sync.rs:720` & subaproveitamento do Iceberg multianual (`lakehouse_sync.rs:664-743`, `iceberg.rs:700-775`):**
   - Verificamos diretamente em `iceberg.rs:707-723` que o Iceberg Ouro já consome séries multianuais de `SilverRow::OfficialIndicator` via `StochTrajectory::seal(&steps)` + `stoch_core::diagnose`, mas `lakehouse_sync.rs:671-675` colapsa a extração a `MAX(reference_year)`.
   - Mais grave: `lakehouse_sync.rs:720` grava `reserve_i64: v_struct.or(v_op).unwrap_or(0).max(0)` — inserindo um **déficit/vulnerabilidade** no campo de **reserva protetora** de `StochStepReading`! Como destacou o DeepSeek, também não faz sentido fabricar "reserva física" fazendo apenas `SCALE - v_struct`: o campo de reserva deve permanecer `0`/ausente sem dado real de margem, e vulnerabilidade estrutural precisa de semântica explícita (`vulnerability_ppm`). Além disso, `iceberg.rs:758-770` dobra `Bitemporal::responsibility = min(ex_ante, kairos, ex_post)` dentro de `s_gov_ppm` sem expor o vetor separado (`ex_ante`, `kairos`, `ex_post`), colapsando *Noble Misfortune* com *Deserved Catastrophe* (`04:165-172`). (Também checar mapeamento `bronze_sha_by_axis.get("B")` em `:741` vs eixo `"A"`.)
3. **P0 (Poda vs. Ativação) — `RetrospectiveAudit` teatral de 1 passo (`routes/federation.rs:804-818`), `Integrity` morto (`governance.rs:57-89`) e reabertura atestada (`algedonia_repo.rs:88`):**
   - `routes/federation.rs:804-813` cria `Trajectory::seal(&[step_reading])` com `1` único ponto instantâneo (`reserve = 0`) só para preencher `RetrospectiveAudit` — teatro de 1 passo equivalente ao `wasmDiagnoseTrajectory` podado na Onda 1A.
   - `Integrity` (`governance.rs:57-89`) e `CustodyLedger::append_counter_inductive_reopen` (`custody/mod.rs:549`) têm zero callers em produção. E em `algedonia_repo.rs:88`, `resolved_confirmed` é terminal absoluto sem reabertura atestada (`04:212`).
   - *Ajuste adversarial (`deepseek-flash`):* Nunca ativar código morto ou reabertura por quórum sem *cooldown*, limite de reabertura por janela e evidência nova (`LR != 1`), sob risco de DoS / flip-flop social no CRDT; para `RetrospectiveAudit` de 1 passo, podar ou restringir a trajetórias reais multi-passo do `CustodyLedger`/Lake.

### 4. O que Questionamos (Incluindo o Próprio `stochology`)

1. **Auto-refutação e inconsistências reais em `04-it-worked-so-i-was-right.md` (separado do excesso formal pelo DeepSeek):**
   - **`:212` (selo em $t_0$ sem condição de informatividade):** apresenta selo temporal em $t_0$ como suficiente para separar perícia de sorte sem a cláusula `LR != 1` de `49:330-332` — vulnerável a *boilerplate* defensivo selado.
   - **`:187` vs `:216` ($s_l = 0$):** `:187` permite $s_l \in [0, 1]$, mas `:216` divide por $s_l$ na razão $s_h/s_l$ sem restringir $s_l \in (0, 1]$.
   - **`:210` (Chouldechova):** explicitar precisão interior ($0 < \mathrm{PPV} < 1$, `imperfect precision`) conforme `appendix-d:143`.
   - *Nota secundária (`:165` vs `:200` + Claim Ledger):* colisão pedagógica da célula `Apt Competence` na tabela 2×2 com o caso Gettier de sorte dupla, e `7/9` fontes ausentes em `appendix-d-claim-ledger.md` (`Nagel 1979`, `Williams 1981`, `Sosa 2007`, `Gettier 1963`, `Holmström 1979`, `Arendt 1958`, `Canguilhem 1943/1966`).
2. **`Bitemporal::responsibility = min(ex_ante, kairos, ex_post)` em `stoch-math/src/governance.rs:35-37`:** Dobrar processo (`ex_ante`) e resultado (`ex_post`) em um único escalar mínimo reintroduz *outcome bias* sempre que o consumidor não exibir o vetor completo `(ex_ante, kairos, ex_post)` junto do mínimo (revisar no `capiba` e avaliar no Cap. 49).

### 5. O que Esquecemos ou Ocultamos de Verificar

1. **Cobertura real de `term_start`/`term_end` e safras históricas em `data/capiba_brasil.db`:** Medir em `mandates` quantos registros têm `term_start`/`term_end` preenchidos e quantos anos históricos existem em `territory_indicators`/`budget_execution_loa`.
2. **Realidade de `bronze_sha_by_axis` (`"A"` vs `"B"`) em `territory_data_provenance`:** Verificar os valores exatos de `axis_code` gravados pelos conectores em `data/capiba_brasil.db`.

---

### Fila de Perguntas `/grill-me` (Capítulo 04)

1. **Atribuição temporal de mandatos & viés de sobrevivência (`reputation_repo.rs:514-534,1329`) — `DEC-023`:** **Aprovado para Onda 1** — separar `attribution_origin` de `responsibility_window` (`[term_start, min(term_end, now)]`), trocar filtro de mandatos para `status` explícito (`active | ended | all`) e carimbar safra dos indicadores na UI.
2. **Lakehouse `reserve_i64` invertido, séries multianuais e exposição `(ex_ante, kairos, ex_post)` (`lakehouse_sync.rs:664-743`, `iceberg.rs:700-775`, `routes/lakehouse.rs`) — `DEC-024`:** **Aprovado para Onda 1** — parar de gravar déficit `v_struct`/`v_op` em `reserve_i64`, corrigir eixos Bronze (confirmado em `data/capiba_brasil.db`: `siconfi_loa`/`pncp_contracts`/`rfb_qsa` têm `axis_code = 'A'` enquanto `lakehouse_sync.rs:741` buscava `"B"`), extrair séries multianuais (`territory_indicators` 2021–2024 já presentes) para `OfficialIndicators`, expor componentes separados `(ex_ante, kairos, ex_post)` e habilitar trajetória/*time-travel* em `routes/lakehouse.rs`.
3. **`RetrospectiveAudit` de 1 passo, código morto `Integrity`/`append_counter_inductive_reopen` e reabertura atestada (`routes/federation.rs:804-818`, `algedonia_repo.rs:88`) — `DEC-025`:** **Aprovado para Onda 1 / Parte IV** — eliminar o `RetrospectiveAudit` teatral de 1 passo em `routes/federation.rs:804-818` (exigir `>= 2` leituras reais ou `None`), manter `Integrity`/`append_counter_inductive_reopen` marcados para Parte IV sem quebrar upstream, e adiar reabertura atestada com *cooldown*/evidência para a Parte IV.
4. **Ajustes do Cap. 04 no `stochology` (`:212`, `:187/:216`, `:210`, Claim Ledger e `Bitemporal`) — `DEC-026`:** **Enfileirado para o lote de revisão ao final da Parte I (Cap. 08)** (`:212` `LR != 1`, `:187/:216` $s_l > 0$, `:210` `0 < PPV < 1`, nota na matriz 2×2 e 7 entradas no Claim Ledger; `Bitemporal::responsibility` em `governance.rs:35-37` avaliado no Cap. 49).

---

## Capítulo 05 — What a Number Doesn't Say (`05-what-a-number-doesnt-say.md`)

**Status:** `fechado` (`DEC-027`..`DEC-030` aprovados para Onda 1 e lote Parte I)  

### 1. O que Aprendemos / O que Ressoado no Capiba

1. **Semântica Codd 4-estados e Decisão 2-A (`capiba-stoch/src/math/mod.rs:129-153`, `iceberg.rs:36-73`, `reputation.rs:137-142,251-258`, `official_index.rs:219-227`):** Separa ausência de dado (`ApplicableUnknown`), inaplicabilidade (`Inapplicable`) e zero medido (`measured_zero`).
2. **Frequências naturais e proteção de atenção (`reputation.rs:96-132`, `web/js/reputation.js:394`, `Level1Cue` <= 10 bits/s):** Exibe contadores inteiros ao lado das taxas e comprime o estado primário no cue de 8 bits alinhado ao teto humano de `Zheng & Meister (2025)` (`05:195`).
3. **Escala ordinal preservada em algedonia pós-Onda 1A (`algedonia.rs:151-170`, `format.js`).**

### 2. O que NÃO Cabe no Capiba

1. **Priors sintéticos de prevalência ($\pi$) ou $(\mathrm{TPR}, \mathrm{FPR})$ sem ground truth auditado:** Fabricar taxas-base de fraude ou $\rho_{R,Y}$ por constante violaria a política Zero Dado Sintético.
2. **Intervalos gaussianos ($\hat{p} \pm 1{,}96\sqrt{\hat{p}(1-\hat{p})/n}$) ou `moulton_cluster_deff` com $\rho_I$ sintético:** Com $n$ pequeno (`0..20`) ou $< 10$ clusters, z-score sai de $[0,1]$ e estimar/chutar $\rho_I$ reintroduz código-teatro (`deepseek-flash`).
3. **Amostragem repulsiva (`negative_icc_cluster_deff` / `repulsive_effective_sample`, `epistemic.rs:216-270`) em sinais cívicos:** No domínio cívico predomina clusterização positiva, não processos determinantais repulsivos (permanece restrito a eventuais amostras IBGE futuras no espelho `capiba-stoch`).

### 3. O que Podemos Avançar (e Podar) no Capiba — Síntese Tri-Família (Visão Lake Enriquecido)

1. **P0 — `siconfi.rs:98` grava Empenhado dentro de `authorized_cents` (denominador trocado):**
   - `crates/capiba-etl/src/connectors/siconfi.rs:98` preenche `authorized_cents: emp` porque DCA-Anexo I-E só traz Empenhado/Liquidado/Pago; daí API e UI (`map-br.js:280`, `official_index.rs:188`) rotulam `Pago / Empenhado` como `"LOA Autorizado / Pago"`.
   - *Ajuste adversarial (`deepseek-flash`):* `#93` propôs gravar `authorized_cents = NULL`, mas isso violaria `NOT NULL` em `budget_execution_loa` e zeraria silenciosamente `DEC-012` (`0,5% LOA`) e `DEC-014` (`>= 5% LOA`) em 5.570 municípios! Solução segura: introduzir **`budget_basis`** (`loa_authorized` vs `dca_committed`) mantendo o contrato do banco, declarando a base na decisão (`ApplicableUnknown` quando LOA real não existir, ou usando explicitamente `committed_cents` com rótulo `"Pago / Empenhado (base DCA — LOA indisponível)"`).
2. **P0 — QSA × TSE por homonímia nominal (`capital_repo.rs:1628-1690`) & rajada sem `DISTINCT reporter` (`algedonia_repo.rs:323-343`):**
   - `capital_repo.rs:1628-1638` agrupa `shared_partner_across_contractors` apenas por nome normalizado (`by_partner.entry(norm)`), emitindo alerta `high` e descartando múltiplos `partner_doc_hash` sob o mesmo nome; já QSA × mandatos (`:1680`) é rotulado `potential_mandate_homonymy_review` (`medium`), mas sem distinguir nível de confiança (`name_only` vs `masked_doc` vs `full_doc`). Como destacou o DeepSeek, CPF mascarado RFB (`***123456**`) tem colisões no domínio nacional e TSE nem sempre traz CPF, logo `match_confidence` explícito + escopo geográfico pelo contrato (nunca pela UF do sócio) evita tanto $\mathrm{PPV} \to 0$ silencioso quanto falsos negativos em capital nômade.
   - Em `algedonia_repo.rs:334`, `is_burst_anomaly` faz `COUNT(*)` sem `DISTINCT reporter_pseudonym_hash` (`>= 5` sinais em 60 min): um único remetente barulhento ou duplicação trava a triagem em `flagged_anomaly`.
3. **P0/P1 — Denominador errado em `integrity_verdict` (`reputation.rs:277`), rótulo falso `"Chao2"` (`official_index.rs:283,297`) & pesos/pequenos números:**
   - `reputation.rs:277` passa `eligible` (sinais) em vez de `input.responses_total` para `classify_axis(int_ppm, ...)` — emitindo `Collapse (0%)` com `1` única resposta contestada quando há `>= 3` sinais!
   - `official_index.rs:283,297` grava `vuln_markers` em `chao2_total_lower_bound` e o PWA imprime `"Chao2 limite inferior"` sem 2 listas de captura-recaptura.
   - Em `data/capiba_brasil.db`, há **1.324 municípios `< 5.000` hab.** (com `facilities_per_100k` chegando a `2.963/100k`). Quando o Lake nacional cobrir o SIM/mortalidade infantil nesses municípios, `1` óbito em `~10` nascidos vivos dispara `100‰` e colapsa `mort_norm`. Expor denominadores naturais (`pop_total`, `nascidos_vivos`), `n_clusters` (`facilities`/`bairros` distintos) e `n_obs` crus com regra declarada de baixa estabilidade (`stability = insufficient` abaixo de limiar explícito) evita tanto precisão ilusória quanto $\rho_I$ sintético em `moulton_cluster_deff` (`deepseek-flash`).
4. **P1 — Safras misturadas (`05:164`) & fatiamento de `SilverRow`:**
   - Exibir `reference_year` / `is_provisional` nos indicadores oficiais, `MunicipalityComparisonItem` e `web/js/map-br.js:270-284`, e levar fatos (`reference_year`, `is_provisional`, `pop_total`, `nascidos_vivos`, `n_raw`, `n_clusters`) para `SilverRow` na Onda 1, deixando `n_eff` apenas para quando houver ondas empíricas reais (sem chute de $\rho_I$).

### 4. O que Questionamos (Incluindo o Próprio `stochology`)

1. **`appendix-d-claim-ledger.md`:** `Keynes (1921)` (`05:203`) e `Mayo (2018)` (`05:213`) constam em `appendix-c-sources.md`, mas faltam no `appendix-d-claim-ledger.md`.
2. **Divergência textual em `Croushore & Stark (2001)` (`05:164` vs. `appendix-d:180` vs. `37:161` / `56:111`):** `05:164` fala em *"consumption growth"* (`~5 p.p.`), `appendix-d:180` omite o agregado (*"single-quarter growth revisions"*), e `37:161`/`56:111` falam em *"GDP"*. Verificar e harmonizar diretamente na fonte (Working Paper 99-4 / J. Econometrics 2001) antes de aplicar no lote da Parte I.
3. **Lacunas conceituais em `05-what-a-number-doesnt-say.md`:**
   - **`:201–203`:** repetir a mesma sala enviesada 10× não só não soma peso $V$ como **encolhe artificialmente a largura do intervalo padrão** ($\propto 1/\sqrt{n}$) sem nova evidência.
   - **`:188–193`:** explicitar que um alerta exige $\mathrm{TPR} > \mathrm{FPR}$ ($\mathrm{Sens} + \mathrm{Spec} > 1$) para sequer melhorar a taxa-base $\pi$.
4. **Fronteira do `capiba-stoch` (`#93` × `deepseek-flash`):** Não adicionar primitiva `PPV` dentro do TCB `capiba-stoch` (evita ilusão de prior acoplado); avaliar apenas `Interval::from_counts(k, n)` exato (sem float) se necessário no Cap. 33/34.

### 5. O que Esquecemos ou Ocultamos de Verificar

1. **Paridade `postgres_adapter` de `capital_repo.rs:1628-1690`, `algedonia_repo.rs:334` e `siconfi.rs`:** Garantir que todas as correções entrem simetricamente em SQLite e Postgres.
2. **Default `nEff = 1000n` em `web/js/wasm-verifier.js:617`:** Garantir que chamadas reais multi-passo nunca dependam de `1000n` silencioso quando `n_eff` estiver ausente.

---

### Fila de Perguntas `/grill-me` (Capítulo 05)

1. **Denominador SICONFI DCA (`siconfi.rs:98`) e `budget_basis` — `DEC-027`:** **Aprovado para Onda 1** — adicionar `budget_basis` (`'loa_authorized' | 'dca_committed'`) em `budget_execution_loa`, rotular `"Pago / Empenhado (base DCA — LOA indisponível)"` e exigir base declarada em `DEC-012`/`DEC-014`.
2. **QSA × TSE (`match_confidence` vs nome/CPF mascarado) e rajada em `algedonia_repo.rs:334` — `DEC-028`:** **Aprovado para Onda 1 (SQLite + Postgres)** — respeitar `partner_doc_hash`, expor `match_confidence` (`name_only | masked_doc | full_doc`) sem `high` em `name_only` com escopo pelo contrato, e exigir `COUNT(DISTINCT reporter_pseudonym_hash) >= 3` em rajada.
3. **`integrity_verdict` (`reputation.rs:277`), rótulo `"Chao2"`, estabilidade (`n_clusters`/`n_obs` crus vs $\rho_I$) e safras em `map-br.js`/`SilverRow` — `DEC-029`:** **Aprovado para Onda 1 (fatos reais, zero $\rho_I$ sintético)** — usar `responses_total` no quórum de integridade, remover `"Chao2"` falso, expor `n_clusters`/`n_obs` crus + denominadores naturais com selo de baixa estabilidade e `reference_year`/`is_provisional` (sem `n_eff` especulativo), e corrigir `nEff=1000n` em `wasm-verifier.js:617`.
4. **Ajustes do Cap. 05 no `stochology` (`Keynes`/`Mayo` no ledger, `Croushore & Stark`, `:201–203`, `:188–193`) — `DEC-030`:** **Enfileirado para o lote de revisão ao final da Parte I (Cap. 08)**.

---

## Capítulo 06 — Who Is Missing From the Table (`06-who-is-missing-from-the-table.md`)

**Status:** `fechado` (`DEC-031`..`DEC-034` aprovados para Onda 1, Parte IV e lote Parte I)  
**Fontes do Swarm & DeepSeek:** `#96` (`stoch-reader`), `#97` (`capiba-architect`), parecer `deepseek-flash`.

### 1. O que Aprendemos / O que Ressoado no Capiba

1. **Inclusão habitacional sem CEP obrigatório (`sql/identity_schema.sql:25-26,67`, `auth_repo.rs:411-419,461-466`):** Aceita `unhoused_vulnerability`, `unhoused_nomadic_choice` e `unhoused_mobility` sem exigir endereço fixo.
2. **Camada espacial rural e de setores censitários (`sql/schema.sql:21`, `city_detail.rs:55-70`, `web/js/territory.js:47-65,699-718`):** Schema suporta `census_tract` e reconhece `zona rural`, `quilombo`, `aldeia` e `assentamento`.
3. **Diferenciação Codd no vetor (`crates/capiba-lakehouse/src/vector.rs:197-207`) e exceções legais (`siconfi.rs:114-120`, `pncp.rs:857-865`):** Separa `NoGroundedEvidence` (`codd_status: 1`) de zero, trata DF como `Inapplicable` no SICONFI e erros HTTP como `SourceUnavailable`.

### 2. O que NÃO Cabe no Capiba

1. **Aplicar `chao2_two_list_lower_bound` (`capiba-stoch/src/math/mod.rs:471-492`) a pares dependentes ou assimétricos ($M_t$):** Hoje nenhum par existente no Capiba é simétrico e independente (PNCP × S3\* tem S3\* como subconjunto estrito; Fala.BR × Sinais tem dependência positiva forte via `external_protocol_code`). Mesmo no Lake enriquecido (ex.: PNCP × Querido Diário/TCE), pares com $n_{10} \ne n_{01}$ exigem Lincoln–Petersen/Chapman ou $t \ge 3$ listas com guarda explícita, nunca Chao2 irrestrito.
2. **Contabilizar o 4º estado (*NotAskable*) como célula numérica fechada:** O que fica fora do enquadramento de coleta não é enumerável pela própria tabela; cabe apenas *frame-exclusion note* explícito e ampliação aberta para frente.

### 3. O que Podemos Avançar (e Podar) no Capiba — Síntese Tri-Família (Visão Lake Enriquecido + `capiba_brasil.db`)

1. **P0 Crítico — Bug Codd em `mapas_culturais.rs` derrubando `74%` do Brasil para `critical_outcomes` (`0%`):**
   - `mapas_culturais.rs:312-316` grava `measured_zero` em **`4.123` municípios** sobre portal de autocadastro voluntário; `official_index.rs:382-387,405-411` aceita `measured_zero` como auditado e `reputation.rs:435-496` aplica o mínimo de Leontief sem pesos (`min(s_vital, s_epi, s_gov)`), zerando `s_gov_ppm` e puxando `final_score_ppm = 0%` (`critical_outcomes`). Correção: tratar vazio de portal voluntário como `applicable_unknown` (A-mark).
2. **P0 Crítico — Truncamento silencioso fabricando colapso vital e quebrando custódia no Lake:**
   - `cnes.rs:24,231-233,290,352` corta em `MAX_PUBLIC_FACILITIES_PER_CITY = 60` (`limit=25` no fallback) mas grava `ingested`: em `data/capiba_brasil.db`, São Paulo tem só `61` CNES, Rio `61` e Recife `11` (`cnes_norm = 2–4%`), disparando alerta vital artificial e quebrando reprodutibilidade no Lakehouse. O mesmo padrão ocorre em `pncp.rs:43,1158` (`PNCP_MAX_PAGES = 5` descartando `totalRegistros`), `mapas_culturais.rs:31,358,395` (`MAX_UF_PAGES = 30`), `oscs.rs:35-41` e `orchestrator.rs:611,629`.
   - Correção: adicionar `source_total_records` + `is_truncated` em `territory_data_provenance` e bloquear taxas per-capita/Leontief quando `is_truncated = true` (migrando conectores para dumps *bulk*).
3. **P0 — `pncp.rs:873-898` (`<= 20k` e HTTP 204 vazio) e *zero-coercion* na API/UI (`comparison_repo.rs`, `map-br.js`):**
   - `pncp.rs:873-883` marca municípios `<= 20k` hab. (dispensados pela Lei 14.133 art. 176) como `measured_zero`; e `:885-898` fabrica `measured_zero` em HTTP 204 sem corpo JSON. Como alertou o DeepSeek, `Inapplicable` simples esconderia a isenção legal — por isso deve carregar motivo explícito **`exempt_lei_14133_art176`**; HTTP 204 vazio vai para `source_unavailable`.
   - `comparison_repo.rs:170-185,410-414` e `web/js/map-br.js:193,198-199,281-283` exibem `0` para fontes `connector_pending`/`source_unavailable` em vez de `"Não ingerido"`.
4. **P1 — Sobrevivência de Wald (`inep.rs`), invisibilidade rural/`census_tract` (`bairro_match.rs`) e filtros ocultos no dossiê:**
   - `inep.rs:148-152` descarta escolas paralisadas (`2`) e extintas (`3`) e ignora `TP_LOCALIZACAO_DIFERENCIADA` (indígena/quilombola/assentamento).
   - Dos `486.759` equipamentos em `data/capiba_brasil.db`, `406.610` (`83,5%`) caem no nível `municipality` e **`0`** nos `18.202` `census_tract`. Além de point-in-polygon/distrito no ETL onde houver `lat/lon`, acolhemos o alerta do DeepSeek: para fontes sem geocodificação de setor, `census_tract` é estruturalmente `NotAskable`, devendo exibir badge honesto de agregação municipal em vez de `0`.
   - `territory_repo.rs:318-321` omite `flagged_anomaly` sem devolver `flagged_anomaly_count`, e `signals.rs:169` limita `list_signals` a `100` sem `total_count` nem cursor.
5. **P1/Parte IV — Barreira de CPF (`auth_repo.rs:406-409`, `signals.rs:92-132`) vs. risco Sybil:**
   - Exigir CPF/sessão digital exclui sem-documentos, migrantes, crianças e moradores rurais offline (*NotAskable*), mas abrir sem mediação cria vetor Sybil de inflação de relatos (DeepSeek). Decisão: trilha auditável de relato mediado institucional (OSC/Conselho Tutelar com rate-limit, custódia imutável, `trust_tier = "mediated_institutional"` e corroboração independente para `AlgedonicHalt`) na Parte IV + *frame-exclusion note* já na Onda 1.

### 4. O que Questionamos (Incluindo o Próprio `stochology`)

1. **`appendix-d-claim-ledger.md`:** Faltam `Bhaskar (1975, 1993)`, `Koselleck (2006)`, `Mahalanobis (1946)`, `Rubin (1976)` e `Codd (1979, 1986)` (presentes em `appendix-c`), e `appendix-d:164` cita `Chao (1984)` omitindo `Chao (1987)` (`06:212`).
2. **Ajustes cirúrgicos em `06-who-is-missing-from-the-table.md`:** Abertura de `:212` precisa explicitar cobertura comparável/simetria para harmonizar com a prova AM–GM de `34:220`; `:192` (`n_eff ≈ 44`) merece nota curta distinguindo deslocamento direcional MSE de variância centrada; `:185` deve restringir $\mathrm{DEFF} \ge 1$ a agrupamento positivo (harmonizando com `appendix-a:187`); e `:206` deve referenciar `Manski (1990)` nos *wide honest bounds*.

### 5. O que Esquecemos ou Ocultamos de Verificar

1. Conectores mais recentes (`tse.rs`, `qsa.rs`, `cgu_emendas.rs`, `cgu_sancoes.rs`, `capag.rs`) e `city_wiki.rs` para eventuais cortes/limiares silenciosos.
2. Paridade completa de `postgres_adapter/` em `bairro_match` e filtragem de `flagged_anomaly`.
3. Fluxo ponta a ponta do `offline-queue.js` / `capiba-federation` para emissão prévia de `eligibility_pass` em zona rural.

---

### Fila de Perguntas `/grill-me` (Capítulo 06)

1. **Truncamento & Semântica Codd (`mapas_culturais.rs`, `pncp.rs`, `cnes.rs`, `comparison_repo.rs`) — `DEC-031`:** **Aprovado para Onda 1** (Codd rigoroso, `exempt_lei_14133_art176`, `is_truncated` + `source_total_records`, fim do zero-coercion).
2. **Anti-Wald (`inep.rs`), resolução sub-municipal (`census_tract`) e filtros do dossiê (`flagged_anomaly_count`, `list_signals`) — `DEC-032`:** **Aprovado para Onda 1**.
3. **Barreira de CPF vs. risco Sybil (`signals.rs`, `auth_repo.rs`) — `DEC-033`:** **Aprovado** (relato mediado institucional anti-Sybil na Parte IV + *frame-exclusion note* já na Onda 1).
4. **Guarda de captura-recaptura no Capiba + lote Cap. 06 no `stochology` — `DEC-034`:** **Aprovado para Onda 1 + lote Parte I**.

---

## Capítulo 07 — When the Measure Becomes the Goal (`07-when-the-measure-becomes-the-goal.md`)

**Status:** `fechado` (`DEC-035`..`DEC-038` aprovados para Onda 1, Parte IV e lote Parte I)  
**Fontes do Swarm & DeepSeek:** `#99` (`stoch-reader`), `#100` (`capiba-architect`), parecer `deepseek-flash`.

### 1. O que Aprendemos / O que Ressoado no Capiba

1. **Desacoplamento parcial da listagem de placares (`reputation_repo.rs:1001-1034`, `web/js/reputation.js:135-168`):** `diagnostic_priority_key` ordena por prioridade diagnóstica, sem ranking percentual competitivo na lista.
2. **Anti-bode-expiatório estrutural (`routes/signals.rs:492-515`):** Impede responsabilização simplista de servidores da ponta quando `v_struct >= v_op`.
3. **`Bitemporal::responsibility` (`capiba-stoch/src/math/governance.rs:13-53`, `iceberg.rs:758-763,991-994`) e `EquivocationCertificate` (`capital_repo.rs:888-928`).**

### 2. O que NÃO Cabe no Capiba

1. **Gamificação, bônus ou ligas competitivas entre prefeituras (`07:166,201`):** Métricas devem permanecer diagnósticas/retrospectivas (`07:217`).
2. **Loop performativo fechado ajustando limiares sancionatórios em tempo real.**
3. **Murphy Brier (`BS = REL - RES + UNC`) / CORP-PAV aplicado a índices normativos determinísticos (IDEB/LOA/Leontief):** Cabe apenas sobre classificadores ou alertas probabilísticos binários no Lake.

### 3. O que Podemos Avançar (e Podar) no Capiba — Síntese Tri-Família (Visão Lake Enriquecido)

1. **P0 Crítico — Quebra Sybil completa nos quóruns cidadãos (1 único CPF fabrica qualquer quórum!):**
   - `auth_repo.rs:30,1450-1465` permite até **`16` passes efêmeros/dia por conta CPF** sem nullifier escopado por alvo (`(account_id, target_kind, target_id, action_kind)`): 1 CPF corrobora 3× (`alert_ready`), confirma 3× (`resolved_confirmed`) ou sela 2× `regular_verified` em S3\*.
   - `routes/capital.rs:197-297` e `capital_repo.rs:669-731` validam passe/sessão só para o chamador principal e aceitam `body.quorum_witnesses` só com Ed25519 local (**1 POST com 2 chaves inventadas sela contrato S3\***).
   - `routes/signals.rs:1087-1119` (ramo de sessão em atestação) aceita qualquer `actor_pubkey_hex` do cliente sem vínculo ao `citizen.id`, e `algedonia_repo.rs:1669` compara hash efêmero contra `reporter_hash` (`acct:{id}`), permitindo auto-confirmação do autor.
   - *Ajuste adversarial (`deepseek-flash`):* Manter `reporter_pseudonym_hash` estável para detecção de rajada (`DEC-028`) e adicionar **`action_nullifier` paralelo** escopado ao alvo com índice `UNIQUE` em SQLite + Postgres para unicidade de voto/atestação.
2. **P0/P1 — *Threshold bunching* (`07:213`), *boilerplate* institucional e rota de quarentena OSC:**
   - Cortes públicos determinísticos (`0,5% LOA` em `R$ 50k..500k`, `60%` pago, `15%` aditivo, `80%` `EquivocationCertificate`) e `map-br.js:246-308` convidam fracionamento sem *spot-checks* aleatórios nem agregação `(contractor_cnpj, authority_unit_id, policy_domain_code, fiscal_year)` / métrica de *bunching* no Lake.
   - `algedonia_repo.rs:1054-1125` aceita `authority_response` *boilerplate* sem `evidence_hash` obrigatório, cravando `response_integrity_ppm = 100%` e fechando TTR; e `lib.rs:155-157` não expõe rota HTTP para `vote_osc_quarantine` / `vote_osc_rehab_advance`.
3. **P1 — Linha de frente (`07:208`), *k*-anonimato e calibração no Lake:**
   - `algedonia.rs:159-196` dá 200 pts à OSC (`4×` cidadão) e só OSC limpa `flagged_anomaly`; `signals.rs:131` gera `reporter_pseudonym_hash` estático por território (exposição à retaliação em cidades pequenas, onde DeepSeek recomendou *k*-anonimato na exibição pública mantendo o hash internamente para `DEC-028`); `governance::Integrity` e `differential_sign` têm 0 callers e falta calibração Murphy Brier (`REL`/`RES`/`UNC`) sobre alertas binários com *ground truth* real (S3\*/TCE) no Lake.

### 4. O que Questionamos (Incluindo o Próprio `stochology`)

1. **`appendix-d-claim-ledger.md`:** **15/22** fontes citadas no Cap. 07 constam em `appendix-c` mas faltam no Claim Ledger (`Lukács`, `Marx`, `Sartre`, `Manheim & Garrabrant 2018`, `Peters et al. 2016`, `Murphy 1973`, `MacKenzie 2006`, `Holmström & Milgrom 1991`, `Innes 1990`, `Kleinberg & Raghavan 2020`, `Scott 1998`, `Power 1997`, `Klein et al. 2000`, `Lucas 1976`, `Milli et al. 2019`).
2. **Erratas formais e textuais em `07-when-the-measure-becomes-the-goal.md`:** `:207` imprime o símbolo órfão `$q \ge c$` sem definição na Parte I e mistura Murphy Brier (proper scoring rule binária) com auditorias contínuas TAAS/NAEP (`Klein et al. 2000`, `deepseek-flash`); `:168` escreve `Lukács (1923)` vs. `1923/1971` em `appendix-c:647`.

### 5. O que Esquecemos ou Ocultamos de Verificar

1. Paridade exata de `postgres_adapter/` para `quorum_witnesses` e auto-testemunho (validação hoje ocorre nos handlers HTTP comuns em `routes/`).
2. Cadeia de aprovação `verification_status = 'verified'` de `community_orgs` e rastreamento CEIS/CNEP/QSA de empresas "fênix" (*Innes 1990*).

---

### Fila de Perguntas `/grill-me` (Capítulo 07)

1. **Quebra Sybil (`auth_repo.rs:1450`, `routes/capital.rs`, `routes/signals.rs`) — `DEC-035`:** **Aprovado para Onda 1** (arquitetura de duplo papel: `action_nullifier` paralelo + validação por testemunha em `quorum_witnesses` + vínculo de chave na sessão, preservando `DEC-028`).
2. **Anti-*bunching* S3\*, anti-*boilerplate* em `authority_response` e rota HTTP de quarentena OSC — `DEC-036`:** **Aprovado para Onda 1**.
3. **Linha de frente (limpeza de `flagged_anomaly`, *k*-anonimato público, custódia na Parte IV) e calibração Murphy Brier no Lake — `DEC-037`:** **Aprovado para Onda 1 / Parte IV**.
4. **Lote Cap. 07 no `stochology` (`15` entradas no ledger, `$q \ge c$`, Murphy/TAAS `:207`, `Lukács :168`) — `DEC-038`:** **Enfileirado para o lote da Parte I**.

---

## Capítulo 08 — Three Things You Can't Trade + Conclusão da Parte I (`08-three-things-you-cant-trade.md` + `part-i-conclusion.md`)

**Status:** `fechado` (`DEC-039`..`DEC-042` aprovados para Onda 1 e lote Parte I — **Parte I 100% concluída!**)  
**Fontes do Swarm & DeepSeek:** `#102` (`stoch-reader`), `#103` (`capiba-architect`), parecer `deepseek-flash`.

### 1. O que Aprendemos / O que Ressoado no Capiba

1. **Agregação não-compensatória por Leontief (`reputation.rs:218-248,449-487`, `iceberg.rs:718-737`):** Expõe `binding_axis`, `spread_ppm` e `degraded_non_binding_axes`, evitando mascaramento por média.
2. **Co-diagnóstico vital × opacidade (`reputation.rs:489-499`) e trava física direta (`algedonia.rs:72-108`):** `evaluate_vital_halt` age diretamente por `TTS < TTR` sem depender do mínimo composto.
3. **Contrato Lakehouse e fontes estruturais já presentes (`disclosure.rs:260-263`, `capag.rs:338-344`, `ipea_inpe.rs:41-47`):** Slot `theta_basin` e conectores CAPAG / BDQueimadas (`1.832` muns) já existem no ETL.

### 2. O que NÃO Cabe no Capiba

1. **Colapsar $\Theta_{\mathrm{basin}}$ como 4º eixo dentro de `min(S_epi, S_vital, S_gov)` (`08:224`, `part-i-conclusion.md:15`):** Deve operar em paralelo no par co-diagnóstico $\mathcal{D}_{\mathrm{diag}} = (M_{\mathrm{Leontief}}, \Theta_{\mathrm{basin}})$.
2. **Usar `M_Leontief` retrospectivo como gatilho operacional ao vivo (`08:224,228`):** Evitar a paralisia de Harsanyi vinculando travas ao vivo exclusivamente a pisos físicos/arquivísticos específicos.
3. **Régua linear única para cidades de `900` hab. e metrópoles de `11,4M` (`Haldane & Madouros 2012`, `08:228`).**

### 3. O que Podemos Avançar (e Podar) no Capiba — Síntese Tri-Família (Visão Lake Enriquecido)

1. **P0 Crítico — $\Theta_{\mathrm{basin}}$ hoje é alias degenerado de `M_Leontief` (`lakehouse_sync.rs:670-721`, `routes/federation.rs:803-808`):**
   - `lakehouse_sync.rs:670,721` copia `s.leontief_floor_ppm` dentro de `theta_basin_ppm`, e `routes/federation.rs:803-808` grava `epi.min(vital).min(gov)` em `theta_basin` (e `federation.js:87` envia `null`), degenerando $(M_{\mathrm{Leontief}}, \Theta_{\mathrm{basin}})$ em `(M, M)` sem medir transbordamentos (`inpe_bdqueimadas`, sobrecarga regional SUS/saneamento). Embora `SilverRow` já aceite `CoddMetricCell { value_i64: None, codd_tag: 1 }`, testes de contrato em `federation.rs`/`iceberg.rs` devem ser validados ao passar `Score::Missing` / `ApplicableUnknown` (`deepseek-flash`).
2. **P0 Crítico — Vazamento de `M_Leontief` para `AlgedonicHalt` ao vivo (`reputation_repo.rs:868-870`, `iceberg.rs:773-774`):**
   - `reputation_repo.rs:868-870` dispara `RegimeTag::AlgedonicHalt` diretamente para `reputation.verdict == "collapse"` retrospectivo (violando diretamente `08:224`), e `iceberg.rs:773-774` aciona alertas de `s_vital_ppm`/`s_gov_ppm < 500_000`.
3. **P1 — Comparabilidade entre eixos (`Sen 1985`), duplo eixo `Haldane–Madouros` e sobreposição `08:232`:**
   - Normalizações arbitrárias (`IDEB/10.0`, mortalidade `40‰`, `25 CNES/100k`, `pncp` binário) sequestram o `binding_axis`. Acolhendo o alerta do DeepSeek contra relativização cega que mascara déficit absoluto em cidades pequenas, adotar **duplo eixo** (cobertura absoluta mínima + capacidade ponderada por `QT_MAT_BAS`/leitos/ESF e meta IDEB INEP) e, sob intervalos sobrepostos/escalas incompatíveis (`08:232`), propagar `[min lo_k, min hi_k]` com **`binding_axis_inconclusive = true`** + lista de eixos empatados + checagem independente de cada piso (sem paralisar ação útil).
4. **P1 — Restrição orçamentária branda (`Kornai 1986`) e escala ordinal em `capag.rs:61-74`:**
   - `capag_grade_to_score` converte nota **ordinal** `A/B/C/D` em `4.0..1.0` (`nota_1_4`) sem guarda `ScaleKind::Ordinal`; e CAPAG (liquidez/poupança) + razão `(emendas+transferências)/RCL` não integram o diagnóstico estrutural de solvência.

### 4. O que Questionamos (Incluindo o Próprio `stochology`)

1. **`appendix-d-claim-ledger.md`:** `part-i-conclusion.md` tem zero citações faltantes, mas `08` tem **5/13** fontes ausentes no Claim Ledger (`Georgescu-Roegen 1971`, além das 4 reincidentes `Canguilhem 1943/1966`, `Holling 1973`, `Innes 1990`, `Holmström & Milgrom 1991`).
2. **Contradição local `08:228` vs `:232` (`#102` + `deepseek-flash`):** `:228` exige bandas simultâneas para o `min`, mas `:232` combina intervalos marginais `[0.4, 0.7]`, `[0.2, 0.5]`, `[0.6, 0.8]` sem ressalvar que a combinação requer bandas conjuntas/simultâneas (além da alta densidade conceitual em `:224`). *(A reconciliação formal de `DEC-004` segue formalmente mantida para o Cap. 41.)*

### 5. O que Esquecemos ou Ocultamos de Verificar

1. Empacotamento ABI de `theta_basin` em `crates/capiba-wasm/src/lib.rs` e `web/js/wasm-verifier.js`.
2. Existência de tabelas/bases de Regiões de Saúde (CIR/DataSUS) ou bacias hidrográficas (ANA) para acoplamento espacial fino de $\Theta_{\mathrm{basin}}$.

---

### Fila de Perguntas `/grill-me` (Capítulo 08)

1. **Desaliar `theta_basin_ppm` e iniciar $\Theta_{\mathrm{basin}}$ regional no Lake — `DEC-039`:** **Aprovado para Onda 1**.
2. **Separar `AlgedonicHalt` ao vivo de `M_Leontief` retrospectivo + `capag.rs` ordinal / `Kornai 1986` — `DEC-040`:** **Aprovado para Onda 1**.
3. **Duplo eixo `Haldane–Madouros`, comparabilidade `Sen 1985` e flag `binding_axis_inconclusive = true` (`08:232`) — `DEC-041`:** **Aprovado para Onda 1**.
4. **Lote Cap. 08 no `stochology` (`Georgescu-Roegen 1971`, `:232` bandas simultâneas, `DEC-004` mantido no Cap. 41) — `DEC-042`:** **Enfileirado para o lote da Parte I**.

---

### 6. Recibo de Execução e Verificação — Onda 1A (`capiba` `main`: `87d22a8`, `02a255b`)
- **Onda 1A (`DEC-010`, `DEC-011`, `DEC-012`):** implementada por `wave1a-capiba` (`89e01ca`), refinada após auditoria adversarial **DeepSeek (`task-725`) × `cross-verifier` (`#72`)** em `11ff7a3` (corrigindo badge de `facility`/`mandate`/`contractor` em `web/js/reputation.js`, texto de `harness.rs` quando `signals_count > 0`, formatação ordinal de `algedonic_score` via `web/js/format.js`, alinhamento `interior_ppm = 500_000` e `anchors_configured == 0` em `routes/federation.rs`, query de `fiscal_year` LOA e busca condicional em `web/js/capital.js`), e integrada em `main` (`87d22a8`, `02a255b`).
- **Verificações em `main` pós-merge:**
  - `node --check web/js/*.js` → `exit 0`.
  - `cargo clippy --workspace --all-targets -- -D warnings` → `exit 0`.
  - `cargo test --workspace -- --test-threads=2` → `exit 0` (`capiba-core`: `28 passed`, `capiba-etl`: `47 passed`, `capiba-federation`: `1+8+10 passed`, `capiba-lakehouse`: `8 passed`, `capiba-stoch`: `79+8 passed`, `capiba-api`: `23+2` unit + todas suítes de integração verdes com apenas `#[ignore]` pré-existentes).
  - `CAPIBA_REQUIRE_PG_TESTS=1 cargo test -p capiba-store --features postgres --lib -- --test-threads=2` contra `postgres:16-alpine` efêmero (`capiba` + `capiba_identity`) → **`40 passed; 0 failed`**; container removido e `docker ps -a` vazio; `stochology` intacto em disco.

### 7. Recibo de Execução e Verificação — Lote Parte I no `stochology` (`main`: `4de08ef7`, zero push)
- **Escopo executado (`DEC-018`, `DEC-022`, `DEC-026`, `DEC-030`, `DEC-034`, `DEC-038`, `DEC-042`):** `8` arquivos em `/home/silvano-neto/Documents/stochology/book-src/` (`02`–`08` + `appendix-d-claim-ledger.md`), com verificação primária prévia de `Croushore & Stark (2001)` (Philadelphia Fed WP 99-4 confirmando *"consumption change nearly 5 percentage points"*, mantendo `05:164` intacto e precisando `appendix-d:183`), `3` atualizações e `35` novas entradas qualitativas verificadas contra `appendix-c-sources.md` no `appendix-d-claim-ledger.md` (`+56/-21` linhas).
- **Oráculos de CI & Hooks executados após a edição final:**
  - `python3 .agents/scripts/check_style_and_citations.py` → `PASS` (`0` bloqueios; `141` arquivos; `174` DOIs / `94` arXiv).
  - `python3 .agents/scripts/check_crossrefs.py` → `PASS` (`129` arquivos; `0` referências fora de faixa).
  - `python3 .agents/scripts/check_notation.py` → `PASS` (`129` arquivos; `0` drifts bloqueantes).
  - `python3 .agents/scripts/check_symbolic_math.py` → `PASS` (`13/13` provas).
  - `python3 .agents/scripts/check_graphs.py` → `PASS` (`0` defeitos bloqueantes).
  - `python3 .agents/scripts/check_custody_provenance.py --staged --strict-bloat --markdown` → `PASS` (`Bloat Alert: False`, `appendix-d`: `+913w` / `wd+918w < 1000`).
  - `pre-commit` completo no `git commit` (`4de08ef7`, local, zero `git push`) → todos os hooks verdes (`trim trailing`, `end-of-file`, `mixed line ending`, `rumdl fmt`, `style-hygiene`, `structure.py`, `crossrefs`, `graphs`, `notation`, `symbolic-math`, `custody-bloat`).

### 8. Recibo de Execução e Verificação — Onda 1B-1 (`capiba` `main`: `7b0d4d4`, zero push)
- **Escopo executado (`12` arquivos; zero conflito com os conectores do 2º swarm em `3ce112d`):**
  - `crates/capiba-core/src/{reputation.rs, algedonia.rs, capital.rs, civic_stoch.rs}` (`DEC-014`, `017`, `021`, `029`, `034`, `036`, `037`, `041`);
  - `crates/capiba-federation/src/solar.rs` (`DEC-020`: debounce de 2 leituras consecutivas + trava de histerese Schmitt abaixo de `lvd_recover`);
  - `crates/capiba-api/src/{sync.rs, harness.rs, routes/federation.rs}` + `crates/capiba-api/tests/cybernetics_multi_instance.rs` (`DEC-016`, `019`, `020`, `025`, `039`);
  - `crates/capiba-store/src/{ports.rs, sqlite_adapter.rs, postgres_adapter/signals.rs}` (`DEC-016`, `019`, `021`).
- **Revisão Adversarial Tri-Família (`DEC-006`) sobre `wave1b1.diff`:**
  - `deepseek-flash` + `@cross-verifier` (`#105`): detectaram **1 P0** (`harness.rs:767` contornando guarda `n < 5`), **4 P1** (`response_under_review` / SLA rotineiro em `harness.rs` + `sqlite_adapter.rs` + `signals.rs`, saída de histerese em `solar.rs`, deduplicação `MIN(ae.created_at)` + exclusão `flagged_anomaly` + formato RFC3339 em SQLite/PG, `checked_mul` + cobertura total em `civic_stoch.rs`) e **1 nota P2** (`web/js/federation.js:81`, reservada à Onda 1D). Todos os achados P0/P1 foram corrigidos e re-testados antes do commit `7b0d4d4`.
- **Verificações em `main` pós-correções (`DEC-007`):**
  - `cargo clippy --workspace --all-targets -- -D warnings` → `exit 0`.
  - `cargo test --workspace -- --test-threads=2` → `exit 0` (todos os crates + suítes E2E/integração incluindo `e2e_brasil` `10/10`, `cybernetics_multi_instance` `4/4`, `capiba-wasm` `10+19`, doctests).
  - `CAPIBA_REQUIRE_PG_TESTS=1 cargo test -p capiba-store --features postgres --lib -- --test-threads=2` (`postgres:16-alpine` efêmero `capiba` + `capiba_identity`) → **`40 passed; 0 failed`** (`docker rm -f capiba-pg-1b1`, `docker ps -a` vazio).
  - `cargo check -p capiba-wasm --target wasm32-unknown-unknown` → `exit 0`.

### 9. Recibo de Execução e Verificação — Onda 1B-2a (`capiba` `main`: `eef20ab`, zero push)
- **Escopo executado (`33` arquivos; zero conflito com os conectores do 2º swarm em `f8b5235`):**
  - **Schemas & Migrações (`sql/schema.sql`, `sql/schema_postgres.sql`, `crates/capiba-store/src/db.rs`):** adicionados `action_nullifier` + índices parciais `UNIQUE ... WHERE action_nullifier IS NOT NULL` em `signal_corroborations`, `signal_community_attestations` e `s3star_witness_attestations` (espelhados em `schema.sql` com guarda pré-`SCHEMA_SQL` `ensure_pre_schema_nullifier_columns` para bancos legados); adicionados `author_corroborate_nullifier` e `author_attest_nullifier` em `algedonic_signals`; criada tabela `osc_rehab_vote_nullifiers`; adicionado `response_kind` (`'protocol_only' | 'substantive_response'`) com `CHECK` idempotente em `authority_events`.
  - **Criptografia, Identidade & Portas (`pqc.rs`, `auth_repo.rs`, `ports.rs`, `sqlite_adapter.rs`, `postgres_adapter/{mod,identity}.rs`, `conformance.rs`, `state.rs`):** `derive_action_nullifier_with_pepper` (`CAPIBA_NULLIFIER_SECRET`), selagem autenticada desenlaçável `seal_account_handle_with_pepper` / `unseal_account_handle_with_pepper` (`author_handle_sealed` coberto nas mensagens assinadas `v1` e `v2` do `TerritorialEligibilityPass` + `normalize_action_scope` sem `|` nem caracteres de controle), e porta `RehabGovernancePort` com `action_nullifier`.
  - **Regras Anti-Sybil, Rajada, QSA, Anti-Boilerplate & Sync S2 (`algedonia_repo.rs`, `capital_repo.rs`, `reputation_repo.rs`, `territory_repo.rs`, `federation_sync_repo.rs`, `postgres_adapter/{signals,capital,territory,vault_notif_fed}.rs`):**
    - `DEC-035`: `witness_issuer_bytes` em `cross_witness_reconcile` (detectando equivocação entre lados opostos mesmo sob rotação de chave efêmera), guarda pré-`DO UPDATE` em `s3star_witness_attestations`, e bloqueio de auto-corroboração/auto-testemunho pelo nulificador do autor inclusive entre modos distintos e réplicas S2.
    - `DEC-028`: detecção de rajada multi-relator `(cnt >= 5 && distinct_reporters >= 3) || same_reporter_cnt >= 5` e QSA agrupado por `(norm_name, partner_doc_hash)` com `match_confidence` e teto `medium` para `name_only` + iteração por todos os grupos em `potential_mandate_homonymy_review`.
    - `DEC-036`: `protocol_only` sem avanço de tier nem contagem de latência/reputação (`get_survival_clock_inputs`, `capital_repo`, `reputation_repo`, `territory`, e sync S2 via `resolve_federated_response_kind`), além de rotas `POST /api/community-orgs/{org_id}/quarantine-vote` e `rehab-vote` protegidas por `osc_rehab_vote_nullifiers`.
  - **API & Testes (`crates/capiba-api/src/{dto,lib,security,state}.rs`, `routes/{auth,capital,signals,territories}.rs`, `lib.rs` / `federation_sync_repo.rs` / `community_quorum_delta_status_zero.rs` / `cybernetics_multi_instance.rs`):** extração de `resolve_citizen_corroborate_actor`, falha fechada (`401`) na verificação/deselagem de `author_handle_sealed`, rejeição `400` para contradição `response_kind` × `evidence_hash`, bloqueio de lote cidadão `quorum_witnesses`, e cobertura de regressão completa.
- **Revisão Adversarial Tri-Família (`DEC-006`) sobre `wave1b2a.diff`:**
  - Rodada 1 (`deepseek-flash` + `@cross-verifier #107`): detectaram **2 P0** (`cross_witness_reconcile` usando `actor_pubkey_hex` vs `action_nullifier` em lados opostos; bypass pass->pass / cross-mode de auto-corroboração e `DO UPDATE` S3*) e **4 P1** (`derive_action_nullifier` por nó sem pepper compartilhado; impersonação de `voter_org_id` em OSC; sync S2 omitindo `response_kind` e `action_nullifier`; índices parciais ausentes de `sql/schema.sql` e `response_kind` discrepante).
  - Rodada 2 (`deepseek-flash` `[PASS]` + `@cross-verifier #109`): `deepseek-flash` apontou P2 válido de divergência de pepper em `me_too_handler` (unificado em `resolve_citizen_corroborate_actor`); `@cross-verifier #109` detectou **1 P0** (`author_handle_sealed` fora da assinatura do passe e opcional em `/api/signals`) e **1 P1** (`FederatedSignalRecord` sem `author_corroborate_nullifier`/`author_attest_nullifier`).
  - Rodada 3 final (`deepseek-flash` + `@cross-verifier #111`): ambos aprovaram **`[PASS]` (`0 P0`, `0 P1`)**.
- **Verificações em `main` pós-última edição (`DEC-007`):**
  - `cargo clippy --workspace --all-targets -- -D warnings` → `exit 0`.
  - `cargo test --workspace -- --test-threads=2` → `exit 0` (todos os crates, testes de integração/E2E e doctests sem falhas).
  - `CAPIBA_REQUIRE_PG_TESTS=1 cargo test -p capiba-store --features postgres --lib -- --test-threads=2` (`postgres:16-alpine` efêmero `capiba` + `capiba_identity`) → **`43 passed; 0 failed`** (`docker rm -f capiba-pg-1b2a`, `docker ps -a` vazio).
  - `cargo check -p capiba-wasm --target wasm32-unknown-unknown` → `exit 0`.

### 10. Entrega da Onda 1B-2b (Store / API / Paridade Postgres / Núcleo `DEC-041`)

Concluída e commitada localmente em `main` no commit [`beb72a0`](file:///home/silvano-neto/Documents/capiba/crates/capiba-store/src/official_index.rs) (`22 files changed, 2939 insertions(+), 596 deletions(-)`; patch puro extraído em worktree isolado para não mesclar alterações concorrentes da frente PEP) cobrindo integralmente o recorte Store/API/Core da Fase 1 (`DEC-014`, `DEC-015`, `DEC-023`, `DEC-027`, `DEC-029`, `DEC-031(c)+(d)`, `DEC-032(b)+(c)`, `DEC-037(b)`, `DEC-040(a)+(b)` e `DEC-041`):

- **Núcleo e Índice Oficial ([reputation.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-core/src/reputation.rs), [official_index.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-store/src/official_index.rs)):**
  - `DEC-014` & `DEC-027`: `worst_loa_function` por função da LOA, regra material `>= 5%` (`compute_loa_material_floor`), propagação de `budget_basis` (`loa_authorized` | `dca_committed`), `reference_period` e `is_provisional` em SQLite e Postgres ([capital_repo.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-store/src/capital_repo.rs), [capital.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-store/src/postgres_adapter/capital.rs)).
  - `DEC-041`: âncora normativa do IDEB (`PNE_IDEB_ANOS_INICIAIS_TARGET_X10 = 60`, `PNE_IDEB_ANOS_FINAIS_TARGET_X10 = 55`) ou meta municipal válida (`>= 10_000`, rejeitando metas `< 1.0`) com `ideb_anchor_basis` por etapa (`inep_municipal_target` | `pne_meta_7_national` | `mixed_municipal_and_pne_meta_7`); exposição de contagens absolutas (`population_total`, `cnes_facilities_n`, etc.), `indicator_vintages`, `low_stability_flags`, e `evaluate_triad_bands` (`binding_axis_inconclusive`, `tied_or_overlapping_axes`, `independently_breached_axes`).
  - `DEC-031(c)` & `DEC-040(b)`: guarda de truncamento (`truncated_sources`), bloqueio de `pncp_transparency_ppm` / taxas per-capita e dedução de fontes truncadas do numerador de cobertura; `structural_vulnerability_lower_bound` + `estimator_kind` determinísticos; solvência CAPAG estritamente ordinal discreta (`40_000 | 30_000 | 20_000 | 10_000` sem arredondamento nem média cardinal) + razão `(emendas+transferências)/RCL`.
- **Estado, Comparação Municipal, Mandatos e Dossiê ([comparison_repo.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-store/src/comparison_repo.rs), [reputation_repo.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-store/src/reputation_repo.rs), [algedonia_repo.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-store/src/algedonia_repo.rs), [territory_repo.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-store/src/territory_repo.rs), [territory.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-store/src/postgres_adapter/territory.rs)):**
  - `DEC-015` & `DEC-031(d)`: `StateMetricSummaryOut` com mediana, amplitude, extremos, média simples e média ponderada por população (`population_weighted_n`), rótulos Codd de status em 6 estados e campos Codd completos em `MunicipalityComparisonItem` (SQLite + Postgres).
  - `DEC-023`: janelas temporais `[term_start, min(term_end, now)]`, `MetricTimeWindow` e `aggregate_reputation_inputs` compartilhados entre SQLite e Postgres (isolando `resolved_confirmed` pós-termo, `sla_due_at`, `authority_events.created_at` e timestamps não parseáveis `resolved_upd_unparseable` / `excluded_unparseable_signals`), `LEFT JOIN` para `primary_authority_unit_id` com exclusão de `reference_only` e `flagged_anomaly`, e filtro explícito `mandate_status` (`active | ended | suspended | all`).
  - `DEC-032(b)+(c)`, `DEC-037(b)`, `DEC-040(a)`: `list_signals_page_filtered` / `pg_list_signals_page_filtered` filtrando `flagged_anomaly` antes de `LIMIT 50` no dossiê, `flagged_anomaly_count`, `data_resolution_note`, paginação `/api/signals` com `X-Total-Count`/`X-Next-Cursor`, separação de `RegimeTag::AlgedonicHalt` para violações físicas/de canal (`routes/reputation.rs`), e verificação de ausência de `reporter_pseudonym_hash` / nulificadores em `audit_ledger` e DTOs públicos ([codd_and_leontief_reputation.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-api/tests/codd_and_leontief_reputation.rs)).
- **Revisão Adversarial Tri-Família (`DEC-006`) e Verificações pós-última edição (`DEC-007`):**
  - Rodada 1: `@cross-verifier #113` (`[BLOCK]`: 3 `P1` + 2 `P2`) e `deepseek-flash` (`[BLOCK]`). Remediados integralmente em SQLite e Postgres com novos testes (`wave1b2b_round1_epistemic_and_mandate_window_guards` + PG).
  - Rodada 2 / 2b: `@cross-verifier #115` (`[PASS]`, `0 P0`, `0 P1`) e `deepseek-flash` (`task-3230` apontou edge case Codd válido em `updated_at` corrompido dentro de janela de mandato); corrigido em `reputation_repo.rs::aggregate_reputation_inputs` (inclusive rejeição estrita de `sla_due_at` não parseável). Confirmado em Rodada 2b com **`[PASS]`** de ambos (`deepseek-flash task-3273` + `@cross-verifier #117`).
  - Executado no worktree isolado `/tmp/capiba-wave1b2b-verify` após última edição:
    - `cargo clippy --workspace --all-targets -- -D warnings` → `exit 0`.
    - `cargo test --workspace -- --test-threads=2` (`task-3255`) → **`409 passed, 0 failed, 2 ignored`** (`live_sovereign_proxy_parses_real_cities_without_false_positives` e `enrich_real_jatauba_local_db`).
    - `cargo check -p capiba-wasm --target wasm32-unknown-unknown` → `exit 0`.
    - `CAPIBA_TEST_POSTGRES_URL=... cargo test -p capiba-store --features postgres -- --test-threads=1` (`task-3259`, `postgres:16-alpine` efêmero `capiba-pg-1b2b`) → **`45 passed, 0 failed`** (`docker rm -f`, `docker ps -a` vazio).

### 11. Entrega da Onda 1C (Lakehouse / `lakehouse_sync` / Rotas Ouro / Diagnósticos S3\*)

Concluída e commitada localmente em `main` no commit [`dc7d531`](file:///home/silvano-neto/Documents/capiba/crates/capiba-lakehouse/src/diagnostics.rs) (`8 files changed, 2143 insertions(+), 235 deletions(-)`; sem mesclar `connectors/` nem alterações concorrentes da frente PEP) cobrindo `DEC-021`, `DEC-024`, `DEC-029`, `DEC-036(a)`, `DEC-037(c)`, `DEC-039(b)` e `DEC-040(a)`:

- **Diagnósticos Ouro S3\* & Murphy Brier ([diagnostics.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-lakehouse/src/diagnostics.rs), [lib.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-lakehouse/src/lib.rs)):**
  - `DEC-036(a)`: `select_below_threshold_spot_checks` delegado integralmente a `capiba_core::capital::{DEFAULT_S3STAR_SPOT_CHECK_RATE_PPM, is_s3star_random_spot_check}` (`50_000` ppm = 5%, zero float, invariante `assert_eq!(hex.len(), 64)` ativo em release); `detect_contract_splitting` documentado no exercício financeiro da Lei 14.133/2021 art. 75 §1º I; `compute_threshold_bunching` com quórum Codd `BUNCHING_MIN_QUORUM = 5` e contadores de independência (`distinct_territories_n`, `distinct_contractors_n`, `single_entity_concentration_warning`).
  - `DEC-037(c)`: `compute_murphy_brier` em aritmética inteira exata ppm (`RES` escalado antes de dividir por `n_k`, guarda `n_k <= 0`, `rounding_residual_ppm`, metadado descritivo `binary_alert_regime`, validado em `N=3`, `N=7` primo/assimétrico, FP-only e FN-only) e `save_gold_diagnostics_report` com histórico imutável em `warehouse/capiba/gold_diagnostics/epochs/{epoch}_{sha12}.json` + `rename` atômico para `latest.json`.
- **Iceberg, Bitemporalidade, Parquet & Read-Safety ([iceberg.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-lakehouse/src/iceberg.rs), [iceberg_parquet.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-lakehouse/src/iceberg_parquet.rs)):**
  - `SilverRow::OfficialIndicator` (`reserve_known`, `is_provisional`, `reference_period`, `population_n`, `n_obs`), `SilverRow::ContractPncp` (`authority_unit_id`), `TrajectoryPoint` (`reserve_known`, `bitemporal_ex_ante_ppm`, `bitemporal_kairos_ppm`, `bitemporal_ex_post_ppm` + `terminal_reserve_i64 = None` quando desconhecido) e espelhamento nos schemas Arrow/Parquet.
  - `compute_gold_snapshots_sync` 100% *read-only* (leitura de eixos correntes via `latest_year` sem envenenamento por `Score::Missing` longitudinal, `ex_post_min` restrito ao `latest_year` e `gov_alert` separado de algedonia em S5); `save_gold_snapshots_json` atômico no ETL; `overwrite_silver_partitions_sync` consolidado com *time-travel* em `read_table_rows`.
- **ETL & API somente leitura ([lakehouse_sync.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/lakehouse_sync.rs), [lib.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-api/src/lib.rs), [lakehouse.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-api/src/routes/lakehouse.rs), [lakehouse_and_vector_harness.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-api/tests/lakehouse_and_vector_harness.rs)):**
  - Composição *as-of* `y <= yr` em `compute_year_axes`, remoção de `LIMIT 300` (`DEFAULT_SYNC_SNAPSHOT_LIMIT = 5_600`, clamp `1..=10_000` com `NOT EXISTS`), Eixo Bronze `"A"` real para `budget_execution_loa`, `public_contracts` e `QsaRelations`, $\Theta_{\mathrm{basin}}$ real com `queimadas_risco_fogo_medio` (`ipea_inpe.rs`) e mediana *leave-one-out* estritamente municipal (`>= 3` municípios na UF), calibração binária ex-ante S3\* em paridade SQL exata com `capital_repo.rs` + `s.created_at <= f.created_at`, e novas rotas `GET /api/lakehouse/snapshots`, `GET /api/lakehouse/trajectories/{territory_id}` (`400`/`404`) e `GET /api/lakehouse/diagnostics`.
- **Revisão Adversarial Tri-Família (`DEC-006`) e Verificações no worktree `/tmp/capiba-wave1c-verify` (`DEC-007`):**
  - Rodadas 1–3 (`#119` → `#121` → `#123` `[PASS]` em `@cross-verifier`; `task-3428` → `task-3555` → `task-3626` em `deepseek-flash`): corrigidos envenenamento `Score::Missing` no fold multi-ano, escrita em disco na rota pública, isolamento municipal/INPE de $\Theta_{\mathrm{basin}}$, Codd `reserve_known`/`ex_post_min`/Eixo Bronze `"A"`, truncamento `resolution_ppm` em Murphy, paridade SQL `cal_rows` com fronteira ex-ante e cobertura binária isolada FP/FN.
  - Rodada 4 final: **`[PASS]`** de ambos (`deepseek-flash` `0 P0, 0 P1` e `@cross-verifier #125` `0 P0, 0 P1, 0 P2`).
  - Executado no snapshot final exato em `/tmp/capiba-wave1c-verify`:
    - `cargo clippy --workspace --all-targets -- -D warnings` → `exit 0`.
    - `cargo test --workspace -- --test-threads=2` → **48 suítes, `415 passed, 0 failed, 2 ignored`** (`live_sovereign_proxy_parses_real_cities_without_false_positives` e `enrich_real_jatauba_local_db`).
    - `cargo check -p capiba-wasm --target wasm32-unknown-unknown` → `exit 0`.
    - PostgreSQL 16 (`CAPIBA_REQUIRE_PG_TESTS=1`, `postgres:16-alpine` efêmero `capiba-pg-1c` com `capiba_test` + `capiba_id_test`): `capiba-etl --features postgres lakehouse_sync::tests::postgres_sync_lakehouse_from_db_works` (`1 passed; 0 failed`) + `capiba-store --features postgres` (`45 passed; 0 failed; 0 ignored`), `docker ps -a` vazio.


---

### 12. Recibo de Execução e Verificação — Onda 1D (`capiba` `main`: `04273f8`, zero push)
- **Escopo executado (`9` arquivos de Web UI & contrato; zero conflito com `connectors/` ou com hunks PEP — inclusive linha `252` `reporter_pep_declared` de `web/js/signals.js` preservada fora do stage/commit):**
  - **Fila DTN Vital ([offline-queue.js](file:///home/silvano-neto/Documents/capiba/web/offline-queue.js), [signals.js](file:///home/silvano-neto/Documents/capiba/web/js/signals.js)):** `DEC-021` — remoção integral de rótulos `"Kingman"` na UI em favor de fila DTN vital, `queue_pressure_level` e `occupancy_label` (`len/64`), mantendo leitura retrocompatível de `stats.kingman_pressure_level`.
  - **Paridade WASM ABI & Barreira Absorvente ([wasm-verifier.js](file:///home/silvano-neto/Documents/capiba/web/js/wasm-verifier.js), [federation.js](file:///home/silvano-neto/Documents/capiba/web/js/federation.js), [territory.js](file:///home/silvano-neto/Documents/capiba/web/js/territory.js)):** `DEC-021`, `DEC-024`, `DEC-025`, `DEC-029` — remoção do fallback sintético `nEff=1000n` (`0n` fail-closed em `jsStepFallback:648`); clamp de `reserve` na faixa assinada `i32` `[-2_147_483_648, 2_147_483_647]` em `normalizeTriples`; envio de `s_vital: pt.absorbed ? null : (pt.s_vital_ppm ?? null)` em trajetórias `/api/lakehouse/trajectories/{id}` (`>= 2` anos reais); e erro explícito quando `trajPoints.length >= 2 && !wasmDiag?.ok` (eliminando o teatro de 1 passo).
  - **Semântica Codd, S3\* & Honestidade Epistêmica ([map-br.js](file:///home/silvano-neto/Documents/capiba/web/js/map-br.js), [reputation.js](file:///home/silvano-neto/Documents/capiba/web/js/reputation.js), [capital.js](file:///home/silvano-neto/Documents/capiba/web/js/capital.js)):**
    - `DEC-014`, `DEC-015`, `DEC-017`, `DEC-023`, `DEC-027`, `DEC-029`, `DEC-031(d)`, `DEC-032(b)+(c)`, `DEC-033`, `DEC-036(a)`, `DEC-037(c)`, `DEC-040(b)`, `DEC-041`: remoção total de `"Chao2"` em `reputation.js`/`map-br.js`/`territory.js`; resumo estadual (mediana, `min..max`, município extremo, média ponderada por população e `n`) e chaves canônicas reais de `territory_data_provenance` (`pncp_contracts`, `ideb_inep`, `ibge_registro_civil_vital`, `sinisa_saneamento_2023`, `siconfi_mun`, `axisBKeys`, etc.) no comparativo; limiar exato `< 45` (`BOUNDARY_THRESHOLD_PPM`) para alerta de colapso em subunidade; filtro inline `mandate_status` (`active|ended|all`); parsing estrito `BigInt` em `computeConcentrationShares` com `omitted_count` para valores inválidos, exibição de proveniência/truncamento `pncp_contracts` e rótulos `(global)` no painel Ouro S3\* (`/api/lakehouse/diagnostics`); acordeão multianual + CAPAG ordinal + nota de cobertura cívica `DEC-033`.
- **Revisão Adversarial Tri-Família (`DEC-006`) e Verificações no worktree `/tmp/capiba-wave1d-verify` (`DEC-007`):**
  - **Rodada 1 (`[FAIL]`):** `@cross-verifier #127` identificou `1 P0` (`s_vital` não nulo em trajetória absorvida + clamp `i32` em `reserve` + falso `"< 2 anos"`), `3 P1` (chaves antigas de `source_statuses` em `map-br.js`, rótulos `"Kingman"` em `signals.js`, limiar `< 50` em `reputation.js`) e `2 P2` (proveniência PNCP + rótulo `(global)` em `capital.js`); `deepseek-flash` identificou coerção float/truncamento silencioso de `NaN` em `computeConcentrationShares`. Todos corrigidos.
  - **Rodada 2 final:** **`[PASS]`** de ambos (`deepseek-flash` `0 P0, 0 P1` + `@cross-verifier #129` `0 P0, 0 P1, 0 P2`).
  - **Checks no snapshot final exato em `/tmp/capiba-wave1d-verify` (`CARGO_BUILD_JOBS=3`, `-- --test-threads=2`):**
    - `node --check` nos 8 arquivos JS → `NODE_SYNTAX_OK` (`exit 0`).
    - `cargo clippy --workspace --all-targets -- -D warnings` → `exit 0`.
    - `cargo test --workspace -- --test-threads=2` → **48 suítes, `429 passed, 0 failed, 2 ignored`** (`live_sovereign_proxy_parses_real_cities_without_false_positives` e `enrich_real_jatauba_local_db`), com `phase4_wasm_parity_kingman_and_pwa_contract = ok`.
    - `cargo check -p capiba-wasm --target wasm32-unknown-unknown` → `exit 0`.
