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
