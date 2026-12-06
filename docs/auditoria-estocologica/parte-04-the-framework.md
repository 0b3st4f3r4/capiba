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
