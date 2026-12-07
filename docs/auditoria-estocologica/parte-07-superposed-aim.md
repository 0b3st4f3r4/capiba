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
