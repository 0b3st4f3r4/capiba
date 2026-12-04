# Arquitetura do Capiba

Documento técnico canônico da arquitetura do **Capiba** — plataforma cívica nacional de inteligência territorial, observabilidade 4D anti-sombra e algedonia antifraude, 100% implementada em **Rust** (edition 2024, `#![forbid(unsafe_code)]` em todo o workspace) e desenhada para operar sobre **todos os 5.571 municípios e 27 Unidades Federativas do Brasil** sob a política de **Zero Dado Sintético em Produção**.

Para o contrato completo das fontes oficiais (6 Eixos A–F) consulte [docs/matriz-dados-nacionais.md](matriz-dados-nacionais.md). Para deploy enxuto em produção, hardening, backups Litestream e auditoria das âncoras Merkle PQC consulte [docs/operacao-e-deploy.md](operacao-e-deploy.md).

---

## 1. Visão Geral e Princípios de Desenho

```mermaid
flowchart LR
    subgraph ETL["1. capiba-etl (Ingestão Oficial Nacional)"]
        PUB["Fontes Oficiais Primárias<br/>IBGE · SICONFI · PNCP · QSA/RFB<br/>TransfereGov · CNES · INEP · SUAS · SIPIA · OSCs · TSE"]
        CON["common/ + connectors/ + national/<br/>Zero Dado Sintético + SHA-256"]
        PUB --> CON
    end

    subgraph CORE["2. capiba-core (#![no_std] / WASM) + capiba-store (SQLite WAL)"]
        TCB["TCB Puro (zero deps · zero float)<br/>RawCpf · RawDeviceCoords · SanitizedSummary<br/>Leontief 4D · 2 Índices · Divergência × Campo · SHA-256"]
        STORE["SQLite WAL (28 tabelas · triggers imutáveis)<br/>Argon2id · Ed25519 + ML-DSA-65 (FIPS 204)"]
        TCB --> STORE
    end

    subgraph API["3. capiba-api (Axum 0.8)"]
        SEC["security.rs<br/>CSP Estrita · HSTS · Rate-Limit"]
        ROUTES["routes/* + scheduler.rs<br/>REST API · Âncoras Merkle · Graceful WAL"]
        SEC --> ROUTES
    end

    subgraph UX["4. PWA Zero-Build (web/)"]
        PWA["Módulos ES Nativos (web/app.js + web/js/*.js)<br/>uf-themes.css (27 UFs) · sw.js (capiba-shell-v27)"]
    end

    CON --> STORE
    STORE --> ROUTES
    ROUTES <--> PWA
```

### Princípios Arquiteturais Invioláveis

- **Segurança por construção**: `#![forbid(unsafe_code)]` em todo o workspace; tipos opacos `RawCpf` e `RawDeviceCoords` sem `Debug`, `Display`, `Clone` ou `Serialize` (verificados por doctests `compile_fail`); `SanitizedSummary` com construtor privado impondo guardrail ECA/LGPD antes de qualquer persistência.
- **Determinismo e aritmética inteira**: zero ponto flutuante (`#![deny(clippy::float_arithmetic)]`) no núcleo TCB (`capiba-core`), usando ponto fixo `SCALE = 1_000_000` (ppm) e valores monetários em centavos inteiros (`i64`).
- **Eficiência energética e custo mínimo**: zero blockchain de consenso pesado e zero LLM no caminho crítico; integridade garantida por hash-chain SHA-256 append-only, raízes de Merkle periódicas assinadas com esquema híbrido pós-quântico `ed25519+ml-dsa-65` e persistência local em SQLite WAL replicável via Litestream.
- **Zero Dado Sintético em Produção**: cada dimensão só é pontuada com base em dados oficiais primários carimbados em `territory_data_provenance` (`ingested`, `entity_omission_verified`, `connector_pending`, `source_unavailable`). A fixture `offline_fixture/` existe apenas para testes determinísticos locais sem rede e não é executada pela CLI nem pelo `--brasil`.

---

## 2. Arquitetura dos 4 Crates do Workspace

### 2.1 `crates/capiba-core` — Núcleo TCB Puro (`#![no_std]` + `alloc`, WASM)

Compilável para `wasm32-unknown-unknown`, com **zero dependências externas**, `#![forbid(unsafe_code)]` e `#![deny(clippy::float_arithmetic)]`:

| Módulo | Responsabilidade |
| :--- | :--- |
| `cpf.rs` | `RawCpf` opaco (módulo 11 oficial, conversão exclusiva para `CpfHash` via HMAC-SHA256 e `MaskedCpf` `***.***.***-XX`), normalização PT-ASCII (`normalize_pt_ascii`), `normalize_cep`, `hash_address` e `pseudonymize_actor`. |
| `geo.rs` | `RawDeviceCoords` opaco em micrograus inteiros, tabela cosseno inteira `0°..36°` cobrindo todo o território nacional, `approx_distance_meters`, `MAX_ACCEPTABLE_ACCURACY_M = 3_000` m e `MUNICIPALITY_MAX_RADIUS_M = 45_000` m. |
| `privacy.rs` | Guardrail determinístico ECA/LGPD (`sanitize_signal_text` → `SanitizedSummary`): bloqueia PII (CPF, telefone, e-mail, documentos) e redireciona relatos individuais envolvendo menores para **Disque 100 / 190**. |
| `algedonia.rs` | Pontuação algedônica determinística inteira (`compute_algedonic_score_x100`) e máquina de camadas de confiança antifraude (`evaluate_next_trust_tier`). |
| `reputation.rs` | Motor dos **2 Índices Transparentes** em `SCALE = 1_000_000`: Reputação 4D Anti-Sombra + Piso de Leontief (`compute_anti_shadow_reputation`) e Índice de Resultado & Transparência Oficial (`compute_official_outcome_index`). |
| `capital.rs` | Detector determinístico de Divergência Financeira × Campo e classificação Sistema 3\* (`evaluate_contract_audit`) em centavos inteiros (`i64`). |
| `sha256.rs` & `ledger.rs` | SHA-256, HMAC-SHA256, comparação em tempo constante (`ct_eq`), encadeamento `compute_entry_hash`, verificação integral `verify_records` e cálculo de raiz de Merkle (`compute_merkle_root`). |

### 2.2 `crates/capiba-store` — Persistência SQLite WAL & Criptografia Pós-Quântica

Opera sobre `sql/schema.sql` (**28 tabelas** com `PRAGMA foreign_keys = ON`, modo WAL e triggers imutáveis):

- **Segurança & PQC (`pqc.rs`, `auth_repo.rs`)**:
  - Senhas cidadãs derivadas com **Argon2id** (`argon2`); CPF armazenado somente como `cpf_hash` (HMAC-SHA256) e `cpf_masked`.
  - **Assinatura Híbrida Pós-Quântica (`ed25519+ml-dsa-65`)**: combina **Ed25519** (`ed25519-dalek`) e **NIST FIPS 204 ML-DSA-65** (`fips204`) em checkpoints Merkle, âncoras públicas e ofícios verificáveis (`dispatch-pack`).
- **Repositórios Modulares**:
  - `db.rs` e `error.rs`: inicialização idempotente do schema, migrações seguras e mapeamento de erros de domínio.
  - `reputation_repo.rs`: **Reputação 4D Cívica** (Piso de Leontief, `axis_verdicts`, rankings e perfis de entidades), reexportando os módulos irmãos para compatibilidade.
  - `official_index.rs`: consultas e agregação do **Índice de Resultado & Transparência Oficial** (`evaluate_official_outcome_index`, `compute_official_outcome_bundle` sobre `territory_indicators`, `budget_execution_loa` e `territory_data_provenance`).
  - `comparison_repo.rs`: inteligência comparativa nacional (`compare_municipalities`) e visão consolidada das 27 UFs (`get_states_overview`).
  - `algedonia_repo.rs`, `routing_repo.rs`, `territory_repo.rs`, `geo_repo.rs`, `capital_repo.rs` e `ledger_repo.rs`: ciclo de vida de sinais, Matriz 3D/RACI, catálogo nacional + proveniência dos 6 eixos, validação geográfica em memória, contratos/LOA/QSA/emendas/Sistema 3\* e ledger append-only.

### 2.3 `crates/capiba-etl` — Pipeline ETL Nacional Modular

Organizado por responsabilidade técnica e por fonte oficial primária, preservando todas as flags CLI (`--brasil`, `--sync-*`, `--import-*`, `--city`, `--uf`, `--ibge`, `--years`, `--offline`):

- `common/`: infraestrutura compartilhada — `http.rs` (cliente HTTP/TLS e retries), `hash.rs` (SHA-256 streaming), `csv.rs` (decodificação Latin-1/Windows-1252/UTF-8 e streaming ZIP/CSV), `bairro_match.rs` (normalização PT-ASCII e pareamento de bairros oficiais) e `provenance.rs` (`OfficialFetchOutcome` e gravação em `territory_data_provenance`).
- `connectors/`: um conector isolado por fonte oficial primária — `ibge.rs` (Localidades, Malhas v3, Censo 2022, 17.576 bairros ZIP), `siconfi.rs` (LOA + cache `/tt/entes`), `pncp.rs` (contratos em janelas ≤ 365 dias), `qsa.rs` (Receita Federal QSA via BrasilAPI/Minha Receita), `amendments.rs` (TransfereGov/MGI), `cnes.rs` (DataSUS 4 tipos públicos paralelos), `suas.rs` (CadSUAS/MDS), `oscs.rs` (Mapa das OSCs/IPEA), `inep.rs` (Censo Escolar ZIP/CSV), `sipia.rs` (Conselhos Tutelares/MDHC), `senado.rs` (81 Senadores), `camara.rs` (Legislatura 57), `tse.rs` (ciclos 2022/2024/2026 com status temporal `in_office`, `elected_transition_2027`, `ended`), `outcomes.rs` (IDEB 2023, SIM 2022, PIB/Renda IBGE) e `channels.rs` (validador estrito de domínios oficiais brasileiros + seed federal Eixo F).
- `national/`: `orchestrator.rs` (orquestração `--brasil`, `BRAZIL_STATES`, ativação nacional) e `city_detail.rs` (enriquecimento completo sob demanda por município).
- `offline_fixture/`: `mod.rs` (`run_offline_fixture`), `territory_seed.rs` e `capital_seed.rs` — uso estrito em testes determinísticos sem rede.

### 2.4 `crates/capiba-api` — Servidor HTTP Axum 0.8 Modular

- `lib.rs` e `main.rs`: composição do `Router` (`create_router` / `create_router_with_security`), `into_make_service_with_connect_info::<SocketAddr>()` e shutdown gracioso (`SIGINT`/`SIGTERM`).
- `state.rs`, `error.rs` e `dto.rs`: estado compartilhado `AppState`, execução assíncrona controlada no SQLite (`run_db`), tradução estruturada de `ApiError` (`422` ECA/LGPD, `403` elegibilidade territorial, `429` rate-limit) e DTOs tipados.
- `routes/`: handlers separados por domínio funcional — `health.rs` (`/api/health`, `/api/crypto/public-key`, `/api/domains`), `auth.rs` (`/api/auth/*`, `/api/auth/govbr/config`, `/api/location/resolve`, `/api/location/auto-city`), `territories.rs` (`/api/states*`, `/api/municipalities*`, `/api/territories*`, `/api/facilities`, `/api/authorities*`, `/api/community-orgs`), `signals.rs` (`/api/signals*`, preview RACI, `me-too`, `dispatch-pack`, resposta/contestação/escalonamento/confirmação), `reputation.rs` (`/api/reputation/*`), `capital.rs` (`/api/capital/*`, `/api/audit/*`) e `ledger.rs` (`/api/ledger/*`).
- `security.rs`: middleware de cabeçalhos de segurança (CSP estrita, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, HSTS condicional via `CAPIBA_HSTS_ENABLED`) e rate-limiting deslizante em memória por IP (`read`/`write`, `429` + `Retry-After`, suporte a `X-Forwarded-For` via `CAPIBA_TRUST_PROXY`).
- `scheduler.rs`: jobs periódicos opcionais (`CAPIBA_ETL_CRON_HOURS`), geração e append de âncoras Merkle assinadas em JSONL (`CAPIBA_MERKLE_ANCHOR_HOURS`, `CAPIBA_MERKLE_ANCHOR_PATH`) e `PRAGMA wal_checkpoint(TRUNCATE)` no encerramento.

---

## 3. Matriz 3D de Competências, RACI Cívico e Anti-Captura

Para que cada sinal chegue exatamente às autoridades com poder legal e operacional no município correto, o roteamento determinístico (`routing_repo.rs` + `competence_routing_rules`) cruza **4 dimensões** com **isolamento territorial rigoroso** (zero vazamento de autoridades entre municípios):

```mermaid
flowchart TD
    IN["Entrada Cidadã<br/>Equipamento/Território + Macrocampo + Natureza"]
    RACI["Roteamento Determinístico (Matriz 3D)<br/>10 Macrocampos LOA × 6 Naturezas × 4 Esferas"]
    S1["Estágio 1 — Operacional<br/>Executor Primário + Conselho/CT Articulador"]
    S2["Estágio 2 — Controle Político e Interno<br/>Chefia Executiva · Controladoria/Ouvidoria<br/>Comissão Temática + Top-3 Parlamentares TSE do Território"]
    S3["Estágio 3 — Provocação Jurídica e Contas<br/>Ministério Público · Defensoria Pública<br/>Tribunal de Contas (TCE/TCU) + Foro Judicial (reference_only)"]
    S4["Estágio 4 — Escalonamento Federativo / Sistêmico<br/>Secretaria Estadual · Ministério · Congresso · MPF · TCU"]
    OK["Resolução Confirmada em Campo<br/>(resolved_confirmed)"]

    IN --> RACI --> S1
    S1 -- "Confirmado pela comunidade" --> OK
    S1 -- "SLA vencido ou resposta contestada" --> S2
    S2 -- "Confirmado pela comunidade" --> OK
    S2 -- "SLA vencido ou resposta contestada" --> S3
    S3 -- "Falha sistêmica / cofinanciamento" --> S4
```

### 3.1 Os 10 Macrocampos LOA (Portaria MOG nº 42/1999)

Cada macrocampo vincula linguagem popular aos códigos oficiais de Função/Subfunção orçamentária (permitindo cruzamento automático com SICONFI, PNCP e Tribunais de Contas):

| Código (`policy_domains`) | Rótulo Popular | Função/Subfunção LOA |
| :--- | :--- | :--- |
| `infancia_juventude` | Infância, Juventude e Conselho Tutelar | `14.243` |
| `educacao` | Creches, Escolas e Educação | `12` (`365`, `361`, `362`, `364`) |
| `saude` | Postos de Saúde, Hospitais e Saúde Mental | `10` (`301`, `302`) |
| `assistencia_social` | CRAS, CREAS, Benefícios e Direitos Humanos | `08` / `14` |
| `cultura_esporte_lazer` | Cultura, Esporte e Lazer Comunitário | `13` / `27` |
| `infraestrutura_saneamento_habitacao` | Água, Esgoto, Drenagem, Moradia e Ruas | `15` / `16` / `17` |
| `mobilidade_transporte` | Ônibus, Metrô, Calçadas e Trânsito | `26` |
| `seguranca_ordem_publica` | Segurança Comunitária e Ordem Pública | `06` |
| `meio_ambiente_defesa_civil` | Meio Ambiente, Encostas, Árvores e Clima | `18` / `06.182` |
| `orcamento_integridade_administracao` | Obras Paradas, Orçamento, Ouvidoria e Conduta | `01` / `04` |

### 3.2 Naturezas da Demanda (`demand_nature` — 6 tipos) e Esferas (`federative_sphere` — 4 níveis)

- **6 Naturezas**:
  1. `service_or_infrastructure_gap` (déficit de serviço/estrutura → Executor Executivo + Conselho/CT);
  2. `rights_omission_or_denial` (omissão grave reiterada → Executor + Conselho/CT + janela curta para MP/Defensoria);
  3. `normative_or_budget_need` (nova lei/verba → Legislativo: Comissão Temática + Top-3 Parlamentares TSE + Planejamento/Orçamento);
  4. `institutional_misconduct` (conduta/irregularidade do próprio órgão → **regra anti-conflito de interesse**: aciona diretamente Controladoria/Ouvidoria Externa, Conselho Supervisor, MP e Tribunal de Contas, nunca apenas o órgão reclamado);
  5. `judicial_order_noncompliance` (descumprimento de decisão/TAC/ACP → MP/Defensoria + referência expressa à Vara/Tribunal competente);
  6. `community_partnership` (parcerias/mutirões → Conselho/CT + Unidade Regional + Comissão/Frente Parlamentar).
- **4 Esferas**: `sub_municipal`, `municipal`, `state` e `federal` — inferidas automaticamente a partir do equipamento selecionado em `public_facilities.managing_sphere`.

### 3.3 RACI Cívico, Inércia Judicial e Anti-Captura

- **Legislativo sem efeito espectador**: combina a **Comissão Permanente** do macrocampo com os **Top-3 parlamentares mais votados no território** segundo dados oficiais do TSE (`mandate_territory_votes`).
- **Inércia judicial (`reference_only` / `judicial_forum_ref`)**: em respeito ao desenho constitucional, Promotorias do MP, Núcleos Coletivos da Defensoria, Controladorias e Tribunais de Contas recebem provocação direta (`legal_guarantor` / `audit_control`); Varas e Tribunais figuram como **referência de foro judicial competente** (`reference_only`) para subsidiar ações coletivas ou monitoramento de sentenças (falhas administrativas do Judiciário seguem para Corregedoria/CNJ).
- **Anti-captura garantida no banco**: alvos derivados da matriz recebem `assignment_origin = 'matrix_rule'` e são protegidos por **trigger SQLite anti-remoção** em `signal_authority_targets`, impedindo blindagem política. Organizações populares verificadas podem apenas adicionar co-responsáveis (`community_org_addition`) com justificativa gravada no `audit_ledger`.

---

## 4. Algedonia Antifraude, Privacidade e Inclusão Habitacional

### 4.1 Fronteira ECA/LGPD e Zero PII/GPS Persistido

O Capiba trata **exclusivamente sinais coletivos, estruturais e de ouvidoria de serviço público**:

- Todo relato passa por `privacy::sanitize_signal_text`, que retorna `SanitizedSummary` (construtor privado) ou bloqueia com HTTP `422` ao detectar PII (CPF, telefone, e-mail, documentos) ou termos de violação individual envolvendo crianças/adolescentes, exibindo redirecionamento imediato para **Disque 100**, **190** e atendimento sigiloso do Conselho Tutelar.
- **CPF e GPS nunca são persistidos em claro**: `RawCpf` produz apenas `cpf_hash` (HMAC-SHA256 com `CAPIBA_SALT`) e máscara `***.***.***-XX`; `RawDeviceCoords` é consumido **100% em memória** (para validação territorial e detecção automática de cidade via `POST /api/location/auto-city`), com zero gravação de latitude/longitude do cidadão.

### 4.2 Conta Cidadã Soberana, Inclusão Habitacional e Estadias Temporárias

- Leitura 100% pública; criação de sinais e adesão `"Eu também passo por isso!"` (`POST /api/signals/{id}/me-too`) exigem conta cidadã com CPF único (login soberano sempre ativo + suporte plugável a Gov.br OIDC via `GET /api/auth/govbr/config`).
- **Três situações habitacionais com igual dignidade**:
  1. `fixed_residence`: residência fixa (CEP + logradouro em hash + território resolvido);
  2. `unhoused_vulnerability`: situação de rua / vulnerabilidade habitacional (CEP e rua **opcionais**, vínculo opcional a CRAS/Centro Pop);
  3. `unhoused_nomadic_choice`: sem moradia fixa por escolha / nômade (CEP e rua **opcionais**, vínculo à região atual).
- **Mobilidade (`citizen_temporary_stays`)**: estadias temporárias de `1..=90` dias (revogáveis a qualquer momento) habilitam participação transparente em outro município durante viagem ou deslocamento.

### 4.3 Camadas de Confiança, Anti-Spam e Anti-Maquiagem

```mermaid
stateDiagram-v2
    [*] --> logged: Protocolo CAP + audit_ledger SHA-256 imediato
    logged --> flagged_anomaly: Burst anômalo detectado na janela
    logged --> corroborated: 1 OSC verificada OU >= 3 moradores distintos
    flagged_anomaly --> corroborated: Validado por OSC local verificada
    corroborated --> alert_ready: Score algedônico >= 800 (8.00)
    alert_ready --> dispatched: Ofício PQC (dispatch-pack) protocolado
    dispatched --> response_under_review: Resposta oficial registrada (nunca encerra só)
    response_under_review --> resolved_confirmed: Confirmação comunitária em campo
    response_under_review --> escalated: Contestação com evidência (estágio +1)
    dispatched --> escalated: SLA expirado sem resposta
```

- **Sem censura prévia, sem ruído**: todo sinal aceito pelo guardrail entra imediatamente no `audit_ledger` (protegido por triggers `BEFORE UPDATE` e `BEFORE DELETE`), mas somente sinais a partir de `corroborated` ganham peso operacional e geram alertas.
- **Pontuação algedônica inteira (`algedonia.rs`)**: `score_x100 = severity * (100 + 50 * min(citizens, cap) + 200 * orgs) * (100 + sla_overdue_pct) / 100` (limiar padrão `alert_score_x100_threshold = 800`, janela de burst `60` min / `5` sinais não verificados). Sinais marcados como `flagged_anomaly` só limpam mediante validação de organização popular local verificada.
- **Anti-maquiagem**: uma resposta oficial move o sinal apenas para `response_under_review`. O encerramento (`resolved_confirmed`) exige validação comunitária em campo; contestação fundamentada (`contest`) dispara escalonamento imediato (`escalated`, estágio +1).
- **Fechamento de laço desacoplado de adesão**: `GET /api/signals/{id}/dispatch-pack` gera ofício formal assinado com `ed25519+ml-dsa-65`, acompanhado de canais oficiais validados exclusivamente sob domínios públicos brasileiros (`.gov.br`, `.leg.br`, `.mp.br`, `.jus.br`, `.def.br`, `.tc.br`), permitindo protocolo imediato via Fala.BR, SEI, ouvidorias e MP.

---

## 5. Reputação 4D Anti-Sombra, 2 Índices Transparentes e Sistema 3\*

Para eliminar a Lei de Goodhart e impedir que médias mascarem colapsos localizados ou omissões oficiais, o Capiba calcula **dois índices transparentes complementares** em aritmética inteira (`SCALE = 1_000_000`) lado a lado:

### 5.1 Índice 1 — Nota de Responsividade Cívica (Reputação 4D Anti-Sombra + Piso de Leontief)

Agregada de baixo para cima em equipamentos públicos, órgãos, territórios e mandatos (`compute_anti_shadow_reputation`):

1. **3 eixos não-compensatórios**: `resolution_confirmed_ppm` (resolução confirmada em campo), `sla_compliance_ppm` (cumprimento de prazo) e `response_integrity_ppm` (respostas oficiais não contestadas por maquiagem).
2. **Piso de Leontief (`min` dos 3 eixos)**:
   - `insufficient_data` quando `< 3` sinais corroborados (`DEFAULT_MIN_QUORUM = 3`; `Missing != 0`);
   - `interior` ("Regular"): `>= 750_000` ppm (`>= 75%`);
   - `boundary` ("Em Alerta"): `450_000..=749_999` ppm (`45%–74.9%`);
   - `collapse` ("Crítico"): `< 450_000` ppm (`< 45%`).
3. **Vereditos independentes por eixo (`axis_verdicts`)** + **Detector de Zona de Sombra (`shadow_masking_risk`)**: acende alerta sempre que eixos não-restritivos (`above floor`) também estão degradados (`< 75%`) ou o espalhamento entre melhor e pior eixo atinge `spread_ppm >= 300_000` (`30 p.p.`).
4. **Derivada temporal Δ (`rapid_degradation_alert`)** + **Dispersão entre subunidades (`subunit_dispersion`)**: dispara alerta imediato diante de queda recente `>= 150_000` ppm (`15 p.p.`), mesmo acima de `75%`, sempre exibido junto ao **Selo de Carga Estrutural** (dados IBGE + cobertura de rede) para separar omissão de gestão de subfinanciamento crônico.

### 5.2 Índice 2 — Índice de Resultado & Transparência Oficial (`compute_official_outcome_index`)

Avalia entregas objetivas do município combinando **fontes oficiais primárias** (IDEB 2023 anos iniciais/finais, Mortalidade Infantil SIM 2022, saneamento adequado e alfabetização Censo 2022, execução orçamentária LOA SICONFI):

- Normaliza cada indicador real presente para `0..=1_000_000` ppm (`base_outcome_ppm`, ou `not_audited` quando 0 métricas oficiais estão presentes).
- **Regra inviolável de justiça estatística**:
  - **Penaliza exclusivamente `entity_omission_verified`**: `-120_000` ppm por fonte omitida pelo ente público (`OPACITY_PENALTY_PER_OMISSION_PPM`), com teto de `-600_000` ppm (`MAX_OPACITY_PENALTY_PPM`), sinalizando `opacity_alert = true` (`opacity_penalized`).
  - **Jamais penaliza `connector_pending` nem `source_unavailable`**: contabilizados apenas em `not_audited_sources_count` como "Não Auditado".
- Sem opacidade verificada, classifica em `strong_outcomes` (`>= 750_000`), `moderate_outcomes` (`>= 500_000`) ou `critical_outcomes` (`< 500_000`).

### 5.3 Rastreabilidade do Capital, Divergência Financeira × Campo e Sistema 3\*

Todos os valores financeiros são persistidos em **centavos inteiros (`i64`)** nas tabelas `contractors` (5º perfil público factual — CNPJ), `public_contracts`, `contract_facilities`, `budget_execution_loa`, `contractor_partners_qsa` (sócios compartilhados e coincidências nominais com `mandates` marcadas para checagem de homonímia) e `parliamentary_amendments`:

- **Detector de Divergência Financeira × Campo (`capital.rs` → `capital_divergence_alert`)**: aciona automaticamente quando há desembolso/aditivo elevado (`paid_ratio_ppm >= 600_000` [≥ 60%] ou `amendment_ratio_ppm >= 150_000` [≥ 15%]) simultâneo a falhas corroboradas em campo (`>= 2` sinais corroborados ou `>= 2` equipamentos afetados), ou irregularidade confirmada em vistoria S3\* com pagamento `>= 60%`. Anexa CNPJ, contrato e valores ao dossiê/ofício e aciona o ramo de Controle Financeiro (`CGM/CGE/CGU`, `TCE/TCU`, `MP Patrimônio Público`).
- **Auditoria Proativa de Silêncio — Sistema 3\* (`field_audits_s3star` + `GET /api/audit/silent-high-value`)**: identifica contratos de alto valor (`>= R$ 500.000,00`, `HIGH_VALUE_SILENCE_CENTS = 50_000_000`) com zero relatos e zero vistorias (`unverified_high_value_silence`), criando fila prioritária de vistoria comunitária (`regular_verified`, `irregularity_found`, `access_denied`) gravada de forma imutável no `audit_ledger`.

---

## 6. Arquitetura do PWA Zero-Build (`web/`)

Interface mobile-first servida diretamente pelo `capiba-api` sem bundler, transpilador ou dependência externa de runtime, usando **ES Modules nativos** e **conformidade total com a CSP estrita**:

- **Orquestrador fino**: `web/app.js` conecta callbacks de navegação, listeners globais e bootstrap inicial.
- **Módulos ES em `web/js/`** (sem dependências circulares):
  - Base compartilhada: `state.js` (estado global, rótulos e registrador leve de navegação), `format.js` (`escapeHtml`, formatação numérica/temporal e hashes) e `api.js` (`apiRequest`, pseudônimo local e cabeçalhos de sessão).
  - Módulos de domínio: `auth.js` (conta cidadã CPF único, inclusão habitacional e estadias temporárias), `map-br.js` (Mapa Interativo do Brasil 27 UFs SVG + comparador municipal), `territory.js` (seletor/ativação dos 5.571 municípios, detecção de cidade em memória, dossiê territorial, proveniência dos 6 eixos e emendas), `signals.js` (envio de sinal, preview Matriz 3D, similares/`me-too`, fila offline e auto-sync), `capital.js` (contratos PNCP, alertas QSA × TSE, emendas e fila Sistema 3\*), `reputation.js` (rankings e detalhe dos 2 Índices Transparentes 4D) e `curation.js` (ofício PQC + Fala.BR, curadoria de canais `.gov.br`, resposta/contestação/confirmação e verificação do ledger/Merkle).
- **Offline-first sem PII (`web/offline-queue.js` + `web/sw.js`)**:
  - `offline-queue.js` persiste rascunhos pendentes em IndexedDB sem armazenar CPF nem GPS, sincronizando automaticamente ao reconectar.
  - `sw.js` (`capiba-shell-v27`) faz pré-cache do app shell completo (HTML, CSS, `uf-themes.css`, `app.js`, `offline-queue.js` e todos os módulos `web/js/*.js`, incluindo `uf-theme.js`).
- **Segurança no cliente**: CSP `script-src 'self'; object-src 'none'; frame-ancestors 'none'`, zero `<script>` inline, zero handlers HTML `on*=`, zero `eval`/`Function` e uso obrigatório de `escapeHtml` em todo dado dinâmico renderizado.
