# Referência de API REST, CLI do ETL e Suíte de Testes

Documento de consulta técnica direta, extraído diretamente de [`crates/capiba-api/src/lib.rs`](../crates/capiba-api/src/lib.rs), [`crates/capiba-etl/src/main.rs`](../crates/capiba-etl/src/main.rs) e [`.github/workflows/ci.yml`](../.github/workflows/ci.yml).

---

## 1. Endpoints REST do `capiba-api`

Todos os endpoints são servidos por padrão em `http://127.0.0.1:8000` (configurável via `CAPIBA_BIND`). Quando `CAPIBA_NODE_ROLE=read_replica`, rotas de escrita são recusadas pelo `read_replica_guard_middleware`.

### 1.1 Saúde, Criptografia PQC, Busca Web & Assistente IA
| Método & Rota | Descrição |
| :--- | :--- |
| `GET /api/health` | Status do servidor, backend OLTP (`sqlite_wal` / `postgres`), backend de custódia, papel do nó (`CAPIBA_NODE_ROLE`) e resumo de integridade. |
| `GET /livez` · `GET /readyz` | Sondas Kubernetes de vivacidade e prontidão (`/readyz` retorna `503` durante *drain* de shutdown ou ledger inválido). |
| `GET /api/crypto/public-key` | Chave pública híbrida pós-quântica (`ed25519+ml-dsa-65`) e `key_fingerprint_sha256` para auditoria externa. |
| `GET /api/domains` | Lista dos 10 macrocampos orçamentários LOA (`policy_domains`, Portaria MOG nº 42/1999). |
| `GET /api/search/web?q=...` | Proxy seguro para busca web (DuckDuckGo Instant Answer), preservando `connect-src 'self'` na CSP. |
| `GET /api/assistant/config` | Estado de configuração do Assistente IA (provedores suportados e modo ativo, sem expor chaves). |
| `POST /api/assistant/ask` | Consulta ao Assistente IA multi-provedor sob o **Harness Estocológico (`stochology-v1`)** com citações verificadas e `receipt_sha256`. |

### 1.2 Autenticação Cidadã Soberana, 2FA, Gov.br, Passes Cegos & Localização em Memória
| Método & Rota | Descrição |
| :--- | :--- |
| `POST /api/auth/register` | Cadastro cidadão com CPF único (`HMAC-SHA256`), Argon2id e suporte a `fixed_residence`, `unhoused_vulnerability` e `unhoused_nomadic_choice`. |
| `POST /api/auth/login` | Autenticação soberana por CPF/senha (dispara desafio 2FA OTP quando aplicável). |
| `POST /api/auth/2fa/verify` / `resend` | Validação ou reenvio do código OTP de 6 dígitos por e-mail. |
| `POST /api/auth/email/send-verification` | Envio de verificação de e-mail da conta autenticada. |
| `GET` / `PATCH` / `PUT /api/auth/me` | Leitura e atualização cadastral respeitando janela deslizante (`CAPIBA_PROFILE_UPDATES_MAX` / `WINDOW_DAYS`). |
| `POST /api/auth/logout` | Encerramento da sessão ativa. |
| `POST /api/auth/eligibility-pass` | Emissão de passe de elegibilidade territorial sem exposição de CPF. |
| `GET /api/auth/pass-broker/info` · `POST /api/auth/pass-broker/issue` | Informações e emissão de passe territorial cego/efêmero entre IdP e nós consumidores. |
| `POST /api/auth/temporary-stays` · `DELETE /api/auth/temporary-stays/{stay_id}` | Criação (`1..=90` dias) e cancelamento de estadia temporária em outro município. |
| `GET /api/auth/govbr/{status,config,start,callback,pending}` · `POST /api/auth/govbr/complete-registration` | Integração opcional Login Único Gov.br (OAuth2/OIDC com `PKCE S256`, `state` e `nonce`). |
| `POST /api/location/resolve` | Valida em memória se coordenadas do dispositivo pertencem a um território (`RawDeviceCoords`, zero gravação de GPS). |
| `POST /api/location/auto-city` | Detecta automaticamente o município do usuário pelas coordenadas **100% em memória** (nunca persiste lat/lon). |

### 1.3 Catálogo Nacional, Territórios, Enciclopédia Viva & Rede Pública
| Método & Rota | Descrição |
| :--- | :--- |
| `GET /api/states` | Lista as 27 Unidades Federativas do Brasil. |
| `GET /api/states/overview` | Panorama agregado das 27 UFs (municípios ativos, população, sinais, contratos, omissões verificadas). |
| `GET /api/municipalities` | Lista municípios ativos ordenados por população (IBGE Censo 2022). |
| `GET /api/municipalities/search` | Busca nos 5.571 municípios brasileiros por nome e/ou UF (`?q=...&uf=...&limit=...`). |
| `POST /api/municipalities/activate` | Ativa e enriquece sob demanda qualquer município do catálogo nacional via APIs oficiais. |
| `GET /api/municipalities/compare` | Comparador lado a lado entre 2 e 4 municípios ativos (`?ids=...`). |
| `GET /api/territories` | Lista territórios/subdivisões (municípios, RPAs, distritos, bairros, setores). |
| `GET /api/regions` | Lista regiões analíticas/federativas multiescala (macrorregiões, RGIs, RGInts, RMs, regiões de saúde, bacias, biomas, consórcios) e contagem de municípios-folha (**100% read-only**). |
| `GET /api/regions/{id}/rollup` | Consulta rollup zero-float já materializado das folhas municipais (`territory_closure`) em modo **100% read-only** (sem `?recompute` nem gravações em *cache-miss*; métrica padrão `saneamento_adequado_pct` + `MAX(valid_year)` dinâmico), com piso de Leontief, Gini intra-regional, Codd 4 estados, `data_epoch_sha256` e selo `is_provisional`. |
| `GET /api/regions/{id}/drilldown` | Retorna os municípios-folha de uma região com supressão unificada (`routes/privacy.rs`) para `< 5 mil hab`, territórios sub-municipais ou população ausente (`open_critical_signals: null` quando suprimido). |
| `GET /api/safe-channel/feed` | **Canal Seguro v2**: lê envelopes cifrados em `super_bucket=0..7` com cursor `bucket_seq` (`after_seq` / `since_seq`), granularidade temporal restrita a `day_epoch` (zero `box_id` e zero timestamp em segundos), *trial decryption* no cliente e cabeçalho obrigatório `Cache-Control: no-store, no-cache, max-age=0`. |
| `POST /api/safe-channel/messages` | Persiste envelope binário Base64url (`version=2 \| epk:65B \| iv:12B \| ct+tag`, `ECDH P-256 + HKDF-SHA256 + AES-GCM + AAD`, padding discreto `128/512/1024/2048/4096 B`) com cota anti-flood `box_quota_hmac` e retenção FIFO `<= 64` mensagens por super-bucket (zero log de IP/UA). |
| `GET /api/territories/{territory_id}/dossier` | Dossiê completo do território (indicadores IBGE/INEP/SIM, rede física, mandatos TSE, `digital_coercion_shadow_flag` via `anatel_sombra_digital_flag` + `mte_lista_suja_empregadores_total`, e supressão unificada small-cell via `routes/privacy.rs`). |
| `GET /api/territories/{territory_id}/contracted-subjects` | **Fase 2**: lista sujeitos contratados/delegados do município em 4 grupos (`Contratos Municipais`, `Estaduais Multi-Municipais & Consórcios`, `Federais Locais`, `Concessionárias`) com `policy_domain_code` e `federative_sphere` traváveis para o formulário de sinais. |
| `GET /api/territories/{territory_id}/intersectional-equity` | **Fase 2**: retorna `IntersectionalEquitySummary` (`intersectional_floor_ppm`, `equity_gap_ppm`, `intra_mun_sanitation_gap_ppm`, `favela_sanitation_gap_ppm`, escalonando automaticamente para RGI/RGInt quando `< 5 mil hab` ou `< 5` eventos). |
| `GET /api/territories/{territory_id}/did-3-level` | **Fase 2**: diferença-em-diferenças (`DiD`) em 3 níveis estratificada por `(population_size_tier, rcl_per_capita_tier)` em aritmética inteira `i128`. |
| `GET /api/territories/{territory_id}/provenance` | Proveniência oficial dos 6 Eixos (`ingested`, `entity_omission_verified`, `connector_pending`, `source_unavailable`) + `payload_sha256`. |
| `GET /api/territories/{territory_id}/geojson` | Malha GeoJSON oficial do território (RPAs, bairros Censo 2022, distritos, setores urbano/rural). |
| `GET /api/territories/{territory_id}/hero-image` · `/meta` | Imagem do panorama hero em 5 camadas soberanas (curadoria local WebP, cache em disco versionado, Wikidata `P18`/`P373`/`P625`, Wikipedia PT `pageimages`/`images`, Wikimedia Commons categoria e `geosearch`), sem reutilizar foto de outra cidade. |
| `GET /api/territories/{territory_id}/wiki` | **Enciclopédia Viva do Território** nas 3 Superfícies (`S_vital`, `S_epi`, `S_gov`) + ciclo solar/fuso (`?date=YYYY-MM-DD`). |
| `GET /api/facilities` | Equipamentos públicos reais (CNES, INEP, SUAS, SIPIA, MinC, IPEA). |
| `GET /api/authorities` | Órgãos públicos e autoridades cadastradas no território. |
| `POST /api/authorities/{authority_id}/official-channels` | Curadoria auditada de canal oficial por OSC verificada (somente `.gov.br`, `.leg.br`, `.mp.br`, `.jus.br`, `.def.br`, `.tc.br`). |
| `GET /api/community-orgs` | Organizações da sociedade civil (OSCs) verificadas ou pré-cadastradas. |
| `GET /api/community-orgs/{org_id}/rehab` | Estado CRDT (`RehabLattice`) de reabilitação/elegibilidade da OSC. |
| `POST /api/community-orgs/{org_id}/quarantine-vote` · `rehab-vote` | Voto comunitário auditado com nulificador anti-Sybil (`osc_rehab_vote_nullifiers`) para quarentena ou reabilitação de OSC. |

### 1.4 Sinais Algedônicos, Matriz 3D/RACI & Anti-Maquiagem
| Método & Rota | Descrição |
| :--- | :--- |
| `POST /api/signals/preview-routing` | Simula o roteamento determinístico da Matriz 3D (4 estágios RACI + Top-3 parlamentares + foro judicial) antes de enviar. |
| `GET /api/signals/similar` | Busca sinais coletivos similares no mesmo território para evitar duplicação e incentivar `me-too` (aplica supressão small-cell unificada `routes/privacy.rs`, proteção **Súmula 227 STJ** pré-quórum para contratadas/concessionárias e preserva sigilo mesmo sob embargo). |
| `GET /api/signals` · `POST /api/signals` | Listagem pública (com supressão unificada `< 5 mil hab` / `k < 5` / `embargo_status`, imune a `?include_anomalies=true`, além de omissão HTTP de `logged`/`carcara_collected`/`flagged_anomaly` contra `public_contract`/`concession_operator` até quórum dual) e criação de novo sinal (aceita `carcara_collected` + `carcara_verbal_consent` para coleta comunitária Carcará mediante opt-in `carcara_enabled` em `PATCH /api/auth/me` e assinatura `|carcara=1|consent=1`, além de `target_subject_kind`, `contract_id`, `contractor_id`, `contractor_cnpj`, `cnpj_root_8`, `concession_id` via `submit_signal_with_target`; passa por `sanitize_signal_text` ECA/LGPD; `protective_mode` ativa `+168h`). Pacotes DTN pré-assinados (**Boto**) são aceitos via `eligibility_pass` sem login do portador. |
| `GET /api/signals/{signal_id}` | Detalhe completo do sinal, linha do tempo, alvos RACI e eventos oficiais (com redação automática por small-cell/embargo e proteção **Súmula 227 STJ** via cabeçalho `x-capiba-sumula227-protected`). |
| `POST /api/signals/{signal_id}/corroborate` | Corroboração por organização comunitária verificada. |
| `POST /api/signals/{signal_id}/me-too` | Adesão cidadã `"Eu também passo por isso!"` (soma corroboração sem expor CPF). |
| `POST /api/signals/{signal_id}/authorities` | Inclusão auditada de co-responsável por OSC verificada (`community_org_addition`). |
| `POST /api/signals/{signal_id}/dossier` | Emissão de dossiê verificável do sinal. |
| `GET /api/signals/{signal_id}/dispatch-pack` | Gera pacote de ofício pronto para protocolo (Fala.BR/SEI/MP) assinado com `ed25519+ml-dsa-65` + canais oficiais, anexando `contextual_evidence_pack` estritamente restrito a elos `DeterministicKey` e contexto não-causal (`S2iD`/diários/`territory_data_provenance`, nunca `OpaqueGap`/`FungiblePool`), protegido por small-cell, embargo e quórum Súmula 227 (`403` pré-quórum). |
| `POST /api/signals/{signal_id}/respond` | Registra resposta oficial (move para `response_under_review` — nunca encerra unilateralmente). |
| `POST /api/signals/{signal_id}/contest` | Contestação comunitária com evidência (dispara escalonamento automático estágio +1). |
| `POST /api/signals/{signal_id}/escalate` | Escalonamento explícito por SLA vencido. |
| `POST /api/signals/{signal_id}/confirm-resolution` | Confirmação comunitária em campo encerrando como `resolved_confirmed`. |
| `POST /api/signals/{signal_id}/reopen` | Reabertura auditada de sinal encerrado quando o problema volta a ocorrer em campo. |
| `POST /api/signals/{signal_id}/retract` | Retratação auditada preservando histórico no ledger append-only. |

### 1.5 Diagnóstico & Reputação 4D, Capital Público & Sistema 3\*
| Método & Rota | Descrição |
| :--- | :--- |
| `GET /api/reputation/rankings` | Diagnóstico 4D Anti-Goodhart (Piso de Leontief, Selo de Carga Estrutural, Codd, Decisão 2-A) filtrável por perfil e território. |
| `GET /api/reputation/{entity_type}/{entity_id}` | Perfil completo dos 2 Índices Transparentes para `authority`, `facility`, `territory`, `mandate` ou `contractor` (inclui `capacity_support_needed` desacoplado de conectores pendentes e flag `digital_coercion_shadow_flag`). |
| `GET /api/reputation/regulatory-inertia` | **Fase 2**: métricas de **Inércia Regulatória** (`protelatory_response_ppm`, `regulator_s3_divergence_ppm`, `tariff_hike_under_stress_flag`, `fine_collection_ppm`) e disparo do gate paralelo S1 → S2/S3. |
| `GET /api/capital/contracts` | Contratos públicos reais (PNCP) com alertas de divergência financeira × campo. |
| `GET /api/capital/loa` | Execução orçamentária real (SICONFI DCA-Anexo I-E) em centavos inteiros (`i64`). |
| `GET /api/capital/amendments` | Emendas parlamentares reais (TransfereGov/MGI) vinculadas ao território. |
| `GET /api/capital/qsa-alerts` | Alertas societários (sócios compartilhados e coincidência nominal com mandatos TSE marcada para checagem de homonímia). |
| `GET /api/capital/equivocations` | Certificados de equivocação / contradição detectados em auditorias. |
| `GET /api/capital/fiscal-flows` | **Fase 2**: lista e sumariza `fiscal_flow_edges` distinguindo causalidade estrita (`DeterministicKey`) de `StructuralAffiliation`, `FungiblePool` e `OpaqueGap`. |
| `GET /api/capital/clientelism-risk` | **Fase 2**: avalia `clientelism_risk_alert` (HHI eleitoral + `(emendas_pix + individuais)/RCL` apenas em co-ocorrência com `OpaqueGap` ou divergência `S3*`). |
| `GET /api/audit/silent-high-value` | Fila proativa **Sistema 3\*** de contratos `>= R$ 500.000,00` sem relatos nem vistorias em campo. |
| `POST /api/audit/field-audits` | Registra vistoria comunitária `S3*` (`regular_verified`, `irregularity_found`, `access_denied`) no `audit_ledger`. |

### 1.6 Audit Ledger, Lakehouse, Federação, Cofre Temporal & Notificações
| Método & Rota | Descrição |
| :--- | :--- |
| `GET /api/ledger/verify` | Verifica a integridade da hash-chain SHA-256 do `audit_ledger` (incremental a partir de checkpoint). |
| `GET /api/ledger/proof/{checkpoint_id}` | Prova Merkle e intervalo do checkpoint para verificação independente no cliente WASM. |
| `POST /api/ledger/checkpoints` | Gera novo checkpoint Merkle assinado em `ed25519+ml-dsa-65`. |
| `GET /api/ledger/anchors` | Lista âncoras Merkle PQC publicadas em `data/merkle_anchors.jsonl`. |
| `GET /api/lakehouse/manifest` | **Manifesto de Fork Pacífico** do Lakehouse (`Bronze CAS`, tabelas `Iceberg/Parquet`, coleções vetoriais, SHA-256). |
| `GET /api/lakehouse/snapshots` | Consulta bitemporal (*time-travel*) dos snapshots Ouro Pure-TCB (`?as_of_snapshot_id=...&uf=...`). |
| `GET /api/lakehouse/trajectories/{territory_id}` | Trajetória multi-ano das 3 Superfícies (`S_vital`, `S_epi`, `S_gov`) no Lakehouse (`?from_year=...&to_year=...`). |
| `GET /api/lakehouse/diagnostics` | Relatório `GoldDiagnosticsReport`: spot-checks `S3*`, clusters de fracionamento, *threshold bunching* e Brier/Murphy. |
| `GET /api/lakehouse/graph/{entity_kind}/{entity_id}` | Travessia determinística no grafo societário `CSR` (`QSA × PNCP × TSE × Emendas × Sanções CGU/TCU/PGFN`) com tipagem epistêmica `FiscalEdgeKind`. |
| `GET /api/lakehouse/graph/regional-overlap` | **Fase 2**: consulta sobreposição contratual/societária multientidade em uma malha/região (`?mesh_id=...&territory_ids=...`) via `analyze_regional_overlap` no `CsrCivicGraph`. |
| `GET /api/lakehouse/historical/ibge-1989-2017` | **Fase 3**: consulta a ponte estática `IBGE 1989 -> 2017` no Lakehouse (`?territory_id=...&metric_code=...`) com `NotAskable` pré-emancipação, `continuity_break_year = 2017` e zero `IBGE 1989` no OLTP. |
| `GET /api/lakehouse/geo/point-layers` | **Fase 3**: retorna contagens pontuais exatas (`COUNT`) de equipamentos reais georreferenciados (CNES/INEP/SUAS/ANA-SNISB/SENAPPEN) em bacias/biomas/UCs/TIs/concessões (`?layer_kind=...&territory_id=...`, `area_proration_prohibited: true`). |
| `POST /api/curation/participatory-validation/evaluate` | **Fase 3**: avalia lote da **Validação Participativa Onda 2** via `capiba_core::participatory`, retornando bloqueio *Stop-the-Line*, diretivas `LocalizedVoiceFallbackDirective` e `FieldProtocolSafetyAudit`. |
| `GET /api/tiles/br.pmtiles` | Arquivo vetorial `PMTiles v3` servido com suporte a `HTTP 206 Range Requests`. |
| `GET /api/federation/status` · `metrics` · `cue` · `audit-drilldown` | Estado da federação (`HyParView`, `Level1Cue <= 10 bits/s`, métricas lock-free e drill-down Nível 2). |
| `POST /api/federation/peers/announce` | Anúncio/ingresso de par na topologia `HyParView`. |
| `POST /api/federation/frost/{ceremony,dkg/init,round1,round2,super-checkpoint}` | Orquestração local e distribuída de DKG e cerimônias de limiar `FROST t-of-n` + `ML-DSA-65`, com validação completa das **cotas geopolíticas e anti-Sybil `12-de-20`** (`QuotaCommitteeRoster`, `dkg_committee_root_sha256`, `committee_quota_sha256`). |
| `POST /api/federation/fork-manifest` | Registro auditável de linhagem de *fork* pacífico (`ForkLocalLineage`). |
| `POST /api/federation/emergency-lease` · `care-ledger` · `solar/reading` · `s3star/reconcile` · `GET /api/federation/reopen-log` | Contratos operacionais de emergência, cuidado alostático, telemetria solar, reconciliação CRDT `S3*` e log de reaberturas federadas. |
| `GET /api/federation/events` · `POST /api/federation/events/push` | Replicação S2 (outbox/cursor) entre nós federados (protegido por mTLS quando habilitado). |
| `POST /api/vault/seal` · `GET /api/vault/verify/{seal_id}` | **Cofre Temporal v2 Anti-Retaliação**: selagem de hash SHA-256 sem login/PII assinada em `capiba:vault:v2` (vinculando `protective_mode` na assinatura Ed25519 para impedir downgrade MITM, blindagem automática para `< 5 mil hab` e territórios sub-municipais, e devolução de `seal_salt_hex` CSPRNG 32 B apenas no recibo privado — ausente no `audit_ledger` e no `verify`) + verificação PQC e `CustodyLedger`. |
| `GET /api/notifications/algedonic` | Notificações algedônicas permanentes geradas automaticamente pelas atualizações reais dos dados. |

---

## 2. Referência da CLI `capiba-etl`

Execute via `cargo run -p capiba-etl -- <opções>` (ou diretamente com o binário `capiba-etl` em container). A CLI possui **77 ações leaf** distribuídas entre `FiscalAction`, `SocialAction` e `GeoAction` em [`crates/capiba-etl/src/cli/args.rs`](../crates/capiba-etl/src/cli/args.rs). Se `--db-path` não for informado e `data/capiba_brasil.db` existir, ele é selecionado automaticamente.

### 2.1 Orquestração Nacional & Ativação de Municípios
| Comando / Flag | O que faz |
| :--- | :--- |
| `--brasil` *(ou padrão sem flags de conector)* | Executa o pipeline nacional oficial: catálogo dos **5.571 municípios**, ativação dos municípios `>= 100.000` hab., malhas IBGE, Censo 2022, SICONFI, CNES, PNCP, TransfereGov, Senado e bairros. |
| `--offline` | Gera a base piloto determinística offline (`offline_fixture/`, **exclusiva para testes sem internet**). |
| `--sync-catalog` | Sincroniza apenas o catálogo nacional IBGE dos 5.571 municípios. |
| `--activate-above-pop [N]` | Ativa municípios com população acima de `N` (padrão `100000`). |
| `--city <Nome> --uf <UF>` ou `--ibge <Código>` | Ativa e enriquece um município específico sob demanda (ex.: `--city Caruaru --uf PE` ou `--ibge 3543402`). |
| `--all-municipalities` | Expande os conectores SICONFI (`--sync-siconfi`, `--sync-siconfi-rreo`) dos municípios ativos para todos os **5.571 municípios** do catálogo. |
| `--db-path <caminho>` / `--static-dir <dir>` | Sobrescreve os caminhos do banco SQLite e dos arquivos GeoJSON estáticos. |

### 2.2 Sincronização Modular por Eixo / Fonte Oficial
| Flag | Fonte / Escopo | Filtros opcionais |
| :--- | :--- | :--- |
| `--sync-pncp` | Contratos reais PNCP (janelas `<= 365d`, sem teto silencioso de 5 págs, Codd A-mark/I-mark) + QSA automático | `--uf <UF>`, `--limit <N>` |
| `--sync-compras-gov` | Compras.gov.br — Dados Abertos PNCP Lei 14.133/2021 (`1_consultarContratacoes_PNCP_14133`, classificando dispensas via `modalidade_nome` / código `8`, nunca `6`, com `is_truncated=1` acima de `1.000` itens) | `--uf <UF>`, `--limit <N>`, `--years <ano>` |
| `--sync-qsa` | Quadro societário (Receita Federal BrasilAPI/Minha Receita) para até 50 CNPJs contratados | — |
| `--sync-qsa-bulk` | Streaming WebDAV oficial RFB (`2026-11/`, `Empresas*.zip`/`Estabelecimentos*.zip`/`Socios*.zip`) em semi-join com CNPJs de contratos, emendas e OSCs | — |
| `--sync-siconfi` | Execução LOA SICONFI (`DCA-Anexo I-E` `2022–2024` + `/tt/extrato_entregas`) | `--uf <UF>`, `--limit <N>`, `--all-municipalities` |
| `--sync-siconfi-rreo` | SICONFI multi-ano `2019–2025`: `RREO-Anexo 01/02/07` (`authorized_cents` real, `siconfi_rreo_despesa_paga_brl`, subfunções **`siconfi_subfunc_{301_atencao_basica,302_assist_hospitalar,361_ensino_fundamental,365_educacao_infantil,511_saneamento_rural,512_saneamento_urbano}_brl`**, `siconfi_rreo07_rp_{proc,nao_proc}_pagar_brl`, `budget_basis`, `is_provisional`) + `DCA-Anexo I-AB` (`siconfi_dca_{caixa_equivalentes,ativo_circulante,passivo_circulante}_brl`) + `RGF-Anexo 01/05` (`despesa_pessoal`, `dcl/rcl` com `'º'` `U+00BA`, `siconfi_rgf05_{caixa_bruta,obrigacoes_fin,caixa_liquida}_brl`) + `/tt/extrato_entregas` (`siconfi_retificacoes_count`, `siconfi_atraso_entrega_dias`) + transferências | `--uf <UF>`, `--limit <N>`, `--years <y1,y2,...>`, `--all-municipalities` |
| `--sync-cauc` | STN / Tesouro Transparente CKAN — CAUC Municípios (`28` exigências `1.1..5.7`, classificação Codd de 4 estados + `cauc_adimplencia_pct`, `cauc_{siope,siops,crp_rpps}_regular_flag`) | `--uf <UF>` |
| `--sync-tesouro-transferencias` | Tesouro Transparente CKAN: `fundeb-por-municipio.csv`, `fpm-por-municipio.csv` e transferências mensais via `tabmun.csv` | `--uf <UF>`, `--years <y1,y2,...>` |
| `--sync-capag` | Tesouro Transparente CAPAG (Municípios XLSX + Estados CSV + Ranking ICF + Datalake `2021–2025`): `capag_nota_score` (`A..D` sem `"Ausente"`, `source_unavailable` para sem nota), `capag_plus_flag` (`0`/`1`), **`siconfi_icf_grade_ordinal`** (`1..5`), `siconfi_icf_sem_nota_flag`, Indicadores 1–3 e 9 estoques fiscais históricos (`tesouro_capag_datalake`) | — |
| `--sync-amendments` | Emendas parlamentares reais TransfereGov/MGI (paginação em lote `limit=1000` cruzada via SICONFI `/tt/entes`, com escopo e valores de pagamento tratados honestamente) | `--uf <UF>` |
| `--sync-transferegov-extra` | TransfereGov / MGI — Programas Fundo-a-Fundo (`/fundoafundo/programa`) e beneficiários TED (`/ted/programa_beneficiario`) | `--limit <N>` |
| `--sync-cgu-emendas` | CGU Portal da Transparência — ZIP nacional `EmendasParlamentares.zip` (`2014–2026`: Individuais, Bancada, Comissão e Relator; série anual `emendas_cgu_*` + trilha dedicada `emendas_cgu_transf_especial_{count,empenhado_brl,pago_brl}` `2020–2026`) | — |
| `--sync-cgu-sancoes` | CGU Portal da Transparência — Sanções `CEIS` + `CNEP` + `CEPIM` (`TIPO DE PESSOA == "J"`, zero PII, distinguindo `has_active_sanction` vs histórico expirado) + `CEAF` agregado por órgão/UF/esfera com `reference_year` dinâmico | — |
| `--sync-tcu-certidoes` | TCU — Certidões Consolidadas APF (`TCU/CNJ/CEIS/CNEP`, pausa `400ms`) para CNPJs de contratadas/sócios PJ | `--limit <N>` |
| `--sync-pgfn-divida` | PGFN — Dívida Ativa da União (streaming ZIP SIDA `PJ-only`, aritmética `i128`, descarta CPF/PF, `data_inscricao` ISO, separa `principal`/`corresponsavel` e cruza `cnpj_exact` + `cnpj_root_8` em `pgfn_group_root8_exposure`) | — |
| `--sync-tce-pe` | TCE-PE Dados Abertos (`Municipios!json` + `Contratos!json` — captura-recaptura Eixo A) | `--limit <N>`, `--years <ano>` |
| `--sync-tce-sp` | TCE-SP Transparência (`municipios` + `/despesas/{slug}/{ano}/{mes}` — captura-recaptura Eixo A) | `--limit <N>`, `--years <ano>` |
| `--sync-tce-rs` | TCE-RS LicitaCon — Contratos municipais em CSVs anuais (`2024,2025,2026` — captura-recaptura Eixo A) | `--years <y1,y2,...>` |
| `--sync-tce-ce` | TCE-CE SIM — Licitações municipais (`api.tce.ce.gov.br`, com `is_truncated=1` acima de `30` págs × `100`) | `--limit <N>`, `--years <ano>` |
| `--sync-tcm-ba` | TCM-BA — Licitações e empenhos municipais (`portaltcm-api.tcm.ba.gov.br` — captura-recaptura Eixo A) | `--limit <N>`, `--years <ano>` |
| `--sync-cnes` | Estabelecimentos públicos SUS via `cnes.datasus.gov.br/services/` (primário) + `apidadosabertos` (fallback) | `--uf <UF>`, `--limit <N>` |
| `--sync-cnes-bulk` | FTP Bulk DataSUS (`BASE_DE_DADOS_CNES_AAAAMM.ZIP`): `tbEstabelecimento` (públicos, Saúde Indígena `71`/`72`/`61`/`62` e filantrópicos/Santas Casas `3xxx` SUS, prioridade `CO_MUNICIPIO` sobre `CO_MUNICIPIO_GESTOR` com `gestor_location_divergence`, sem teto de 60), `rlEstabComplementar`/`rlEstabLeito` (leitos SUS/UTI adulto, pediátrico e neonatal), `tbCargaHorariaSus` (`cnes_carga_horaria_amb_h`/ESF) e `rlEstabEquipamento` (`dialise`/`respiradores`/`tomografos`) | `--uf <UF>` |
| `--sync-suas` | CRAS, CREAS e Centro Pop (SAGI/MDS CadSUAS) | `--uf <UF>` |
| `--sync-inep` | Escolas e creches públicas (INEP Censo Escolar 2024 — Anti-Wald: ativas/paralisadas/extintas, infra, creche `0–3`, agregado `inep_matriculas_basica` e `ProvenanceMeta` completa) | `--uf <UF>` |
| `--sync-oscs` | Organizações da Sociedade Civil (Mapa das OSCs / IPEA) | `--uf <UF>` |
| `--sync-sipia` | Conselhos Tutelares (SIPIA / MDHC, com `source_unavailable` honesto sob HTTP 502/401 sem dado sintético) | `--uf <UF>` |
| `--sync-mapas-culturais` | Espaços culturais e esportivos (`mapa.cultura.gov.br/api/space/find`, paginação por UF e Codd A-mark) | `--uf <UF>`, `--limit <N>` |
| `--sync-ibge-9514` | IBGE Censo 2022 Tabela `9514` em lote nacional `N6[all]` (`populacao_0_17` e `populacao_0_3` para os 5.570 municípios) | — |
| `--sync-ibge-extras` | IBGE Censo 2022 SIDRA `N6[all]`: água (`6803`), esgoto (`6805`), lixo (`6892`), alfabetização (`9543`), quilombolas (`9578`), indígenas (`9718`) e favelas (`9883`) com `ProvenanceMeta` integral | — |
| `--sync-ibge-sidra-7b` | IBGE SIDRA Fase 7B: Censo 2022 Tabela `9856` (`N6[all]`, domicílios/moradores coletivos e improvisados), PAM `5457` (`N6[all]`, `2023–2025`, área plantada × colhida e perda física agrícola) e Censo Agro 2017 Tabela `6852` (lotes `N6` de `50` municípios, uso de agrotóxicos e orientação técnica) | `--uf <UF>` |
| `--sync-sadipem-pvl` | STN / Tesouro Transparente SADIPEM/PVL (`apidatalake.tesouro.gov.br/ords/sadipem/tt/pvl`): operações de crédito municipais deferidas, indeferidas/arquivadas, em análise e com garantia da União (`2002–2026`, `i128` e guarda anti-truncamento) | `--uf <UF>` |
| `--sync-ipca` | IBGE SIDRA Agregado `1737` (variáveis `2266` e `2265`, escopo `br`, `1994–2026`): `ipca_indice_numero` e `ipca_variacao_anual_pct` | — |
| `--sync-outcomes` | IDEB multi-ano (`2017/2019/2021/2023`) + Mortalidade Infantil SIM/SINASC (`2019–2022`: `sinasc_nascidos_vivos`, `sim_obitos_infantis`) + PIB/Renda IBGE (cidades ativas) | — |
| `--sync-outcomes-all` | IDEB multi-ano (`2017–2023`) + SIM/SINASC (`2019–2022`) + PIB/Renda IBGE com `vintage_sha256` para todos os 5.571 territórios | — |
| `--sync-registro-civil` | IBGE SIDRA Registro Civil (`2609` nascidos vivos `N6[all]` + `2684` óbitos `<1 ano` e causas externas por UF, `2019–2024`) + cruzamento Registro Civil × SINASC (`registro_civil_cobertura_nascidos_pct`, `2019–2022`) | `--uf <UF>`, `--years <y1,y2,...>` |
| `--sync-ipea` / `--sync-inpe` / `--sync-ipea-inpe` | IPEA Data OData multi-ano (`ADH_IDHM`, `ADH_GINI`, `AVIOL12_THOMIC`) e/ou INPE BDQueimadas mensal (Superfície Vital: `focos_queimadas_mes`, `focos_queimadas_multisat_mes`, `focos_queimadas_pico_mensal`, faixas auxiliares `queimadas_*multisat*` e `data_provenance=observed`/`missing_sensor_outage`, com `measured_zero` e omissão de sentinela `-999`) | — |
| `--sync-anatel` | ANATEL Dados Abertos (streaming ZIP): banda larga fixa, telefonia móvel 4G/5G e indicador `anatel_sombra_digital_flag` (`is_provisional` independente para `fixa` vs `movel`) | `--anatel-fixa-only` |
| `--sync-ibge-munic` | IBGE MUNIC 2023/2024 (`Base_MUNIC_2023.xlsx` + `Base_MUNIC_2024_20251107.xlsx`, `51` métricas incluindo `munic_itens_*`, `munic_capacidade_*_pct` com quórum, `munic_conselhos_*` e **`munic_rh_{direta,indireta}_*`** da aba `"Recursos humanos"`) | `--uf <UF>` |
| `--sync-snisb` | ANA — Sistema Nacional de Informações sobre Segurança de Barragens (`MapServer/0/query`, paginação completa `resultOffset`, `snisb_barragens_{total,pnsb,cri_alto,dpa_alto,sem_psb_pnsb,sem_pae_dpa_alto,autuadas}_count` + `measured_zero` apenas se `!is_truncated`) | `--uf <UF>` |
| `--sync-atlas-s2id` | MDR / Defesa Civil — Atlas Digital S2iD (`BD_Atlas_1991_2025_v1.1_2026.08.06_Consolidado.csv`, séries `1991–2025`: `s2id_prejuizo_economico_pre_real_nominal` `1991–1994`, `s2id_maior_evento_brl`, `s2id_obitos`, `s2id_atraso_registro_medio_dias` e métricas `s2id_cobrade_*` com `s2id_cobrade_nao_classificado_registros`) | `--uf <UF>` |
| `--sync-sinisa` | Ministério das Cidades — SINISA 2023 (`SINISA_Resultados_Ref2023.zip`, esgoto e gestão municipal via GET) | `--uf <UF>` |
| `--sync-salic` | MinC — SALIC API v1 (Lei Rouanet, agregado municipal Zero-PII; marca `is_truncated=1` quando `--limit` é menor que `70.035`) | `--uf <UF>`, `--limit <N>` |
| `--sync-isp-rj` | ISP-RJ — Segurança Pública (`BaseMunicipioMensal.csv`, séries `2014–2026` + parciais `isp_rj_*_ytd` para `2026` nos `92` municípios do RJ) | — |
| `--sync-biomas` | IBGE Biomas Municipais 2024 (`Bioma_Predominante_por_Municipio_2024.csv`: `ibge_bioma_predominante_code` `1..6` nos `5.570` municípios) | `--uf <UF>` |
| `--sync-aneel-decfec` | ANEEL Dados Abertos (`indicadores-continuidade-coletivos-2020-2029.zip` + `indqual-municipio.csv` + `limite.csv`, streaming `DEC`/`FEC` realizados e limites regulatórios com `aneel_dec_violacao_flag`) | `--uf <UF>`, `--years <y1,y2,...>` |
| `--sync-mte-lista-suja` | MTE Cadastro de Empregadores (`cadastro_de_empregadores.csv`, estrito Zero-PII: omite nomes/CPFs, cruza CNPJ 14 com `contractors` e agrega empregadores/trabalhadores resgatados por município) | `--uf <UF>` |
| `--sync-inep-indicadores` | INEP Indicadores Educacionais (`TDI_2024`, `tx_rend_2023/2024`, `IED_2024`, streaming XLSX + verificação TLS estrita com CA intermediário RNP/GlobalSign fixado por SHA-256; usar `NO_PROXY=download.inep.gov.br`) | `--uf <UF>` |
| `--sync-inep-teacher-management` | INEP Docentes e Gestão Escolar Municipal (`AFD_2024`, `ATU_2024`, `ICG_2024`, `IRD_2024`, estritamente nível município `Dependência = Municipal`, ATU fatiado por etapa, `AFD`/`ICG`/`IRD` ordinais, TLS RNP/GlobalSign; usar `NO_PROXY=download.inep.gov.br`) | `--uf <UF>` |
| `--sync-ibge-regic-risk-consortia` | IBGE `MUNIC 2020` Gestão de Riscos/COMPDEC (`12` flags individuais), `MUNIC 2019` Consórcios Intermunicipais (`8` áreas) e `REGIC 2018` Hierarquia Urbana & Centralidade de Saúde | `--uf <UF>` |
| `--sync-fnde-pnae` | FNDE PNAE Repasses & Agricultura Familiar (`SiGPC` `2020–2022`, estritamente `ESFERA = MUNICIPAL`, preservando `%` ausente como `ApplicableUnknown` e calculando meta `>= 30%`) | `--uf <UF>`, `--years <y1,y2,...>` |
| `--sync-senappen-sisdepen` | SENAPPEN / MJSP `SISDEPEN` (`17º` ciclo `2024-S2` e `19º` `2025-S2`, agregado por município-sede separando celas físicas vs domiciliar/monitoramento eletrônico e marcando municípios sem unidade como `inapplicable`) | `--uf <UF>`, `--years <y1,y2,...>` |
| `--sync-inss-aeat` | INSS / Previdência `AEAT 2024` (`aeat_2024.zip` -> `24Act58_01.xlsx`, `2023–2024`, mercado RGPS formal por município empregador, mantendo CATs separadas de novas concessões anuais sem CAT) | `--uf <UF>` |
| `--sync-datasus-sih-od` | DATASUS `SIH/SUS` Matriz Origem × Destino (`MUNIC_RES` × `MUNIC_MOV`, FTP `RD*.dbc` em leitor puro-Rust, somente `IDENT == "1"`, `ICSAP` Portaria `221/2008`, pareado com `IBGE REGIC 2018`) | `--uf <UF>`, `--years <ano>` |
| `--sync-srag` | OpenDataSUS / SIVEP-Gripe S3 (`INFLUD24` / `INFLUD25`, streaming Zero-PII atribuído por `CO_MUN_RES`, bitemporal com atraso de notificação e guarda `n >= 5` em letalidade) | `--uf <UF>`, `--years <y1,y2,...>` |
| `--sync-infodengue` | Fiocruz / FGV InfoDengue (`info.dengue.mat.br/api/alertcity`: `infodengue_casos_observados` separado de nowcast `casos_est*` e `infodengue_nivel_alerta` ordinal `1..4`) | `--uf <UF>`, `--limit <N>`, `--years <y1,y2>` |
| `--sync-falabr-ouvidorias` | CGU Fala.BR e-Ouv (streaming ZIP `manifestacoes-ouvidoria.zip`, `esfera == "Municipal"`, Zero-PII, `2017–2026`, incluindo `falabr_taxa_censura_pct` e `falabr_manifestacoes_abertas`) | `--uf <UF>`, `--years <y1,y2,...>` |
| `--sync-falabr-lai` | CGU Fala.BR e-SIC / LAI (streaming ZIP `Arquivos_csv_{2025,2026}.zip`, Zero-PII: `lai_pedidos_total`, `lai_taxa_atendimento_pct`, `lai_tempo_medio_resposta_dias`, `lai_negativas_sigilo_pct`) | `--uf <UF>`, `--years <y1,y2,...>` |
| `--sync-querido-diario` | Open Knowledge Brasil — Querido Diário (`api.queridodiario.org.br/cities`, cobertura com `connector_pending` para nível `0` e validação `Url::parse` de domínios/e-mails oficiais) | `--uf <UF>` |
| `--sync-qd-gazettes` | Open Knowledge Brasil — Querido Diário `/gazettes` (arquivamento limitado de diários oficiais em Bronze CAS: até `5` itens / `65.536 B` por município) | `--uf <UF>`, `--limit <N>`, `--lakehouse-dir <dir>` |
| `--sync-ckan-catalog` | Catálogo Federado CKAN Brasil (`17` portais federais, estaduais e municipais via API v3) | — |
| `--sync-tse` | Eleições TSE (ciclos `2020`, `2022`, `2024`, `2026` — `elected_transition_2027` como `suspended` antes de `term_start`; usar `NO_PROXY=cdn.tse.jus.br` para contorno direto da Akamai no proxy local) + Câmara Leg. 57 | `--uf <UF>`, `--years 2020,2022,2024,2026` |
| `--sync-senado` | 81 Senadores reais (`54` `2019–2027` + `27` `2023–2031`, máximo `3` ativos/UF) + canais oficiais `.senado.leg.br` | — |
| `--sync-bairros` | Bairros oficiais do IBGE Censo 2022 (tabela territorial) | — |
| `--sync-bairros-geojson` | Malhas GeoJSON oficiais de bairros do IBGE | — |
| `--sync-setores-rurais` | Distritos e setores censitários urbanos/rurais em lote | `--uf <UF>`, `--limit <N>` |
| `--sync-facility-geo` | Reatribuição sub-municipal por *Point-in-Polygon* puro-Rust (`public_facilities` -> bairro/RPA/setor via GeoJSON/GPKG) | `--uf <UF>`, `--download-missing` |
| `--link-contract-facilities` | Vincula contratos (`public_contracts`) a equipamentos (`public_facilities` em `contract_facilities` + proveniência `contract_facility_links`), preenche `cnpj_root_8` em contratadas e computa quantis de cauda por ano (`contracts_value_{median,p90,p99}_brl`, `contracts_max_share_pct`, quórum `n >= 5` e propagação de `is_provisional` em `pncp_contracts`) em `i128` | — |

### 2.3 Importadores Manuais, Lakehouse & Corpus Bundle
| Flag / Subcomando | Uso |
| :--- | :--- |
| `--import-tse-cand <arquivo.csv>` | Importa candidatos eleitos/suplentes reais a partir de CSV oficial do TSE. |
| `--import-tse-accounts <arquivo.csv>` | Importa prestação de contas eleitorais (doadores/fornecedores PJ/mascarados Zero-PII) para cruzamento com `contractors`/`public_contracts` (`--years`, `--uf` opcionais). |
| `--import-inep <arquivo.csv>` | Importa escolas e creches públicas a partir de CSV oficial do INEP. |
| `--import-mapas-culturais <arquivo.json>` | Importa espaços culturais a partir de export JSON do Mapas Culturais (`--uf <UF>` opcional). |
| `sync-tse-dump --db <path> [--cand-zip <zip>] [--votes-zip <zip>] [--accounts-zip <zip>] --year <2020\|2022\|2024\|2026> [--expected-cand-sha256 <hex>] [--expected-votes-sha256 <hex>] [--expected-accounts-sha256 <hex>] [--uf <UF>]` | Ingestão offline verificada por SHA-256 a partir de ZIPs oficiais do TSE (candidatos, votação nominal e prestação de contas). |
| `--sync-lakehouse [--lakehouse-dir <dir>]` | Materializa Bronze CAS, tabelas Prata/Ouro Arrow/Parquet (`silver_official_indicators` multi-ano, `silver_territory_indicators`, `silver_parliamentary_amendments`, `gold_territory_stoch_snapshots`), `gold_diagnostics/latest.json`, `PMTiles v3`, grafo CSR (`QSA × PNCP × TSE × Emendas × Sanções CGU/TCU/PGFN`) e índice vetorial híbrido (`vector_parquet/*/v18.parquet` e `v19.parquet`, `dataset_version = 19`). |
| `--export-corpus-bundle <dir> [--signing-seed <seed>]` | Exporta pacote portátil e assinado (`corpus-bundle`) de dados públicos e GeoJSON para réplicas ou *forks*. |
| `--apply-corpus-bundle <dir>` | Aplica um pacote `corpus-bundle` verificado em um banco/diretório estático local. |

### 2.4 Subcomandos de Manutenção, Higiene & Ativos
| Subcomando | Uso |
| :--- | :--- |
| `purge-synthetic --db <path>` | Audita e remove registros legados com marcadores sintéticos em bancos antigos. |
| `dedupe-indicators --db <path> [--dry-run]` | Deduplica `(territory_id, metric_key, reference_year)` em `territory_indicators`, preservando a fonte oficial canônica sobre caches/variantes legadas. |
| `migrate-identity --db <public_db> --identity-db <identity_db>` | Separa tabelas de identidade cidadã para o cofre LGPD isolado (`capiba_identity.db`). |
| `re-enrich-offline --db <path> --static-dir <dir> [--limit <N>] [--online] [--dry-run]` | Reenriquece e normaliza metadados territoriais em lote. |
| `sync-hero-bank [--output <dir>]` | Sincroniza o banco curado de imagens hero das capitais em `web/assets/hero`. |

---

## 3. Suíte de Testes e Verificações Contínuas

O workflow [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) executa as verificações abaixo a cada `push` em `main` e `pull_request`:

```bash
# 1. Compilação estrita #![no_std] para WebAssembly
cargo check -p capiba-core --target wasm32-unknown-unknown
cargo check -p capiba-wasm --target wasm32-unknown-unknown

# 2. Linter estrito sem warnings em todo o workspace
cargo clippy --workspace --all-targets -- -D warnings

# 3. Todos os testes unitários, compile_fail, conformidade e integração (inclui 21 suítes em crates/capiba-api/tests/: 20 módulos em integration/main.rs + postgres_infra_e2e.rs)
cargo test --workspace

# 4. Sintaxe dos módulos ES nativos do PWA
for f in web/app.js web/sw.js web/offline-queue.js web/js/*.js; do node --check "$f"; done

# 5. Validação de scripts shell de deploy/k3s/VPS-BR
bash -n deploy/entrypoint.sh deploy/k3s/integration-test.sh deploy/vps-br/setup.sh deploy/vps-br/render-cloud-init.sh deploy/vps-br/swap-traffic.sh deploy/vps-br/gen-mtls-certs.sh

# 6. Lint e renderização do Umbrella Helm Chart (produção e values-k3s.yaml)
helm dependency build deploy/helm/capiba
helm lint deploy/helm/capiba
helm lint deploy/helm/capiba -f deploy/helm/capiba/values-k3s.yaml
```

As **21 suítes** de integração em `crates/capiba-api/tests/` (`20` módulos registrados em `integration/main.rs` + `postgres_infra_e2e.rs`) cobrem:
- `auth_and_capture_guards.rs`, `auth_email_2fa_and_govbr.rs`, `unlinkable_ephemeral_pseudonym.rs` (conta cidadã, 2FA, Gov.br PKCE, passes cegos e guardas anti-captura);
- `codd_and_leontief_reputation.rs`, `community_quorum_delta_status_zero.rs`, `state_machine_atomicity.rs` (Piso de Leontief, Codd, Decisão 2-A, anti-maquiagem e atomicidade);
- `territory_multilayer.rs`, `city_wiki_surfaces.rs`, `hero_image_bank.rs`, `e2e_brasil.rs` (malhas multicamada, Enciclopédia Viva 3 Superfícies, Hero Bank e E2E nacional);
- `lakehouse_and_vector_harness.rs`, `oltp_ports_and_ledger_proof.rs`, `phase4_wasm_and_pwa_contract.rs` (Lakehouse, portas OLTP, provas Merkle e contrato PWA/WASM);
- `federation_active_client_e2e.rs`, `federation_frost_and_fork.rs`, `cybernetics_multi_instance.rs`, `temporal_vault_and_legal_packs.rs` (FROST distribuído, HyParView, Fork Pacífico, multi-instância e Cofre Temporal);
- Além de suítes dedicadas de `postgres_infra_e2e.rs`, resiliência/segurança, rotas estendidas e E2E PWA (`tests/pwa-e2e/`).
