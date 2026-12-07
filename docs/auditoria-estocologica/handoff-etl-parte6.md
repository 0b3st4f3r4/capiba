# Handoff ETL — Parte VI (`The Trajectory of Aim`: Cap. `86`–`92`)

**Destinatário:** Segundo Swarm de ETL / Enriquecimento do Lakehouse (`capiba-etl`).  
**Origem:** Auditoria Estocológica Tri-Familiar (`stochology` Parte VI × `capiba`), estritamente **READ-ONLY** sobre conectores (deduplicado contra `handoff-etl-parte2.md`, `parte3.md`, `parte4.md` e `parte5.md`).

> [!IMPORTANT]
> **Invariantes transversais obrigatórios (Zero-PII & Codd 4-estados):**
> 1. Nenhuma nova coluna/métrica de `Fase 6B` altera `s_gov_ppm`, `s_epi_ppm` ou `s_vital_ppm` sem decisão explícita (selos diagnósticos laterais ficam fora dos índices compostos para blindar contra Goodhart).
> 2. Ausência em API/XLSX ≠ zero medido: respeitar `MeasuredZero` vs. `EntityOmissionVerified` vs. `ApplicableUnknown` / `Inapplicable`.
> 3. **ZERO PII** (sem CPF, nome civil em texto livre, telefone, e-mail ou endereço residencial de pessoas físicas).

---

## §1. Cap. `86` — Guard `T1` (*Posture Before the Bowstring Draws*, $P_3 \to P_2$) (`DEC-133`)

### Fase 6A — Bugs de Framing e Viés de Porta ($b_{\mathrm{door}}$) em Conectores Existentes

1. **`[P1/ETL-BUG | T1 Door Bias]` `crates/capiba-etl/src/connectors/pncp.rs:286-382` (`classify_policy_domain`):**
   - **Problema:** `norm.contains(...)` sem fronteira de palavra classifica contratos administrativos rotineiros em domínios **VITAIS** (corrompendo tanto a matriz de capital quanto `policy_domain_code` em `detect_contract_splitting` de `diagnostics.rs:245`):
     - `"ubs"` (`:313`) casa `"substituicao"`, `"subestacao"`, `"subsidio"`, `"subsolo"` -> `"saude"`;
     - `"upa"` (`:314`) casa `"ocupacao"`, `"desocupacao"`, `"roupas"` -> `"saude"`;
     - `"sus"` (`:320`) casa `"sustentavel"`, `"sustentabilidade"`, `"suspensao"` -> `"saude"`;
     - `"suas"` (`:327`) casa `"suas necessidades"` / `"suas instalacoes"` -> `"assistencia_social"`;
     - `"obra"` (`:350`) casa `"cobranca"`, `"dobradica"`, `"manobra"` e inclusive `"mao de obra"` (terceirização administrativa genérica) -> `"infraestrutura_saneamento_habitacao"`;
     - `"guarda"` (`:364`) casa `"guarda de documentos"` / `"salvaguarda"` -> segurança;
     - Concatenar `format!("{u} {object_summary}")` (`:288`) com `if/else if` joga `"Hospital da Criança"` para `"infancia_juventude"` antes de `"saude"`.
   - **Ação esperada:** substituir `.contains()` em siglas e termos curtos por correspondência por **token/fronteira de palavra** (`split(|c: char| !c.is_ascii_alphanumeric())`), neutralizar `"mao de obra"` antes do token `"obra"`/`"obras"`, restringir `"guarda"` a `"guarda municipal"`/`"guarda civil"`/`"gcm"`, avaliar `object_summary` prioritariamente antes de recorrer ao `unit_name`, e cobrir todas essas colisões em testes unitários de regressão.

2. **`[P1/ETL-BUG | T1 Door Bias]` `crates/capiba-etl/src/connectors/eixo_f_ouvidorias.rs:237-275` (`stream_parse_falabr_csv_with_adherence`):**
   - **Problema:** quando `esfera == "Municipal"` mas `municipio_do_orgao` vem vazio ou `"Não informado"`, o parser faz fallback silencioso para `municipio_manifestacao` (município de residência do cidadão manifestante, não do órgão competente) e em `:274-275` ainda insere esse território em **`adherent_muns`**, transformando falsamente municípios sem ouvidoria municipal aderente (`Inapplicable`) em aderentes e contaminando a taxa de resolução do órgão.
   - **Ação esperada:** remover o fallback silencioso para `municipio_manifestacao` na atribuição do órgão competente e contabilizar essas linhas explicitamente em `unattributed_municipal_rows` no relatório de proveniência (`territory_data_provenance`).

### Fase 6B — Oportunidades de Dados Abertos Zero-PII (`T1` *Pre-Draw Framing*)

| Prioridade | Fonte & Acesso | Objeto Estocológico (`Cap. 86`) | Restrições Zero-PII / Anti-Goodhart |
| :--- | :--- | :--- | :--- |
| **`[P1]`** | **PNCP — `PCA` (Plano de Contratações Anual)** (`https://pncp.gov.br/api/consulta/v1/pca`, público, sem chave) | Fita de controle pré-disparo ($\mathbf{u}_t$) da Lei 14.133/2021 para cruzar planejamento pré-exercício vs. contratos efetivos/emergenciais em `pncp.rs` (ancoragem externa anti-reframed *post hoc*) | Zero-PII; ausência do PCA no PNCP = `EntityOmissionVerified` ou `ApplicableUnknown` (nunca `MeasuredZero`); selo diagnóstico fora dos eixos compostos |
| **`[P1]`** | **SICONFI — `RREO Anexo 02` / `DCA I-E` por Subfunção** (`301` Atenção Básica vs. `302` Hospitalar; `365` Infantil vs. `361` Fundamental; `511` Saneamento Rural vs. `512` Urbano — API já conectada em `siconfi.rs:101-145`) | Evidencia escolhas de enquadramento pré-gasto e assimetria territorial dentro da mesma função orçamentária LOA sem novo provedor | Zero-PII; usa payload já consultado sem chave; estritamente selo lateral diagnóstico fora de `s_gov_ppm` |
| **`[P2]`** | **IBGE `MUNIC` — Caráter Deliberativo/Paritário e Reunião Efetiva (12m) dos Conselhos** (mesmo XLSX aberto já ingerido em `ibge_munic_sinisa_s2id.rs:560-619`) | Complementa a existência binária `munic_conselho_*` já ingerida, filtrando conselhos formalistas sem reunião nem paridade ($\mathrm{Cov}(\alpha_j, \alpha_{j'})$ / diversidade de porta `T1`) | Zero-PII; sem novo provedor; manter fora de `s_gov_ppm` para não incentivar formalismo burocrático |

---

## §2. Cap. `87` — Guard `T2` (*Aiming Against Counterfactual Winds*, $P_2 \to P_1$) (`DEC-137`)

### Fase 6A — Bugs de Agnotologia e Certeza Estagnada em Conector Existente

- **`[P1/ETL-BUG | T2 Agnotology & Stale Certainty]` `crates/capiba-etl/src/connectors/cgu_sancoes.rs:487-502, 674-718, 754-806`:**
  1. `read_first_csv_from_zip` (`:487-502`) lê cegamente `archive.by_index(0)` sem validar extensão `.csv` nem iterar múltiplos CSVs dentro do ZIP (se houver manifesto/README na posição `0` ou dump particionado, registros são perdidos silenciosamente).
  2. Em carga completa online, se algum cadastro nacional (`CEIS`, `CNEP` ou `CEPIM`) retornar `0` linhas por quebra de schema/download/HTML, `persist_cgu_sanctions_as_of_db` (`:754-806`) grava `"ingested"` e **`"measured_zero"`** (`contratadas_sancionadas_cgu_count = 0`) em todos os municípios em `active_contract_terrs`. **Atenção crítica de compatibilidade:** o teste unitário `cgu_sancoes.rs:1093-1102` invoca `persist_cgu_sanctions_as_of_db` com apenas 4 linhas de `CEIS` (`cnep == 0, cepim == 0`); portanto, a trava `ceis > 0 && cnep > 0 && cepim > 0 -> source_unavailable` (nunca `measured_zero`) deve ser aplicada no entrypoint online **`sync_cgu_sancoes`**, preservando a fixture unitária!
  3. O loop de marcação (`:674-718`) atualiza `contractors.metadata_json` e `public_facilities.metadata_json` apenas para CNPJs presentes em `by_cnpj`: entidades antes marcadas com `cgu_sanctioned: true` / `has_active_sanction: true` nunca têm a flag limpa após anulação ou expiração em dump completo válido. Reconciliar e limpar o status obsoleto nessas cargas completas (preservando `cgu_checked_at`).

### Fase 6B — Oportunidades Inéditas de Dados Abertos Zero-PII (`T2`)

| Prioridade | Fonte & Acesso | Objeto Estocológico (`Cap. 87`) | Restrições Zero-PII / Codd / Anti-Goodhart |
| :--- | :--- | :--- | :--- |
| **`[P1]`** | **Ministério da Saúde — `SISAGUA` (Água para Consumo Humano: Agrotóxicos, Coliformes & Cloro Residual)** (`dados.gov.br` / OpenDataSUS CSV aberto, sem chave, `ibge7`) | Espelho brasileiro de `Cap. 87 §6.2.1` (*Schäffer et al. 2023*): distingue amostras acima do VMP vs. ausência de laudos/monitoramento obrigatório *(distinto de `ANA Qualiágua` de rio bruto)* | Zero-PII; `0` laudos de agrotóxicos = `missing_test_coverage` / `ApplicableUnknown` (jamais `"água segura"`); selo lateral fora dos eixos compostos |
| **`[P1]`** | **IBAMA — Autos de Infração Ambiental & Áreas Embargadas** (`dadosabertos.ibama.gov.br`, CSV/JSON sem chave, `ibge7` + PJ `cnpj_root_8`) | Contrafactual regulatório federal independente (`T2`) cruzando embargos ativos PJ com `contractors` PNCP e totais municipais por `(ibge7, ano, status)` | **Estritamente Zero-PII:** descartar integralmente registros PF/CPF na entrada (`cgu_sancoes.rs:207`); selo lateral fora dos eixos compostos |
| **`[P2]`** | **DATASUS / OpenDataSUS — `SIM` Mortalidade Materna & Causas Evitáveis (`0–4` anos, Lista Brasileira)** (CSV/DBC sem chave, `ibge7`) | Contrafactual vital de evitabilidade (`T2`), distinto da mortalidade infantil geral (`outcomes.rs`) e de causas mal definidas `R00–R99` (`parte5 §5.2`) | Zero-PII; usar estritamente **`CODMUNRES`** (nunca `CODMUNOCOR`) + guarda obrigatória `small_live_births_lt_100` (`reputation.rs:498`) / agregação plurianual; selo lateral fora dos eixos |

---

## §3. Cap. `88` — Guard `T3` (*What the Wind Leaves on Stone*, $P_1 \to P_2$) (`DEC-140`)

### Fase 6A — Bug de Saturação MNAR & Quantil Degenerado em Conector Existente

- **`[P1/ETL-BUG | T3 MNAR Tail Saturation & Degenerate P99]` `crates/capiba-etl/src/connectors/contract_links.rs:496-613` (`compute_contract_tail_quantiles_tx`):**
  1. `:502-511` consulta `is_truncated = 1` apenas em `source_code = 'pncp_contracts'`, ignorando fontes `tce_*` truncadas no mesmo município/ano, e continua gravando `contracts_value_p90_brl`, `contracts_value_p99_brl` e `contracts_max_share_pct` apenas marcando `is_provisional = 1` (`:554`) — violando o Teorema de Saturação MNAR (`y_max = +∞ => q_U(p) = +∞` sob qualquer truncamento).
  2. Para `n < 100` (a guarda atual é `MIN_CONTRACTS_FOR_CONCENTRATION = 5`), `p99_idx` degenera em `n - 1` (`P99 == max` em `n = 5..99` e `P99 == P90 == max` em `n = 5..10`).
  - **Ação esperada:**
    - Verificar `is_truncated = 1` em `pncp_contracts` **e** em fontes `tce_*` do município/ano.
    - Suprimir `contracts_value_p90_brl` (sob truncamento ou `n < 10`), `contracts_value_p99_brl` (sob truncamento ou `n < 100`) e `contracts_max_share_pct` (sob truncamento ou `n < 5`), preservando `contracts_value_median_brl` marcada com `is_provisional = 1` quando aplicável.
    - **Limpeza residual obrigatória:** executar `DELETE FROM territory_indicators` das chaves de cauda suprimidas naquele `(mun_tid, ref_year)` para nunca reter valores obsoletos de execuções anteriores.
    - **Guarda de teste sincronizada:** atualizar o teste unitário `contract_links.rs:768-832` (atualmente semeia `"br-pe-olinda"` com `is_truncated = 1` e `n = 5` e asserta `tail_quantile_indicators_upserted == 9` e `Some((100_000_000, 1))` para `p90_brl`/`p99_brl`).

### Fase 6B — Oportunidades Inéditas de Dados Abertos Zero-PII (`T3`)

| Prioridade | Fonte & Acesso | Objeto Estocológico (`Cap. 88`) | Restrições Zero-PII / Codd / Anti-Goodhart |
| :--- | :--- | :--- | :--- |
| **`[P1]`** | **Ministério da Saúde — `SISVAN` (Estado Nutricional Infantil `0–5` anos + Taxa de Cobertura de Acompanhamento $f$)** (Relatórios Públicos / OpenDataSUS aberto, sem chave, `ibge7`) | Espelho cívico direto da identidade de Meng / cobertura $f$ (`88:78`): cruza desfecho nutricional infantil com a fração acompanhada $f$, impedindo interpretar baixa triagem como ausência de desnutrição | Zero-PII (agregado municipal); cobertura mínima/ausente -> `low_coverage_selection_warning` / `ApplicableUnknown` (nunca `0%`); selo lateral fora dos eixos compostos |
| **`[P1]`** | **Ministério da Saúde — `SIOPS` (% Receita Própria em Saúde `LC 141/2012`, Gasto Próprio per Capita & Situação de Transmissão/Homologação)** (Dados abertos MS sem chave, `ibge7`, safra bimestral/anual) | Auditoria bitemporal `T3` dupla camada: distingue inadimplência de transmissão (`EntityOmissionVerified` federal independente) de subexecução do piso constitucional de `15%` | Zero-PII; registrar status de transmissão/homologação + janela bitemporal (`bimestre/ano` × `data_homologacao`); selo lateral fora dos eixos compostos |
| **`[P2]`** | **FNDE / MEC — `SIOPE` (% MDE Constitucional `25%`, % FUNDEB Magistério `70%` & Situação de Transmissão Municipal)** (Dados Abertos FNDE sem chave, `ibge7`; distinto de `siconfi.rs:47`) | Contraparte educacional do `SIOPS`: separa omissão de prestação de contas no FNDE (`EntityOmissionVerified`) de subexecução homologada de MDE/Magistério | Zero-PII; preservar status Codd (`homologado` vs. `pendente/inadimplente`); selo lateral fora dos eixos compostos |
