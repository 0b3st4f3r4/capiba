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
