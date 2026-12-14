# Constituição e Modelo de Negócio do Capiba — Comuns de Contrapoder Cívico

Este documento formaliza o pacto constitucional, o arranjo jurídico-institucional, o modelo de sustentabilidade econômica **B2Counterpower**, a tripartição de poderes e a arquitetura de licenciamento híbrido do **Capiba**.

O Capiba é estruturado como um **Comuns de Contrapoder Cívico** (*Civic Counterpower Commons*): infraestrutura pública não-estatal voltada à inteligência territorial, observabilidade 4D anti-sombra, auditoria de capital público e proteção de direitos coletivos em todos os 5.571 municípios brasileiros.

---

## 1. As 4 Cláusulas Pétreas

As quatro cláusulas abaixo constituem o núcleo imutável da governança do Capiba. Nenhuma reforma estatutária, contrato comercial, convênio ou versão distribuída sob a marca institucional pode revogá-las ou relativizá-las:

1. **Cláusula Pétrea I — Zero Receita, Patrocínio ou Governança B2G e de Entes Auditáveis**
   - É terminantemente proibido aceitar receitas diretas ou indiretas, contratos de licenciamento, encomendas tecnológicas, patrocínios, emendas impositivas, fundos partidários/eleitorais, taxas de uso ou assentos de governança provenientes de:
     - **entes públicos estatais auditáveis pela plataforma** (União, Estados, Distrito Federal, Municípios, autarquias, fundações públicas — **inclusive universidades públicas e institutos públicos de pesquisa estatais** —, empresas estatais, órgãos do Ministério Público, Defensorias, Tribunais de Contas e conselhos estatais vinculados à Administração Pública);
     - empresas contratadas, fornecedoras registradas no PNCP/QSA, consórcios ou concessionárias de serviços públicos sujeitas à auditoria cívica do Capiba;
     - partidos políticos, fundos partidários/eleitorais (FEFC), mandatos parlamentares ou grupos de interesse vinculados a agentes políticos auditáveis.
   - **Delimitação estrita entre `B2Counterpower` e entes públicos/universidades públicas**:
     - Contratos remunerados **B2Counterpower** limitam-se exclusivamente a **entidades privadas sem fins lucrativos da sociedade civil organizada, OSCs, sindicatos, observatórios sociais independentes, veículos independentes, redes comunitárias e universidades/clínicas jurídicas privadas ou comunitárias sem contrato com o poder público auditável** (verificada em banco a inexistência de contrato público/PNCP, vínculo B2G ou fundo partidário, além da quarentena de 36 meses do Mantenedor e do teto `<= 5%` por `cnpj_root_8` e ano fiscal no `audit_ledger`).
     - **Universidades públicas (autarquias ou fundações públicas estatais), clínicas jurídicas de instituições públicas e conselhos públicos de controle social** fruem integralmente das ferramentas, dados e espelhos sob acesso aberto e gratuito (`Cláusula Pétrea III`) e do direito de auditoria e *fork* pacífico (`Cláusula Pétrea IV`), podendo também compor custódia criptográfica rotativa sem vínculo comercial com a mantenedora, **mas jamais podem celebrar contratos remunerados `B2Counterpower`, pagar taxas ou aportar recursos orçamentários públicos à mantenedora**.
   - O Capiba **não é GovTech** e não vende acesso, moderação, selos reputacionais ou painéis gerenciais ao Estado auditado.

2. **Cláusula Pétrea II — Zero Extração ou Monetização de Dados ou Atenção da População**
   - Vedação absoluta a anúncios, *tracking* comportamental, venda de perfis ou gamificação competitiva (pontos, medalhas, placares ou rankings de cidadãos). Os papéis da **Fauna Cívica Regional** (**Carcará** `NE`, **Boto** `N`, **Tamanduá-bandeira** `CO`, **João-de-barro** `SE` e **Quero-quero** `S`, além da Capivara-mãe) são estritamente funcionais e pedagógicos em Linguagem Simples (com fallback neutro Onda 2), mantendo **Cofre Temporal v2** e **Canal Seguro v2** neutros e sem login.
   - É proibida qualquer forma de venda, cessão onerosa, aluguel, perfilamento comportamental, corretagem de dados, publicidade direcionada ou engenharia de retenção/atenção sobre cidadãos usuários.
   - A proibição é reforçada **por construção no núcleo TCB (`capiba-core`)**: `RawCpf` e `RawDeviceCoords` não implementam `Debug`, `Display`, `Clone` ou `Serialize`; coordenadas geográficas são processadas exclusivamente em memória sem persistência; e todo texto público atravessa obrigatoriamente o guardrail ECA/LGPD (`privacy::sanitize_signal_text` → `SanitizedSummary`).

3. **Cláusula Pétrea III — Zero Paywall para Funcionalidades de Contrapoder Popular**
   - Todas as capacidades centrais de contrapoder permanecem **100% gratuitas, abertas e sem restrições artificiais** para cidadãos, movimentos populares, conselhos comunitários, associações de moradores e populações em vulnerabilidade habitacional (`fixed_residence`, `unhoused_vulnerability` e `unhoused_nomadic_choice`).
   - Incluem-se nesta garantia irrestrita: registro de sinais coletivos, corroboração (`me-too`), roteamento determinístico pela Matriz 3D/RACI, emissão de pacotes de protocolo pós-quânticos (`GET /api/signals/{id}/dispatch-pack`), visualização do Diagnóstico 4D Anti-Goodhart e dos 2 Índices Transparentes, cruzamento financeiro PNCP × QSA × SICONFI × Emendas, fila proativa Sistema 3\* (`S3*`), **Cofre Temporal Pré-Retaliação** (`/api/vault/{seal,verify}`), verificação local via **`capiba_wasm.wasm`** e verificação independente do `audit_ledger`.

4. **Cláusula Pétrea IV — Direito Garantido de Fork Pacífico (`ForkLocalLineage`) e Custódia Arquivística Contínua (`L24`)**
   - É garantido a qualquer comunidade, sindicato, universidade, observatório social ou coletivo territorial o direito inalienável de auditar, espelhar e bifurcar pacificamente o software, os esquemas e os acervos públicos de interesse coletivo (**`ForkLocalLineage`**), sem sanções técnicas, bloqueios contratuais ou invalidação retrospectiva de registros históricos selados.
   - Em consonância com a disciplina de **Justiça Arquivística Crítica e Testemunho Subalterno (`L24`)**, o histórico de denúncias corroboradas, vistorias S3\* e omissões verificadas é preservado em custódia arquivística contínua e replicada — impedindo o apagamento unilateral por "arquivos de álibi" ou curadoria institucional seletiva — mediante hash-chain SHA-256 (`audit_ledger`), âncoras Merkle assinadas com criptografia pós-quântica (`ed25519+ml-dsa-65` em `ledger_checkpoints`) e replicação contínua (ex.: Litestream e espelhos federados).

---

## 2. Estrutura Institucional e Jurídica no Brasil

Para sustentar as 4 Cláusulas Pétreas no ordenamento jurídico brasileiro sem depender de capital de risco nem de verbas estatais sujeitas a captura, a governança organiza-se em dois veículos complementares:

### 2.1 Associação Civil / Instituto sem Fins Lucrativos + Fundo Patrimonial (Lei nº 13.800/2019)

- **Entidade Mantenedora**: Associação Civil ou Instituto sem fins lucrativos (Código Civil, Arts. 53 a 61), cujo estatuto social incorpora as **4 Cláusulas Pétreas** como disposições irreformáveis e define como finalidade exclusiva a manutenção da infraestrutura aberta, da auditoria independente e da defesa de direitos difusos e coletivos.
- **Fundo Patrimonial (*Endowment* — Lei nº 13.800/2019)**: Constituição de Fundo Patrimonial vinculado à mantenedora por meio de Organização Gestora de Fundo Patrimonial, com patrimônio segregado dedicado à sustentabilidade de longo prazo da infraestrutura cívica, bolsas de pesquisa independente e defesa jurídica de guardiões e auditores comunitários.

### 2.2 Travas Estatutárias Anti-Captura

- **Teto Estatutário Rígido de `<= 5%` por Financiador (`cnpj_root_8` + Ano Fiscal)**: Nenhuma pessoa física, fundação filantrópica privada, entidade sindical, contratante B2Counterpower ou grupo empresarial ligado (agregado compulsoriamente por raiz de CNPJ de 8 dígitos — `cnpj_root_8` — e ano fiscal diretamente a partir dos lançamentos imutáveis no `audit_ledger`, vedada a autodeclaração) pode concentrar mais de **5% (cinco por cento) da receita anual total** da mantenedora. Contribuições ou contratos excedentes, bem como aportes de entes públicos estatais/B2G, contratadas públicas ou fundos partidários, são recusados de plano na camada de admissão contábil.
- **Proibição de Porta Giratória (*Revolving Door*)**:
  - É vedada a eleição ou contratação para a diretoria executiva, conselho fiscal ou colegiado técnico de qualquer pessoa que tenha ocupado cargo comissionado de direção/assessoramento superior no Poder Executivo ou atuado como sócia/administradora de contratada/concessionária auditável nos **36 meses anteriores**, bem como é imposta quarentena estatutária equivalente após o desligamento.
  - A violação acarreta destituição automática do mandato institucional e registro público do fato.
- **100% da Contabilidade Publicada no Próprio `audit_ledger` do Capiba**:
  - Todas as receitas (doações, rendimentos do Fundo Patrimonial, contratos B2Counterpower), despesas operacionais, remunerações e a verificação periódica do cumprimento do teto de `<= 5%` por financiador são registradas de forma aberta e verificável no próprio **`audit_ledger`** append-only do Capiba, acompanhadas de checkpoints Merkle assinados (`ed25519+ml-dsa-65`).

---

## 3. Portfólio de Sustentabilidade B2Counterpower

A sustentabilidade corrente da mantenedora apoia-se em serviços técnicos especializados voltados exclusivamente a **organizações privadas da sociedade civil, entidades de contrapoder, controle social não-estatal, pesquisa independente e litigância de interesse público sem contrato governamental** (*B2Counterpower*), sem jamais cobrar do cidadão ou celebrar contratos onerosos com entes públicos estatais, universidades públicas ou entidades contratadas/auditáveis (Cláusula Pétrea I):

1. **Nós Federados Gerenciados, Participação em Quóruns FROST e Espelhos ETL**
   - Provisionamento, monitoramento e operação de nós federados dedicados, infraestrutura de assinatura com limiar (**FROST `t-of-n`**) e espelhos completos de ingestão oficial (`capiba-etl` com Proveniência dos 6 Eixos A–F) contratados por **sindicatos, observatórios sociais independentes, OSCs, fundações privadas sem contrato governamental, veículos independentes e redes comunitárias** (universidades públicas e órgãos estatais operam apenas espelhos/forks próprios em acesso aberto sem contrato remunerado com a mantenedora).
   - Garante soberania de cópia, baixa latência territorial e continuidade arquivística (`L24`) mesmo diante de indisponibilidades ou pressões judiciais/políticas contra um nó isolado.

2. **Pacotes de Auditoria Forense Reproduzíveis Sob Demanda**
   - Montagem, validação determinística e empacotamento criptográfico de dossiês reprodutíveis cruzando **PNCP × QSA (Receita Federal) × Emendas Parlamentares (TransfereGov/MGI) × SICONFI (LOA) × Evidências de Campo / Sistema 3\*** (`field_audits_s3star`).
   - Contratados em regime `B2Counterpower` exclusivamente por **organizações de direitos humanos, núcleos privados de litigância estratégica, sindicatos e clínicas jurídicas de entidades privadas/comunitárias sem contrato público**, entregues com hashes SHA-256 das fontes oficiais primárias, trilha completa de `territory_data_provenance` e assinaturas pós-quânticas verificáveis (clínicas jurídicas de universidades públicas e conselhos estatais acessam o mesmo acervo aberto gratuitamente pela Cláusula Pétrea III, sem relação contratual onerosa).

3. **Treinamento em Auditoria de Campo `S3*` e Implantação Territorial**
   - Programas de formação presencial e remota para auditoria comunitária proativa de contratos e equipamentos em **silêncio de alto valor (`Sistema 3*`)**, validação anti-maquiagem de respostas oficiais, uso seguro de canais protocolares (Fala.BR, MP, Defensoria, TCE/TCU) e capacitação técnica para implantação autônoma ou *fork* local (`ForkLocalLineage`).

---

## 4. Separação de Poderes (Tripartição Técnica e Institucional)

Nenhuma instância única deve acumular autoridade jurídica, poder criptográfico de custódia e controle sobre as regras matemáticas de avaliação. O Capiba institui separação estrita entre três poderes independentes:

```text
+------------------------------------+     +------------------------------------+     +------------------------------------+
|       1. MANTENEDOR JURÍDICO       |     |     2. CUSTÓDIA CRIPTOGRÁFICA      |     |   3. NÚCLEO MATEMÁTICO SELADO      |
| Associação / Instituto + Fundo     | !=  |  Guardiões FROST t-of-n Rotativos  | !=  | capiba-stoch + capiba-core + wasm  |
| (Lei nº 13.800/2019)               |     |  (Independentes do Mantenedor)     |     | (#![no_std], 0 deps, 0 float)      |
+------------------------------------+     +------------------------------------+     +------------------------------------+
| - Contratos B2Counterpower         |     | - Assinatura de limiar t-of-n      |     | - Regras imutáveis (Leontief 4D,   |
| - Gestão do patrimônio & compliance|     | - Ancoragem Merkle externa (L24)   |     |   CoddValue, ECA/LGPD, SHA-256)    |
| - Teto <= 5% e contabilidade no    |     | - Rotação periódica de guardiões   |     | - Auditável e compilável em WASM   |
|   audit_ledger                     |     | - Sem acesso a PII (inexistente)   |     | - Separado da política executiva   |
+------------------------------------+     +------------------------------------+     +------------------------------------+
```

- **Mantenedor Jurídico (`!=` Custódia Criptográfica)**: A associação/instituto responde perante a lei civil e tributária, celebra contratos B2Counterpower dentro do teto `<= 5%` e publica sua contabilidade no `audit_ledger`. Todavia, **não detém unilateralmente** as chaves mestras dos guardiões nem pode suprimir âncoras históricas já emitidas.
- **Custódia Criptográfica (`FROST t-of-n` independente e rotativa `!=` Mantenedor)**: O poder de selar checkpoints institucionais, atestar espelhos oficiais e validar transições federadas é fracionado entre **guardiões independentes e rotativos** (ex.: universidades, observatórios sociais, sindicatos e coletivos técnicos distintos) em esquema de limiar `t-of-n`. Nenhuma entidade isolada — nem mesmo a diretoria do mantenedor — consegue forjar assinaturas, pausar verificações ou reescrever o arquivo histórico (`L24`).
- **Núcleo Matemático Puro Selado (`capiba-stoch` / `capiba-core` `!=` Mantenedor e Guardiões)**: As regras de cálculo de reputação anti-sombra, Piso de Leontief, lógica epistêmica (`CoddValue`), não-colapso de alertas de opacidade e vitalidade, guardrail ECA/LGPD e primitivos criptográficos residem em crates `#![no_std]` com `#![forbid(unsafe_code)]`, `#![deny(clippy::float_arithmetic)]` e **zero dependências externas**, compiláveis deterministicamente para WebAssembly. Qualquer observador externo pode verificar que o binário executado coincide com o código matemático auditado, sem "ajustes políticos" ocultos em banco de dados ou camada de aplicação.

---

## 5. Racional da Licença Híbrida

O workspace Rust e o cliente web do Capiba adotam um **modelo de licenciamento híbrido intencional**, calibrado para neutralizar a captura comercial/estatal da plataforma sem sacrificar a auditabilidade universal do núcleo matemático:

| Componente | Licença | Racional Estratégico |
| :--- | :--- | :--- |
| **`crates/capiba-store/`**<br/>**`crates/capiba-lakehouse/`**<br/>**`crates/capiba-etl/`**<br/>**`crates/capiba-federation/`**<br/>**`crates/capiba-api/`**<br/>**`web/`** (PWA) | **`AGPL-3.0-only`**<br/>([LICENSE-AGPL-3.0](../LICENSE-AGPL-3.0)) | **Escudo Anti-GovTech e Anti-Fechamento**: A Seção 13 da GNU AGPL-3.0 obriga qualquer operador que modifique o servidor, a federação, o lakehouse, o ETL ou o cliente web e os disponibilize em rede a publicar o código-fonte completo dessas modificações sob a mesma licença. Isso impede que fornecedores GovTech ou gestões públicas fechem o código, ocultem forks em nuvem proprietária, removam triggers append-only do `audit_ledger`, desativem alertas QSA/S3\* ou imponham paywalls sobre a plataforma. |
| **`crates/capiba-stoch/`**<br/>**`crates/capiba-core/`**<br/>**`crates/capiba-wasm/`** | **`MIT OR Apache-2.0`**<br/>([LICENSE-APACHE-2.0](../LICENSE-APACHE-2.0) / [NOTICE](../NOTICE)) | **Auditabilidade Máxima e Reuso Universal do Núcleo TCB**: O núcleo puro `#![no_std]` sem dependências externas e sua fronteira verificadora WebAssembly (`capiba-stoch` + `capiba-core` + `capiba-wasm`) adotam licenciamento permissivo dual padrão do ecossistema Rust. Isso permite auditoria livre por universidades, tribunais de contas, observatórios independentes, ferramentas de verificação formal e projetos cívicos irmãos, além de preservar total compatibilidade com os módulos internalizados do projeto **Stochology** (licença MIT). |

### Relação entre as Licenças e Integridade do Projeto

- Um terceiro que opere uma instância modificada de `capiba-api`, `capiba-store`, `capiba-lakehouse`, `capiba-etl`, `capiba-federation` ou `web/` pela rede permanece integralmente vinculado aos deveres de transparência de código-fonte da **`AGPL-3.0-only`**.
- Pesquisadores, auditores independentes e outros softwares cívicos que desejem reutilizar apenas as primitivas puras de decisão sob incerteza, Piso de Leontief, verificação Merkle/SHA-256, fronteira WASM ou tipos opacos de privacidade podem consumir `capiba-stoch`, `capiba-core` e `capiba-wasm` sob **`MIT OR Apache-2.0`**, observando os créditos registrados em [NOTICE](../NOTICE).
