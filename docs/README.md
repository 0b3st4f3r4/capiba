# Documentação Canônica do Capiba

Bem-vindo à documentação do **Capiba** — infraestrutura pública não-estatal de inteligência territorial, observabilidade anti-sombra e controle social antifraude cobrindo **todos os 5.571 municípios e 27 Unidades Federativas do Brasil**.

Use o roteiro abaixo de acordo com o que você busca entender ou operar:

---

## Roteiro de Leitura por Perfil

### 1. Para entender o projeto do zero (Visão Humana Ponta-a-Ponta)
- **[Guia Ponta-a-Ponta para Humanos](guia-ponta-a-ponta.md)** — Explica, com capturas reais de tela, animações e exemplos práticos, por que o Capiba existe e como funcionam suas 5 jornadas: Território, Diagnóstico Anti-Goodhart, Sinais & Matriz 3D, Dinheiro Público (`Sistema 3*`) e Proteção Anti-Retaliação (`Cofre Temporal`, `WASM`, `Federação`).
- **[Constituição e Modelo de Negócio](constituicao-e-modelo-de-negocio.md)** — As 4 Cláusulas Pétreas que impedem captura comercial ou estatal, o modelo **B2Counterpower**, a separação de poderes (Mantenedor ≠ Custódia FROST ≠ Núcleo Matemático) e a licença híbrida (`AGPL-3.0-only` + `MIT OR Apache-2.0`).

### 2. Para entender a engenharia, matemática e arquitetura de dados
- **[Arquitetura do Sistema](arquitetura.md)** — Visão técnica dos **8 crates Rust**, invariantes `#![no_std]`/zero-float, **Matriz 3D/RACI**, **Algedonia**, **2 Índices Transparentes + Codd (Decisão 2-A)**, **Enciclopédia Viva das 3 Superfícies**, **Harness Estocológico de IA** e **PWA Zero-Build + WASM**.
- **[ADR: Lakehouse Estocológico e Armazenamento Poliglota](arquitetura-lakehouse-estocologico.md)** — Especificação das 5 camadas zero-PII (`Bronze CAS`, `Iceberg/Parquet`, `GeoParquet/PMTiles`, `Grafo CSR`, `Vetorial Híbrido`), segregação do `IdentityVaultStore` e portas OLTP (`SQLite WAL` e `PostgreSQL 16+`).

### 3. Para auditar as fontes de dados oficiais
- **[Matriz Nacional de Dados Oficiais (6 Eixos A–F)](matriz-dados-nacionais.md)** — Lista de todas as fontes oficiais primárias (IBGE, SICONFI, PNCP, Receita QSA, TransfereGov, CNES, INEP, SUAS, SIPIA, IPEA, MinC, Senado, Câmara, TSE, Fala.BR), regras de proveniência (`ingested`, `entity_omission_verified`, `connector_pending`, `source_unavailable`) e política **Zero Dado Sintético em Produção**.

### 4. Para desenvolver, integrar via API ou rodar comandos do ETL
- **[Referência de API REST, CLI do ETL e Testes](referencia-api-e-cli.md)** — Mapa completo de todos os endpoints HTTP em `/api/*`, todas as flags e subcomandos do binário `capiba-etl` e comandos da suíte de verificação.
- **[Frontend PWA (`web/README.md`)](../web/README.md)** — Organização dos estilos CSS modulares, temas das 27 UFs, Voz Regional, Glossário em Linguagem Simples (Lei nº 15.263/2025), 26 módulos ES nativos, verificador cliente `capiba_wasm.wasm`, fila offline `IndexedDB` e `Service Worker`.

### 5. Para implantar e operar em produção
- **[Operação, Hardening e Deploy](operacao-e-deploy.md)** — Deploy 100% nacional em VPS brasileira (`Docker Compose + Caddy + Litestream S3`), automação **OpenTofu (Magalu Cloud)**, Kubernetes (**Umbrella Helm Chart + k3s**), Canary/Blue-Green, **Federação mTLS**, otimizações de RAM/disco e backend **PostgreSQL 16+**.

### 6. Para consultar o catálogo de serviços e o planejamento de evolução
- **[Catálogo de Serviços Atuais, Auditorias Técnicas e Propostas de Evolução](catalogo-servicos-e-propostas-evolucao.md)** — Inventário completo de serviços nos 11 domínios do Capiba, divergências código × documentação, 8 auditorias transversais verificadas (`file:line`/`wc -l`: variáveis globais, Big O, design/monólitos, DRY/"reuso sempre", segurança/LGPD, SRE k3s zero-downtime, qualidade E2E e ciência política/metodologia), 30 propostas `EVO-*` em 3 frentes e roadmap em 7 trilhas de time.
