# Guia Ponta-a-Ponta do Capiba (Para Humanos)

Este guia explica **o que é o Capiba, por que ele foi construído desse jeito e como cada peça funciona do começo ao fim**, sem exigir que você leia código Rust ou conheça teoria matemática avançada para acompanhar.

![Tour completo do Capiba em execução sobre dados reais do Brasil](assets/tour-capiba.gif)

---

## 1. Qual problema o Capiba resolve?

Quem acompanha serviços públicos no Brasil esbarra sempre nos mesmos quatro obstáculos:

1. **Dados públicos quebrados em silos**: informações sobre orçamento (SICONFI), contratos (PNCP), sócios de empresas (Receita Federal), escolas (INEP), postos de saúde (CNES), assistência social (SUAS), parlamentares (TSE/Câmara/Senado) e mapas (IBGE) existem, mas raramente conversam no nível da rua ou do bairro.
2. **Ouvidorias onde quem erra julga a própria resposta**: em muitos canais tradicionais, o órgão público responde algo vago ou marca a reclamação como "concluída" sem que os moradores confirmem se o problema acabou de verdade.
3. **A armadilha das médias (Lei de Goodhart)**: quando um sistema dá uma única "nota média" para uma cidade ou secretaria, uma nota alta em burocracia ou atendimento rápido pode esconder um colapso grave na resolução real — ou punir injustamente cidades pobres por falta de dados que na verdade nem foram coletados pelo sistema.
4. **Risco de captura e retaliação**: plataformas dependentes de contratos com prefeituras ou governos acabam suavizando alertas incômodos; e servidores ou cidadãos que denunciam irregularidades podem sofrer retaliação se não houver prova criptográfica anterior.

O Capiba ataca esses quatro problemas com **regras verificáveis em código**, **dados oficiais primários** e **nenhum número inventado**.

---

## 2. O Ciclo Completo em 5 Jornadas

```mermaid
flowchart TD
    J1["1. Território & Enciclopédia Viva<br/>Descubra sua cidade (5.571 municípios)<br/>e veja o que é dado real vs omissão"]
    J2["2. Diagnóstico 4D Anti-Goodhart<br/>Leia os gargalos reais pelo pior eixo<br/>sem ranking competitivo enganoso"]
    J3["3. Enviar Sinal (Algedonia)<br/>Relate problemas coletivos com proteção ECA/LGPD<br/>e roteamento automático na Matriz 3D"]
    J4["4. Dinheiro Público & Sistema 3*<br/>Cruze contratos PNCP, sócios QSA, emendas<br/>e audite contratos silenciosos"]
    J5["5. Curadoria, Cofre & Zero-Trust<br/>Protocolo PQC (Fala.BR/MP), Cofre Anti-Retaliação,<br/>verificação WASM no navegador e Fork Pacífico"]

    J1 --> J2 --> J3 --> J4 --> J5
```

---

### Jornada 1 — Explorar qualquer um dos 5.571 municípios (Aba `Território`)

Ao abrir o Capiba, o aplicativo pode detectar sua cidade automaticamente pela localização do dispositivo (**processada 100% na memória RAM e descartada em seguida — o servidor nunca grava sua latitude/longitude**), ou você pode buscar e abrir qualquer um dos **5.571 municípios brasileiros** no seletor do topo.

![Tela Território mostrando o cabeçalho de Recife/PE, saudação solar, resumo em 30s, tema da bandeira estadual e botão ? de ajuda](assets/01-territorio-hero.png)

A interface adapta automaticamente suas cores à **bandeira da Unidade Federativa** ativa (27 temas estaduais) e até expressões locais nos botões de ação (`Voz regional`), mantendo contraste acessível (WCAG AA/AAA) nos modos claro e escuro, **Modo Eco** (economia de dados/energia) e responsividade mobile completa. Municípios do interior sem fotografia livre catalogada no Wikimedia jamais recebem a foto da capital estadual — exibem uma **paisagem vetorial exclusiva do seu bioma com o contorno geográfico oficial IBGE** da própria cidade e convite para contribuir foto livre. No canto inferior esquerdo há sempre um botão **`?`** (*Como ler esta tela* + glossário em Linguagem Simples) e, ao rolar a página, um botão **Voltar ao topo** no canto inferior direito:

![Adaptação automática às bandeiras estaduais, modo escuro e versão mobile](assets/temas-uf-e-mobile.gif)

Logo abaixo do cabeçalho territorial e da faixa **Resumo em 30 segundos & Meus Lugares** (salvos apenas no navegador), você encontra ferramentas oficiais sem dado sintético:

1. **Mapa Multicamada Oficial (`RPAs / Distritos / Bairros / Zona Rural`)**: construído apenas com malhas oficiais do IBGE Censo 2022 e divisões municipais reais — nunca com grades retangulares inventadas.
2. **Bacias, Biomas & Série Histórica 1989 → 2017 (Fase 3)**: consulta equipamentos públicos **reais** dentro de bacias e biomas por ponto georreferenciado exato (sem estimar por área) e apresenta séries históricas `1989 -> 2017` identificando municípios emancipados depois (`"Município ainda não existia neste ano"`).
3. **Enciclopédia Viva do Território (3 Superfícies Não-Compensáveis)**: organiza os fatos da cidade em três planos separados para que um não esconda o outro:
   - **Superfície Vital (`S_vital`)**: fuso horário oficial, ciclo solar e fotoperíodo, clima (Köppen), bioma, espécies locais e saúde básica (CNES, mortalidade infantil).
   - **Superfície Epistêmica (`S_epi`)**: o que **sabemos com certeza** e o que **está em ponto cego**. Mostra os indicadores do IBGE/INEP/SIM e o painel de **Proveniência dos 6 Eixos**, separando explicitamente:
     - `ingested`: fonte oficial baixada e conferida com hash `SHA-256`;
     - `entity_omission_verified`: o Capiba consultou o portal oficial, o portal respondeu, e **o ente público omitiu os dados obrigatórios** (gera alerta de opacidade);
     - `connector_pending`: conector ainda não implementado/rodado pelo Capiba (exibido como **"Não Auditado"**, nunca penaliza a cidade);
     - `source_unavailable`: portal do governo fora do ar no momento da coleta.
   - **Superfície de Governança (`S_gov`)**: equipamentos públicos, conselhos tutelares, organizações da sociedade civil (OSCs), canais oficiais e histórico financeiro.

![Mapa multicamada de Recife/PE e indicadores socioeconômicos oficiais IBGE, INEP e SIM](assets/02-territorio-mapa-wiki.png)

---

### Jornada 2 — Diagnosticar sem cair na armadilha de rankings (Aba `Diagnóstico`)

Na aba **Diagnóstico → Diagnóstico 4D**, o Capiba adota uma regra estrita contra a **Lei de Goodhart** (decisão `DEC-003`): **não há placar percentual competitivo** na vitrine principal para transformar municípios ou serviços públicos em um "campeonato de notas" (sem troféus nem pódios).

Em vez disso, cada secretaria, equipamento público, território ou mandato é diagnosticado com transparência total:

![Painel de Diagnóstico Territorial e de Entidades Não-Comparativo Anti-Goodhart](assets/03-diagnostico-4d.png)

Como ler o cartão de diagnóstico:

- **Piso de Leontief (o pior eixo manda)**: a responsividade cívica olha três eixos que **não se compensam**: (1) resolução confirmada em campo, (2) cumprimento de prazo (SLA) e (3) integridade das respostas (não contestadas por maquiagem). Se um órgão responde rápido no papel, mas nunca resolve em campo, o veredito reflete o eixo quebrado.
- **Selo de Carga Estrutural**: sempre aparece ao lado do diagnóstico mostrando dados do IBGE e cobertura da rede física. Isso evita confundir **má gestão** com **sobrecarga estrutural / subfinanciamento crônico** (por exemplo, um Conselho Tutelar atendendo 40 mil crianças com apenas 1 equipe).
- **Semântica de 4 Estados (`Codd`) e Decisão 2-A**: o sistema distingue "zero medido" de "dado desconhecido" (`A-mark`) ou "não aplicável" (`I-mark`). Pela **Decisão 2-A**, se há demanda cidadã suficiente mas o órgão tem `0` respostas auditáveis, ele nunca recebe selo `Regular` — fica contido em estado `Em Alerta` até responder com transparência.
- **Comparador em `Brasil 27 UFs`**: quando você realmente precisa comparar indicadores lado a lado entre 2 a 4 municípios (ex.: Recife × São Paulo), essa comparação fica isolada na subaba **Brasil 27 UFs & Comparador**, junto ao mapa agregado dos 27 estados.

![Mapa interativo das 27 Unidades Federativas e Comparador entre Municípios](assets/05-brasil-27-ufs.png)

---

### Jornada 3 — Relatar um problema coletivo e impedir "maquiagem" (Aba `Enviar Sinal`)

O Capiba recebe **exclusivamente sinais coletivos, estruturais e de ouvidoria de serviço público** (por exemplo: falta de água em uma escola, fila crônica em UBS, drenagem entupida no bairro).

![Formulário de envio de sinal algedônico com aviso ECA/LGPD e prévia de roteamento da Matriz 3D](assets/06-enviar-sinal.png)

O fluxo protege tanto quem relata quanto a seriedade do sistema:

1. **Barreira automática ECA & LGPD e Acolhimento**: antes de aceitar qualquer texto, o núcleo puro (`capiba-core`) bloqueia números de CPF, telefone, e-mail e relatos de violência individual envolvendo crianças ou adolescentes, redirecionando imediatamente para o **Disque 100** e **190** contextualizado, além de preservar **Linguagem Simples** ativa por padrão (Lei nº 15.263/2025) com botão para alternar para o Modo Auditoria.
2. **Conta cidadã soberana com inclusão habitacional**:
   - Ler é 100% aberto; criar um sinal ou clicar em **"Eu também passo por isso!"** exige conta cidadã com CPF único (armazenado apenas como `HMAC-SHA256` irreversível e máscara `***.***.***-XX`, com 2FA por e-mail e suporte opcional ao **Gov.br OIDC**).
   - O cadastro trata com igual dignidade três realidades: **residência fixa**, **situação de rua / vulnerabilidade** (sem exigir CEP ou rua, com ancoragem pública opcional em `Centro POP / CRAS / Abrigo`) e **mobilidade / escolha nômade**, além de **estadias temporárias** (`1..=90` dias) para quem está viajando ou trabalhando em outra cidade.
3. **Matriz 3D de Competências (RACI Determinístico)**: ao escolher o tema (um dos 10 macrocampos orçamentários da LOA) e a natureza do problema (ou ao selecionar diretamente um contrato/concessionária no formulário), o sistema calcula automaticamente quem deve responder em **4 estágios de escalonamento**:
   - **Estágio 1 (Operacional)**: órgão executor + conselho local (`CMS/CME/CMAS/CMDCA`); em serviços concedidos, aponta para **Agência Reguladora + Poder Concedente + PROCON**; e em territórios tradicionais/indígenas respeita a jurisdição específica (como `DSEI/SESAI + FUNAI`).
   - **Estágio 2 (Controle Político/Interno)**: chefia executiva + controladoria + comissão temática pareada com **Top-3 parlamentares mais votados no território pelo TSE**.
   - **Estágio 3 (Garantia Jurídica & Contas)**: Ministério Público, Defensoria Pública, Tribunal de Contas (com separação exata **`TCM` vs `TCE`** para `BA/GO/PA` e capitais `SP`/`RJ`) e referência informativa ao foro judicial.
   - **Estágio 4 (Federativo)**: secretarias estaduais, ministérios, Congresso, MPF e TCU.
   - Os alvos derivados da matriz são protegidos por **triggers anti-remoção** (`17` triggers no SQLite / `15` no PostgreSQL). Em casos sensíveis ou municípios pequenos (`< 5 mil hab` / `k < 5`), há embargo protetivo; já relatos contra contratadas/concessionárias passam por quórum protetivo dual (**Súmula 227 STJ**: `K >= 5` + `48h`) antes da vitrine pública.
4. **Ciclo de Vida Anti-Spam e Anti-Maquiagem**:
   - Todo relato nasce registrado no `audit_ledger` (`logged`), mas só ganha peso operacional após **corroboração** (1 organização popular verificada ou `>= 3` moradores distintos).
   - Quando atinge o limiar de urgência (`alert_ready`), gera um **Pacote de Despacho Pós-Quântico** (`dispatch-pack`) pronto para protocolo no **Fala.BR**, SEI ou Ministério Público.
   - Quando a autoridade responde, o caso **não fecha**: ele vai para `response_under_review` e só encerra como `resolved_confirmed` se a comunidade confirmar em campo; se contestar com evidência, escala automaticamente para o próximo estágio (`escalated`).

---

### Jornada 4 — Seguir o dinheiro público e auditar o silêncio (`Dinheiro Público` e `Sistema 3*`)

Na aba **Diagnóstico → Dinheiro Público** (e **Sistema 3\***), você acompanha o dinheiro público real em centavos exatos (`i64`, zero arredondamento de ponto flutuante):

![Rastreabilidade de contratos públicos reais do PNCP em Olinda/PE com classificação Sistema 3*](assets/04-dinheiro-publico.png)

- **Execução Orçamentária (LOA / SICONFI)**: empenhado, liquidado e pago por função orçamentária.
- **Contratos Reais (PNCP) + Sócios (Receita Federal QSA)**: lista contratos oficiais e cruza automaticamente os CNPJs com o quadro societário (`QSA`), sinalizando empresas com sócios compartilhados ou coincidências nominais com mandatos eleitos pelo TSE (sempre marcadas para checagem de homonímia).
- **Emendas Parlamentares (TransfereGov)**: transferências especiais ligadas ao município e aos parlamentares.
- **Detector de Divergência Financeira × Campo**: quando um contrato já tem `>= 60%` pago (ou `>= 15%` de aditivo) ao mesmo tempo em que equipamentos ligados a ele têm falhas corroboradas em campo, o alerta financeiro é anexado ao dossiê.
- **Sistema 3\* (Auditoria Proativa de Silêncio)**: contratos de alto valor (`>= R$ 500.000,00`) que não têm nenhuma denúncia nem vistoria viram uma fila prioritária de auditoria comunitária em campo (como visto nos cartões `"Não Auditado em Campo (Silêncio de Alto Valor — S3*)"` acima).

---

### Jornada 5 — Proteção anti-retaliação, verificação no navegador e Fork Pacífico (`Curadoria` & `Omnibox`)

A aba **Curadoria** reúne os mecanismos de auditoria independente, proteção de testemunhas e soberania dos dados:

#### 1. Cofre Temporal v2 & Canal Seguro v2 (`Zero Login · Zero Upload`)
Servidores públicos, terceirizados ou cidadãos que temam retaliação podem registrar uma prova de anterioridade de um documento, áudio, foto ou planilha **sem criar conta e sem enviar o arquivo para o servidor**. O navegador calcula o hash `SHA-256` localmente, assina em `capiba:vault:v2` vinculando `protective_mode` (com blindagem automática em municípios `< 5 mil hab` e territórios sub-municipais) e recebe um recibo privado com `seal_salt_hex` CSPRNG (não gravado no ledger público), contrassinado em criptografia pós-quântica (`ed25519+ml-dsa-65`) e espelhado na fita bitemporal `CustodyLedger`. Para comunicações sigilosas de testemunhas e conselhos sem vazar remetente ou destinatário, o **Canal Seguro v2** usa dead-drop cifrado ponta a ponta (`HKDF-SHA256` + AAD, padding discreto e *trial decryption* no navegador).

![Cofre Temporal Pré-Retaliação com cálculo de hash SHA-256 local no navegador sem login e sem upload](assets/07-curadoria-cofre.png)

#### 2. Verificação Local WASM, Federação FROST e Lakehouse (`Fork Pacífico`)
Em **Curadoria → Federação & Lakehouse**, qualquer pessoa pode auditar no próprio navegador a integridade da cadeia SHA-256 e das raízes de Merkle usando o módulo WebAssembly (`capiba_wasm.wasm`), inspecionar o status da federação (**HyParView**, quórum **FROST `t-of-n`**, watchdog solar de energia) e consultar o **Manifesto de Fork Pacífico** do Lakehouse aberto (arquivos Parquet/Iceberg, PMTiles e grafo societário CSR sem nenhum dado pessoal).

![Painel de Federação HyParView/FROST, verificação WASM local e Manifesto de Fork Pacífico do Lakehouse](assets/08-federacao-lakehouse.png)

#### 3. Busca Unificada e Assistente IA Estocológico (`Alt+K`)
O botão **Buscar (`Alt+K`)** abre a **Omnibox** com três modos: busca instantânea na página (incluindo verbetes do **Glossário em Linguagem Simples** 100% offline), busca web (via proxy DuckDuckGo no backend para preservar a política estrita de segurança do navegador) e **Assistente IA conectado ao Harness Estocológico**. Diferente de um chatbot comum, a IA só pode responder com base nas evidências reais do município e devolve citações rastreáveis, estado lógico (`FdeState`) e recibo `SHA-256`; se não houver evidência no arquivo, declara explicitamente a lacuna em vez de inventar resposta.

![Modal Omnibox aberto com busca na página, busca Web e Assistente IA multi-provedor](assets/09-omnibox-busca-ia.png)

#### 4. Experiência Mobile-First e Offline (DTN)
No celular (`<= 768px`), a navegação passa para a barra inferior fixa, e rascunhos de relatos são salvos localmente no `IndexedDB` (sem armazenar CPF ou GPS) via fila tolerante a atrasos (DTN) até o dispositivo recuperar conexão.

| Território Mobile (`390×844`) | Diagnóstico 4D Mobile (`390×844`) |
| :---: | :---: |
| <img src="assets/10-mobile-territorio.png" alt="Território no celular com barra de navegação inferior" width="280" /> | <img src="assets/11-mobile-diagnostico.png" alt="Diagnóstico 4D no celular" width="280" /> |

---

## 3. Fluxo Técnico Resumido (Da Fonte Oficial ao Celular)

```mermaid
flowchart LR
    A["1. Fontes Oficiais<br/>(IBGE, SICONFI, PNCP, TSE...)"] --> B["2. capiba-etl<br/>Valida, calcula SHA-256,<br/>grava proveniência"]
    B --> C["3. capiba-store<br/>Banco Cívico (51 tabelas · 17 triggers)<br/>!= Cofre LGPD (9 tabelas)"]
    B --> D["4. capiba-lakehouse<br/>Parquet zero-float · PMTiles<br/>Grafo CSR · Vetorial"]
    C --> E["5. capiba-api (Axum)<br/>Hardening CSP/HSTS/mTLS<br/>+ Harness IA"]
    D --> E
    F["6. capiba-federation<br/>FROST t-of-n · redb · Solar"] <--> E
    E --> G["7. PWA + capiba_wasm.wasm<br/>Verificação local no navegador<br/>+ Offline IndexedDB"]
```

---

## 4. Glossário Humano (Termos do Projeto em Linguagem Simples)

| Termo | O que significa na prática |
| :--- | :--- |
| **Zero Dado Sintético** | Regra que proíbe inventar números, notas estimadas, empresas falsas ou mapas genéricos em produção. Se não há dado oficial, mostra-se a lacuna real. |
| **Omissão Verificada (`entity_omission_verified`)** | Quando o Capiba consultou o portal oficial do governo, o portal funcionou, e ficou provado que o ente público deixou de publicar dados obrigatórios. |
| **Conector Pendente (`connector_pending`)** | Quando o Capiba ainda não tem (ou não rodou) o conector daquela fonte. Aparece como "Não Auditado" e **nunca** reduz a nota da cidade. |
| **Piso de Leontief** | Regra matemática onde a nota global nunca é uma média otimista: ela é limitada pelo **pior eixo** (se o prazo está ótimo mas a resolução é péssima, o veredito é crítico). |
| **Lei de Goodhart** | Fenômeno em que uma métrica vira meta de competição e as instituições passam a "jogar para o número" (maquiar dados) em vez de resolver o problema real. |
| **Codd 4-Estados (`Known`, `A-mark`, `I-mark`, `NotAskable`)** | Forma rigorosa de nunca confundir "zero ocorrências medidas" com "dado faltante" ou "pergunta que não se aplica àquele órgão". |
| **Decisão 2-A** | Regra que impede um órgão com `0` respostas auditáveis de receber selo `Regular` — ele permanece `Em Alerta` até prestar contas. |
| **Algedonia** | Mecanismo cibernético de "sinal de dor/alívio": relatos coletivos sobem de baixo para cima com peso proporcional à gravidade, corroboração popular e atraso de SLA. |
| **Matriz 3D / RACI** | Cruzamento automático de **Tema (LOA)** × **Natureza** × **Esfera** para descobrir exatamente quais órgãos, conselhos e parlamentares respondem pelo caso. |
| **Sistema 3\* (`S3*`)** | Auditoria proativa e aleatória de contratos caros (`>= R$ 500 mil`) que estão em "silêncio completo" (sem nenhuma denúncia nem vistoria). |
| **Cofre Temporal Pré-Retaliação** | Registro anônimo de hash `SHA-256` de uma prova no dispositivo (sem login e sem envio do arquivo), criando prova criptográfica de data e integridade. |
| **PQC (`ed25519+ml-dsa-65`)** | Assinatura digital híbrida que combina assinatura clássica (Ed25519) com padrão pós-quântico do NIST (`ML-DSA-65`), protegendo dossiês e âncoras no longo prazo. |
| **WASM Zero-Trust (`capiba_wasm.wasm`)** | Pequeno binário WebAssembly que roda dentro do seu navegador para conferir assinaturas, Merkle roots e fórmulas matemáticas sem confiar cegamente no servidor. |
| **FROST `t-of-n`** | Esquema criptográfico onde nenhuma instituição sozinha consegue assinar ou alterar checkpoints da federação: é preciso quórum mínimo de `t` entre `n` guardiões independentes. |
| **Fork Pacífico (`ForkLocalLineage`)** | Direito técnico e estatutário garantido para qualquer comunidade copiar o software e os dados públicos abertos (`Lakehouse`) e manter sua própria instância sem bloqueios. |
