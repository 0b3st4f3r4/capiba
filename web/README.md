# Capiba Web (PWA Zero-Build Mobile-First Nacional)

Interface web progressiva (PWA) **zero-build**, baseada em **ES Modules nativos**, verificador cliente **WebAssembly (`capiba_wasm.wasm`)** e conformidade total com **CSP estrita** (`script-src 'self' 'wasm-unsafe-eval'`), cobrindo **todos os 5.571 municípios e 27 Unidades Federativas do Brasil** sobre a API Rust/Axum (`capiba-api`).

## Estrutura de Arquivos

- `index.html` — Estrutura semântica HTML5 acessível com 4 abas principais (**Território**, **Diagnóstico**, **Enviar Sinal**, **Curadoria & Auditoria**), barra superior responsiva com compactação automática, navegação inferior mobile (`<= 768px`), botões flutuantes de ajuda contextual (`?` no canto inferior esquerdo) e retorno ao topo (canto inferior direito), além de modais/drawers nativos (`<dialog>` e HTML Popover API).
- `css/01-tokens.css` .. `css/05-a11y-utilities.css` + `uf-themes.css` — Design responsivo **Editorial Cobogó Solar** mobile-first com superfícies minerais algodão-cru/OLED, tramas CSS puras por bioma, notação matemática semântica (`<sub>`/`<sup>`), contraste WCAG AA/AAA (claro, escuro e alto contraste) e **27 esquemas de cores pelas bandeiras de cada UF** aplicados automaticamente conforme a cidade ativa.
- `app.js` + `js/*.js` (**33 módulos ES** em `web/js/`):
  - Base & UI: `state.js`, `format.js` (inclui `formatMathHtml` para subscritos/sobrescritos), `api.js`, `runtime-config.js`, `uf-theme.js`, `regional-voice.js` (regionalidades respeitosas alinhadas ao VOLP e divisões territoriais reais), `glossary.js` (Glossário em Linguagem Simples via HTML Popover API nativo + botões flutuantes `?` / Voltar ao topo), `methodology.js` (fichas metodológicas e alertas de subnotificação inversa/falácia ecológica), `logo-theme.js`, `accessibility.js` (inclui Modo Explicativo, Voz Regional e Modo Eco).
  - Conta, Busca & Notificações: `auth.js`, `device-crypto.js`, `pass-broker.js`, `pass-broker-page.js`, `omnibox.js`, `omnibox-ai.js` (`Alt+K` — busca na página com glossário offline, Web e Assistente IA Estocológico), `notifications.js`.
  - Território & Enciclopédia Viva: `territory.js`, `territory-map.js`, `territory-dossier.js` (mapa multicamada, dossiê territorial com selo `municipal_fallback` e *Resumo em 30s* / *Meus Lugares*), `city-wiki.js` (3 Superfícies `S_vital`, `S_epi`, `S_gov`), `city-hero-bank.js` (curadoria WebP das capitais, Modo Eco / `saveData`, e paisagem vetorial exclusiva por município + contorno geográfico IBGE), `solar-ephemeris.js`, `map-br.js` (27 UFs e comparador por grupos de pares).
  - Controle Social & Zero-Trust: `signals.js`, `reputation.js` (Diagnóstico 4D Não-Comparativo Anti-Goodhart), `capital.js`, `curation.js`, `curation-dispatch.js`, `vault.js` (Cofre Temporal Pré-Retaliação), `federation.js`, `wasm-verifier.js`, `wasm-fallback.js`.
- `wasm/capiba_wasm.wasm` — Binário WebAssembly gerado por `crates/capiba-wasm` para verificação local de hash-chain SHA-256, raízes de Merkle e kernels matemáticos.
- `assets/hero/` — Banco curado em WebP das 27 capitais (`manifest.json`), sem reutilizar foto de capital em municípios do interior (que recebem paisagem exclusiva do bioma + contorno IBGE).
- `offline-queue.js` — Fila local em IndexedDB (DTN) para rascunhos sem PII nem GPS.
- `manifest.webmanifest`, `icon.svg`, `logo*.png`, `logo.webp` — Metadados de instalação PWA (`logo.png` 512×512 otimizado para 37,5 KB).
- `sw.js` (`capiba-shell-v70`) — Service Worker com pré-cache do *app shell* completo + cache de leitura offline para catálogo DTN e banco hero (sem cache de mutações `/api/`).

## Fluxos Principais

1. **Território & Enciclopédia Viva**:
   - Carrega `/api/territories/{id}/geojson` (RPAs, Subprefeituras, Regiões Administrativas, distritos, bairros IBGE Censo 2022 e setores rurais/urbanos sem geometria sintética), panorama hero com saudação solar/clima, faixa *Resumo em 30 segundos & Meus Lugares* (`localStorage`, zero PII) e `/api/territories/{id}/wiki` nas 3 Superfícies não-compensáveis.
   - Seletor nacional dos 5.571 municípios e detecção de cidade por GPS **100% em memória** (`POST /api/location/auto-city`).
2. **Diagnóstico 4D Anti-Goodhart, Dinheiro Público & Brasil 27 UFs**:
   - Aba **Diagnóstico** (ícone estetoscópio, sem troféus) com leitura não-comparativa pelo pior eixo (Piso de Leontief), Selo de Carga Estrutural e Codd/Decisão 2-A; rastreamento de contratos PNCP, LOA SICONFI, alertas QSA × TSE, emendas TransfereGov, fila Sistema 3\* e comparador em `Brasil 27 UFs`.
3. **Enviar Sinal (Algedonia)**:
   - Guardrail **ECA & LGPD** com redirecionamento para **Disque 100** e **190**, prévia de roteamento na Matriz 3D (`POST /api/signals/preview-routing`), detecção de similares (`Eu também`) e fila offline.
4. **Curadoria, Cofre Temporal, Federação & WASM**:
   - Ofício PQC + Fala.BR, canais `.gov.br`, **Cofre Temporal Pré-Retaliação** (SHA-256 calculado 100% no dispositivo), verificação WASM do `audit_ledger` e status de **Federação & Lakehouse (`Fork Pacífico`)**.
