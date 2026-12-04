# Capiba Web (PWA Zero-Build Mobile-First Nacional)

Interface web progressiva (PWA) **zero-build**, baseada em **ES Modules nativos** e conformidade total com **CSP estrita** (`script-src 'self'`), cobrindo **todos os 5.571 municípios e 27 Unidades Federativas do Brasil** sobre a API Rust/Axum (`capiba-api`).

## Arquivos

- `index.html` — Estrutura semântica HTML5 acessível com abas principais (`Reputação & Ranking`, `Território`, `Enviar Sinal`, `Curadoria & Auditoria`) e seletor nacional de municípios.
- `css/01-tokens.css` .. `css/05-a11y-utilities.css` + `uf-themes.css` — Design responsivo Editorial Cívica Ultra-Limpa mobile-first com contraste WCAG AA/AAA (28/28 temas × 4 modos) e **27 esquemas de cores diferenciáveis pelas bandeiras de cada UF** aplicados automaticamente conforme a cidade selecionada ou detectada.
- `app.js` + `js/*.js` — Orquestrador ES modular (`state.js`, `format.js`, `api.js`, `uf-theme.js`, `auth.js`, `map-br.js`, `territory.js`, `signals.js`, `capital.js`, `reputation.js`, `curation.js`).
- `offline-queue.js` — Fila local em IndexedDB para rascunhos sem PII/GPS.
- `manifest.webmanifest` e `icon.svg` — Metadados de instalação PWA.
- `sw.js` (`capiba-shell-v51`) — Service Worker *stale-while-revalidate* para cache do *app shell* completo + cache de leitura offline para catálogo DTN (sem cache de mutações `/api/`).

## Fluxos Principais

1. **Território (Malhas Oficiais IBGE Censo 2022)**:
   - Carrega `/api/territories/{id}/geojson` a partir de `data/static/municipalities/{id}.geojson` (bairros, subdistritos, distritos ou setores censitários oficiais do IBGE, sem geometria sintética).
   - Seletor de municípios ativos ordenado por população (IBGE Censo 2022) + busca nacional nos 5.571 municípios e detecção por GPS em memória (`POST /api/location/auto-city`).
2. **Enviar Sinal (Algedonia)**:
   - Guardrail persistente **ECA & LGPD** com redirecionamento para **Disque 100** e **190**, prévia de roteamento na Matriz 3D (`POST /api/signals/preview-routing`), detecção de similares (`Eu também`) e fila offline.
3. **Curadoria, Rastreabilidade & Auditoria PQC**:
   - Contratos PNCP, alertas QSA × TSE, emendas TransfereGov, Ofício PQC + Fala.BR, canais oficiais validados e verificação do ledger/Merkle híbrido `ed25519+ml-dsa-65`.
