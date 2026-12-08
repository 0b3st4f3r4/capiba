# Protocolo Operacional — Validação Participativa Onda 2 (por Bioma e UF)

Documento normativo operacional da **Validação Participativa Contínua (Onda 2)** do Capiba, em conformidade com a **Lei nº 15.263/2025 (Política Nacional de Linguagem Simples)** e implementado no núcleo `#![no_std]` ([participatory.rs](../crates/capiba-core/src/participatory.rs)), na API ([POST /api/curation/participatory-validation/evaluate](../crates/capiba-api/src/routes/reputation.rs)) e no cliente PWA ([regional-voice.js](../web/js/regional-voice.js)).

---

## 1. Desenho Amostral Estratificado (`2` Ondas: Pré-Beta e Contínua)

| Critério Amostral | Gate Normativo (`participatory.rs`) | Observação Operacional |
| :--- | :--- | :--- |
| **Tamanho mínimo por onda** | `N >= 60` sessões válidas (`MIN_PARTICIPATORY_SAMPLE_SIZE`) | Distribuição contínua por **bioma** (Amazônia, Caatinga, Cerrado, Mata Atlântica, Pampa, Pantanal) e **UF** |
| **Cobertura geopolítica** | Todas as **5 macrorregiões** (`N`, `NE`, `CO`, `SE`, `S`) | Cada macrorregião precisa estar representada na amostra da onda |
| **Independência associativa** | `>= 50%` (`>= 500_000` ppm) de moradores **sem vínculo** com OSC ou conselho | Evita viés de especialistas ou militância institucionalizada |
| **Recorte de baixa escolaridade** | `n >= 30` participantes no estrato nacional de baixa escolaridade | Gate nacional inegociável para validar compreensibilidade real |

---

## 2. Gates *Stop-the-Line* (Bloqueio Automático de Release)

A função determinística `evaluate_participatory_validation` (aritmética inteira `SCALE = 1_000_000`) bloqueia a liberação de release (`release_blocked = true`) sempre que ocorrer qualquer `StopTheLineReason`:

1. **Amostra ou estratificação insuficiente**: `N < 60`, ausência de alguma macrorregião, proporção de moradores sem vínculo `< 50%` (`500_000` ppm) ou estrato de baixa escolaridade `n < 30`.
2. **Tarefa 1 (Navegação e Leitura Territorial) abaixo de `80%`**: taxa `< 800_000` ppm (`TASK1_MIN_COMPLETION_PPM`).
3. **Tarefas 2–4 (Diagnóstico 4D, Envio de Sinal, Curadoria/Cofre) abaixo de `75%`**: taxa `< 750_000` ppm (`TASKS_2_TO_4_MIN_COMPLETION_PPM`).
4. **Vazamento de jargão técnico na Camada Cidadã Padrão (`plainGuide: true`)**: qualquer ocorrência (`technical_jargon_leaks > 0`) bloqueia o release até remoção ou isolamento exclusivo ao *Modo Auditoria*.
5. **Violações éticas de campo (`FieldProtocolSafetyAudit`)**: invalida ou bloqueia diante de risco à segurança dos participantes.

---

## 3. Fallback Automático Localizado (`regional-voice.js`)

Expressões regionais de [web/js/regional-voice.js](../web/js/regional-voice.js) têm o objetivo de aproximar a leitura territorial sem gerar confusão lexical. Na Onda 2, toda sessão registra a compreensão e eventuais confusões por par `(uf, biome_key)`:

- **Gatilho**: se a taxa de compreensão local ficar abaixo de **`75%`** (`LOCALIZED_VOICE_MIN_COMPREHENSION_PPM = 750_000`) ou se houver confusão registrada (`expression_confusion_count > 0`) em uma UF ou bioma, o avaliador emite `LocalizedVoiceFallbackDirective`.
- **Ação automática no PWA**: `applyParticipatoryFallbackState({ disabledUfs, disabledBiomes })` e `shouldFallbackToNeutralPlainLanguage({ uf, biomeKey })` alternam automaticamente `getTerritoryDivisionLabels`, `getCorroborationLabel`, `getBiomeSeasonalContext`, `getBiomeInfraHint` e `applyRegionalMicrocopy` para **Linguagem Simples neutra**, preservando os rótulos de territórios vividos (`LIVED_TERRITORY_LABELS`) e mantendo `plainGuide: true`.

---

## 4. Ética, LGPD e Segurança em Campo (`FieldProtocolSafetyAudit`)

Sob risco de retaliação armada ou vigilância territorial, o protocolo de pesquisa de campo é auditado por `FieldProtocolSafetyAudit`:

1. **Proibido testar com PWA instalado em área sob coerção armada** (`pwa_installed_in_coercion_area == true` gera `FieldSafetyViolationKind` imediato): testes nessas áreas só podem ocorrer em **ponto neutro extramuros** ou mediante *paper-prototyping* **sem marca identificadora do Capiba**.
2. **Zero CPF real em campo** (`real_cpf_used == true` bloqueia a auditoria): todo teste usa exclusivamente dados públicos ou fluxos simulados sem credencial real.
3. **Limpeza compulsória de armazenamento local** (`local_storage_wiped == false` bloqueia a auditoria): ao fim de cada sessão em aparelho compartilhado ou de campo, `localStorage`, `IndexedDB` e cache temporário devem ser integralmente apagados.
