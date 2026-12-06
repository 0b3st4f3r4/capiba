# Handoff para o 2º Swarm de ETL — Parte IV (The Framework: Caps. 42–50)

> **Escopo:** Achados tri-família inéditos verificados em conectores e oportunidades de enriquecimento de dados da **Parte IV** (`DEC-070`+).  
> **Nota de fronteira:** A auditoria principal não edita `crates/capiba-etl/src/connectors/` — os bugs abaixo ficam sob responsabilidade do 2º Swarm de ETL. Duplicatas já registradas em [handoff-etl-parte2.md](handoff-etl-parte2.md) (`DEC-054`: `cnes.rs:1035, 1220` leitos UTI privados e `cnes.rs:1042-1079` carga horária SUS) não são repetidas como novas.

---

## 1. Bugs Verificados em Conectores — Bloco Cap. 42 (`DEC-070`)

### 1.1 `[P1/ETL-BUG INÉDITO]` CNES (`cnes.rs:111-119, 745-753, 936-942, 984`): exclusão sistemática de Santas Casas / hospitais filantrópicos SUS (`nat_jur 3xxx`)
- **Onde:** [cnes.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/cnes.rs#L111-L119) (`infer_cnes_services_sphere`), [cnes.rs](file:///home/silvano-neto/Documents/capiba/crates/capiba-etl/src/connectors/cnes.rs#L745-L753) (`infer_bulk_cnes_sphere`) e `:936-942, 984`.
- **Problema (Cap. 42 §1.1 — *Arquivo Mutilado*, $\rho_{R,Y} < 0$):**
  1. Na API CNES (`:116-118`), o comentário afirma aceitar *"entidade sem fins lucrativos SUS"*, mas o filtro exige `nat != "1" && !(atende_sus == "S" && nat.starts_with('1'))`. Na tabela CONCLA/IBGE, entidades sem fins lucrativos são **`3xxx`** (ex.: `3069` Fundação Privada, `3999` Associação Privada / Santas Casas, IMIP), nunca `1xxx`.
  2. No Bulk ZIP nacional (`:749-753, 936-942, 984`), `infer_bulk_cnes_sphere` exige `nat.starts_with('1')` ou `CO_ESFERA_ADMINISTRATIVA` pública (`1/2/3/M/E/F`). Como estabelecimentos `3xxx` vêm sem esfera pública explícita em `tbEstabelecimento`, ficam de fora de `unit_to_mun` (`:984`), amputando silenciosamente **100%** dos seus leitos SUS (`rlEstabLeito`) e vínculos profissionais SUS (`tbCargaHorariaSus`) e distorcendo `cnes_leitos_sus` / `cnes_per_100k` em `s_vital_ppm`.
- **Ação esperada:** Aceitar entidades `nat_jur` `3xxx` conveniadas ao SUS — na API quando `atendeSus == "S"`, e no Bulk ZIP mediante presença em `rlEstabLeito` com `qt_sus > 0` ou em `tbCargaHorariaSus` com vínculo SUS (`tp_sus_nao_sus == 'S'`), classificando o vínculo institucional de forma explícita sem misturar rede puramente privada.
- **Nota sobre descoberta de ZIP:** `cnes.rs:1309-1319` já realiza descoberta dinâmica da competência mais recente via `list_ftp_dir_curl` (`:41` funciona apenas como fallback offline).

---

## 2. Oportunidades de Expansão de Dados Públicos (Bloco Cap. 42 — `DEC-070`)

1. **DATASUS SIH/SUS (internações mensais AIH por município) × `cnes_leitos_sus`:**
   - **Objetivo estocológico (Cap. 42 §1.4):** Estimar utilização hospitalar empírica $\rho_t = \mathbb{E}[S_t]/C_t$ (parede hiperbólica de Kingman $\rho_t \to 1^-$).
   - **Guarda de uso:** O SIH/SUS apresenta defasagem oficial de publicação de ~2 meses; deve entrar como sinal estrutural/retrospectivo de saturação de rede, jamais como telemetria sub-minuto de corte imediato.
