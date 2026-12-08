//! National and state institutional graph scaffolding and universal 3D competence routing rules.

use capiba_store::db::DEFAULT_POLICY_DOMAINS;
#[cfg(feature = "sqlite")]
use capiba_store::db::Connection;
use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{SqlExec, SqlParam};
#[cfg(feature = "sqlite")]
use capiba_store::sql_db::SqliteConnRef;
use serde_json::json;

use super::catalog::StateDef;

/// Ensures the national foundation: `br` territory, federal agencies with LOA specialization,
/// and universal 3D Matrix rules (`authority_unit_id = NULL`) valid for all 5,570 municipalities.
pub fn ensure_national_foundation_db(db: &impl SqlExec) -> StoreResult<()> {
    let now = utc_now_iso();

    db.execute(
        "INSERT INTO territories (
            id, parent_id, level, name, ibge_code, geometry_ref,
            centroid_lat, centroid_lon, metadata_json, created_at
         ) VALUES ('br', NULL, 'country', 'Brasil', '76', NULL, -14.2350, -51.9253, '{\"iso2\":\"BR\"}', ?1)
         ON CONFLICT DO NOTHING",
        &[SqlParam::from(now.as_str())],
    )?;

    #[allow(clippy::type_complexity)]
    let fed_units: &[(&str, Option<&str>, &str, &str, &str, i64, i64, Option<&str>)] = &[
        ("presidencia-br", None, "Presidência da República (Ouvidoria-Geral / Casa Civil)", "executive", "executive_head", 1, 30, None),
        ("mdhc-br", Some("presidencia-br"), "Ministério dos Direitos Humanos e da Cidadania (MDHC / CONANDA)", "executive", "secretariat_or_ministry", 1, 20, Some("infancia_juventude")),
        ("mec-br", Some("presidencia-br"), "Ministério da Educação (MEC / FNDE)", "executive", "secretariat_or_ministry", 1, 20, Some("educacao")),
        ("ms-br", Some("presidencia-br"), "Ministério da Saúde (SUS)", "executive", "secretariat_or_ministry", 1, 20, Some("saude")),
        ("mds-br", Some("presidencia-br"), "Ministério do Desenvolvimento e Assistência Social (MDS / SUAS)", "executive", "secretariat_or_ministry", 1, 20, Some("assistencia_social")),
        ("minc-br", Some("presidencia-br"), "Ministério da Cultura (MinC)", "executive", "secretariat_or_ministry", 1, 20, Some("cultura_esporte_lazer")),
        ("mcidades-br", Some("presidencia-br"), "Ministério das Cidades", "executive", "secretariat_or_ministry", 1, 20, Some("infraestrutura_saneamento_habitacao,mobilidade_transporte")),
        ("mjsp-br", Some("presidencia-br"), "Ministério da Justiça e Segurança Pública (MJSP)", "executive", "secretariat_or_ministry", 1, 20, Some("seguranca_ordem_publica")),
        ("mma-ibama-br", Some("presidencia-br"), "Ministério do Meio Ambiente e IBAMA", "executive", "secretariat_or_ministry", 1, 20, Some("meio_ambiente_defesa_civil")),
        ("mpo-br", Some("presidencia-br"), "Ministério do Planejamento e Orçamento (MPO)", "executive", "secretariat_or_ministry", 1, 20, Some("orcamento_integridade_administracao")),
        ("congresso-br", None, "Congresso Nacional", "legislative", "legislative_house", 1, 30, None),
        ("comissao-dh-camara-br", Some("congresso-br"), "Comissão de Direitos Humanos, Minorias e Igualdade Racial (Câmara dos Deputados)", "legislative", "legislative_committee", 1, 30, None),
        ("mpf-br", None, "Ministério Público Federal (MPF / Procuradoria da República)", "public_prosecutor", "prosecutor_office", 1, 20, None),
        ("dpu-br", None, "Defensoria Pública da União (DPU)", "public_defender", "defender_nucleus", 1, 20, None),
        ("cgu-br", None, "Controladoria-Geral da União (CGU / Fala.BR)", "audit_and_control", "comptroller_or_ombudsman", 1, 20, None),
        ("tcu-br", None, "Tribunal de Contas da União (TCU)", "audit_and_control", "audit_court", 1, 30, None),
        ("stf-br", None, "Supremo Tribunal Federal (STF)", "judiciary", "judicial_court_or_vara", 0, 30, None),
    ];

    for &(id, parent, name, branch, kind, disp, sla, dom) in fed_units {
        db.execute(
            "INSERT INTO authority_units (
                id, parent_unit_id, name, branch, unit_kind, scope_level,
                can_receive_direct_dispatch, sla_days, policy_domain_code,
                official_channels_json, active, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, 'federal', ?6, ?7, ?8, '{}', 1, ?9)
             ON CONFLICT(id) DO UPDATE SET
                policy_domain_code = COALESCE(EXCLUDED.policy_domain_code, authority_units.policy_domain_code)",
            &[
                SqlParam::from(id),
                SqlParam::from(parent),
                SqlParam::from(name),
                SqlParam::from(branch),
                SqlParam::from(kind),
                SqlParam::Int(disp),
                SqlParam::Int(sla),
                SqlParam::from(dom),
                SqlParam::from(now.as_str()),
            ],
        )?;
        db.execute(
            "INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role)
             VALUES (?1, 'br', 'primary')
             ON CONFLICT DO NOTHING",
            &[SqlParam::from(id)],
        )?;
    }

    let insert_rule_sql = "INSERT INTO competence_routing_rules (
            id, policy_domain_code, demand_nature, federative_sphere,
            target_unit_kind, target_scope_level, authority_unit_id,
            raci_role, activation_stage, include_top_k_legislators, notes
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7, ?8, ?9, ?10)
         ON CONFLICT DO NOTHING";
    let mut seq = 0_usize;
    let mut add_u = |domain: &str,
                     nature: &str,
                     sphere: &str,
                     kind: &str,
                     scope: &str,
                     role: &str,
                     stage: i64,
                     top_k: i64,
                     notes: &str|
     -> StoreResult<()> {
        seq += 1;
        let rid = format!("nat-rule-{seq:04}");
        db.execute(
            insert_rule_sql,
            &[
                SqlParam::from(rid.as_str()),
                SqlParam::from(domain),
                SqlParam::from(nature),
                SqlParam::from(sphere),
                SqlParam::from(kind),
                SqlParam::from(scope),
                SqlParam::from(role),
                SqlParam::Int(stage),
                SqlParam::Int(top_k),
                SqlParam::from(notes),
            ],
        )?;
        Ok(())
    };

    for &(domain, _, _, _, _, _) in DEFAULT_POLICY_DOMAINS {
        let use_ct = matches!(
            domain,
            "infancia_juventude"
                | "educacao"
                | "saude"
                | "assistencia_social"
                | "cultura_esporte_lazer"
        );
        for sphere in ["sub_municipal", "municipal", "state", "federal"] {
            let (exec_scope, leg_scope, top_k, mp_scope, def_scope, aud_scope, jud_scope) =
                match sphere {
                    "sub_municipal" | "municipal" => {
                        ("municipal", "municipal", 3, "municipal", "state", "state", "municipal")
                    }
                    "state" => ("state", "state", 3, "state", "state", "state", "state"),
                    _ => ("federal", "federal", 0, "federal", "federal", "federal", "federal"),
                };

            // 1. service_or_infrastructure_gap
            if sphere == "sub_municipal" && domain == "infancia_juventude" {
                add_u(domain, "service_or_infrastructure_gap", sphere, "tutelary_council", "sub_municipal", "primary_executor", 1, 0, "Conselho Tutelar local como núcleo operacional primário.")?;
                add_u(domain, "service_or_infrastructure_gap", sphere, "rights_or_policy_council", "municipal", "articulator_requester", 1, 0, "Conselho Municipal dos Direitos da Criança e do Adolescente (CMDCA).")?;
            } else {
                add_u(domain, "service_or_infrastructure_gap", sphere, "secretariat_or_ministry", exec_scope, "primary_executor", 1, 0, "Secretaria/Ministério setorial competente pela função orçamentária LOA.")?;
                if use_ct {
                    add_u(domain, "service_or_infrastructure_gap", sphere, "tutelary_council", "sub_municipal", "articulator_requester", 1, 0, "Conselho Tutelar local atua como articulador territorial.")?;
                }
            }
            add_u(domain, "service_or_infrastructure_gap", sphere, "comptroller_or_ombudsman", exec_scope, "audit_control", 2, 0, "Controladoria e Ouvidoria acionadas no Estágio 2.")?;
            add_u(domain, "service_or_infrastructure_gap", sphere, "legislative_committee", leg_scope, "legislative_oversight", 2, top_k, "Comissão legislativa temática + parlamentares com base TSE no território.")?;
            add_u(domain, "service_or_infrastructure_gap", sphere, "prosecutor_office", mp_scope, "legal_guarantor", 3, 0, "Provocação direta ao Ministério Público no Estágio 3.")?;
            add_u(domain, "service_or_infrastructure_gap", sphere, "defender_nucleus", def_scope, "legal_guarantor", 3, 0, "Atuação coletiva da Defensoria Pública.")?;
            add_u(domain, "service_or_infrastructure_gap", sphere, "audit_court", aud_scope, "audit_control", 3, 0, "Fiscalização contábil e operacional pelo Tribunal de Contas.")?;
            add_u(domain, "service_or_infrastructure_gap", sphere, "judicial_court_or_vara", jud_scope, "judicial_forum_ref", 3, 0, "Foro judicial competente (somente referência — inércia judicial).")?;
            add_u(domain, "service_or_infrastructure_gap", sphere, "secretariat_or_ministry", "federal", "audit_control", 4, 0, "Escalonamento federativo ao Ministério setorial no Estágio 4.")?;

            // 2. rights_omission_or_denial
            add_u(domain, "rights_omission_or_denial", sphere, "secretariat_or_ministry", exec_scope, "primary_executor", 1, 0, "Executor intimado a sanar omissão coletiva de direito.")?;
            if use_ct {
                add_u(domain, "rights_omission_or_denial", sphere, "tutelary_council", "sub_municipal", "articulator_requester", 1, 0, "Conselho Tutelar requisita serviço público (ECA art. 136).")?;
            }
            add_u(domain, "rights_omission_or_denial", sphere, "prosecutor_office", mp_scope, "legal_guarantor", 2, 0, "Ministério Público acionado já no Estágio 2.")?;
            add_u(domain, "rights_omission_or_denial", sphere, "defender_nucleus", def_scope, "legal_guarantor", 2, 0, "Defensoria Pública acionada para tutela coletiva.")?;
            add_u(domain, "rights_omission_or_denial", sphere, "legislative_committee", leg_scope, "legislative_oversight", 2, top_k, "Fiscalização parlamentar + base TSE.")?;
            add_u(domain, "rights_omission_or_denial", sphere, "audit_court", aud_scope, "audit_control", 3, 0, "Auditoria de conformidade de política pública.")?;
            add_u(domain, "rights_omission_or_denial", sphere, "judicial_court_or_vara", jud_scope, "judicial_forum_ref", 3, 0, "Foro judicial de referência (inércia judicial).")?;
            add_u(domain, "rights_omission_or_denial", sphere, "secretariat_or_ministry", "federal", "audit_control", 4, 0, "Escalonamento federativo sistêmico.")?;

            // 3. normative_or_budget_need
            add_u(domain, "normative_or_budget_need", sphere, "legislative_committee", leg_scope, "legislative_oversight", 1, top_k, "Demanda normativa/orçamentária: Legislativo lidera no Estágio 1.")?;
            add_u(domain, "normative_or_budget_need", sphere, "executive_head", exec_scope, "primary_executor", 2, 0, "Chefia do Executivo para iniciativa orçamentária/LOA.")?;
            add_u(domain, "normative_or_budget_need", sphere, "audit_court", aud_scope, "audit_control", 3, 0, "Tribunal de Contas acompanha execução orçamentária.")?;
            add_u(domain, "normative_or_budget_need", sphere, "prosecutor_office", mp_scope, "legal_guarantor", 3, 0, "MP acompanha mínimos constitucionais.")?;
            add_u(domain, "normative_or_budget_need", sphere, "secretariat_or_ministry", "federal", "audit_control", 4, 0, "Articulação federativa de repasses.")?;

            // 4. institutional_misconduct (anti-conflict)
            add_u(domain, "institutional_misconduct", sphere, "comptroller_or_ombudsman", exec_scope, "audit_control", 1, 0, "Regra anti-conflito: Controladoria/Ouvidoria externa recebe primeiro.")?;
            add_u(domain, "institutional_misconduct", sphere, "prosecutor_office", mp_scope, "legal_guarantor", 1, 0, "Regra anti-conflito: Ministério Público apura irregularidade.")?;
            add_u(domain, "institutional_misconduct", sphere, "audit_court", aud_scope, "audit_control", 2, 0, "Tribunal de Contas apura dano ao erário.")?;
            add_u(domain, "institutional_misconduct", sphere, "legislative_committee", leg_scope, "legislative_oversight", 2, top_k, "Controle político externo pelo Legislativo.")?;
            add_u(domain, "institutional_misconduct", sphere, "judicial_court_or_vara", jud_scope, "judicial_forum_ref", 3, 0, "Foro judicial de referência (inércia judicial).")?;
            add_u(domain, "institutional_misconduct", sphere, "audit_court", "federal", "audit_control", 4, 0, "Escalonamento federal de integridade (TCU).")?;

            // 5. judicial_order_noncompliance
            add_u(domain, "judicial_order_noncompliance", sphere, "prosecutor_office", mp_scope, "legal_guarantor", 1, 0, "MP legitimado para executar decisão/TAC descumprido.")?;
            add_u(domain, "judicial_order_noncompliance", sphere, "defender_nucleus", def_scope, "legal_guarantor", 1, 0, "Defensoria atua no cumprimento de sentença coletiva.")?;
            add_u(domain, "judicial_order_noncompliance", sphere, "judicial_court_or_vara", jud_scope, "judicial_forum_ref", 1, 0, "Foro judicial onde tramita a obrigação (somente referência).")?;
            add_u(domain, "judicial_order_noncompliance", sphere, "comptroller_or_ombudsman", exec_scope, "audit_control", 2, 0, "Apuração administrativa pelo controle interno.")?;
            add_u(domain, "judicial_order_noncompliance", sphere, "executive_head", exec_scope, "primary_executor", 2, 0, "Chefia do Executivo intimada ao cumprimento.")?;
            add_u(domain, "judicial_order_noncompliance", sphere, "audit_court", aud_scope, "audit_control", 3, 0, "Tribunal de Contas acompanha responsabilidade fiscal.")?;
            add_u(domain, "judicial_order_noncompliance", sphere, "prosecutor_office", "federal", "legal_guarantor", 4, 0, "Escalonamento ao MPF.")?;

            // 6. community_partnership
            if use_ct {
                add_u(domain, "community_partnership", sphere, "tutelary_council", "sub_municipal", "articulator_requester", 1, 0, "Conselho Tutelar articula rede local e OSCs.")?;
            }
            add_u(domain, "community_partnership", sphere, "secretariat_or_ministry", exec_scope, "primary_executor", 1, 0, "Pasta executora formaliza parceria comunitária.")?;
            add_u(domain, "community_partnership", sphere, "legislative_committee", leg_scope, "legislative_oversight", 2, top_k, "Comissão legislativa apoia pactuação comunitária.")?;
            add_u(domain, "community_partnership", sphere, "executive_head", exec_scope, "primary_executor", 3, 0, "Integração intersetorial pela chefia do Executivo.")?;
            add_u(domain, "community_partnership", sphere, "secretariat_or_ministry", "federal", "audit_control", 4, 0, "Apoio federativo a programas de participação social.")?;
        }
    }

    Ok(())
}

/// SQLite-compatible wrapper for `ensure_national_foundation_db`.
#[cfg(feature = "sqlite")]
pub fn ensure_national_foundation(conn: &Connection) -> StoreResult<()> {
    ensure_national_foundation_db(&SqliteConnRef(conn))
}

/// Ensures a state (UF) and its full institutional graph (Governor, LOA Secretariats, Assembly,
/// State Prosecutor, Public Defender, Comptroller, Audit Court, and Judicial Court).
pub fn ensure_state_scaffolding_db(db: &impl SqlExec, st: &StateDef) -> StoreResult<String> {
    let now = utc_now_iso();
    let uf_low = st.uf.to_lowercase();
    let state_tid = format!("br-{uf_low}");
    let meta_json = json!({"uf": st.uf, "region": st.region, "capital": st.capital}).to_string();

    db.execute(
        "INSERT INTO territories (
            id, parent_id, level, name, ibge_code, geometry_ref,
            centroid_lat, centroid_lon, metadata_json, created_at
         ) VALUES (?1, 'br', 'state', ?2, ?3, NULL, ?4, ?5, ?6, ?7)
         ON CONFLICT DO NOTHING",
        &[
            SqlParam::from(state_tid.as_str()),
            SqlParam::from(st.name),
            SqlParam::from(st.ibge_code),
            SqlParam::Float(st.lat),
            SqlParam::Float(st.lon),
            SqlParam::from(meta_json.as_str()),
            SqlParam::from(now.as_str()),
        ],
    )?;

    let gov_id = format!("governo-{uf_low}");
    let leg_id = format!("legislativo-{uf_low}");
    let mp_id = format!("mp-{uf_low}");
    let dpe_id = format!("dpe-{uf_low}");
    let cge_id = format!("cge-{uf_low}");
    let tce_id = format!("tce-{uf_low}");
    let tj_id = format!("tj-{uf_low}");

    #[allow(clippy::type_complexity)]
    let units: Vec<(String, Option<String>, String, &str, &str, i64, i64, Option<&str>)> = vec![
        (gov_id.clone(), None, format!("Governo do Estado — {}", st.name), "executive", "executive_head", 1, 15, None),
        (format!("sec-educ-{uf_low}"), Some(gov_id.clone()), format!("Secretaria Estadual de Educação ({})", st.uf), "executive", "secretariat_or_ministry", 1, 15, Some("educacao")),
        (format!("sec-saude-{uf_low}"), Some(gov_id.clone()), format!("Secretaria Estadual de Saúde ({})", st.uf), "executive", "secretariat_or_ministry", 1, 15, Some("saude")),
        (format!("sec-dh-{uf_low}"), Some(gov_id.clone()), format!("Secretaria Estadual de Justiça, Direitos Humanos e Assistência ({})", st.uf), "executive", "secretariat_or_ministry", 1, 15, Some("assistencia_social,infancia_juventude")),
        (format!("sec-cult-{uf_low}"), Some(gov_id.clone()), format!("Secretaria Estadual de Cultura e Esportes ({})", st.uf), "executive", "secretariat_or_ministry", 1, 15, Some("cultura_esporte_lazer")),
        (format!("sec-infra-{uf_low}"), Some(gov_id.clone()), format!("Secretaria Estadual de Infraestrutura e Saneamento ({})", st.uf), "executive", "secretariat_or_ministry", 1, 15, Some("infraestrutura_saneamento_habitacao,mobilidade_transporte")),
        (format!("sec-seg-{uf_low}"), Some(gov_id.clone()), format!("Secretaria Estadual de Segurança Pública ({})", st.uf), "executive", "secretariat_or_ministry", 1, 10, Some("seguranca_ordem_publica")),
        (format!("sec-amb-{uf_low}"), Some(gov_id.clone()), format!("Órgão Estadual de Meio Ambiente e Defesa Civil ({})", st.uf), "executive", "secretariat_or_ministry", 1, 15, Some("meio_ambiente_defesa_civil")),
        (format!("sec-plan-{uf_low}"), Some(gov_id.clone()), format!("Secretaria Estadual de Planejamento e Fazenda ({})", st.uf), "executive", "secretariat_or_ministry", 1, 15, Some("orcamento_integridade_administracao")),
        (leg_id.clone(), None, format!("Assembleia Legislativa — {} ({})", st.leg_house, st.uf), "legislative", "legislative_house", 1, 15, None),
        (format!("comissao-est-{uf_low}"), Some(leg_id.clone()), format!("Comissões Temáticas e Direitos Humanos ({})", st.leg_house), "legislative", "legislative_committee", 1, 15, None),
        (mp_id.clone(), None, format!("Ministério Público do Estado — {} ({})", st.mp_acronym, st.name), "public_prosecutor", "prosecutor_office", 1, 15, None),
        (dpe_id.clone(), None, format!("Defensoria Pública Estadual — {} ({})", st.dpe_acronym, st.name), "public_defender", "defender_nucleus", 1, 15, None),
        (cge_id.clone(), None, format!("Controladoria-Geral do Estado ({})", st.uf), "audit_and_control", "comptroller_or_ombudsman", 1, 15, None),
        (tce_id.clone(), None, format!("Tribunal de Contas — {} ({})", st.tce_acronym, st.name), "audit_and_control", "audit_court", 1, 20, None),
        (tj_id.clone(), None, format!("Tribunal de Justiça — {} ({})", st.tj_acronym, st.name), "judiciary", "judicial_court_or_vara", 0, 30, None),
    ];

    // For PE, avoid overwriting detailed pilot IDs if already seeded, but ensure coverage on clean DBs
    let pe_already_detailed = st.uf == "PE"
        && db
            .query_opt("SELECT 1 FROM authority_units WHERE id = 'see-pe' LIMIT 1", &[])?
            .is_some();

    if !pe_already_detailed {
        for (id, parent, name, branch, kind, disp, sla, dom) in units {
            db.execute(
                "INSERT INTO authority_units (
                    id, parent_unit_id, name, branch, unit_kind, scope_level,
                    can_receive_direct_dispatch, sla_days, policy_domain_code,
                    official_channels_json, active, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, 'state', ?6, ?7, ?8, '{}', 1, ?9)
                 ON CONFLICT DO NOTHING",
                &[
                    SqlParam::from(id.as_str()),
                    SqlParam::from(parent.as_deref()),
                    SqlParam::from(name.as_str()),
                    SqlParam::from(branch),
                    SqlParam::from(kind),
                    SqlParam::Int(disp),
                    SqlParam::Int(sla),
                    SqlParam::from(dom),
                    SqlParam::from(now.as_str()),
                ],
            )?;
            db.execute(
                "INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role)
                 VALUES (?1, ?2, 'primary')
                 ON CONFLICT DO NOTHING",
                &[SqlParam::from(id.as_str()), SqlParam::from(state_tid.as_str())],
            )?;
        }
    }

    Ok(state_tid)
}

/// SQLite-compatible wrapper for `ensure_state_scaffolding_db`.
#[cfg(feature = "sqlite")]
pub fn ensure_state_scaffolding(conn: &Connection, st: &StateDef) -> StoreResult<String> {
    ensure_state_scaffolding_db(&SqliteConnRef(conn), st)
}
