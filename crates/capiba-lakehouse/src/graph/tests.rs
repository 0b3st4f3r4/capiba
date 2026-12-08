use super::*;

#[test]
fn csr_detects_shared_partner_ring_and_flags_homonymy() {
    let graph = CsrCivicGraph::new();
    let nodes = vec![
        GraphNode {
            kind: GraphEntityKind::Contractor,
            id: String::from("c1"),
            label: String::from("Empresa Alfa"),
        },
        GraphNode {
            kind: GraphEntityKind::Contractor,
            id: String::from("c2"),
            label: String::from("Empresa Beta"),
        },
        GraphNode {
            kind: GraphEntityKind::Partner,
            id: String::from("p1"),
            label: String::from("Fulano da Silva"),
        },
        GraphNode {
            kind: GraphEntityKind::Mandate,
            id: String::from("m1"),
            label: String::from("Fulano da Silva (Deputado)"),
        },
    ];
    let edges = vec![
        GraphEdgeInput {
            from_kind: GraphEntityKind::Partner,
            from_id: String::from("p1"),
            to_kind: GraphEntityKind::Contractor,
            to_id: String::from("c1"),
            edge_kind: GraphEdgeKind::PartnerOf,
            weight_cents: 0,
        },
        GraphEdgeInput {
            from_kind: GraphEntityKind::Partner,
            from_id: String::from("p1"),
            to_kind: GraphEntityKind::Contractor,
            to_id: String::from("c2"),
            edge_kind: GraphEdgeKind::PartnerOf,
            weight_cents: 0,
        },
        GraphEdgeInput {
            from_kind: GraphEntityKind::Partner,
            from_id: String::from("p1"),
            to_kind: GraphEntityKind::Mandate,
            to_id: String::from("m1"),
            edge_kind: GraphEdgeKind::NominalMatchHomonymyCheck,
            weight_cents: 0,
        },
    ];
    let stats = graph.rebuild_from_edges(&nodes, &edges).unwrap();
    assert_eq!(stats.node_count, 4);

    let report = graph
        .analyze_entity_neighborhood(GraphEntityKind::Contractor, "c1", 3)
        .unwrap();
    assert_eq!(report.shared_partner_rings.len(), 1);
    assert!(report.homonymy_verification_required);
    assert_eq!(report.nominal_mandate_matches.len(), 1);
}

#[test]
fn csr_detects_cgu_sanction_chain_through_contract() {
    let graph = CsrCivicGraph::new();
    let nodes = vec![
        GraphNode {
            kind: GraphEntityKind::Territory,
            id: String::from("br-pe-recife"),
            label: String::from("Recife"),
        },
        GraphNode {
            kind: GraphEntityKind::Contract,
            id: String::from("pc-1"),
            label: String::from("CT-01"),
        },
        GraphNode {
            kind: GraphEntityKind::Contractor,
            id: String::from("ctr-1"),
            label: String::from("Empresa Sancionada"),
        },
        GraphNode {
            kind: GraphEntityKind::Sanction,
            id: String::from("cgu:CEIS:1002"),
            label: String::from("CGU CEIS 1002 (IMPEDIMENTO)"),
        },
    ];
    let edges = vec![
        GraphEdgeInput {
            from_kind: GraphEntityKind::Contractor,
            from_id: String::from("ctr-1"),
            to_kind: GraphEntityKind::Contract,
            to_id: String::from("pc-1"),
            edge_kind: GraphEdgeKind::ContractedBy,
            weight_cents: 500_000,
        },
        GraphEdgeInput {
            from_kind: GraphEntityKind::Contract,
            from_id: String::from("pc-1"),
            to_kind: GraphEntityKind::Territory,
            to_id: String::from("br-pe-recife"),
            edge_kind: GraphEdgeKind::ContractedBy,
            weight_cents: 500_000,
        },
        GraphEdgeInput {
            from_kind: GraphEntityKind::Contractor,
            from_id: String::from("ctr-1"),
            to_kind: GraphEntityKind::Sanction,
            to_id: String::from("cgu:CEIS:1002"),
            edge_kind: GraphEdgeKind::SanctionedBy,
            weight_cents: 100_000,
        },
    ];
    graph.rebuild_from_edges(&nodes, &edges).unwrap();
    let rep = graph
        .analyze_entity_neighborhood(GraphEntityKind::Territory, "br-pe-recife", 3)
        .unwrap();
    assert_eq!(rep.sanctioned_entities.len(), 1);
    assert!(rep.sanctioned_entities[0].contains("CGU CEIS 1002"));
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_rebuild_ingests_multi_issuer_sanctions_and_preserves_cgu_compat() {
    let conn = Connection::open_in_memory().expect("mem");
    let db = CivicSqlDb::from_sqlite_connection(conn);
    db.init_schema().expect("schema");

    let meta = serde_json::json!({
        "cgu_sanctions": [
            {"registry": "CEIS", "code": "1002", "category": "IMPEDIMENTO", "fine_cents": 100_000}
        ],
        "tcu_certidoes": [
            {"emissor": "TCU", "tipo": "Inidôneos", "situacao": "CONSTA", "descricao": "Licitantes Inidôneos"},
            {"emissor": "CNJ", "tipo": "CNIA", "situacao": "CONSTA", "descricao": "Improbidade Administrativa"},
            {"emissor": "Portal da Transparência", "tipo": "CNEP", "situacao": "NADA_CONSTA", "descricao": "CNEP"}
        ],
        "ibama_sanctions": [
            {"registry": "AUTO_INFRACAO", "code": "IB-77", "category": "Desmatamento Ilegal", "fine_cents": 250_000}
        ],
        "pgfn_divida_ativa": {
            "inscricoes_count": 2,
            "total_consolidado_cents": 500_000,
            "sample_inscricoes": ["CDA-999"]
        }
    })
    .to_string();

    db.in_transaction(|tx| {
        use capiba_store::sql_db::SqlParam;
        tx.execute(
            "INSERT INTO territories (id, parent_id, level, name, created_at)
             VALUES ('br-pe-recife', NULL, 'municipality', 'Recife', '2026-01-01T00:00:00Z')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO policy_domains (code, popular_label, loa_function_code)
             VALUES ('educacao', 'Educação', '12') ON CONFLICT DO NOTHING",
            &[],
        )?;
        tx.execute(
            "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, created_at)
             VALUES ('pref-recife', 'Prefeitura', 'executive', 'executive_head', 'municipal', '2026-01-01T00:00:00Z')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO contractors (id, cnpj, legal_name, source_name, metadata_json, created_at)
             VALUES ('ctr-multi', '12.345.678/0001-99', 'Multi Sancionada LTDA', 'PNCP', ?1, '2026-01-01T00:00:00Z')",
            &[SqlParam::from(meta.as_str())],
        )?;
        tx.execute(
            "INSERT INTO public_contracts (id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code, object_summary, initial_value_cents, start_date, source_name, updated_at)
             VALUES ('pc-multi', 'CT-MULTI', 'ctr-multi', 'pref-recife', 'br-pe-recife', 'educacao', 'Obra', 1_000_000, '2026-01-01', 'PNCP', '2026-01-01T00:00:00Z')",
            &[],
        )?;
        Ok(())
    })
    .expect("seed");

    let graph = CsrCivicGraph::new();
    graph.rebuild_from_sql(&db).expect("rebuild");

    let rep = graph
        .analyze_entity_neighborhood(GraphEntityKind::Territory, "br-pe-recife", 3)
        .expect("analyze");
    assert_eq!(rep.sanctioned_entities.len(), 5, "CGU + TCU + CNJ + IBAMA + PGFN (NADA_CONSTA skipped)");
    assert!(rep.sanctioned_entities.iter().any(|s| s.contains("CGU CEIS 1002")));
    assert!(rep.sanctioned_entities.iter().any(|s| s.contains("TCU Inidôneos")));
    assert!(rep.sanctioned_entities.iter().any(|s| s.contains("CNJ CNIA")));
    assert!(rep.sanctioned_entities.iter().any(|s| s.contains("IBAMA AUTO_INFRACAO IB-77")));
    assert!(rep.sanctioned_entities.iter().any(|s| s.contains("PGFN SIDA CDA-999")));
    assert_eq!(rep.linked_contract_flow_cents, 1_000_000);
    assert_eq!(rep.total_linked_cents, 1_000_000);
    assert_eq!(
        rep.linked_sanction_stock_cents, 850_000,
        "multi-issuer sanctions (CGU 100k + IBAMA 250k + PGFN 500k) must all sum without collapse"
    );
}

#[test]
fn homonym_partners_with_distinct_pdoc_hash_do_not_form_false_ring() {
    let graph = CsrCivicGraph::new();
    let nodes = vec![
        GraphNode {
            kind: GraphEntityKind::Territory,
            id: String::from("br-pe-recife"),
            label: String::from("Recife"),
        },
        GraphNode {
            kind: GraphEntityKind::Contractor,
            id: String::from("c1"),
            label: String::from("Empresa Alfa"),
        },
        GraphNode {
            kind: GraphEntityKind::Contractor,
            id: String::from("c2"),
            label: String::from("Empresa Beta"),
        },
        GraphNode {
            kind: GraphEntityKind::Contract,
            id: String::from("k1"),
            label: String::from("CT-1"),
        },
        GraphNode {
            kind: GraphEntityKind::Contract,
            id: String::from("k2"),
            label: String::from("CT-2"),
        },
        GraphNode {
            kind: GraphEntityKind::Partner,
            id: String::from("pdoc-1"),
            label: String::from("João da Silva"),
        },
        GraphNode {
            kind: GraphEntityKind::Partner,
            id: String::from("pdoc-2"),
            label: String::from("João da Silva"),
        },
    ];
    let edges = vec![
        GraphEdgeInput {
            from_kind: GraphEntityKind::Partner,
            from_id: String::from("pdoc-1"),
            to_kind: GraphEntityKind::Contractor,
            to_id: String::from("c1"),
            edge_kind: GraphEdgeKind::PartnerOf,
            weight_cents: 0,
        },
        GraphEdgeInput {
            from_kind: GraphEntityKind::Partner,
            from_id: String::from("pdoc-2"),
            to_kind: GraphEntityKind::Contractor,
            to_id: String::from("c2"),
            edge_kind: GraphEdgeKind::PartnerOf,
            weight_cents: 0,
        },
        GraphEdgeInput {
            from_kind: GraphEntityKind::Contractor,
            from_id: String::from("c1"),
            to_kind: GraphEntityKind::Contract,
            to_id: String::from("k1"),
            edge_kind: GraphEdgeKind::ContractedBy,
            weight_cents: 100_000,
        },
        GraphEdgeInput {
            from_kind: GraphEntityKind::Contract,
            from_id: String::from("k1"),
            to_kind: GraphEntityKind::Territory,
            to_id: String::from("br-pe-recife"),
            edge_kind: GraphEdgeKind::ContractInTerritory,
            weight_cents: 0,
        },
        GraphEdgeInput {
            from_kind: GraphEntityKind::Contractor,
            from_id: String::from("c2"),
            to_kind: GraphEntityKind::Contract,
            to_id: String::from("k2"),
            edge_kind: GraphEdgeKind::ContractedBy,
            weight_cents: 200_000,
        },
        GraphEdgeInput {
            from_kind: GraphEntityKind::Contract,
            from_id: String::from("k2"),
            to_kind: GraphEntityKind::Territory,
            to_id: String::from("br-pe-recife"),
            edge_kind: GraphEdgeKind::ContractInTerritory,
            weight_cents: 0,
        },
    ];
    graph.rebuild_from_edges(&nodes, &edges).unwrap();
    let rep = graph
        .analyze_entity_neighborhood(GraphEntityKind::Territory, "br-pe-recife", 4)
        .unwrap();
    assert!(
        rep.shared_partner_rings.is_empty(),
        "homonym partners with distinct pdoc_hash must not form a false ring: {:?}",
        rep.shared_partner_rings
    );
}

#[cfg(feature = "sqlite")]
#[test]
fn homonymy_mandate_match_respects_territorial_uf_scope() {
    let conn = Connection::open_in_memory().expect("mem");
    let db = CivicSqlDb::from_sqlite_connection(conn);
    db.init_schema().expect("schema");

    db.in_transaction(|tx| {
        tx.execute(
            "INSERT INTO territories (id, parent_id, level, name, created_at)
             VALUES
                ('br-pe-recife', NULL, 'municipality', 'Recife', '2026-01-01T00:00:00Z'),
                ('recife-rpa-1', 'br-pe-recife', 'neighborhood', 'RPA 1 Recife', '2026-01-01T00:00:00Z'),
                ('br-pe-olinda', NULL, 'municipality', 'Olinda', '2026-01-01T00:00:00Z'),
                ('br-rs-porto-alegre', NULL, 'municipality', 'Porto Alegre', '2026-01-01T00:00:00Z')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO policy_domains (code, popular_label, loa_function_code)
             VALUES ('educacao', 'Educação', '12') ON CONFLICT DO NOTHING",
            &[],
        )?;
        tx.execute(
            "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, created_at)
             VALUES
                ('pref-recife', 'Pref Recife', 'executive', 'executive_head', 'municipal', '2026-01-01T00:00:00Z'),
                ('cam-olinda', 'Câmara Olinda', 'legislative', 'legislative_house', 'municipal', '2026-01-01T00:00:00Z'),
                ('cam-poa', 'Câmara POA', 'legislative', 'legislative_house', 'municipal', '2026-01-01T00:00:00Z')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role)
             VALUES
                ('cam-olinda', 'br-pe-olinda', 'primary'),
                ('cam-poa', 'br-rs-porto-alegre', 'primary')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO mandates (id, authority_unit_id, holder_name, role_title, term_start, status, created_at)
             VALUES
                ('m-pe', 'cam-olinda', 'Carlos Alberto Santos', 'Vereador PE', '2025-01-01', 'active', '2025-01-01T00:00:00Z'),
                ('m-rs', 'cam-poa', 'Carlos Alberto Santos', 'Vereador RS', '2025-01-01', 'active', '2025-01-01T00:00:00Z')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO contractors (id, cnpj, legal_name, source_name, created_at)
             VALUES ('ctr-pe', '11.222.333/0001-44', 'Construtora PE LTDA', 'PNCP', '2026-01-01T00:00:00Z')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO contractor_partners_qsa (contractor_id, partner_name, partner_doc_hash, role_description, reference_year, source_name)
             VALUES ('ctr-pe', 'Carlos Alberto Santos', 'doc-carlos-pe', 'Sócio', 2025, 'RFB')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO public_contracts (id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code, object_summary, initial_value_cents, start_date, source_name, updated_at)
             VALUES ('pc-pe', 'CT-PE', 'ctr-pe', 'pref-recife', 'recife-rpa-1', 'educacao', 'Obra', 100000, '2026-01-01', 'PNCP', '2026-01-01T00:00:00Z')",
            &[],
        )?;
        Ok(())
    })
    .expect("seed scope");

    let graph = CsrCivicGraph::new();
    graph.rebuild_from_sql(&db).expect("rebuild");
    let rep = graph
        .analyze_entity_neighborhood(GraphEntityKind::Contractor, "ctr-pe", 2)
        .expect("analyze");
    assert!(rep.homonymy_verification_required);
    assert_eq!(rep.nominal_mandate_matches.len(), 1);
    assert!(rep.nominal_mandate_matches[0].contains("Vereador PE"));
    assert!(!rep.nominal_mandate_matches[0].contains("Vereador RS"));
}

#[cfg(feature = "sqlite")]
#[test]
fn bfs_does_not_double_count_flows_and_separates_sanction_stock() {
    let conn = Connection::open_in_memory().expect("mem");
    let db = CivicSqlDb::from_sqlite_connection(conn);
    db.init_schema().expect("schema");

    let meta = serde_json::json!({
        "cgu_sanctions": [
            {"registry": "CEIS", "code": "9001", "category": "IMPEDIMENTO", "fine_cents": 500_000}
        ]
    })
    .to_string();

    db.in_transaction(|tx| {
        use capiba_store::sql_db::SqlParam;
        tx.execute(
            "INSERT INTO territories (id, parent_id, level, name, created_at)
             VALUES ('br-pe-recife', NULL, 'municipality', 'Recife', '2026-01-01T00:00:00Z')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO policy_domains (code, popular_label, loa_function_code)
             VALUES ('educacao', 'Educação', '12') ON CONFLICT DO NOTHING",
            &[],
        )?;
        tx.execute(
            "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, created_at)
             VALUES ('pref-recife', 'Pref Recife', 'executive', 'executive_head', 'municipal', '2026-01-01T00:00:00Z')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO mandates (id, authority_unit_id, holder_name, role_title, term_start, status, created_at)
             VALUES ('m-rec', 'pref-recife', 'Maria Silva Sauro', 'Prefeita', '2025-01-01', 'active', '2025-01-01T00:00:00Z')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO contractors (id, cnpj, legal_name, source_name, metadata_json, created_at)
             VALUES ('ctr-flow', '33.444.555/0001-66', 'Fluxo LTDA', 'PNCP', ?1, '2026-01-01T00:00:00Z')",
            &[SqlParam::from(meta.as_str())],
        )?;
        tx.execute(
            "INSERT INTO public_contracts (id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code, object_summary, initial_value_cents, start_date, source_name, updated_at)
             VALUES ('pc-flow', 'CT-FLOW', 'ctr-flow', 'pref-recife', 'br-pe-recife', 'educacao', 'Obra', 1_000_000, '2026-01-01', 'PNCP', '2026-01-01T00:00:00Z')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO parliamentary_amendments (id, mandate_id, territory_id, policy_domain_code, fiscal_year, allocated_cents, paid_cents, purpose, source_name, updated_at)
             VALUES ('am-flow', 'm-rec', 'br-pe-recife', 'educacao', 2026, 300_000, 0, 'Emenda teste', 'Transparencia', '2026-01-01T00:00:00Z')",
            &[],
        )?;
        Ok(())
    })
    .expect("seed flow");

    let graph = CsrCivicGraph::new();
    graph.rebuild_from_sql(&db).expect("rebuild");
    let rep = graph
        .analyze_entity_neighborhood(GraphEntityKind::Territory, "br-pe-recife", 4)
        .expect("analyze");
    assert_eq!(rep.linked_contract_flow_cents, 1_000_000);
    assert_eq!(rep.linked_amendment_flow_cents, 300_000);
    assert_eq!(rep.total_linked_cents, 1_300_000);
    assert_eq!(rep.linked_sanction_stock_cents, 500_000);

    let g = graph.inner.read().unwrap();
    assert!(g.edge_kinds.contains(&GraphEdgeKind::ContractInTerritory));
    assert!(g.edge_kinds.contains(&GraphEdgeKind::AmendmentToTerritory));
    assert!(!g.edge_kinds.contains(&GraphEdgeKind::MandateInTerritory));
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_csr_graph_rebuild_from_sql_works() {
    let require_pg = std::env::var("CAPIBA_REQUIRE_PG_TESTS").as_deref() == Ok("1");
    let pg_url = match std::env::var("CAPIBA_TEST_POSTGRES_URL") {
        Ok(v) if !v.trim().is_empty() => v,
        _ if require_pg => {
            panic!("CAPIBA_REQUIRE_PG_TESTS=1 requires CAPIBA_TEST_POSTGRES_URL to be set");
        }
        _ => return,
    };

    use capiba_store::sql_db::SqlParam;

    let db = CivicSqlDb::connect_postgres(&pg_url).expect("connect pg");
    db.init_schema().expect("init pg schema");

    let suffix = "pg_csr_test";
    let terr_id = format!("terr-{suffix}");
    let auth_id = format!("auth-{suffix}");
    let c1_id = format!("ctr-1-{suffix}");
    let c2_id = format!("ctr-2-{suffix}");
    let m_id = format!("mand-{suffix}");
    let pc_id = format!("pubctr-{suffix}");
    let am_id = format!("amend-{suffix}");
    let doc_hash = format!("doc-hash-{suffix}");

    db.in_transaction(|tx| {
        tx.execute(
            "INSERT INTO territories (id, parent_id, level, name, created_at)
             VALUES (?1, NULL, 'municipality', 'Recife PG Graph', '2026-01-01T00:00:00Z')
             ON CONFLICT(id) DO NOTHING",
            &[SqlParam::from(terr_id.as_str())],
        )?;
        tx.execute(
            "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, sla_days, active, created_at)
             VALUES (?1, 'Prefeitura Teste PG', 'executive', 'executive_head', 'municipal', 1, 15, 1, '2026-01-01T00:00:00Z')
             ON CONFLICT(id) DO NOTHING",
            &[SqlParam::from(auth_id.as_str())],
        )?;
        tx.execute(
            "INSERT INTO contractors (id, cnpj, legal_name, trade_name, entity_kind, source_name, created_at)
             VALUES (?1, '11.111.111/0001-11', 'Empresa PG Alfa LTDA', 'PG Alfa', 'empresa_privada', 'Teste', '2026-01-01T00:00:00Z'),
                    (?2, '22.222.222/0001-22', 'Empresa PG Beta LTDA', 'PG Beta', 'empresa_privada', 'Teste', '2026-01-01T00:00:00Z')
             ON CONFLICT(id) DO NOTHING",
            &[SqlParam::from(c1_id.as_str()), SqlParam::from(c2_id.as_str())],
        )?;
        tx.execute(
            "INSERT INTO mandates (id, authority_unit_id, holder_name, role_title, term_start, status, created_at)
             VALUES (?1, ?2, 'Maria Teste Silva', 'Vereadora', '2025-01-01', 'active', '2025-01-01T00:00:00Z')
             ON CONFLICT(id) DO NOTHING",
            &[SqlParam::from(m_id.as_str()), SqlParam::from(auth_id.as_str())],
        )?;
        tx.execute(
            "INSERT INTO contractor_partners_qsa (contractor_id, partner_name, partner_doc_hash, role_description, reference_year, source_name)
             VALUES (?1, 'Maria Teste Silva', ?3, 'Sócio-Administrador', 2025, 'RFB'),
                    (?2, 'Maria Teste Silva', ?3, 'Sócio-Administrador', 2025, 'RFB')
             ON CONFLICT(contractor_id, partner_doc_hash, reference_year) DO NOTHING",
            &[
                SqlParam::from(c1_id.as_str()),
                SqlParam::from(c2_id.as_str()),
                SqlParam::from(doc_hash.as_str()),
            ],
        )?;
        tx.execute(
            "INSERT INTO public_contracts (id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code, object_summary, initial_value_cents, amendments_value_cents, paid_value_cents, start_date, status, source_name, updated_at)
             VALUES (?1, 'CT-PG-001', ?2, ?3, ?4, 'educacao', 'Obra escola PG', 500000, 100000, 200000, '2026-02-01', 'active', 'PNCP', '2026-02-01T00:00:00Z')
             ON CONFLICT(id) DO NOTHING",
            &[
                SqlParam::from(pc_id.as_str()),
                SqlParam::from(c1_id.as_str()),
                SqlParam::from(auth_id.as_str()),
                SqlParam::from(terr_id.as_str()),
            ],
        )?;
        tx.execute(
            "INSERT INTO parliamentary_amendments (id, mandate_id, territory_id, policy_domain_code, fiscal_year, allocated_cents, paid_cents, purpose, source_name, updated_at)
             VALUES (?1, ?2, ?3, 'educacao', 2026, 300000, 0, 'Emenda PG teste', 'Transparencia', '2026-02-01T00:00:00Z')
             ON CONFLICT(id) DO NOTHING",
            &[
                SqlParam::from(am_id.as_str()),
                SqlParam::from(m_id.as_str()),
                SqlParam::from(terr_id.as_str()),
            ],
        )?;
        Ok(())
    })
    .expect("seed pg graph");

    let graph = CsrCivicGraph::new();
    let stats = graph.rebuild_from_sql(&db).expect("rebuild_from_sql pg");
    assert!(stats.node_count >= 6);
    assert!(stats.directed_edge_count >= 10);

    let report = graph
        .analyze_entity_neighborhood(GraphEntityKind::Contractor, &c1_id, 4)
        .expect("analyze pg contractor");
    assert!(report.homonymy_verification_required);
    assert!(!report.shared_partner_rings.is_empty());
    assert!(report.total_linked_cents >= 600_000);

    let _ = db.in_transaction(|tx| {
        tx.execute("DELETE FROM parliamentary_amendments WHERE id = ?1", &[SqlParam::from(am_id.as_str())])?;
        tx.execute("DELETE FROM public_contracts WHERE id = ?1", &[SqlParam::from(pc_id.as_str())])?;
        tx.execute("DELETE FROM contractor_partners_qsa WHERE partner_doc_hash = ?1", &[SqlParam::from(doc_hash.as_str())])?;
        tx.execute("DELETE FROM mandates WHERE id = ?1", &[SqlParam::from(m_id.as_str())])?;
        tx.execute("DELETE FROM contractors WHERE id IN (?1, ?2)", &[SqlParam::from(c1_id.as_str()), SqlParam::from(c2_id.as_str())])?;
        tx.execute("DELETE FROM authority_units WHERE id = ?1", &[SqlParam::from(auth_id.as_str())])?;
        tx.execute("DELETE FROM territories WHERE id = ?1", &[SqlParam::from(terr_id.as_str())])?;
        Ok(())
    });
}

#[test]
fn expired_and_suspended_sanctions_are_excluded_while_active_sanctions_remain() {
    let meta = serde_json::json!({
        "cgu_sanctioned": true,
        "cgu_sanctions": [
            {
                "registry": "CEIS",
                "code": "EXP-ISO",
                "category": "Inidoneidade",
                "end_date": "2024-05-01",
                "fine_cents": 100_000
            },
            {
                "registry": "CNEP",
                "code": "EXP-BR",
                "category": "Multa",
                "data_fim": "31/12/2025",
                "fine_cents": 200_000
            },
            {
                "registry": "CEPIM",
                "code": "SUSP-1",
                "category": "Impedimento",
                "situacao": "SUSPENSA JUDICIALMENTE",
                "end_date": "2029-12-31",
                "fine_cents": 300_000
            },
            {
                "registry": "CEIS",
                "code": "ACT-1",
                "category": "Impedimento Vigente",
                "end_date": "2029-12-31",
                "fine_cents": 400_000
            },
            {
                "registry": "CNEP",
                "code": "ACT-OPEN",
                "category": "Sem fim definido",
                "end_date": "Sem informação",
                "fine_cents": 150_000
            }
        ]
    });
    let active = extract_multi_issuer_sanctions_as_of(&meta, "12345678000199", "2026-12-05");
    let ids: Vec<&str> = active.iter().map(|(id, _, _)| id.as_str()).collect();
    assert_eq!(active.len(), 2, "only active sanctions should remain: {active:?}");
    assert!(ids.contains(&"cgu:CEIS:ACT-1:12345678000199"));
    assert!(ids.contains(&"cgu:CNEP:ACT-OPEN:12345678000199"));
    assert!(has_active_sanction_as_of(&meta, "2026-12-05"));

    let only_expired = serde_json::json!({
        "cgu_sanctioned": true,
        "cgu_sanctions": [
            { "registry": "CEIS", "code": "EXP-1", "end_date": "2021-01-01" },
            { "registry": "CNEP", "code": "SUSP-2", "situacao": "CUMPRIDA", "end_date": "2029-01-01" }
        ]
    });
    assert!(extract_multi_issuer_sanctions_as_of(&only_expired, "12345678000199", "2026-12-05").is_empty());
    assert!(!has_active_sanction_as_of(&only_expired, "2026-12-05"));

    // Non-ASCII multibyte straddling byte index 10 must return None instead of panicking;
    // future start_date must also be excluded as-of historical reference date.
    let utf8_and_future = serde_json::json!({
        "cgu_sanctioned": true,
        "cgu_sanctions": [
            { "registry": "CEIS", "code": "UTF8-ISO", "end_date": "2025-02-0á" },
            { "registry": "CEIS", "code": "UTF8-BR", "data_fim": "10/02/202á" },
            { "registry": "CNEP", "code": "FUTURE-1", "start_date": "2026-06-01", "end_date": "2029-12-31" }
        ]
    });
    assert_eq!(parse_sanction_date_ymd("2025-02-0á"), None);
    assert_eq!(parse_sanction_date_ymd("10/02/202á"), None);
    assert_eq!(parse_sanction_date_ymd("2025-02-29"), None);
    assert_eq!(parse_sanction_date_ymd("2025-02-31"), None);
    assert_eq!(parse_sanction_date_ymd("2025-04-31"), None);
    assert_eq!(parse_sanction_date_ymd("29/02/2025"), None);
    assert_eq!(parse_sanction_date_ymd("+202-01-01"), None);
    assert_eq!(
        parse_sanction_date_ymd("2024-02-29"),
        Some(String::from("2024-02-29"))
    );
    assert_eq!(
        parse_sanction_date_ymd("29/02/2024"),
        Some(String::from("2024-02-29"))
    );
    let as_of_jan =
        extract_multi_issuer_sanctions_as_of(&utf8_and_future, "12345678000199", "2026-01-15");
    assert_eq!(
        as_of_jan.len(),
        2,
        "FUTURE-1 must be excluded on 2026-01-15 while malformed dates do not panic: {as_of_jan:?}"
    );
    assert!(!as_of_jan.iter().any(|(id, _, _)| id.contains("FUTURE-1")));
    assert_eq!(
        extract_multi_issuer_sanctions_as_of(&utf8_and_future, "12345678000199", "2026-12-05")
            .len(),
        3,
        "when end_date is malformed (UTF-8), fallback keeps non-future entries while FUTURE-1 is active on 2026-12-05"
    );

    // P1-3B2 Gatecrasher: match_scope == "cnpj_root_8", suspended/installment statuses, and future leak without start_date
    let root8_group = serde_json::json!({
        "pgfn_sanctions": [{
            "registry": "SIDA",
            "code": "INS-FILIAL",
            "match_scope": "cnpj_root_8",
            "situacao": "ATIVA"
        }],
        "pgfn_divida_ativa": {
            "match_scope": "cnpj_root_8",
            "inscricoes_count": 3,
            "total_consolidado_brl": 900_000.0,
            "situacoes": ["EM COBRANCA"]
        }
    });
    assert!(extract_multi_issuer_sanctions_as_of(&root8_group, "12345678000199", "2026-12-05").is_empty());
    assert!(!has_active_sanction_as_of(&root8_group, "2026-12-05"));

    let inactive_pgfn = serde_json::json!({
        "pgfn_divida_ativa": {
            "match_scope": "cnpj14_exact",
            "inscricoes_count": 2,
            "total_consolidado_brl": 120_000.0,
            "situacoes": ["SUSPENSA", "PARCELADA"],
            "ref_period": "2024-Q1"
        }
    });
    assert!(!has_active_sanction_as_of(&inactive_pgfn, "2026-12-05"));

    let future_pgfn = serde_json::json!({
        "pgfn_sanctions": [{
            "registry": "SIDA",
            "code": "INS-2026",
            "match_scope": "cnpj14_exact",
            "situacao": "ATIVA",
            "ref_period": "2026-Q3",
            "checked_at": "2026-08-01T00:00:00Z"
        }],
        "pgfn_divida_ativa": {
            "match_scope": "cnpj14_exact",
            "inscricoes_count": 1,
            "total_consolidado_brl": 50_000.0,
            "situacoes": ["ATIVA"],
            "ref_period": "2026-Q3"
        }
    });
    assert!(!has_active_sanction_as_of(&future_pgfn, "2024-03-10"));
    assert!(has_active_sanction_as_of(&future_pgfn, "2026-09-01"));

    let dated_pgfn = serde_json::json!({
        "pgfn_sanctions": [{
            "registry": "SIDA",
            "code": "INS-OLD",
            "match_scope": "cnpj14_exact",
            "situacao": "ATIVA",
            "data_inscricao": "2023-05-01"
        }]
    });
    assert!(has_active_sanction_as_of(&dated_pgfn, "2024-03-10"));

    // P1-A / P1-B: exact paired format from procurement_pgfn_tcu.rs (situacoes/checked_at only on parent) + UTF-8 today_ymd
    let paired_inactive = serde_json::json!({
        "pgfn_divida_ativa": {
            "match_scope": "cnpj14_exact",
            "inscricoes_count": 2,
            "total_consolidado_brl": 120_000.0,
            "situacoes": ["SUSPENSA", "PARCELADA"],
            "ref_period": "2024-Q1",
            "checked_at": "2024-06-01T00:00:00Z"
        },
        "pgfn_sanctions": [{
            "issuer": "PGFN",
            "registry": "PGFN-SIDA",
            "code": "PGFN-SIDA",
            "category": "Divida Ativa SIDA",
            "fine_cents": 12_000_000,
            "match_scope": "cnpj14_exact"
        }]
    });
    assert!(!has_active_sanction_as_of(&paired_inactive, "2026-12-05"));

    let paired_future = serde_json::json!({
        "pgfn_divida_ativa": {
            "match_scope": "cnpj14_exact",
            "inscricoes_count": 1,
            "total_consolidado_brl": 90_000.0,
            "situacoes": ["ATIVA"],
            "ref_period": "2026-Q3",
            "checked_at": "2026-08-01T00:00:00Z"
        },
        "pgfn_sanctions": [{
            "issuer": "PGFN",
            "registry": "PGFN-SIDA",
            "code": "PGFN-SIDA",
            "category": "Divida Ativa SIDA",
            "fine_cents": 9_000_000,
            "match_scope": "cnpj14_exact"
        }]
    });
    assert!(!has_active_sanction_as_of(&paired_future, "2024-03-10"));
    let _no_panic_utf8 = has_active_sanction_as_of(&paired_future, "€€");
    assert!(has_active_sanction_as_of(&paired_future, "2026-09-01"));

    // Round 3 P2: "QN/YYYY" format separated from `is_principal == false` to test each guard independently
    let br_quarter_principal = serde_json::json!({
        "pgfn_divida_ativa": {
            "match_scope": "cnpj14_exact",
            "inscricoes_count": 1,
            "total_consolidado_brl": 50_000.0,
            "situacoes": ["ATIVA"],
            "ref_period": "Q3/2026",
            "is_principal": true
        }
    });
    assert!(!has_active_sanction_as_of(&br_quarter_principal, "2026-06-01"));
    assert!(has_active_sanction_as_of(&br_quarter_principal, "2026-09-01"));

    let coobligated_non_principal = serde_json::json!({
        "pgfn_divida_ativa": {
            "match_scope": "cnpj14_exact",
            "inscricoes_count": 1,
            "total_consolidado_brl": 50_000.0,
            "situacoes": ["ATIVA"],
            "ref_period": "2024-Q1",
            "is_principal": false
        }
    });
    assert!(!has_active_sanction_as_of(&coobligated_non_principal, "2026-09-01"));
}

#[test]
fn shared_cnpj_root8_index_surfaces_sanctioned_branch_first_without_clique_edges() {
    let graph = CsrCivicGraph::new();
    let nodes = vec![
        GraphNode {
            kind: GraphEntityKind::Contractor,
            id: String::from("ctr-matriz"),
            label: String::from("Grupo Alfa Matriz (12345678000195)"),
        },
        GraphNode {
            kind: GraphEntityKind::Contractor,
            id: String::from("ctr-filial-sanc"),
            label: String::from("Grupo Alfa Filial 02 (12.345.678/0002-76)"),
        },
        GraphNode {
            kind: GraphEntityKind::Contractor,
            id: String::from("ctr-filial-limpa"),
            label: String::from("Grupo Alfa Filial 03 (12345678000357)"),
        },
        GraphNode {
            kind: GraphEntityKind::Sanction,
            id: String::from("cgu:ceis:99"),
            label: String::from("CEIS Inidônea"),
        },
    ];
    let edges = vec![GraphEdgeInput {
        from_kind: GraphEntityKind::Contractor,
        from_id: String::from("ctr-filial-sanc"),
        to_kind: GraphEntityKind::Sanction,
        to_id: String::from("cgu:ceis:99"),
        edge_kind: GraphEdgeKind::SanctionedBy,
        weight_cents: 500_000,
    }];
    let stats = graph.rebuild_from_edges(&nodes, &edges).expect("rebuild");
    assert_eq!(stats.directed_edge_count, 2, "O(N) root8 index must not synthesize clique edges");

    let report = graph
        .analyze_entity_neighborhood(GraphEntityKind::Contractor, "ctr-matriz", 2)
        .expect("neighborhood");
    assert!(report.sanctioned_entities.is_empty(), "P1-3B2: filial sanction must not pollute root sanctioned_entities");
    assert_eq!(report.linked_sanction_stock_cents, 0);
    assert_eq!(report.shared_cnpj_root_branches.len(), 2);
    assert!(
        report.shared_cnpj_root_branches[0].contains("ctr-filial-sanc")
            || report.shared_cnpj_root_branches[0].contains("12.345.678/0002-76"),
        "sanctioned branch must rank first: {:?}",
        report.shared_cnpj_root_branches
    );
    assert!(report.shared_cnpj_root_branches[0].contains("filial com sanção ativa"));
    assert!(report.shared_cnpj_root_branches[1].contains("mesma raiz CNPJ"));
}

#[test]
fn csr_binary_snapshot_roundtrip_preserves_sha256_and_detects_tampering() {
    let graph = CsrCivicGraph::new();
    let nodes = vec![
        GraphNode {
            kind: GraphEntityKind::Territory,
            id: String::from("br-pe-recife"),
            label: String::from("Recife"),
        },
        GraphNode {
            kind: GraphEntityKind::Contractor,
            id: String::from("c1"),
            label: String::from("Empresa Alfa (12345678000195)"),
        },
        GraphNode {
            kind: GraphEntityKind::Contract,
            id: String::from("k1"),
            label: String::from("CT-1"),
        },
        GraphNode {
            kind: GraphEntityKind::Sanction,
            id: String::from("cgu:ceis:99"),
            label: String::from("CEIS Inidônea"),
        },
    ];
    let edges = vec![
        GraphEdgeInput {
            from_kind: GraphEntityKind::Contractor,
            from_id: String::from("c1"),
            to_kind: GraphEntityKind::Contract,
            to_id: String::from("k1"),
            edge_kind: GraphEdgeKind::ContractedBy,
            weight_cents: 1_500_000,
        },
        GraphEdgeInput {
            from_kind: GraphEntityKind::Contractor,
            from_id: String::from("c1"),
            to_kind: GraphEntityKind::Sanction,
            to_id: String::from("cgu:ceis:99"),
            edge_kind: GraphEdgeKind::SanctionedBy,
            weight_cents: 500_000,
        },
    ];
    let orig_stats = graph.rebuild_from_edges(&nodes, &edges).expect("rebuild");
    let orig_rep = graph
        .analyze_entity_neighborhood(GraphEntityKind::Contractor, "c1", 2)
        .expect("rep");

    let tmp_path = std::env::temp_dir().join(format!("capiba_csr_snap_{}.bin", std::process::id()));
    let _ = std::fs::remove_file(&tmp_path);
    graph.save_binary_snapshot(&tmp_path).expect("save snapshot");

    let reloaded = CsrCivicGraph::new();
    let loaded_stats = reloaded
        .load_binary_snapshot(&tmp_path)
        .expect("load snapshot");
    assert_eq!(loaded_stats, orig_stats);
    let loaded_rep = reloaded
        .analyze_entity_neighborhood(GraphEntityKind::Contractor, "c1", 2)
        .expect("loaded rep");
    assert_eq!(loaded_rep, orig_rep);

    // Flip 1 byte inside payload and assert SHA-256 verification fails
    let mut tampered = std::fs::read(&tmp_path).expect("read snap");
    tampered[12] ^= 0x01;
    std::fs::write(&tmp_path, tampered).expect("write tampered");
    assert!(reloaded.load_binary_snapshot(&tmp_path).is_err());

    let _ = std::fs::remove_file(&tmp_path);
}

#[test]
fn fiscal_edge_kind_enforces_causal_flow_and_capital_divergence_guarantees_by_construction() {
    let graph = CsrCivicGraph::new();
    let nodes = vec![
        GraphNode {
            kind: GraphEntityKind::Territory,
            id: String::from("br-pe-recife"),
            label: String::from("Recife"),
        },
        GraphNode {
            kind: GraphEntityKind::Contractor,
            id: String::from("ctr-1"),
            label: String::from("Empresa Alfa (12345678000195)"),
        },
        GraphNode {
            kind: GraphEntityKind::Contract,
            id: String::from("pc-fung"),
            label: String::from("Fundo Fungivel"),
        },
        GraphNode {
            kind: GraphEntityKind::Contract,
            id: String::from("pc-gap"),
            label: String::from("Lacuna Opaca"),
        },
        GraphNode {
            kind: GraphEntityKind::Partner,
            id: String::from("p-1"),
            label: String::from("Fulano de Tal"),
        },
        GraphNode {
            kind: GraphEntityKind::Mandate,
            id: String::from("m-1"),
            label: String::from("Fulano de Tal (Deputado)"),
        },
    ];

    // FungiblePool, OpaqueGap, and StructuralAffiliation (even with non-zero raw_weight_cents!)
    // must NEVER carry causal cents, NEVER create causal CSR edges, and NEVER trigger capital_divergence_alert.
    let non_causal_edges = vec![
        FiscalGraphEdgeInput::new(
            GraphEntityKind::Contractor,
            "ctr-1",
            GraphEntityKind::Contract,
            "pc-fung",
            GraphEdgeKind::FungiblePoolTransfer,
            FiscalEdgeKind::FungiblePool,
            9_000_000,
        ),
        FiscalGraphEdgeInput::new(
            GraphEntityKind::Contract,
            "pc-fung",
            GraphEntityKind::Territory,
            "br-pe-recife",
            GraphEdgeKind::ContractInTerritory,
            FiscalEdgeKind::FungiblePool,
            9_000_000,
        ),
        FiscalGraphEdgeInput::new(
            GraphEntityKind::Contractor,
            "ctr-1",
            GraphEntityKind::Contract,
            "pc-gap",
            GraphEdgeKind::OpaqueFiscalGap,
            FiscalEdgeKind::OpaqueGap,
            8_000_000,
        ),
        FiscalGraphEdgeInput::new(
            GraphEntityKind::Partner,
            "p-1",
            GraphEntityKind::Contractor,
            "ctr-1",
            GraphEdgeKind::PartnerOf,
            FiscalEdgeKind::StructuralAffiliation,
            7_000_000, // forced to 0 by construction!
        ),
        FiscalGraphEdgeInput::new(
            GraphEntityKind::Partner,
            "p-1",
            GraphEntityKind::Mandate,
            "m-1",
            GraphEdgeKind::NominalMatchHomonymyCheck,
            FiscalEdgeKind::StructuralAffiliation,
            6_000_000, // forced to 0 by construction!
        ),
    ];

    // Assert constructor already zeroed non-DeterministicKey weights
    assert!(non_causal_edges.iter().all(|e| e.weight_cents == 0));
    assert!(!evaluate_causal_capital_divergence_alert(
        &non_causal_edges,
        900_000,
        250_000,
        5,
        2,
    ));

    let stats = graph
        .rebuild_from_epistemic_edges(&nodes, &non_causal_edges)
        .expect("rebuild");
    // Only the 2 StructuralAffiliation edges (4 directed edges) exist in CSR; FungiblePool & OpaqueGap create 0 edges!
    assert_eq!(stats.directed_edge_count, 4);

    let rep = graph
        .analyze_entity_neighborhood(GraphEntityKind::Contractor, "ctr-1", 3)
        .expect("report");
    assert_eq!(rep.linked_contract_flow_cents, 0);
    assert_eq!(rep.total_linked_cents, 0);
    assert!(!rep.capital_divergence_alert_eligible);
    assert_eq!(rep.fungible_pool_edges_ignored, 2);
    assert_eq!(rep.opaque_gap_edges_ignored, 1);
    assert_eq!(rep.internal_homonymy_leads.len(), 1);
    assert!(rep.internal_homonymy_leads[0].contains("internal_homonymy_lead"));
    assert!(rep.structural_affiliation_leads.iter().any(|l| l.contains("StructuralAffiliation/QSA")));

    // Now add a real DeterministicKey contract edge -> causal flow sums and divergence becomes eligible
    let mut with_det = non_causal_edges;
    with_det.push(FiscalGraphEdgeInput::new(
        GraphEntityKind::Contractor,
        "ctr-1",
        GraphEntityKind::Contract,
        "pc-det",
        GraphEdgeKind::ContractedBy,
        FiscalEdgeKind::DeterministicKey,
        1_250_000,
    ));
    with_det.push(FiscalGraphEdgeInput::new(
        GraphEntityKind::Contract,
        "pc-det",
        GraphEntityKind::Territory,
        "br-pe-recife",
        GraphEdgeKind::ContractInTerritory,
        FiscalEdgeKind::DeterministicKey,
        0,
    ));
    assert!(evaluate_causal_capital_divergence_alert(
        &with_det, 800_000, 0, 3, 0,
    ));
    graph
        .rebuild_from_epistemic_edges(&nodes, &with_det)
        .expect("rebuild with det");
    let rep_det = graph
        .analyze_entity_neighborhood(GraphEntityKind::Territory, "br-pe-recife", 3)
        .expect("rep det");
    assert_eq!(rep_det.linked_contract_flow_cents, 1_250_000);
    assert_eq!(rep_det.total_linked_cents, 1_250_000);
    assert!(rep_det.capital_divergence_alert_eligible);
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_rebuild_traces_mandate_codevasf_contract_target_territories_and_cnpj_root8() {
    let conn = Connection::open_in_memory().expect("mem");
    let db = CivicSqlDb::from_sqlite_connection(conn);
    db.init_schema().expect("schema");

    db.in_transaction(|tx| {
        tx.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
             VALUES
                ('br-pe-petrolina', NULL, 'municipality', 'Petrolina', '2611101', '2026-01-01T00:00:00Z'),
                ('br-ba-juazeiro', NULL, 'municipality', 'Juazeiro', '2918407', '2026-01-01T00:00:00Z'),
                ('br-sem-ibge', NULL, 'custom_zone', 'Zona Sem IBGE7', NULL, '2026-01-01T00:00:00Z')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO policy_domains (code, popular_label, loa_function_code)
             VALUES ('infraestrutura', 'Infraestrutura', '15') ON CONFLICT DO NOTHING",
            &[],
        )?;
        tx.execute(
            "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, created_at)
             VALUES
                ('auth-codevasf', 'CODEVASF 3a SR', 'executive', 'autarchy_or_agency', 'federal', '2026-01-01T00:00:00Z'),
                ('cam-fed', 'Câmara dos Deputados', 'legislative', 'legislative_house', 'federal', '2026-01-01T00:00:00Z')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO mandates (id, authority_unit_id, holder_name, role_title, term_start, status, created_at)
             VALUES ('m-fed-1', 'cam-fed', 'Dep. Sertão Exemplo', 'Deputado Federal', '2025-01-01', 'active', '2025-01-01T00:00:00Z')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO contractors (id, cnpj, legal_name, source_name, created_at)
             VALUES
                ('ctr-matriz', '44.555.666/0001-10', 'Obras Rio LTDA Matriz', 'PNCP', '2026-01-01T00:00:00Z'),
                ('ctr-filial', '44.555.666/0002-91', 'Obras Rio LTDA Filial BA', 'PNCP', '2026-01-01T00:00:00Z')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO public_contracts (id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code, object_summary, initial_value_cents, start_date, source_name, metadata_json, updated_at)
             VALUES
                ('pc-codevasf-1', 'CV-001/2026', 'ctr-matriz', 'auth-codevasf', 'br-pe-petrolina', 'infraestrutura', 'Adutora regional', 2_500_000, '2026-01-15', 'PNCP', '{\"mandate_id\":\"m-fed-1\"}', '2026-01-15T00:00:00Z')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO contract_target_territories (contract_id, territory_id, allocation_share_ppm, source_name, created_at)
             VALUES
                ('pc-codevasf-1', 'br-ba-juazeiro', 500000, 'PNCP', '2026-01-15T00:00:00Z'),
                ('pc-codevasf-1', 'br-sem-ibge', 500000, 'PNCP', '2026-01-15T00:00:00Z')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO fiscal_flow_edges (id, source_node_type, source_node_id, target_node_type, target_node_id, edge_kind, weight_cents, fiscal_year, territory_id, source_name, created_at)
             VALUES ('fe-pool-1', 'mandate', 'm-fed-1', 'territory', 'br-ba-juazeiro', 'FungiblePool', 9_999_999, 2026, 'br-ba-juazeiro', 'SICONFI', '2026-01-15T00:00:00Z')",
            &[],
        )?;
        Ok(())
    })
    .expect("seed codevasf");

    let graph = CsrCivicGraph::new();
    graph.rebuild_from_sql(&db).expect("rebuild");

    let rep = graph
        .analyze_entity_neighborhood(GraphEntityKind::Mandate, "m-fed-1", 4)
        .expect("mandate neighborhood");
    assert_eq!(rep.linked_contract_flow_cents, 2_500_000);
    assert_eq!(rep.fungible_pool_edges_ignored, 1);
    assert!(
        !rep.development_intermediary_chains.is_empty(),
        "expected Mandate -> CODEVASF -> Contract -> TargetTerritories chain: {rep:?}"
    );
    assert!(
        rep.shared_cnpj_root_branches
            .iter()
            .any(|b| b.contains("44555666") && b.contains("Filial BA"))
    );

    // Target territory without explicit ibge7 must NOT receive a causal ContractTargetTerritory edge (ignored as OpaqueGap)
    assert!(rep.opaque_gap_edges_ignored >= 1);
    assert!(graph
        .analyze_entity_neighborhood(GraphEntityKind::Territory, "br-sem-ibge", 2)
        .is_err());

    // Target territory with explicit ibge7 (`2918407`) IS deterministically reachable!
    let rep_ba = graph
        .analyze_entity_neighborhood(GraphEntityKind::Territory, "br-ba-juazeiro", 3)
        .expect("juazeiro reachable via ContractTargetTerritory");
    assert_eq!(rep_ba.linked_contract_flow_cents, 2_500_000);
}

#[test]
fn regional_overlap_detects_cross_municipality_and_consortium_corporate_overlap() {
    let graph = CsrCivicGraph::new();
    let nodes = vec![
        GraphNode {
            kind: GraphEntityKind::Territory,
            id: String::from("br-pe-petrolina"),
            label: String::from("Petrolina"),
        },
        GraphNode {
            kind: GraphEntityKind::Territory,
            id: String::from("br-ba-juazeiro"),
            label: String::from("Juazeiro"),
        },
        GraphNode {
            kind: GraphEntityKind::Territory,
            id: String::from("ter_cons_sao_francisco"),
            label: String::from("Consórcio São Francisco"),
        },
        GraphNode {
            kind: GraphEntityKind::Contractor,
            id: String::from("ctr-shared"),
            label: String::from("Shared Construtora (11111111000199)"),
        },
        GraphNode {
            kind: GraphEntityKind::Contractor,
            id: String::from("ctr-r8-pe"),
            label: String::from("Grupo Norte PE (22222222000111)"),
        },
        GraphNode {
            kind: GraphEntityKind::Contractor,
            id: String::from("ctr-r8-ba"),
            label: String::from("Grupo Norte BA (22222222000202)"),
        },
        GraphNode {
            kind: GraphEntityKind::Contract,
            id: String::from("pc-1"),
            label: String::from("CT-1"),
        },
        GraphNode {
            kind: GraphEntityKind::Contract,
            id: String::from("pc-2"),
            label: String::from("CT-2"),
        },
        GraphNode {
            kind: GraphEntityKind::Contract,
            id: String::from("pc-3"),
            label: String::from("CT-3"),
        },
        GraphNode {
            kind: GraphEntityKind::Contract,
            id: String::from("pc-4"),
            label: String::from("CT-4"),
        },
        GraphNode {
            kind: GraphEntityKind::Partner,
            id: String::from("p-common"),
            label: String::from("Sócio Regional Comum"),
        },
        GraphNode {
            kind: GraphEntityKind::Mandate,
            id: String::from("m-hom"),
            label: String::from("Sócio Regional Comum (Prefeito)"),
        },
        GraphNode {
            kind: GraphEntityKind::AuthorityUnit,
            id: String::from("auth-codevasf"),
            label: String::from("CODEVASF"),
        },
        GraphNode {
            kind: GraphEntityKind::Sanction,
            id: String::from("cgu:ceis:22222222"),
            label: String::from("CGU CEIS Impedimento"),
        },
    ];

    let edges = vec![
        // ctr-shared wins contracts in Petrolina AND in the Consortium
        FiscalGraphEdgeInput::new(
            GraphEntityKind::Contractor,
            "ctr-shared",
            GraphEntityKind::Contract,
            "pc-1",
            GraphEdgeKind::ContractedBy,
            FiscalEdgeKind::DeterministicKey,
            1_000_000,
        ),
        FiscalGraphEdgeInput::new(
            GraphEntityKind::Contract,
            "pc-1",
            GraphEntityKind::Territory,
            "br-pe-petrolina",
            GraphEdgeKind::ContractInTerritory,
            FiscalEdgeKind::DeterministicKey,
            0,
        ),
        FiscalGraphEdgeInput::new(
            GraphEntityKind::Contractor,
            "ctr-shared",
            GraphEntityKind::Contract,
            "pc-2",
            GraphEdgeKind::ContractedBy,
            FiscalEdgeKind::DeterministicKey,
            2_000_000,
        ),
        FiscalGraphEdgeInput::new(
            GraphEntityKind::Contract,
            "pc-2",
            GraphEntityKind::Territory,
            "ter_cons_sao_francisco",
            GraphEdgeKind::ContractInTerritory,
            FiscalEdgeKind::DeterministicKey,
            0,
        ),
        // CODEVASF intermediary links both pc-1 (PE) and pc-4 (BA)
        FiscalGraphEdgeInput::new(
            GraphEntityKind::AuthorityUnit,
            "auth-codevasf",
            GraphEntityKind::Contract,
            "pc-1",
            GraphEdgeKind::AuthorityContracted,
            FiscalEdgeKind::DeterministicKey,
            0,
        ),
        FiscalGraphEdgeInput::new(
            GraphEntityKind::AuthorityUnit,
            "auth-codevasf",
            GraphEntityKind::Contract,
            "pc-4",
            GraphEdgeKind::AuthorityContracted,
            FiscalEdgeKind::DeterministicKey,
            0,
        ),
        // cnpj_root_8 group (22222222) + shared QSA partner across PE and BA
        FiscalGraphEdgeInput::new(
            GraphEntityKind::Contractor,
            "ctr-r8-pe",
            GraphEntityKind::Contract,
            "pc-3",
            GraphEdgeKind::ContractedBy,
            FiscalEdgeKind::DeterministicKey,
            500_000,
        ),
        FiscalGraphEdgeInput::new(
            GraphEntityKind::Contract,
            "pc-3",
            GraphEntityKind::Territory,
            "br-pe-petrolina",
            GraphEdgeKind::ContractInTerritory,
            FiscalEdgeKind::DeterministicKey,
            0,
        ),
        FiscalGraphEdgeInput::new(
            GraphEntityKind::Contractor,
            "ctr-r8-ba",
            GraphEntityKind::Contract,
            "pc-4",
            GraphEdgeKind::ContractedBy,
            FiscalEdgeKind::DeterministicKey,
            500_000,
        ),
        FiscalGraphEdgeInput::new(
            GraphEntityKind::Contract,
            "pc-4",
            GraphEntityKind::Territory,
            "br-ba-juazeiro",
            GraphEdgeKind::ContractInTerritory,
            FiscalEdgeKind::DeterministicKey,
            0,
        ),
        FiscalGraphEdgeInput::new(
            GraphEntityKind::Contractor,
            "ctr-r8-ba",
            GraphEntityKind::Sanction,
            "cgu:ceis:22222222",
            GraphEdgeKind::SanctionedBy,
            FiscalEdgeKind::DeterministicKey,
            0,
        ),
        FiscalGraphEdgeInput::new(
            GraphEntityKind::Partner,
            "p-common",
            GraphEntityKind::Contractor,
            "ctr-r8-pe",
            GraphEdgeKind::PartnerOf,
            FiscalEdgeKind::StructuralAffiliation,
            0,
        ),
        FiscalGraphEdgeInput::new(
            GraphEntityKind::Partner,
            "p-common",
            GraphEntityKind::Contractor,
            "ctr-r8-ba",
            GraphEdgeKind::PartnerOf,
            FiscalEdgeKind::StructuralAffiliation,
            0,
        ),
        FiscalGraphEdgeInput::new(
            GraphEntityKind::Partner,
            "p-common",
            GraphEntityKind::Mandate,
            "m-hom",
            GraphEdgeKind::NominalMatchHomonymyCheck,
            FiscalEdgeKind::StructuralAffiliation,
            0,
        ),
        // FungiblePool must NOT inflate regional deterministic totals
        FiscalGraphEdgeInput::new(
            GraphEntityKind::Contractor,
            "ctr-shared",
            GraphEntityKind::Territory,
            "br-ba-juazeiro",
            GraphEdgeKind::FungiblePoolTransfer,
            FiscalEdgeKind::FungiblePool,
            99_000_000,
        ),
    ];

    graph
        .rebuild_from_epistemic_edges(&nodes, &edges)
        .expect("rebuild");

    let tids = vec![
        String::from("br-pe-petrolina"),
        String::from("br-ba-juazeiro"),
        String::from("ter_cons_sao_francisco"),
    ];
    let rep1 = graph
        .analyze_regional_overlap("ride_petrolina_juazeiro", &tids)
        .expect("overlap 1");
    let rep2 = graph
        .analyze_regional_overlap("ride_petrolina_juazeiro", &tids)
        .expect("overlap 2");
    assert_eq!(rep1, rep2, "analyze_regional_overlap must be 100% deterministic");

    assert_eq!(rep1.total_regional_deterministic_flow_cents, 4_000_000);
    assert_eq!(rep1.overlapping_deterministic_flow_cents, 3_000_000);
    assert_eq!(rep1.overlap_share_ppm, Some(750_000));
    assert_eq!(
        rep1.consortium_territories_included,
        vec![String::from("ter_cons_sao_francisco")]
    );
    assert_eq!(rep1.overlapping_contractors.len(), 1);
    assert_eq!(rep1.overlapping_contractors[0].contractor_id, "ctr-shared");
    assert_eq!(rep1.overlapping_contractors[0].deterministic_flow_cents, 3_000_000);

    assert_eq!(rep1.overlapping_partners.len(), 1);
    assert_eq!(rep1.overlapping_partners[0].partner_id, "p-common");
    assert_eq!(
        rep1.overlapping_partners[0].fiscal_edge_kind,
        FiscalEdgeKind::StructuralAffiliation
    );

    assert_eq!(rep1.overlapping_cnpj_root8_groups.len(), 2);
    assert_eq!(rep1.overlapping_cnpj_root8_groups[0].cnpj_root_8, "22222222");
    assert!(rep1.overlapping_cnpj_root8_groups[0].any_sanctioned_branch);
    assert_eq!(rep1.overlapping_cnpj_root8_groups[1].cnpj_root_8, "11111111");

    assert_eq!(rep1.overlapping_intermediaries.len(), 1);
    assert_eq!(rep1.overlapping_intermediaries[0].entity_id, "auth-codevasf");
    assert_eq!(rep1.overlapping_intermediaries[0].deterministic_flow_cents, 1_500_000);

    assert_eq!(rep1.internal_homonymy_leads.len(), 1);
    assert!(rep1.internal_homonymy_leads[0].contains("internal_homonymy_lead"));
}

#[test]
fn graph_entity_kind_parse_and_fiscal_flow_edges_support_canonical_phase2_node_types() {
    assert_eq!(GraphEntityKind::parse("mandate").unwrap(), GraphEntityKind::Mandate);
    assert_eq!(GraphEntityKind::parse("authority_unit").unwrap(), GraphEntityKind::AuthorityUnit);
    assert_eq!(GraphEntityKind::parse("contract").unwrap(), GraphEntityKind::Contract);
    assert_eq!(GraphEntityKind::parse("territory").unwrap(), GraphEntityKind::Territory);
    assert_eq!(GraphEntityKind::parse("municipality").unwrap(), GraphEntityKind::Territory);
    assert_eq!(GraphEntityKind::parse("consortium_hub").unwrap(), GraphEntityKind::Territory);
    assert_eq!(GraphEntityKind::parse("hub_municipality").unwrap(), GraphEntityKind::Territory);
    assert_eq!(GraphEntityKind::parse("contractor").unwrap(), GraphEntityKind::Contractor);
    assert_eq!(GraphEntityKind::parse("partner").unwrap(), GraphEntityKind::Partner);
    assert_eq!(GraphEntityKind::parse("cnpj_root_8").unwrap(), GraphEntityKind::Contractor);
    assert_eq!(GraphEntityKind::parse("emenda_pix").unwrap(), GraphEntityKind::Amendment);
    assert_eq!(GraphEntityKind::parse("treasury").unwrap(), GraphEntityKind::AuthorityUnit);
    assert_eq!(GraphEntityKind::parse("federal_transfer").unwrap(), GraphEntityKind::AuthorityUnit);
    assert_eq!(GraphEntityKind::parse("loa").unwrap(), GraphEntityKind::AuthorityUnit);
    assert!(GraphEntityKind::parse("unknown_kind_xyz").is_err());

    #[cfg(feature = "sqlite")]
    {
        let conn = Connection::open_in_memory().expect("mem");
    let db = CivicSqlDb::from_sqlite_connection(conn);
    db.init_schema().expect("schema");

    db.in_transaction(|tx| {
        tx.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
             VALUES ('br-pe-recife', NULL, 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO policy_domains (code, popular_label, loa_function_code)
             VALUES ('saude', 'Saúde', '10') ON CONFLICT DO NOTHING",
            &[],
        )?;
        tx.execute(
            "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, created_at)
             VALUES ('sec-saude', 'Sec Saúde', 'executive', 'secretariat_or_ministry', 'municipal', '2026-01-01T00:00:00Z')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO contractors (id, cnpj, legal_name, source_name, created_at)
             VALUES ('ctr-rec-1', '12.345.678/0001-90', 'Clinica Recife LTDA', 'PNCP', '2026-01-01T00:00:00Z')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO public_contracts (id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code, object_summary, initial_value_cents, start_date, source_name, metadata_json, updated_at)
             VALUES ('pc-rec-1', 'CT-01/2026', 'ctr-rec-1', 'sec-saude', 'br-pe-recife', 'saude', 'Exames', 500_000, '2026-02-01', 'PNCP', '{}', '2026-02-01T00:00:00Z')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO fiscal_flow_edges (
                id, source_node_type, source_node_id, target_node_type, target_node_id,
                edge_kind, weight_cents, fiscal_year, territory_id, source_name, created_at
             ) VALUES
                ('fe-pool-treasury', 'treasury', 'fpm', 'territory', 'br-pe-recife', 'FungiblePool', 10_000_000, 2026, 'br-pe-recife', 'STN', '2026-02-01T00:00:00Z'),
                ('fe-gap-pix', 'emenda_pix', 'em-pix-1', 'territory', 'br-pe-recife', 'OpaqueGap', 3_000_000, 2026, 'br-pe-recife', 'CGU', '2026-02-01T00:00:00Z'),
                ('fe-det-transfer', 'federal_transfer', 'fns-bloco', 'consortium_hub', 'br-pe-recife', 'DeterministicKey', 250_000, 2026, 'br-pe-recife', 'FNS', '2026-02-01T00:00:00Z'),
                ('fe-str-root8', 'contractor', 'ctr-rec-1', 'cnpj_root_8', '12345678', 'StructuralAffiliation', 0, 2026, 'br-pe-recife', 'RFB', '2026-02-01T00:00:00Z')",
            &[],
        )?;
        Ok(())
    })
    .expect("seed canonical fiscal_flow_edges");

    let graph = CsrCivicGraph::new();
    graph.rebuild_from_sql(&db).expect("rebuild");
    let rep = graph
        .analyze_entity_neighborhood(GraphEntityKind::Territory, "br-pe-recife", 3)
        .expect("neighborhood");
    assert_eq!(rep.linked_contract_flow_cents, 500_000);
    assert_eq!(rep.fungible_pool_edges_ignored, 1);
    assert_eq!(rep.opaque_gap_edges_ignored, 1);

    let rep_transfer = graph
        .analyze_entity_neighborhood(GraphEntityKind::AuthorityUnit, "fns-bloco", 3)
        .expect("federal_transfer -> consortium_hub reachable");
    assert_eq!(rep_transfer.linked_contract_flow_cents, 500_000);
    assert!(rep_transfer.causal_deterministic_edges_traversed >= 3);

    let rep_root8 = graph
        .analyze_entity_neighborhood(GraphEntityKind::Contractor, "12345678", 1)
        .expect("cnpj_root_8 node reachable via StructuralAffiliation");
    assert_eq!(rep_root8.linked_contract_flow_cents, 0);
    assert_eq!(rep_root8.structural_affiliation_edges_traversed, 1);
    }
}
