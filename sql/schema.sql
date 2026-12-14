-- Capiba: Schema Universal (SQLite / WAL)
-- Projetado para escalar do Conselho Tutelar (submunicipal) até a Presidência
-- (Executivo, Legislativo, Judiciário, MP, Defensoria, Controle e Conselhos),
-- com Matriz 3D de Competências (LOA/Portaria MOG 42/1999), vínculo territorial TSE,
-- RACI cívico anti-captura e log criptográfico append-only.

PRAGMA foreign_keys = ON;

-- 1. Hierarquia Territorial (País -> UF -> Município -> Comarca/RPA -> Bairro -> Setor)
CREATE TABLE IF NOT EXISTS territories (
    id TEXT PRIMARY KEY,
    parent_id TEXT REFERENCES territories(id) ON DELETE RESTRICT,
    level TEXT NOT NULL CHECK (
        level IN (
            'country',
            'macroregion',
            'state',
            'intermediate_region',
            'immediate_region',
            'metropolitan_region',
            'health_region',
            'intermunicipal_consortium',
            'watershed_basin',
            'biome',
            'municipality',
            'judicial_district',
            'rpa_or_district',
            'neighborhood',
            'census_tract',
            'electoral_zone',
            'custom_zone'
        )
    ),
    name TEXT NOT NULL,
    ibge_code TEXT,
    geometry_ref TEXT,
    centroid_lat REAL,
    centroid_lon REAL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_territories_parent ON territories(parent_id);
CREATE INDEX IF NOT EXISTS idx_territories_level ON territories(level);
CREATE INDEX IF NOT EXISTS idx_territories_ibge ON territories(ibge_code);
CREATE INDEX IF NOT EXISTS idx_territories_level_coords ON territories(level, centroid_lat, centroid_lon);
CREATE INDEX IF NOT EXISTS idx_territories_parent_level ON territories(parent_id, level);

-- 2. Macrocampos de Política Pública alinhados às Funções Orçamentárias (Portaria MOG 42/1999)
CREATE TABLE IF NOT EXISTS policy_domains (
    code TEXT PRIMARY KEY,
    popular_label TEXT NOT NULL,
    loa_function_code TEXT NOT NULL,
    loa_subfunction_codes TEXT NOT NULL DEFAULT '',
    pilot_priority INTEGER NOT NULL DEFAULT 0 CHECK (pilot_priority IN (0, 1)),
    description TEXT NOT NULL DEFAULT ''
);

-- 3. Unidades de Autoridade / Jurisdição Especializada (Três Poderes + Justiça + Controle + Conselhos)
CREATE TABLE IF NOT EXISTS authority_units (
    id TEXT PRIMARY KEY,
    parent_unit_id TEXT REFERENCES authority_units(id) ON DELETE RESTRICT,
    name TEXT NOT NULL,
    branch TEXT NOT NULL CHECK (
        branch IN (
            'executive',
            'legislative',
            'judiciary',
            'public_prosecutor',
            'public_defender',
            'audit_and_control',
            'participatory_council'
        )
    ),
    unit_kind TEXT NOT NULL CHECK (
        unit_kind IN (
            'executive_head',
            'secretariat_or_ministry',
            'autarchy_or_agency',
            'regional_office',
            'legislative_house',
            'legislative_committee',
            'parliamentary_office',
            'judicial_court_or_vara',
            'judicial_corregedoria_or_cnj',
            'prosecutor_office',
            'defender_nucleus',
            'comptroller_or_ombudsman',
            'audit_court',
            'tutelary_council',
            'rights_or_policy_council',
            'regulatory_agency',
            'public_consortium',
            'state_owned_enterprise',
            'regional_sector_office',
            'development_or_foment_entity',
            'public_advocacy',
            'security_or_penal_force',
            'antitrust_or_consumer_body'
        )
    ),
    scope_level TEXT NOT NULL CHECK (
        scope_level IN (
            'sub_municipal',
            'municipal',
            'state',
            'federal',
            'regional_sectoral',
            'intermunicipal',
            'metropolitan_ride',
            'macro_regional'
        )
    ),
    can_receive_direct_dispatch INTEGER NOT NULL DEFAULT 1 CHECK (
        can_receive_direct_dispatch IN (0, 1)
    ),
    escalation_target_id TEXT REFERENCES authority_units(id) ON DELETE SET NULL,
    sla_days INTEGER NOT NULL DEFAULT 15 CHECK (sla_days > 0),
    policy_domain_code TEXT,
    institution_taxonomy_code TEXT,
    official_channels_json TEXT NOT NULL DEFAULT '{}',
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_authority_units_parent ON authority_units(parent_unit_id);
CREATE INDEX IF NOT EXISTS idx_authority_units_branch ON authority_units(branch, unit_kind);
CREATE INDEX IF NOT EXISTS idx_authority_units_scope ON authority_units(scope_level);

-- 4. Vinculação N:N entre Autoridades e Territórios de Abrangência
CREATE TABLE IF NOT EXISTS authority_territories (
    authority_unit_id TEXT NOT NULL REFERENCES authority_units(id) ON DELETE CASCADE,
    territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE CASCADE,
    coverage_role TEXT NOT NULL DEFAULT 'primary',
    PRIMARY KEY (authority_unit_id, territory_id)
);

CREATE INDEX IF NOT EXISTS idx_authority_territories_territory ON authority_territories(territory_id);

-- 5. Mandatos e Agentes Públicos (conselheiros, vereadores, deputados, senadores, prefeitos, etc.)
CREATE TABLE IF NOT EXISTS mandates (
    id TEXT PRIMARY KEY,
    authority_unit_id TEXT NOT NULL REFERENCES authority_units(id) ON DELETE CASCADE,
    legislative_house_id TEXT REFERENCES authority_units(id) ON DELETE SET NULL,
    holder_name TEXT NOT NULL,
    role_title TEXT NOT NULL,
    tse_candidate_sq TEXT,
    party_acronym TEXT,
    term_start TEXT NOT NULL,
    term_end TEXT,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'ended', 'suspended')),
    election_year INTEGER,
    term_status TEXT NOT NULL DEFAULT 'in_office' CHECK (
        term_status IN ('in_office', 'elected_transition_2027', 'ended', 'suspended')
    ),
    public_source_url TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_mandates_authority ON mandates(authority_unit_id);
CREATE INDEX IF NOT EXISTS idx_mandates_house ON mandates(legislative_house_id);

-- 6. Votação Nominal por Território (TSE: seções agregadas por bairro/RPA/município)
-- Usada para selecionar objetivamente os Top-K parlamentares com maior base no território.
CREATE TABLE IF NOT EXISTS mandate_territory_votes (
    mandate_id TEXT NOT NULL REFERENCES mandates(id) ON DELETE CASCADE,
    territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE CASCADE,
    election_year INTEGER NOT NULL,
    nominal_votes INTEGER NOT NULL CHECK (nominal_votes >= 0),
    vote_share_ppm INTEGER NOT NULL DEFAULT 0,
    source_name TEXT NOT NULL DEFAULT 'TSE Dados Abertos',
    PRIMARY KEY (mandate_id, territory_id, election_year)
);

CREATE INDEX IF NOT EXISTS idx_mandate_votes_lookup
    ON mandate_territory_votes(territory_id, election_year, nominal_votes DESC);

-- 7. Matriz 3D de Regras de Roteamento (Macrocampo × Natureza da Demanda × Esfera Federativa)
CREATE TABLE IF NOT EXISTS competence_routing_rules (
    id TEXT PRIMARY KEY,
    policy_domain_code TEXT NOT NULL REFERENCES policy_domains(code) ON DELETE CASCADE,
    demand_nature TEXT NOT NULL CHECK (
        demand_nature IN (
            'service_or_infrastructure_gap',
            'rights_omission_or_denial',
            'normative_or_budget_need',
            'institutional_misconduct',
            'judicial_order_noncompliance',
            'community_partnership'
        )
    ),
    federative_sphere TEXT NOT NULL CHECK (
        federative_sphere IN ('sub_municipal', 'municipal', 'state', 'federal')
    ),
    target_unit_kind TEXT NOT NULL,
    target_scope_level TEXT NOT NULL CHECK (
        target_scope_level IN (
            'sub_municipal',
            'municipal',
            'state',
            'federal',
            'regional_sectoral',
            'intermunicipal',
            'metropolitan_ride',
            'macro_regional'
        )
    ),
    authority_unit_id TEXT REFERENCES authority_units(id) ON DELETE CASCADE,
    raci_role TEXT NOT NULL CHECK (
        raci_role IN (
            'primary_executor',
            'articulator_requester',
            'legislative_oversight',
            'legal_guarantor',
            'audit_control',
            'judicial_forum_ref'
        )
    ),
    activation_stage INTEGER NOT NULL CHECK (activation_stage BETWEEN 1 AND 4),
    include_top_k_legislators INTEGER NOT NULL DEFAULT 0 CHECK (include_top_k_legislators >= 0),
    notes TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_routing_rules_matrix
    ON competence_routing_rules(policy_domain_code, demand_nature, federative_sphere, activation_stage);

-- 8. Indicadores Públicos Territoriais (IBGE Censo 2022, LOA, índices compostos, etc.)
CREATE TABLE IF NOT EXISTS territory_indicators (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE CASCADE,
    metric_key TEXT NOT NULL,
    metric_value_x10000 INTEGER NOT NULL DEFAULT 0,
    unit TEXT NOT NULL DEFAULT 'count',
    reference_year INTEGER NOT NULL,
    source_name TEXT NOT NULL,
    source_url TEXT,
    is_provisional INTEGER NOT NULL DEFAULT 0 CHECK (is_provisional IN (0, 1)),
    reference_period TEXT,
    updated_at TEXT NOT NULL,
    UNIQUE (territory_id, metric_key, reference_year, source_name)
);

CREATE INDEX IF NOT EXISTS idx_indicators_territory ON territory_indicators(territory_id);
CREATE INDEX IF NOT EXISTS idx_indicators_metric ON territory_indicators(metric_key, reference_year);

-- 9. Equipamentos Públicos, Cultura e OSCs no Território (com esfera gestora para inferência 3D)
CREATE TABLE IF NOT EXISTS public_facilities (
    id TEXT PRIMARY KEY,
    territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE CASCADE,
    facility_type TEXT NOT NULL CHECK (
        facility_type IN (
            'ct_headquarters',
            'school',
            'daycare',
            'cras',
            'creas',
            'ubs',
            'caps',
            'hospital_or_upa',
            'cultural_space',
            'sports_space',
            'security_unit',
            'osc',
            'other'
        )
    ),
    managing_sphere TEXT NOT NULL DEFAULT 'municipal' CHECK (
        managing_sphere IN ('sub_municipal', 'municipal', 'state', 'federal', 'community_nonprofit')
    ),
    policy_domain_code TEXT REFERENCES policy_domains(code) ON DELETE SET NULL,
    managing_authority_id TEXT REFERENCES authority_units(id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    address TEXT,
    lat REAL,
    lon REAL,
    source_name TEXT NOT NULL,
    external_id TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_facilities_territory ON public_facilities(territory_id);
CREATE INDEX IF NOT EXISTS idx_facilities_type ON public_facilities(facility_type);
CREATE INDEX IF NOT EXISTS idx_facilities_managing_authority ON public_facilities(managing_authority_id);

-- 10. Organizações Populares (nós comunitários de articulação e curadoria territorial)
CREATE TABLE IF NOT EXISTS community_orgs (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE RESTRICT,
    org_type TEXT NOT NULL DEFAULT 'associacao_comunitaria',
    verification_status TEXT NOT NULL DEFAULT 'pending' CHECK (
        verification_status IN ('pending', 'verified', 'suspended')
    ),
    public_key_pem TEXT,
    contact_public_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_community_orgs_territory ON community_orgs(territory_id);
CREATE INDEX IF NOT EXISTS idx_community_orgs_status ON community_orgs(verification_status);

-- 11. Sinais Algedônicos Coletivos (sem dados identificáveis de menores — ECA/LGPD)
CREATE TABLE IF NOT EXISTS algedonic_signals (
    id TEXT PRIMARY KEY,
    protocol_code TEXT NOT NULL UNIQUE,
    territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE RESTRICT,
    facility_id TEXT REFERENCES public_facilities(id) ON DELETE SET NULL,
    policy_domain_code TEXT NOT NULL REFERENCES policy_domains(code) ON DELETE RESTRICT,
    demand_nature TEXT NOT NULL CHECK (
        demand_nature IN (
            'service_or_infrastructure_gap',
            'rights_omission_or_denial',
            'normative_or_budget_need',
            'institutional_misconduct',
            'judicial_order_noncompliance',
            'community_partnership'
        )
    ),
    federative_sphere TEXT NOT NULL CHECK (
        federative_sphere IN ('sub_municipal', 'municipal', 'state', 'federal')
    ),
    primary_authority_unit_id TEXT NOT NULL REFERENCES authority_units(id) ON DELETE RESTRICT,
    current_escalation_stage INTEGER NOT NULL DEFAULT 1 CHECK (current_escalation_stage BETWEEN 1 AND 4),
    severity INTEGER NOT NULL CHECK (severity BETWEEN 1 AND 5),
    summary TEXT NOT NULL,
    external_protocol_channel TEXT,
    external_protocol_code TEXT,
    location_verification_status TEXT NOT NULL DEFAULT 'not_provided' CHECK (
        location_verification_status IN ('not_provided', 'gps_matched', 'gps_outside_target')
    ),
    reporter_pseudonym_hash TEXT NOT NULL,
    reporter_pep_declared INTEGER NOT NULL DEFAULT 0 CHECK (reporter_pep_declared IN (0, 1)),
    carcara_collected INTEGER NOT NULL DEFAULT 0 CHECK (carcara_collected IN (0, 1)),
    carcara_verbal_consent INTEGER NOT NULL DEFAULT 0 CHECK (carcara_verbal_consent IN (0, 1)),
    author_corroborate_nullifier TEXT,
    author_attest_nullifier TEXT,
    trust_tier TEXT NOT NULL DEFAULT 'logged' CHECK (
        trust_tier IN (
            'logged',
            'carcara_collected',
            'flagged_anomaly',
            'mediated_institutional',
            'corroborated',
            'alert_ready',
            'dispatched',
            'response_under_review',
            'resolved_confirmed',
            'reopened',
            'retracted',
            'escalated'
        )
    ),
    algedonic_score_x100 INTEGER NOT NULL DEFAULT 0,
    embargo_status TEXT NOT NULL DEFAULT 'none' CHECK (
        embargo_status IN (
            'none',
            'embargoed_pending_guarantor',
            'guarantor_cleared',
            'auto_escalated_168h'
        )
    ),
    protective_embargo_until TEXT,
    target_subject_kind TEXT NOT NULL DEFAULT 'public_service' CHECK (
        target_subject_kind IN (
            'public_service',
            'public_facility',
            'public_contract',
            'concession_operator'
        )
    ),
    contract_id TEXT,
    contractor_id TEXT,
    contractor_cnpj TEXT,
    cnpj_root_8 TEXT,
    concession_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    sla_due_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_signals_territory_domain
    ON algedonic_signals(territory_id, policy_domain_code, created_at);
CREATE INDEX IF NOT EXISTS idx_signals_primary_tier
    ON algedonic_signals(primary_authority_unit_id, trust_tier);
CREATE INDEX IF NOT EXISTS idx_signals_score ON algedonic_signals(algedonic_score_x100 DESC);
CREATE INDEX IF NOT EXISTS idx_signals_subject_kind
    ON algedonic_signals(target_subject_kind, trust_tier);
CREATE INDEX IF NOT EXISTS idx_signals_contract ON algedonic_signals(contract_id);
CREATE INDEX IF NOT EXISTS idx_signals_concession ON algedonic_signals(concession_id);
CREATE INDEX IF NOT EXISTS idx_signals_facility ON algedonic_signals(facility_id);
CREATE INDEX IF NOT EXISTS idx_signals_tier_sla ON algedonic_signals(trust_tier, sla_due_at);

-- 12. Destinatários RACI Cívicos por Sinal e Estágio (com trava anti-captura)
CREATE TABLE IF NOT EXISTS signal_authority_targets (
    id TEXT PRIMARY KEY,
    signal_id TEXT NOT NULL REFERENCES algedonic_signals(id) ON DELETE CASCADE,
    authority_unit_id TEXT NOT NULL REFERENCES authority_units(id) ON DELETE RESTRICT,
    mandate_id TEXT REFERENCES mandates(id) ON DELETE SET NULL,
    raci_role TEXT NOT NULL CHECK (
        raci_role IN (
            'primary_executor',
            'articulator_requester',
            'legislative_oversight',
            'legal_guarantor',
            'audit_control',
            'judicial_forum_ref'
        )
    ),
    activation_stage INTEGER NOT NULL CHECK (activation_stage BETWEEN 1 AND 4),
    assignment_origin TEXT NOT NULL CHECK (
        assignment_origin IN ('matrix_rule', 'tse_territorial_rule', 'community_org_addition')
    ),
    added_by_org_id TEXT REFERENCES community_orgs(id) ON DELETE RESTRICT,
    justification TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'planned' CHECK (
        status IN (
            'planned',
            'active',
            'notified',
            'responded',
            'contested',
            'overdue',
            'reference_only',
            'superseded_by_reclassification'
        )
    ),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (signal_id, authority_unit_id, raci_role, activation_stage)
);

CREATE INDEX IF NOT EXISTS idx_signal_targets_signal_stage
    ON signal_authority_targets(signal_id, activation_stage, status);
CREATE INDEX IF NOT EXISTS idx_signal_targets_authority_status
    ON signal_authority_targets(authority_unit_id, status);
CREATE INDEX IF NOT EXISTS idx_signal_targets_mandate
    ON signal_authority_targets(mandate_id);

-- Trava anti-captura: autoridades determinadas por regra legal ou votação TSE jamais podem ser deletadas
CREATE TRIGGER IF NOT EXISTS trg_no_delete_legal_authority_target
BEFORE DELETE ON signal_authority_targets
WHEN OLD.assignment_origin IN ('matrix_rule', 'tse_territorial_rule')
BEGIN
    SELECT RAISE(ABORT, 'Anti-capture protection: legal/TSE authority targets cannot be deleted');
END;

-- Trava anti-captura: vínculo legal/TSE em signal_authority_targets não pode ser redirecionado por UPDATE
-- (permite apenas atualizações operacionais como status/updated_at e added_by_org_id = NULL)
CREATE TRIGGER IF NOT EXISTS trg_no_update_legal_authority_target
BEFORE UPDATE ON signal_authority_targets
WHEN OLD.assignment_origin IN ('matrix_rule', 'tse_territorial_rule')
 AND (
     NEW.signal_id IS NOT OLD.signal_id
     OR NEW.authority_unit_id IS NOT OLD.authority_unit_id
     OR NEW.activation_stage IS NOT OLD.activation_stage
     OR NEW.assignment_origin IS NOT OLD.assignment_origin
 )
BEGIN
    SELECT RAISE(ABORT, 'Anti-capture protection: legal/TSE authority target binding cannot be modified');
END;

-- 13. Corroborações (1 organização popular OU N cidadãos distintos)
CREATE TABLE IF NOT EXISTS signal_corroborations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    signal_id TEXT NOT NULL REFERENCES algedonic_signals(id) ON DELETE CASCADE,
    corroborator_type TEXT NOT NULL CHECK (corroborator_type IN ('citizen', 'community_org', 'mediated_institutional')),
    corroborator_ref_hash TEXT NOT NULL,
    community_org_id TEXT REFERENCES community_orgs(id) ON DELETE RESTRICT,
    note TEXT,
    actor_pep_declared INTEGER NOT NULL DEFAULT 0 CHECK (actor_pep_declared IN (0, 1)),
    action_nullifier TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (signal_id, corroborator_ref_hash)
);

CREATE INDEX IF NOT EXISTS idx_corroborations_signal ON signal_corroborations(signal_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_corroborations_signal_nullifier
    ON signal_corroborations(signal_id, action_nullifier)
    WHERE action_nullifier IS NOT NULL;

-- 14. Eventos Institucionais e de Campo (Dossiê, envio, resposta oficial, contestação, confirmação, escalonamento)
CREATE TABLE IF NOT EXISTS authority_events (
    id TEXT PRIMARY KEY,
    signal_id TEXT NOT NULL REFERENCES algedonic_signals(id) ON DELETE CASCADE,
    authority_unit_id TEXT NOT NULL REFERENCES authority_units(id) ON DELETE RESTRICT,
    community_org_id TEXT REFERENCES community_orgs(id) ON DELETE RESTRICT,
    event_kind TEXT NOT NULL CHECK (
        event_kind IN (
            'mediated_intake',
            'dossier_generated',
            'dispatched_external',
            'authority_response',
            'response_contested_by_community',
            'community_resolution_confirmed',
            'signal_reopened',
            'author_retracted',
            'escalated'
        )
    ),
    stage INTEGER NOT NULL DEFAULT 1 CHECK (stage BETWEEN 1 AND 4),
    summary TEXT NOT NULL,
    evidence_hash TEXT,
    verified_by_authority INTEGER NOT NULL DEFAULT 0 CHECK (verified_by_authority IN (0, 1)),
    response_kind TEXT NOT NULL DEFAULT 'substantive_response' CHECK (
        response_kind IN ('protocol_only', 'substantive_response')
    ),
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_authority_events_signal ON authority_events(signal_id);
CREATE INDEX IF NOT EXISTS idx_authority_events_authority_kind
    ON authority_events(authority_unit_id, event_kind);

-- 15. Log Criptográfico Append-Only (Hash-Chain SHA-256)
CREATE TABLE IF NOT EXISTS audit_ledger (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ledger_entity ON audit_ledger(entity_id);
CREATE INDEX IF NOT EXISTS idx_ledger_event_type ON audit_ledger(event_type);

-- Triggers de imutabilidade: impedem adulteração ou apagamento de registros do ledger
CREATE TRIGGER IF NOT EXISTS trg_audit_ledger_no_update
BEFORE UPDATE ON audit_ledger
BEGIN
    SELECT RAISE(ABORT, 'audit_ledger is append-only: UPDATE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_ledger_no_delete
BEFORE DELETE ON audit_ledger
BEGIN
    SELECT RAISE(ABORT, 'audit_ledger is append-only: DELETE is forbidden');
END;

-- 16. Checkpoints Merkle para ancoragem pública periódica (custo energético mínimo)
CREATE TABLE IF NOT EXISTS ledger_checkpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    seq_start INTEGER NOT NULL UNIQUE,
    seq_end INTEGER NOT NULL,
    entry_count INTEGER NOT NULL CHECK (entry_count > 0),
    merkle_root TEXT NOT NULL,
    last_entry_hash TEXT NOT NULL,
    external_anchor_ref TEXT,
    signature_scheme TEXT,
    signature_hex TEXT,
    created_at TEXT NOT NULL,
    CHECK (seq_end >= seq_start)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_ledger_checkpoints_seq_start
    ON ledger_checkpoints(seq_start);

CREATE TRIGGER IF NOT EXISTS trg_ledger_checkpoints_no_update
BEFORE UPDATE ON ledger_checkpoints
BEGIN
    SELECT RAISE(ABORT, 'ledger_checkpoints is append-only: UPDATE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_ledger_checkpoints_no_delete
BEFORE DELETE ON ledger_checkpoints
BEGIN
    SELECT RAISE(ABORT, 'ledger_checkpoints is append-only: DELETE is forbidden');
END;

-- 17-19. Identidade cidadã (citizen_accounts, citizen_sessions, citizen_temporary_stays,
-- citizen_profile_updates) foi isolada em sql/identity_schema.sql (banco PII separado).

-- 17. Capacidades lineares consumidas (anti-replay — G-Set CRDT)
CREATE TABLE IF NOT EXISTS consumed_capabilities (
    capability_id TEXT PRIMARY KEY,
    expires_at TEXT NOT NULL
);

-- 18. Atestações comunitárias individuais (quórum cidadão Ed25519 para contestação/confirmação)
CREATE TABLE IF NOT EXISTS signal_community_attestations (
    id TEXT PRIMARY KEY,
    signal_id TEXT NOT NULL REFERENCES algedonic_signals(id) ON DELETE CASCADE,
    action_kind TEXT NOT NULL CHECK (action_kind IN ('contest', 'confirm_resolution', 'reopen')),
    contested_authority_id TEXT,
    actor_pubkey_hex TEXT NOT NULL,
    actor_signature_hex TEXT NOT NULL,
    summary TEXT NOT NULL,
    evidence_hash TEXT,
    actor_pep_declared INTEGER NOT NULL DEFAULT 0 CHECK (actor_pep_declared IN (0, 1)),
    action_nullifier TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (signal_id, action_kind, actor_pubkey_hex)
);

CREATE INDEX IF NOT EXISTS idx_signal_attestations_signal
    ON signal_community_attestations(signal_id, action_kind);
CREATE UNIQUE INDEX IF NOT EXISTS idx_attestations_signal_action_nullifier
    ON signal_community_attestations(signal_id, action_kind, action_nullifier)
    WHERE action_nullifier IS NOT NULL;

-- 19. Certificados de Equivocação (provas paraconsistentes de contradição entre alegação e campo)
CREATE TABLE IF NOT EXISTS equivocation_certificates (
    id TEXT PRIMARY KEY,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    territory_id TEXT NOT NULL,
    claim_a_ref TEXT NOT NULL,
    claim_b_ref TEXT NOT NULL,
    certificate_json TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_equivocation_entity
    ON equivocation_certificates(entity_type, entity_id);
CREATE INDEX IF NOT EXISTS idx_equivocation_territory
    ON equivocation_certificates(territory_id);

CREATE TRIGGER IF NOT EXISTS trg_equivocation_certificates_no_update
BEFORE UPDATE ON equivocation_certificates
BEGIN
    SELECT RAISE(ABORT, 'equivocation_certificates is append-only: UPDATE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_equivocation_certificates_no_delete
BEFORE DELETE ON equivocation_certificates
BEGIN
    SELECT RAISE(ABORT, 'equivocation_certificates is append-only: DELETE is forbidden');
END;

-- 19b. Estado CRDT de reabilitação/quarentena para OSCs reais (RehabLattice)
CREATE TABLE IF NOT EXISTS community_org_rehab_states (
    org_id TEXT PRIMARY KEY REFERENCES community_orgs(id) ON DELETE CASCADE,
    subject_id_hex TEXT NOT NULL,
    generation INTEGER NOT NULL DEFAULT 0,
    phase TEXT NOT NULL DEFAULT 'active' CHECK (
        phase IN ('quarantined', 'canary', 'pharmacovigilance', 'active')
    ),
    attested_fraud_logs_json TEXT NOT NULL DEFAULT '[]',
    fraud_votes_json TEXT NOT NULL DEFAULT '[]',
    rehab_votes_json TEXT NOT NULL DEFAULT '[]',
    vigil_ticks INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS osc_rehab_vote_nullifiers (
    org_id TEXT NOT NULL REFERENCES community_orgs(id) ON DELETE CASCADE,
    action_kind TEXT NOT NULL CHECK (action_kind IN ('quarantine', 'rehab_advance')),
    action_nullifier TEXT NOT NULL,
    voter_org_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (org_id, action_kind, action_nullifier)
);

-- 20. Fornecedores / Contratadas / OSs / Concessionárias (5º Perfil Público Factual — CNPJ)
CREATE TABLE IF NOT EXISTS contractors (
    id TEXT PRIMARY KEY,
    cnpj TEXT NOT NULL UNIQUE,
    legal_name TEXT NOT NULL,
    trade_name TEXT,
    entity_kind TEXT NOT NULL DEFAULT 'empresa_privada' CHECK (
        entity_kind IN (
            'empresa_privada',
            'os_oscip',
            'concessionaria',
            'consorcio',
            'cooperativa'
        )
    ),
    source_name TEXT NOT NULL,
    cnpj_root_8 TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_contractors_name ON contractors(legal_name);
CREATE INDEX IF NOT EXISTS idx_contractors_cnpj_root_8 ON contractors(cnpj_root_8);

-- 21. Quadro Societário (QSA / Receita Federal) — schema pronto p/ detectar grupos que trocam de CNPJ
CREATE TABLE IF NOT EXISTS contractor_partners_qsa (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    contractor_id TEXT NOT NULL REFERENCES contractors(id) ON DELETE CASCADE,
    partner_name TEXT NOT NULL,
    partner_doc_hash TEXT NOT NULL,
    cpf_cnpj_socio TEXT,
    role_description TEXT NOT NULL DEFAULT 'Sócio-Administrador',
    reference_year INTEGER NOT NULL,
    source_name TEXT NOT NULL DEFAULT 'Receita Federal QSA',
    UNIQUE (contractor_id, partner_doc_hash, reference_year)
);

CREATE INDEX IF NOT EXISTS idx_qsa_contractor ON contractor_partners_qsa(contractor_id);
CREATE INDEX IF NOT EXISTS idx_qsa_partner_hash ON contractor_partners_qsa(partner_doc_hash);
CREATE UNIQUE INDEX IF NOT EXISTS idx_qsa_contractor_partner_unique
    ON contractor_partners_qsa(contractor_id, partner_doc_hash, reference_year);

-- 22. Contratos Públicos (valores em centavos inteiros — zero ponto flutuante)
CREATE TABLE IF NOT EXISTS public_contracts (
    id TEXT PRIMARY KEY,
    contract_number TEXT NOT NULL,
    contractor_id TEXT NOT NULL REFERENCES contractors(id) ON DELETE RESTRICT,
    authority_unit_id TEXT NOT NULL REFERENCES authority_units(id) ON DELETE RESTRICT,
    territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE RESTRICT,
    policy_domain_code TEXT NOT NULL REFERENCES policy_domains(code) ON DELETE RESTRICT,
    object_summary TEXT NOT NULL,
    initial_value_cents INTEGER NOT NULL CHECK (initial_value_cents >= 0),
    amendments_value_cents INTEGER NOT NULL DEFAULT 0 CHECK (amendments_value_cents >= 0),
    paid_value_cents INTEGER NOT NULL DEFAULT 0 CHECK (paid_value_cents >= 0),
    start_date TEXT NOT NULL,
    end_date TEXT,
    status TEXT NOT NULL DEFAULT 'active' CHECK (
        status IN ('active', 'completed', 'suspended', 'terminated')
    ),
    source_name TEXT NOT NULL,
    source_url TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_contracts_contractor ON public_contracts(contractor_id);
CREATE INDEX IF NOT EXISTS idx_contracts_authority ON public_contracts(authority_unit_id);
CREATE INDEX IF NOT EXISTS idx_contracts_domain ON public_contracts(policy_domain_code);
CREATE INDEX IF NOT EXISTS idx_contracts_territory ON public_contracts(territory_id);

-- 23. Vinculação N:N entre Contratos Públicos e Equipamentos Atendidos
CREATE TABLE IF NOT EXISTS contract_facilities (
    contract_id TEXT NOT NULL REFERENCES public_contracts(id) ON DELETE CASCADE,
    facility_id TEXT NOT NULL REFERENCES public_facilities(id) ON DELETE CASCADE,
    PRIMARY KEY (contract_id, facility_id)
);

CREATE INDEX IF NOT EXISTS idx_contract_facilities_facility ON contract_facilities(facility_id);

-- 24. Execução Orçamentária da LOA por Função/Território (em centavos inteiros)
CREATE TABLE IF NOT EXISTS budget_execution_loa (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE CASCADE,
    authority_unit_id TEXT REFERENCES authority_units(id) ON DELETE SET NULL,
    policy_domain_code TEXT NOT NULL REFERENCES policy_domains(code) ON DELETE CASCADE,
    fiscal_year INTEGER NOT NULL,
    loa_function_code TEXT NOT NULL,
    authorized_cents INTEGER NOT NULL CHECK (authorized_cents >= 0),
    committed_cents INTEGER NOT NULL DEFAULT 0 CHECK (committed_cents >= 0),
    liquidated_cents INTEGER NOT NULL DEFAULT 0 CHECK (liquidated_cents >= 0),
    paid_cents INTEGER NOT NULL DEFAULT 0 CHECK (paid_cents >= 0),
    source_name TEXT NOT NULL,
    source_url TEXT,
    reference_period TEXT,
    is_provisional INTEGER NOT NULL DEFAULT 0 CHECK (is_provisional IN (0, 1)),
    budget_basis TEXT NOT NULL DEFAULT 'dca_committed',
    updated_at TEXT NOT NULL,
    UNIQUE (territory_id, policy_domain_code, fiscal_year, source_name)
);

CREATE INDEX IF NOT EXISTS idx_loa_territory_domain ON budget_execution_loa(territory_id, policy_domain_code, fiscal_year);
CREATE INDEX IF NOT EXISTS idx_loa_domain_year ON budget_execution_loa(policy_domain_code, fiscal_year DESC);

-- 25. Emendas Parlamentares (schema pronto para cruzar mandatos TSE -> entregas territoriais)
CREATE TABLE IF NOT EXISTS parliamentary_amendments (
    id TEXT PRIMARY KEY,
    mandate_id TEXT NOT NULL REFERENCES mandates(id) ON DELETE CASCADE,
    territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE RESTRICT,
    policy_domain_code TEXT NOT NULL REFERENCES policy_domains(code) ON DELETE RESTRICT,
    facility_id TEXT REFERENCES public_facilities(id) ON DELETE SET NULL,
    fiscal_year INTEGER NOT NULL,
    allocated_cents INTEGER NOT NULL CHECK (allocated_cents >= 0),
    paid_cents INTEGER NOT NULL DEFAULT 0 CHECK (paid_cents >= 0),
    purpose TEXT NOT NULL,
    source_name TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_amendments_mandate ON parliamentary_amendments(mandate_id);
CREATE INDEX IF NOT EXISTS idx_amendments_territory ON parliamentary_amendments(territory_id);

-- 26. Canal Sistema 3*: Vistorias Comunitárias Proativas em Contratos/Equipamentos Silenciosos
CREATE TABLE IF NOT EXISTS field_audits_s3star (
    id TEXT PRIMARY KEY,
    contract_id TEXT REFERENCES public_contracts(id) ON DELETE SET NULL,
    facility_id TEXT REFERENCES public_facilities(id) ON DELETE SET NULL,
    territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE RESTRICT,
    community_org_id TEXT REFERENCES community_orgs(id) ON DELETE RESTRICT,
    actor_pubkey_hex TEXT,
    actor_signature_hex TEXT,
    quorum_count INTEGER NOT NULL DEFAULT 1,
    pep_witness_count INTEGER NOT NULL DEFAULT 0 CHECK (pep_witness_count >= 0),
    finding_status TEXT NOT NULL CHECK (
        finding_status IN ('regular_verified', 'irregularity_found', 'access_denied')
    ),
    summary TEXT NOT NULL,
    evidence_hash TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_s3star_contract ON field_audits_s3star(contract_id);
CREATE INDEX IF NOT EXISTS idx_s3star_facility ON field_audits_s3star(facility_id);
CREATE INDEX IF NOT EXISTS idx_s3star_territory ON field_audits_s3star(territory_id);

-- 26b. Atestações individuais incrementais para vistorias Sistema 3* (quórum cidadão Ed25519)
CREATE TABLE IF NOT EXISTS s3star_witness_attestations (
    id TEXT PRIMARY KEY,
    subject_key TEXT NOT NULL,
    territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE CASCADE,
    contract_id TEXT REFERENCES public_contracts(id) ON DELETE CASCADE,
    facility_id TEXT REFERENCES public_facilities(id) ON DELETE CASCADE,
    finding_status TEXT NOT NULL CHECK (finding_status IN ('regular_verified', 'irregularity_found', 'access_denied')),
    actor_pubkey_hex TEXT NOT NULL,
    actor_signature_hex TEXT NOT NULL,
    summary TEXT NOT NULL,
    evidence_hash TEXT NOT NULL,
    actor_pep_declared INTEGER NOT NULL DEFAULT 0 CHECK (actor_pep_declared IN (0, 1)),
    action_nullifier TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (subject_key, finding_status, actor_pubkey_hex)
);

CREATE INDEX IF NOT EXISTS idx_s3star_witness_subject
    ON s3star_witness_attestations(subject_key, finding_status);
CREATE UNIQUE INDEX IF NOT EXISTS idx_s3star_subject_finding_nullifier
    ON s3star_witness_attestations(subject_key, finding_status, action_nullifier)
    WHERE action_nullifier IS NOT NULL;

-- 27. Catálogo Nacional IBGE (5.570 municípios brasileiros para busca e ativação instantânea)
CREATE TABLE IF NOT EXISTS municipalities_catalog (
    ibge_code TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    uf TEXT NOT NULL,
    state_name TEXT NOT NULL,
    region_name TEXT NOT NULL,
    normalized_name TEXT NOT NULL,
    centroid_lat REAL,
    centroid_lon REAL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_mun_catalog_norm ON municipalities_catalog(normalized_name, uf);
CREATE INDEX IF NOT EXISTS idx_mun_catalog_uf ON municipalities_catalog(uf, name);

-- 28. Proveniência Oficial e Auditoria de Lacunas por Território e Eixo (Zero Dado Sintético)
CREATE TABLE IF NOT EXISTS territory_data_provenance (
    territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE CASCADE,
    axis_code TEXT NOT NULL CHECK (axis_code IN ('A', 'B', 'C', 'D', 'E', 'F')),
    source_code TEXT NOT NULL,
    source_label TEXT NOT NULL,
    status TEXT NOT NULL CHECK (
        status IN (
            'ingested',
            'measured_zero',
            'inapplicable',
            'entity_omission_verified',
            'connector_pending',
            'source_unavailable'
        )
    ),
    reference_year INTEGER,
    records_count INTEGER NOT NULL DEFAULT 0 CHECK (records_count >= 0),
    source_total_records INTEGER,
    is_truncated INTEGER NOT NULL DEFAULT 0 CHECK (is_truncated IN (0, 1)),
    reference_period TEXT,
    is_provisional INTEGER NOT NULL DEFAULT 0 CHECK (is_provisional IN (0, 1)),
    budget_basis TEXT,
    source_url TEXT,
    payload_sha256 TEXT,
    detail TEXT NOT NULL DEFAULT '',
    checked_at TEXT NOT NULL,
    PRIMARY KEY (territory_id, source_code)
);

CREATE INDEX IF NOT EXISTS idx_provenance_territory_axis
    ON territory_data_provenance(territory_id, axis_code, status);

-- 29. Cofre Temporal Anti-Retaliação (hash SHA-256 + assinatura Ed25519 + recibo PQC bitemporal; ZERO PII)
CREATE TABLE IF NOT EXISTS temporal_vault_seals (
    id TEXT PRIMARY KEY,
    evidence_sha256 TEXT NOT NULL,
    territory_id TEXT REFERENCES territories(id) ON DELETE SET NULL,
    category TEXT NOT NULL,
    sealing_pubkey_hex TEXT NOT NULL,
    sealing_signature_hex TEXT NOT NULL,
    receipt_json TEXT NOT NULL,
    receipt_sha256 TEXT NOT NULL,
    ledger_seq INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_vault_seals_pubkey
    ON temporal_vault_seals(sealing_pubkey_hex);
CREATE INDEX IF NOT EXISTS idx_vault_seals_evidence
    ON temporal_vault_seals(evidence_sha256);

CREATE TRIGGER IF NOT EXISTS trg_temporal_vault_seals_no_update
BEFORE UPDATE ON temporal_vault_seals
BEGIN
    SELECT RAISE(ABORT, 'temporal_vault_seals is append-only (WORM): UPDATE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_temporal_vault_seals_no_delete
BEFORE DELETE ON temporal_vault_seals
BEGIN
    SELECT RAISE(ABORT, 'temporal_vault_seals is append-only (WORM): DELETE is forbidden');
END;

-- 30. Notificações Algedônicas Permanentes (append-only a partir de atualizações reais dos dados)
CREATE TABLE IF NOT EXISTS algedonic_notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dedup_key TEXT NOT NULL UNIQUE,
    territory_id TEXT REFERENCES territories(id) ON DELETE SET NULL,
    category TEXT NOT NULL CHECK (
        category IN (
            'data_update',
            'omission',
            'capital_divergence',
            'qsa_alert',
            's3star_silence',
            'equivocation',
            'signal_lifecycle'
        )
    ),
    polarity TEXT NOT NULL CHECK (polarity IN ('pain', 'pleasure', 'info')),
    severity INTEGER NOT NULL CHECK (severity BETWEEN 1 AND 5),
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    source_code TEXT,
    entity_type TEXT,
    entity_id TEXT,
    payload_sha256 TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_algedonic_notif_territory
    ON algedonic_notifications(territory_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_algedonic_notif_polarity
    ON algedonic_notifications(polarity, severity DESC, id DESC);

CREATE TRIGGER IF NOT EXISTS trg_algedonic_notifications_no_update
BEFORE UPDATE ON algedonic_notifications
BEGIN
    SELECT RAISE(ABORT, 'algedonic_notifications is permanent: UPDATE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_algedonic_notifications_no_delete
BEFORE DELETE ON algedonic_notifications
BEGIN
    SELECT RAISE(ABORT, 'algedonic_notifications is permanent: DELETE is forbidden');
END;

-- 31. Snapshots Estocológicos Materializados por Território (fundação anti-N+1 e ranking nacional)
CREATE TABLE IF NOT EXISTS territory_stoch_snapshots (
    territory_id TEXT PRIMARY KEY REFERENCES territories(id) ON DELETE CASCADE,
    territory_name TEXT NOT NULL,
    territory_level TEXT NOT NULL,
    uf_code TEXT,
    level1_packed_byte INTEGER NOT NULL DEFAULT 0,
    reputation_verdict TEXT NOT NULL,
    leontief_floor_ppm INTEGER,
    official_score_ppm INTEGER,
    s_epi_ppm INTEGER,
    s_vital_ppm INTEGER,
    s_gov_ppm INTEGER,
    v_struct_ppm INTEGER,
    v_op_ppm INTEGER,
    critical_vital_alert INTEGER NOT NULL DEFAULT 0 CHECK (critical_vital_alert IN (0, 1)),
    opacity_alert INTEGER NOT NULL DEFAULT 0 CHECK (opacity_alert IN (0, 1)),
    blind_spot_warning INTEGER NOT NULL DEFAULT 0 CHECK (blind_spot_warning IN (0, 1)),
    computed_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_stoch_snapshots_level_score
    ON territory_stoch_snapshots(territory_level, official_score_ppm DESC, territory_name ASC);
CREATE INDEX IF NOT EXISTS idx_stoch_snapshots_uf_level
    ON territory_stoch_snapshots(uf_code, territory_level);
CREATE INDEX IF NOT EXISTS idx_stoch_snapshots_alerts
    ON territory_stoch_snapshots(critical_vital_alert DESC, opacity_alert DESC, territory_name ASC);

-- 32. Federação S2: Registro de pares, outbox de eventos e cursores idempotentes
CREATE TABLE IF NOT EXISTS federation_peers (
    node_id TEXT PRIMARY KEY,
    base_url TEXT NOT NULL,
    role TEXT NOT NULL,
    ed25519_pubkey_hex TEXT NOT NULL,
    mtls_fingerprint TEXT,
    status TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS federation_outbox_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    origin_node_id TEXT NOT NULL,
    origin_seq INTEGER NOT NULL,
    event_id TEXT NOT NULL UNIQUE,
    event_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    natural_key TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    actor_proof_json TEXT NOT NULL DEFAULT '{}',
    urgent INTEGER NOT NULL DEFAULT 0 CHECK (urgent IN (0, 1)),
    created_at TEXT NOT NULL,
    node_sig_hex TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_fed_outbox_origin
    ON federation_outbox_events(origin_node_id, origin_seq);
CREATE INDEX IF NOT EXISTS idx_fed_outbox_urgent
    ON federation_outbox_events(urgent DESC, seq ASC);

CREATE TABLE IF NOT EXISTS federation_peer_cursors (
    peer_node_id TEXT PRIMARY KEY,
    last_applied_seq INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS federation_applied_events (
    event_id TEXT PRIMARY KEY,
    origin_node_id TEXT NOT NULL,
    origin_seq INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    applied_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_fed_applied_origin
    ON federation_applied_events(origin_node_id, origin_seq);

-- Shared SQL custody ledger KV store (stateless HA when running on PostgreSQL)
CREATE TABLE IF NOT EXISTS custody_ledger_kv (
    table_name TEXT NOT NULL,
    key_hex TEXT NOT NULL,
    value_hex TEXT NOT NULL,
    PRIMARY KEY (table_name, key_hex)
);

-- Versioned Expand-Migrate-Contract schema registry
CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    description TEXT NOT NULL,
    checksum_sha256 TEXT NOT NULL,
    applied_at TEXT NOT NULL
);

-- 33. Travas de isolamento federativo & anti-ciclo em territories / RACI
CREATE TRIGGER IF NOT EXISTS trg_territories_no_self_parent_ins
BEFORE INSERT ON territories
WHEN NEW.parent_id IS NOT NULL AND NEW.parent_id = NEW.id
BEGIN
    SELECT RAISE(ABORT, 'territories.parent_id cannot reference itself');
END;

CREATE TRIGGER IF NOT EXISTS trg_territories_no_self_parent_upd
BEFORE UPDATE OF parent_id ON territories
WHEN NEW.parent_id IS NOT NULL AND NEW.parent_id = NEW.id
BEGIN
    SELECT RAISE(ABORT, 'territories.parent_id cannot reference itself');
END;

CREATE TRIGGER IF NOT EXISTS trg_territories_no_cycle_upd
BEFORE UPDATE OF parent_id ON territories
WHEN NEW.parent_id IS NOT NULL AND NEW.parent_id != NEW.id
BEGIN
    SELECT RAISE(ABORT, 'territories.parent_id cannot create an ancestry cycle')
    WHERE NEW.parent_id = NEW.id
       OR EXISTS (
           WITH RECURSIVE ancestors(id, parent_id, depth) AS (
               SELECT id, parent_id, 1
               FROM territories
               WHERE id = NEW.parent_id
               UNION ALL
               SELECT t.id, t.parent_id, a.depth + 1
               FROM territories t
               JOIN ancestors a ON t.id = a.parent_id
               WHERE a.parent_id IS NOT NULL AND a.depth < 64
           )
           SELECT 1 FROM ancestors WHERE id = NEW.id
       );
END;

CREATE TRIGGER IF NOT EXISTS trg_signals_federative_only_ins
BEFORE INSERT ON algedonic_signals
WHEN EXISTS (
    SELECT 1 FROM territories t
    WHERE t.id = NEW.territory_id
      AND t.level IN (
          'macroregion', 'intermediate_region', 'immediate_region',
          'metropolitan_region', 'health_region', 'intermunicipal_consortium',
          'watershed_basin', 'biome', 'custom_zone'
      )
)
BEGIN
    SELECT RAISE(ABORT, 'algedonic_signals.territory_id cannot reference analytical/non-federative level');
END;

CREATE TRIGGER IF NOT EXISTS trg_signals_federative_only_upd
BEFORE UPDATE OF territory_id ON algedonic_signals
WHEN EXISTS (
    SELECT 1 FROM territories t
    WHERE t.id = NEW.territory_id
      AND t.level IN (
          'macroregion', 'intermediate_region', 'immediate_region',
          'metropolitan_region', 'health_region', 'intermunicipal_consortium',
          'watershed_basin', 'biome', 'custom_zone'
      )
)
BEGIN
    SELECT RAISE(ABORT, 'algedonic_signals.territory_id cannot reference analytical/non-federative level');
END;

CREATE TRIGGER IF NOT EXISTS trg_authority_territories_federative_only_ins
BEFORE INSERT ON authority_territories
WHEN EXISTS (
    SELECT 1 FROM territories t
    WHERE t.id = NEW.territory_id
      AND t.level IN (
          'macroregion', 'intermediate_region', 'immediate_region',
          'metropolitan_region', 'health_region', 'intermunicipal_consortium',
          'watershed_basin', 'biome', 'custom_zone'
      )
)
BEGIN
    SELECT RAISE(ABORT, 'authority_territories.territory_id cannot reference analytical/non-federative level');
END;

CREATE TRIGGER IF NOT EXISTS trg_authority_territories_federative_only_upd
BEFORE UPDATE OF territory_id ON authority_territories
WHEN EXISTS (
    SELECT 1 FROM territories t
    WHERE t.id = NEW.territory_id
      AND t.level IN (
          'macroregion', 'intermediate_region', 'immediate_region',
          'metropolitan_region', 'health_region', 'intermunicipal_consortium',
          'watershed_basin', 'biome', 'custom_zone'
      )
)
BEGIN
    SELECT RAISE(ABORT, 'authority_territories.territory_id cannot reference analytical/non-federative level');
END;

-- 34. Plano B: Malhas territoriais DAG (exclusivo >= municipality)
CREATE TABLE IF NOT EXISTS territory_meshes (
    mesh_id TEXT PRIMARY KEY,
    mesh_kind TEXT NOT NULL,
    vintage_year INTEGER NOT NULL,
    valid_from TEXT NOT NULL,
    valid_to TEXT,
    is_exact_partition INTEGER NOT NULL DEFAULT 1 CHECK (is_exact_partition IN (0, 1)),
    source_name TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS territory_memberships (
    mesh_id TEXT NOT NULL REFERENCES territory_meshes(mesh_id) ON DELETE CASCADE,
    parent_territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE RESTRICT,
    child_territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE RESTRICT,
    valid_from TEXT NOT NULL,
    valid_to TEXT,
    source_sha256 TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (mesh_id, parent_territory_id, child_territory_id, valid_from)
);

CREATE INDEX IF NOT EXISTS idx_territory_memberships_child
    ON territory_memberships(mesh_id, child_territory_id);

CREATE TABLE IF NOT EXISTS territory_closure (
    mesh_id TEXT NOT NULL REFERENCES territory_meshes(mesh_id) ON DELETE CASCADE,
    ancestor_id TEXT NOT NULL REFERENCES territories(id) ON DELETE RESTRICT,
    descendant_id TEXT NOT NULL REFERENCES territories(id) ON DELETE RESTRICT,
    depth INTEGER NOT NULL CHECK (depth >= 0 AND depth < 16),
    PRIMARY KEY (mesh_id, ancestor_id, descendant_id)
);

CREATE INDEX IF NOT EXISTS idx_territory_closure_descendant
    ON territory_closure(mesh_id, descendant_id);

CREATE TABLE IF NOT EXISTS territory_rollup_snapshots (
    mesh_id TEXT NOT NULL,
    territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE CASCADE,
    territory_level TEXT NOT NULL,
    valid_year INTEGER NOT NULL,
    metric_code TEXT NOT NULL,
    n_total INTEGER NOT NULL,
    n_known INTEGER NOT NULL,
    n_applicable_unknown INTEGER NOT NULL,
    n_inapplicable INTEGER NOT NULL,
    n_not_askable INTEGER NOT NULL,
    eligible_universe INTEGER NOT NULL,
    coverage_ppm INTEGER NOT NULL,
    num_sum_text TEXT NOT NULL,
    den_sum_text TEXT NOT NULL,
    ratio_ppm INTEGER,
    ratio_codd_tag INTEGER NOT NULL,
    p10_ppm INTEGER,
    p50_ppm INTEGER,
    p90_ppm INTEGER,
    min_ppm INTEGER,
    max_ppm INTEGER,
    worst_child_id TEXT,
    best_child_id TEXT,
    intra_regional_leontief_floor_ppm INTEGER,
    gini_intra_ppm INTEGER,
    kish_deff_ppm INTEGER NOT NULL DEFAULT 1000000,
    n_eff INTEGER NOT NULL DEFAULT 0,
    fde_u8 INTEGER NOT NULL DEFAULT 0,
    lpa2v_mu INTEGER NOT NULL DEFAULT 0,
    lpa2v_lambda INTEGER NOT NULL DEFAULT 0,
    flags_bitmask INTEGER NOT NULL DEFAULT 0,
    level1_packed_byte INTEGER NOT NULL DEFAULT 0,
    algedonic_global INTEGER NOT NULL DEFAULT 0 CHECK (algedonic_global IN (0, 1)),
    algedonic_interior INTEGER NOT NULL DEFAULT 0 CHECK (algedonic_interior IN (0, 1)),
    algedonic_rgi_cluster INTEGER NOT NULL DEFAULT 0 CHECK (algedonic_rgi_cluster IN (0, 1)),
    is_provisional INTEGER NOT NULL DEFAULT 0 CHECK (is_provisional IN (0, 1)),
    local_membership_manifest_sha256 TEXT NOT NULL DEFAULT '',
    synced_frost_manifest_sha256 TEXT,
    sync_age_secs INTEGER,
    hysteresis_streak_epochs INTEGER NOT NULL DEFAULT 0,
    data_epoch_sha256 TEXT NOT NULL DEFAULT '',
    intra_mun_sanitation_gap_ppm INTEGER,
    favela_sanitation_gap_ppm INTEGER,
    computed_at TEXT NOT NULL,
    PRIMARY KEY (mesh_id, territory_id, valid_year, metric_code)
);

CREATE INDEX IF NOT EXISTS idx_rollup_snapshots_lookup
    ON territory_rollup_snapshots(mesh_id, territory_level, valid_year, metric_code);

-- 35. Canal Seguro Nativo (Dead-drop cifrado em super-buckets rotativos 2G)
CREATE TABLE IF NOT EXISTS protected_signal_dead_drops (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    super_bucket INTEGER NOT NULL CHECK (super_bucket BETWEEN 0 AND 7),
    bucket_seq INTEGER NOT NULL DEFAULT 0,
    day_epoch INTEGER NOT NULL,
    box_id TEXT NOT NULL DEFAULT '',
    box_quota_hmac TEXT NOT NULL DEFAULT '',
    payload_b64 TEXT NOT NULL,
    padded_len INTEGER NOT NULL DEFAULT 128,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_dead_drops_bucket_seq
    ON protected_signal_dead_drops(super_bucket, seq ASC);
CREATE INDEX IF NOT EXISTS idx_dead_drops_super_bucket_seq
    ON protected_signal_dead_drops(super_bucket, bucket_seq ASC);

-- 36. Fase 2: Malhas de Jurisdição Classe (ii) (Favelas, DSEIs/TIs, Quilombos, RESEX)
CREATE TABLE IF NOT EXISTS authority_jurisdiction_meshes (
    id TEXT PRIMARY KEY,
    authority_unit_id TEXT NOT NULL REFERENCES authority_units(id) ON DELETE CASCADE,
    mesh_kind TEXT NOT NULL CHECK (
        mesh_kind IN (
            'dsei_sesai',
            'terra_indigena',
            'quilombo',
            'resex',
            'favela_comunidade_urbana',
            'rm_ride',
            'sus_cir',
            'munic_consortia',
            'watershed_basin',
            'biome',
            'custom_jurisdiction'
        )
    ),
    mesh_code TEXT NOT NULL DEFAULT '',
    mesh_name TEXT NOT NULL DEFAULT '',
    territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE CASCADE,
    policy_domain_code TEXT REFERENCES policy_domains(code) ON DELETE SET NULL,
    raci_role TEXT NOT NULL DEFAULT 'primary_executor' CHECK (
        raci_role IN (
            'primary_executor',
            'articulator_requester',
            'legislative_oversight',
            'legal_guarantor',
            'audit_control',
            'judicial_forum_ref'
        )
    ),
    priority_order INTEGER NOT NULL DEFAULT 1,
    excludes_municipal_prefecture INTEGER NOT NULL DEFAULT 0 CHECK (
        excludes_municipal_prefecture IN (0, 1)
    ),
    source_name TEXT NOT NULL DEFAULT 'capiba_phase2',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_auth_juris_meshes_territory
    ON authority_jurisdiction_meshes(territory_id, mesh_kind);
CREATE INDEX IF NOT EXISTS idx_auth_juris_meshes_authority
    ON authority_jurisdiction_meshes(authority_unit_id);

-- 37. Fase 2: Arestas de Rastro Fiscal Epistêmico (Causalidade estrita vs Agregação/Opacidade)
CREATE TABLE IF NOT EXISTS fiscal_flow_edges (
    id TEXT PRIMARY KEY,
    source_node_type TEXT NOT NULL,
    source_node_id TEXT NOT NULL,
    target_node_type TEXT NOT NULL,
    target_node_id TEXT NOT NULL,
    edge_kind TEXT NOT NULL CHECK (
        edge_kind IN (
            'DeterministicKey',
            'StructuralAffiliation',
            'FungiblePool',
            'OpaqueGap'
        )
    ),
    weight_cents INTEGER NOT NULL CHECK (weight_cents >= 0),
    fiscal_year INTEGER NOT NULL,
    territory_id TEXT REFERENCES territories(id) ON DELETE CASCADE,
    policy_domain_code TEXT REFERENCES policy_domains(code) ON DELETE SET NULL,
    contract_id TEXT REFERENCES public_contracts(id) ON DELETE SET NULL,
    cnpj_root_8 TEXT,
    source_name TEXT NOT NULL,
    evidence_ref TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_fiscal_flow_edges_territory_year
    ON fiscal_flow_edges(territory_id, fiscal_year, edge_kind);
CREATE INDEX IF NOT EXISTS idx_fiscal_flow_edges_source
    ON fiscal_flow_edges(source_node_type, source_node_id);
CREATE INDEX IF NOT EXISTS idx_fiscal_flow_edges_target
    ON fiscal_flow_edges(target_node_type, target_node_id);
CREATE INDEX IF NOT EXISTS idx_fiscal_flow_edges_cnpj_root
    ON fiscal_flow_edges(cnpj_root_8);

-- 38. Fase 2: Concessões Reguladas (Saneamento, Energia, Transporte, Resíduos)
CREATE TABLE IF NOT EXISTS regulated_concessions (
    id TEXT PRIMARY KEY,
    concession_code TEXT NOT NULL DEFAULT '',
    concession_name TEXT NOT NULL,
    service_sector TEXT NOT NULL,
    policy_domain_code TEXT NOT NULL REFERENCES policy_domains(code) ON DELETE RESTRICT,
    contractor_id TEXT REFERENCES contractors(id) ON DELETE SET NULL,
    operator_cnpj TEXT,
    cnpj_root_8 TEXT,
    operator_name TEXT NOT NULL,
    granting_authority_id TEXT NOT NULL REFERENCES authority_units(id) ON DELETE RESTRICT,
    regulator_authority_id TEXT NOT NULL REFERENCES authority_units(id) ON DELETE RESTRICT,
    consumer_authority_id TEXT REFERENCES authority_units(id) ON DELETE SET NULL,
    federative_sphere TEXT NOT NULL DEFAULT 'state' CHECK (
        federative_sphere IN ('sub_municipal', 'municipal', 'state', 'federal')
    ),
    contract_start_date TEXT,
    contract_end_date TEXT,
    tariff_index_code TEXT,
    status TEXT NOT NULL DEFAULT 'active' CHECK (
        status IN ('active', 'suspended', 'terminated', 'expired')
    ),
    source_name TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_regulated_concessions_domain_status
    ON regulated_concessions(policy_domain_code, status);
CREATE INDEX IF NOT EXISTS idx_regulated_concessions_regulator
    ON regulated_concessions(regulator_authority_id);
CREATE INDEX IF NOT EXISTS idx_regulated_concessions_granting
    ON regulated_concessions(granting_authority_id);
CREATE INDEX IF NOT EXISTS idx_regulated_concessions_cnpj_root
    ON regulated_concessions(cnpj_root_8);

-- 39. Fase 2: Vínculo Município × Concessão Regulada
CREATE TABLE IF NOT EXISTS municipality_concessions (
    concession_id TEXT NOT NULL REFERENCES regulated_concessions(id) ON DELETE CASCADE,
    territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE CASCADE,
    policy_domain_code TEXT NOT NULL REFERENCES policy_domains(code) ON DELETE RESTRICT,
    effective_from TEXT NOT NULL DEFAULT '2020-01-01',
    effective_to TEXT,
    delegation_kind TEXT NOT NULL DEFAULT 'concession' CHECK (
        delegation_kind IN ('concession', 'permission', 'program_contract', 'ppp', 'regional_block')
    ),
    source_name TEXT NOT NULL DEFAULT 'capiba_phase2',
    PRIMARY KEY (concession_id, territory_id, policy_domain_code)
);

CREATE INDEX IF NOT EXISTS idx_municipality_concessions_territory
    ON municipality_concessions(territory_id, policy_domain_code);

-- 40. Fase 2: Territórios-Alvo de Contratos Regionais/Consórcios/Federais Locais
CREATE TABLE IF NOT EXISTS contract_target_territories (
    contract_id TEXT NOT NULL REFERENCES public_contracts(id) ON DELETE CASCADE,
    territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE CASCADE,
    allocation_share_ppm INTEGER NOT NULL DEFAULT 1000000 CHECK (
        allocation_share_ppm BETWEEN 0 AND 1000000
    ),
    source_name TEXT NOT NULL DEFAULT 'capiba_phase2',
    created_at TEXT NOT NULL,
    PRIMARY KEY (contract_id, territory_id)
);

CREATE INDEX IF NOT EXISTS idx_contract_target_territories_territory
    ON contract_target_territories(territory_id);

-- 41. Fase 2: Fluxos Intermunicipais (IBGE REGIC 2018 & DATASUS SIH/SUS Origem x Destino)
CREATE TABLE IF NOT EXISTS territory_flows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_kind TEXT NOT NULL CHECK (
        flow_kind IN ('regic_2018', 'datasus_sih_od', 'commuting', 'consortium_hub', 'watershed_flow')
    ),
    origin_territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE CASCADE,
    destination_territory_id TEXT NOT NULL REFERENCES territories(id) ON DELETE CASCADE,
    reference_year INTEGER NOT NULL,
    flow_count INTEGER NOT NULL DEFAULT 0 CHECK (flow_count >= 0),
    flow_value_x10000 INTEGER NOT NULL DEFAULT 0,
    flow_share_ppm INTEGER NOT NULL DEFAULT 0 CHECK (flow_share_ppm >= 0),
    policy_domain_code TEXT REFERENCES policy_domains(code) ON DELETE SET NULL,
    source_name TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL,
    UNIQUE (flow_kind, origin_territory_id, destination_territory_id, reference_year, source_name)
);

CREATE INDEX IF NOT EXISTS idx_territory_flows_origin
    ON territory_flows(origin_territory_id, flow_kind, reference_year);
CREATE INDEX IF NOT EXISTS idx_territory_flows_dest
    ON territory_flows(destination_territory_id, flow_kind, reference_year);

-- 42. HA Multi-Réplica: Consumo atômico persistente de nonces FROST (anti-reuso / rollback R0)
CREATE TABLE IF NOT EXISTS frost_consumed_nonces (
    nonce_consumption_id_hex TEXT PRIMARY KEY,
    ceremony_id_hex TEXT,
    assembly_id_hex TEXT NOT NULL,
    ucan_cid_hex TEXT NOT NULL,
    attempt INTEGER NOT NULL CHECK (attempt >= 1),
    guardian_id INTEGER NOT NULL DEFAULT 0,
    consumed_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_frost_consumed_nonces_ceremony
    ON frost_consumed_nonces(assembly_id_hex, ucan_cid_hex, guardian_id, attempt DESC);

CREATE TRIGGER IF NOT EXISTS trg_frost_consumed_nonces_no_update
BEFORE UPDATE ON frost_consumed_nonces
BEGIN
    SELECT RAISE(ABORT, 'frost_consumed_nonces is append-only (WORM): UPDATE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_frost_consumed_nonces_no_delete
BEFORE DELETE ON frost_consumed_nonces
BEGIN
    SELECT RAISE(ABORT, 'frost_consumed_nonces is append-only (WORM): DELETE is forbidden');
END;

CREATE TABLE IF NOT EXISTS frost_pending_nonces (
    ceremony_id_hex TEXT NOT NULL,
    guardian_id INTEGER NOT NULL,
    assembly_id_hex TEXT NOT NULL,
    ucan_cid_hex TEXT NOT NULL,
    attempt INTEGER NOT NULL CHECK (attempt >= 1),
    sealed_nonce_hex TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (ceremony_id_hex, guardian_id)
);

-- 43. HA Multi-Réplica: Registro persistente de âncoras Merkle em DB (além de ledger_checkpoints)
CREATE TABLE IF NOT EXISTS merkle_anchors_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    checkpoint_id INTEGER NOT NULL UNIQUE REFERENCES ledger_checkpoints(id) ON DELETE RESTRICT,
    seq_start INTEGER NOT NULL,
    seq_end INTEGER NOT NULL,
    entry_count INTEGER NOT NULL,
    merkle_root TEXT NOT NULL,
    last_entry_hash TEXT NOT NULL,
    anchor_backend TEXT NOT NULL,
    external_anchor_ref TEXT,
    signature_scheme TEXT,
    signature_hex TEXT,
    payload_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_merkle_anchors_log_seq_end
    ON merkle_anchors_log(seq_end DESC);

CREATE TRIGGER IF NOT EXISTS trg_merkle_anchors_log_no_update
BEFORE UPDATE ON merkle_anchors_log
BEGIN
    SELECT RAISE(ABORT, 'merkle_anchors_log is append-only (WORM): UPDATE is forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_merkle_anchors_log_no_delete
BEFORE DELETE ON merkle_anchors_log
BEGIN
    SELECT RAISE(ABORT, 'merkle_anchors_log is append-only (WORM): DELETE is forbidden');
END;
