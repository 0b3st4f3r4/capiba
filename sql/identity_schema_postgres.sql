-- Capiba: Schema Isolado de Identidade Cidadã (PostgreSQL 16+ — PII / LGPD)
-- Mantido em banco lógico/instância PostgreSQL separado do banco cívico público (`sql/schema_postgres.sql`),
-- sem chaves estrangeiras cross-DB para o banco cívico público.

-- 1. Contas Cidadãs
CREATE TABLE IF NOT EXISTS citizen_accounts (
    id TEXT PRIMARY KEY,
    cpf_hash TEXT NOT NULL UNIQUE,
    cpf_masked TEXT NOT NULL,
    display_name TEXT NOT NULL,
    email TEXT,
    email_hash TEXT,
    email_masked TEXT,
    email_verified INTEGER NOT NULL DEFAULT 0 CHECK (email_verified IN (0, 1)),
    two_factor_email_enabled INTEGER NOT NULL DEFAULT 0 CHECK (two_factor_email_enabled IN (0, 1)),
    govbr_sub TEXT,
    govbr_level TEXT,
    govbr_linked_at TEXT,
    password_hash TEXT NOT NULL,
    housing_status TEXT NOT NULL DEFAULT 'fixed_residence' CHECK (
        housing_status IN (
            'fixed_residence',
            'unhoused_vulnerability',
            'unhoused_nomadic_choice'
        )
    ),
    cep TEXT,
    address_neighborhood TEXT NOT NULL,
    address_city TEXT NOT NULL DEFAULT 'Recife',
    address_state TEXT NOT NULL DEFAULT 'PE',
    address_hash TEXT,
    reference_facility_id TEXT,
    home_territory_id TEXT NOT NULL,
    home_rpa_id TEXT,
    public_exposure_status TEXT NOT NULL DEFAULT 'none' CHECK (
        public_exposure_status IN (
            'none',
            'public_servant',
            'politician_or_pep',
            'related_to_pep'
        )
    ),
    public_exposure_role TEXT,
    public_exposure_org TEXT,
    public_exposure_relationship TEXT CHECK (
        public_exposure_relationship IS NULL OR public_exposure_relationship IN (
            'spouse_partner',
            'first_degree_family',
            'other_relative',
            'close_associate',
            'business_partner'
        )
    ),
    lgpd_consent_version TEXT NOT NULL DEFAULT 'lgpd-v1-2026',
    lgpd_consent_accepted_at TEXT,
    lgpd_consent_revoked_at TEXT,
    carcara_enabled INTEGER NOT NULL DEFAULT 0 CHECK (carcara_enabled IN (0, 1)),
    carcara_term_version TEXT,
    carcara_accepted_at TEXT,
    carcara_revoked_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

ALTER TABLE citizen_accounts
    ADD COLUMN IF NOT EXISTS public_exposure_status TEXT NOT NULL DEFAULT 'none' CHECK (
        public_exposure_status IN (
            'none',
            'public_servant',
            'politician_or_pep',
            'related_to_pep'
        )
    );
ALTER TABLE citizen_accounts ADD COLUMN IF NOT EXISTS public_exposure_role TEXT;
ALTER TABLE citizen_accounts ADD COLUMN IF NOT EXISTS public_exposure_org TEXT;
ALTER TABLE citizen_accounts
    ADD COLUMN IF NOT EXISTS public_exposure_relationship TEXT CHECK (
        public_exposure_relationship IS NULL OR public_exposure_relationship IN (
            'spouse_partner',
            'first_degree_family',
            'other_relative',
            'close_associate',
            'business_partner'
        )
    );
ALTER TABLE citizen_accounts
    ADD COLUMN IF NOT EXISTS lgpd_consent_version TEXT NOT NULL DEFAULT 'lgpd-v1-2026';
ALTER TABLE citizen_accounts ADD COLUMN IF NOT EXISTS lgpd_consent_accepted_at TEXT;
ALTER TABLE citizen_accounts ADD COLUMN IF NOT EXISTS lgpd_consent_revoked_at TEXT;
ALTER TABLE citizen_accounts
    ADD COLUMN IF NOT EXISTS carcara_enabled INTEGER NOT NULL DEFAULT 0 CHECK (carcara_enabled IN (0, 1));
ALTER TABLE citizen_accounts ADD COLUMN IF NOT EXISTS carcara_term_version TEXT;
ALTER TABLE citizen_accounts ADD COLUMN IF NOT EXISTS carcara_accepted_at TEXT;
ALTER TABLE citizen_accounts ADD COLUMN IF NOT EXISTS carcara_revoked_at TEXT;

CREATE INDEX IF NOT EXISTS idx_citizen_accounts_home ON citizen_accounts(home_territory_id);
CREATE INDEX IF NOT EXISTS idx_citizen_accounts_rpa ON citizen_accounts(home_rpa_id);

-- 2. Sessões autenticadas
CREATE TABLE IF NOT EXISTS citizen_sessions (
    token_hash TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES citizen_accounts(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_citizen_sessions_account ON citizen_sessions(account_id);
CREATE INDEX IF NOT EXISTS idx_citizen_sessions_expires ON citizen_sessions(expires_at);

-- 3. Estadias Temporárias
CREATE TABLE IF NOT EXISTS citizen_temporary_stays (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES citizen_accounts(id) ON DELETE CASCADE,
    territory_id TEXT NOT NULL,
    rpa_id TEXT,
    stay_reason TEXT NOT NULL CHECK (
        stay_reason IN (
            'travel',
            'work_or_study',
            'family_care',
            'medical_treatment',
            'temporary_residence',
            'unhoused_mobility'
        )
    ),
    cep TEXT,
    starts_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_temp_stays_account_active
    ON citizen_temporary_stays(account_id, active, expires_at);

-- 4. Histórico de Atualizações Cadastrais
CREATE TABLE IF NOT EXISTS citizen_profile_updates (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES citizen_accounts(id) ON DELETE CASCADE,
    changed_fields_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_profile_updates_account_created
    ON citizen_profile_updates(account_id, created_at DESC);

-- 5. Contador cego diário para passes efêmeros de elegibilidade territorial
CREATE TABLE IF NOT EXISTS territorial_pass_daily_counters (
    account_id TEXT NOT NULL REFERENCES citizen_accounts(id) ON DELETE CASCADE,
    epoch_day BIGINT NOT NULL,
    issued_count BIGINT NOT NULL DEFAULT 0 CHECK (issued_count >= 0),
    PRIMARY KEY (account_id, epoch_day)
);

CREATE INDEX IF NOT EXISTS idx_territorial_pass_day ON territorial_pass_daily_counters(epoch_day);

-- 6. Desafios OTP de verificação de e-mail e 2FA
CREATE TABLE IF NOT EXISTS citizen_email_challenges (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES citizen_accounts(id) ON DELETE CASCADE,
    purpose TEXT NOT NULL CHECK (purpose IN ('login_2fa', 'register_verify', 'verify_email')),
    target_email TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts INTEGER NOT NULL DEFAULT 5 CHECK (max_attempts > 0),
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_email_challenges_account_created
    ON citizen_email_challenges(account_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_email_challenges_expires
    ON citizen_email_challenges(expires_at, consumed_at);

-- 7. Estados CSRF + PKCE Gov.br
CREATE TABLE IF NOT EXISTS govbr_oauth_states (
    state TEXT PRIMARY KEY,
    nonce TEXT NOT NULL,
    pkce_verifier TEXT NOT NULL,
    return_to TEXT NOT NULL DEFAULT '/',
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_govbr_states_expires
    ON govbr_oauth_states(expires_at, consumed_at);

-- 8. Cadastros pendentes Gov.br
CREATE TABLE IF NOT EXISTS govbr_pending_signups (
    token_hash TEXT PRIMARY KEY,
    cpf_hash TEXT NOT NULL,
    cpf_masked TEXT NOT NULL,
    govbr_sub TEXT NOT NULL,
    govbr_level TEXT,
    display_name TEXT NOT NULL,
    email TEXT,
    email_hash TEXT,
    email_masked TEXT,
    email_verified INTEGER NOT NULL DEFAULT 0 CHECK (email_verified IN (0, 1)),
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_govbr_pending_expires
    ON govbr_pending_signups(expires_at, consumed_at);

CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    description TEXT NOT NULL,
    checksum_sha256 TEXT NOT NULL,
    applied_at TEXT NOT NULL
);
