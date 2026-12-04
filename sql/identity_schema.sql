-- Capiba: Schema Isolado de Identidade Cidadã (PII / LGPD)
-- Mantido em banco SQLite separado com permissão Unix 0o600, sem chaves estrangeiras
-- cross-DB para o banco cívico público (territories / public_facilities validados em Rust).

PRAGMA foreign_keys = ON;

-- 1. Contas Cidadãs (CPF único via Argon2id keyed com pepper + Vínculo Territorial / Moradia — LGPD)
CREATE TABLE IF NOT EXISTS citizen_accounts (
    id TEXT PRIMARY KEY,
    cpf_hash TEXT NOT NULL UNIQUE,
    cpf_masked TEXT NOT NULL,
    display_name TEXT NOT NULL,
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
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_citizen_accounts_home ON citizen_accounts(home_territory_id);
CREATE INDEX IF NOT EXISTS idx_citizen_accounts_rpa ON citizen_accounts(home_rpa_id);

-- 2. Sessões autenticadas (Bearer token armazenado apenas como SHA-256)
CREATE TABLE IF NOT EXISTS citizen_sessions (
    token_hash TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES citizen_accounts(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_citizen_sessions_account ON citizen_sessions(account_id);

-- 3. Estadias Temporárias / Viagens / Deslocamentos (direito de sinalização fora da região base)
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

-- 4. Histórico de Atualizações Cadastrais (controle de cota por janela configurável — zero PII)
CREATE TABLE IF NOT EXISTS citizen_profile_updates (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES citizen_accounts(id) ON DELETE CASCADE,
    changed_fields_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_profile_updates_account_created
    ON citizen_profile_updates(account_id, created_at DESC);

-- 5. Contador cego diário para passes efêmeros de elegibilidade territorial
-- (NUNCA armazena ephemeral_pubkey_hex nem territory_id junto a account_id)
CREATE TABLE IF NOT EXISTS territorial_pass_daily_counters (
    account_id TEXT NOT NULL REFERENCES citizen_accounts(id) ON DELETE CASCADE,
    epoch_day INTEGER NOT NULL,
    issued_count INTEGER NOT NULL DEFAULT 0 CHECK (issued_count >= 0),
    PRIMARY KEY (account_id, epoch_day)
);
