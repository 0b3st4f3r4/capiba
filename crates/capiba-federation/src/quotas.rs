//! Phase 2 (§8.2) geopolitical, interiorization, and diversity quotas for `FROST 12-of-20`
//! federation committees, anti-Sybil admission checks, intra-macroregion alternate substitution
//! without re-DKG, and combined checkpoint quorum verification.

use std::collections::{BTreeMap, BTreeSet};

use capiba_core::sha256::{Sha256, ct_eq, hex_encode};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use fips204::traits::SerDes;
use serde::{Deserialize, Serialize};

use crate::error::FederationError;
use crate::protocol::GuardianNodeInfo;

/// Required FROST committee size (`N = 20`) under §8.2 geopolitical quotas.
pub const FROST_QUOTA_COMMITTEE_SIZE: usize = 20;

/// Required FROST signing threshold (`t = 12`) under §8.2 (`SE + S = 8 < 12`).
pub const FROST_QUOTA_THRESHOLD: u16 = 12;

/// Total seats allocated to each Brazilian macroregion (`3 Primary + 1 Alternate`).
pub const SEATS_PER_MACROREGION: usize = 4;

/// Number of `Primary` seats per macroregion.
pub const PRIMARY_SEATS_PER_MACROREGION: usize = 3;

/// Number of `Alternate` seats per macroregion.
pub const ALTERNATE_SEATS_PER_MACROREGION: usize = 1;

/// Minimum interiorization quota (`>= 60%`, i.e., `>= 12/20` seats outside capitals/RMs).
pub const MIN_INTERIOR_SEATS: usize = 12;

/// Maximum seats permitted inside any single Metropolitan Region or state capital (`<= 1` per RM).
pub const MAX_SEATS_PER_METROPOLITAN_REGION: usize = 1;

/// Minimum seats reserved for traditional peoples (`Povos Tradicionais >= 4`).
pub const MIN_TRADITIONAL_PEOPLE_SEATS: usize = 4;

/// Minimum seats reserved for territorial social movements (`Movimentos Territoriais >= 4`).
pub const MIN_TERRITORIAL_MOVEMENT_SEATS: usize = 4;

/// Minimum seats reserved for interior universities/institutes (`Universidades do Interior >= 4`).
pub const MIN_INTERIOR_UNIVERSITY_SEATS: usize = 4;

/// Maximum seats allowed for oversight organs or unions (`Controle/Sindicatos <= 4`).
pub const MAX_OVERSIGHT_OR_UNION_SEATS: usize = 4;

/// Minimum distinct macroregions required in a checkpoint signing quorum (`>= 4/5`).
pub const MIN_QUORUM_MACROREGIONS: usize = 4;

/// Minimum civil-society / interior signers required in a checkpoint signing quorum (`>= 7/12`).
pub const MIN_QUORUM_CIVIL_INTERIOR_SIGNERS: usize = 7;

/// Minimum minority classes required for routine checkpoints (`>= 2/3`).
pub const MIN_ROUTINE_MINORITY_CLASSES: usize = 2;

/// Exact minority classes required for `policy_param_epoch` revisions (`3/3`).
pub const REQUIRED_POLICY_EPOCH_MINORITY_CLASSES: usize = 3;

/// Minimum public notice/consultation window in days for `policy_param_epoch` revisions (`7..=14`).
pub const POLICY_PARAM_PUBLIC_WINDOW_MIN_DAYS: u16 = 7;

/// Maximum public notice/consultation window in days for `policy_param_epoch` revisions (`7..=14`).
pub const POLICY_PARAM_PUBLIC_WINDOW_MAX_DAYS: u16 = 14;

/// Minimum proven continuous activity in months for anti-Sybil admission (`>= 24` months).
pub const MIN_CONTINUOUS_ACTIVITY_MONTHS: u16 = 24;

/// Lookback window in months for cross-seat Sybil conflict detection (`36` months).
pub const SYBIL_CROSS_CHECK_WINDOW_MONTHS: u16 = 36;

/// Minimum distinct regional attestations required per guardian seat during DKG admission.
pub const MIN_REGIONAL_ATTESTATIONS: usize = 2;

/// Minimum public challenge window duration in days prior to DKG committee activation (`15` days).
pub const PUBLIC_CHALLENGE_WINDOW_DAYS: u16 = 15;

/// Minimum public challenge window duration in seconds (`15 * 86_400`).
pub const PUBLIC_CHALLENGE_WINDOW_SECS: u64 = 15 * 86_400;

const DOMAIN_REGIONAL_ATTESTATION: &[u8] = b"capiba:dkg-regional-attestation:v1";
const DOMAIN_REGIONAL_ATTESTATION_WINDOWED: &[u8] = b"capiba:dkg-regional-attestation:v2";
const DOMAIN_DKG_COMMITTEE_ROOT: &[u8] = b"capiba:dkg-committee-root:v1";
const DOMAIN_COMMITTEE_QUOTA_HASH: &[u8] = b"capiba:committee-quota:v1";
/// RNP (Rede Nacional de Ensino e Pesquisa) shared academic ASN permitted across distinct `(asn, rnp_pop_id)` + `cnpj_root_8`.
pub const RNP_ASN: &str = "as1916";

/// The five Brazilian geopolitical macroregions (`4` seats each in the `N = 20` FROST committee).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum MacroRegion {
    /// Região Norte (`N`).
    N,
    /// Região Nordeste (`NE`).
    NE,
    /// Região Centro-Oeste (`CO`).
    CO,
    /// Região Sudeste (`SE`).
    SE,
    /// Região Sul (`S`).
    S,
}

impl MacroRegion {
    /// Canonical list of all 5 Brazilian macroregions.
    pub const ALL: [Self; 5] = [Self::N, Self::NE, Self::CO, Self::SE, Self::S];

    /// Canonical short code (`"N"`, `"NE"`, `"CO"`, `"SE"`, `"S"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::N => "N",
            Self::NE => "NE",
            Self::CO => "CO",
            Self::SE => "SE",
            Self::S => "S",
        }
    }

    /// Maps a 2-letter Brazilian UF code (case-insensitive) to its [`MacroRegion`].
    #[must_use]
    pub fn from_uf(uf: &str) -> Option<Self> {
        match uf.trim().to_ascii_uppercase().as_str() {
            "AC" | "AM" | "AP" | "PA" | "RO" | "RR" | "TO" => Some(Self::N),
            "AL" | "BA" | "CE" | "MA" | "PB" | "PE" | "PI" | "RN" | "SE" => Some(Self::NE),
            "DF" | "GO" | "MS" | "MT" => Some(Self::CO),
            "ES" | "MG" | "RJ" | "SP" => Some(Self::SE),
            "PR" | "RS" | "SC" => Some(Self::S),
            _ => None,
        }
    }
}

/// Guardian seat role within a macroregion (`3 Primary + 1 Alternate` per macroregion).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SeatRole {
    /// Primary rotating guardian seat (`3` per macroregion).
    Primary,
    /// Intra-macroregion alternate seat (`1` per macroregion), substituting without re-DKG.
    Alternate,
}

impl SeatRole {
    /// Canonical string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "Primary",
            Self::Alternate => "Alternate",
        }
    }
}

/// Institutional diversity class of a FROST guardian seat under §8.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum GuardianClass {
    /// Povos e Comunidades Tradicionais (`>= 4` seats; minority class 1/3).
    TraditionalPeople,
    /// Movimentos Territoriais / Sociedade Civil Territorial (`>= 4` seats; minority class 2/3).
    TerritorialMovement,
    /// Universidades e Institutos do Interior (`>= 4` seats; minority class 3/3).
    InteriorUniversity,
    /// Órgãos de Controle, Controle Social ou Sindicatos (`<= 4` seats).
    OversightOrUnion,
}

impl GuardianClass {
    /// Returns `true` for the three minority civil/academic classes (`TraditionalPeople`,
    /// `TerritorialMovement`, `InteriorUniversity`).
    #[must_use]
    pub const fn is_minority_class(self) -> bool {
        matches!(
            self,
            Self::TraditionalPeople | Self::TerritorialMovement | Self::InteriorUniversity
        )
    }

    /// Returns `true` when the seat is outside state oversight/union institutions.
    #[must_use]
    pub const fn is_non_oversight(self) -> bool {
        !matches!(self, Self::OversightOrUnion)
    }

    /// Canonical string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TraditionalPeople => "TraditionalPeople",
            Self::TerritorialMovement => "TerritorialMovement",
            Self::InteriorUniversity => "InteriorUniversity",
            Self::OversightOrUnion => "OversightOrUnion",
        }
    }
}

/// Geographic classification of a guardian seat enforcing `>= 60%` interiorization and `<= 1` per RM.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SeatGeography {
    /// Seat located strictly outside state capitals and Metropolitan Regions (`interior`).
    Interior {
        /// IBGE-7 municipality code or canonical interior locality slug.
        municipality_code: String,
    },
    /// Seat located in a state capital or Metropolitan Region / RIDE (max `1` seat per RM).
    CapitalOrMetro {
        /// Normalized Metropolitan Region / RIDE / Capital identifier (e.g., `"RM-RECIFE"`).
        metropolitan_region_id: String,
    },
}

impl SeatGeography {
    /// Returns `true` if this seat counts toward the `>= 60%` (`>= 12/20`) interiorization quota.
    #[must_use]
    pub const fn is_interior(&self) -> bool {
        matches!(self, Self::Interior { .. })
    }

    /// Validates that geographic identifiers are non-empty and returns the normalized RM key if metro.
    pub fn validate(&self) -> Result<Option<String>, FederationError> {
        match self {
            Self::Interior { municipality_code } => {
                if municipality_code.trim().is_empty() {
                    return Err(FederationError::InvalidConfiguration(
                        "interior seat municipality_code cannot be empty",
                    ));
                }
                Ok(None)
            }
            Self::CapitalOrMetro {
                metropolitan_region_id,
            } => {
                let norm = metropolitan_region_id.trim().to_ascii_uppercase();
                if norm.is_empty() {
                    return Err(FederationError::InvalidConfiguration(
                        "capital/RM seat metropolitan_region_id cannot be empty",
                    ));
                }
                Ok(Some(norm))
            }
        }
    }
}

/// Time-windowed affiliation attribute used in the `36`-month anti-Sybil cross-check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SybilAffiliationRecord {
    /// Normalized identifier (e.g., officer hash, accountant ID, physical address hash, or ASN).
    pub identifier: String,
    /// Months elapsed since this affiliation was last active (`0` = currently active).
    /// Values `<= 36` participate in cross-seat conflict detection.
    pub months_since_active: u16,
    /// Optional RNP PoP identifier (`(asn, rnp_pop_id)`) permitted exclusively for RNP (`AS1916`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rnp_pop_id: Option<String>,
}

impl SybilAffiliationRecord {
    /// Creates a currently active affiliation (`months_since_active = 0`).
    #[must_use]
    pub fn current(identifier: impl Into<String>) -> Self {
        Self {
            identifier: identifier.into(),
            months_since_active: 0,
            rnp_pop_id: None,
        }
    }

    /// Creates a historical affiliation last active `months_since_active` months ago.
    #[must_use]
    pub fn historical(identifier: impl Into<String>, months_since_active: u16) -> Self {
        Self {
            identifier: identifier.into(),
            months_since_active,
            rnp_pop_id: None,
        }
    }

    /// Creates a currently active RNP (`AS1916`) affiliation bound to a specific `rnp_pop_id`.
    #[must_use]
    pub fn current_rnp_pop(asn: impl Into<String>, rnp_pop_id: impl Into<String>) -> Self {
        Self {
            identifier: asn.into(),
            months_since_active: 0,
            rnp_pop_id: Some(rnp_pop_id.into()),
        }
    }

    /// Creates a historical RNP (`AS1916`) affiliation bound to a specific `rnp_pop_id`.
    #[must_use]
    pub fn historical_rnp_pop(
        asn: impl Into<String>,
        months_since_active: u16,
        rnp_pop_id: impl Into<String>,
    ) -> Self {
        Self {
            identifier: asn.into(),
            months_since_active,
            rnp_pop_id: Some(rnp_pop_id.into()),
        }
    }

    fn normalized_in_window(&self) -> Result<Option<String>, FederationError> {
        let norm = self.identifier.trim().to_ascii_lowercase();
        if norm.is_empty() {
            return Err(FederationError::InvalidConfiguration(
                "anti-Sybil affiliation identifier cannot be empty",
            ));
        }
        if self.months_since_active <= SYBIL_CROSS_CHECK_WINDOW_MONTHS {
            Ok(Some(norm))
        } else {
            Ok(None)
        }
    }

    fn normalized_asn_in_window(
        &self,
    ) -> Result<Option<(String, Option<String>)>, FederationError> {
        let norm = self.identifier.trim().to_ascii_lowercase();
        if norm.is_empty() {
            return Err(FederationError::InvalidConfiguration(
                "anti-Sybil ASN identifier cannot be empty",
            ));
        }
        if self.months_since_active > SYBIL_CROSS_CHECK_WINDOW_MONTHS {
            return Ok(None);
        }

        let explicit_pop = self
            .rnp_pop_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);

        let (raw_asn, inline_pop) =
            if let Some((a, p)) = norm.split_once(':').or_else(|| norm.split_once('/')).or_else(|| norm.split_once('@')) {
                let pop = p.trim();
                let pop_opt = (!pop.is_empty()).then(|| pop.to_owned());
                (a.trim(), pop_opt)
            } else {
                (norm.as_str(), None)
            };

        let digits = raw_asn.strip_prefix("as").unwrap_or(raw_asn).trim();
        let is_rnp = digits == "1916";
        if is_rnp {
            let pop_id = match (explicit_pop, inline_pop) {
                (Some(e), Some(i)) if e != i => {
                    return Err(FederationError::ProtocolInvariant(
                        "conflicting rnp_pop_id between field and ASN string",
                    ));
                }
                (Some(e), _) => e,
                (None, Some(i)) => i,
                (None, None) => {
                    return Err(FederationError::ProtocolInvariant(
                        "RNP ASN 1916 requires explicit rnp_pop_id to isolate distinct PoPs",
                    ));
                }
            };
            Ok(Some((String::from(RNP_ASN), Some(pop_id))))
        } else {
            if explicit_pop.is_some() || inline_pop.is_some() {
                return Err(FederationError::ProtocolInvariant(
                    "rnp_pop_id sharding is permitted only for RNP ASN 1916",
                ));
            }
            let canonical_asn = if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                format!("as{digits}")
            } else {
                norm
            };
            Ok(Some((canonical_asn, None)))
        }
    }
}

/// Signed regional peer/institutional attestation required twice per seat for DKG admission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegionalAttestation {
    /// Unique identifier of the regional attester.
    pub attester_id: String,
    /// Macroregion of the attester (must match the candidate seat's macroregion).
    pub attester_macro_region: MacroRegion,
    /// Hex-encoded 32-byte Ed25519 verifying key of the regional attester.
    pub attester_ed25519_public_key_hex: String,
    /// Hex-encoded 64-byte strict Ed25519 signature over [`Self::signing_payload`].
    pub signature_hex: String,
    /// Optional UNIX timestamp when this regional attestation was issued.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_ts: Option<u64>,
    /// Optional UNIX timestamp when this regional attestation expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_ts: Option<u64>,
}

impl RegionalAttestation {
    /// Domain-separated canonical payload bound to `(epoch, frost_id, node_id, macro_region, cnpj, attester_id)`.
    #[must_use]
    pub fn signing_payload(
        dkg_epoch: u64,
        frost_identifier: u16,
        node_id: &str,
        macro_region: MacroRegion,
        entity_cnpj: &str,
        attester_id: &str,
    ) -> Vec<u8> {
        let mut msg = Vec::with_capacity(DOMAIN_REGIONAL_ATTESTATION.len() + 128);
        msg.extend_from_slice(DOMAIN_REGIONAL_ATTESTATION);
        msg.push(b'|');
        msg.extend_from_slice(&dkg_epoch.to_le_bytes());
        msg.push(b'|');
        msg.extend_from_slice(&frost_identifier.to_le_bytes());
        msg.push(b'|');
        msg.extend_from_slice(node_id.trim().as_bytes());
        msg.push(b'|');
        msg.extend_from_slice(macro_region.as_str().as_bytes());
        msg.push(b'|');
        msg.extend_from_slice(entity_cnpj.trim().as_bytes());
        msg.push(b'|');
        msg.extend_from_slice(attester_id.trim().as_bytes());
        msg
    }

    /// Domain-separated canonical payload binding explicit validity timestamps `(issued_ts, expires_ts)`.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn signing_payload_with_window(
        dkg_epoch: u64,
        frost_identifier: u16,
        node_id: &str,
        macro_region: MacroRegion,
        entity_cnpj: &str,
        attester_id: &str,
        issued_ts: u64,
        expires_ts: u64,
    ) -> Vec<u8> {
        let mut msg = Vec::with_capacity(DOMAIN_REGIONAL_ATTESTATION_WINDOWED.len() + 160);
        msg.extend_from_slice(DOMAIN_REGIONAL_ATTESTATION_WINDOWED);
        msg.push(b'|');
        msg.extend_from_slice(&dkg_epoch.to_le_bytes());
        msg.push(b'|');
        msg.extend_from_slice(&frost_identifier.to_le_bytes());
        msg.push(b'|');
        msg.extend_from_slice(node_id.trim().as_bytes());
        msg.push(b'|');
        msg.extend_from_slice(macro_region.as_str().as_bytes());
        msg.push(b'|');
        msg.extend_from_slice(entity_cnpj.trim().as_bytes());
        msg.push(b'|');
        msg.extend_from_slice(attester_id.trim().as_bytes());
        msg.push(b'|');
        msg.extend_from_slice(&issued_ts.to_le_bytes());
        msg.push(b'|');
        msg.extend_from_slice(&expires_ts.to_le_bytes());
        msg
    }

    /// Creates and strictly signs a [`RegionalAttestation`] with `attester_signing_key`.
    #[must_use]
    pub fn sign(
        dkg_epoch: u64,
        frost_identifier: u16,
        node_id: &str,
        macro_region: MacroRegion,
        entity_cnpj: &str,
        attester_id: impl Into<String>,
        attester_signing_key: &SigningKey,
    ) -> Self {
        let attester_id = attester_id.into();
        let payload = Self::signing_payload(
            dkg_epoch,
            frost_identifier,
            node_id,
            macro_region,
            entity_cnpj,
            &attester_id,
        );
        let sig = attester_signing_key.sign(&payload);
        Self {
            attester_id,
            attester_macro_region: macro_region,
            attester_ed25519_public_key_hex: hex::encode(
                attester_signing_key.verifying_key().to_bytes(),
            ),
            signature_hex: hex::encode(sig.to_bytes()),
            issued_ts: None,
            expires_ts: None,
        }
    }

    /// Creates and strictly signs a time-bounded [`RegionalAttestation`] bound to `(issued_ts, expires_ts)`.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_with_window(
        dkg_epoch: u64,
        frost_identifier: u16,
        node_id: &str,
        macro_region: MacroRegion,
        entity_cnpj: &str,
        attester_id: impl Into<String>,
        issued_ts: u64,
        expires_ts: u64,
        attester_signing_key: &SigningKey,
    ) -> Result<Self, FederationError> {
        if issued_ts == 0 || expires_ts < issued_ts {
            return Err(FederationError::ProtocolInvariant(
                "regional attestation requires issued_ts > 0 and expires_ts >= issued_ts",
            ));
        }
        let attester_id = attester_id.into();
        let payload = Self::signing_payload_with_window(
            dkg_epoch,
            frost_identifier,
            node_id,
            macro_region,
            entity_cnpj,
            &attester_id,
            issued_ts,
            expires_ts,
        );
        let sig = attester_signing_key.sign(&payload);
        Ok(Self {
            attester_id,
            attester_macro_region: macro_region,
            attester_ed25519_public_key_hex: hex::encode(
                attester_signing_key.verifying_key().to_bytes(),
            ),
            signature_hex: hex::encode(sig.to_bytes()),
            issued_ts: Some(issued_ts),
            expires_ts: Some(expires_ts),
        })
    }

    /// Strictly verifies macroregion match, non-empty metadata, explicit `now_ts` window (when present),
    /// and Ed25519 signature (`verify_strict`).
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        &self,
        dkg_epoch: u64,
        seat_frost_id: u16,
        seat_node_id: &str,
        seat_macro_region: MacroRegion,
        seat_entity_cnpj: &str,
        seat_ed25519_pk_hex: &str,
        now_ts: u64,
    ) -> Result<([u8; 32], String), FederationError> {
        self.verify_internal(
            dkg_epoch,
            seat_frost_id,
            seat_node_id,
            seat_macro_region,
            seat_entity_cnpj,
            seat_ed25519_pk_hex,
            now_ts,
            false,
        )
    }

    /// Strictly verifies this attestation offline against explicit `now_ts`, requiring a signed
    /// `(issued_ts, expires_ts)` validity window (`issued_ts <= now_ts <= expires_ts`).
    #[allow(clippy::too_many_arguments)]
    pub fn verify_offline(
        &self,
        dkg_epoch: u64,
        seat_frost_id: u16,
        seat_node_id: &str,
        seat_macro_region: MacroRegion,
        seat_entity_cnpj: &str,
        seat_ed25519_pk_hex: &str,
        now_ts: u64,
    ) -> Result<([u8; 32], String), FederationError> {
        self.verify_internal(
            dkg_epoch,
            seat_frost_id,
            seat_node_id,
            seat_macro_region,
            seat_entity_cnpj,
            seat_ed25519_pk_hex,
            now_ts,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_internal(
        &self,
        dkg_epoch: u64,
        seat_frost_id: u16,
        seat_node_id: &str,
        seat_macro_region: MacroRegion,
        seat_entity_cnpj: &str,
        seat_ed25519_pk_hex: &str,
        now_ts: u64,
        require_window: bool,
    ) -> Result<([u8; 32], String), FederationError> {
        if now_ts == 0 {
            return Err(FederationError::ProtocolInvariant(
                "explicit non-zero now_ts required for RegionalAttestation verification",
            ));
        }
        let attester_id_norm = self.attester_id.trim().to_ascii_lowercase();
        if attester_id_norm.is_empty() {
            return Err(FederationError::ProtocolInvariant(
                "regional attestation attester_id cannot be empty",
            ));
        }
        if self.attester_macro_region != seat_macro_region {
            return Err(FederationError::ProtocolInvariant(
                "regional attestation macroregion must match candidate seat macroregion",
            ));
        }
        let attester_pk = decode_hex_32_local(
            &self.attester_ed25519_public_key_hex,
            "attester_ed25519_public_key_hex",
        )?;
        let seat_pk = decode_hex_32_local(seat_ed25519_pk_hex, "ed25519_public_key_hex")?;
        if attester_pk == seat_pk {
            return Err(FederationError::ProtocolInvariant(
                "guardian cannot self-attest for DKG admission",
            ));
        }
        let sig_arr = decode_hex_64_local(&self.signature_hex, "attestation.signature_hex")?;
        let vk = VerifyingKey::from_bytes(&attester_pk)
            .map_err(|_| FederationError::MalformedSignature)?;

        let payload = match (self.issued_ts, self.expires_ts) {
            (Some(issued_ts), Some(expires_ts)) => {
                if issued_ts == 0 || expires_ts < issued_ts {
                    return Err(FederationError::ProtocolInvariant(
                        "regional attestation has invalid (issued_ts, expires_ts) window",
                    ));
                }
                if now_ts < issued_ts || now_ts > expires_ts {
                    return Err(FederationError::ProtocolInvariant(
                        "regional attestation outside validity window at now_ts",
                    ));
                }
                Self::signing_payload_with_window(
                    dkg_epoch,
                    seat_frost_id,
                    seat_node_id,
                    seat_macro_region,
                    seat_entity_cnpj,
                    &self.attester_id,
                    issued_ts,
                    expires_ts,
                )
            }
            (None, None) => {
                if require_window {
                    return Err(FederationError::ProtocolInvariant(
                        "offline RegionalAttestation validation requires explicit (issued_ts, expires_ts) window",
                    ));
                }
                Self::signing_payload(
                    dkg_epoch,
                    seat_frost_id,
                    seat_node_id,
                    seat_macro_region,
                    seat_entity_cnpj,
                    &self.attester_id,
                )
            }
            _ => {
                return Err(FederationError::ProtocolInvariant(
                    "partial (issued_ts, expires_ts) window on RegionalAttestation",
                ));
            }
        };
        vk.verify_strict(&payload, &Signature::from_bytes(&sig_arr))
            .map_err(|_| FederationError::MalformedSignature)?;
        Ok((attester_pk, attester_id_norm))
    }
}

/// Anti-Sybil qualification dossier attached to every guardian seat in a §8.2 committee.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AntiSybilDossier {
    /// Entity registration identifier / CNPJ (14 digits or canonical registration string).
    pub entity_cnpj: String,
    /// Proven months of continuous active operation (`>= 24` required).
    pub continuous_activity_months: u16,
    /// Flag rejecting dormant, suspended, or inactive CNPJs (`false` required).
    pub dormant_cnpj: bool,
    /// Board officers / directors (`dirigentes`) checked over a `36`-month window.
    pub officers: Vec<SybilAffiliationRecord>,
    /// Accountants (`contadores`) checked over a `36`-month window.
    pub accountants: Vec<SybilAffiliationRecord>,
    /// Physical street/headquarters addresses checked over a `36`-month window.
    pub addresses: Vec<SybilAffiliationRecord>,
    /// Autonomous System Numbers (`ASNs`) checked over a `36`-month window.
    pub asns: Vec<SybilAffiliationRecord>,
    /// Dual regional attestations (`>= 2` from the candidate's macroregion).
    pub regional_attestations: Vec<RegionalAttestation>,
}

impl AntiSybilDossier {
    /// Extracts normalized `(exact_cnpj, optional_cnpj_root_8)` for Sybil collision checks.
    fn normalized_cnpj_keys(&self) -> Result<(String, Option<String>), FederationError> {
        let trimmed = self.entity_cnpj.trim();
        if trimmed.is_empty() {
            return Err(FederationError::InvalidConfiguration(
                "anti-Sybil entity_cnpj cannot be empty",
            ));
        }
        let digits: String = trimmed.chars().filter(char::is_ascii_digit).collect();
        if digits.len() == 14 {
            let root8 = digits[..8].to_string();
            Ok((digits, Some(root8)))
        } else {
            Ok((trimmed.to_ascii_lowercase(), None))
        }
    }

    fn validate_seat_self(&self) -> Result<(), FederationError> {
        if self.dormant_cnpj {
            return Err(FederationError::ProtocolInvariant(
                "dormant CNPJ rejected by anti-Sybil admission rule",
            ));
        }
        if self.continuous_activity_months < MIN_CONTINUOUS_ACTIVITY_MONTHS {
            return Err(FederationError::ProtocolInvariant(
                "guardian requires >= 24 months of continuous proven activity",
            ));
        }
        let _ = self.normalized_cnpj_keys()?;
        ensure_active_window_entries(&self.officers, "officers")?;
        ensure_active_window_entries(&self.accountants, "accountants")?;
        ensure_active_window_entries(&self.addresses, "addresses")?;
        ensure_active_asn_entries(&self.asns)?;
        if self.regional_attestations.len() < MIN_REGIONAL_ATTESTATIONS {
            return Err(FederationError::ProtocolInvariant(
                "guardian requires dual regional attestation (>= 2) for DKG",
            ));
        }
        Ok(())
    }

    /// Validates this seat dossier strictly offline at an explicit UNIX timestamp `now_ts`,
    /// requiring time-bounded [`RegionalAttestation`]s (`issued_ts <= now_ts <= expires_ts`).
    pub fn validate_seat_offline(
        &self,
        dkg_epoch: u64,
        seat_frost_id: u16,
        seat_node_id: &str,
        seat_macro_region: MacroRegion,
        seat_ed25519_pk_hex: &str,
        now_ts: u64,
    ) -> Result<(), FederationError> {
        self.validate_seat_self()?;
        verify_dual_regional_attestations_raw(
            dkg_epoch,
            seat_frost_id,
            seat_node_id,
            seat_macro_region,
            &self.entity_cnpj,
            seat_ed25519_pk_hex,
            &self.regional_attestations,
            now_ts,
            true,
        )
    }
}

fn ensure_active_window_entries(
    records: &[SybilAffiliationRecord],
    field: &'static str,
) -> Result<(), FederationError> {
    let mut active_count = 0_usize;
    for rec in records {
        if rec.normalized_in_window()?.is_some() {
            active_count += 1;
        }
    }
    if active_count == 0 {
        return Err(FederationError::InvalidConfiguration(match field {
            "officers" => "anti-Sybil dossier requires >= 1 officer within 36-month window",
            "accountants" => "anti-Sybil dossier requires >= 1 accountant within 36-month window",
            "addresses" => "anti-Sybil dossier requires >= 1 address within 36-month window",
            _ => "anti-Sybil dossier requires >= 1 ASN within 36-month window",
        }));
    }
    Ok(())
}

fn ensure_active_asn_entries(records: &[SybilAffiliationRecord]) -> Result<(), FederationError> {
    let mut active_count = 0_usize;
    for rec in records {
        if rec.normalized_asn_in_window()?.is_some() {
            active_count += 1;
        }
    }
    if active_count == 0 {
        return Err(FederationError::InvalidConfiguration(
            "anti-Sybil dossier requires >= 1 ASN within 36-month window",
        ));
    }
    Ok(())
}

/// Resolution status of a public challenge filed during the `15`-day DKG admission window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PublicChallengeStatus {
    /// Challenge is unresolved and blocks committee activation.
    Open,
    /// Challenge was upheld (e.g., Sybil or quota defect) and blocks committee activation.
    Upheld,
    /// Challenge was formally dismissed after review.
    Dismissed,
}

/// Public objection filed against a proposed DKG committee candidate during the `15`-day window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitteeChallengeRecord {
    /// Unique public challenge identifier.
    pub challenge_id: String,
    /// Target candidate's 1-based FROST identifier.
    pub target_frost_identifier: u16,
    /// UNIX timestamp when the challenge was filed.
    pub filed_ts: u64,
    /// Technical or constitutional grounds of the challenge.
    pub reason: String,
    /// Current challenge resolution status.
    pub status: PublicChallengeStatus,
}

/// Full §8.2 seat descriptor combining [`GuardianNodeInfo`] with geopolitical, class, and anti-Sybil data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaGuardianSeat {
    /// Underlying guardian node identity and cryptographic keys.
    pub guardian: GuardianNodeInfo,
    /// Assigned Brazilian macroregion (`N, NE, CO, SE, S`).
    pub macro_region: MacroRegion,
    /// Seat role (`Primary` or `Alternate`).
    pub seat_role: SeatRole,
    /// Geographic classification (`Interior` vs `CapitalOrMetro`).
    pub geography: SeatGeography,
    /// Institutional diversity class.
    pub guardian_class: GuardianClass,
    /// Anti-Sybil qualification dossier and dual regional attestations.
    pub anti_sybil: AntiSybilDossier,
}

/// Complete `N = 20, t = 12` FROST DKG committee slate with `15`-day public challenge window metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaCommitteeRoster {
    /// DKG epoch number.
    pub epoch: u64,
    /// FROST threshold (`12`).
    pub threshold: u16,
    /// FROST committee size (`20`).
    pub total_signers: u16,
    /// UNIX timestamp when the proposed 20-seat slate was publicly published.
    pub published_ts: u64,
    /// UNIX timestamp when the committee takes effect (`>= published_ts + 15 * 86_400`).
    pub activation_ts: u64,
    /// Public challenges recorded during the `15`-day challenge window.
    #[serde(default)]
    pub challenges: Vec<CommitteeChallengeRecord>,
    /// The `20` committee guardian seats (`5` macroregions x `(3 Primary + 1 Alternate)`).
    pub seats: Vec<QuotaGuardianSeat>,
}

/// Governance classification of a federated checkpoint for combined quorum checking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CheckpointGovernanceKind {
    /// Routine checkpoint: `>= 4/5` macroregions AND `>= 7/12` civil/interior AND `>= 2/3` minority classes.
    Routine,
    /// Policy parameter epoch revision: `3/3` minority classes AND `7..=14` day public window.
    PolicyParamEpoch {
        /// Policy parameter epoch counter (`>= 1`).
        policy_param_epoch: u64,
        /// Public review window duration in days (`7..=14`).
        public_window_days: u16,
    },
}

/// Self-verifying committee and quorum attestation anchored inside [`crate::protocol::FederatedCheckpointEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointQuotaAttestation {
    /// Validated `20`-seat committee roster anchored by `dkg_committee_root_sha256` & `committee_quota_sha256`.
    pub committee: QuotaCommitteeRoster,
    /// Distinct 1-based FROST signer identifiers participating in this ceremony (`len >= 12`).
    pub participating_signers: Vec<u16>,
    /// Explicit intra-macroregion substitutions `(absent_primary_frost_id, alternate_frost_id)`.
    #[serde(default)]
    pub intra_macroregion_substitutions: Vec<(u16, u16)>,
    /// Governance checkpoint kind (`Routine` vs `PolicyParamEpoch`).
    pub checkpoint_kind: CheckpointGovernanceKind,
}

/// Diagnostic summary of a validated combined quorum evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuorumEvaluationSummary {
    /// Number of distinct participating signers (`>= 12`).
    pub signer_count: usize,
    /// Number of distinct macroregions represented (`>= 4`).
    pub macroregion_count: usize,
    /// Number of interior signers (`>= 7`).
    pub interior_signer_count: usize,
    /// Number of non-oversight signers (`>= 7`).
    pub non_oversight_signer_count: usize,
    /// Number of distinct minority classes represented (`>= 2` routine, `3` for policy epoch).
    pub minority_class_count: usize,
}

impl QuotaCommitteeRoster {
    /// Validates every §8.2 invariant on this `12-of-20` committee:
    /// - `N = 20`, `t = 12`
    /// - `4` seats per macroregion (`N, NE, CO, SE, S`) with `3 Primary + 1 Alternate`
    /// - `>= 12/20` (`>= 60%`) interior seats outside capitals/RMs and `<= 1` seat per RM
    /// - Class quotas: `TraditionalPeople >= 4`, `TerritorialMovement >= 4`, `InteriorUniversity >= 4`, `OversightOrUnion <= 4`
    /// - Anti-Sybil: `>= 24` months continuous activity, non-dormant CNPJ, unique CNPJ/root-8,
    ///   zero shared conflicts across `36`-month window (`officers`, `accountants`, `addresses`, `asns`),
    ///   dual regional Ed25519 attestations (`>= 2`) per seat, and `>= 15`-day public challenge window
    ///   with zero `Open` or `Upheld` challenges.
    pub fn validate(&self) -> Result<(), FederationError> {
        let now_ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.validate_internal(now_ts, false)
    }

    /// Deterministically validates every §8.2 invariant offline at an explicit UNIX timestamp `now_ts`:
    /// enforces `now_ts >= activation_ts >= published_ts + 15d`, `ch.filed_ts <= now_ts`,
    /// `(asn, rnp_pop_id)` RNP AS1916 isolation, and attestation windows when present.
    pub fn validate_at(&self, now_ts: u64) -> Result<(), FederationError> {
        self.validate_internal(now_ts, false)
    }

    /// Strictly validates every §8.2 invariant offline at `now_ts`, additionally requiring every
    /// [`RegionalAttestation`] to carry a signed `(issued_ts, expires_ts)` window covering `now_ts`.
    pub fn validate_offline_at(&self, now_ts: u64) -> Result<(), FederationError> {
        self.validate_internal(now_ts, true)
    }

    fn validate_internal(
        &self,
        now_ts: u64,
        require_attestation_window: bool,
    ) -> Result<(), FederationError> {
        if now_ts == 0 {
            return Err(FederationError::ProtocolInvariant(
                "explicit non-zero now_ts required for QuotaCommitteeRoster validation",
            ));
        }
        if self.threshold != FROST_QUOTA_THRESHOLD
            || usize::from(self.total_signers) != FROST_QUOTA_COMMITTEE_SIZE
            || self.seats.len() != FROST_QUOTA_COMMITTEE_SIZE
        {
            return Err(FederationError::InvalidConfiguration(
                "FROST quota committee requires exactly threshold=12 and total_signers=20",
            ));
        }

        self.validate_public_challenge_window_at(now_ts)?;

        let mut seen_frost_ids = BTreeSet::new();
        let mut seen_node_ids = BTreeSet::new();
        let mut seen_ed_keys = BTreeSet::new();
        let mut seen_cnpjs = BTreeSet::new();
        let mut seen_cnpj_roots = BTreeSet::new();
        let mut seen_rms = BTreeSet::new();

        let mut macro_primary_counts: BTreeMap<MacroRegion, usize> = BTreeMap::new();
        let mut macro_alternate_counts: BTreeMap<MacroRegion, usize> = BTreeMap::new();
        let mut class_counts: BTreeMap<GuardianClass, usize> = BTreeMap::new();
        let mut interior_count = 0_usize;

        // Cross-seat 36-month Sybil conflict maps: normalized identifier -> owning frost_identifier.
        let mut officer_owners: BTreeMap<String, u16> = BTreeMap::new();
        let mut accountant_owners: BTreeMap<String, u16> = BTreeMap::new();
        let mut address_owners: BTreeMap<String, u16> = BTreeMap::new();
        let mut asn_owners: BTreeMap<(String, Option<String>), (u16, Option<String>)> =
            BTreeMap::new();

        for seat in &self.seats {
            validate_guardian_keys_and_uf(seat)?;

            if !seen_frost_ids.insert(seat.guardian.frost_identifier) {
                return Err(FederationError::InvalidConfiguration(
                    "duplicate frost_identifier in 20-seat quota committee",
                ));
            }
            let node_norm = seat.guardian.node_id.trim().to_ascii_lowercase();
            if node_norm.is_empty() || !seen_node_ids.insert(node_norm) {
                return Err(FederationError::InvalidConfiguration(
                    "empty or duplicate node_id in 20-seat quota committee",
                ));
            }
            let ed_pk = decode_hex_32_local(
                &seat.guardian.ed25519_public_key_hex,
                "ed25519_public_key_hex",
            )?;
            if !seen_ed_keys.insert(ed_pk) {
                return Err(FederationError::InvalidConfiguration(
                    "duplicate ed25519_public_key_hex in 20-seat quota committee",
                ));
            }

            match seat.seat_role {
                SeatRole::Primary => {
                    *macro_primary_counts.entry(seat.macro_region).or_insert(0) += 1;
                }
                SeatRole::Alternate => {
                    *macro_alternate_counts.entry(seat.macro_region).or_insert(0) += 1;
                }
            }
            *class_counts.entry(seat.guardian_class).or_insert(0) += 1;

            if let Some(rm_id) = seat.geography.validate()? {
                if !seen_rms.insert(rm_id) {
                    return Err(FederationError::ProtocolInvariant(
                        "maximum 1 seat permitted per Metropolitan Region / capital",
                    ));
                }
            } else {
                interior_count += 1;
            }

            seat.anti_sybil.validate_seat_self()?;
            let (cnpj_exact, cnpj_root8) = seat.anti_sybil.normalized_cnpj_keys()?;
            if !seen_cnpjs.insert(cnpj_exact) {
                return Err(FederationError::ProtocolInvariant(
                    "duplicate entity_cnpj detected across committee seats",
                ));
            }
            if let Some(ref root8) = cnpj_root8
                && !seen_cnpj_roots.insert(root8.clone())
            {
                return Err(FederationError::ProtocolInvariant(
                    "shared cnpj_root_8 detected across committee seats (anti-Sybil)",
                ));
            }

            register_sybil_records(
                &seat.anti_sybil.officers,
                seat.guardian.frost_identifier,
                &mut officer_owners,
                "shared officer within 36-month anti-Sybil window",
            )?;
            register_sybil_records(
                &seat.anti_sybil.accountants,
                seat.guardian.frost_identifier,
                &mut accountant_owners,
                "shared accountant within 36-month anti-Sybil window",
            )?;
            register_sybil_records(
                &seat.anti_sybil.addresses,
                seat.guardian.frost_identifier,
                &mut address_owners,
                "shared address within 36-month anti-Sybil window",
            )?;
            register_asn_sybil_records(
                &seat.anti_sybil.asns,
                seat.guardian.frost_identifier,
                cnpj_root8.as_deref(),
                &mut asn_owners,
            )?;

            verify_seat_dual_regional_attestations(
                self.epoch,
                seat,
                now_ts,
                require_attestation_window,
            )?;
        }

        // Enforce 4 seats per macroregion: 3 Primary + 1 Alternate.
        for region in MacroRegion::ALL {
            let primaries = macro_primary_counts.get(&region).copied().unwrap_or(0);
            let alternates = macro_alternate_counts.get(&region).copied().unwrap_or(0);
            if primaries != PRIMARY_SEATS_PER_MACROREGION
                || alternates != ALTERNATE_SEATS_PER_MACROREGION
                || primaries + alternates != SEATS_PER_MACROREGION
            {
                return Err(FederationError::ProtocolInvariant(
                    "each macroregion (N, NE, CO, SE, S) requires exactly 3 Primary + 1 Alternate seats",
                ));
            }
        }

        // Enforce interiorization >= 60% (>= 12/20).
        if interior_count < MIN_INTERIOR_SEATS {
            return Err(FederationError::ProtocolInvariant(
                "committee interiorization must be >= 60% (>= 12/20 outside capitals/RMs)",
            ));
        }

        // Enforce institutional class quotas.
        let trad = class_counts
            .get(&GuardianClass::TraditionalPeople)
            .copied()
            .unwrap_or(0);
        let mov = class_counts
            .get(&GuardianClass::TerritorialMovement)
            .copied()
            .unwrap_or(0);
        let univ = class_counts
            .get(&GuardianClass::InteriorUniversity)
            .copied()
            .unwrap_or(0);
        let over = class_counts
            .get(&GuardianClass::OversightOrUnion)
            .copied()
            .unwrap_or(0);
        if trad < MIN_TRADITIONAL_PEOPLE_SEATS
            || mov < MIN_TERRITORIAL_MOVEMENT_SEATS
            || univ < MIN_INTERIOR_UNIVERSITY_SEATS
            || over > MAX_OVERSIGHT_OR_UNION_SEATS
        {
            return Err(FederationError::ProtocolInvariant(
                "committee violates institutional class quotas (Trad>=4, Mov>=4, Univ>=4, Oversight<=4)",
            ));
        }

        Ok(())
    }

    fn validate_public_challenge_window_at(&self, now_ts: u64) -> Result<(), FederationError> {
        let min_activation = self
            .published_ts
            .saturating_add(PUBLIC_CHALLENGE_WINDOW_SECS);
        if self.activation_ts < min_activation {
            return Err(FederationError::ProtocolInvariant(
                "DKG committee requires >= 15-day public challenge window before activation",
            ));
        }
        if now_ts < self.activation_ts {
            return Err(FederationError::ProtocolInvariant(
                "DKG committee activation_ts has not elapsed at now_ts",
            ));
        }
        for ch in &self.challenges {
            if ch.challenge_id.trim().is_empty() || ch.reason.trim().is_empty() {
                return Err(FederationError::ProtocolInvariant(
                    "committee challenge record requires non-empty challenge_id and reason",
                ));
            }
            if ch.filed_ts < self.published_ts || ch.filed_ts > self.activation_ts {
                return Err(FederationError::ProtocolInvariant(
                    "committee challenge filed_ts outside public challenge window",
                ));
            }
            if ch.filed_ts > now_ts {
                return Err(FederationError::ProtocolInvariant(
                    "committee challenge filed_ts cannot be in the future relative to now_ts",
                ));
            }
            match ch.status {
                PublicChallengeStatus::Open => {
                    return Err(FederationError::ProtocolInvariant(
                        "unresolved open challenge blocks DKG committee activation",
                    ));
                }
                PublicChallengeStatus::Upheld => {
                    return Err(FederationError::ProtocolInvariant(
                        "upheld public challenge blocks DKG committee activation",
                    ));
                }
                PublicChallengeStatus::Dismissed => {}
            }
        }
        Ok(())
    }

    /// Returns the seat descriptor for `frost_identifier`, if present.
    #[must_use]
    pub fn seat(&self, frost_identifier: u16) -> Option<&QuotaGuardianSeat> {
        self.seats
            .iter()
            .find(|s| s.guardian.frost_identifier == frost_identifier)
    }

    /// Extracts all 20 [`GuardianNodeInfo`] descriptors sorted by `frost_identifier`.
    #[must_use]
    pub fn guardian_nodes_sorted(&self) -> Vec<GuardianNodeInfo> {
        let mut nodes: Vec<GuardianNodeInfo> =
            self.seats.iter().map(|s| s.guardian.clone()).collect();
        nodes.sort_by_key(|g| g.frost_identifier);
        nodes
    }

    /// Validates that `alternate_frost_id` can freely substitute `primary_frost_id` within the
    /// same macroregion without triggering a re-DKG ceremony.
    pub fn validate_intra_macroregion_substitution(
        &self,
        primary_frost_id: u16,
        alternate_frost_id: u16,
    ) -> Result<MacroRegion, FederationError> {
        let primary = self.seat(primary_frost_id).ok_or(
            FederationError::ProtocolInvariant("absent primary guardian not in DKG committee"),
        )?;
        let alternate = self.seat(alternate_frost_id).ok_or(
            FederationError::ProtocolInvariant("alternate guardian not in DKG committee"),
        )?;
        if primary.seat_role != SeatRole::Primary {
            return Err(FederationError::ProtocolInvariant(
                "substituted seat must hold SeatRole::Primary",
            ));
        }
        if alternate.seat_role != SeatRole::Alternate {
            return Err(FederationError::ProtocolInvariant(
                "substituting seat must hold SeatRole::Alternate",
            ));
        }
        if !alternate.guardian.active {
            return Err(FederationError::ProtocolInvariant(
                "intra-macroregion alternate guardian must be active",
            ));
        }
        if primary.macro_region != alternate.macro_region {
            return Err(FederationError::ProtocolInvariant(
                "cross-macroregion alternate substitution prohibited; suplencia is strictly intra-macroregion",
            ));
        }
        Ok(primary.macro_region)
    }

    /// Resolves an effective signing set by applying intra-macroregion `Primary -> Alternate`
    /// substitutions without re-DKG, rejecting duplicate signers or cross-macroregion swaps.
    pub fn resolve_effective_signers(
        &self,
        base_signers: &[u16],
        substitutions: &[(u16, u16)],
    ) -> Result<Vec<u16>, FederationError> {
        let mut swap_map = BTreeMap::new();
        let mut used_alternates = BTreeSet::new();
        for &(primary_id, alternate_id) in substitutions {
            let _ = self.validate_intra_macroregion_substitution(primary_id, alternate_id)?;
            if swap_map.insert(primary_id, alternate_id).is_some() {
                return Err(FederationError::ProtocolInvariant(
                    "duplicate primary_id in intra-macroregion substitutions",
                ));
            }
            if !used_alternates.insert(alternate_id) {
                return Err(FederationError::ProtocolInvariant(
                    "duplicate alternate_id in intra-macroregion substitutions",
                ));
            }
        }

        let mut resolved = Vec::with_capacity(base_signers.len());
        let mut seen = BTreeSet::new();
        for &id in base_signers {
            let effective = swap_map.get(&id).copied().unwrap_or(id);
            let seat = self.seat(effective).ok_or(
                FederationError::ProtocolInvariant("effective signer not in DKG committee"),
            )?;
            if !seat.guardian.active {
                return Err(FederationError::ProtocolInvariant(
                    "effective signer guardian is inactive",
                ));
            }
            if !seen.insert(effective) {
                return Err(FederationError::ProtocolInvariant(
                    "duplicate effective signer after intra-macroregion substitution",
                ));
            }
            resolved.push(effective);
        }
        Ok(resolved)
    }

    /// Computes the canonical `dkg_committee_root_sha256` binding the 20-seat DKG committee
    /// keys and group verifying key.
    pub fn dkg_committee_root_sha256(
        &self,
        group_verifying_key_hex: &str,
    ) -> Result<String, FederationError> {
        let group_vk = decode_hex_32_local(group_verifying_key_hex, "group_verifying_key_hex")?;
        let mut sorted: Vec<&QuotaGuardianSeat> = self.seats.iter().collect();
        sorted.sort_by_key(|s| s.guardian.frost_identifier);

        let mut hasher = Sha256::new();
        hasher.update(DOMAIN_DKG_COMMITTEE_ROOT);
        hasher.update(b"|");
        hasher.update(&self.epoch.to_le_bytes());
        hasher.update(&self.threshold.to_le_bytes());
        hasher.update(&self.total_signers.to_le_bytes());
        hasher.update(&group_vk);

        for seat in sorted {
            let ed_pk = decode_hex_32_local(
                &seat.guardian.ed25519_public_key_hex,
                "ed25519_public_key_hex",
            )?;
            hasher.update(b"|");
            hasher.update(&seat.guardian.frost_identifier.to_le_bytes());
            hasher.update(seat.guardian.node_id.trim().as_bytes());
            hasher.update(&ed_pk);
            if let Some(pqc_hex) = seat.guardian.ml_dsa_65_public_key_hex.as_deref() {
                hasher.update(pqc_hex.trim().to_ascii_lowercase().as_bytes());
            }
            hasher.update(seat.macro_region.as_str().as_bytes());
            hasher.update(seat.seat_role.as_str().as_bytes());
        }
        Ok(hex_encode(&hasher.finalize()))
    }

    /// Computes the canonical `committee_quota_sha256` commitment over all geopolitical,
    /// interiorization, class, and anti-Sybil quota attributes of the committee.
    pub fn committee_quota_sha256(&self) -> Result<String, FederationError> {
        let mut sorted: Vec<&QuotaGuardianSeat> = self.seats.iter().collect();
        sorted.sort_by_key(|s| s.guardian.frost_identifier);

        let mut hasher = Sha256::new();
        hasher.update(DOMAIN_COMMITTEE_QUOTA_HASH);
        hasher.update(b"|");
        hasher.update(&self.epoch.to_le_bytes());
        hasher.update(&self.published_ts.to_le_bytes());
        hasher.update(&self.activation_ts.to_le_bytes());

        for seat in sorted {
            hasher.update(b"|");
            hasher.update(&seat.guardian.frost_identifier.to_le_bytes());
            hasher.update(seat.macro_region.as_str().as_bytes());
            hasher.update(seat.seat_role.as_str().as_bytes());
            hasher.update(seat.guardian_class.as_str().as_bytes());
            match &seat.geography {
                SeatGeography::Interior { municipality_code } => {
                    hasher.update(b"INT:");
                    hasher.update(municipality_code.trim().as_bytes());
                }
                SeatGeography::CapitalOrMetro {
                    metropolitan_region_id,
                } => {
                    hasher.update(b"RM:");
                    hasher.update(metropolitan_region_id.trim().to_ascii_uppercase().as_bytes());
                }
            }
            let (cnpj_exact, _) = seat.anti_sybil.normalized_cnpj_keys()?;
            hasher.update(cnpj_exact.as_bytes());
            hasher.update(&seat.anti_sybil.continuous_activity_months.to_le_bytes());
            hasher.update(&[u8::from(seat.anti_sybil.dormant_cnpj)]);
            let att_len = u16::try_from(seat.anti_sybil.regional_attestations.len())
                .map_err(|_| FederationError::InvalidConfiguration("too many attestations"))?;
            hasher.update(&att_len.to_le_bytes());
        }
        Ok(hex_encode(&hasher.finalize()))
    }

    /// Evaluates the combined §8.2 quorum over `participating_signers` for `governance_kind`:
    /// - Routine: `>= 12` signers, `>= 4/5` macroregions, `>= 7/12` civil/interior (`interior >= 7`
    ///   AND `non_oversight >= 7`), `>= 2/3` minority classes.
    /// - `PolicyParamEpoch`: additionally requires `3/3` minority classes and `public_window_days in 7..=14`.
    pub fn evaluate_signing_quorum(
        &self,
        participating_signers: &[u16],
        substitutions: &[(u16, u16)],
        governance_kind: CheckpointGovernanceKind,
    ) -> Result<QuorumEvaluationSummary, FederationError> {
        let mut seen_signers = BTreeSet::new();
        let mut regions = BTreeSet::new();
        let mut minority_classes = BTreeSet::new();
        let mut interior_signers = 0_usize;
        let mut non_oversight_signers = 0_usize;

        for &signer_id in participating_signers {
            if !seen_signers.insert(signer_id) {
                return Err(FederationError::ProtocolInvariant(
                    "duplicate signer identifier in checkpoint quorum",
                ));
            }
            let seat = self.seat(signer_id).ok_or(
                FederationError::ProtocolInvariant("checkpoint signer is not a committee member"),
            )?;
            if !seat.guardian.active {
                return Err(FederationError::ProtocolInvariant(
                    "checkpoint signer guardian must be active",
                ));
            }
            regions.insert(seat.macro_region);
            if seat.geography.is_interior() {
                interior_signers += 1;
            }
            if seat.guardian_class.is_non_oversight() {
                non_oversight_signers += 1;
            }
            if seat.guardian_class.is_minority_class() {
                minority_classes.insert(seat.guardian_class);
            }
        }

        // Validate any declared intra-macroregion substitutions and confirm no replaced primary signed.
        let mut replaced_primaries = BTreeSet::new();
        let mut used_alternates = BTreeSet::new();
        for &(primary_id, alternate_id) in substitutions {
            let _ = self.validate_intra_macroregion_substitution(primary_id, alternate_id)?;
            if !replaced_primaries.insert(primary_id) {
                return Err(FederationError::ProtocolInvariant(
                    "duplicate primary_id in intra_macroregion_substitutions",
                ));
            }
            if !used_alternates.insert(alternate_id) {
                return Err(FederationError::ProtocolInvariant(
                    "duplicate alternate_id in intra_macroregion_substitutions",
                ));
            }
            if seen_signers.contains(&primary_id) {
                return Err(FederationError::ProtocolInvariant(
                    "substituted absent primary cannot also appear in participating_signers",
                ));
            }
            if !seen_signers.contains(&alternate_id) {
                return Err(FederationError::ProtocolInvariant(
                    "declared intra-macroregion alternate missing from participating_signers",
                ));
            }
        }

        if seen_signers.len() < usize::from(FROST_QUOTA_THRESHOLD) {
            return Err(FederationError::ProtocolInvariant(
                "checkpoint signing quorum below FROST threshold t=12",
            ));
        }
        if regions.len() < MIN_QUORUM_MACROREGIONS {
            return Err(FederationError::ProtocolInvariant(
                "combined quorum requires >= 4/5 Brazilian macroregions",
            ));
        }
        if interior_signers < MIN_QUORUM_CIVIL_INTERIOR_SIGNERS
            || non_oversight_signers < MIN_QUORUM_CIVIL_INTERIOR_SIGNERS
        {
            return Err(FederationError::ProtocolInvariant(
                "combined quorum requires >= 7/12 civil society / interior signers",
            ));
        }

        match governance_kind {
            CheckpointGovernanceKind::Routine => {
                if minority_classes.len() < MIN_ROUTINE_MINORITY_CLASSES {
                    return Err(FederationError::ProtocolInvariant(
                        "routine combined quorum requires >= 2/3 minority classes",
                    ));
                }
            }
            CheckpointGovernanceKind::PolicyParamEpoch {
                policy_param_epoch,
                public_window_days,
            } => {
                if policy_param_epoch == 0 {
                    return Err(FederationError::ProtocolInvariant(
                        "policy_param_epoch revision requires epoch >= 1",
                    ));
                }
                if !(POLICY_PARAM_PUBLIC_WINDOW_MIN_DAYS..=POLICY_PARAM_PUBLIC_WINDOW_MAX_DAYS)
                    .contains(&public_window_days)
                {
                    return Err(FederationError::ProtocolInvariant(
                        "policy_param_epoch revision requires public window in 7..=14 days",
                    ));
                }
                if minority_classes.len() < REQUIRED_POLICY_EPOCH_MINORITY_CLASSES {
                    return Err(FederationError::ProtocolInvariant(
                        "policy_param_epoch revision requires 3/3 minority classes",
                    ));
                }
            }
        }

        Ok(QuorumEvaluationSummary {
            signer_count: seen_signers.len(),
            macroregion_count: regions.len(),
            interior_signer_count: interior_signers,
            non_oversight_signer_count: non_oversight_signers,
            minority_class_count: minority_classes.len(),
        })
    }
}

/// Verifies a [`CheckpointQuotaAttestation`] alongside its anchored SHA-256 digests and
/// group verifying key.
pub fn verify_quota_attestation_anchors(
    attestation: &CheckpointQuotaAttestation,
    anchored_dkg_root_hex: &str,
    anchored_quota_sha_hex: &str,
    group_verifying_key_hex: &str,
) -> Result<QuorumEvaluationSummary, FederationError> {
    attestation.committee.validate()?;

    let presented_dkg_root =
        decode_hex_32_local(anchored_dkg_root_hex, "dkg_committee_root_sha256")?;
    let expected_dkg_root_hex = attestation
        .committee
        .dkg_committee_root_sha256(group_verifying_key_hex)?;
    let expected_dkg_root =
        decode_hex_32_local(&expected_dkg_root_hex, "expected_dkg_committee_root_sha256")?;
    if !ct_eq(&presented_dkg_root, &expected_dkg_root) {
        return Err(FederationError::ProtocolInvariant(
            "dkg_committee_root_sha256 mismatch against anchored committee",
        ));
    }

    let presented_quota_sha = decode_hex_32_local(anchored_quota_sha_hex, "committee_quota_sha256")?;
    let expected_quota_sha_hex = attestation.committee.committee_quota_sha256()?;
    let expected_quota_sha =
        decode_hex_32_local(&expected_quota_sha_hex, "expected_committee_quota_sha256")?;
    if !ct_eq(&presented_quota_sha, &expected_quota_sha) {
        return Err(FederationError::ProtocolInvariant(
            "committee_quota_sha256 mismatch against anchored committee quotas",
        ));
    }

    attestation.committee.evaluate_signing_quorum(
        &attestation.participating_signers,
        &attestation.intra_macroregion_substitutions,
        attestation.checkpoint_kind,
    )
}

fn validate_guardian_keys_and_uf(seat: &QuotaGuardianSeat) -> Result<(), FederationError> {
    if seat.guardian.frost_identifier == 0 {
        return Err(FederationError::InvalidConfiguration(
            "guardian frost_identifier must be >= 1",
        ));
    }
    if seat.guardian.endpoint_url.trim().is_empty() {
        return Err(FederationError::InvalidConfiguration(
            "guardian endpoint_url cannot be empty",
        ));
    }
    let Some(pqc_hex) = seat.guardian.ml_dsa_65_public_key_hex.as_deref() else {
        return Err(FederationError::PqcVerification(
            "quota committee guardian missing ml_dsa_65_public_key_hex",
        ));
    };
    let pk_vec = hex::decode(pqc_hex.trim())
        .map_err(|e| FederationError::InvalidEncoding(format!("ml_dsa_65_public_key_hex: {e}")))?;
    let pk_arr: [u8; fips204::ml_dsa_65::PK_LEN] = pk_vec
        .try_into()
        .map_err(|_| FederationError::PqcVerification("invalid ML-DSA-65 public key length"))?;
    let _ = fips204::ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
        .map_err(|_| FederationError::PqcVerification("malformed ML-DSA-65 public key"))?;

    if let Some(uf) = seat.guardian.region_uf.as_deref() {
        let uf_region = MacroRegion::from_uf(uf).ok_or(FederationError::InvalidConfiguration(
            "unknown Brazilian UF code in guardian.region_uf",
        ))?;
        if uf_region != seat.macro_region {
            return Err(FederationError::ProtocolInvariant(
                "guardian.region_uf does not belong to seat.macro_region",
            ));
        }
    }
    Ok(())
}

fn register_sybil_records(
    records: &[SybilAffiliationRecord],
    owner_frost_id: u16,
    seen_map: &mut BTreeMap<String, u16>,
    err_msg: &'static str,
) -> Result<(), FederationError> {
    for rec in records {
        if let Some(norm) = rec.normalized_in_window()? {
            if let Some(&existing_owner) = seen_map.get(&norm) {
                if existing_owner != owner_frost_id {
                    return Err(FederationError::ProtocolInvariant(err_msg));
                }
            } else {
                seen_map.insert(norm, owner_frost_id);
            }
        }
    }
    Ok(())
}

type AsnPopOwnerEntry = (u16, Option<String>);
type AsnPopSeenMap = BTreeMap<(String, Option<String>), AsnPopOwnerEntry>;

fn register_asn_sybil_records(
    records: &[SybilAffiliationRecord],
    owner_frost_id: u16,
    cnpj_root_8: Option<&str>,
    seen_map: &mut AsnPopSeenMap,
) -> Result<(), FederationError> {
    for rec in records {
        if let Some((asn, pop_opt)) = rec.normalized_asn_in_window()? {
            if asn == RNP_ASN && cnpj_root_8.is_none() {
                return Err(FederationError::ProtocolInvariant(
                    "RNP ASN 1916 seat requires valid 14-digit CNPJ with distinct cnpj_root_8",
                ));
            }
            let key = (asn.clone(), pop_opt.clone());
            if let Some((existing_owner, existing_root8)) = seen_map.get(&key) {
                if *existing_owner != owner_frost_id {
                    if pop_opt.is_some() {
                        return Err(FederationError::ProtocolInvariant(
                            "shared (ASN 1916, rnp_pop_id) within 36-month anti-Sybil window",
                        ));
                    }
                    return Err(FederationError::ProtocolInvariant(
                        "shared ASN within 36-month anti-Sybil window",
                    ));
                }
                if asn == RNP_ASN
                    && existing_root8.as_deref() != cnpj_root_8
                {
                    return Err(FederationError::ProtocolInvariant(
                        "inconsistent cnpj_root_8 for RNP ASN 1916 seat",
                    ));
                }
            } else {
                seen_map.insert(
                    key,
                    (owner_frost_id, cnpj_root_8.map(str::to_owned)),
                );
            }
        }
    }
    Ok(())
}

fn verify_seat_dual_regional_attestations(
    dkg_epoch: u64,
    seat: &QuotaGuardianSeat,
    now_ts: u64,
    require_window: bool,
) -> Result<(), FederationError> {
    verify_dual_regional_attestations_raw(
        dkg_epoch,
        seat.guardian.frost_identifier,
        &seat.guardian.node_id,
        seat.macro_region,
        &seat.anti_sybil.entity_cnpj,
        &seat.guardian.ed25519_public_key_hex,
        &seat.anti_sybil.regional_attestations,
        now_ts,
        require_window,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_dual_regional_attestations_raw(
    dkg_epoch: u64,
    seat_frost_id: u16,
    seat_node_id: &str,
    seat_macro_region: MacroRegion,
    seat_entity_cnpj: &str,
    seat_ed25519_pk_hex: &str,
    attestations: &[RegionalAttestation],
    now_ts: u64,
    require_window: bool,
) -> Result<(), FederationError> {
    let mut distinct_attester_ids = BTreeSet::new();
    let mut distinct_attester_pks = BTreeSet::new();
    for att in attestations {
        let (attester_pk, attester_id_norm) = att.verify_internal(
            dkg_epoch,
            seat_frost_id,
            seat_node_id,
            seat_macro_region,
            seat_entity_cnpj,
            seat_ed25519_pk_hex,
            now_ts,
            require_window,
        )?;
        if !distinct_attester_ids.insert(attester_id_norm) {
            return Err(FederationError::ProtocolInvariant(
                "duplicate regional attester_id for the same seat",
            ));
        }
        if !distinct_attester_pks.insert(attester_pk) {
            return Err(FederationError::ProtocolInvariant(
                "duplicate regional attester Ed25519 key for the same seat",
            ));
        }
    }
    if distinct_attester_pks.len() < MIN_REGIONAL_ATTESTATIONS {
        return Err(FederationError::ProtocolInvariant(
            "seat requires at least 2 distinct regional attestations",
        ));
    }
    Ok(())
}

fn decode_hex_32_local(hex_str: &str, field: &str) -> Result<[u8; 32], FederationError> {
    let raw = hex::decode(hex_str.trim())
        .map_err(|e| FederationError::InvalidEncoding(format!("{field}: {e}")))?;
    raw.try_into()
        .map_err(|_| FederationError::InvalidEncoding(format!("{field} must be 32 bytes")))
}

fn decode_hex_64_local(hex_str: &str, field: &str) -> Result<[u8; 64], FederationError> {
    let raw = hex::decode(hex_str.trim())
        .map_err(|e| FederationError::InvalidEncoding(format!("{field}: {e}")))?;
    raw.try_into()
        .map_err(|_| FederationError::InvalidEncoding(format!("{field} must be 64 bytes")))
}
