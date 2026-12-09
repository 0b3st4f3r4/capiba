//! Comprehensive Phase 2 (§8.2) tests for `FROST 12-of-20` geopolitical & diversity quotas,
//! intra-macroregion alternate substitution without re-DKG, `dkg_committee_root_sha256` /
//! `committee_quota_sha256` checkpoint anchoring, anti-Sybil admission checks, and pure
//! auditable Shamir `2-of-3` / `3-of-4` recovery with physical separation verification.

use std::collections::BTreeMap;
use std::sync::Arc;

use capiba_core::sha256::sha256_hex;
use capiba_federation::{
    AntiSybilDossier, CeremonyKey, CheckpointGovernanceKind, CommitteeChallengeRecord,
    CustodyLedger, FederatedCheckpointEnvelope, FederationError, FrostRound1Request,
    FrostRound2Request, GuardianClass, GuardianNodeInfo, InMemoryCustodyBackend, MacroRegion,
    PUBLIC_CHALLENGE_WINDOW_SECS, PhysicalCustodyLocation, PublicChallengeStatus,
    QuotaCommitteeRoster, QuotaGuardianSeat, RegionalAttestation, SeatGeography, SeatRole,
    ShamirThresholdScheme, SuperCheckpointEnvelope, SybilAffiliationRecord,
    aggregate_and_verify_super_checkpoint, build_frost_signing_package, guardian_frost_round1,
    guardian_frost_round2, reconstruct_secret_shamir, run_distributed_dkg_epoch_with_quotas,
    split_secret_shamir, verify_federated_checkpoint, verify_super_checkpoint_with_quotas,
};
use ed25519_dalek::SigningKey;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes};
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;

fn region_uf(region: MacroRegion, slot: usize) -> &'static str {
    match (region, slot) {
        (MacroRegion::N, 0) => "PA",
        (MacroRegion::N, 1) => "AM",
        (MacroRegion::N, 2) => "TO",
        (MacroRegion::N, _) => "RO",
        (MacroRegion::NE, 0) => "PE",
        (MacroRegion::NE, 1) => "BA",
        (MacroRegion::NE, 2) => "CE",
        (MacroRegion::NE, _) => "MA",
        (MacroRegion::CO, 0) => "GO",
        (MacroRegion::CO, 1) => "MT",
        (MacroRegion::CO, 2) => "MS",
        (MacroRegion::CO, _) => "DF",
        (MacroRegion::SE, 0) => "MG",
        (MacroRegion::SE, 1) => "SP",
        (MacroRegion::SE, 2) => "RJ",
        (MacroRegion::SE, _) => "ES",
        (MacroRegion::S, 0) => "PR",
        (MacroRegion::S, 1) => "SC",
        (MacroRegion::S, _) => "RS",
    }
}

/// Builds a valid 20-seat §8.2 committee:
/// - 5 macroregions x (3 Primary + 1 Alternate)
/// - 16 interior seats + 4 CapitalOrMetro seats (each in a distinct RM) -> 80% interior >= 60%
/// - 6 TraditionalPeople, 5 TerritorialMovement, 5 InteriorUniversity, 4 OversightOrUnion
/// - Every seat has >= 24m continuous activity, unique CNPJ/root-8, unique 36m Sybil attributes,
///   dual Ed25519 regional attestations, and 15-day public challenge window elapsed.
fn build_valid_20_seat_committee(epoch: u64) -> (QuotaCommitteeRoster, Vec<[u8; 32]>) {
    let published_ts = 1_700_000_000_u64;
    let activation_ts = published_ts + PUBLIC_CHALLENGE_WINDOW_SECS;

    // Class assignment across 20 seats (index 0..20):
    // N  (1..=4):  Trad(P,Int), Mov(P,Int), Univ(P,Int), Over(A,RM-BEL)
    // NE (5..=8):  Trad(P,Int), Mov(P,Int), Univ(P,Int), Over(A,RM-REC)
    // CO (9..=12): Trad(P,Int), Mov(P,Int), Univ(P,Int), Over(A,RM-BSB)
    // SE (13..=16):Trad(P,Int), Mov(P,Int), Univ(P,Int), Over(A,RM-BHZ)
    // S  (17..=20):Trad(P,Int), Mov(P,Int), Univ(P,Int), Trad(A,Int)
    // Wait: let's keep 4 OversightOrUnion total? Let's make S alternate TraditionalPeople,
    // or put Oversight in 4 regions and Traditional in S alternate -> Trad=5, Mov=5, Univ=5, Over=4?
    // 5+5+5+4 = 19, let's make CO/SE/S have Trad=6, Mov=5, Univ=5, Over=4:
    // Actually: 3 Primaries per region = Trad, Mov, Univ (so 5 each = 15!).
    // 4 Alternates in N, NE, CO, SE = OversightOrUnion (4, all in distinct RMs, total RM=4, Interior=16 >= 12).
    // 1 Alternate in S = TraditionalPeople (Interior).
    // Totals: Trad=6 (>=4), Mov=5 (>=4), Univ=5 (>=4), Over=4 (<=4), Interior=16 (>=12).
    // Wait: what if we also test with 8 RM seats? We can tweak geography in specific tests!
    let mut seats = Vec::with_capacity(20);
    let mut pqc_seeds = Vec::with_capacity(20);

    for (region_idx, &region) in MacroRegion::ALL.iter().enumerate() {
        for slot in 0..4_usize {
            let frost_id = u16::try_from(region_idx * 4 + slot + 1).expect("id");
            let role = if slot < 3 {
                SeatRole::Primary
            } else {
                SeatRole::Alternate
            };
            let class = match slot {
                0 => GuardianClass::TraditionalPeople,
                1 => GuardianClass::TerritorialMovement,
                2 => GuardianClass::InteriorUniversity,
                _ => {
                    if region == MacroRegion::S {
                        GuardianClass::TraditionalPeople
                    } else {
                        GuardianClass::OversightOrUnion
                    }
                }
            };
            let uf = region_uf(region, slot);
            let geography = if slot == 3 && region != MacroRegion::S {
                SeatGeography::CapitalOrMetro {
                    metropolitan_region_id: format!("RM-{uf}-{frost_id}"),
                }
            } else {
                SeatGeography::Interior {
                    municipality_code: format!("{}{:05}", region_idx + 1, frost_id * 17),
                }
            };

            let ed_sk = SigningKey::from_bytes(&[u8::try_from(frost_id + 10).expect("u8"); 32]);
            let mut pqc_seed = [0_u8; 32];
            pqc_seed[0] = u8::try_from(frost_id).expect("u8");
            pqc_seed[1] = 0xA5;
            pqc_seed[31] = u8::try_from(epoch & 0xFF).expect("u8");
            let (pqc_pk, _) = ml_dsa_65::KG::keygen_from_seed(&pqc_seed);

            let node_id = format!("guardian-{}-{frost_id}", region.as_str().to_ascii_lowercase());
            let entity_cnpj = format!("{:08}0001{:02}", 10_000_000 + u32::from(frost_id) * 137, frost_id);

            let att1_sk = SigningKey::from_bytes(&[u8::try_from(frost_id + 100).expect("u8"); 32]);
            let att2_sk = SigningKey::from_bytes(&[u8::try_from(frost_id + 150).expect("u8"); 32]);
            let att1 = RegionalAttestation::sign(
                epoch,
                frost_id,
                &node_id,
                region,
                &entity_cnpj,
                format!("attester-{}-a-{frost_id}", region.as_str()),
                &att1_sk,
            );
            let att2 = RegionalAttestation::sign(
                epoch,
                frost_id,
                &node_id,
                region,
                &entity_cnpj,
                format!("attester-{}-b-{frost_id}", region.as_str()),
                &att2_sk,
            );

            seats.push(QuotaGuardianSeat {
                guardian: GuardianNodeInfo {
                    node_id,
                    frost_identifier: frost_id,
                    endpoint_url: format!("https://guardian-{frost_id}.capiba.local"),
                    ed25519_public_key_hex: hex::encode(ed_sk.verifying_key().to_bytes()),
                    ml_dsa_65_public_key_hex: Some(hex::encode(pqc_pk.into_bytes())),
                    region_uf: Some(uf.to_string()),
                    active: true,
                },
                macro_region: region,
                seat_role: role,
                geography,
                guardian_class: class,
                anti_sybil: AntiSybilDossier {
                    entity_cnpj,
                    continuous_activity_months: 30,
                    dormant_cnpj: false,
                    officers: vec![SybilAffiliationRecord::current(format!(
                        "officer-{frost_id}"
                    ))],
                    accountants: vec![SybilAffiliationRecord::current(format!(
                        "crc-{frost_id}"
                    ))],
                    addresses: vec![SybilAffiliationRecord::current(format!(
                        "addr-hash-{frost_id}"
                    ))],
                    asns: vec![SybilAffiliationRecord::current(format!(
                        "AS{}",
                        260_000 + u32::from(frost_id)
                    ))],
                    regional_attestations: vec![att1, att2],
                },
            });
            pqc_seeds.push(pqc_seed);
        }
    }

    (
        QuotaCommitteeRoster {
            epoch,
            threshold: 12,
            total_signers: 20,
            published_ts,
            activation_ts,
            challenges: Vec::new(),
            seats,
        },
        pqc_seeds,
    )
}

#[test]
fn committee_quotas_validate_valid_20_seat_and_reject_violations() {
    let (committee, _) = build_valid_20_seat_committee(1);
    committee.validate().expect("valid 12-of-20 quota committee");

    // SE + S combined seats = 4 + 4 = 8 < 12 threshold.
    let se_plus_s: usize = committee
        .seats
        .iter()
        .filter(|s| matches!(s.macro_region, MacroRegion::SE | MacroRegion::S))
        .count();
    assert_eq!(se_plus_s, 8);
    assert!(se_plus_s < usize::from(committee.threshold));

    // Wrong threshold or size rejected.
    let mut bad_threshold = committee.clone();
    bad_threshold.threshold = 11;
    assert!(matches!(
        bad_threshold.validate(),
        Err(FederationError::InvalidConfiguration(_))
    ));

    // Macroregion imbalance (5 in N, 3 in NE) rejected.
    let mut bad_macro = committee.clone();
    bad_macro.seats[4].macro_region = MacroRegion::N;
    bad_macro.seats[4].guardian.region_uf = Some("PA".to_string());
    assert!(bad_macro.validate().is_err());

    // Role imbalance within a macroregion (2 Primary + 2 Alternate) rejected.
    let mut bad_roles = committee.clone();
    bad_roles.seats[0].seat_role = SeatRole::Alternate;
    assert!(matches!(
        bad_roles.validate(),
        Err(FederationError::ProtocolInvariant(_))
    ));

    // UF inconsistent with macro_region rejected.
    let mut bad_uf = committee.clone();
    bad_uf.seats[0].guardian.region_uf = Some("SP".to_string());
    assert!(matches!(
        bad_uf.validate(),
        Err(FederationError::ProtocolInvariant(_))
    ));

    // Duplicate Metropolitan Region (> 1 seat per RM) rejected.
    let mut dup_rm = committee.clone();
    dup_rm.seats[7].geography = dup_rm.seats[3].geography.clone();
    assert!(matches!(
        dup_rm.validate(),
        Err(FederationError::ProtocolInvariant(_))
    ));

    // Interiorization < 60% (11 interior / 9 RM) rejected.
    let mut low_interior = committee.clone();
    // Currently 16 interior + 4 RM. Turn 5 more interior seats into distinct RMs -> 11 interior, 9 RM.
    for (idx, seat_idx) in [0_usize, 1, 2, 4, 5].iter().enumerate() {
        low_interior.seats[*seat_idx].geography = SeatGeography::CapitalOrMetro {
            metropolitan_region_id: format!("RM-EXTRA-{idx}"),
        };
    }
    assert!(matches!(
        low_interior.validate(),
        Err(FederationError::ProtocolInvariant(_))
    ));

    // OversightOrUnion > 4 rejected (currently 4; turning S alternate into Oversight makes 5).
    let mut too_many_oversight = committee.clone();
    too_many_oversight.seats[19].guardian_class = GuardianClass::OversightOrUnion;
    assert!(matches!(
        too_many_oversight.validate(),
        Err(FederationError::ProtocolInvariant(_))
    ));

    // InteriorUniversity < 4 rejected (turning two InteriorUniversity seats into TraditionalPeople -> 3 Univ).
    let mut too_few_univ = committee.clone();
    too_few_univ.seats[2].guardian_class = GuardianClass::TraditionalPeople;
    too_few_univ.seats[6].guardian_class = GuardianClass::TraditionalPeople;
    assert!(matches!(
        too_few_univ.validate(),
        Err(FederationError::ProtocolInvariant(_))
    ));
}

#[test]
fn anti_sybil_rejects_dormant_low_activity_36m_conflicts_missing_attestation_and_challenge_window() {
    let (committee, _) = build_valid_20_seat_committee(2);

    // 1. < 24 months continuous activity rejected.
    let mut short_activity = committee.clone();
    short_activity.seats[0].anti_sybil.continuous_activity_months = 23;
    assert!(matches!(
        short_activity.validate(),
        Err(FederationError::ProtocolInvariant(_))
    ));

    // 2. Dormant CNPJ rejected even with >= 24 months.
    let mut dormant = committee.clone();
    dormant.seats[0].anti_sybil.dormant_cnpj = true;
    dormant.seats[0].anti_sybil.continuous_activity_months = 60;
    assert!(matches!(
        dormant.validate(),
        Err(FederationError::ProtocolInvariant(_))
    ));

    // 3. Shared cnpj_root_8 (branch CNPJ) rejected.
    let mut shared_root8 = committee.clone();
    let root8 = &shared_root8.seats[0].anti_sybil.entity_cnpj[..8];
    shared_root8.seats[5].anti_sybil.entity_cnpj = format!("{root8}000299");
    // Re-sign attestations for seat 5 with its new CNPJ so we isolate root8 failure.
    let s5 = &mut shared_root8.seats[5];
    let att1_sk = SigningKey::from_bytes(&[106_u8; 32]);
    let att2_sk = SigningKey::from_bytes(&[156_u8; 32]);
    s5.anti_sybil.regional_attestations = vec![
        RegionalAttestation::sign(
            2,
            s5.guardian.frost_identifier,
            &s5.guardian.node_id,
            s5.macro_region,
            &s5.anti_sybil.entity_cnpj,
            "att-a",
            &att1_sk,
        ),
        RegionalAttestation::sign(
            2,
            s5.guardian.frost_identifier,
            &s5.guardian.node_id,
            s5.macro_region,
            &s5.anti_sybil.entity_cnpj,
            "att-b",
            &att2_sk,
        ),
    ];
    assert!(matches!(
        shared_root8.validate(),
        Err(FederationError::ProtocolInvariant(_))
    ));

    // 4. Shared officer, accountant, address, or ASN within 36-month window rejected.
    let mut shared_officer = committee.clone();
    shared_officer.seats[8]
        .anti_sybil
        .officers
        .push(SybilAffiliationRecord::historical("officer-1", 36));
    assert!(shared_officer.validate().is_err());

    let mut shared_accountant = committee.clone();
    shared_accountant.seats[9]
        .anti_sybil
        .accountants
        .push(SybilAffiliationRecord::historical("crc-2", 12));
    assert!(shared_accountant.validate().is_err());

    let mut shared_address = committee.clone();
    shared_address.seats[10]
        .anti_sybil
        .addresses
        .push(SybilAffiliationRecord::current("ADDR-HASH-3"));
    assert!(shared_address.validate().is_err());

    let mut shared_asn = committee.clone();
    shared_asn.seats[11]
        .anti_sybil
        .asns
        .push(SybilAffiliationRecord::historical("as260004", 24));
    assert!(shared_asn.validate().is_err());

    // 5. Historical overlap > 36 months ago (months_since_active = 37) IS ALLOWED.
    let mut aged_out_overlap = committee.clone();
    aged_out_overlap.seats[8]
        .anti_sybil
        .officers
        .push(SybilAffiliationRecord::historical("officer-1", 37));
    aged_out_overlap
        .validate()
        .expect("overlap aged > 36 months should pass");

    // 6. Dual regional attestation failures: < 2, wrong macroregion, self-attestation, bad sig.
    let mut single_att = committee.clone();
    single_att.seats[0].anti_sybil.regional_attestations.pop();
    assert!(single_att.validate().is_err());

    let mut wrong_region_att = committee.clone();
    wrong_region_att.seats[0].anti_sybil.regional_attestations[0].attester_macro_region =
        MacroRegion::SE;
    assert!(wrong_region_att.validate().is_err());

    let mut self_att = committee.clone();
    let seat0_sk = SigningKey::from_bytes(&[11_u8; 32]);
    self_att.seats[0].anti_sybil.regional_attestations[0] = RegionalAttestation::sign(
        2,
        self_att.seats[0].guardian.frost_identifier,
        &self_att.seats[0].guardian.node_id,
        self_att.seats[0].macro_region,
        &self_att.seats[0].anti_sybil.entity_cnpj,
        "self-id",
        &seat0_sk,
    );
    assert!(self_att.validate().is_err());

    // 7. 15-day public challenge window enforcement.
    let mut short_window = committee.clone();
    short_window.activation_ts = short_window.published_ts + PUBLIC_CHALLENGE_WINDOW_SECS - 1;
    assert!(short_window.validate().is_err());

    let mut open_challenge = committee.clone();
    open_challenge.challenges.push(CommitteeChallengeRecord {
        challenge_id: "impugnacao-1".to_string(),
        target_frost_identifier: 1,
        filed_ts: open_challenge.published_ts + 3_600,
        reason: "Suspeita de mesmo contador".to_string(),
        status: PublicChallengeStatus::Open,
    });
    assert!(open_challenge.validate().is_err());

    let mut upheld_challenge = open_challenge.clone();
    upheld_challenge.challenges[0].status = PublicChallengeStatus::Upheld;
    assert!(upheld_challenge.validate().is_err());

    let mut dismissed_challenge = open_challenge;
    dismissed_challenge.challenges[0].status = PublicChallengeStatus::Dismissed;
    dismissed_challenge
        .validate()
        .expect("dismissed challenge after 15d window allows activation");
}

#[test]
fn federated_checkpoint_anchoring_enforces_combined_quorums_and_policy_epoch_windows() {
    let ledger = CustodyLedger::open_with_backend(
        Arc::new(InMemoryCustodyBackend::new()),
        [0x41_u8; 32],
    )
    .expect("open custody");
    let (committee, _) = build_valid_20_seat_committee(3);
    let merkle_root = sha256_hex(b"merkle-root-phase2-8.2");
    let pqc_seed = [0x99_u8; 32];

    // Valid routine quorum: 12 signers across 4/5 macroregions (N, NE, CO, SE),
    // 11 interior + 1 RM (>= 7/12 civil/interior), 3/3 minority classes (>= 2/3).
    // N: 1(Trad), 2(Mov), 3(Univ)
    // NE: 5(Trad), 6(Mov), 7(Univ)
    // CO: 9(Trad), 10(Mov), 11(Univ)
    // SE: 13(Trad), 14(Mov), 16(Over, RM)
    let valid_routine_signers = vec![1, 2, 3, 5, 6, 7, 9, 10, 11, 13, 14, 16];
    let env = FederatedCheckpointEnvelope::seal_and_sign_with_quota(
        "cp-82-routine-1",
        "BR",
        &merkle_root,
        10,
        1_700_500_000,
        1_700_500_100,
        &committee,
        &valid_routine_signers,
        &[],
        CheckpointGovernanceKind::Routine,
        &ledger,
        CeremonyKey {
            assembly_id: [0x10; 32],
            ucan_cid: [0x20; 32],
            attempt: 1,
        },
        &pqc_seed,
    )
    .expect("valid routine 12-of-20 quota checkpoint");

    verify_federated_checkpoint(&env).expect("verify_federated_checkpoint succeeds");
    env.verify_against_committee(&committee)
        .expect("trusted committee verification succeeds");

    // JSON roundtrip preserves quota anchors and passes verification.
    let json = env.to_json().expect("serialize");
    let decoded = FederatedCheckpointEnvelope::from_json_verified(&json).expect("json verified");
    assert_eq!(decoded, env);

    // Tampering with dkg_committee_root_sha256 or committee_quota_sha256 MUST fail.
    let mut bad_dkg_root = env.clone();
    bad_dkg_root.dkg_committee_root_sha256 = Some(sha256_hex(b"tampered-root"));
    assert!(verify_federated_checkpoint(&bad_dkg_root).is_err());

    let mut bad_quota_sha = env.clone();
    bad_quota_sha.committee_quota_sha256 = Some(sha256_hex(b"tampered-quota"));
    assert!(verify_federated_checkpoint(&bad_quota_sha).is_err());

    // Stripping quota anchors from a 12-of-20 envelope MUST fail verify_federated_checkpoint.
    let mut missing_anchors = env.clone();
    missing_anchors.dkg_committee_root_sha256 = None;
    assert!(verify_federated_checkpoint(&missing_anchors).is_err());

    // Reject < 4/5 macroregions (3 macroregions x 4 seats = 12 signers).
    let only_3_regions = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    assert!(matches!(
        FederatedCheckpointEnvelope::seal_and_sign_with_quota(
            "cp-fail-3reg",
            "BR",
            &merkle_root,
            11,
            1_700_500_000,
            1_700_500_100,
            &committee,
            &only_3_regions,
            &[],
            CheckpointGovernanceKind::Routine,
            &ledger,
            CeremonyKey {
                assembly_id: [0x11; 32],
                ucan_cid: [0x21; 32],
                attempt: 1,
            },
            &pqc_seed,
        ),
        Err(FederationError::ProtocolInvariant(_))
    ));

    // Reject < 7/12 civil/interior (8 RM seats + 4 interior seats = 12 signers).
    let mut rm_heavy_committee = committee.clone();
    for (idx, seat_idx) in [0_usize, 4, 8, 12].iter().enumerate() {
        rm_heavy_committee.seats[*seat_idx].geography = SeatGeography::CapitalOrMetro {
            metropolitan_region_id: format!("RM-CAP-{idx}"),
        };
    }
    // Now RM seats are: 1, 4, 5, 8, 9, 12, 13, 16 (8 RM) + 12 interior seats (12 >= 12).
    rm_heavy_committee
        .validate()
        .expect("committee with 12 interior / 8 RM is valid");
    let rm_captured_signers = vec![1, 4, 5, 8, 9, 12, 13, 16, 2, 6, 10, 14]; // 8 RM + 4 interior = 4/12 interior < 7/12!
    assert!(matches!(
        rm_heavy_committee.evaluate_signing_quorum(
            &rm_captured_signers,
            &[],
            CheckpointGovernanceKind::Routine,
        ),
        Err(FederationError::ProtocolInvariant(_))
    ));

    // PolicyParamEpoch: requires 3/3 minority classes AND public window in 7..=14 days.
    // Construct a quorum missing InteriorUniversity (only TraditionalPeople, TerritorialMovement, OversightOrUnion):
    // N: 1(Trad), 2(Mov), 4(Over); NE: 5(Trad), 6(Mov), 8(Over); CO: 9(Trad), 10(Mov), 12(Over);
    // SE: 13(Trad), 14(Mov), 16(Over) -> 0 InteriorUniversity, 2/3 minority classes!
    // (Note: uses 8 interior + 4 RM across 4/5 macroregions, so Routine PASSES, PolicyParamEpoch FAILS!)
    let two_of_three_classes = vec![1, 2, 4, 5, 6, 8, 9, 10, 12, 13, 14, 16];
    let routine_2_of_3 = committee
        .evaluate_signing_quorum(&two_of_three_classes, &[], CheckpointGovernanceKind::Routine)
        .expect("2/3 minority classes allowed for routine");
    assert_eq!(routine_2_of_3.minority_class_count, 2);

    assert!(matches!(
        committee.evaluate_signing_quorum(
            &two_of_three_classes,
            &[],
            CheckpointGovernanceKind::PolicyParamEpoch {
                policy_param_epoch: 1,
                public_window_days: 10,
            },
        ),
        Err(FederationError::ProtocolInvariant(_))
    ));

    // Reject PolicyParamEpoch with public window outside 7..=14 days (6 or 15 days).
    for bad_days in [6_u16, 15_u16] {
        assert!(matches!(
            committee.evaluate_signing_quorum(
                &valid_routine_signers,
                &[],
                CheckpointGovernanceKind::PolicyParamEpoch {
                    policy_param_epoch: 1,
                    public_window_days: bad_days,
                },
            ),
            Err(FederationError::ProtocolInvariant(_))
        ));
    }

    // Valid PolicyParamEpoch with 3/3 minority classes and 7..=14 day public window succeeds!
    let policy_env = FederatedCheckpointEnvelope::seal_and_sign_with_quota(
        "cp-82-policy-1",
        "BR",
        &merkle_root,
        12,
        1_700_600_000,
        1_700_600_100,
        &committee,
        &valid_routine_signers,
        &[],
        CheckpointGovernanceKind::PolicyParamEpoch {
            policy_param_epoch: 1,
            public_window_days: 14,
        },
        &ledger,
        CeremonyKey {
            assembly_id: [0x12; 32],
            ucan_cid: [0x22; 32],
            attempt: 1,
        },
        &pqc_seed,
    )
    .expect("valid policy_param_epoch checkpoint with 3/3 minority classes and 14d window");
    verify_federated_checkpoint(&policy_env).expect("policy_param_epoch verifies");
}

#[test]
fn distributed_12_of_20_dkg_and_intra_macroregion_alternate_substitution_without_re_dkg() {
    let ledger = CustodyLedger::open_with_backend(
        Arc::new(InMemoryCustodyBackend::new()),
        [0x52_u8; 32],
    )
    .expect("open custody");
    let (mut committee, pqc_seeds) = build_valid_20_seat_committee(4);

    // Run 12-of-20 distributed DKG across all 20 seats (15 Primary + 5 Alternate).
    let (dkg, dkg_root, quota_sha) =
        run_distributed_dkg_epoch_with_quotas(&committee, None, None, Some([0x77_u8; 32]))
            .expect("12-of-20 DKG with quotas");
    assert_eq!(dkg.total_signers, 20);
    assert_eq!(dkg.threshold, 12);

    // Provision per-guardian CustodyLedger + SingleUseNonceStore for each of the 20 seats.
    let mut ledgers = BTreeMap::new();
    let mut stores = BTreeMap::new();
    for g in &dkg.guardians {
        let g_ledger = CustodyLedger::open_with_backend(
            Arc::new(InMemoryCustodyBackend::new()),
            [0x61_u8; 32],
        )
        .expect("g ledger");
        dkg.persist_guardian_epoch(&g_ledger, g.frost_identifier)
            .expect("persist epoch");
        ledgers.insert(g.frost_identifier, g_ledger);
        stores.insert(
            g.frost_identifier,
            capiba_federation::SingleUseNonceStore::new(),
        );
    }

    // Primary #5 (NE, TraditionalPeople) goes offline -> NE Alternate #8 substitutes WITHOUT re-DKG!
    committee.seats[4].guardian.active = false;
    let base_primaries = vec![1, 2, 3, 5, 6, 7, 9, 10, 11, 13, 14, 15];
    let substitutions = vec![(5_u16, 8_u16)];

    // Cross-macroregion substitution (NE primary #5 -> N alternate #4) MUST fail!
    assert!(matches!(
        committee.validate_intra_macroregion_substitution(5, 4),
        Err(FederationError::ProtocolInvariant(_))
    ));

    let effective_signers = committee
        .resolve_effective_signers(&base_primaries, &substitutions)
        .expect("intra-macroregion substitution resolves without re-DKG");
    assert_eq!(effective_signers, vec![1, 2, 3, 8, 6, 7, 9, 10, 11, 13, 14, 15]);

    // Execute distributed FROST Round-1 + Round-2 + ML-DSA-65 SuperCheckpoint using the
    // substituted Alternate #8's original DKG key share (NO re-DKG!).
    let epoch_state = dkg.per_guardian_states[&1].clone();
    let ceremony_id = [0xA1_u8; 32];
    let ceremony_key = CeremonyKey {
        assembly_id: [0xB2_u8; 32],
        ucan_cid: [0xC3_u8; 32],
        attempt: 1,
    };
    let draft = SuperCheckpointEnvelope::prepare_draft(
        "super-cp-82-sub",
        &epoch_state,
        "BR",
        sha256_hex(b"super-merkle-root"),
        42,
        1_700_700_000,
        1_700_700_010,
        ceremony_id,
        ceremony_key,
        &ledger,
    )
    .expect("prepare draft");
    let canonical = draft.canonical_message();

    let mut r1_responses = Vec::with_capacity(effective_signers.len());
    for &gid in &effective_signers {
        let req1 = FrostRound1Request {
            epoch: 4,
            ceremony_id_hex: hex::encode(ceremony_id),
            assembly_id_hex: hex::encode(ceremony_key.assembly_id),
            ucan_cid_hex: hex::encode(ceremony_key.ucan_cid),
            attempt: ceremony_key.attempt,
            guardian_id: gid,
        };
        let r1 = guardian_frost_round1(
            &req1,
            ledgers.get(&gid).expect("g ledger"),
            stores.get_mut(&gid).expect("g store"),
        )
        .expect("round 1");
        r1_responses.push(r1);
    }

    let (signing_package, signing_package_hex) =
        build_frost_signing_package(&r1_responses, &canonical).expect("signing package");

    let mut r2_responses = Vec::with_capacity(effective_signers.len());
    for &gid in &effective_signers {
        let req2 = FrostRound2Request {
            epoch: 4,
            ceremony_id_hex: hex::encode(ceremony_id),
            assembly_id_hex: hex::encode(ceremony_key.assembly_id),
            ucan_cid_hex: hex::encode(ceremony_key.ucan_cid),
            attempt: ceremony_key.attempt,
            guardian_id: gid,
            message_hex: hex::encode(&canonical),
            signing_package_hex: signing_package_hex.clone(),
        };
        let pqc_seed = &pqc_seeds[usize::from(gid - 1)];
        let r2 = guardian_frost_round2(
            &req2,
            ledgers.get(&gid).expect("g ledger"),
            stores.get_mut(&gid).expect("g store"),
            pqc_seed,
        )
        .expect("round 2");
        r2_responses.push(r2);
    }

    let finalized = aggregate_and_verify_super_checkpoint(
        &draft,
        &epoch_state,
        &signing_package,
        &r2_responses,
        Some(&ledger),
    )
    .expect("aggregate super checkpoint with substituted alternate without re-DKG");

    let summary = verify_super_checkpoint_with_quotas(
        &finalized,
        &epoch_state,
        &committee,
        &dkg_root,
        &quota_sha,
        &substitutions,
        CheckpointGovernanceKind::Routine,
    )
    .expect("super checkpoint satisfies all §8.2 quotas with intra-macroregion substitution");
    assert_eq!(summary.signer_count, 12);
    assert_eq!(summary.macroregion_count, 4);
    assert_eq!(summary.minority_class_count, 3);
}

fn sample_physical_locations(count: usize) -> Vec<PhysicalCustodyLocation> {
    let regions = [
        (MacroRegion::N, "1501402"),
        (MacroRegion::NE, "2611606"),
        (MacroRegion::CO, "5208707"),
        (MacroRegion::SE, "3106200"),
    ];
    (0..count)
        .map(|i| {
            let (region, ibge) = regions[i % regions.len()];
            PhysicalCustodyLocation {
                custodian_id: format!("custodian-{i}"),
                site_id: format!("vault-site-{i}"),
                municipality_code: ibge.to_string(),
                address_fingerprint_sha256: sha256_hex(format!("rua-fisica-{i}").as_bytes()),
                host_device_id: format!("airgap-hsm-{i}"),
                macro_region: Some(region),
            }
        })
        .collect()
}

#[test]
fn shamir_2_of_3_and_3_of_4_recover_auditably_and_enforce_physical_separation() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x5441_4D49_5232_3033);
    let secret = b"capiba-epoch-recovery-master-key-32b";

    // 2-of-3 split & all 2-share subset recoveries.
    let locs_3 = sample_physical_locations(3);
    let shares_2_3 = split_secret_shamir(secret, ShamirThresholdScheme::TwoOfThree, &locs_3, &mut rng)
        .expect("split 2-of-3");
    assert_eq!(shares_2_3.len(), 3);

    // 1 share < threshold rejected.
    assert!(matches!(
        reconstruct_secret_shamir(&shares_2_3[..1]),
        Err(FederationError::ProtocolInvariant(_))
    ));

    for pair in [[0, 1], [0, 2], [1, 2]] {
        let subset = vec![shares_2_3[pair[0]].clone(), shares_2_3[pair[1]].clone()];
        let outcome = reconstruct_secret_shamir(&subset).expect("2-of-3 reconstruct");
        assert_eq!(outcome.secret_bytes(), secret);
        assert_eq!(outcome.scheme, ShamirThresholdScheme::TwoOfThree);
        assert_eq!(outcome.audit_digest_sha256.len(), 64);
    }

    // 3-of-4 split & all 3-share subset recoveries.
    let locs_4 = sample_physical_locations(4);
    let shares_3_4 =
        split_secret_shamir(secret, ShamirThresholdScheme::ThreeOfFour, &locs_4, &mut rng)
            .expect("split 3-of-4");
    assert_eq!(shares_3_4.len(), 4);

    // 2 shares < threshold rejected.
    assert!(matches!(
        reconstruct_secret_shamir(&shares_3_4[..2]),
        Err(FederationError::ProtocolInvariant(_))
    ));

    for triple in [[0, 1, 2], [0, 1, 3], [0, 2, 3], [1, 2, 3]] {
        let subset = vec![
            shares_3_4[triple[0]].clone(),
            shares_3_4[triple[1]].clone(),
            shares_3_4[triple[2]].clone(),
        ];
        let outcome = reconstruct_secret_shamir(&subset).expect("3-of-4 reconstruct");
        assert_eq!(outcome.into_secret_bytes(), secret);
    }

    // Full 4-share recovery also succeeds and rejects corrupted extra share.
    let full = reconstruct_secret_shamir(&shares_3_4).expect("4-of-4 reconstruct");
    assert_eq!(full.secret_bytes(), secret);

    let mut tampered = shares_3_4.clone();
    tampered[3].share_payload_hex = hex::encode(vec![0xFF_u8; secret.len()]);
    assert!(reconstruct_secret_shamir(&tampered).is_err());

    // Physical separation violations rejected on split:
    // a) duplicate custodian_id
    let mut dup_custodian = locs_3.clone();
    dup_custodian[1].custodian_id = dup_custodian[0].custodian_id.clone();
    assert!(split_secret_shamir(secret, ShamirThresholdScheme::TwoOfThree, &dup_custodian, &mut rng).is_err());

    // b) duplicate site_id
    let mut dup_site = locs_3.clone();
    dup_site[2].site_id = dup_site[0].site_id.clone();
    assert!(split_secret_shamir(secret, ShamirThresholdScheme::TwoOfThree, &dup_site, &mut rng).is_err());

    // c) duplicate physical address fingerprint
    let mut dup_addr = locs_3.clone();
    dup_addr[1].address_fingerprint_sha256 = dup_addr[0].address_fingerprint_sha256.clone();
    assert!(split_secret_shamir(secret, ShamirThresholdScheme::TwoOfThree, &dup_addr, &mut rng).is_err());

    // d) duplicate host_device_id
    let mut dup_host = locs_3.clone();
    dup_host[2].host_device_id = dup_host[1].host_device_id.clone();
    assert!(split_secret_shamir(secret, ShamirThresholdScheme::TwoOfThree, &dup_host, &mut rng).is_err());

    // Physical separation violation forged on reconstruction also rejected (digest + location check).
    let mut moved_share = shares_2_3[..2].to_vec();
    moved_share[1].location.host_device_id = moved_share[0].location.host_device_id.clone();
    assert!(reconstruct_secret_shamir(&moved_share).is_err());
}

#[test]
fn offline_validation_requires_explicit_now_ts_and_allows_rnp_asn1916_per_pop() {
    let (mut committee, _) = build_valid_20_seat_committee(9);
    let now_ts = committee.activation_ts + 60;

    // 1. Explicit now_ts == 0 or before activation_ts MUST fail offline validation.
    assert!(matches!(
        committee.validate_at(0),
        Err(FederationError::ProtocolInvariant(_))
    ));
    assert!(matches!(
        committee.validate_at(committee.activation_ts - 1),
        Err(FederationError::ProtocolInvariant(_))
    ));
    committee
        .validate_at(now_ts)
        .expect("validate_at(now_ts >= activation_ts) passes");

    // 2. Strict offline validation requires signed (issued_ts, expires_ts) windows on all attestations.
    assert!(matches!(
        committee.validate_offline_at(now_ts),
        Err(FederationError::ProtocolInvariant(_))
    ));
    let s0 = &committee.seats[0];
    assert!(matches!(
        s0.anti_sybil.validate_seat_offline(
            committee.epoch,
            s0.guardian.frost_identifier,
            &s0.guardian.node_id,
            s0.macro_region,
            &s0.guardian.ed25519_public_key_hex,
            now_ts,
        ),
        Err(FederationError::ProtocolInvariant(_))
    ));

    // Re-sign all attestations with an explicit validity window covering `now_ts`.
    let issued_ts = committee.published_ts;
    let expires_ts = committee.activation_ts + 86_400;
    for seat in &mut committee.seats {
        let frost_id = seat.guardian.frost_identifier;
        let att1_sk = SigningKey::from_bytes(&[u8::try_from(frost_id + 100).expect("u8"); 32]);
        let att2_sk = SigningKey::from_bytes(&[u8::try_from(frost_id + 150).expect("u8"); 32]);
        seat.anti_sybil.regional_attestations = vec![
            RegionalAttestation::sign_with_window(
                committee.epoch,
                frost_id,
                &seat.guardian.node_id,
                seat.macro_region,
                &seat.anti_sybil.entity_cnpj,
                format!("attester-{}-a-{frost_id}", seat.macro_region.as_str()),
                issued_ts,
                expires_ts,
                &att1_sk,
            )
            .expect("sign window 1"),
            RegionalAttestation::sign_with_window(
                committee.epoch,
                frost_id,
                &seat.guardian.node_id,
                seat.macro_region,
                &seat.anti_sybil.entity_cnpj,
                format!("attester-{}-b-{frost_id}", seat.macro_region.as_str()),
                issued_ts,
                expires_ts,
                &att2_sk,
            )
            .expect("sign window 2"),
        ];
    }

    committee
        .validate_offline_at(now_ts)
        .expect("offline validation with explicit now_ts inside window passes");
    let s0 = &committee.seats[0];
    s0.anti_sybil
        .validate_seat_offline(
            committee.epoch,
            s0.guardian.frost_identifier,
            &s0.guardian.node_id,
            s0.macro_region,
            &s0.guardian.ed25519_public_key_hex,
            now_ts,
        )
        .expect("seat offline validation passes inside window");
    // Expired attestation at now_ts > expires_ts MUST fail.
    assert!(matches!(
        committee.validate_offline_at(expires_ts + 1),
        Err(FederationError::ProtocolInvariant(_))
    ));
    // Tampering with expires_ts breaks signature verification.
    let mut tampered = committee.clone();
    tampered.seats[0].anti_sybil.regional_attestations[0].expires_ts = Some(expires_ts + 9_999);
    assert!(tampered.validate_offline_at(now_ts).is_err());

    // 3. RNP (ASN 1916) uniqueness:
    // Multiple InteriorUniversity seats may use ASN 1916 with distinct (asn, rnp_pop_id) and cnpj_root_8.
    let mut rnp_ok = committee.clone();
    rnp_ok.seats[2].anti_sybil.asns =
        vec![SybilAffiliationRecord::current_rnp_pop("AS1916", "pop-pa-santarem")];
    rnp_ok.seats[6].anti_sybil.asns =
        vec![SybilAffiliationRecord::current("AS1916:pop-pe-caruaru")];
    rnp_ok.seats[10].anti_sybil.asns =
        vec![SybilAffiliationRecord::current_rnp_pop("1916", "pop-go-jatai")];
    rnp_ok
        .validate_offline_at(now_ts)
        .expect("RNP ASN 1916 with distinct (asn, rnp_pop_id) and cnpj_root_8 must be allowed");

    // Bare AS1916 without rnp_pop_id MUST be rejected.
    let mut rnp_bare = committee.clone();
    rnp_bare.seats[2].anti_sybil.asns = vec![SybilAffiliationRecord::current("AS1916")];
    assert!(matches!(
        rnp_bare.validate_offline_at(now_ts),
        Err(FederationError::ProtocolInvariant(_))
    ));

    // Shared (AS1916, rnp_pop_id) across two seats MUST be rejected.
    let mut rnp_dup_pop = rnp_ok.clone();
    rnp_dup_pop.seats[6].anti_sybil.asns =
        vec![SybilAffiliationRecord::current_rnp_pop("AS1916", "pop-pa-santarem")];
    assert!(matches!(
        rnp_dup_pop.validate_offline_at(now_ts),
        Err(FederationError::ProtocolInvariant(_))
    ));

    // Non-1916 ASN attempting rnp_pop_id sharding MUST be rejected.
    let mut non_rnp_pop = committee.clone();
    non_rnp_pop.seats[2].anti_sybil.asns =
        vec![SybilAffiliationRecord::current_rnp_pop("AS260099", "pop-fake")];
    assert!(matches!(
        non_rnp_pop.validate_offline_at(now_ts),
        Err(FederationError::ProtocolInvariant(_))
    ));
}
