//! Integration tests for `capiba-federation::custody`: 2PC persistence, keyed HMAC-SHA256
//! verification, anti-replay under `rollback_r0`, and escrowed `CounterInductiveReopen`.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use capiba_core::sha256::sha256_hex;
use capiba_federation::{
    AllostaticCareLedger,
    custody::{
        CEREMONY_ATTEMPTS, CONTROL_TAPE, CustodyError, CustodyLedger, ceremony_attempt_key,
    },
};
use redb::{Database, Durability, ReadableTable};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDb {
    dir: PathBuf,
    db_path: PathBuf,
}

impl TempDb {
    fn new(label: &str) -> Self {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "capiba-custody-{label}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create test temp dir");
        let db_path = dir.join("custody.redb");
        Self { dir, db_path }
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn bitemporal_order_crash_reopen_and_chain_verification() {
    let tmp = TempDb::new("bitemporal");
    {
        let ledger =
            CustodyLedger::open_with_key(&tmp.db_path, [0x5A_u8; 32]).expect("open ledger");
        assert!(matches!(
            ledger.append_control(200, 100, b"backdated"),
            Err(CustodyError::InvalidBitemporalOrder {
                valid_ts: 200,
                tx_ts: 100
            })
        ));
        let c1 = ledger
            .append_control(100, 110, b"telos-step-1")
            .expect("c1");
        let c2 = ledger
            .append_control(120, 125, b"telos-step-2")
            .expect("c2");
        assert_eq!(c2.prev_seq, c1.seq);
        assert_eq!(c2.prev_hash, c1.seal_hash);

        let w1 = ledger
            .append_contingency(120, 130, b"world-observation-1")
            .expect("w1");
        assert_eq!(w1.seq, 1);
    }

    // Reopen fresh instance simulating crash recovery / process restart.
    let reopened = CustodyLedger::open_with_key(&tmp.db_path, [0x5A_u8; 32]).expect("reopen");
    let heads = reopened.verify_full_chain().expect("full chain verified");
    assert_eq!(heads.control_total_sealed, 2);
    assert_eq!(heads.contingency_total_sealed, 1);
    let rec2 = reopened.read_control(2).expect("read control 2");
    assert_eq!(rec2.payload, b"telos-step-2");
}

#[test]
fn bit_rot_in_storage_is_caught_on_every_read_and_full_walk() {
    let tmp = TempDb::new("bitrot");
    {
        let ledger = CustodyLedger::open_with_key(&tmp.db_path, [0x5A_u8; 32]).expect("open");
        ledger
            .append_control(10, 10, b"critical-seal")
            .expect("append");
    }

    // Flip one byte inside stored CONTROL_TAPE record 1 directly via raw redb write.
    {
        let raw_db = Database::open(&tmp.db_path).expect("raw redb open");
        let mut wtx = raw_db.begin_write().expect("begin write");
        wtx.set_durability(Durability::Immediate);
        {
            let mut tbl = wtx.open_table(CONTROL_TAPE).expect("open control");
            let mut corrupted = tbl
                .get(1)
                .expect("get")
                .map(|g| g.value().to_vec())
                .expect("record 1 exists");
            let last_payload_byte = corrupted.len() - 33;
            corrupted[last_payload_byte] ^= 0x01;
            tbl.insert(1, corrupted.as_slice())
                .expect("overwrite corrupted");
        }
        wtx.commit().expect("commit corrupted payload");
    }

    let ledger =
        CustodyLedger::open_with_key(&tmp.db_path, [0x5A_u8; 32]).expect("reopen ledger");
    assert!(matches!(
        ledger.read_control(1),
        Err(CustodyError::IntegrityCorruption(_))
    ));
    assert!(matches!(
        ledger.verify_full_chain(),
        Err(CustodyError::IntegrityCorruption(_))
    ));
}

#[test]
fn rollback_r0_preserves_spent_ucans_refused_r2_and_immutable_seals() {
    let tmp = TempDb::new("rollback");
    let ledger = CustodyLedger::open_with_key(&tmp.db_path, [0x5A_u8; 32]).expect("open");

    let c1 = ledger
        .append_control(10, 10, b"pre-snapshot-control")
        .expect("c1");
    let _w1 = ledger
        .append_contingency(10, 12, b"pre-snapshot-world")
        .expect("w1");
    ledger.create_r0_snapshot(1).expect("snapshot 1");

    // Post-snapshot events: spend a linear UCAN, record peaceful refusal, append control 2.
    let ucan = [0xAA_u8; 32];
    let peer = [0xBB_u8; 32];
    ledger.consume_ucan(&ucan).expect("first consume");
    assert!(matches!(
        ledger.consume_ucan(&ucan),
        Err(CustodyError::ReplayRejected(_))
    ));
    ledger.refuse_r2_target(&peer).expect("record refusal");
    let _c2 = ledger
        .append_control(20, 22, b"post-snapshot-control")
        .expect("c2");

    // Rewind operational heads to snapshot 1 (`R0`).
    let rewound = ledger.rollback_r0(1).expect("rollback r0");
    assert_eq!(rewound.control_active_seq, 1);
    assert_eq!(rewound.control_total_sealed, 2);

    // Anti-replay MUST remain active across R0 rollback, and R2 refusal must persist.
    assert!(ledger.is_ucan_spent(&ucan).expect("spent query"));
    assert!(matches!(
        ledger.consume_ucan(&ucan),
        Err(CustodyError::ReplayRejected(_))
    ));
    assert!(ledger.is_r2_refused(&peer).expect("r2 refused query"));

    // Subsequent control append forks cleanly off snapshot 1 (`c1`), preserving `c2` intact.
    let c3 = ledger
        .append_control(25, 30, b"post-rollback-branch")
        .expect("c3");
    assert_eq!(c3.seq, 3);
    assert_eq!(c3.prev_seq, c1.seq);
    assert_eq!(c3.prev_hash, c1.seal_hash);

    let verified = ledger.verify_full_chain().expect("full DAG intact");
    assert_eq!(verified.control_total_sealed, 3);
    assert_eq!(verified.control_active_seq, 3);
}

#[test]
fn counter_inductive_reopen_requires_positive_escrow_and_intact_prior_seal() {
    let tmp = TempDb::new("reopen");
    {
        let ledger = CustodyLedger::open_with_key(&tmp.db_path, [0x5A_u8; 32]).expect("open");
        let c1 = ledger
            .append_control(10, 15, b"initial-frame")
            .expect("c1");

        assert_eq!(
            ledger.append_counter_inductive_reopen(20, 25, 0, c1.seq, b"free-reopen"),
            Err(CustodyError::ZeroEscrow)
        );
        assert!(matches!(
            ledger.append_counter_inductive_reopen(30, 25, 100, c1.seq, b"bad-time"),
            Err(CustodyError::InvalidBitemporalOrder {
                valid_ts: 30,
                tx_ts: 25
            })
        ));

        let reopen = ledger
            .append_counter_inductive_reopen(
                20,
                25,
                500,
                c1.seq,
                b"add unobserved sensor class",
            )
            .expect("valid reopen");
        assert_eq!(reopen.seq, 1);
        assert_eq!(reopen.escrow_deposit, 500);
        assert_eq!(reopen.prior_control_hash, c1.seal_hash);
    }

    let reopened =
        CustodyLedger::open_with_key(&tmp.db_path, [0x5A_u8; 32]).expect("reopen db");
    let heads = reopened.verify_full_chain().expect("verify full chain");
    assert_eq!(heads.reopen_total, 1);
    let entry = reopened.read_reopen(1).expect("read reopen 1");
    assert_eq!(entry.rationale, b"add unobserved sensor class");
}

#[test]
fn hot_unrefuse_and_monotonic_delegation_seq_survive_reopen_and_rollback() {
    let tmp = TempDb::new("deleg_unrefuse");
    let target = [0x42_u8; 32];
    let sovereign = [0x11_u8; 32];
    let ucan = [0x77_u8; 32];
    {
        let ledger = CustodyLedger::open_with_key(&tmp.db_path, [0x5A_u8; 32]).expect("open");
        let _ = ledger.append_control(10, 10, b"seed").expect("seed");
        ledger.create_r0_snapshot(1).expect("snap");
        ledger.consume_ucan(&ucan).expect("spend ucan");

        ledger.refuse_r2_target(&target).expect("refuse target");
        assert!(ledger.is_r2_refused(&target).expect("query refused"));
        assert!(ledger.unrefuse_r2_target(&target).expect("hot unrefuse"));
        assert!(!ledger.unrefuse_r2_target(&target).expect("idempotent second unrefuse"));
        assert!(!ledger.is_r2_refused(&target).expect("target cleared"));

        assert_eq!(ledger.delegation_seq(&sovereign).expect("seq 0"), 0);
        ledger.advance_delegation_seq(&sovereign, 1).expect("seq 1");
        assert!(matches!(
            ledger.advance_delegation_seq(&sovereign, 1),
            Err(CustodyError::ReplayRejected(_))
        ));
        ledger.advance_delegation_seq(&sovereign, 4).expect("seq 4");

        // R0 rollback preserves delegation_seq and SPENT_UCANS.
        let _ = ledger.rollback_r0(1).expect("rollback");
        assert_eq!(ledger.delegation_seq(&sovereign).expect("seq kept"), 4);
        assert!(ledger.is_ucan_spent(&ucan).expect("ucan kept"));
    }

    let reopened = CustodyLedger::open_with_key(&tmp.db_path, [0x5A_u8; 32]).expect("reopen");
    let _ = reopened
        .verify_full_chain()
        .expect("full chain verified");
    assert_eq!(reopened.delegation_seq(&sovereign).expect("seq persisted"), 4);
    assert!(matches!(
        reopened.advance_delegation_seq(&sovereign, 3),
        Err(CustodyError::ReplayRejected(_))
    ));
}

#[test]
fn keyed_hmac_rejects_opening_or_reading_under_wrong_mac_key() {
    let tmp = TempDb::new("wrong_key");
    let key_a = [0xAA_u8; 32];
    let key_b = [0xBB_u8; 32];
    {
        let ledger =
            CustodyLedger::open_with_key(&tmp.db_path, key_a).expect("open with key A");
        let _ = ledger
            .append_control(10, 10, b"authenticated-seal")
            .expect("append");
        assert_eq!(
            ledger
                .verify_full_chain()
                .expect("chain ok")
                .control_total_sealed,
            1
        );
    }
    assert!(matches!(
        CustodyLedger::open_with_key(&tmp.db_path, key_b),
        Err(CustodyError::IntegrityCorruption(_))
    ));
    let reopened =
        CustodyLedger::open_with_key(&tmp.db_path, key_a).expect("reopen with key A");
    assert_eq!(
        reopened.read_control(1).expect("read").payload,
        b"authenticated-seal"
    );
}

#[test]
fn ceremony_attempts_persist_across_reopen_and_reject_stale_replay() {
    let tmp = TempDb::new("ceremony_attempts");
    let key = ceremony_attempt_key(&[0x12_u8; 32], &[0x34_u8; 32]);
    let other_key = ceremony_attempt_key(&[0x12_u8; 32], &[0x35_u8; 32]);

    {
        let ledger = CustodyLedger::open_with_key(&tmp.db_path, [0x5A_u8; 32]).expect("open");
        assert_eq!(ledger.get_ceremony_attempt(&key).expect("init 0"), 0);
        assert_eq!(ledger.increment_ceremony_attempt(&key).expect("inc 1"), 1);
        assert_eq!(ledger.increment_ceremony_attempt(&key).expect("inc 2"), 2);
        assert_eq!(
            ledger.advance_ceremony_attempt(&key, 5).expect("adv 5"),
            5
        );
        assert!(matches!(
            ledger.advance_ceremony_attempt(&key, 5),
            Err(CustodyError::ReplayRejected(_))
        ));
        assert!(matches!(
            ledger.advance_ceremony_attempt(&key, 3),
            Err(CustodyError::ReplayRejected(_))
        ));
        assert_eq!(ledger.get_ceremony_attempt(&other_key).expect("other 0"), 0);
    }

    // Simulate process restart and verify durable attempt survives and advances cleanly.
    {
        let reopened =
            CustodyLedger::open_with_key(&tmp.db_path, [0x5A_u8; 32]).expect("reopen");
        assert_eq!(reopened.get_ceremony_attempt(&key).expect("persisted 5"), 5);
        assert_eq!(reopened.increment_ceremony_attempt(&key).expect("inc 6"), 6);
        let _ = reopened.verify_full_chain().expect("full chain valid");
    }

    // Corrupt stored CEREMONY_ATTEMPTS HMAC tag and verify detection.
    {
        let raw_db = Database::open(&tmp.db_path).expect("raw redb open");
        let mut wtx = raw_db.begin_write().expect("begin write");
        wtx.set_durability(Durability::Immediate);
        {
            let mut tbl = wtx.open_table(CEREMONY_ATTEMPTS).expect("open table");
            let mut val = *tbl.get(&key).expect("get").expect("exists").value();
            val[39] ^= 0x80;
            tbl.insert(&key, &val).expect("corrupt");
        }
        wtx.commit().expect("commit corruption");
    }

    let corrupted = CustodyLedger::open_with_key(&tmp.db_path, [0x5A_u8; 32]).expect("reopen");
    assert!(matches!(
        corrupted.get_ceremony_attempt(&key),
        Err(CustodyError::IntegrityCorruption(_))
    ));
    assert!(matches!(
        corrupted.verify_full_chain(),
        Err(CustodyError::IntegrityCorruption(_))
    ));
}

#[test]
fn snapshot_verified_to_produces_atomic_sha256_receipt_and_rejects_corrupt_db() {
    let tmp = TempDb::new("snapshot");
    let mac_key = [0x5A_u8; 32];
    let attempt_key = ceremony_attempt_key(&[0xAA_u8; 32], &[0xBB_u8; 32]);
    let backup_path = tmp.dir.join("backups").join("custody.verified.redb");

    let ledger = CustodyLedger::open_with_key(&tmp.db_path, mac_key).expect("open");
    let c1 = ledger.append_control(10, 12, b"ctrl-1").expect("c1");
    let w1 = ledger.append_contingency(11, 12, b"world-1").expect("w1");
    ledger.consume_ucan(&[0xCC_u8; 32]).expect("ucan");
    assert_eq!(ledger.increment_ceremony_attempt(&attempt_key).expect("inc"), 1);

    // Reject snapshotting onto the live database path.
    assert!(matches!(
        ledger.snapshot_verified_to(&tmp.db_path),
        Err(CustodyError::Storage(_))
    ));

    let receipt = ledger
        .snapshot_verified_to(&backup_path)
        .expect("verified snapshot");
    let backup_bytes = fs::read(&backup_path).expect("read backup");
    assert_eq!(receipt.sha256_hex, sha256_hex(&backup_bytes));
    assert_eq!(
        receipt.byte_size,
        u64::try_from(backup_bytes.len()).expect("len u64")
    );
    assert_eq!(receipt.heads.control_active_seq, 1);
    assert_eq!(receipt.heads.contingency_active_seq, 1);
    assert_eq!(receipt.control_tip_hash_hex, hex::encode(c1.seal_hash));
    assert_eq!(receipt.contingency_tip_hash_hex, hex::encode(w1.seal_hash));

    // Open the snapshot as an independent CustodyLedger and verify full chain + records.
    let restored = CustodyLedger::open_with_key(&backup_path, mac_key).expect("open snapshot");
    let restored_heads = restored.verify_full_chain().expect("snapshot chain ok");
    assert_eq!(restored_heads, receipt.heads);
    assert_eq!(restored.read_control(1).expect("c1").payload, b"ctrl-1");
    assert_eq!(
        restored.get_ceremony_attempt(&attempt_key).expect("attempt"),
        1
    );
    assert!(restored.is_ucan_spent(&[0xCC_u8; 32]).expect("ucan spent"));
    drop(ledger);

    // Corrupt live DB and verify snapshot_verified_to refuses to produce a backup.
    {
        let raw_db = Database::open(&tmp.db_path).expect("raw redb");
        let mut wtx = raw_db.begin_write().expect("wtx");
        wtx.set_durability(Durability::Immediate);
        {
            let mut tbl = wtx.open_table(CONTROL_TAPE).expect("tbl");
            let mut rec = tbl.get(1).expect("get").expect("exists").value().to_vec();
            rec[0] ^= 0xFF;
            tbl.insert(1, rec.as_slice()).expect("corrupt");
        }
        wtx.commit().expect("commit");
    }

    let corrupt_ledger = CustodyLedger::open_with_key(&tmp.db_path, mac_key).expect("reopen");
    let refused_backup = tmp.dir.join("backups").join("should_not_exist.redb");
    assert!(matches!(
        corrupt_ledger.snapshot_verified_to(&refused_backup),
        Err(CustodyError::IntegrityCorruption(_))
    ));
    assert!(!refused_backup.exists());
}

#[test]
fn reopen_rejects_empty_rationale_causal_reversal_and_escalates_per_seal_escrow() {
    let tmp = TempDb::new("reopen_guards");
    let ledger = CustodyLedger::open_with_key(&tmp.db_path, [0x5B_u8; 32]).expect("open");
    let c1 = ledger.append_control(100, 120, b"seal-1").expect("c1");
    let c2 = ledger.append_control(150, 160, b"seal-2").expect("c2");

    assert_eq!(
        ledger.append_counter_inductive_reopen(130, 140, 1, c1.seq, b""),
        Err(CustodyError::EmptyRationale)
    );
    assert_eq!(
        ledger.append_counter_inductive_reopen(130, 140, 1, c1.seq, b"  \t\n "),
        Err(CustodyError::EmptyRationale)
    );

    assert_eq!(
        ledger.append_counter_inductive_reopen(99, 140, 1, c1.seq, b"valid-too-early"),
        Err(CustodyError::ReopenPrecedesPriorSeal {
            valid_ts: 99,
            tx_ts: 140,
            prior_valid_ts: c1.valid_ts,
            prior_tx_ts: c1.tx_ts,
        })
    );
    assert_eq!(
        ledger.append_counter_inductive_reopen(105, 119, 1, c1.seq, b"tx-too-early"),
        Err(CustodyError::ReopenPrecedesPriorSeal {
            valid_ts: 105,
            tx_ts: 119,
            prior_valid_ts: c1.valid_ts,
            prior_tx_ts: c1.tx_ts,
        })
    );

    assert_eq!(ledger.next_min_escrow_for_control_seq(c1.seq).expect("min"), 1);
    let r1 = ledger
        .append_counter_inductive_reopen(120, 125, 1, c1.seq, b"first-reopen")
        .expect("r1");
    assert_eq!(ledger.next_min_escrow_for_control_seq(c1.seq).expect("min"), 2);
    assert_eq!(
        ledger.append_counter_inductive_reopen(125, 130, 1, c1.seq, b"second-underpaid"),
        Err(CustodyError::InsufficientReopenEscrow {
            required: 2,
            provided: 1,
        })
    );
    let r2 = ledger
        .append_counter_inductive_reopen(125, 130, 2, c1.seq, b"second-paid")
        .expect("r2");
    assert_eq!(ledger.next_min_escrow_for_control_seq(c1.seq).expect("min"), 4);

    // Distinct seal c2 still starts at escrow floor 1.
    assert_eq!(ledger.next_min_escrow_for_control_seq(c2.seq).expect("min c2"), 1);
    let r3 = ledger
        .append_counter_inductive_reopen(155, 165, 1, c2.seq, b"other-seal")
        .expect("r3 on c2");

    assert_eq!(
        ledger.reopen_seqs_for_control_seq(c1.seq).expect("seqs c1"),
        vec![r1.seq, r2.seq]
    );
    assert_eq!(
        ledger.reopen_seqs_for_control_seq(c2.seq).expect("seqs c2"),
        vec![r3.seq]
    );
}

#[test]
fn care_ledger_bulk_load_roundtrips_all_persisted_keys() {
    let tmp = TempDb::new("care_bulk");
    let ledger = CustodyLedger::open_with_key(&tmp.db_path, [0x5C_u8; 32]).expect("open");

    let mut l_default = AllostaticCareLedger::new(1_000_000);
    l_default
        .record_shift_wear_and_persist(&ledger, "default", 300_000, 200_000)
        .expect("persist default");

    let mut l_team_b = AllostaticCareLedger::new(1_000_000);
    l_team_b
        .record_shift_wear_and_persist(&ledger, "team-b", 900_000, 200_000)
        .expect("persist team-b");

    let raw = ledger.list_all_care_ledger_bytes().expect("list raw");
    assert_eq!(raw.len(), 2);

    let loaded = AllostaticCareLedger::load_all_from_custody(&ledger).expect("load all");
    assert_eq!(loaded.len(), 2);
    assert!(!loaded["default"].vital_floor_breached(200_000));
    assert!(loaded["team-b"].vital_floor_breached(200_000));
}
