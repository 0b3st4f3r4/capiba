namespace CapibaSpec

/-- Trust tiers allowed or rejected when sealing a PQC `dispatch-pack` envelope. -/
inductive DispatchTrustTier
  | corroborated
  | alertReady
  | dispatched
  | retracted
  | flaggedAnomaly
  deriving DecidableEq, Repr

/-- Canonical payload components covered by the `dispatch-pack` PQC manifest. -/
structure DispatchPackBody where
  oficioMarkdown : String
  legalPacks : List String
  contextualEvidencePack : String
  structuralLoad : String
  topLegislators : String
  directDispatchTargets : String
  generatedAt : Nat
  deriving DecidableEq, Repr

/-- Full `dispatch-pack` envelope binding trust tier, metadata, and manifest digest. -/
structure DispatchPackEnvelope where
  signalId : Nat
  trustTier : DispatchTrustTier
  body : DispatchPackBody
  checkpointId : Option Nat
  merkleRoot : Option String
  manifestDigest : Nat
  deriving DecidableEq, Repr

def dispatchPackAdmissible (env : DispatchPackEnvelope) : Bool :=
  env.trustTier != .retracted &&
  env.trustTier != .flaggedAnomaly &&
  env.body.legalPacks.length == 4 &&
  env.checkpointId.isSome &&
  env.merkleRoot.isSome

def verifyDispatchPackEnvelope (H : DispatchPackBody → Nat) (env : DispatchPackEnvelope)
    (pqcSigValid : Bool) : Bool :=
  dispatchPackAdmissible env && pqcSigValid && (H env.body == env.manifestDigest)

/-- Tampering with `oficioMarkdown`, `legalPacks`, or any attachment invalidates the PQC envelope. -/
theorem dispatch_pack_tamper_rejected (H : DispatchPackBody → Nat)
    (hCollFree : ∀ b1 b2, H b1 = H b2 → b1 = b2)
    (env env' : DispatchPackEnvelope) (pqcSigValid : Bool)
    (hValid : verifyDispatchPackEnvelope H env pqcSigValid = true)
    (hSameDigest : env'.manifestDigest = env.manifestDigest)
    (hTamper :
      env'.body.oficioMarkdown ≠ env.body.oficioMarkdown ∨
      env'.body.legalPacks ≠ env.body.legalPacks ∨
      env'.body.contextualEvidencePack ≠ env.body.contextualEvidencePack ∨
      env'.body.structuralLoad ≠ env.body.structuralLoad ∨
      env'.body.topLegislators ≠ env.body.topLegislators ∨
      env'.body.directDispatchTargets ≠ env.body.directDispatchTargets ∨
      env'.body.generatedAt ≠ env.body.generatedAt) :
    verifyDispatchPackEnvelope H env' pqcSigValid = false := by
  unfold verifyDispatchPackEnvelope at hValid ⊢
  simp only [Bool.and_eq_true, beq_iff_eq] at hValid
  have hBodyNe : env'.body ≠ env.body := by
    intro hEq
    rcases hTamper with h | h | h | h | h | h | h <;> apply h <;> simp [hEq]
  have hHashNe : H env'.body ≠ env'.manifestDigest := by
    intro hHeq
    rw [hSameDigest, ← hValid.2] at hHeq
    exact hBodyNe (hCollFree _ _ hHeq)
  simp [hHashNe]

theorem dispatch_pack_rejects_retracted_or_anomaly (H : DispatchPackBody → Nat)
    (env : DispatchPackEnvelope) (pqcSigValid : Bool)
    (hBad : env.trustTier = .retracted ∨ env.trustTier = .flaggedAnomaly) :
    verifyDispatchPackEnvelope H env pqcSigValid = false := by
  rcases hBad with h | h <;> simp [verifyDispatchPackEnvelope, dispatchPackAdmissible, h]

/-- Merkle preimage with explicit domain separation: `0x00` for leaves, `0x01` for internal nodes. -/
def merkleLeafPreimage (h : ByteArray) : ByteArray :=
  ByteArray.mk #[0x00] ++ h

def merkleInnerPreimage (l r : ByteArray) : ByteArray :=
  ByteArray.mk #[0x01] ++ l ++ r

theorem merkle_domain_separation (h l r : ByteArray) :
    merkleLeafPreimage h ≠ merkleInnerPreimage l r := by
  intro heq
  have hHead := congrArg (fun ba => ba.data.toList.head?) heq
  simp [merkleLeafPreimage, merkleInnerPreimage, ByteArray.data_append] at hHead

def merkleLeafHash (H : ByteArray → ByteArray) (leaf : ByteArray) : ByteArray :=
  H (merkleLeafPreimage leaf)

def merkleInnerHash (H : ByteArray → ByteArray) (l r : ByteArray) : ByteArray :=
  H (merkleInnerPreimage l r)

/-- Pairwise Merkle layer promoting an odd trailing node without duplicating it. -/
def merkleLayer (H : ByteArray → ByteArray) : List ByteArray → List ByteArray
  | [] => []
  | [x] => [x]
  | l :: r :: rest => merkleInnerHash H l r :: merkleLayer H rest

def merkleRootAux (H : ByteArray → ByteArray) : Nat → List ByteArray → ByteArray
  | 0, xs => xs.headD (H (merkleLeafPreimage ByteArray.empty))
  | _ + 1, [] => H (merkleLeafPreimage ByteArray.empty)
  | _ + 1, [x] => x
  | fuel + 1, xs => merkleRootAux H fuel (merkleLayer H xs)

def computeMerkleRoot (H : ByteArray → ByteArray) (leaves : List ByteArray) : ByteArray :=
  let hashedLeaves := leaves.map (merkleLeafHash H)
  merkleRootAux H hashedLeaves.length hashedLeaves

/-- Merkle custody commitment binding root hash, exact leaf count, and full checkpoint verification. -/
structure MerkleCustody where
  root : ByteArray
  entryCount : Nat
  fullCheckpointsVerified : Bool
  deriving DecidableEq

def verifyMerkleCustody (H : ByteArray → ByteArray) (leaves : List ByteArray)
    (c : MerkleCustody) : Bool :=
  c.fullCheckpointsVerified && leaves.length == c.entryCount && computeMerkleRoot H leaves == c.root

private theorem byteArray_ext_toList {a b : ByteArray}
    (h : a.data.toList = b.data.toList) : a = b := by
  rcases a with ⟨⟨la⟩⟩
  rcases b with ⟨⟨lb⟩⟩
  have hEq : la = lb := h
  subst hEq
  rfl

private theorem merkleInnerPreimage_inj_right {l r1 r2 : ByteArray}
    (h : merkleInnerPreimage l r1 = merkleInnerPreimage l r2) : r1 = r2 := by
  have hList := congrArg (fun ba => ba.data.toList) h
  simp only [merkleInnerPreimage, ByteArray.data_append, Array.toList_append, List.append_assoc] at hList
  have hDrop := List.append_cancel_left (List.append_cancel_left hList)
  exact byteArray_ext_toList hDrop

/-- Odd-leaf promotion + domain separation + exact entry count prevent `[A,B,C]` vs `[A,B,C,C]` collisions. -/
theorem merkle_odd_leaf_distinct (H : ByteArray → ByteArray)
    (hCollFree : ∀ x y, H x = H y → x = y) (a b c : ByteArray) :
    computeMerkleRoot H [a, b, c] ≠ computeMerkleRoot H [a, b, c, c] ∧
    ∀ mc : MerkleCustody,
      ¬ (verifyMerkleCustody H [a, b, c] mc = true ∧
         verifyMerkleCustody H [a, b, c, c] mc = true) := by
  have hRootNe : computeMerkleRoot H [a, b, c] ≠ computeMerkleRoot H [a, b, c, c] := by
    intro hEq
    dsimp [computeMerkleRoot, merkleRootAux, merkleLayer, merkleInnerHash, merkleLeafHash] at hEq
    have hPre := hCollFree _ _ hEq
    have hRight := merkleInnerPreimage_inj_right hPre
    have hLeafPre := hCollFree _ _ hRight
    exact merkle_domain_separation c (H (merkleLeafPreimage c)) (H (merkleLeafPreimage c)) hLeafPre
  refine ⟨hRootNe, ?_⟩
  intro mc ⟨h3, h4⟩
  simp [verifyMerkleCustody] at h3 h4
  omega

/-- Temporal `vault:v2` custody seal requiring valid author Ed25519 signature and independent external anchor. -/
structure VaultCustodyV2 where
  evidenceSha256 : String
  sealingPubkeyHex : String
  sealingSignatureHex : String
  authorSigVerified : Bool
  pqcReceiptVerified : Bool
  externallyAnchored : Bool
  independentWitnessAnchor : Bool
  blinded : Bool
  territoryId : Option String
  territoryCommitment : Option String
  sealSaltHex : Option String
  validTs : Nat
  txTs : Nat
  deriving DecidableEq, Repr

def vaultV2Valid (v : VaultCustodyV2) : Bool :=
  v.sealingPubkeyHex != "" &&
  v.sealingSignatureHex != "" &&
  v.authorSigVerified &&
  v.pqcReceiptVerified &&
  v.externallyAnchored &&
  v.independentWitnessAnchor &&
  v.validTs ≤ v.txTs &&
  (!v.blinded || (v.territoryId.isNone && v.territoryCommitment.isSome && v.sealSaltHex.isSome))

theorem vault_v2_requires_author_sig (v : VaultCustodyV2)
    (h : vaultV2Valid v = true) :
    v.authorSigVerified = true ∧
    v.sealingSignatureHex ≠ "" ∧
    v.externallyAnchored = true ∧
    v.independentWitnessAnchor = true ∧
    v.validTs ≤ v.txTs ∧
    (v.blinded = true → v.territoryId = none) := by
  unfold vaultV2Valid at h
  simp only [Bool.and_eq_true, Bool.or_eq_true, Bool.not_eq_true', bne_iff_ne, ne_eq,
    decide_eq_true_eq, Option.isNone_iff_eq_none] at h
  rcases h with ⟨⟨⟨⟨⟨⟨⟨_, hSigHex⟩, hSig⟩, _⟩, hExt⟩, hInd⟩, hTs⟩, hBlind⟩
  refine ⟨hSig, hSigHex, hExt, hInd, hTs, ?_⟩
  intro hb
  rcases hBlind with hFalse | ⟨⟨hNone, _⟩, _⟩
  · rw [hb] at hFalse; contradiction
  · exact hNone

theorem vault_v2_rejects_missing_sig_or_self_anchor (v : VaultCustodyV2)
    (hBad : v.authorSigVerified = false ∨ v.sealingSignatureHex = "" ∨ v.independentWitnessAnchor = false) :
    vaultV2Valid v = false := by
  rw [Bool.eq_false_iff]
  intro hOk
  have hReq := vault_v2_requires_author_sig v hOk
  rcases hBad with h | h | h
  · rw [h] at hReq; exact Bool.false_ne_true hReq.1
  · exact hReq.2.1 h
  · rw [h] at hReq; exact Bool.false_ne_true hReq.2.2.2.1

/-- Required critical persistence artifacts for continuous WORM replication. -/
def requiredWormArtifacts : List String :=
  ["capiba_custody.redb", "merkle_anchors.jsonl", "capiba_identity.db"]

structure WormBackupCoverage where
  replicatedArtifacts : List String
  continuousReplication : Bool
  objectLockWormEnabled : Bool
  deriving DecidableEq, Repr

def wormBackupCompliant (cfg : WormBackupCoverage) : Bool :=
  cfg.continuousReplication &&
  cfg.objectLockWormEnabled &&
  requiredWormArtifacts.all (fun a => cfg.replicatedArtifacts.contains a)

theorem worm_backup_covers_critical_artifacts (cfg : WormBackupCoverage)
    (h : wormBackupCompliant cfg = true) :
    "capiba_custody.redb" ∈ cfg.replicatedArtifacts ∧
    "merkle_anchors.jsonl" ∈ cfg.replicatedArtifacts ∧
    "capiba_identity.db" ∈ cfg.replicatedArtifacts ∧
    cfg.continuousReplication = true ∧
    cfg.objectLockWormEnabled = true := by
  unfold wormBackupCompliant requiredWormArtifacts at h
  simp only [Bool.and_eq_true, List.all_cons, List.all_nil, Bool.and_true,
    List.contains_eq_mem, decide_eq_true_eq] at h
  rcases h with ⟨⟨hCont, hWorm⟩, ⟨hRedb, hMerkle, hId⟩⟩
  exact ⟨hRedb, hMerkle, hId, hCont, hWorm⟩

theorem worm_backup_rejects_missing_artifact (cfg : WormBackupCoverage)
    (hMiss :
      "capiba_custody.redb" ∉ cfg.replicatedArtifacts ∨
      "merkle_anchors.jsonl" ∉ cfg.replicatedArtifacts ∨
      "capiba_identity.db" ∉ cfg.replicatedArtifacts) :
    wormBackupCompliant cfg = false := by
  rw [Bool.eq_false_iff]
  intro hOk
  have hCov := worm_backup_covers_critical_artifacts cfg hOk
  rcases hMiss with h | h | h
  · exact h hCov.1
  · exact h hCov.2.1
  · exact h hCov.2.2.1

end CapibaSpec
