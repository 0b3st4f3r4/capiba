//! Pre-decisional Filter I paraconsistent conflict and gap containers (`#![no_std]`).
//!
//! Models Belnap--Dunn four-valued epistemic status ([`FdeState`]), Logics of Formal
//! Inconsistency local-consistency markers ([`LocalConsistency`]), pre-decisional archive
//! reconciliation ([`Filter1Claim`]), and two-coordinate annotated evidence
//! ([`AnnotatedEvidence`]). These structures live strictly ahead of sealing and never
//! alter or replace the live linear acceptance predicate.
//!
//! ```
//! use capiba_stoch::math::paraconsistent::{AnnotatedEvidence, FdeState, Filter1Claim, LocalConsistency};
//! use capiba_stoch::math::{CoddValue, UNIT};
//!
//! let official = Filter1Claim::new(CoddValue::Known(700_000), FdeState::True, LocalConsistency::Consistent);
//! let community = Filter1Claim::new(CoddValue::Known(450_000), FdeState::False, LocalConsistency::Consistent);
//! let merged = official.merge_claim(community);
//! assert_eq!(merged.fde, FdeState::Both);
//! assert_eq!(merged.consistency, LocalConsistency::Contested);
//! assert!(!merged.can_seal());
//!
//! let ev = AnnotatedEvidence::new(800_000, 600_000).unwrap();
//! assert_eq!(ev.certainty_degree(), 200_000);
//! assert_eq!(ev.contradiction_degree(), 400_000);
//! ```

use crate::math::{CoddValue, MathError, UNIT};

/// Belnap--Dunn four-valued epistemic state (`FDE`) separating information gaps from gluts.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FdeState {
    /// Neither asserted nor denied (information gap / paracomplete).
    Neither,
    /// Asserted without contradiction.
    True,
    /// Denied without contradiction.
    False,
    /// Simultaneously asserted and denied by distinct sources (information glut).
    Both,
}

impl FdeState {
    /// Information-order join (`<=_k`), forming an associative, commutative, idempotent semilattice
    /// with bottom [`FdeState::Neither`] and top [`FdeState::Both`].
    #[must_use]
    pub const fn info_join(self, other: Self) -> Self {
        match (self, other) {
            (Self::Neither, x) | (x, Self::Neither) => x,
            (Self::True, Self::True) => Self::True,
            (Self::False, Self::False) => Self::False,
            _ => Self::Both,
        }
    }

    /// Truth-order meet (`<=_t`): `False < {Neither, Both} < True` (`Neither /\ Both = False`).
    #[must_use]
    pub const fn truth_meet(self, other: Self) -> Self {
        match (self, other) {
            (Self::False, _) | (_, Self::False) => Self::False,
            (Self::True, x) | (x, Self::True) => x,
            (Self::Neither, Self::Neither) => Self::Neither,
            (Self::Both, Self::Both) => Self::Both,
            (Self::Neither, Self::Both) | (Self::Both, Self::Neither) => Self::False,
        }
    }

    /// Truth-order join (`<=_t`): `False < {Neither, Both} < True` (`Neither \/ Both = True`).
    #[must_use]
    pub const fn truth_join(self, other: Self) -> Self {
        match (self, other) {
            (Self::True, _) | (_, Self::True) => Self::True,
            (Self::False, x) | (x, Self::False) => x,
            (Self::Neither, Self::Neither) => Self::Neither,
            (Self::Both, Self::Both) => Self::Both,
            (Self::Neither, Self::Both) | (Self::Both, Self::Neither) => Self::True,
        }
    }

    /// De Morgan negation preserving fixed points [`FdeState::Neither`] and [`FdeState::Both`].
    #[must_use]
    pub const fn negate(self) -> Self {
        match self {
            Self::Neither => Self::Neither,
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Both => Self::Both,
        }
    }

    /// Returns `true` iff this entry is an unpopulated gap ([`FdeState::Neither`]).
    #[must_use]
    pub const fn is_gap(self) -> bool {
        matches!(self, Self::Neither)
    }

    /// Returns `true` iff this entry holds conflicting testimony ([`FdeState::Both`]).
    #[must_use]
    pub const fn is_glut(self) -> bool {
        matches!(self, Self::Both)
    }

    /// Canonical lowercase wire identifier (`"neither"`, `"true"`, `"false"`, `"both"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Neither => "neither",
            Self::True => "true",
            Self::False => "false",
            Self::Both => "both",
        }
    }
}

/// LFI primitive consistency marker (`circ A` vs. open contestation).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LocalConsistency {
    /// Claimed observation satisfies local consistency (`circ A`).
    Consistent,
    /// Claimed observation sits under active inter-source contestation.
    Contested,
}

/// Pre-decisional Filter I record pairing Codd missingness with Belnap--Dunn conflict tracking.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Filter1Claim {
    /// Four-state Codd relational observation status.
    pub value: CoddValue,
    /// Four-valued Belnap--Dunn epistemic state.
    pub fde: FdeState,
    /// Local consistency attestation (`circ A`).
    pub consistency: LocalConsistency,
}

impl Filter1Claim {
    /// Constructs a pre-decisional [`Filter1Claim`].
    #[must_use]
    pub const fn new(
        value: CoddValue,
        fde: FdeState,
        consistency: LocalConsistency,
    ) -> Self {
        Self {
            value,
            fde,
            consistency,
        }
    }

    /// Returns `true` strictly when the value is known, neither a gap nor a glut, and locally consistent.
    #[must_use]
    pub const fn can_seal(self) -> bool {
        self.value.is_known()
            && !self.fde.is_gap()
            && !self.fde.is_glut()
            && matches!(self.consistency, LocalConsistency::Consistent)
    }

    const fn eq_const(self, other: Self) -> bool {
        let same_value = match (self.value, other.value) {
            (CoddValue::Known(a), CoddValue::Known(b)) => a == b,
            (CoddValue::ApplicableUnknown, CoddValue::ApplicableUnknown)
            | (CoddValue::Inapplicable, CoddValue::Inapplicable)
            | (CoddValue::NotAskable, CoddValue::NotAskable) => true,
            _ => false,
        };
        let same_fde = matches!(
            (self.fde, other.fde),
            (FdeState::Neither, FdeState::Neither)
                | (FdeState::True, FdeState::True)
                | (FdeState::False, FdeState::False)
                | (FdeState::Both, FdeState::Both)
        );
        let same_consistency = matches!(
            (self.consistency, other.consistency),
            (LocalConsistency::Consistent, LocalConsistency::Consistent)
                | (LocalConsistency::Contested, LocalConsistency::Contested)
        );
        same_value && same_fde && same_consistency
    }

    const fn canonicalize(self) -> Self {
        match self.value {
            CoddValue::NotAskable => Self {
                value: CoddValue::NotAskable,
                fde: FdeState::Neither,
                consistency: LocalConsistency::Consistent,
            },
            _ if self.fde.is_glut() => Self {
                value: self.value,
                fde: FdeState::Both,
                consistency: LocalConsistency::Contested,
            },
            _ => self,
        }
    }

    /// Merges two legitimate archive claims conservatively inside Filter I quarantine.
    ///
    /// Forms a globally associative, commutative, idempotent join semilattice across all
    /// `Filter1Claim` values (including non-canonical inputs): identical operands preserve
    /// `self` for universal idempotence, distinct operands canonicalize and project `NotAskable`
    /// exclusions to `(NotAskable, Neither, Consistent)`, elevate any discrepant known readings
    /// or contradictory Codd statuses to [`CoddValue::ApplicableUnknown`], [`FdeState::Both`],
    /// and [`LocalConsistency::Contested`], and preserve identical uncontested observations.
    #[must_use]
    pub const fn merge_claim(self, other: Self) -> Self {
        if self.eq_const(other) {
            return self;
        }
        let a = self.canonicalize();
        let b = other.canonicalize();
        if matches!(a.value, CoddValue::NotAskable)
            || matches!(b.value, CoddValue::NotAskable)
        {
            return Self {
                value: CoddValue::NotAskable,
                fde: FdeState::Neither,
                consistency: LocalConsistency::Consistent,
            };
        }

        let mut fde = a.fde.info_join(b.fde);
        let mut consistency = match (a.consistency, b.consistency) {
            (LocalConsistency::Consistent, LocalConsistency::Consistent) => {
                LocalConsistency::Consistent
            }
            _ => LocalConsistency::Contested,
        };

        let value = match (a.value, b.value) {
            (CoddValue::Inapplicable, CoddValue::Inapplicable) => CoddValue::Inapplicable,
            (CoddValue::Known(x), CoddValue::Known(y)) if x == y => CoddValue::Known(x),
            (CoddValue::ApplicableUnknown, CoddValue::ApplicableUnknown) => {
                CoddValue::ApplicableUnknown
            }
            _ => {
                fde = FdeState::Both;
                consistency = LocalConsistency::Contested;
                CoddValue::ApplicableUnknown
            }
        };

        if fde.is_glut() {
            consistency = LocalConsistency::Contested;
        }

        Self {
            value,
            fde,
            consistency,
        }
    }
}

/// Paraconsistent annotated evidence (`LPA2v`, Chs. `33` & `45`) in fixed-point millionths.
///
/// Tracks favorable evidence `mu in [0, UNIT]` separately from unfavorable evidence
/// `lambda in [0, UNIT]` so inter-source contradiction is never collapsed into a single average.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AnnotatedEvidence {
    mu: i64,
    lambda: i64,
}

impl AnnotatedEvidence {
    /// Validates favorable (`mu`) and unfavorable (`lambda`) annotations inside `[0, UNIT]`.
    pub const fn new(mu: i64, lambda: i64) -> Result<Self, MathError> {
        if mu < 0 || mu > UNIT || lambda < 0 || lambda > UNIT {
            return Err(MathError::InvalidDomain(
                "LPA2v evidence coordinates must lie in [0, UNIT]",
            ));
        }
        Ok(Self { mu, lambda })
    }

    /// Favorable evidence degree `mu in [0, UNIT]`.
    #[must_use]
    pub const fn mu(self) -> i64 {
        self.mu
    }

    /// Unfavorable evidence degree `lambda in [0, UNIT]`.
    #[must_use]
    pub const fn lambda(self) -> i64 {
        self.lambda
    }

    /// Certainty coordinate `G_c = mu - lambda` in `[-UNIT, UNIT]`.
    #[must_use]
    pub const fn certainty_degree(self) -> i64 {
        self.mu - self.lambda
    }

    /// Contradiction coordinate `G_ct = mu + lambda - UNIT` in `[-UNIT, UNIT]`.
    #[must_use]
    pub const fn contradiction_degree(self) -> i64 {
        self.mu + self.lambda - UNIT
    }

    /// Returns `true` iff contradiction exceeds zero (`mu + lambda > UNIT`).
    #[must_use]
    pub const fn is_overdetermined(self) -> bool {
        self.contradiction_degree() > 0
    }

    /// Returns `true` iff total evidence stays below saturation (`mu + lambda < UNIT`).
    #[must_use]
    pub const fn is_underdetermined(self) -> bool {
        self.contradiction_degree() < 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fde_info_join_forms_lattice_and_preserves_not_askable() {
        assert_eq!(FdeState::True.info_join(FdeState::False), FdeState::Both);
        assert_eq!(FdeState::Neither.info_join(FdeState::True), FdeState::True);
        assert_eq!(FdeState::Both.negate(), FdeState::Both);
        assert_eq!(FdeState::Neither.negate(), FdeState::Neither);
        assert_eq!(FdeState::True.truth_meet(FdeState::False), FdeState::False);
        assert_eq!(FdeState::Neither.truth_join(FdeState::Both), FdeState::True);

        let excluded = Filter1Claim::new(
            CoddValue::NotAskable,
            FdeState::Neither,
            LocalConsistency::Consistent,
        );
        let measured = Filter1Claim::new(
            CoddValue::Known(500_000),
            FdeState::True,
            LocalConsistency::Consistent,
        );
        let merged_excluded = excluded.merge_claim(measured);
        assert_eq!(merged_excluded.value, CoddValue::NotAskable);
        assert!(!merged_excluded.can_seal());
    }

    #[test]
    fn filter1_claim_blocks_gaps_gluts_and_discrepant_knowns() {
        let a = Filter1Claim::new(
            CoddValue::Known(700_000),
            FdeState::True,
            LocalConsistency::Consistent,
        );
        let a_same = Filter1Claim::new(
            CoddValue::Known(700_000),
            FdeState::True,
            LocalConsistency::Consistent,
        );
        assert!(a.merge_claim(a_same).can_seal());

        let b_diff = Filter1Claim::new(
            CoddValue::Known(500_000),
            FdeState::True,
            LocalConsistency::Consistent,
        );
        let conflict = a.merge_claim(b_diff);
        assert_eq!(conflict.fde, FdeState::Both);
        assert_eq!(conflict.consistency, LocalConsistency::Contested);
        assert!(!conflict.can_seal());

        let gap = Filter1Claim::new(
            CoddValue::ApplicableUnknown,
            FdeState::Neither,
            LocalConsistency::Consistent,
        );
        assert!(!gap.can_seal());

        let sample = [
            Filter1Claim::new(
                CoddValue::NotAskable,
                FdeState::Neither,
                LocalConsistency::Consistent,
            ),
            a,
            b_diff,
            gap,
            Filter1Claim::new(
                CoddValue::Inapplicable,
                FdeState::False,
                LocalConsistency::Contested,
            ),
        ];
        for &x in &sample {
            assert_eq!(x.merge_claim(x).value, x.value);
            for &y in &sample {
                assert_eq!(x.merge_claim(y), y.merge_claim(x));
                for &z in &sample {
                    assert_eq!(
                        x.merge_claim(y).merge_claim(z),
                        x.merge_claim(y.merge_claim(z))
                    );
                }
            }
        }
    }

    #[test]
    fn lpa2v_coordinates_stay_bounded_and_separate_certainty_from_contradiction() {
        let conflict = AnnotatedEvidence::new(900_000, 800_000).expect("valid");
        assert_eq!(conflict.certainty_degree(), 100_000);
        assert_eq!(conflict.contradiction_degree(), 700_000);
        assert!(conflict.is_overdetermined());
        assert!(!conflict.is_underdetermined());

        let gap = AnnotatedEvidence::new(200_000, 100_000).expect("valid");
        assert_eq!(gap.certainty_degree(), 100_000);
        assert_eq!(gap.contradiction_degree(), -700_000);
        assert!(gap.is_underdetermined());

        assert!(matches!(
            AnnotatedEvidence::new(UNIT + 1, 0),
            Err(MathError::InvalidDomain(_))
        ));
        assert!(matches!(
            AnnotatedEvidence::new(0, -1),
            Err(MathError::InvalidDomain(_))
        ));
    }

    #[test]
    fn filter1_claim_global_aci_including_non_canonical_glut_and_not_askable() {
        let non_canonical_glut = Filter1Claim::new(
            CoddValue::Known(100),
            FdeState::Both,
            LocalConsistency::Consistent,
        );
        assert_eq!(non_canonical_glut.merge_claim(non_canonical_glut), non_canonical_glut);
        assert!(!non_canonical_glut.can_seal());

        let non_canonical_excluded = Filter1Claim::new(
            CoddValue::NotAskable,
            FdeState::True,
            LocalConsistency::Contested,
        );
        assert_eq!(
            non_canonical_excluded.merge_claim(non_canonical_excluded),
            non_canonical_excluded
        );
        assert!(!non_canonical_excluded.can_seal());

        let values = [
            CoddValue::Known(100),
            CoddValue::Known(200),
            CoddValue::ApplicableUnknown,
            CoddValue::Inapplicable,
            CoddValue::NotAskable,
        ];
        let fdes = [
            FdeState::Neither,
            FdeState::True,
            FdeState::False,
            FdeState::Both,
        ];
        let consistencies = [LocalConsistency::Consistent, LocalConsistency::Contested];

        let mut universe = [Filter1Claim::new(
            CoddValue::NotAskable,
            FdeState::Neither,
            LocalConsistency::Consistent,
        ); 40];
        let mut idx = 0;
        for &v in &values {
            for &f in &fdes {
                for &c in &consistencies {
                    universe[idx] = Filter1Claim::new(v, f, c);
                    idx += 1;
                }
            }
        }

        for &x in &universe {
            assert_eq!(x.merge_claim(x), x);
            for &y in &universe {
                assert_eq!(x.merge_claim(y), y.merge_claim(x));
                for &z in &universe {
                    assert_eq!(
                        x.merge_claim(y).merge_claim(z),
                        x.merge_claim(y.merge_claim(z))
                    );
                }
            }
        }
    }
}
