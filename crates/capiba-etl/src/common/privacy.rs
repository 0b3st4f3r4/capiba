#![forbid(unsafe_code)]

//! Transversal *k*-anonymity cell suppression (`k >= 5`) for sensitive individual-derived
//! municipal indicators (health, mortality, occupational accidents, forced labor).
//!
//! Preserves Codd `MeasuredZero` (`0 -> Some(0)`) while suppressing small non-zero cells
//! (`1..5 -> None`) so they are omitted instead of being misrecorded as synthetic zeros.

/// Minimum individual cell size required before emitting disaggregate counts or derived rates.
pub const MIN_K_ANONYMITY_CELL: i64 = 5;

/// Suppresses small non-zero individual counts (`1..MIN_K_ANONYMITY_CELL`), preserving `0`
/// (`MeasuredZero`) and counts `>= MIN_K_ANONYMITY_CELL`. Negative counts return `None`.
#[inline]
#[must_use]
pub fn apply_k_anonymity_count(count: i64) -> Option<i64> {
    if count == 0 || count >= MIN_K_ANONYMITY_CELL {
        Some(count)
    } else {
        None
    }
}

/// Computes `(numerator / denominator) * 100.0` only when `denominator >= MIN_K_ANONYMITY_CELL`
/// and `numerator >= 0`.
#[inline]
#[must_use]
pub fn apply_k_anonymity_rate_pct(numerator: i64, denominator: i64) -> Option<f64> {
    if numerator >= 0 && denominator >= MIN_K_ANONYMITY_CELL {
        Some(((numerator as f64) / (denominator as f64)) * 100.0)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn k_anonymity_suppresses_small_nonzero_cells_and_preserves_measured_zero() {
        assert_eq!(apply_k_anonymity_count(-1), None);
        assert_eq!(apply_k_anonymity_count(0), Some(0));
        for n in 1..MIN_K_ANONYMITY_CELL {
            assert_eq!(apply_k_anonymity_count(n), None, "cell {n} must be suppressed");
        }
        assert_eq!(apply_k_anonymity_count(5), Some(5));
        assert_eq!(apply_k_anonymity_count(42), Some(42));
    }

    #[test]
    fn k_anonymity_rate_requires_minimum_denominator() {
        assert_eq!(apply_k_anonymity_rate_pct(1, 4), None);
        assert_eq!(apply_k_anonymity_rate_pct(-1, 5), None);
        assert_eq!(apply_k_anonymity_rate_pct(0, 5), Some(0.0));
        assert_eq!(apply_k_anonymity_rate_pct(1, 5), Some(20.0));
    }
}
