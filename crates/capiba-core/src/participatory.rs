//! Pure `#![no_std]` fixed-point Participatory Validation protocol (§8.4).
//!
//! Zero floating-point arithmetic (`SCALE = 1_000_000`, `i128` accumulators):
//! - Stratified sample validation (`N >= 60`, all 5 Brazilian macroregions `N/NE/CO/SE/S`,
//!   `>= 50%` residents without associative/council affiliation, and `n >= 30` low-education stratum).
//! - *Stop-the-Line* release blocking (`Task 1 < 80%`, `Tasks 2..4 < 75%`, or technical jargon leaks
//!   when `plainGuide: true`).
//! - Localized `(uf, biome_key)` automatic fallback directives for `regional-voice.js` copy when
//!   comprehension `< 75%` or expression confusion `> 0`.
//! - Ethical field protocol safety audit rejecting coercion-area installs, real CPFs, or unwiped storage.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

/// Fixed-point parts-per-million scale (`1_000_000 == 100.0000%`).
pub const SCALE: i64 = 1_000_000;
/// Minimum valid national sample size (`N >= 60`).
pub const MIN_PARTICIPATORY_SAMPLE_SIZE: usize = 60;
/// Minimum national low-education stratum size (`n >= 30`).
pub const MIN_LOW_EDUCATION_SAMPLE_SIZE: usize = 30;
/// Minimum share of participants without associative or council affiliation (`50% = 500_000` ppm).
pub const MIN_UNLINKED_RESIDENTS_RATIO_PPM: i64 = 500_000;
/// *Stop-the-Line* minimum completion rate for Task 1 (`80% = 800_000` ppm).
pub const TASK1_MIN_COMPLETION_PPM: i64 = 800_000;
/// *Stop-the-Line* minimum completion rate for Tasks 2–4 (`75% = 750_000` ppm).
pub const TASKS_2_TO_4_MIN_COMPLETION_PPM: i64 = 750_000;
/// Minimum comprehension rate for localized `regional-voice.js` expressions (`75% = 750_000` ppm).
pub const LOCALIZED_VOICE_MIN_COMPREHENSION_PPM: i64 = 750_000;

/// Participatory validation wave under §8.4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ParticipatoryWave {
    Wave1PreBeta,
    Wave2Continuous,
}

impl ParticipatoryWave {
    /// Canonical lowercase identifier.
    #[must_use]
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Wave1PreBeta => "wave1_pre_beta",
            Self::Wave2Continuous => "wave2_continuous",
        }
    }

    /// Parses a wave identifier (case-insensitive).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let norm = raw.trim().to_ascii_lowercase().replace('-', "_");
        match norm.as_str() {
            "wave1" | "wave1_pre_beta" | "onda1" | "pre_beta" => Some(Self::Wave1PreBeta),
            "wave2" | "wave2_continuous" | "onda2" | "continuous" | "continua" => {
                Some(Self::Wave2Continuous)
            }
            _ => None,
        }
    }
}

/// The five official Brazilian geopolitical macroregions (`N, NE, CO, SE, S`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MacroRegionCode {
    N,
    NE,
    CO,
    SE,
    S,
}

impl MacroRegionCode {
    /// Canonical array of all five Brazilian macroregions.
    pub const ALL: [Self; 5] = [Self::N, Self::NE, Self::CO, Self::SE, Self::S];

    /// Zero-based index into [`Self::ALL`].
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::N => 0,
            Self::NE => 1,
            Self::CO => 2,
            Self::SE => 3,
            Self::S => 4,
        }
    }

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

    /// Parses a macroregion code (case-insensitive).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "N" | "NORTE" => Some(Self::N),
            "NE" | "NORDESTE" => Some(Self::NE),
            "CO" | "CENTRO-OESTE" | "CENTRO_OESTE" => Some(Self::CO),
            "SE" | "SUDESTE" => Some(Self::SE),
            "S" | "SUL" => Some(Self::S),
            _ => None,
        }
    }

    /// Maps a 2-letter Brazilian UF code (case-insensitive) to its [`MacroRegionCode`].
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

/// Specific ethical safety violation detected in a field validation session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FieldSafetyViolationKind {
    PwaInstalledInCoercionArea,
    RealCpfUsed,
    LocalStorageNotWiped,
}

impl FieldSafetyViolationKind {
    /// Canonical lowercase code for audit logs.
    #[must_use]
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::PwaInstalledInCoercionArea => "pwa_installed_in_coercion_area",
            Self::RealCpfUsed => "real_cpf_used",
            Self::LocalStorageNotWiped => "local_storage_not_wiped",
        }
    }
}

/// Mandatory ethical field-protocol safety audit per validation session.
///
/// Any coercion-area PWA installation, real CPF usage, or failure to wipe local
/// storage flags an ethical violation and rejects the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldProtocolSafetyAudit {
    pub pwa_installed_in_coercion_area: bool,
    pub real_cpf_used: bool,
    pub local_storage_wiped: bool,
}

impl FieldProtocolSafetyAudit {
    /// Construct a compliant baseline safety audit record.
    #[must_use]
    pub const fn safe_default() -> Self {
        Self {
            pwa_installed_in_coercion_area: false,
            real_cpf_used: false,
            local_storage_wiped: true,
        }
    }

    /// Returns `true` iff no ethical safety condition was violated.
    #[must_use]
    pub const fn is_compliant(self) -> bool {
        !self.pwa_installed_in_coercion_area && !self.real_cpf_used && self.local_storage_wiped
    }

    /// Returns `true` when at least one ethical violation occurred.
    #[must_use]
    pub const fn has_ethical_violation(self) -> bool {
        !self.is_compliant()
    }

    /// Lists all ethical violations present in this audit record.
    #[must_use]
    pub fn violations(self) -> Vec<FieldSafetyViolationKind> {
        let mut out = Vec::new();
        if self.pwa_installed_in_coercion_area {
            out.push(FieldSafetyViolationKind::PwaInstalledInCoercionArea);
        }
        if self.real_cpf_used {
            out.push(FieldSafetyViolationKind::RealCpfUsed);
        }
        if !self.local_storage_wiped {
            out.push(FieldSafetyViolationKind::LocalStorageNotWiped);
        }
        out
    }
}

/// One participatory validation field session observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParticipatorySessionRecord {
    pub session_id: String,
    pub wave: ParticipatoryWave,
    pub macro_region: MacroRegionCode,
    pub uf: String,
    pub biome_key: String,
    /// `false` for residents with no community association or council membership (`>= 50%` quota).
    pub has_associative_or_council_link: bool,
    /// `true` for participants in the low-education national stratum (`n >= 30` quota).
    pub low_education: bool,
    /// `true` when the Standard Citizen Layer (`plainGuide: true`) was active.
    pub plain_guide_active: bool,
    pub task1_completed: bool,
    pub task2_completed: bool,
    pub task3_completed: bool,
    pub task4_completed: bool,
    /// Technical jargon leaks observed while `plain_guide_active == true`.
    pub technical_jargon_leaks: u32,
    /// Fixed-point comprehension score (`0..=1_000_000` ppm) for `regional-voice.js` copy.
    pub regional_voice_comprehension_ppm: i64,
    /// Expression confusion count reported for `regional-voice.js` regional idioms.
    pub expression_confusion_count: u32,
    pub safety_audit: FieldProtocolSafetyAudit,
}

/// *Stop-the-Line* or protocol blocking reason preventing release approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopTheLineReason {
    /// Stratified sample requirements failed (`N >= 60`, all 5 macroregions, `>= 50%` unlinked, `n >= 30` low education).
    InsufficientOrUnrepresentativeSample {
        valid_sessions: usize,
        missing_macro_regions: Vec<MacroRegionCode>,
        unlinked_residents_ppm: i64,
        low_education_count: usize,
    },
    /// Task 1 completion rate fell below `800_000` ppm (`80%`).
    Task1BelowThreshold {
        actual_ppm: i64,
        required_ppm: i64,
    },
    /// Task 2, 3, or 4 completion rate fell below `750_000` ppm (`75%`).
    Tasks2To4BelowThreshold {
        task_number: u8,
        actual_ppm: i64,
        required_ppm: i64,
    },
    /// Technical jargon leaked into the Standard Citizen Layer (`plainGuide: true`).
    TechnicalJargonLeakInPlainGuide { leak_count: u32 },
    /// Ethical field-protocol breach in [`FieldProtocolSafetyAudit`].
    EthicalSafetyViolation {
        rejected_sessions: usize,
        coercion_area_violations: usize,
        real_cpf_violations: usize,
        unwiped_storage_violations: usize,
    },
}

/// Automatic localized fallback directive when `(uf, biome_key)` regional expressions
/// fail comprehension (`< 750_000` ppm) or cause expression confusion (`> 0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalizedVoiceFallbackDirective {
    pub uf: String,
    pub biome_key: String,
    pub sample_count: usize,
    pub comprehension_ppm: i64,
    pub expression_confusion_count: u32,
    pub fallback_to_neutral_plain_language: bool,
    pub reason_code: &'static str,
}

/// Deterministic evaluation report for a participatory validation wave (§8.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParticipatoryEvaluationReport {
    pub wave: ParticipatoryWave,
    pub total_sessions_submitted: usize,
    pub valid_sessions_count: usize,
    pub rejected_sessions_count: usize,
    pub macro_region_counts: [usize; 5],
    pub all_macro_regions_covered: bool,
    pub unlinked_residents_count: usize,
    pub unlinked_residents_ppm: i64,
    pub unlinked_quota_met: bool,
    pub low_education_count: usize,
    pub low_education_quota_met: bool,
    pub sample_valid: bool,
    pub task1_completion_ppm: i64,
    pub task2_completion_ppm: i64,
    pub task3_completion_ppm: i64,
    pub task4_completion_ppm: i64,
    pub tasks_2_to_4_min_completion_ppm: i64,
    pub plain_guide_jargon_leaks: u32,
    pub safety_audit_passed: bool,
    pub coercion_area_violations: usize,
    pub real_cpf_violations: usize,
    pub unwiped_storage_violations: usize,
    pub stop_the_line_triggered: bool,
    pub stop_the_line_reasons: Vec<StopTheLineReason>,
    pub release_blocked: bool,
    pub release_approved: bool,
    pub localized_voice_fallbacks: Vec<LocalizedVoiceFallbackDirective>,
}

impl ParticipatoryEvaluationReport {
    /// Returns the valid session count observed for a given [`MacroRegionCode`].
    #[must_use]
    pub const fn count_for_region(&self, region: MacroRegionCode) -> usize {
        self.macro_region_counts[region.index()]
    }
}

#[derive(Default)]
struct VoiceGroupAccumulator {
    sample_count: usize,
    comprehension_sum_ppm: i128,
    expression_confusion_count: u32,
}

#[inline]
fn ratio_ppm(numerator: usize, denominator: usize) -> i64 {
    if denominator == 0 {
        return 0;
    }
    let scaled = (i128::try_from(numerator).unwrap_or(0) * i128::from(SCALE))
        / i128::try_from(denominator).unwrap_or(1);
    i64::try_from(scaled).unwrap_or(SCALE).clamp(0, SCALE)
}

/// Deterministically evaluates participatory validation sessions for `wave` using
/// pure fixed-point arithmetic (`SCALE = 1_000_000`).
#[must_use]
pub fn evaluate_participatory_validation(
    wave: ParticipatoryWave,
    sessions: &[ParticipatorySessionRecord],
) -> ParticipatoryEvaluationReport {
    let mut total_sessions_submitted: usize = 0;
    let mut valid_sessions_count: usize = 0;
    let mut rejected_sessions_count: usize = 0;

    let mut macro_region_counts: [usize; 5] = [0; 5];
    let mut unlinked_residents_count: usize = 0;
    let mut low_education_count: usize = 0;

    let mut task1_ok: usize = 0;
    let mut task2_ok: usize = 0;
    let mut task3_ok: usize = 0;
    let mut task4_ok: usize = 0;
    let mut plain_guide_jargon_leaks: u32 = 0;

    let mut coercion_area_violations: usize = 0;
    let mut real_cpf_violations: usize = 0;
    let mut unwiped_storage_violations: usize = 0;

    let mut voice_groups: BTreeMap<(String, String), VoiceGroupAccumulator> = BTreeMap::new();

    for record in sessions {
        if record.wave != wave {
            continue;
        }
        total_sessions_submitted += 1;

        if record.safety_audit.has_ethical_violation() {
            rejected_sessions_count += 1;
            if record.safety_audit.pwa_installed_in_coercion_area {
                coercion_area_violations += 1;
            }
            if record.safety_audit.real_cpf_used {
                real_cpf_violations += 1;
            }
            if !record.safety_audit.local_storage_wiped {
                unwiped_storage_violations += 1;
            }
            continue;
        }

        valid_sessions_count += 1;
        macro_region_counts[record.macro_region.index()] += 1;

        if !record.has_associative_or_council_link {
            unlinked_residents_count += 1;
        }
        if record.low_education {
            low_education_count += 1;
        }
        if record.task1_completed {
            task1_ok += 1;
        }
        if record.task2_completed {
            task2_ok += 1;
        }
        if record.task3_completed {
            task3_ok += 1;
        }
        if record.task4_completed {
            task4_ok += 1;
        }
        if record.plain_guide_active {
            plain_guide_jargon_leaks =
                plain_guide_jargon_leaks.saturating_add(record.technical_jargon_leaks);
        }

        let uf_norm = record.uf.trim().to_ascii_uppercase();
        let biome_norm = record.biome_key.trim().to_ascii_lowercase();
        if !uf_norm.is_empty() && !biome_norm.is_empty() {
            let entry = voice_groups.entry((uf_norm, biome_norm)).or_default();
            entry.sample_count += 1;
            entry.comprehension_sum_ppm +=
                i128::from(record.regional_voice_comprehension_ppm.clamp(0, SCALE));
            entry.expression_confusion_count = entry
                .expression_confusion_count
                .saturating_add(record.expression_confusion_count);
        }
    }

    let mut missing_macro_regions = Vec::new();
    for region in MacroRegionCode::ALL {
        if macro_region_counts[region.index()] == 0 {
            missing_macro_regions.push(region);
        }
    }
    let all_macro_regions_covered = missing_macro_regions.is_empty();

    let unlinked_residents_ppm = ratio_ppm(unlinked_residents_count, valid_sessions_count);
    let unlinked_quota_met =
        valid_sessions_count > 0 && unlinked_residents_ppm >= MIN_UNLINKED_RESIDENTS_RATIO_PPM;
    let low_education_quota_met = low_education_count >= MIN_LOW_EDUCATION_SAMPLE_SIZE;
    let sample_valid = valid_sessions_count >= MIN_PARTICIPATORY_SAMPLE_SIZE
        && all_macro_regions_covered
        && unlinked_quota_met
        && low_education_quota_met;

    let task1_completion_ppm = ratio_ppm(task1_ok, valid_sessions_count);
    let task2_completion_ppm = ratio_ppm(task2_ok, valid_sessions_count);
    let task3_completion_ppm = ratio_ppm(task3_ok, valid_sessions_count);
    let task4_completion_ppm = ratio_ppm(task4_ok, valid_sessions_count);
    let tasks_2_to_4_min_completion_ppm = task2_completion_ppm
        .min(task3_completion_ppm)
        .min(task4_completion_ppm);

    let safety_audit_passed = rejected_sessions_count == 0;

    let mut stop_the_line_reasons = Vec::new();
    let mut stop_the_line_triggered = false;

    if !safety_audit_passed {
        stop_the_line_reasons.push(StopTheLineReason::EthicalSafetyViolation {
            rejected_sessions: rejected_sessions_count,
            coercion_area_violations,
            real_cpf_violations,
            unwiped_storage_violations,
        });
    }

    if !sample_valid {
        stop_the_line_reasons.push(StopTheLineReason::InsufficientOrUnrepresentativeSample {
            valid_sessions: valid_sessions_count,
            missing_macro_regions,
            unlinked_residents_ppm,
            low_education_count,
        });
    }

    if task1_completion_ppm < TASK1_MIN_COMPLETION_PPM {
        stop_the_line_triggered = true;
        stop_the_line_reasons.push(StopTheLineReason::Task1BelowThreshold {
            actual_ppm: task1_completion_ppm,
            required_ppm: TASK1_MIN_COMPLETION_PPM,
        });
    }

    for (task_number, actual_ppm) in [
        (2_u8, task2_completion_ppm),
        (3_u8, task3_completion_ppm),
        (4_u8, task4_completion_ppm),
    ] {
        if actual_ppm < TASKS_2_TO_4_MIN_COMPLETION_PPM {
            stop_the_line_triggered = true;
            stop_the_line_reasons.push(StopTheLineReason::Tasks2To4BelowThreshold {
                task_number,
                actual_ppm,
                required_ppm: TASKS_2_TO_4_MIN_COMPLETION_PPM,
            });
        }
    }

    if plain_guide_jargon_leaks > 0 {
        stop_the_line_triggered = true;
        stop_the_line_reasons.push(StopTheLineReason::TechnicalJargonLeakInPlainGuide {
            leak_count: plain_guide_jargon_leaks,
        });
    }

    let mut localized_voice_fallbacks = Vec::new();
    for ((uf, biome_key), group) in voice_groups {
        let count_i128 = i128::try_from(group.sample_count).unwrap_or(1).max(1);
        let comprehension_ppm = i64::try_from(group.comprehension_sum_ppm / count_i128)
            .unwrap_or(0)
            .clamp(0, SCALE);
        let low_comprehension = comprehension_ppm < LOCALIZED_VOICE_MIN_COMPREHENSION_PPM;
        let has_confusion = group.expression_confusion_count > 0;
        if low_comprehension || has_confusion {
            let reason_code = match (low_comprehension, has_confusion) {
                (true, true) => "comprehension_below_750k_and_expression_confusion",
                (true, false) => "comprehension_below_750k_ppm",
                (false, true) => "expression_confusion_detected",
                (false, false) => unreachable!(),
            };
            localized_voice_fallbacks.push(LocalizedVoiceFallbackDirective {
                uf,
                biome_key,
                sample_count: group.sample_count,
                comprehension_ppm,
                expression_confusion_count: group.expression_confusion_count,
                fallback_to_neutral_plain_language: true,
                reason_code,
            });
        }
    }

    let release_blocked = stop_the_line_triggered || !safety_audit_passed || !sample_valid;
    let release_approved = !release_blocked;

    ParticipatoryEvaluationReport {
        wave,
        total_sessions_submitted,
        valid_sessions_count,
        rejected_sessions_count,
        macro_region_counts,
        all_macro_regions_covered,
        unlinked_residents_count,
        unlinked_residents_ppm,
        unlinked_quota_met,
        low_education_count,
        low_education_quota_met,
        sample_valid,
        task1_completion_ppm,
        task2_completion_ppm,
        task3_completion_ppm,
        task4_completion_ppm,
        tasks_2_to_4_min_completion_ppm,
        plain_guide_jargon_leaks,
        safety_audit_passed,
        coercion_area_violations,
        real_cpf_violations,
        unwiped_storage_violations,
        stop_the_line_triggered,
        stop_the_line_reasons,
        release_blocked,
        release_approved,
        localized_voice_fallbacks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::vec;

    fn make_session(
        idx: usize,
        wave: ParticipatoryWave,
        region: MacroRegionCode,
        uf: &str,
        biome_key: &str,
    ) -> ParticipatorySessionRecord {
        ParticipatorySessionRecord {
            session_id: format!("sess-{idx:03}"),
            wave,
            macro_region: region,
            uf: String::from(uf),
            biome_key: String::from(biome_key),
            has_associative_or_council_link: idx % 2 == 1, // 50% unlinked (even indices)
            low_education: idx < 30,                     // 30 low-education when N >= 60
            plain_guide_active: true,
            task1_completed: true,
            task2_completed: true,
            task3_completed: true,
            task4_completed: true,
            technical_jargon_leaks: 0,
            regional_voice_comprehension_ppm: 900_000,
            expression_confusion_count: 0,
            safety_audit: FieldProtocolSafetyAudit::safe_default(),
        }
    }

    fn build_passing_national_sample(wave: ParticipatoryWave) -> Vec<ParticipatorySessionRecord> {
        let slots = [
            (MacroRegionCode::N, "AM", "amazonia"),
            (MacroRegionCode::NE, "PE", "caatinga"),
            (MacroRegionCode::CO, "GO", "cerrado"),
            (MacroRegionCode::SE, "MG", "mata-atlantica"),
            (MacroRegionCode::S, "RS", "pampa"),
        ];
        (0..60)
            .map(|i| {
                let (region, uf, biome) = slots[i % slots.len()];
                make_session(i, wave, region, uf, biome)
            })
            .collect()
    }

    #[test]
    fn passing_national_sample_approves_wave1_and_wave2() {
        for wave in [
            ParticipatoryWave::Wave1PreBeta,
            ParticipatoryWave::Wave2Continuous,
        ] {
            let sessions = build_passing_national_sample(wave);
            let report = evaluate_participatory_validation(wave, &sessions);
            assert_eq!(report.wave, wave);
            assert_eq!(report.total_sessions_submitted, 60);
            assert_eq!(report.valid_sessions_count, 60);
            assert_eq!(report.rejected_sessions_count, 0);
            assert!(report.all_macro_regions_covered);
            for region in MacroRegionCode::ALL {
                assert_eq!(report.count_for_region(region), 12);
            }
            assert_eq!(report.unlinked_residents_ppm, 500_000);
            assert!(report.unlinked_quota_met);
            assert_eq!(report.low_education_count, 30);
            assert!(report.low_education_quota_met);
            assert!(report.sample_valid);
            assert_eq!(report.task1_completion_ppm, SCALE);
            assert_eq!(report.tasks_2_to_4_min_completion_ppm, SCALE);
            assert!(report.safety_audit_passed);
            assert!(!report.stop_the_line_triggered);
            assert!(report.stop_the_line_reasons.is_empty());
            assert!(!report.release_blocked);
            assert!(report.release_approved);
            assert!(report.localized_voice_fallbacks.is_empty());
        }
    }

    #[test]
    fn sample_quotas_reject_small_or_unbalanced_or_overlinked_or_high_edu_samples() {
        // 1. N < 60
        let mut small = build_passing_national_sample(ParticipatoryWave::Wave1PreBeta);
        small.pop();
        let r_small = evaluate_participatory_validation(ParticipatoryWave::Wave1PreBeta, &small);
        assert!(!r_small.sample_valid);
        assert!(r_small.release_blocked);

        // 2. Missing one macroregion (remove all S = RS)
        let mut missing_s = build_passing_national_sample(ParticipatoryWave::Wave1PreBeta);
        for s in &mut missing_s {
            if s.macro_region == MacroRegionCode::S {
                s.macro_region = MacroRegionCode::SE;
                s.uf = String::from("SP");
            }
        }
        let r_missing =
            evaluate_participatory_validation(ParticipatoryWave::Wave1PreBeta, &missing_s);
        assert!(!r_missing.all_macro_regions_covered);
        assert!(!r_missing.sample_valid);
        assert!(r_missing.release_blocked);
        assert!(r_missing.stop_the_line_reasons.iter().any(|r| matches!(
            r,
            StopTheLineReason::InsufficientOrUnrepresentativeSample {
                missing_macro_regions, ..
            } if missing_macro_regions == &[MacroRegionCode::S]
        )));

        // 3. < 50% unlinked residents (29/60 = 483_333 ppm)
        let mut too_linked = build_passing_national_sample(ParticipatoryWave::Wave1PreBeta);
        too_linked[0].has_associative_or_council_link = true;
        let r_linked =
            evaluate_participatory_validation(ParticipatoryWave::Wave1PreBeta, &too_linked);
        assert_eq!(r_linked.unlinked_residents_ppm, (29 * SCALE) / 60);
        assert!(!r_linked.unlinked_quota_met);
        assert!(!r_linked.sample_valid);
        assert!(r_linked.release_blocked);

        // 4. < 30 low-education participants
        let mut low_edu_short = build_passing_national_sample(ParticipatoryWave::Wave1PreBeta);
        low_edu_short[0].low_education = false;
        let r_edu =
            evaluate_participatory_validation(ParticipatoryWave::Wave1PreBeta, &low_edu_short);
        assert_eq!(r_edu.low_education_count, 29);
        assert!(!r_edu.low_education_quota_met);
        assert!(!r_edu.sample_valid);
        assert!(r_edu.release_blocked);
    }

    #[test]
    fn stop_the_line_triggers_on_task1_tasks2_to_4_and_plain_guide_jargon_leaks() {
        // 1. Task 1 = 47/60 (783_333 ppm < 800_000) -> Stop-the-Line
        let mut t1_fail = build_passing_national_sample(ParticipatoryWave::Wave2Continuous);
        for s in t1_fail.iter_mut().take(13) {
            s.task1_completed = false;
        }
        let r1 = evaluate_participatory_validation(ParticipatoryWave::Wave2Continuous, &t1_fail);
        assert_eq!(r1.task1_completion_ppm, (47 * SCALE) / 60);
        assert!(r1.stop_the_line_triggered);
        assert!(r1.release_blocked);
        assert!(r1.stop_the_line_reasons.iter().any(|r| matches!(
            r,
            StopTheLineReason::Task1BelowThreshold {
                actual_ppm,
                required_ppm: 800_000,
            } if *actual_ppm < 800_000
        )));

        // Exact Task 1 boundary 48/60 = 800_000 ppm passes
        let mut t1_exact = build_passing_national_sample(ParticipatoryWave::Wave2Continuous);
        for s in t1_exact.iter_mut().take(12) {
            s.task1_completed = false;
        }
        let r1_ok = evaluate_participatory_validation(ParticipatoryWave::Wave2Continuous, &t1_exact);
        assert_eq!(r1_ok.task1_completion_ppm, 800_000);
        assert!(!r1_ok.release_blocked);

        // 2. Task 3 = 44/60 (733_333 ppm < 750_000) -> Stop-the-Line even if Task 2 & 4 are 100%
        let mut t3_fail = build_passing_national_sample(ParticipatoryWave::Wave2Continuous);
        for s in t3_fail.iter_mut().take(16) {
            s.task3_completed = false;
        }
        let r3 = evaluate_participatory_validation(ParticipatoryWave::Wave2Continuous, &t3_fail);
        assert_eq!(r3.task3_completion_ppm, (44 * SCALE) / 60);
        assert!(r3.stop_the_line_triggered);
        assert!(r3.release_blocked);
        assert!(r3.stop_the_line_reasons.iter().any(|r| matches!(
            r,
            StopTheLineReason::Tasks2To4BelowThreshold {
                task_number: 3,
                required_ppm: 750_000,
                ..
            }
        )));

        // 3. Technical jargon leak when plainGuide: true -> Stop-the-Line
        let mut jargon_fail = build_passing_national_sample(ParticipatoryWave::Wave2Continuous);
        jargon_fail[5].plain_guide_active = true;
        jargon_fail[5].technical_jargon_leaks = 2;
        let rj = evaluate_participatory_validation(ParticipatoryWave::Wave2Continuous, &jargon_fail);
        assert_eq!(rj.plain_guide_jargon_leaks, 2);
        assert!(rj.stop_the_line_triggered);
        assert!(rj.release_blocked);
        assert!(rj.stop_the_line_reasons.iter().any(|r| matches!(
            r,
            StopTheLineReason::TechnicalJargonLeakInPlainGuide { leak_count: 2 }
        )));

        // Technical jargon in Audit Mode (plainGuide: false) must NOT trigger citizen Stop-the-Line
        let mut audit_mode = build_passing_national_sample(ParticipatoryWave::Wave2Continuous);
        audit_mode[5].plain_guide_active = false;
        audit_mode[5].technical_jargon_leaks = 4;
        let ra = evaluate_participatory_validation(ParticipatoryWave::Wave2Continuous, &audit_mode);
        assert_eq!(ra.plain_guide_jargon_leaks, 0);
        assert!(!ra.stop_the_line_triggered);
        assert!(ra.release_approved);
    }

    #[test]
    fn localized_voice_failure_emits_fallback_directive_without_blocking_national_release() {
        let mut sessions = build_passing_national_sample(ParticipatoryWave::Wave2Continuous);
        // Set all ("PE", "caatinga") sessions to comprehension 650_000 ppm (< 750_000)
        // and ("RS", "pampa") to 900_000 ppm but with 1 expression_confusion_count > 0.
        let mut confusion_marked = false;
        for s in &mut sessions {
            if s.uf == "PE" && s.biome_key == "caatinga" {
                s.regional_voice_comprehension_ppm = 650_000;
            }
            if s.uf == "RS" && s.biome_key == "pampa" && !confusion_marked {
                s.expression_confusion_count = 1;
                confusion_marked = true;
            }
        }

        let report = evaluate_participatory_validation(ParticipatoryWave::Wave2Continuous, &sessions);
        assert!(report.release_approved);
        assert!(!report.release_blocked);
        assert_eq!(report.localized_voice_fallbacks.len(), 2);

        let pe = &report.localized_voice_fallbacks[0];
        assert_eq!(pe.uf, "PE");
        assert_eq!(pe.biome_key, "caatinga");
        assert_eq!(pe.comprehension_ppm, 650_000);
        assert_eq!(pe.expression_confusion_count, 0);
        assert!(pe.fallback_to_neutral_plain_language);
        assert_eq!(pe.reason_code, "comprehension_below_750k_ppm");

        let rs = &report.localized_voice_fallbacks[1];
        assert_eq!(rs.uf, "RS");
        assert_eq!(rs.biome_key, "pampa");
        assert_eq!(rs.comprehension_ppm, 900_000);
        assert_eq!(rs.expression_confusion_count, 1);
        assert!(rs.fallback_to_neutral_plain_language);
        assert_eq!(rs.reason_code, "expression_confusion_detected");
    }

    #[test]
    fn field_protocol_safety_audit_rejects_and_signals_all_three_ethical_breaches() {
        let coercion_audit = FieldProtocolSafetyAudit {
            pwa_installed_in_coercion_area: true,
            real_cpf_used: false,
            local_storage_wiped: true,
        };
        assert!(!coercion_audit.is_compliant());
        assert!(coercion_audit.has_ethical_violation());
        assert_eq!(
            coercion_audit.violations(),
            vec![FieldSafetyViolationKind::PwaInstalledInCoercionArea]
        );

        let cpf_audit = FieldProtocolSafetyAudit {
            pwa_installed_in_coercion_area: false,
            real_cpf_used: true,
            local_storage_wiped: true,
        };
        assert!(cpf_audit.has_ethical_violation());
        assert_eq!(
            cpf_audit.violations(),
            vec![FieldSafetyViolationKind::RealCpfUsed]
        );

        let wipe_audit = FieldProtocolSafetyAudit {
            pwa_installed_in_coercion_area: false,
            real_cpf_used: false,
            local_storage_wiped: false,
        };
        assert!(wipe_audit.has_ethical_violation());
        assert_eq!(
            wipe_audit.violations(),
            vec![FieldSafetyViolationKind::LocalStorageNotWiped]
        );

        // Even with 60 additional clean sessions, 3 unsafe sessions are rejected and block release.
        let mut sessions = build_passing_national_sample(ParticipatoryWave::Wave2Continuous);
        let mut s_coercion = make_session(
            100,
            ParticipatoryWave::Wave2Continuous,
            MacroRegionCode::NE,
            "PE",
            "caatinga",
        );
        s_coercion.safety_audit = coercion_audit;
        let mut s_cpf = make_session(
            101,
            ParticipatoryWave::Wave2Continuous,
            MacroRegionCode::SE,
            "MG",
            "cerrado",
        );
        s_cpf.safety_audit = cpf_audit;
        let mut s_wipe = make_session(
            102,
            ParticipatoryWave::Wave2Continuous,
            MacroRegionCode::N,
            "AM",
            "amazonia",
        );
        s_wipe.safety_audit = wipe_audit;

        sessions.push(s_coercion);
        sessions.push(s_cpf);
        sessions.push(s_wipe);

        let report = evaluate_participatory_validation(ParticipatoryWave::Wave2Continuous, &sessions);
        assert_eq!(report.total_sessions_submitted, 63);
        assert_eq!(report.valid_sessions_count, 60);
        assert_eq!(report.rejected_sessions_count, 3);
        assert!(!report.safety_audit_passed);
        assert_eq!(report.coercion_area_violations, 1);
        assert_eq!(report.real_cpf_violations, 1);
        assert_eq!(report.unwiped_storage_violations, 1);
        assert!(report.release_blocked);
        assert!(!report.release_approved);
        assert!(report.stop_the_line_reasons.iter().any(|r| matches!(
            r,
            StopTheLineReason::EthicalSafetyViolation {
                rejected_sessions: 3,
                coercion_area_violations: 1,
                real_cpf_violations: 1,
                unwiped_storage_violations: 1,
            }
        )));
    }

    #[test]
    fn macro_region_code_maps_all_27_brazilian_ufs() {
        let expected = [
            ("AC", MacroRegionCode::N),
            ("AM", MacroRegionCode::N),
            ("AP", MacroRegionCode::N),
            ("PA", MacroRegionCode::N),
            ("RO", MacroRegionCode::N),
            ("RR", MacroRegionCode::N),
            ("TO", MacroRegionCode::N),
            ("AL", MacroRegionCode::NE),
            ("BA", MacroRegionCode::NE),
            ("CE", MacroRegionCode::NE),
            ("MA", MacroRegionCode::NE),
            ("PB", MacroRegionCode::NE),
            ("PE", MacroRegionCode::NE),
            ("PI", MacroRegionCode::NE),
            ("RN", MacroRegionCode::NE),
            ("SE", MacroRegionCode::NE),
            ("DF", MacroRegionCode::CO),
            ("GO", MacroRegionCode::CO),
            ("MS", MacroRegionCode::CO),
            ("MT", MacroRegionCode::CO),
            ("ES", MacroRegionCode::SE),
            ("MG", MacroRegionCode::SE),
            ("RJ", MacroRegionCode::SE),
            ("SP", MacroRegionCode::SE),
            ("PR", MacroRegionCode::S),
            ("RS", MacroRegionCode::S),
            ("SC", MacroRegionCode::S),
        ];
        for (uf, region) in expected {
            assert_eq!(MacroRegionCode::from_uf(uf), Some(region));
        }
        assert_eq!(MacroRegionCode::from_uf("XX"), None);
    }

    #[test]
    fn empty_sessions_wave_isolation_and_exact_voice_threshold_boundaries() {
        // Empty input fails closed without division-by-zero
        let empty = evaluate_participatory_validation(ParticipatoryWave::Wave2Continuous, &[]);
        assert_eq!(empty.valid_sessions_count, 0);
        assert!(!empty.sample_valid);
        assert!(empty.stop_the_line_triggered);
        assert!(empty.release_blocked);
        assert!(!empty.release_approved);

        // Wave isolation + exact 750_000 boundary vs combined failure
        let mut sessions = build_passing_national_sample(ParticipatoryWave::Wave2Continuous);
        // Set ("PE", "caatinga") to exact 750_000 ppm & 0 confusions -> no fallback
        // Set ("AM", "amazonia") to 749_999 ppm & 2 confusions -> combined fallback
        let mut marked_am = false;
        for s in &mut sessions {
            if s.uf == "PE" && s.biome_key == "caatinga" {
                s.regional_voice_comprehension_ppm = 750_000;
            }
            if s.uf == "AM" && s.biome_key == "amazonia" {
                s.regional_voice_comprehension_ppm = 749_999;
                if !marked_am {
                    s.expression_confusion_count = 2;
                    marked_am = true;
                }
            }
        }
        // Add a failing Wave1PreBeta session that must be ignored when evaluating Wave2Continuous
        let mut wave1_extra = make_session(
            999,
            ParticipatoryWave::Wave1PreBeta,
            MacroRegionCode::N,
            "PA",
            "amazonia",
        );
        wave1_extra.technical_jargon_leaks = 99;
        wave1_extra.safety_audit.real_cpf_used = true;
        sessions.push(wave1_extra);

        let report = evaluate_participatory_validation(ParticipatoryWave::Wave2Continuous, &sessions);
        assert_eq!(report.total_sessions_submitted, 60);
        assert!(report.safety_audit_passed);
        assert!(report.release_approved);
        assert_eq!(report.localized_voice_fallbacks.len(), 1);
        assert_eq!(report.localized_voice_fallbacks[0].uf, "AM");
        assert_eq!(report.localized_voice_fallbacks[0].biome_key, "amazonia");
        assert_eq!(
            report.localized_voice_fallbacks[0].reason_code,
            "comprehension_below_750k_and_expression_confusion"
        );
    }
}
