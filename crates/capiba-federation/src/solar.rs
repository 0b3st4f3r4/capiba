//! Energetic vital margin engine (`SolarWatchdogEngine`) strictly decoupled from Byzantine fraud.
//!
//! Uses purely fixed-point integer arithmetic (`UNIT = 1_000_000`), maps unpowered/LVD bus readings
//! cleanly to [`CoddValue::ApplicableUnknown`] instead of coercing `0.0 V` to a valid zero, enforces
//! non-compensatory `min(s_voltage, s_soc)`, applies integer EMA + Schmitt-trigger hysteresis, and
//! commits pre-LVD checkpoints under 2PC durability without ever emitting fraud certificates.

use core::sync::atomic::Ordering;

use capiba_stoch::math::{CoddValue, UNIT};

use crate::custody::CustodyLedger;
use crate::error::FederationError;
use crate::metrics::LockFreeMetrics;

/// Fixed-point physical telemetry reading from a local solar/battery bus.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SolarReading {
    /// Scaled bus voltage headroom in millionths (`0..=UNIT`).
    pub voltage_scaled: i64,
    /// Scaled state-of-charge headroom in millionths (`0..=UNIT`).
    pub soc_scaled: i64,
    /// `false` when low-voltage disconnection / unpowered bus makes voltage unobservable.
    pub bus_powered: bool,
}

/// Schmitt-trigger conservation state protecting physical battery survival ahead of LVD.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum SolarState {
    /// Full nominal operating headroom (`kappa_scale = 1_000_000`).
    Nominal,
    /// Cautionary headroom tightening (`kappa_scale = 750_000`).
    Caution,
    /// Precautionary load conservation (`kappa_scale = 350_000`).
    Conserve,
    /// Imminent low-voltage disconnect requiring 2PC checkpoint and `kappa_scale = 0`.
    PreLvdShutdown,
}

impl SolarState {
    /// Returns the outgoing conductance multiplier in millionths (`0..=UNIT`).
    #[must_use]
    pub const fn energy_kappa_scale_millionths(self) -> i64 {
        match self {
            Self::Nominal => UNIT,
            Self::Caution => 750_000,
            Self::Conserve => 350_000,
            Self::PreLvdShutdown => 0,
        }
    }
}

/// Threshold configuration governing fixed-point EMA smoothing and Schmitt hysteresis.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SolarWatchdogConfig {
    /// Numerator of EMA weight (`alpha = alpha_num / alpha_den`, `1 <= alpha_num <= alpha_den`).
    pub alpha_num: i64,
    /// Denominator of EMA weight (`alpha_den > 0`).
    pub alpha_den: i64,
    /// Floor entering `PreLvdShutdown` (`< conserve_enter`).
    pub lvd_enter: i64,
    /// Recovery threshold leaving `PreLvdShutdown` (`> lvd_enter`).
    pub lvd_recover: i64,
    /// Floor entering `Conserve` (`< caution_enter`).
    pub conserve_enter: i64,
    /// Recovery threshold leaving `Conserve` (`> conserve_enter`).
    pub conserve_recover: i64,
    /// Floor entering `Caution`.
    pub caution_enter: i64,
    /// Recovery threshold leaving `Caution` (`> caution_enter`).
    pub caution_recover: i64,
}

impl SolarWatchdogConfig {
    /// Validated default physical watchdog thresholds scaled in millionths.
    #[must_use]
    pub const fn default_calibrated() -> Self {
        Self {
            alpha_num: 1,
            alpha_den: 4,
            lvd_enter: 150_000,
            lvd_recover: 220_000,
            conserve_enter: 350_000,
            conserve_recover: 420_000,
            caution_enter: 600_000,
            caution_recover: 680_000,
        }
    }

    fn validate(self) -> Result<(), FederationError> {
        if self.alpha_den <= 0
            || self.alpha_num <= 0
            || self.alpha_num > self.alpha_den
            || !(0..self.lvd_recover).contains(&self.lvd_enter)
            || self.lvd_recover > self.conserve_enter
            || self.conserve_enter >= self.conserve_recover
            || self.conserve_recover > self.caution_enter
            || self.caution_enter >= self.caution_recover
            || self.caution_recover > UNIT
        {
            return Err(FederationError::InvalidConfiguration(
                "invalid SolarWatchdogConfig EMA or hysteresis ordering",
            ));
        }
        Ok(())
    }
}

/// Output emitted by [`SolarWatchdogEngine::step_reading`], carrying strictly vital headroom
/// (structurally incapable of representing or emitting `SignedFraudProof`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct WatchdogStepOutcome {
    /// Codd relational classification of bus voltage (`ApplicableUnknown` when unpowered).
    pub voltage_codd: CoddValue,
    /// Instantaneous non-compensatory vital floor (`min(s_v, s_soc)`).
    pub raw_vital_floor: i64,
    /// Smoothed fixed-point EMA floor driving hysteresis transitions.
    pub ema_vital_floor: i64,
    /// Current hysteresis operating state.
    pub state: SolarState,
    /// Conductance scale (`0..=UNIT`) passed to local coupling throttling.
    pub energy_kappa_scale_millionths: i64,
    /// `true` if entering `PreLvdShutdown` triggered an immediate 2PC custody checkpoint.
    pub checkpoint_written: bool,
}

/// Stateful per-node energy-survival monitor decoupled from adversarial fraud certification.
pub struct SolarWatchdogEngine {
    config: SolarWatchdogConfig,
    state: SolarState,
    ema_floor: Option<i64>,
    consecutive_lvd_raw_readings: u8,
}

impl SolarWatchdogEngine {
    /// Constructs a validated watchdog engine starting in [`SolarState::Nominal`].
    pub fn new(config: SolarWatchdogConfig) -> Result<Self, FederationError> {
        config.validate()?;
        Ok(Self {
            config,
            state: SolarState::Nominal,
            ema_floor: None,
            consecutive_lvd_raw_readings: 0,
        })
    }

    /// Hydrates a watchdog engine from the latest custody contingency record (`CAP-47-3`).
    ///
    /// If the active contingency tape holds a pre-LVD checkpoint whose smoothed EMA vital floor
    /// remains below `config.lvd_recover`, boots directly into [`SolarState::PreLvdShutdown`]
    /// with `solar_kappa_scale_millionths = 0` so hysteresis recovery (`B_wake > B_cut`) survives
    /// process restarts.
    pub fn new_hydrated_from_custody(
        config: SolarWatchdogConfig,
        ledger: &CustodyLedger,
        metrics: &LockFreeMetrics,
    ) -> Result<Self, FederationError> {
        let mut engine = Self::new(config)?;
        let heads = ledger.heads()?;
        if heads.contingency_active_seq > 0 {
            let rec = ledger.read_contingency(heads.contingency_active_seq)?;
            if rec.payload.len() == 16
                && let Some(raw_bytes) = rec.payload.get(0..8)
                && let Ok(arr) = <[u8; 8]>::try_from(raw_bytes)
            {
                let ema = i64::from_le_bytes(arr);
                if ema < config.lvd_recover {
                    engine.state = SolarState::PreLvdShutdown;
                    engine.ema_floor = Some(ema);
                    engine.consecutive_lvd_raw_readings = 0;
                    metrics
                        .solar_kappa_scale_millionths
                        .store(0, Ordering::Release);
                    return Ok(engine);
                }
            }
        }
        metrics.solar_kappa_scale_millionths.store(
            u64::try_from(engine.state.energy_kappa_scale_millionths().max(0)).unwrap_or(0),
            Ordering::Release,
        );
        Ok(engine)
    }

    /// Current Schmitt-trigger conservation state.
    #[must_use]
    pub const fn state(&self) -> SolarState {
        self.state
    }

    /// Processes a physical telemetry reading, maps unpowered bus readings to `ApplicableUnknown`,
    /// updates EMA + hysteresis, updates lock-free metrics, and writes a durable 2PC pre-LVD
    /// custody checkpoint when transitioning into [`SolarState::PreLvdShutdown`].
    pub fn step_reading(
        &mut self,
        reading: SolarReading,
        valid_ts: u64,
        tx_ts: u64,
        ledger: &CustodyLedger,
        metrics: &LockFreeMetrics,
    ) -> Result<WatchdogStepOutcome, FederationError> {
        if valid_ts > tx_ts {
            return Err(FederationError::ProtocolInvariant(
                "solar reading violates valid_ts <= tx_ts",
            ));
        }
        let soc = reading.soc_scaled.clamp(0, UNIT);
        let voltage_codd = if reading.bus_powered {
            CoddValue::Known(reading.voltage_scaled.clamp(0, UNIT))
        } else {
            CoddValue::ApplicableUnknown
        };

        let raw_vital_floor = match voltage_codd {
            CoddValue::Known(v) => v.min(soc),
            // Unpowered / unobservable voltage collapses local vital floor conservatively.
            CoddValue::ApplicableUnknown => 0,
            CoddValue::Inapplicable | CoddValue::NotAskable => 0,
        };

        let mut ema = match self.ema_floor {
            None => raw_vital_floor,
            Some(prev) => {
                let a_num = i128::from(self.config.alpha_num);
                let a_den = i128::from(self.config.alpha_den);
                let blended =
                    (a_num * i128::from(raw_vital_floor) + (a_den - a_num) * i128::from(prev))
                        / a_den;
                i64::try_from(blended).map_err(|_| {
                    FederationError::InvalidConfiguration("EMA intermediate exceeded i64")
                })?
            }
        };

        let prev_state = self.state;
        if raw_vital_floor < self.config.lvd_enter {
            self.consecutive_lvd_raw_readings = self.consecutive_lvd_raw_readings.saturating_add(1);
        } else {
            self.consecutive_lvd_raw_readings = 0;
        }

        // Debounce de 2 leituras consecutivas (`DEC-020`):
        // - 2 leituras brutas seguidas < lvd_enter entram imediatamente em PreLvdShutdown (sem lag de 7 ticks da EMA)
        //   e ajustam `ema_floor` para baixo preservando a histerese de Schmitt até `lvd_recover`.
        // - 1 única leitura ruidosa I2C não dispara flapping para PreLvdShutdown.
        self.state = if self.consecutive_lvd_raw_readings >= 2 {
            ema = ema.min(raw_vital_floor);
            SolarState::PreLvdShutdown
        } else if prev_state == SolarState::PreLvdShutdown
            && raw_vital_floor < self.config.lvd_recover
        {
            SolarState::PreLvdShutdown
        } else {
            let candidate = next_schmitt_state(prev_state, ema, &self.config);
            if candidate == SolarState::PreLvdShutdown && prev_state != SolarState::PreLvdShutdown {
                SolarState::Conserve
            } else {
                candidate
            }
        };
        self.ema_floor = Some(ema);
        let kappa = self.state.energy_kappa_scale_millionths();
        metrics.solar_kappa_scale_millionths.store(
            u64::try_from(kappa.max(0)).unwrap_or(0),
            Ordering::Release,
        );

        let entering_pre_lvd =
            self.state == SolarState::PreLvdShutdown && prev_state != SolarState::PreLvdShutdown;
        let exiting_pre_lvd =
            prev_state == SolarState::PreLvdShutdown && self.state != SolarState::PreLvdShutdown;
        let mut checkpoint_written = false;
        if entering_pre_lvd || exiting_pre_lvd {
            let mut payload = [0_u8; 16];
            payload[0..8].copy_from_slice(&ema.to_le_bytes());
            payload[8..16].copy_from_slice(&soc.to_le_bytes());
            ledger.append_contingency(valid_ts, tx_ts, &payload)?;
            metrics.redb_checkpoints_total.fetch_add(1, Ordering::Relaxed);
            checkpoint_written = entering_pre_lvd;
        }

        Ok(WatchdogStepOutcome {
            voltage_codd,
            raw_vital_floor,
            ema_vital_floor: ema,
            state: self.state,
            energy_kappa_scale_millionths: kappa,
            checkpoint_written,
        })
    }
}

const fn next_schmitt_state(
    current: SolarState,
    ema: i64,
    cfg: &SolarWatchdogConfig,
) -> SolarState {
    if ema < cfg.lvd_enter {
        return SolarState::PreLvdShutdown;
    }
    match current {
        SolarState::Nominal => {
            if ema < cfg.conserve_enter {
                SolarState::Conserve
            } else if ema < cfg.caution_enter {
                SolarState::Caution
            } else {
                SolarState::Nominal
            }
        }
        SolarState::Caution => {
            if ema < cfg.conserve_enter {
                SolarState::Conserve
            } else if ema >= cfg.caution_recover {
                SolarState::Nominal
            } else {
                SolarState::Caution
            }
        }
        SolarState::Conserve => {
            if ema >= cfg.conserve_recover {
                if ema >= cfg.caution_recover {
                    SolarState::Nominal
                } else {
                    SolarState::Caution
                }
            } else {
                SolarState::Conserve
            }
        }
        SolarState::PreLvdShutdown => {
            if ema >= cfg.lvd_recover {
                if ema >= cfg.conserve_recover {
                    SolarState::Caution
                } else {
                    SolarState::Conserve
                }
            } else {
                SolarState::PreLvdShutdown
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn solar_two_reading_debounce_avoids_glitch_and_ema_lag() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1);
        let dir = std::env::temp_dir().join(format!("capiba_solar_debounce_{unique}"));
        let ledger = CustodyLedger::open_with_key(&dir, [0x42_u8; 32]).expect("open ledger");
        let metrics = LockFreeMetrics::new();
        let mut engine =
            SolarWatchdogEngine::new(SolarWatchdogConfig::default_calibrated()).expect("cfg");

        // Warm nominal reading
        let s0 = engine
            .step_reading(
                SolarReading {
                    voltage_scaled: 900_000,
                    soc_scaled: 900_000,
                    bus_powered: true,
                },
                1,
                1,
                &ledger,
                &metrics,
            )
            .expect("nominal");
        assert_eq!(s0.state, SolarState::Nominal);

        // Single 1-tick I2C glitch must NOT trigger PreLvdShutdown
        let glitch = engine
            .step_reading(
                SolarReading {
                    voltage_scaled: 0,
                    soc_scaled: 100_000,
                    bus_powered: false,
                },
                2,
                2,
                &ledger,
                &metrics,
            )
            .expect("glitch");
        assert_ne!(glitch.state, SolarState::PreLvdShutdown);
        assert!(!glitch.checkpoint_written);

        // Nominal recovery resets debounce counter
        let rec = engine
            .step_reading(
                SolarReading {
                    voltage_scaled: 900_000,
                    soc_scaled: 900_000,
                    bus_powered: true,
                },
                3,
                3,
                &ledger,
                &metrics,
            )
            .expect("recover");
        assert_ne!(rec.state, SolarState::PreLvdShutdown);

        // 2 consecutive brownout readings MUST enter PreLvdShutdown on tick 2 (without 7-tick EMA lag)
        let b1 = engine
            .step_reading(
                SolarReading {
                    voltage_scaled: 0,
                    soc_scaled: 800_000,
                    bus_powered: false,
                },
                4,
                4,
                &ledger,
                &metrics,
            )
            .expect("brownout 1");
        assert_ne!(b1.state, SolarState::PreLvdShutdown);

        let b2 = engine
            .step_reading(
                SolarReading {
                    voltage_scaled: 0,
                    soc_scaled: 800_000,
                    bus_powered: false,
                },
                5,
                5,
                &ledger,
                &metrics,
            )
            .expect("brownout 2");
        assert_eq!(b2.state, SolarState::PreLvdShutdown);
        assert!(b2.checkpoint_written);

        // Schmitt hysteresis hold: reading in [lvd_enter, lvd_recover) must stay in PreLvdShutdown
        let hold = engine
            .step_reading(
                SolarReading {
                    voltage_scaled: 160_000,
                    soc_scaled: 800_000,
                    bus_powered: true,
                },
                6,
                6,
                &ledger,
                &metrics,
            )
            .expect("hysteresis hold");
        assert_eq!(hold.state, SolarState::PreLvdShutdown);

        // Cold restart hydration (`CAP-47-3`): boots in PreLvdShutdown with kappa=0 and enforces B_wake > B_cut
        let metrics_reboot = LockFreeMetrics::new();
        let mut rebooted = SolarWatchdogEngine::new_hydrated_from_custody(
            SolarWatchdogConfig::default_calibrated(),
            &ledger,
            &metrics_reboot,
        )
        .expect("hydrate");
        assert_eq!(rebooted.state(), SolarState::PreLvdShutdown);
        assert_eq!(
            metrics_reboot
                .solar_kappa_scale_millionths
                .load(Ordering::Relaxed),
            0
        );
        // Reading inside [lvd_enter, lvd_recover) stays halted
        let post_boot_hold = rebooted
            .step_reading(
                SolarReading {
                    voltage_scaled: 180_000,
                    soc_scaled: 800_000,
                    bus_powered: true,
                },
                7,
                7,
                &ledger,
                &metrics_reboot,
            )
            .expect("post boot hold");
        assert_eq!(post_boot_hold.state, SolarState::PreLvdShutdown);

        // Sustained reading >= lvd_recover leaves PreLvdShutdown
        for ts in 8..=12 {
            let _ = rebooted
                .step_reading(
                    SolarReading {
                        voltage_scaled: 500_000,
                        soc_scaled: 800_000,
                        bus_powered: true,
                    },
                    ts,
                    ts,
                    &ledger,
                    &metrics_reboot,
                )
                .expect("recovery tick");
        }
        assert_ne!(rebooted.state(), SolarState::PreLvdShutdown);

        // 2nd cold restart AFTER recovery must boot nominal (`kappa > 0`), never latched forever (`P1-4B1`)
        let metrics_post_recover = LockFreeMetrics::new();
        let rebooted_nominal = SolarWatchdogEngine::new_hydrated_from_custody(
            SolarWatchdogConfig::default_calibrated(),
            &ledger,
            &metrics_post_recover,
        )
        .expect("hydrate after recovery");
        assert_ne!(rebooted_nominal.state(), SolarState::PreLvdShutdown);
        assert!(
            metrics_post_recover
                .solar_kappa_scale_millionths
                .load(Ordering::Acquire)
                > 0
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn step_reading_rejects_bitemporal_valid_after_tx() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1);
        let dir = std::env::temp_dir().join(format!("capiba_solar_bitemp_{unique}"));
        let ledger = CustodyLedger::open_with_key(&dir, [0x21_u8; 32]).expect("open custody");
        let metrics = LockFreeMetrics::new();
        let mut engine =
            SolarWatchdogEngine::new(SolarWatchdogConfig::default_calibrated()).expect("engine");
        let err = engine
            .step_reading(
                SolarReading {
                    voltage_scaled: 900_000,
                    soc_scaled: 900_000,
                    bus_powered: true,
                },
                200,
                100,
                &ledger,
                &metrics,
            )
            .expect_err("valid_ts > tx_ts must fail");
        assert!(matches!(err, FederationError::ProtocolInvariant(_)));
        assert_eq!(engine.state(), SolarState::Nominal);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
