//! Linux monotonic time, tied to a wall-clock anchor at admission. Anchors
//! survive process restarts on the same boot; reboot invalidates old anchors.
use crate::protocol::Result;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Anchor {
    pub boot: String,
    pub mono_ms: u64,
    pub wall_ms: u64,
}
#[derive(Clone, Debug)]
pub struct Sample {
    pub mono_ms: u64,
    pub wall_ms: u64,
}
impl Sample {
    pub fn now() -> Result<Self> {
        Self::now_with_mono_ns().map(|(sample, _)| sample)
    }
    /// Capture the exact same monotonic reading for the millisecond protocol
    /// sample and for optional nanosecond-precision performance diagnostics.
    pub fn now_with_mono_ns() -> Result<(Self, u64)> {
        let mut t = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: t is valid writable storage for clock_gettime.
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) } != 0 {
            return Err("monotonic clock unavailable".into());
        }
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_millis();
        let mono_ns = u64::try_from(t.tv_sec)
            .ok()
            .and_then(|seconds| seconds.checked_mul(1_000_000_000))
            .and_then(|ns| ns.checked_add(t.tv_nsec as u64))
            .ok_or("monotonic clock overflow")?;
        Ok((
            Self {
                mono_ms: mono_ns / 1_000_000,
                wall_ms: u64::try_from(wall).map_err(|e| e.to_string())?,
            },
            mono_ns,
        ))
    }
}
impl Anchor {
    pub fn new(boot: &str, s: &Sample) -> Self {
        Self {
            boot: boot.into(),
            mono_ms: s.mono_ms,
            wall_ms: s.wall_ms,
        }
    }
    pub fn time(&self, boot: &str, s: &Sample, max_drift: u64) -> Result<u64> {
        if self.boot != boot {
            return Err("clock anchor belongs to a previous boot".into());
        }
        let t = self
            .wall_ms
            .checked_add(
                s.mono_ms
                    .checked_sub(self.mono_ms)
                    .ok_or("monotonic clock regressed")?,
            )
            .ok_or("clock overflow")?;
        if t.abs_diff(s.wall_ms) > max_drift {
            return Err("clock drift exceeds configured bound".into());
        }
        Ok(t)
    }
}
