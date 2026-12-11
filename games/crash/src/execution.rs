//! Canonical shared Crash V1 arithmetic. No clock, networking or wallet authority.
//! All multipliers are hundredths; times are elapsed integer milliseconds.
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

pub const RULES_DESCRIPTOR: &str = "shansak-crash-v1:scale=100;rtpBps=9700;minTarget=101;maxTarget=10000000;crashCap=10000001;minWagerWei=2500000000000000;amount=u128;hmac=SHA256(seed,ASCII(SHANSAK_CRASH_V1)||headerDigest||SHA256(verifiedDrandSignature));prefix=u64be;cdf=shifted;strict=true;curveQ=1000000000000;curveBase=1000060001800;curve=lsb-square-floor-saturate;maxElapsedMs=191883;payout=floor;auto=finite-ceiling;manual=first-valid-floor;conflict=keeper-fault";
pub const SCALE: u32 = 100;
pub const RTP_BPS: u32 = 9700;
pub const MIN_TARGET: u32 = 101;
pub const MAX_TARGET: u32 = 10_000_000;
pub const CRASH_CAP: u32 = MAX_TARGET + 1;
pub const MIN_WAGER_WEI: u128 = 2_500_000_000_000_000;
pub const MAX_ELAPSED_MS: u32 = 191_883;
const Q: u128 = 1_000_000_000_000;
// Fixed rational per-ms growth factor (approximately exp(0.00006)).
const BASE: u128 = 1_000_060_001_800;
const LIMIT: u128 = CRASH_CAP as u128 * Q / SCALE as u128;
const DOMAIN: &[u8] = b"SHANSAK_CRASH_V1";

/// Inputs must already be authenticated by the protocol. The shared header
/// digest binds the chain, controller, rules, timing and selected beacon round.
/// randomness = SHA256(canonical, verified drand signature bytes).
pub fn derive_crash(
    server_seed: &[u8; 32],
    header_digest: &[u8; 32],
    randomness: &[u8; 32],
) -> u32 {
    let mut mac = Hmac::<Sha256>::new_from_slice(server_seed).expect("fixed-length key");
    mac.update(DOMAIN);
    mac.update(header_digest);
    mac.update(randomness);
    let digest = mac.finalize().into_bytes();
    let mut prefix = [0u8; 8];
    prefix.copy_from_slice(&digest[..8]);
    crash_from_u64(u64::from_be_bytes(prefix))
}

/// Shifted inverse CDF: target < crash iff raw >= target for every eligible target.
pub fn crash_from_u64(h: u64) -> u32 {
    let n = 1u128 << 64;
    let raw = (RTP_BPS as u128 * SCALE as u128 * n) / (10_000 * (n - h as u128));
    if raw < SCALE as u128 {
        SCALE
    } else if raw >= MAX_TARGET as u128 {
        CRASH_CAP
    } else {
        raw as u32 + 1
    }
}

/// Canonical fixed-point exponentiation, rounding down on each multiply;
/// operation order is part of the rules, not an interchangeable approximation.
/// LIMIT^2 < 2^128, including intermediate products.
pub fn multiplier_at_ms(mut ms: u32) -> u32 {
    if ms >= MAX_ELAPSED_MS {
        return CRASH_CAP;
    }
    let mut a = Q;
    let mut b = BASE;
    while ms != 0 {
        if ms & 1 != 0 {
            a = (a * b / Q).min(LIMIT);
        }
        ms >>= 1;
        if ms != 0 {
            b = (b * b / Q).min(LIMIT);
        }
    }
    (a * SCALE as u128 / Q) as u32
}

/// First millisecond at which the canonical curve reaches or exceeds target.
/// High multipliers can share the same millisecond; committed automatic
/// targets are ordered by multiplier, not rounded crossing time.
pub fn crossing_ms(target: u32) -> Option<u32> {
    if !(SCALE..=CRASH_CAP).contains(&target) {
        return None;
    }
    let (mut lo, mut hi) = (0, MAX_ELAPSED_MS);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if multiplier_at_ms(mid) >= target {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    Some(lo)
}

pub fn valid_target(target: u32) -> bool {
    (MIN_TARGET..=MAX_TARGET).contains(&target)
}

/// Gross return includes stake. Checked u128 wire amount range; divide first
/// to avoid rejecting representable results because of intermediate overflow.
pub fn max_gross_payout(wager: u128, target: u32) -> Option<u128> {
    if wager < MIN_WAGER_WEI || !valid_target(target) {
        return None;
    }
    let t = target as u128;
    (wager / 100)
        .checked_mul(t)?
        .checked_add((wager % 100) * t / 100)
}

/// Pure settlement, after signature validation and evidence selection.
/// `manual` is (elapsed_ms, player-signed floor). Invalid evidence returns
/// None, not an automatic fallback. A legitimate post-crash arrival does not
/// override an earlier committed auto target. Auto target is always finite
/// (the visible ceiling is used when the player chooses no earlier target).
pub fn settle(
    wager: u128,
    auto_target: u32,
    crash: u32,
    manual: Option<(u32, u32)>,
) -> Option<(u32, u128)> {
    max_gross_payout(wager, auto_target)?;
    if !(SCALE..=CRASH_CAP).contains(&crash) {
        return None;
    }
    let mut effective = auto_target;
    if let Some((ms, floor)) = manual {
        if !valid_target(floor) {
            return None;
        }
        let m = multiplier_at_ms(ms);
        if m < floor {
            return None;
        }
        if m < crash {
            effective = effective.min(m);
        }
    }
    let payout = if effective < crash {
        max_gross_payout(wager, effective)?
    } else {
        0
    };
    Some((effective, payout))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn full_curve_and_crossings() {
        let mut last = SCALE;
        for ms in 0..=MAX_ELAPSED_MS {
            let m = multiplier_at_ms(ms);
            assert!(m >= last && m <= CRASH_CAP);
            last = m;
        }
        assert_eq!(last, CRASH_CAP);
        for (t, ms) in [
            (101, 166),
            (150, 6758),
            (200, 11553),
            (500, 26824),
            (1000, 38377),
            (10000, 76753),
            (MAX_TARGET, 191883),
            (CRASH_CAP, 191883),
        ] {
            assert_eq!(crossing_ms(t), Some(ms));
            assert!(multiplier_at_ms(ms) >= t);
            assert!(multiplier_at_ms(ms - 1) < t);
        }
    }
    #[test]
    fn exact_inverse_cdf_boundaries() {
        let n = 1u128 << 64;
        assert_eq!(crash_from_u64(0), 100);
        assert_eq!(crash_from_u64(u64::MAX), CRASH_CAP);
        for t in MIN_TARGET..=MAX_TARGET {
            let winning_d = 97 * n / t as u128;
            let first = (n - winning_d) as u64;
            assert!(crash_from_u64(first) > t);
            assert!(crash_from_u64(first - 1) <= t);
        }
    }
    #[test]
    fn settle_strict_floor_and_auto() {
        let w = MIN_WAGER_WEI;
        assert_eq!(settle(w, 200, 200, None), Some((200, 0)));
        assert_eq!(settle(w, 200, 201, None), Some((200, w * 2)));
        assert_eq!(settle(w, 400, 500, Some((11553, 200))), Some((200, w * 2)));
        assert_eq!(
            settle(w, 150, 500, Some((11553, 200))),
            Some((150, w * 150 / 100))
        );
        assert_eq!(settle(w, 400, 500, Some((11553, 201))), None);
        assert_eq!(
            settle(w, MAX_TARGET, CRASH_CAP, None),
            Some((MAX_TARGET, w * 100000))
        );
        assert_eq!(settle(w, 100, 200, None), None);
        assert_eq!(max_gross_payout(u128::MAX, MAX_TARGET), None);
        assert_eq!(
            settle(w, 150, 180, Some((11553, 200))),
            Some((150, w * 150 / 100))
        );
    }
}
