//! Pure `U256` fixed-point orderbook and intent arithmetic.
//! Zero floating point, zero panics.

use ruint::aliases::U256;

use crate::constants::{
    BPS_DENOM, CLAIM_BURN_BPS, MIN_CLAIM_BURN_RAW, MIN_CLAIM_BURN_V2_RAW,
    UNIFIED_MIN_TRADE_ACTIVATION_BLOCK,
};
use crate::ops::EmissionCurve;
use crate::types::ProtocolError;

#[inline]
fn to_u256(v: u128) -> U256 {
    U256::from(v)
}

#[inline]
fn try_to_u128(v: U256) -> Result<u128, ProtocolError> {
    u128::try_from(v).map_err(|_| ProtocolError::Overflow)
}

/// Floor division `floor(num / den)`.
pub fn floor_div(num: U256, den: U256) -> Result<U256, ProtocolError> {
    if den.is_zero() {
        return Err(ProtocolError::DivisionByZero);
    }
    Ok(num / den)
}

/// Ceiling division `ceil(num / den)`.
pub fn ceil_div(num: U256, den: U256) -> Result<U256, ProtocolError> {
    if den.is_zero() {
        return Err(ProtocolError::DivisionByZero);
    }
    if num.is_zero() {
        return Ok(U256::ZERO);
    }
    let q = num / den;
    let r = num % den;
    if r.is_zero() {
        Ok(q)
    } else {
        q.checked_add(U256::from(1u8)).ok_or(ProtocolError::Overflow)
    }
}

pub fn compute_bps_floor(amount: u128, bps: u16) -> Result<u128, ProtocolError> {
    let num = to_u256(amount)
        .checked_mul(U256::from(bps))
        .ok_or(ProtocolError::Overflow)?;
    try_to_u128(floor_div(num, to_u256(BPS_DENOM))?)
}

pub fn compute_bps_ceil(amount: u128, bps: u16) -> Result<u128, ProtocolError> {
    let num = to_u256(amount)
        .checked_mul(U256::from(bps))
        .ok_or(ProtocolError::Overflow)?;
    try_to_u128(ceil_div(num, to_u256(BPS_DENOM))?)
}

/// Computes exact proportional L2 tokens reserved for a given L1 HIVE claim payment.
pub fn compute_order_token_amount(
    hive_amount: u128,
    order_sell_total: u128,
    order_want_hive: u128,
) -> Result<u128, ProtocolError> {
    if hive_amount == 0 || order_sell_total == 0 {
        return Err(ProtocolError::ZeroAmount);
    }
    if order_want_hive == 0 {
        return Err(ProtocolError::DivisionByZero);
    }
    let num = to_u256(hive_amount)
        .checked_mul(to_u256(order_sell_total))
        .ok_or(ProtocolError::Overflow)?;
    try_to_u128(floor_div(num, to_u256(order_want_hive))?)
}

/// Least L1 HIVE that pays for `token_amount` of an order at its price:
/// `ceil(token_amount * order_want_hive / order_sell_total)`.
pub fn compute_order_claim_price(
    token_amount: u128,
    order_sell_total: u128,
    order_want_hive: u128,
) -> Result<u128, ProtocolError> {
    if token_amount == 0 || order_want_hive == 0 {
        return Err(ProtocolError::ZeroAmount);
    }
    if order_sell_total == 0 {
        return Err(ProtocolError::DivisionByZero);
    }
    let num = to_u256(token_amount)
        .checked_mul(to_u256(order_want_hive))
        .ok_or(ProtocolError::Overflow)?;
    try_to_u128(ceil_div(num, to_u256(order_sell_total))?)
}

/// Anti-griefing L1 claim-lock fee with explicit minimum floor.
pub fn required_claim_burn_with_min(hive_amount: u128, min_burn_raw: u128) -> Result<u128, ProtocolError> {
    if hive_amount == 0 {
        return Err(ProtocolError::ZeroAmount);
    }
    let scaled = compute_bps_ceil(hive_amount, CLAIM_BURN_BPS)?;
    Ok(scaled.max(min_burn_raw))
}

/// Anti-griefing L1 claim-lock fee: `max(0.010 HIVE, ceil(hive_amount * 10 / 10_000))` (pre-activation rule).
pub fn required_claim_burn(hive_amount: u128) -> Result<u128, ProtocolError> {
    required_claim_burn_with_min(hive_amount, MIN_CLAIM_BURN_RAW)
}

/// Consensus L1 claim-lock fee active at `block_num` (`0.010 HIVE` floor before
/// `UNIFIED_MIN_TRADE_ACTIVATION_BLOCK`, `0.001 HIVE` floor at and after).
pub fn required_claim_burn_for_block(hive_amount: u128, block_num: u64) -> Result<u128, ProtocolError> {
    let min_burn = if block_num >= UNIFIED_MIN_TRADE_ACTIVATION_BLOCK {
        MIN_CLAIM_BURN_V2_RAW
    } else {
        MIN_CLAIM_BURN_RAW
    };
    required_claim_burn_with_min(hive_amount, min_burn)
}

/// Pure-integer `U256` cumulative tokens emitted by an HP Delegation Fair Launch after `elapsed_blocks`
/// active blocks out of `duration_blocks`.
///
/// Always satisfies:
/// - `F(0) == 0`
/// - `F(duration_blocks) == launch_supply` (100% exact telescope sum, zero dust lost)
/// - Monotonically non-decreasing across `[0, duration_blocks]`.
pub fn cumulative_hp_launch_emission(
    launch_supply: u128,
    duration_blocks: u64,
    curve: EmissionCurve,
    elapsed_blocks: u64,
) -> Result<u128, ProtocolError> {
    if duration_blocks == 0 {
        return Err(ProtocolError::DivisionByZero);
    }
    if elapsed_blocks == 0 || launch_supply == 0 {
        return Ok(0);
    }
    if elapsed_blocks >= duration_blocks {
        return Ok(launch_supply);
    }

    let s = to_u256(launch_supply);
    let d = U256::from(duration_blocks);
    let t = U256::from(elapsed_blocks);

    match curve {
        EmissionCurve::Flat => {
            let num = s.checked_mul(t).ok_or(ProtocolError::Overflow)?;
            try_to_u128(floor_div(num, d)?)
        }
        EmissionCurve::Decay => {
            // F(t) = S * (2 * D * t - t^2) / D^2  (2x rate at t=0 tapering linearly to 0 at t=D; 75% at midpoint)
            let two_d_t = U256::from(2u8)
                .checked_mul(d)
                .and_then(|v| v.checked_mul(t))
                .ok_or(ProtocolError::Overflow)?;
            let t_sq = t.checked_mul(t).ok_or(ProtocolError::Overflow)?;
            let factor = two_d_t.checked_sub(t_sq).ok_or(ProtocolError::Overflow)?;
            let num = s.checked_mul(factor).ok_or(ProtocolError::Overflow)?;
            let den = d.checked_mul(d).ok_or(ProtocolError::Overflow)?;
            try_to_u128(floor_div(num, den)?)
        }
        EmissionCurve::Halving => {
            // 4 equal epochs across `duration_blocks` with weights 8/15, 4/15, 2/15, 1/15 (sum = 15/15).
            // Exact integer boundaries: e0 = 0, e1 = D/4, e2 = D/2, e3 = 3D/4, e4 = D.
            let e1 = duration_blocks / 4;
            let e2 = duration_blocks / 2;
            let e3 = (duration_blocks.saturating_mul(3)) / 4;
            let e4 = duration_blocks;

            let (prev_weight, cur_weight, seg_start, seg_end): (u128, u128, u64, u64) =
                if elapsed_blocks < e1 {
                    (0, 8, 0, e1)
                } else if elapsed_blocks < e2 {
                    (8, 4, e1, e2)
                } else if elapsed_blocks < e3 {
                    (12, 2, e2, e3)
                } else {
                    (14, 1, e3, e4)
                };

            let seg_len = seg_end.saturating_sub(seg_start);
            let seg_elapsed = elapsed_blocks.saturating_sub(seg_start);
            // Total weight fraction = (prev_weight * seg_len + cur_weight * seg_elapsed) / (15 * seg_len)
            if seg_len == 0 {
                let num = s
                    .checked_mul(U256::from(prev_weight))
                    .ok_or(ProtocolError::Overflow)?;
                return try_to_u128(floor_div(num, U256::from(15u8))?);
            }
            let w_num = U256::from(prev_weight)
                .checked_mul(U256::from(seg_len))
                .and_then(|v| {
                    v.checked_add(
                        U256::from(cur_weight)
                            .checked_mul(U256::from(seg_elapsed))?,
                    )
                })
                .ok_or(ProtocolError::Overflow)?;
            let num = s.checked_mul(w_num).ok_or(ProtocolError::Overflow)?;
            let den = U256::from(15u8)
                .checked_mul(U256::from(seg_len))
                .ok_or(ProtocolError::Overflow)?;
            try_to_u128(floor_div(num, den)?)
        }
    }
}

/// Exact delta emitted between `prev_elapsed` and `next_elapsed` active blocks (zero cumulative drift).
pub fn compute_hp_launch_emission_delta(
    launch_supply: u128,
    duration_blocks: u64,
    curve: EmissionCurve,
    prev_elapsed: u64,
    next_elapsed: u64,
) -> Result<u128, ProtocolError> {
    if next_elapsed <= prev_elapsed {
        return Ok(0);
    }
    let a = cumulative_hp_launch_emission(launch_supply, duration_blocks, curve, prev_elapsed)?;
    let b = cumulative_hp_launch_emission(launch_supply, duration_blocks, curve, next_elapsed)?;
    Ok(b.saturating_sub(a))
}
