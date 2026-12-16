// 📡 Signals → https://194-242-56-10.sslip.io/m/gh
use std::cmp::Ordering;

use hivedex_engine::state::{CandleRecord, HpLaunchState};
use hivedex_protocol::constants::{
    MAX_BATCH_RECIPIENTS, MAX_PAYLOAD_BYTES, MIN_INTENT_HIVE_RAW, MIN_ORDER_HIVE_V2_RAW,
};
use hivedex_protocol::math::compute_hp_launch_emission_delta;
use ruint::aliases::U256;
use serde::Serialize;
use serde_json::json;

use crate::config::ResolvedMarketConfig;
use crate::hive_tx::format_hive_l1;
use crate::ledger::{FlowSample, LimitBidRecord, TokenMarketState};

/// Synthetic bid ID base for auto-generated 10-level strategy bids (keeps custom Keychain bids < 10_000_000).
pub const STRATEGY_BID_ID_BASE: u64 = 10_000_000;

#[derive(Debug, Clone, Serialize)]
pub struct SolverQuoteResponse {
    pub solver: String,
    pub token: String,
    pub sell_amount: String,
    pub hive_out_raw: String,
    pub hive_out: String,
    pub price_hive: f64,
    pub spread_bps: u16,
    pub ttl_blocks: u64,
    pub source: String,
}

/// Target on-chain Ask rung to maintain on the HiveDEX Order Book.
#[derive(Debug, Clone, PartialEq)]
pub struct TargetAskRung {
    pub level: usize,
    pub offset_bps: u16,
    pub price_hive: f64,
    pub sell_tokens_raw: u128,
    pub want_hive_raw: u128,
}

/// Complete computed snapshot of a token's 10-level Bid & Ask ladders.
#[derive(Debug, Clone)]
pub struct LadderPlan {
    pub fair_price_hive: f64,
    pub reservation_price_hive: f64,
    pub inventory_ratio: f64,
    pub skew_bps: f64,
    pub realized_vol_bps: f64,
    pub velocity_sell_15m_hive_raw: u128,
    pub effective_min_spread_bps: u16,
    pub circuit_breaker_active: bool,
    pub bid_rungs: Vec<LimitBidRecord>,
    pub ask_rungs: Vec<TargetAskRung>,
}

/// Result of matching a user's `sell_amount_raw` across custom Keychain Limit Buys + strategy Bid Ladder.
#[derive(Debug, Clone)]
pub struct BidBookMatch {
    pub quote: SolverQuoteResponse,
    /// Custom Keychain bids consumed: `(bid_id, tokens_taken_raw, hive_paid_raw)` (excludes synthetic strategy rungs).
    pub custom_consumptions: Vec<(u64, u128, u128)>,
    /// Whether any synthetic strategy bid rung participated in this fill.
    pub used_strategy_ladder: bool,
}

/// Compute robust realized volatility (in bps) from recent 5m candle closes using median absolute
/// return, so a single sparse thin-market trade jump does not blow out spreads to 20%.
pub fn compute_realized_vol_bps(candle_closes: &[f64]) -> f64 {
    if candle_closes.len() < 3 {
        return 0.0;
    }
    let mut abs_returns = Vec::with_capacity(candle_closes.len() - 1);
    for w in candle_closes.windows(2) {
        if w[0] > 0.0 && w[1] > 0.0 {
            abs_returns.push(((w[1] - w[0]) / w[0]).abs());
        }
    }
    if abs_returns.len() < 2 {
        return 0.0;
    }
    abs_returns.sort_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));
    let med = if abs_returns.len() % 2 == 1 {
        abs_returns[abs_returns.len() / 2]
    } else {
        let hi = abs_returns.len() / 2;
        0.5 * (abs_returns[hi - 1] + abs_returns[hi])
    };
    (med * 10_000.0).min(5_000.0)
}

/// Largest relative move of the fair price that market candles may cause in one step.
pub const MAX_FAIR_STEP: f64 = 0.05;
/// Blocks (~5 minutes) that must pass after one such step before the next.
pub const FAIR_STEP_MIN_BLOCKS: u64 = 100;

/// `max_step` for [`blend_fair_with_market_candles`]: the full step once
/// `FAIR_STEP_MIN_BLOCKS` have passed since the last one, otherwise none.
pub fn fair_step_limit(last_step_block: u64, synced_block: u64) -> f64 {
    if synced_block >= last_step_block.saturating_add(FAIR_STEP_MIN_BLOCKS) {
        MAX_FAIR_STEP
    } else {
        0.0
    }
}

/// Compute a manipulation-resistant, recency-weighted market price anchor from recent hourly candles.
///
/// - Requires at least `0.500 HIVE` cumulative volume and `>= 2` trades across recent candles.
/// - Applies a 4-hour exponential time-decay half-life (4,800 Hive blocks) so fresh sustained
///   price discovery outweighs 20-hour-old prints while quiet markets keep their relative weights.
/// - Clamps the time-decayed VWAP to `[0.5x, 1.5x]` of the time-decayed candle median (each hour
///   gets at most 1 time-weight regardless of wash volume), blocking single-candle spoof prints.
pub fn compute_candle_market_anchor(candles: &[CandleRecord], ref_block: u64) -> Option<f64> {
    const MIN_ANCHOR_VOLUME_HIVE_RAW: u128 = 500; // 0.500 HIVE
    const MIN_ANCHOR_TRADES: u64 = 2;
    const HALF_LIFE_BLOCKS: f64 = 4_800.0; // 4 hours at 3s/block

    let max_candle_block = candles
        .iter()
        .filter(|c| c.close.is_finite() && c.close > 0.0 && c.volume_hive > 0 && c.trades > 0)
        .map(|c| c.bucket_block)
        .max()
        .unwrap_or(0);
    let anchor_ref_block = ref_block.max(max_candle_block);

    let mut total_vol: u128 = 0;
    let mut total_trades: u64 = 0;
    let mut total_vol_w: f64 = 0.0;
    let mut weighted_sum: f64 = 0.0;
    let mut total_time_w: f64 = 0.0;
    let mut time_weighted_closes: Vec<(f64, f64)> = Vec::new();

    for c in candles {
        if c.close.is_finite() && c.close > 0.0 && c.volume_hive > 0 && c.trades > 0 {
            let age_blocks = anchor_ref_block.saturating_sub(c.bucket_block) as f64;
            let time_decay = 0.5_f64.powf(age_blocks / HALF_LIFE_BLOCKS).max(1e-4);
            let vol_w = (c.volume_hive as f64) * time_decay;

            total_vol = total_vol.saturating_add(c.volume_hive);
            total_trades = total_trades.saturating_add(c.trades);
            total_vol_w += vol_w;
            weighted_sum += c.close * vol_w;
            total_time_w += time_decay;
            time_weighted_closes.push((c.close, time_decay));
        }
    }

    if total_vol < MIN_ANCHOR_VOLUME_HIVE_RAW
        || total_trades < MIN_ANCHOR_TRADES
        || total_vol_w <= 0.0
        || total_time_w <= 0.0
        || time_weighted_closes.is_empty()
    {
        return None;
    }

    let vwap = weighted_sum / total_vol_w;
    time_weighted_closes.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(Ordering::Equal));
    let half_time_w = total_time_w * 0.5;
    let mut acc_time_w = 0.0;
    let mut median = time_weighted_closes[time_weighted_closes.len() / 2].0;
    for &(price, tw) in &time_weighted_closes {
        acc_time_w += tw;
        if acc_time_w >= half_time_w {
            median = price;
            break;
        }
    }
    let anchor = vwap.clamp(median * 0.5, median * 1.5);
    (anchor.is_finite() && anchor > 0.0).then_some(anchor)
}

/// Manipulation-resistant, recency-weighted market price anchor for thin/nascent tokens.
///
/// - Uses [`compute_candle_market_anchor`] (cold-start markets with `< 0.500 HIVE` volume or
///   `< 2` trades remain safely anchored at `current_fair.max(floor_price)`).
/// - Rate-limits each adjustment to `±max_step` (see [`fair_step_limit`]) and enforces
///   `floor_price` and any operator-configured `max_price_hive`.
/// - Does NOT cap `fair_price_hive` to `remaining_hive_budget / total_supply`, because that
///   forces bots on successful/heavily-staked tokens (market cap > single-bot budget) to
///   underprice bids and dump asks below market; HIVE exposure is already bounded by
///   `hive_budget`, `max_single_buy_hive`, `daily_buy_cap_hive`, and the velocity circuit breaker.
#[allow(clippy::too_many_arguments)]
pub fn blend_fair_with_market_candles(
    current_fair: f64,
    floor_price: f64,
    candles: &[CandleRecord],
    ref_block: u64,
    _remaining_hive_budget_raw: u128,
    _circulating_supply_raw: u128,
    _token_precision: u8,
    max_price_hive: f64,
    max_step: f64,
) -> f64 {
    let floor = floor_price.max(1e-9);
    let base = current_fair.max(floor);

    let apply_hard_caps = |mut price: f64| -> f64 {
        if max_price_hive > 0.0 {
            price = price.min(max_price_hive);
        }
        price.max(1e-12)
    };

    let Some(anchor) = compute_candle_market_anchor(candles, ref_block) else {
        return apply_hard_caps(base);
    };

    let alpha = if anchor > base { 0.15 } else { 0.08 };
    let blended = base * (1.0 - alpha) + anchor * alpha;
    let next = blended.clamp(base * (1.0 - max_step), base * (1.0 + max_step)).max(floor);
    apply_hard_caps(next)
}

/// Sum rolling net sell flow into the bot over the last `window_secs`.
pub fn rolling_sell_flow_hive(flows: &[FlowSample], now_unix: u64, window_secs: u64) -> u128 {
    let cutoff = now_unix.saturating_sub(window_secs);
    let mut sell_sum: u128 = 0;
    let mut buy_sum: u128 = 0;
    for f in flows {
        if f.ts_unix >= cutoff {
            if f.is_sell_into_bot {
                sell_sum = sell_sum.saturating_add(f.hive_raw);
            } else {
                buy_sum = buy_sum.saturating_add(f.hive_raw);
            }
        }
    }
    sell_sum.saturating_sub(buy_sum)
}

/// Generate geometrically spaced rung offsets from `min_spread_bps` to `max_range_bps` across `levels` rungs.
pub fn geometric_rung_offsets_bps(
    levels: usize,
    min_spread_bps: u16,
    max_range_bps: u16,
) -> Vec<u16> {
    let n = levels.clamp(1, 20);
    let lo = (min_spread_bps as f64).max(25.0);
    let hi = (max_range_bps as f64).max(lo + 50.0);
    if n == 1 {
        return vec![lo.round() as u16];
    }
    let ratio = hi / lo;
    (0..n)
        .map(|i| {
            let t = (i as f64) / ((n - 1) as f64);
            let bps = (lo * ratio.powf(t)).round();
            (bps as u16).clamp(min_spread_bps, max_range_bps)
        })
        .collect()
}

/// Progressive liquidity depth weights across `levels` rungs (sum = 1.0; deeper size further from mid).
pub fn progressive_rung_weights(levels: usize, power: f64) -> Vec<f64> {
    let n = levels.clamp(1, 20);
    let p = power.clamp(0.5, 4.0);
    let raw: Vec<f64> = (1..=n).map(|i| (i as f64).powf(p)).collect();
    let total: f64 = raw.iter().sum();
    raw.into_iter().map(|w| w / total).collect()
}

/// Build the full 10-level Avellaneda-Stoikov + Velocity/Volatility Bid & Ask Ladder for one token.
#[cfg(test)]
pub fn build_market_ladder(
    cfg: &ResolvedMarketConfig,
    st: &TokenMarketState,
    token_precision: u8,
    liquid_tokens_raw: u128,
    candle_closes: &[f64],
    now_unix: u64,
) -> LadderPlan {
    build_market_ladder_with_min_ask(
        cfg,
        st,
        token_precision,
        liquid_tokens_raw,
        candle_closes,
        now_unix,
        hivedex_protocol::constants::MIN_ORDER_HIVE_V2_RAW,
    )
}

/// Build the 10-level Bid & Ask Ladder with an explicit minimum ask-order HIVE size.
#[cfg(test)]
pub fn build_market_ladder_with_min_ask(
    cfg: &ResolvedMarketConfig,
    st: &TokenMarketState,
    token_precision: u8,
    liquid_tokens_raw: u128,
    candle_closes: &[f64],
    now_unix: u64,
    min_ask_hive_raw: u128,
) -> LadderPlan {
    build_market_ladder_with_context(
        cfg,
        st,
        token_precision,
        liquid_tokens_raw,
        candle_closes,
        now_unix,
        min_ask_hive_raw,
        None,
        None,
    )
}

/// Build the 10-level Bid & Ask Ladder with an optional external best-ask ceiling (so bids never
/// cross above live asks) and an optional manipulation-resistant market ask floor (so lagging
/// `fair_price_hive` never dumps acquired inventory far below live market candles/book).
#[allow(clippy::too_many_arguments)]
pub fn build_market_ladder_with_context(
    cfg: &ResolvedMarketConfig,
    st: &TokenMarketState,
    token_precision: u8,
    liquid_tokens_raw: u128,
    candle_closes: &[f64],
    now_unix: u64,
    min_ask_hive_raw: u128,
    best_external_ask_hive: Option<f64>,
    market_ask_floor_hive: Option<f64>,
) -> LadderPlan {
    let mut fair = st.fair_price_hive.max(cfg.min_price_hive).max(1e-9);
    if cfg.max_price_hive > 0.0 {
        fair = fair.min(cfg.max_price_hive);
    }
    let remaining_hive_budget_raw = cfg.hive_budget_raw.saturating_sub(st.net_hive_spent_raw);
    let remaining_hive = (remaining_hive_budget_raw as f64) / 1_000.0;

    // "0" means no cap (auto-created markets; file markets with "0" have asks disabled at load).
    // A budget that does not fit the token's precision cannot be applied, so no asks are posted.
    let token_budget = parse_decimal_to_raw(&cfg.token_budget_str, token_precision);
    let token_budget_raw = *token_budget.as_ref().unwrap_or(&0);
    let active_tokens_raw = if token_budget_raw > 0 {
        liquid_tokens_raw.min(token_budget_raw)
    } else {
        liquid_tokens_raw
    };
    let tok_scale = 10f64.powi(token_precision as i32);
    let token_val_hive = ((active_tokens_raw as f64) / tok_scale) * fair;
    let total_val = token_val_hive + remaining_hive;

    // 1. Avellaneda-Stoikov Inventory Skew
    let inventory_ratio = if total_val > 0.0 {
        (token_val_hive / total_val).clamp(0.0, 1.0)
    } else {
        0.5
    };
    // Token-heavy (ratio > 0.5) => negative skew (lower bids & asks to shed inventory)
    // Token-light (ratio < 0.5) => positive skew (raise bids & asks to attract inventory)
    let skew_bps = (0.5 - inventory_ratio) * 2.0 * (cfg.inventory_skew_bps as f64);
    let reservation_price_hive = (fair * (1.0 + skew_bps / 10_000.0)).max(1e-9);

    // 2. Realized Volatility & Rolling Velocity Dynamic Spread
    let realized_vol_bps = compute_realized_vol_bps(candle_closes);
    let velocity_sell_15m_hive_raw =
        rolling_sell_flow_hive(&st.recent_flows, now_unix, cfg.velocity_window_secs);
    let vol_widen_bps = realized_vol_bps * 0.5;
    let vel_ratio = if cfg.hive_budget_raw > 0 {
        ((velocity_sell_15m_hive_raw as f64) / (cfg.hive_budget_raw as f64)).min(1.5)
    } else {
        0.0
    };
    let vel_widen_bps = vel_ratio * 600.0;
    let effective_min_spread_bps = ((cfg.min_spread_bps as f64) + vol_widen_bps + vel_widen_bps)
        .round()
        .clamp(cfg.min_spread_bps as f64, cfg.max_spread_bps as f64)
        as u16;

    let circuit_breaker_active = st.circuit_breaker_until_unix > now_unix
        || (cfg.circuit_breaker_15m_hive_raw > 0
            && velocity_sell_15m_hive_raw >= cfg.circuit_breaker_15m_hive_raw);

    let offsets =
        geometric_rung_offsets_bps(cfg.ladder_levels, effective_min_spread_bps, cfg.max_range_bps);
    let weights = progressive_rung_weights(cfg.ladder_levels, cfg.size_curve_power);

    // 3. Build 10-Level Bid Ladder (Green Bids)
    let mut bid_rungs = Vec::new();
    if cfg.post_bid_ladder && !circuit_breaker_active && remaining_hive_budget_raw >= MIN_INTENT_HIVE_RAW {
        let mut allocated_hive: u128 = 0;
        for (i, (&off_bps, &w)) in offsets.iter().zip(weights.iter()).enumerate() {
            if off_bps >= 9_500 {
                continue;
            }
            // Never bid above `fair * (1 - min_spread_bps / 10_000)` even under positive inventory
            // skew, preventing dump-to-pump feedback loops on token-light markets.
            let max_bid_vs_fair = fair * (1.0 - (cfg.min_spread_bps as f64) / 10_000.0);
            let mut bid_price =
                (reservation_price_hive * (1.0 - (off_bps as f64) / 10_000.0)).min(max_bid_vs_fair);
            if let Some(ext_ask) = best_external_ask_hive.filter(|p| p.is_finite() && *p > 0.0) {
                let ask_cap = ext_ask * (1.0 - (cfg.min_spread_bps as f64) / 10_000.0);
                bid_price = bid_price.min(ask_cap);
            }
            if cfg.max_price_hive > 0.0 {
                bid_price = bid_price.min(cfg.max_price_hive);
            }
            if bid_price <= 0.0 || !bid_price.is_finite() {
                continue;
            }
            let avail_hive = remaining_hive_budget_raw.saturating_sub(allocated_hive);
            if avail_hive < MIN_INTENT_HIVE_RAW {
                break;
            }
            let raw_hive = (((remaining_hive_budget_raw as f64) * w).floor() as u128).max(MIN_INTENT_HIVE_RAW);
            let rung_hive = raw_hive
                .min(avail_hive)
                .min(if cfg.max_single_buy_hive_raw > 0 {
                    cfg.max_single_buy_hive_raw
                } else {
                    u128::MAX
                });
            if rung_hive < MIN_INTENT_HIVE_RAW {
                continue;
            }
            let rung_tokens_whole = ((rung_hive as f64) / 1_000.0) / bid_price;
            let rung_tokens_raw = (rung_tokens_whole * tok_scale).ceil() as u128;
            if rung_tokens_raw == 0 {
                continue;
            }
            allocated_hive = allocated_hive.saturating_add(rung_hive);
            bid_rungs.push(LimitBidRecord {
                bid_id: STRATEGY_BID_ID_BASE + (i as u64),
                token: cfg.symbol.clone(),
                token_precision,
                total_tokens_raw: rung_tokens_raw,
                remaining_tokens_raw: rung_tokens_raw,
                total_hive_raw: rung_hive,
                remaining_hive_raw: rung_hive,
                created_at_unix: now_unix,
                expires_at_unix: now_unix + 300,
            });
        }
    }

    // 4. Build 10-Level Ask Ladder (Red On-Chain Sell Orders)
    // Protect asks against a lagging `fair_price_hive` by flooring the ask base price at the
    // manipulation-resistant `market_ask_floor_hive` (candle anchor capped by external best ask).
    let ask_base_price_hive = market_ask_floor_hive
        .filter(|p| p.is_finite() && *p > 0.0)
        .map_or(reservation_price_hive, |fl| reservation_price_hive.max(fl));
    let mut ask_rungs = Vec::new();
    if cfg.post_ask_ladder && active_tokens_raw > 0 && token_budget.is_ok() {
        let mut allocated_tok: u128 = 0;
        for (i, (&off_bps, &w)) in offsets.iter().zip(weights.iter()).enumerate() {
            let ask_price = ask_base_price_hive * (1.0 + (off_bps as f64) / 10_000.0);
            if ask_price <= 0.0 || !ask_price.is_finite() {
                continue;
            }
            let avail_tok = active_tokens_raw.saturating_sub(allocated_tok);
            if avail_tok == 0 {
                break;
            }
            let min_tok_for_min_ask =
                (((min_ask_hive_raw as f64) / 1_000.0) / ask_price * tok_scale).ceil() as u128;
            let raw_tok = (((active_tokens_raw as f64) * w).floor() as u128).max(min_tok_for_min_ask);
            let rung_tok = raw_tok.min(avail_tok);
            if rung_tok == 0 {
                continue;
            }
            let want_hive_raw = (((rung_tok as f64) / tok_scale) * ask_price * 1_000.0).ceil() as u128;
            if want_hive_raw < min_ask_hive_raw {
                continue;
            }
            allocated_tok = allocated_tok.saturating_add(rung_tok);
            ask_rungs.push(TargetAskRung {
                level: i,
                offset_bps: off_bps,
                price_hive: ask_price,
                sell_tokens_raw: rung_tok,
                want_hive_raw,
            });
        }
    }

    LadderPlan {
        fair_price_hive: fair,
        reservation_price_hive,
        inventory_ratio,
        skew_bps,
        realized_vol_bps,
        velocity_sell_15m_hive_raw,
        effective_min_spread_bps,
        circuit_breaker_active,
        bid_rungs,
        ask_rungs,
    }
}

/// Compute a block-by-block capital-preserving fair price for an HP Delegation Fair Launch token.
///
/// Combines two live on-chain fundamentals:
/// 1. **Curation-Yield Floor:** `(delegated_hp * curation_apr / 365 * discount_ratio) / live_daily_emission`
/// 2. **Circulating-Supply Budget Cap:** `remaining_hive_budget / max(circulating_supply, 14d_emissions)`
///
/// As emissions progress along the curve (e.g. 4-year decay/halving), circulating supply grows and
/// daily emissions taper — automatically adapting bids every block while ensuring `hive_budget`
/// is never over-exposed.
#[cfg(test)]
pub fn compute_hp_adaptive_fair_price(
    cfg: &ResolvedMarketConfig,
    hp: &HpLaunchState,
    token_supply_raw: u128,
    token_precision: u8,
    remaining_hive_budget_raw: u128,
    hive_per_mvests: f64,
) -> f64 {
    compute_hp_adaptive_fair_price_with_vests(
        cfg,
        hp,
        hp.total_delegated_vests,
        token_supply_raw,
        token_precision,
        remaining_hive_budget_raw,
        hive_per_mvests,
    )
}

/// Same as `compute_hp_adaptive_fair_price`, using an externally smoothed/rolling-min `effective_vests`
/// so 1-block flash HP delegations cannot spike the fair price floor.
pub fn compute_hp_adaptive_fair_price_with_vests(
    cfg: &ResolvedMarketConfig,
    hp: &HpLaunchState,
    effective_vests: u128,
    token_supply_raw: u128,
    token_precision: u8,
    remaining_hive_budget_raw: u128,
    hive_per_mvests: f64,
) -> f64 {
    let tok_scale = 10f64.powi(token_precision as i32);
    let rem_hive = (remaining_hive_budget_raw as f64) / 1_000.0;
    if rem_hive <= 0.0 || !tok_scale.is_finite() || tok_scale <= 0.0 {
        return cfg.min_price_hive.max(1e-8);
    }

    // Exact live next-24h emission rate along the token's emission curve
    let window_end = hp
        .active_blocks_elapsed
        .saturating_add(28_800)
        .min(hp.duration_blocks);
    let window_blocks = window_end.saturating_sub(hp.active_blocks_elapsed);
    let daily_emission_raw = if window_blocks > 0 {
        let delta = compute_hp_launch_emission_delta(
            hp.launch_supply,
            hp.duration_blocks,
            hp.emission_curve,
            hp.active_blocks_elapsed,
            window_end,
        )
        .unwrap_or(0);
        if window_blocks < 28_800 {
            delta.saturating_mul(28_800) / (window_blocks as u128)
        } else {
            delta
        }
    } else {
        // Post-emission: anchor to average daily rate over full duration
        let dur = hp.duration_blocks.max(28_800) as u128;
        hp.launch_supply.saturating_mul(28_800) / dur
    };
    let daily_emission_whole = (daily_emission_raw as f64) / tok_scale;

    // 1. Smoothed HP-delegation curation floor
    let delegated_hp = if hive_per_mvests.is_finite() && hive_per_mvests > 0.0 {
        ((effective_vests as f64) / 1e12) * hive_per_mvests
    } else {
        0.0
    };
    let daily_curation_hive =
        delegated_hp * ((cfg.hp_curation_apr_bps as f64) / 10_000.0) / 365.0;
    let curation_floor = if daily_curation_hive > 0.0 && daily_emission_whole > 0.0 {
        (daily_curation_hive * cfg.hp_floor_discount_ratio) / daily_emission_whole
    } else {
        cfg.min_price_hive
    };

    // 2. Circulating-supply budget cap (uses at least 14 days of emissions as Day-1 safety floor)
    let supply_whole = (token_supply_raw as f64) / tok_scale;
    let emitted_whole = (hp.total_emitted as f64) / tok_scale;
    let effective_circulating = supply_whole
        .max(emitted_whole)
        .max(daily_emission_whole * 14.0)
        .max(1.0);
    let budget_cap = rem_hive / effective_circulating;

    let mut price = curation_floor.max(cfg.min_price_hive).min(budget_cap);
    if cfg.max_price_hive > 0.0 {
        price = price.min(cfg.max_price_hive);
    }
    price.max(1e-8)
}

/// Compute one periodic TWAP buyback slice in raw HIVE (`max(min_hive, floor(bal * pct_bps / 10_000))`),
/// leaving a small `0.050 HIVE` fee buffer so claim lock fees never fail. Returns `None` if balance is too low.
pub fn compute_twap_slice_hive_raw(
    liquid_hive_raw: u128,
    pct_bps: u16,
    min_hive_raw: u128,
) -> Option<u128> {
    let fee_buffer = 50u128; // 0.050 HIVE reserve for claim-lock fees
    let spendable = liquid_hive_raw.saturating_sub(fee_buffer);
    let min_req = min_hive_raw.max(MIN_ORDER_HIVE_V2_RAW);
    if spendable < min_req {
        return None;
    }
    let pct_slice = liquid_hive_raw.saturating_mul(pct_bps.clamp(10, 5_000) as u128) / 10_000;
    Some(pct_slice.max(min_req).min(spendable))
}

/// Split acquired protocol tokens (e.g. `SWAP`) into `(burn_raw, staker_raw, node_payouts, usage_payouts)` using
/// configurable basis points (default `7500` burn / `1000` stakers / `1000` active verified nodes / `500` usage & points rewards).
/// Any unused staker, node, or usage slice rolls cleanly into burn.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub fn compute_twap_buyback_split(
    total_tokens_raw: u128,
    burn_bps: u16,
    staker_bps: u16,
    node_bps: u16,
    usage_bps: u16,
    has_stakers: bool,
    active_node_weights: &[(String, u128)],
    usage_weights: &[(String, u128)],
) -> (u128, u128, Vec<(String, u128)>, Vec<(String, u128)>) {
    if total_tokens_raw == 0 {
        return (0, 0, vec![], vec![]);
    }
    let sum_bps = (burn_bps as u128)
        + (staker_bps as u128)
        + (node_bps as u128)
        + (usage_bps as u128);
    if sum_bps == 0 {
        return (total_tokens_raw, 0, vec![], vec![]);
    }

    let staker_raw = if has_stakers && staker_bps > 0 {
        (U256::from(total_tokens_raw) * U256::from(staker_bps)) / U256::from(sum_bps)
    } else {
        U256::ZERO
    };
    let staker_u128 = u128::try_from(staker_raw).unwrap_or(0);

    let distribute_weighted = |pool_bps: u16, weights: &[(String, u128)]| -> (u128, Vec<(String, u128)>) {
        let total_w: u128 = weights
            .iter()
            .map(|(_, w)| *w)
            .fold(0u128, |a, b| a.saturating_add(b));
        if total_w == 0 || pool_bps == 0 {
            return (0, vec![]);
        }
        let pool_u256 =
            (U256::from(total_tokens_raw) * U256::from(pool_bps)) / U256::from(sum_bps);
        let pool = u128::try_from(pool_u256).unwrap_or(0);
        let mut out = Vec::new();
        let mut distributed: u128 = 0;
        for (acct, weight) in weights {
            if *weight == 0 {
                continue;
            }
            let share_u256 = (U256::from(pool) * U256::from(*weight)) / U256::from(total_w);
            let share = u128::try_from(share_u256).unwrap_or(0);
            if share > 0 {
                distributed = distributed.saturating_add(share);
                out.push((acct.clone(), share));
            }
        }
        (distributed, out)
    };

    let (node_distributed, node_payouts) = distribute_weighted(node_bps, active_node_weights);
    let (usage_distributed, usage_payouts) = distribute_weighted(usage_bps, usage_weights);

    // Remainder (target burn_bps + any unused staker/node/usage slice + integer dust) goes cleanly to burn!
    let burn_u128 = total_tokens_raw
        .saturating_sub(staker_u128)
        .saturating_sub(node_distributed)
        .saturating_sub(usage_distributed);
    (burn_u128, staker_u128, node_payouts, usage_payouts)
}

/// Build HiveDEX `custom_json` payload strings for a list of `(recipient, amount_raw)` token payouts.
///
/// When `use_batch` is `true` (block >= `BATCH_TOKEN_OPS_ACTIVATION_BLOCK`) and there are multiple
/// recipients, entries are packed into `token.transfer_many` payloads respecting both
/// `MAX_BATCH_RECIPIENTS` (200) and `MAX_PAYLOAD_BYTES` (8,192 B). Single-recipient payouts (and
/// pre-activation fallbacks) emit standard `token.transfer` payloads.
pub fn build_payout_transfer_payloads(
    symbol: &str,
    payouts: &[(String, u128)],
    memo: &str,
    use_batch: bool,
) -> Vec<String> {
    let non_zero: Vec<(&str, String)> = payouts
        .iter()
        .filter(|(_, amt)| *amt > 0)
        .map(|(acct, amt)| (acct.as_str(), amt.to_string()))
        .collect();
    if non_zero.is_empty() {
        return Vec::new();
    }

    let make_single = |acct: &str, amt_str: &str| -> String {
        json!({
            "op": "token.transfer",
            "symbol": symbol,
            "to": acct,
            "amount": amt_str,
            "memo": memo,
        })
        .to_string()
    };

    if !use_batch || non_zero.len() == 1 {
        return non_zero
            .into_iter()
            .map(|(acct, amt_str)| make_single(acct, &amt_str))
            .collect();
    }

    let base_len = json!({
        "op": "token.transfer_many",
        "symbol": symbol,
        "recipients": [],
        "memo": memo,
    })
    .to_string()
    .len();

    let flush_chunk = |out: &mut Vec<String>, chunk: &mut Vec<(&str, String)>| {
        if chunk.is_empty() {
            return;
        }
        if chunk.len() == 1 {
            let (acct, amt_str) = chunk.pop().unwrap();
            out.push(make_single(acct, &amt_str));
            return;
        }
        let recipients: Vec<serde_json::Value> = chunk
            .drain(..)
            .map(|(acct, amt_str)| json!([acct, amt_str]))
            .collect();
        out.push(
            json!({
                "op": "token.transfer_many",
                "symbol": symbol,
                "recipients": recipients,
                "memo": memo,
            })
            .to_string(),
        );
    };

    let mut out = Vec::new();
    let mut chunk: Vec<(&str, String)> = Vec::new();
    let mut chunk_entries_bytes: usize = 0;

    for (acct, amt_str) in non_zero {
        let entry_len = serde_json::to_string(&(acct, &amt_str))
            .map(|s| s.len())
            .unwrap_or(acct.len() + amt_str.len() + 7);
        let sep = usize::from(!chunk.is_empty());
        if !chunk.is_empty()
            && (chunk.len() >= MAX_BATCH_RECIPIENTS
                || base_len + chunk_entries_bytes + sep + entry_len > MAX_PAYLOAD_BYTES)
        {
            flush_chunk(&mut out, &mut chunk);
            chunk_entries_bytes = 0;
        }
        chunk_entries_bytes += usize::from(!chunk.is_empty()) + entry_len;
        chunk.push((acct, amt_str));
    }
    flush_chunk(&mut out, &mut chunk);
    out
}

/// Compare two Limit Buy bids by exact HIVE-per-token unit price descending (best bid for seller first).
fn cmp_bid_price_desc(a: &LimitBidRecord, b: &LimitBidRecord) -> Ordering {
    let lhs = U256::from(a.total_hive_raw) * U256::from(b.total_tokens_raw);
    let rhs = U256::from(b.total_hive_raw) * U256::from(a.total_tokens_raw);
    rhs.cmp(&lhs).then_with(|| a.bid_id.cmp(&b.bid_id))
}

/// Exact `U256` sweep of `sell_amount_raw` across ALL open bids (custom Keychain Limit Buys + 10-level strategy bids).
pub fn quote_combined_bids(
    solver: &str,
    token: &str,
    sell_amount_raw: u128,
    combined_bids: &[LimitBidRecord],
    max_single_buy_hive_raw: u128,
    effective_spread_bps: u16,
) -> Option<BidBookMatch> {
    if sell_amount_raw == 0 || combined_bids.is_empty() {
        return None;
    }
    let mut sorted: Vec<&LimitBidRecord> = combined_bids
        .iter()
        .filter(|b| {
            b.token == token
                && b.remaining_tokens_raw > 0
                && b.remaining_hive_raw >= MIN_INTENT_HIVE_RAW
        })
        .collect();
    if sorted.is_empty() {
        return None;
    }
    sorted.sort_by(|a, b| cmp_bid_price_desc(a, b));

    let token_precision = sorted[0].token_precision;
    let mut left = sell_amount_raw;
    let mut total_hive_out: u128 = 0;
    let mut custom_consumptions = Vec::new();
    let mut used_strategy_ladder = false;

    for bid in sorted {
        if left == 0 {
            break;
        }
        let take_tokens = left.min(bid.remaining_tokens_raw);
        if take_tokens == 0 || bid.total_tokens_raw == 0 {
            continue;
        }
        let hive_u256 = (U256::from(take_tokens) * U256::from(bid.total_hive_raw))
            / U256::from(bid.total_tokens_raw);
        let hive_for_take = u128::try_from(hive_u256).ok()?.min(bid.remaining_hive_raw);
        if hive_for_take == 0 {
            continue;
        }
        left -= take_tokens;
        total_hive_out = total_hive_out.checked_add(hive_for_take)?;
        if bid.bid_id >= STRATEGY_BID_ID_BASE {
            used_strategy_ladder = true;
        } else {
            custom_consumptions.push((bid.bid_id, take_tokens, hive_for_take));
        }
    }

    if left > 0 || total_hive_out < MIN_INTENT_HIVE_RAW {
        return None;
    }
    if max_single_buy_hive_raw > 0 && total_hive_out > max_single_buy_hive_raw {
        return None;
    }

    let scale = 10f64.powi(token_precision as i32);
    let sell_whole = (sell_amount_raw as f64) / scale;
    let hive_whole = (total_hive_out as f64) / 1_000.0;
    let price_hive = if sell_whole > 0.0 {
        hive_whole / sell_whole
    } else {
        0.0
    };

    let source = match (!custom_consumptions.is_empty(), used_strategy_ladder) {
        (true, false) => "limit_bid",
        (false, true) => "ladder_mm",
        _ => "hybrid",
    };

    Some(BidBookMatch {
        quote: SolverQuoteResponse {
            solver: solver.to_string(),
            token: token.to_string(),
            sell_amount: sell_amount_raw.to_string(),
            hive_out_raw: total_hive_out.to_string(),
            hive_out: format_hive_l1(total_hive_out)
                .trim_end_matches(" HIVE")
                .to_string(),
            price_hive,
            spread_bps: effective_spread_bps,
            ttl_blocks: 60,
            source: source.to_string(),
        },
        custom_consumptions,
        used_strategy_ladder,
    })
}

/// Display unit price in HIVE per 1 whole token for a Limit Buy bid.
pub fn limit_bid_unit_price_hive(bid: &LimitBidRecord) -> f64 {
    if bid.total_tokens_raw == 0 {
        return 0.0;
    }
    let tok_whole = (bid.total_tokens_raw as f64) / 10f64.powi(bid.token_precision as i32);
    let hive_whole = (bid.total_hive_raw as f64) / 1_000.0;
    if tok_whole > 0.0 {
        hive_whole / tok_whole
    } else {
        0.0
    }
}

/// Parse a decimal string (e.g. `"50.000"` or `"100000"`) into exact raw integer base units for `precision`.
pub fn parse_decimal_to_raw(s: &str, precision: u8) -> Result<u128, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err("empty decimal string".into());
    }
    let (whole, frac) = match trimmed.split_once('.') {
        Some((w, f)) => (w, f),
        None => (trimmed, ""),
    };
    if whole.is_empty()
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || !frac.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!("invalid decimal amount: {trimmed}"));
    }
    if frac.len() > precision as usize {
        return Err(format!(
            "amount {trimmed} exceeds token precision {precision}"
        ));
    }
    let mut digits = String::with_capacity(whole.len() + precision as usize);
    digits.push_str(whole);
    digits.push_str(frac);
    for _ in 0..(precision as usize - frac.len()) {
        digits.push('0');
    }
    digits
        .parse::<u128>()
        .map_err(|_| format!("amount overflows u128: {trimmed}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{MarketFileConfig, StrategyDefaults};

    fn test_cfg() -> ResolvedMarketConfig {
        let entry = MarketFileConfig {
            symbol: "JIMMY".into(),
            enabled: true,
            initial_price_hive: 0.01,
            hive_budget: "100.000".into(),
            token_budget: "10000".into(),
            ladder_levels: Some(10),
            min_spread_bps: Some(100),
            max_range_bps: Some(2000),
            max_spread_bps: Some(1000),
            size_curve_power: Some(0.8),
            inventory_skew_bps: Some(400),
            reprice_drift_bps: Some(150),
            circuit_breaker_15m_hive: Some("50.000".into()),
            max_single_buy_hive: Some("50.000".into()),
            daily_buy_cap_hive: Some("250.000".into()),
            post_ask_ladder: true,
            post_bid_ladder: true,
            hp_adaptive_floor: false,
            hp_curation_apr_bps: None,
            hp_floor_discount_ratio: None,
            min_price_hive: None,
            max_price_hive: None,
        };
        ResolvedMarketConfig::from_file_entry(&entry, &StrategyDefaults::default()).unwrap()
    }

    #[test]
    fn ten_level_geometric_ladder_spans_min_spread_to_max_range() {
        let offs = geometric_rung_offsets_bps(10, 100, 2000);
        assert_eq!(offs.len(), 10);
        assert_eq!(offs[0], 100);
        assert_eq!(offs[9], 2000);
        // Strictly increasing spacing across all 10 rungs
        for w in offs.windows(2) {
            assert!(w[1] > w[0]);
        }

        let weights = progressive_rung_weights(10, 1.5);
        assert_eq!(weights.len(), 10);
        let sum: f64 = weights.iter().sum();
        assert!((sum - 1.0).abs() < 1e-9);
        assert!(weights[9] > weights[0] * 5.0);
    }

    #[test]
    fn inventory_skew_and_velocity_widen_spread_and_trip_circuit_breaker() {
        let cfg = test_cfg();
        let balanced = TokenMarketState {
            fair_price_hive: 0.01,
            net_hive_spent_raw: 0,
            extra_hive_budget_raw: 0,
            circuit_breaker_until_unix: 0,
            recent_flows: vec![],
            hp_vests_samples: vec![],
            fair_stepped_block: 0,
            pending_profit_hive_raw: 0,
            compounded_profit_hive_raw: 0,
            swept_profit_hive_raw: 0,
        };
        // Balanced: 10,000 TOK (= 100 HIVE) + 100 HIVE budget => inventory_ratio = 0.50, 0 skew
        let plan_calm = build_market_ladder(&cfg, &balanced, 3, 10_000_000, &[0.01, 0.01], 1000);
        assert_eq!(plan_calm.bid_rungs.len(), 10);
        assert_eq!(plan_calm.ask_rungs.len(), 10);
        assert!((plan_calm.skew_bps).abs() < 1e-6);
        assert_eq!(plan_calm.effective_min_spread_bps, 100);
        assert!(!plan_calm.circuit_breaker_active);

        // Heavy inventory (spent 60 HIVE => 40 HIVE left vs 100 HIVE tokens) + volatile candles + sell velocity
        let stressed = TokenMarketState {
            fair_price_hive: 0.01,
            net_hive_spent_raw: 60_000,
            extra_hive_budget_raw: 0,
            circuit_breaker_until_unix: 0,
            recent_flows: vec![FlowSample {
                ts_unix: 950,
                is_sell_into_bot: true,
                hive_raw: 25_000,
            }],
            hp_vests_samples: vec![],
            fair_stepped_block: 0,
            pending_profit_hive_raw: 0,
            compounded_profit_hive_raw: 0,
            swept_profit_hive_raw: 0,
        };
        let plan_stressed =
            build_market_ladder(&cfg, &stressed, 3, 10_000_000, &[0.01, 0.009, 0.0085, 0.0095], 1000);
        // Skew must push reservation price DOWN when token-heavy
        assert!(plan_stressed.reservation_price_hive < plan_calm.reservation_price_hive);
        // Dynamic spread must widen well above 100 bps under vol + velocity
        assert!(plan_stressed.effective_min_spread_bps > 200);
        assert!(!plan_stressed.circuit_breaker_active);

        // Exceed 50 HIVE 15m circuit breaker => bid rungs must pause immediately!
        let dumped = TokenMarketState {
            recent_flows: vec![FlowSample {
                ts_unix: 990,
                is_sell_into_bot: true,
                hive_raw: 55_000,
            }],
            ..stressed
        };
        let plan_dumped = build_market_ladder(&cfg, &dumped, 3, 10_000_000, &[0.01], 1000);
        assert!(plan_dumped.circuit_breaker_active);
        assert!(plan_dumped.bid_rungs.is_empty());
        // Ask ladder still stays active so buyers can replenish our HIVE!
        assert!(!plan_dumped.ask_rungs.is_empty());
    }

    #[test]
    fn combined_bid_sweep_walks_ten_rungs_in_exact_u256() {
        let cfg = test_cfg();
        let st = TokenMarketState {
            fair_price_hive: 0.01,
            net_hive_spent_raw: 0,
            extra_hive_budget_raw: 0,
            circuit_breaker_until_unix: 0,
            recent_flows: vec![],
            hp_vests_samples: vec![],
            fair_stepped_block: 0,
            pending_profit_hive_raw: 0,
            compounded_profit_hive_raw: 0,
            swept_profit_hive_raw: 0,
        };
        let plan = build_market_ladder(&cfg, &st, 3, 10_000_000, &[0.01], 1000);
        // Sweep 1,500 TOK across the top rungs
        let m = quote_combined_bids("mm1", "JIMMY", 1_500_000, &plan.bid_rungs, 50_000, 100)
            .expect("ladder covers 1500 TOK");
        assert!(m.used_strategy_ladder);
        assert_eq!(m.quote.source, "ladder_mm");
        assert_eq!(m.quote.ttl_blocks, 60);
        let out: u128 = m.quote.hive_out_raw.parse().unwrap();
        assert!(out > 13_000 && out < 15_000); // ~14.x HIVE after rung spreads
    }

    #[test]
    fn twap_buyback_sizing_and_75_10_15_split_are_exact() {
        // 500.000 HIVE liquid => 1% = 5.000 HIVE slice
        assert_eq!(compute_twap_slice_hive_raw(500_000, 100, 1_000), Some(5_000));
        // 10.000 HIVE liquid => 1% = 0.100 HIVE -> floored to min 1.000 HIVE
        assert_eq!(compute_twap_slice_hive_raw(10_000, 100, 1_000), Some(1_000));
        // 0.900 HIVE liquid => below 1.000 HIVE + buffer => None
        assert_eq!(compute_twap_slice_hive_raw(900, 100, 1_000), None);
        // 0.500 HIVE liquid with 0.100 HIVE min => 0.100 HIVE slice
        assert_eq!(compute_twap_slice_hive_raw(500, 100, 100), Some(100));

        // 100,000 raw SWAP split 75% burn / 10% stakers / 10% active nodes (1:3) / 5% usage rewards (4:1)
        let nodes = vec![("node1".to_string(), 10_000u128), ("node2".to_string(), 30_000u128)];
        let usage = vec![("alice".to_string(), 400u128), ("bob".to_string(), 100u128)];
        let (burn, stakers, payouts, usage_payouts) =
            compute_twap_buyback_split(100_000, 7_500, 1_000, 1_000, 500, true, &nodes, &usage);
        assert_eq!(burn, 75_000);
        assert_eq!(stakers, 10_000);
        assert_eq!(payouts, vec![("node1".into(), 2_500), ("node2".into(), 7_500)]);
        assert_eq!(usage_payouts, vec![("alice".into(), 4_000), ("bob".into(), 1_000)]);

        // If no external nodes or usage holders qualify yet, unused slices roll cleanly into burn (90% burn / 10% stakers)
        let (burn2, stakers2, payouts2, usage2) =
            compute_twap_buyback_split(100_000, 7_500, 1_000, 1_000, 500, true, &[], &[]);
        assert_eq!(burn2, 90_000);
        assert_eq!(stakers2, 10_000);
        assert!(payouts2.is_empty());
        assert!(usage2.is_empty());
    }

    #[test]
    fn payout_transfer_payloads_batch_and_chunk_within_protocol_limits() {
        use hivedex_protocol::constants::PROTOCOL_ID;
        use hivedex_protocol::ops::ProtocolOp;
        use hivedex_protocol::parse_custom_json;
        use hivedex_protocol::types::CustomJsonOp;

        let parse_op = |payload: &str| -> ProtocolOp {
            assert!(
                payload.len() <= MAX_PAYLOAD_BYTES,
                "payload {} bytes exceeds MAX_PAYLOAD_BYTES ({})",
                payload.len(),
                MAX_PAYLOAD_BYTES
            );
            parse_custom_json(&CustomJsonOp {
                id: PROTOCOL_ID.to_string(),
                required_auths: vec!["hive-swap-fees".to_string()],
                required_posting_auths: vec![],
                json: payload.to_string(),
            })
            .expect("payload must parse cleanly")
            .expect("protocol op expected")
            .op
        };

        // Empty payouts -> no ops
        assert!(build_payout_transfer_payloads("SWAP", &[], "memo", true).is_empty());

        // Single recipient -> single token.transfer (even when batching enabled)
        let single = build_payout_transfer_payloads(
            "SWAP",
            &[("node1".to_string(), 5_000)],
            "HiveSwap verified node reward",
            true,
        );
        assert_eq!(single.len(), 1);
        match parse_op(&single[0]) {
            ProtocolOp::TokenTransfer { symbol, to, amount, memo } => {
                assert_eq!(symbol.as_str(), "SWAP");
                assert_eq!(to.as_str(), "node1");
                assert_eq!(amount, 5_000);
                assert_eq!(memo.as_deref(), Some("HiveSwap verified node reward"));
            }
            other => panic!("expected TokenTransfer, got {other:?}"),
        }

        // Multiple recipients with batching enabled -> 1 compact token.transfer_many op
        let multi: Vec<(String, u128)> = (1..=25)
            .map(|i| (format!("trader{i:02}"), (i as u128) * 1_000))
            .collect();
        let batched = build_payout_transfer_payloads(
            "SWAP",
            &multi,
            "HiveSwap points usage reward",
            true,
        );
        assert_eq!(batched.len(), 1);
        match parse_op(&batched[0]) {
            ProtocolOp::TokenTransferMany { symbol, recipients, memo } => {
                assert_eq!(symbol.as_str(), "SWAP");
                assert_eq!(recipients.len(), 25);
                assert_eq!(recipients[0].to.as_str(), "trader01");
                assert_eq!(recipients[0].amount, 1_000);
                assert_eq!(recipients[24].to.as_str(), "trader25");
                assert_eq!(recipients[24].amount, 25_000);
                assert_eq!(memo.as_deref(), Some("HiveSwap points usage reward"));
            }
            other => panic!("expected TokenTransferMany, got {other:?}"),
        }

        // Pre-activation fallback -> individual token.transfer ops
        let legacy = build_payout_transfer_payloads(
            "SWAP",
            &multi[..3],
            "HiveSwap points usage reward",
            false,
        );
        assert_eq!(legacy.len(), 3);
        for payload in &legacy {
            assert!(matches!(parse_op(payload), ProtocolOp::TokenTransfer { .. }));
        }

        // Over MAX_BATCH_RECIPIENTS (205 recipients) -> chunks cleanly within both recipient & byte limits
        let large: Vec<(String, u128)> = (0..205)
            .map(|i| (format!("acct{i:04}node"), 123_456_789_012u128 + i as u128))
            .collect();
        let chunked = build_payout_transfer_payloads(
            "SWAP",
            &large,
            "HiveSwap verified node reward",
            true,
        );
        assert!(chunked.len() >= 2);
        let mut decoded: Vec<(String, u128)> = Vec::new();
        for payload in &chunked {
            match parse_op(payload) {
                ProtocolOp::TokenTransferMany { recipients, .. } => {
                    assert!(recipients.len() <= MAX_BATCH_RECIPIENTS);
                    for r in recipients {
                        decoded.push((r.to.as_str().to_string(), r.amount));
                    }
                }
                ProtocolOp::TokenTransfer { to, amount, .. } => {
                    decoded.push((to.as_str().to_string(), amount));
                }
                other => panic!("unexpected op {other:?}"),
            }
        }
        assert_eq!(decoded, large);

        // Long names + huge amounts -> hits MAX_PAYLOAD_BYTES before 200 recipients, still chunks safely
        let fat: Vec<(String, u128)> = (0..200)
            .map(|i| (format!("longaccount{i:05}"), u128::MAX - i as u128))
            .collect();
        let fat_chunked = build_payout_transfer_payloads("SWAP", &fat, "fat memo", true);
        assert!(fat_chunked.len() >= 2);
        let mut fat_decoded: Vec<(String, u128)> = Vec::new();
        for payload in &fat_chunked {
            match parse_op(payload) {
                ProtocolOp::TokenTransferMany { recipients, .. } => {
                    for r in recipients {
                        fat_decoded.push((r.to.as_str().to_string(), r.amount));
                    }
                }
                ProtocolOp::TokenTransfer { to, amount, .. } => {
                    fat_decoded.push((to.as_str().to_string(), amount));
                }
                other => panic!("unexpected op {other:?}"),
            }
        }
        assert_eq!(fat_decoded, fat);
    }

    #[test]
    fn hp_adaptive_fair_price_scales_with_hp_and_respects_circulating_budget_cap() {
        let mut cfg = test_cfg();
        cfg.initial_price_hive = 0.0002;
        cfg.min_price_hive = 0.0002;
        cfg.hive_budget_raw = 500_000; // 500.000 HIVE
        cfg.hp_adaptive_floor = true;
        cfg.hp_curation_apr_bps = 800; // 8%
        cfg.hp_floor_discount_ratio = 0.50;

        let mut hp = HpLaunchState {
            delegatee: "hive-swap.com".into(),
            start_block: 100,
            duration_blocks: 42_048_000, // 4 years
            active_blocks_elapsed: 0,
            last_reward_block: 100,
            emission_curve: hivedex_protocol::EmissionCurve::Decay,
            stake_on_claim: true,
            creator_alloc: 0,
            launch_supply: 2_100_000_000_000_000, // 21M * 10^8
            total_emitted: 0,
            claimed_total: 0,
            total_delegated_vests: 0,
            acc_tokens_per_vest: "0".into(),
            acc_remainder: None,
        };

        // 0 HP delegated => sits safely at min_price_hive (0.0002)
        let p0 = compute_hp_adaptive_fair_price(&cfg, &hp, 0, 8, 500_000, 600.0);
        assert!((p0 - 0.0002).abs() < 1e-9);

        // 150,000 HP delegated (~250 MVESTS @ 600 HIVE/MVESTS) on Day 30 (~860k circulating)
        hp.total_delegated_vests = 250_000_000_000_000; // 250 MVESTS * 10^6 raw = 150,000 HP
        hp.active_blocks_elapsed = 28_800 * 30;
        hp.total_emitted = 86_000_000_000_000; // 860,000 SWAP
        let p1 = compute_hp_adaptive_fair_price(&cfg, &hp, hp.total_emitted, 8, 500_000, 600.0);
        // Curation floor ~ (150k * 0.08 / 365 * 0.5) / 28.2k ~= 0.000582, capped by 500 / 860k ~= 0.000581
        assert!(p1 > p0 && p1 <= 0.00059);

        // Year 2 (~15M circulating) => budget cap drops smoothly to protect remaining 500 HIVE!
        hp.active_blocks_elapsed = 42_048_000 / 2;
        hp.total_emitted = 1_575_000_000_000_000; // 15.75M SWAP
        let p2 = compute_hp_adaptive_fair_price(&cfg, &hp, hp.total_emitted, 8, 500_000, 600.0);
        assert!(p2 < p1 && p2 <= 500.0 / 15_750_000.0 + 1e-9);
    }

    #[test]
    fn thin_market_vwap_anchor_and_mad_volatility_adapt_safely() {
        // Single sparse spike candle among calm closes must NOT blow up median volatility.
        assert_eq!(compute_realized_vol_bps(&[0.0002, 0.00028]), 0.0);
        assert!(compute_realized_vol_bps(&[0.0002, 0.0002, 0.0003, 0.0003]) < 50.0);

        let mk_at = |bucket_block: u64, close: f64, volume_hive: u128, trades: u64| CandleRecord {
            bucket_block,
            timestamp: String::new(),
            open: close,
            high: close,
            low: close,
            close,
            volume_token: 1,
            volume_hive,
            trades,
        };
        let mk = |close: f64, volume_hive: u128, trades: u64| mk_at(100_000, close, volume_hive, trades);
        // Cold start (< 0.5 HIVE volume) keeps fair at floor.
        let p_cold = blend_fair_with_market_candles(
            0.0002,
            0.0002,
            &[mk(0.001, 100, 1)],
            100_000,
            500_000,
            2_700_000_000_000,
            8,
            0.0,
            MAX_FAIR_STEP,
        );
        assert!((p_cold - 0.0002).abs() < 1e-9);

        // Real volume (>= 0.5 HIVE, >= 2 trades) pulls fair upward gently (+5% cap per tick).
        let p_rally = blend_fair_with_market_candles(
            0.0002,
            0.0002,
            &[mk(0.00026, 800, 5), mk(0.00028, 800, 6)],
            100_000,
            1_000_000,
            2_700_000_000_000,
            8,
            0.0,
            MAX_FAIR_STEP,
        );
        assert!(p_rally > 0.0002 && p_rally <= 0.0002 * 1.05 + 1e-12);

        // Time-decay: recent hours outweigh 20h-old volume so genuine repricing tracks faster,
        // while a single huge 100x spoof candle is still clamped by the multi-hour time median.
        let ref_blk = 112_582_300_u64;
        let recent_rally = vec![
            mk_at(ref_blk - 24_000, 0.00020, 1_000, 5), // 20h ago (decayed ~0.03x)
            mk_at(ref_blk - 3_600, 0.00030, 300, 2),    // 3h ago
            mk_at(ref_blk - 1_200, 0.00036, 300, 2),    // 1h ago
            mk_at(ref_blk - 100, 0.00042, 300, 2),      // fresh
        ];
        let mut fair_decayed = 0.00020;
        for _ in 0..40 {
            fair_decayed = blend_fair_with_market_candles(
                fair_decayed,
                0.00019,
                &recent_rally,
                ref_blk,
                1_000_000,
                2_700_000_000_000,
                8,
                0.0,
                MAX_FAIR_STEP,
            );
        }
        assert!(fair_decayed > 0.00033 && fair_decayed < 0.00043);

        // Single-candle 100x wash trade (50 HIVE in 1h) cannot hijack the time-decayed median.
        let mut spoofed = recent_rally.clone();
        spoofed.push(mk_at(ref_blk, 0.025, 50_000, 2));
        let mut fair_spoofed = 0.00030;
        for _ in 0..40 {
            fair_spoofed = blend_fair_with_market_candles(
                fair_spoofed,
                0.00019,
                &spoofed,
                ref_blk,
                1_000_000,
                2_700_000_000_000,
                8,
                0.0,
                MAX_FAIR_STEP,
            );
        }
        // Must stay clamped to <= 1.5x the multi-hour median (~0.00042 * 1.5 = 0.00063), nowhere near 0.025.
        assert!(fair_spoofed <= 0.00065);

        // High-market-cap / heavily-staked tokens (market cap > single-bot budget) are NOT artificially
        // clamped to `remaining_budget / total_supply`, while explicit `max_price_hive` is still enforced.
        let p_uncapped = blend_fair_with_market_candles(
            0.05,
            0.0002,
            &[mk(0.15, 5_000, 10), mk(0.15, 5_000, 10)],
            100_000,
            250_000,                // 250 HIVE budget (< 24,500 HIVE market cap)
            16_309_432_192_087,     // 163,094 SWAP supply
            8,
            0.0,
            MAX_FAIR_STEP,
        );
        assert!(p_uncapped > 0.05 && p_uncapped <= 0.05 * (1.0 + MAX_FAIR_STEP) + 1e-12);

        let p_explicit_max = blend_fair_with_market_candles(
            0.05,
            0.0002,
            &[mk(0.15, 5_000, 10), mk(0.15, 5_000, 10)],
            100_000,
            250_000,
            16_309_432_192_087,
            8,
            0.04, // explicit operator max_price_hive ceiling
            MAX_FAIR_STEP,
        );
        assert!((p_explicit_max - 0.04).abs() < 1e-12);

        // Candles may move the fair price once per FAIR_STEP_MIN_BLOCKS, in either direction.
        assert_eq!(fair_step_limit(0, 100_000), MAX_FAIR_STEP);
        assert_eq!(fair_step_limit(100_000, 100_000 + FAIR_STEP_MIN_BLOCKS - 1), 0.0);
        assert_eq!(fair_step_limit(100_000, 100_000 + FAIR_STEP_MIN_BLOCKS), MAX_FAIR_STEP);
        let rally = [mk(0.00026, 800, 5), mk(0.00028, 800, 6)];
        let slump = [mk(0.00012, 800, 5), mk(0.00010, 800, 6)];
        for candles in [&rally, &slump] {
            let held = blend_fair_with_market_candles(
                0.0002, 0.00005, candles, 100_000, 1_000_000, 2_700_000_000_000, 8, 0.0, 0.0,
            );
            assert_eq!(held, 0.0002);
            let stepped = blend_fair_with_market_candles(
                0.0002, 0.00005, candles, 100_000, 1_000_000, 2_700_000_000_000, 8, 0.0, MAX_FAIR_STEP,
            );
            assert_ne!(stepped, 0.0002);
            assert!((stepped / 0.0002 - 1.0).abs() <= MAX_FAIR_STEP + 1e-12);
        }
        // Between steps explicit `max_price_hive` still lowers a held price.
        let held_capped = blend_fair_with_market_candles(
            0.0002, 0.00005, &rally, 100_000, 1_000_000, 1_000_000_000_000_000, 8, 0.0001, 0.0,
        );
        assert!(held_capped <= 0.0001 + 1e-12);

        // Zero-inventory bids stay strictly below external ask and do not collapse onto a single rung.
        let cfg = test_cfg();
        let empty_inv = TokenMarketState {
            fair_price_hive: 0.00025,
            net_hive_spent_raw: 0,
            extra_hive_budget_raw: 0,
            circuit_breaker_until_unix: 0,
            recent_flows: vec![],
            hp_vests_samples: vec![],
            fair_stepped_block: 0,
            pending_profit_hive_raw: 0,
            compounded_profit_hive_raw: 0,
            swept_profit_hive_raw: 0,
        };
        let plan = build_market_ladder_with_context(
            &cfg,
            &empty_inv,
            8,
            0,
            &[0.00025, 0.00025, 0.00025],
            1000,
            100,
            Some(0.00027),
            None,
        );
        assert!(plan.bid_rungs.len() >= 5);
        let top_bid = (plan.bid_rungs[0].remaining_hive_raw as f64 / 1000.0)
            / (plan.bid_rungs[0].remaining_tokens_raw as f64 / 1e8);
        assert!(top_bid < 0.00027);
        assert!(top_bid > 0.00024);

        // Ask-ladder market floor prevents a lagging fair_price from dumping inventory below market.
        let lagging = TokenMarketState {
            fair_price_hive: 0.0235,
            ..empty_inv.clone()
        };
        let protected_asks = build_market_ladder_with_context(
            &cfg,
            &lagging,
            8,
            500 * 100_000_000, // 500 SWAP inventory
            &[0.14, 0.142, 0.145],
            1000,
            100,
            Some(0.152),
            Some(0.12), // candle anchor capped by external best ask
        );
        assert!(!protected_asks.ask_rungs.is_empty());
        assert!(
            protected_asks.ask_rungs[0].price_hive > 0.12,
            "ask ladder must respect market_ask_floor_hive, got {}",
            protected_asks.ask_rungs[0].price_hive
        );
    }

    #[test]
    fn token_budget_zero_missing_or_unusable_posts_no_asks_for_file_markets() {
        let st = TokenMarketState {
            fair_price_hive: 0.01,
            net_hive_spent_raw: 0,
            extra_hive_budget_raw: 0,
            circuit_breaker_until_unix: 0,
            recent_flows: vec![],
            hp_vests_samples: vec![],
            fair_stepped_block: 0,
            pending_profit_hive_raw: 0,
            compounded_profit_hive_raw: 0,
            swept_profit_hive_raw: 0,
        };
        let entry = |token_budget: &str| MarketFileConfig {
            symbol: "JIMMY".into(),
            enabled: true,
            initial_price_hive: 0.01,
            hive_budget: "100.000".into(),
            token_budget: token_budget.into(),
            ladder_levels: Some(10),
            min_spread_bps: Some(100),
            max_range_bps: Some(2000),
            max_spread_bps: Some(1000),
            size_curve_power: Some(0.8),
            inventory_skew_bps: Some(400),
            reprice_drift_bps: Some(150),
            circuit_breaker_15m_hive: Some("50.000".into()),
            max_single_buy_hive: Some("50.000".into()),
            daily_buy_cap_hive: Some("250.000".into()),
            post_ask_ladder: true,
            post_bid_ladder: true,
            hp_adaptive_floor: false,
            hp_curation_apr_bps: None,
            hp_floor_discount_ratio: None,
            min_price_hive: None,
            max_price_hive: None,
        };
        let resolve = |tb: &str| ResolvedMarketConfig::from_file_entry(&entry(tb), &StrategyDefaults::default());
        let asks = |cfg: &ResolvedMarketConfig, precision: u8| {
            build_market_ladder(cfg, &st, precision, 10_000_000, &[0.01, 0.01], 1000)
                .ask_rungs
                .iter()
                .map(|r| r.sell_tokens_raw)
                .sum::<u128>()
        };

        // A positive budget caps what the ladder offers.
        let capped = resolve("2500").unwrap();
        assert!(capped.post_ask_ladder);
        let offered = asks(&capped, 3);
        assert!(offered > 0 && offered <= 2_500_000, "offered {offered}");

        // "0", "0.0" and an omitted value (the serde default, "0") disable asks; bids are unaffected.
        for tb in ["0", " 0.0 ", ""] {
            let cfg = resolve(tb).unwrap();
            assert!(!cfg.post_ask_ladder, "token_budget {tb:?}");
            assert!(cfg.post_bid_ladder);
            assert_eq!(asks(&cfg, 3), 0, "token_budget {tb:?}");
        }

        // A value that is not a decimal amount is a config error, not "no cap".
        for tb in ["abc", "-5", "1e6", "25,000"] {
            assert!(resolve(tb).is_err(), "token_budget {tb:?}");
        }

        // A budget finer than the token's precision cannot be applied: no asks.
        let fine = resolve("2500.5").unwrap();
        assert!(asks(&fine, 3) > 0);
        assert_eq!(asks(&fine, 0), 0);

        // Auto-created markets are built directly with "0" and keep offering their whole balance.
        let mut auto = capped.clone();
        auto.token_budget_str = "0".into();
        assert!(asks(&auto, 3) > 2_500_000);
    }
}
