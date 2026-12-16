// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{bail, Context, Result};
use hivedex_protocol::types::Symbol;
use serde::Deserialize;

use crate::strategy::parse_decimal_to_raw;

/// Global + multi-token strategy configuration loaded from `mm.toml` (with hot-reload)
/// or synthesized automatically from `MM_*` environment variables.
#[derive(Debug, Clone, Deserialize)]
pub struct MmFileConfig {
    #[serde(default)]
    pub defaults: StrategyDefaults,
    #[serde(default)]
    pub markets: Vec<MarketFileConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StrategyDefaults {
    /// Number of bid & ask ladder rungs per market (default 10, clamped 1..=20).
    #[serde(default = "default_ladder_levels")]
    pub ladder_levels: usize,
    /// Innermost rung half-spread in bps (default 100 = 1.00%).
    #[serde(default = "default_min_spread_bps")]
    pub min_spread_bps: u16,
    /// Outermost rung distance from fair price in bps (default 2000 = 20.00%).
    #[serde(default = "default_max_range_bps")]
    pub max_range_bps: u16,
    /// Maximum dynamic spread under heavy velocity/volatility in bps (default 1000 = 10.00%).
    #[serde(default = "default_max_spread_bps")]
    pub max_spread_bps: u16,
    /// Depth weight exponent across rungs (1.0 = flat, 1.5 = heavier liquidity on outer rungs).
    #[serde(default = "default_size_curve_power")]
    pub size_curve_power: f64,
    /// Avellaneda-Stoikov inventory skew ceiling in bps (default 400 = +/-4.00%).
    #[serde(default = "default_inventory_skew_bps")]
    pub inventory_skew_bps: u16,
    /// Price drift threshold before cancelling/reposting on-chain ask rungs (default 150 = 1.50%).
    #[serde(default = "default_reprice_drift_bps")]
    pub reprice_drift_bps: u16,
    /// Rolling velocity window in seconds (default 900 = 15 minutes).
    #[serde(default = "default_velocity_window_secs")]
    pub velocity_window_secs: u64,
    /// Circuit breaker cooldown duration in seconds when 15m net sell flow trips (default 300 = 5m).
    #[serde(default = "default_circuit_cooldown_secs")]
    pub circuit_cooldown_secs: u64,
    /// Default max HIVE spent per single intent fill.
    #[serde(default = "default_max_single_buy_hive")]
    pub max_single_buy_hive: String,
    /// Default max HIVE spent per UTC day per market ("0" = unlimited within hive_budget).
    #[serde(default = "default_daily_buy_cap_hive")]
    pub daily_buy_cap_hive: String,
}

impl Default for StrategyDefaults {
    fn default() -> Self {
        Self {
            ladder_levels: default_ladder_levels(),
            min_spread_bps: default_min_spread_bps(),
            max_range_bps: default_max_range_bps(),
            max_spread_bps: default_max_spread_bps(),
            size_curve_power: default_size_curve_power(),
            inventory_skew_bps: default_inventory_skew_bps(),
            reprice_drift_bps: default_reprice_drift_bps(),
            velocity_window_secs: default_velocity_window_secs(),
            circuit_cooldown_secs: default_circuit_cooldown_secs(),
            max_single_buy_hive: default_max_single_buy_hive(),
            daily_buy_cap_hive: default_daily_buy_cap_hive(),
        }
    }
}

fn default_ladder_levels() -> usize {
    10
}
fn default_min_spread_bps() -> u16 {
    100
}
fn default_max_range_bps() -> u16 {
    2_000
}
fn default_max_spread_bps() -> u16 {
    1_000
}
fn default_size_curve_power() -> f64 {
    0.8
}
fn default_inventory_skew_bps() -> u16 {
    400
}
fn default_reprice_drift_bps() -> u16 {
    150
}
fn default_velocity_window_secs() -> u64 {
    900
}
fn default_circuit_cooldown_secs() -> u64 {
    300
}
fn default_max_single_buy_hive() -> String {
    "50.000".into()
}
fn default_daily_buy_cap_hive() -> String {
    "250.000".into()
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
pub struct MarketFileConfig {
    pub symbol: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Initial mid price in HIVE per 1 whole token (used until first trade/fill moves fair price).
    pub initial_price_hive: f64,
    /// Isolated per-token HIVE buy budget (e.g. "25.000"). Hard ceiling — cannot drain other tokens' HIVE.
    pub hive_budget: String,
    /// Maximum whole tokens to spread across the on-chain Ask Ladder (e.g. "25000", "0" disables asks).
    #[serde(default = "default_zero_str")]
    pub token_budget: String,
    #[serde(default)]
    pub ladder_levels: Option<usize>,
    #[serde(default)]
    pub min_spread_bps: Option<u16>,
    #[serde(default)]
    pub max_range_bps: Option<u16>,
    #[serde(default)]
    pub max_spread_bps: Option<u16>,
    #[serde(default)]
    pub size_curve_power: Option<f64>,
    #[serde(default)]
    pub inventory_skew_bps: Option<u16>,
    #[serde(default)]
    pub reprice_drift_bps: Option<u16>,
    /// 15-minute net sell flow circuit breaker in HIVE (defaults to 50% of `hive_budget`).
    #[serde(default)]
    pub circuit_breaker_15m_hive: Option<String>,
    #[serde(default)]
    pub max_single_buy_hive: Option<String>,
    #[serde(default)]
    pub daily_buy_cap_hive: Option<String>,
    #[serde(default = "default_true")]
    pub post_ask_ladder: bool,
    #[serde(default = "default_true")]
    pub post_bid_ladder: bool,
    /// Enable block-by-block adaptive fair pricing anchored to HP Launch delegated HP, live emission rate,
    /// circulating supply, and remaining HIVE budget (capital-preservation mode).
    #[serde(default)]
    pub hp_adaptive_floor: bool,
    /// Conservative curation APR assumption in bps for HP-backed floor pricing (default 800 = 8.0%).
    #[serde(default)]
    pub hp_curation_apr_bps: Option<u16>,
    /// Discount ratio applied to curation-backed daily value (default 0.50 = bid at 50% of curation value).
    #[serde(default)]
    pub hp_floor_discount_ratio: Option<f64>,
    /// Optional absolute floor price in HIVE/token (defaults to `initial_price_hive`).
    #[serde(default)]
    pub min_price_hive: Option<f64>,
    /// Optional absolute ceiling price in HIVE/token (0 = no extra static cap beyond circulating budget cap).
    #[serde(default)]
    pub max_price_hive: Option<f64>,
}

fn default_zero_str() -> String {
    "0".into()
}

/// Validated, resolved strategy parameters for a single HiveDEX token market.
#[derive(Debug, Clone)]
pub struct ResolvedMarketConfig {
    pub symbol: String,
    pub initial_price_hive: f64,
    pub hive_budget_raw: u128,
    pub token_budget_str: String,
    pub ladder_levels: usize,
    pub min_spread_bps: u16,
    pub max_range_bps: u16,
    pub max_spread_bps: u16,
    pub size_curve_power: f64,
    pub inventory_skew_bps: u16,
    pub reprice_drift_bps: u16,
    pub velocity_window_secs: u64,
    pub circuit_breaker_15m_hive_raw: u128,
    pub circuit_cooldown_secs: u64,
    pub max_single_buy_hive_raw: u128,
    pub daily_buy_cap_hive_raw: u128,
    pub post_ask_ladder: bool,
    pub post_bid_ladder: bool,
    pub hp_adaptive_floor: bool,
    pub hp_curation_apr_bps: u16,
    pub hp_floor_discount_ratio: f64,
    pub min_price_hive: f64,
    pub max_price_hive: f64,
}

impl ResolvedMarketConfig {
    pub fn from_file_entry(entry: &MarketFileConfig, d: &StrategyDefaults) -> Result<Self> {
        let sym = Symbol::parse(&entry.symbol.trim().to_ascii_uppercase())
            .map_err(|e| anyhow::anyhow!("invalid market symbol {}: {e}", entry.symbol))?
            .as_str()
            .to_string();
        if entry.initial_price_hive <= 0.0 || !entry.initial_price_hive.is_finite() {
            bail!("market {sym}: initial_price_hive must be > 0");
        }
        let hive_budget_raw = parse_decimal_to_raw(&entry.hive_budget, 3)
            .map_err(|e| anyhow::anyhow!("market {sym} hive_budget: {e}"))?;
        // Empty counts as "0" (the single-token env fallback passes it through unset).
        let token_budget = match entry.token_budget.trim() {
            "" => "0",
            tb => tb,
        };
        // Token precision is not known here: 18 places accepts any amount a token can have.
        let token_budget_is_zero = parse_decimal_to_raw(token_budget, 18)
            .map_err(|e| anyhow::anyhow!("market {sym} token_budget: {e}"))?
            == 0;
        let ladder_levels = entry.ladder_levels.unwrap_or(d.ladder_levels).clamp(1, 20);
        let min_spread_bps = entry.min_spread_bps.unwrap_or(d.min_spread_bps).clamp(25, 2_000);
        let max_range_bps = entry
            .max_range_bps
            .unwrap_or(d.max_range_bps)
            .clamp(min_spread_bps + 50, 8_000);
        let max_spread_bps = entry
            .max_spread_bps
            .unwrap_or(d.max_spread_bps)
            .clamp(min_spread_bps, max_range_bps);
        let size_curve_power = entry
            .size_curve_power
            .unwrap_or(d.size_curve_power)
            .clamp(0.5, 4.0);
        let inventory_skew_bps = entry
            .inventory_skew_bps
            .unwrap_or(d.inventory_skew_bps)
            .min(2_500);
        let reprice_drift_bps = entry
            .reprice_drift_bps
            .unwrap_or(d.reprice_drift_bps)
            .clamp(25, 2_000);

        let max_single_buy_hive_raw = parse_decimal_to_raw(
            entry
                .max_single_buy_hive
                .as_deref()
                .unwrap_or(&d.max_single_buy_hive),
            3,
        )
        .map_err(|e| anyhow::anyhow!("market {sym} max_single_buy_hive: {e}"))?;

        let daily_buy_cap_hive_raw = parse_decimal_to_raw(
            entry
                .daily_buy_cap_hive
                .as_deref()
                .unwrap_or(&d.daily_buy_cap_hive),
            3,
        )
        .map_err(|e| anyhow::anyhow!("market {sym} daily_buy_cap_hive: {e}"))?;

        let circuit_breaker_15m_hive_raw = match &entry.circuit_breaker_15m_hive {
            Some(s) if !s.trim().is_empty() => parse_decimal_to_raw(s, 3)
                .map_err(|e| anyhow::anyhow!("market {sym} circuit_breaker_15m_hive: {e}"))?,
            _ => (hive_budget_raw / 2).max(1_000),
        };

        Ok(Self {
            symbol: sym,
            initial_price_hive: entry.initial_price_hive,
            hive_budget_raw,
            token_budget_str: token_budget.to_string(),
            ladder_levels,
            min_spread_bps,
            max_range_bps,
            max_spread_bps,
            size_curve_power,
            inventory_skew_bps,
            reprice_drift_bps,
            velocity_window_secs: d.velocity_window_secs.clamp(60, 7_200),
            circuit_breaker_15m_hive_raw,
            circuit_cooldown_secs: d.circuit_cooldown_secs.clamp(30, 3_600),
            max_single_buy_hive_raw,
            daily_buy_cap_hive_raw,
            post_ask_ladder: entry.post_ask_ladder && !token_budget_is_zero,
            post_bid_ladder: entry.post_bid_ladder,
            hp_adaptive_floor: entry.hp_adaptive_floor,
            hp_curation_apr_bps: entry.hp_curation_apr_bps.unwrap_or(800).clamp(100, 2_000),
            hp_floor_discount_ratio: entry
                .hp_floor_discount_ratio
                .unwrap_or(0.50)
                .clamp(0.05, 1.0),
            min_price_hive: entry
                .min_price_hive
                .filter(|p| p.is_finite() && *p > 0.0)
                .unwrap_or(entry.initial_price_hive),
            max_price_hive: entry
                .max_price_hive
                .filter(|p| p.is_finite() && *p > 0.0)
                .unwrap_or(0.0),
        })
    }
}

pub fn load_markets_from_toml_with_disabled(
    path: &Path,
) -> Result<(BTreeMap<String, ResolvedMarketConfig>, BTreeSet<String>)> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read MM config {}", path.display()))?;
    let parsed: MmFileConfig = toml::from_str(&raw)
        .with_context(|| format!("invalid TOML in {}", path.display()))?;
    let mut enabled = BTreeMap::new();
    let mut disabled = BTreeSet::new();
    for m in &parsed.markets {
        let sym = Symbol::parse(&m.symbol.trim().to_ascii_uppercase())
            .map_err(|e| anyhow::anyhow!("invalid market symbol {}: {e}", m.symbol))?
            .as_str()
            .to_string();
        if !m.enabled {
            enabled.remove(&sym);
            disabled.insert(sym);
            continue;
        }
        disabled.remove(&sym);
        let resolved = ResolvedMarketConfig::from_file_entry(m, &parsed.defaults)?;
        enabled.insert(resolved.symbol.clone(), resolved);
    }
    Ok((enabled, disabled))
}

#[allow(dead_code)]
pub fn load_markets_from_toml(path: &Path) -> Result<BTreeMap<String, ResolvedMarketConfig>> {
    Ok(load_markets_from_toml_with_disabled(path)?.0)
}
