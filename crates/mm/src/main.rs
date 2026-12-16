mod config;
mod hive_tx;
mod ledger;
mod lightning;
mod strategy;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Query, Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::Parser;
use hivedex_engine::state::{
    CandleRecord, ClaimRecord, ClaimStatus, IntentRecord, NodeRecord, OrderRecord, StakerSummary,
    TokenRecord,
};
use hivedex_protocol::constants::{
    BATCH_TOKEN_OPS_ACTIVATION_BLOCK, CLAIM_FEE_ACCOUNT, DEFAULT_MIN_FILL_HIVE,
    MAX_PARTNER_FEE_BPS, MIN_CLAIM_REMAINING_ORDER_BLOCKS, MIN_INTENT_HIVE_RAW,
    MIN_ORDER_HIVE_V2_RAW, PROTOCOL_ID, PROTOCOL_TRADE_FEE_BPS,
    UNIFIED_MIN_TRADE_ACTIVATION_BLOCK,
};
use hivedex_protocol::math::{compute_bps_ceil, required_claim_burn_for_block};
use hivedex_protocol::types::{AccountName, Symbol};
use reqwest::Client;
use ruint::aliases::U256;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::RwLock;
use tower::limit::ConcurrencyLimitLayer;
use tower_http::cors::{Any, CorsLayer};
use tower_http::timeout::TimeoutLayer;
use tracing::{error, info, warn};

use crate::config::{
    load_markets_from_toml_with_disabled, MarketFileConfig, ResolvedMarketConfig, StrategyDefaults,
};
use crate::hive_tx::{
    format_hive_l1, format_utc_date, recover_hive_buffer_signer, BroadcastOutcomeUnknown,
    HiveBroadcaster, HiveOperation, HivePrivateKey, SentTransfer,
};
use crate::ledger::{
    intent_pending_marker, pending_ready, pending_since, FlowSample, IntentFillCommit,
    LimitBidRecord, MmLedger, TokenMarketState, TokenProfitAllocation,
};
use crate::strategy::{
    blend_fair_with_market_candles, build_market_ladder_with_context, compute_candle_market_anchor,
    fair_step_limit, build_payout_transfer_payloads, compute_hp_adaptive_fair_price_with_vests,
    compute_twap_buyback_split, compute_twap_slice_hive_raw, limit_bid_unit_price_hive,
    parse_decimal_to_raw, quote_combined_bids, rolling_sell_flow_hive, BidBookMatch, LadderPlan,
    TargetAskRung, STRATEGY_BID_ID_BASE,
};

const MAX_HEALTH_PROBE_BYTES: usize = 4 * 1024;
const MAX_POINTS_RESP_BYTES: usize = 64 * 1024;
/// Minimum blocks remaining before `claim.expires_block` required to sign a buyback L1 fill.
/// Strictly larger than `TX_EXPIRATION_SECS / 3` (20 blocks) so a signed transfer cannot land
/// on Hive L1 after the claim window closes.
const BUYBACK_FILL_EXPIRY_MARGIN_BLOCKS: u64 = 25;
/// Maximum HTTP request body accepted by `hivedex-mm` public endpoints (16 KiB).
const MAX_MM_HTTP_BODY_BYTES: usize = 16 * 1024;
/// Per-IP HTTP request rate limit on `hivedex-mm` public endpoints (requests per second).
const MM_HTTP_RATE_LIMIT_RPS: u32 = 30;
const MM_HTTP_RATE_TABLE_CAP: usize = 4_096;
/// Hive L1 consensus caps every account at 5 `custom_json` operations per block (`HIVE_CUSTOM_OP_BLOCK_LIMIT`).
const MAX_OPS_PER_DIST_TX: usize = 5;
/// Pause between multi-tx distribution chunks so each <=5-op tx lands in a fresh Hive block (3s/block).
const DIST_CHUNK_SLEEP_SECS: u64 = 4;
/// Retry backoff (seconds) when a distribution fails completely (e.g. transient Hive RPC error).
const DIST_FAILURE_BACKOFF_SECS: u64 = 60;
const MIN_HBD_CONVERT_RAW: u128 = 1_000; // 1.000 HBD
const MAX_HBD_CONVERT_PER_TICK_RAW: u128 = 50_000; // 50.000 HBD max slice per tick
const L2_FEE_SWEEP_INTERVAL_SECS: u64 = 300; // Poll solver quotes for non-SWAP L2 fee tokens at most every 5 min
const MAX_L2_FEE_SWEEP_HIVE_RAW: u128 = 50_000; // 50.000 HIVE max L2 fee token slice per tick
const L2_FEE_SWEEP_SLIPPAGE_BPS: u128 = 100; // 1.00% slippage tolerance on solver quote
/// A sell signed at our own quote is still filled when the ladder bid has slipped by up to this much since.
const INTENT_PRICE_TOLERANCE_BPS: u128 = 10; // 0.10%
const L2_FEE_SWEEP_MIN_CANDLE_RATIO: f64 = 0.60; // Reject rogue solver quotes < 60% of 1h candle reference
const L2_FEE_SWEEP_PROBE_BUDGET_SECS: u64 = 20; // Wall-clock budget for all solver quote probes of one sweep
const BUYBACK_MIN_VALID_CANDLES: usize = 4; // Matches mm.toml.example: >= 4 valid 1h candles
const BUYBACK_MAX_NEWEST_CANDLE_AGE_BLOCKS: u64 = 3_600; // ~3h at 3s/block (matches mm.toml.example)
const BUYBACK_MAX_CANDLE_WINDOW_BLOCKS: u64 = 28_800; // 24h window so ancient candles cannot count
const BUYBACK_MIN_CUMULATIVE_VOLUME_HIVE_RAW: u128 = 1_000; // 1.000 HIVE minimum cumulative volume
const OFFICIAL_RPC_HOST: &str = "rpc.hive-swap.com";
const OFFICIAL_RPC_ACCOUNT: &str = "hive-swap.com";
const MIN_NODE_REWARD_STAKE_WHOLE: u128 = 100; // 100 SWAP minimum staked to qualify for verified node rewards

/// Open-source, self-hosted Rust Multi-Token Market Maker & Personal Limit Buy Engine (`hivedex-mm`).
///
/// Features:
/// - **10-Level Geometric Bid & Ask Ladders** (configurable `ladder_levels`, `min_spread_bps`, `max_range_bps`)
/// - **Avellaneda-Stoikov Inventory Skew** (shifts quotes smoothly as inventory tilts)
/// - **Velocity & Volatility Dynamic Spreads + 15m Circuit Breaker** (toxic-flow protection)
/// - **Smart Drift-Threshold Repricing** (only updates on-chain ask rungs when price drifts)
/// - **Isolated Per-Token HIVE Budgets** via `mm.toml` (hot-reloaded automatically!)
/// - **Keychain Posting-Key Signed Frontend Limit Buys** (`GET/POST /bids`, `POST /bids/cancel`)
#[derive(Parser)]
#[command(name = "hivedex-mm", version, about)]
struct Args {
    /// HiveDEX indexer RPC base URL
    #[arg(long, env = "HIVEDEX_RPC_URL", default_value = "http://127.0.0.1:8080")]
    hivedex_rpc_url: String,

    /// Comma-separated Hive L1 JSON-RPC nodes for broadcasting, auth verification & history checks
    #[arg(
        long,
        env = "HIVE_API_NODES",
        default_value = "https://api.hive.blog,https://api.deathwing.me,https://api.openhive.network"
    )]
    hive_api_nodes: String,

    /// Operator's dedicated Hive account name
    #[arg(long, env = "MM_ACCOUNT")]
    account: String,

    /// Operator's Hive Active private key (WIF). Not required if `--dry-run` is set.
    /// Prefer `MM_ACTIVE_KEY_FILE` (a `0400`/`0600` read-only file) over `MM_ACTIVE_KEY` so the
    /// secret never appears in process environments or `docker inspect`.
    #[arg(long, env = "MM_ACTIVE_KEY", default_value = "", hide_env_values = true)]
    active_key: String,

    /// Optional path to a `0400`/`0600` file containing the Hive Active WIF private key.
    /// Takes precedence over `MM_ACTIVE_KEY`.
    #[arg(long, env = "MM_ACTIVE_KEY_FILE", default_value = "")]
    active_key_file: String,

    /// Enable operator Active-key signed custom Limit Buys via `POST /bids` (default false; keep disabled on buyback bots)
    #[arg(long, env = "MM_LIMIT_BIDS_ENABLED", default_value_t = false)]
    limit_bids_enabled: bool,

    /// Optional path to multi-token TOML config file (hot-reloaded automatically when modified)
    #[arg(long, env = "MM_CONFIG")]
    config: Option<PathBuf>,

    /// Primary target HiveDEX token symbol when not using `mm.toml` (e.g. PIZZA)
    #[arg(long, env = "MM_TOKEN", default_value = "")]
    token: String,

    /// Optional comma-separated allowed tokens for Limit Buys (`*` allows any valid HiveDEX token)
    #[arg(long, env = "MM_TOKENS", default_value = "")]
    tokens: String,

    /// Enable automated 10-level Market Maker ladder (set `false` for pure Limit-Buy-Only or Buyback-Only mode)
    #[arg(long, env = "MM_CURVE_ENABLED", default_value_t = true)]
    curve_enabled: bool,

    /// Optional TWAP Buyback target token symbol (e.g. `SWAP` for `@hive-swap-fees`; empty disables buyback worker)
    #[arg(long, env = "MM_BUYBACK_TOKEN", default_value = "")]
    buyback_token: String,

    /// Periodic TWAP buyback interval in seconds (default 900 = 15 minutes)
    #[arg(long, env = "MM_BUYBACK_INTERVAL_SECS", default_value_t = 900)]
    buyback_interval_secs: u64,

    /// Share of liquid HIVE balance deployed per TWAP buyback tick in bps (default 100 = 1.00%)
    #[arg(long, env = "MM_BUYBACK_PCT_BPS", default_value_t = 100)]
    buyback_pct_bps: u16,

    /// Minimum HIVE per TWAP buyback claim (decimal HIVE, default `"0.100"`)
    #[arg(long, env = "MM_BUYBACK_MIN_HIVE", default_value = "0.100")]
    buyback_min_hive: String,

    /// Optional anti-spike ceiling above the latest 1h candle close in bps (default 2500 = +25%; 0 disables)
    #[arg(long, env = "MM_BUYBACK_MAX_PREMIUM_BPS", default_value_t = 2500)]
    buyback_max_premium_bps: u16,

    /// Optional absolute ceiling in HIVE per whole token the buyback will ever pay (e.g. "0.050"; empty or "0" = none)
    #[arg(long, env = "MM_BUYBACK_MAX_PRICE_HIVE", default_value = "")]
    buyback_max_price_hive: String,

    /// Max HIVE committed to TWAP buyback claims per UTC day, lock fees included ("0" = unlimited)
    #[arg(long, env = "MM_BUYBACK_DAILY_CAP_HIVE", default_value = "100.000")]
    buyback_daily_cap_hive: String,

    /// Share of bought-back tokens permanently burned via `token.burn` in bps (default 7500 = 75%)
    #[arg(long, env = "MM_BUYBACK_BURN_BPS", default_value_t = 7500)]
    buyback_burn_bps: u16,

    /// Share of bought-back tokens distributed to stakers via `token.distribute_stakers` in bps (default 1000 = 10%)
    #[arg(long, env = "MM_BUYBACK_STAKER_BPS", default_value_t = 1000)]
    buyback_staker_bps: u16,

    /// Share of bought-back tokens distributed to verified active `hivedexd` RPC nodes in bps (default 1000 = 10%)
    #[arg(long, env = "MM_BUYBACK_NODE_BPS", default_value_t = 1000)]
    buyback_node_bps: u16,

    /// Share of bought-back tokens distributed to active HiveSwap Points & Usage leaders in bps (default 500 = 5%)
    #[arg(long, env = "MM_BUYBACK_USAGE_BPS", default_value_t = 500)]
    buyback_usage_bps: u16,

    /// Optional JSON endpoint returning `{ ok: true, data: { rows: [{ username, totalPoints }] } }` for 5% usage rewards
    #[arg(long, env = "MM_BUYBACK_POINTS_URL", default_value = "")]
    buyback_points_url: String,

    /// Minimum interval between burn/staker/node/usage distributions in seconds (default 14400 = 4 hours, RC-friendly)
    #[arg(long, env = "MM_BUYBACK_DIST_INTERVAL_SECS", default_value_t = 14_400)]
    buyback_dist_interval_secs: u64,

    /// Minimum accumulated token balance (whole tokens) before triggering a multi-tx distribution (default "1.0")
    #[arg(long, env = "MM_BUYBACK_MIN_DIST_TOKENS", default_value = "1.0")]
    buyback_min_dist_tokens: String,

    /// Number of bid & ask ladder rungs per market (default 10, max 20)
    #[arg(long, env = "MM_LADDER_LEVELS", default_value_t = 10)]
    ladder_levels: usize,

    /// Innermost rung half-spread in bps (default 100 = 1.00%)
    #[arg(long, env = "MM_SPREAD_BPS", default_value_t = 100)]
    spread_bps: u16,

    /// Outermost rung distance from fair price in bps (default 2000 = 20.00%)
    #[arg(long, env = "MM_MAX_RANGE_BPS", default_value_t = 2000)]
    max_range_bps: u16,

    /// Max dynamic spread ceiling under high volatility/velocity (default 1000 = 10.00%)
    #[arg(long, env = "MM_MAX_SPREAD_BPS", default_value_t = 1000)]
    max_spread_bps: u16,

    /// Avellaneda-Stoikov inventory skew ceiling in bps (default 400 = +/-4.00%)
    #[arg(long, env = "MM_INVENTORY_SKEW_BPS", default_value_t = 400)]
    inventory_skew_bps: u16,

    /// Drift threshold in bps before replacing on-chain ask ladder rungs (default 150 = 1.50%)
    #[arg(long, env = "MM_REPRICE_DRIFT_BPS", default_value_t = 150)]
    reprice_drift_bps: u16,

    /// Env-mode HIVE budget (decimal HIVE, e.g. "100"; also used with MM_VIRTUAL_TOKENS to compute initial price)
    #[arg(long, env = "MM_VIRTUAL_HIVE", default_value = "100")]
    virtual_hive: String,

    /// Env-mode token depth (whole tokens, e.g. "100000")
    #[arg(long, env = "MM_VIRTUAL_TOKENS", default_value = "100000")]
    virtual_tokens: String,

    /// Env-mode ask ladder token budget (whole tokens, "0" disables on-chain ask ladder)
    #[arg(long, env = "MM_ORDER_SELL_TOKENS", default_value = "0")]
    order_sell_tokens: String,

    /// Global max HIVE spent per single intent fill (decimal HIVE, e.g. "50.000")
    #[arg(long, env = "MM_MAX_SINGLE_BUY_HIVE", default_value = "50.000")]
    max_single_buy_hive: String,

    /// Global max cumulative HIVE spent per UTC day across all tokens ("0" = unlimited)
    #[arg(long, env = "MM_DAILY_BUY_CAP_HIVE", default_value = "250.000")]
    daily_buy_cap_hive: String,

    /// Poll interval in milliseconds (minimum 1500)
    #[arg(long, env = "MM_POLL_MS", default_value_t = 3000)]
    poll_ms: u64,

    /// Public HTTP RFQ quote & Limit Bid server port
    #[arg(long, env = "MM_PORT", default_value_t = 8090)]
    port: u16,

    /// Bind host address
    #[arg(long, env = "MM_BIND_HOST", default_value = "0.0.0.0")]
    bind_host: String,

    /// Directory for crash-safe redb anti-double-pay ledger & Limit Buy database
    #[arg(long, env = "MM_STATE_DIR", default_value = "/mm-state")]
    state_dir: PathBuf,

    /// Dry-run simulation mode (serves live quotes & logs fills without broadcasting Hive txs)
    #[arg(long, env = "MM_DRY_RUN", default_value_t = false)]
    dry_run: bool,

    /// Automatically add newly created HiveDEX tokens with `MM_AUTO_SEED_HIVE` budget and announce them
    #[arg(long, env = "MM_AUTO_LIST_NEW_TOKENS", default_value_t = false)]
    auto_list_new_tokens: bool,

    /// Default HIVE budget for each auto-listed newly created token (default "50.000")
    #[arg(long, env = "MM_AUTO_SEED_HIVE", default_value = "50.000")]
    auto_seed_hive: String,

    /// Public HTTPS solver URL used when auto-updating `solver.announce` for newly listed tokens
    #[arg(long, env = "MM_SOLVER_URL", default_value = "")]
    solver_url: String,

    /// Automatically refund buyers who send an unmatched `hivedex:fill:<claim_id>` HIVE transfer
    /// to this MM account (e.g. after a claim expired or was already filled).
    #[arg(long, env = "MM_AUTO_REFUND_FAILED_FILLS", default_value_t = true, action = clap::ArgAction::Set)]
    auto_refund_failed_fills: bool,

    /// Optional Hive account to forward swept native L1 HIVE fees to (e.g. `crypt0gnome`).
    /// Setting this enables Fee-Sweeper mode (auto-sweeps L1 HBD & liquid L2 tokens -> HIVE -> recipient).
    /// A Lightning address (`user@domain`) is paid in BTC through v4v.app, which charges a fee per payout.
    #[arg(long, env = "MM_FEE_SWEEP_FORWARD_TO", default_value = "")]
    fee_sweep_forward_to: String,

    /// Minimum liquid HIVE (above reserve) required before forwarding to `MM_FEE_SWEEP_FORWARD_TO` (default "1.000")
    #[arg(long, env = "MM_FEE_SWEEP_MIN_FORWARD_HIVE", default_value = "1.000")]
    fee_sweep_min_forward_hive: String,

    /// Optional liquid HIVE reserve kept on the fee account when forwarding (default "0.000")
    #[arg(long, env = "MM_FEE_SWEEP_RESERVE_HIVE", default_value = "0.000")]
    fee_sweep_reserve_hive: String,

    /// Minimum interval between native L1 HIVE forwarding transfers in seconds (default 300 = 5 minutes)
    #[arg(long, env = "MM_FEE_SWEEP_FORWARD_INTERVAL_SECS", default_value_t = 300)]
    fee_sweep_forward_interval_secs: u64,

    /// Optional comma-separated Hive accounts allowed to credit `mm:fund:<SYMBOL>` HIVE deposits
    /// in addition to `MM_ACCOUNT` itself (empty = operator `MM_ACCOUNT` only; `"*"` = allow any account).
    #[arg(long, env = "MM_FUND_ALLOWLIST", default_value = "")]
    fund_allowlist: String,

    /// Optional comma-separated L2 token symbols to leave untouched during fee sweeps (empty = sweep all with bids)
    #[arg(long, env = "MM_FEE_SWEEP_EXCLUDE_TOKENS", default_value = "")]
    fee_sweep_exclude_tokens: String,

    /// Enable automatic 3-way realized MM spread profit distribution (default false; opt-in)
    #[arg(long, env = "MM_PROFIT_SPLIT_ENABLED", default_value_t = false)]
    profit_split_enabled: bool,

    /// Share of realized MM spread profit compounded back into each originating token's budget in bps (default 3334 = ~1/3)
    #[arg(long, env = "MM_PROFIT_COMPOUND_BPS", default_value_t = 3334)]
    profit_compound_bps: u16,

    /// Hive account receiving the buyback share of realized MM spread profit (e.g. `hive-swap-fees`)
    #[arg(long, env = "MM_PROFIT_BUYBACK_ACCOUNT", default_value = "")]
    profit_buyback_account: String,

    /// Share of realized MM spread profit sent to `MM_PROFIT_BUYBACK_ACCOUNT` in bps (default 3333 = ~1/3)
    #[arg(long, env = "MM_PROFIT_BUYBACK_BPS", default_value_t = 3333)]
    profit_buyback_bps: u16,

    /// Hive account receiving the operator/dev share of realized MM spread profit (e.g. `crypt0gnome-fees`)
    #[arg(long, env = "MM_PROFIT_OPERATOR_ACCOUNT", default_value = "")]
    profit_operator_account: String,

    /// Share of realized MM spread profit sent to `MM_PROFIT_OPERATOR_ACCOUNT` in bps (default 3333 = ~1/3)
    #[arg(long, env = "MM_PROFIT_OPERATOR_BPS", default_value_t = 3333)]
    profit_operator_bps: u16,

    /// Minimum total realized MM profit (HIVE) required before executing a 3-way split (default "1.000")
    #[arg(long, env = "MM_PROFIT_MIN_HIVE", default_value = "1.000")]
    profit_min_hive: String,

    /// Optional liquid HIVE reserve kept on `MM_ACCOUNT` above all active remaining budgets (default "0.000")
    #[arg(long, env = "MM_PROFIT_RESERVE_HIVE", default_value = "0.000")]
    profit_reserve_hive: String,

    /// Minimum interval between 3-way MM profit splits in seconds (default 14400 = 4 hours)
    #[arg(long, env = "MM_PROFIT_SPLIT_INTERVAL_SECS", default_value_t = 14400)]
    profit_split_interval_secs: u64,
}

struct CachedAuthKeys {
    keys: Vec<String>,
    fetched_unix: u64,
}

#[derive(Debug, Clone)]
struct BuybackConfig {
    token: String,
    interval_secs: u64,
    pct_bps: u16,
    min_hive_raw: u128,
    max_premium_bps: u16,
    max_price_hive: Option<f64>,
    daily_cap_hive_raw: u128,
    burn_bps: u16,
    staker_bps: u16,
    node_bps: u16,
    usage_bps: u16,
    points_url: String,
    dist_interval_blocks: u64,
    min_dist_tokens_str: String,
}

#[derive(Debug, Clone)]
struct FeeSweeperConfig {
    forward_to: String,
    min_forward_hive_raw: u128,
    reserve_hive_raw: u128,
    forward_interval_secs: u64,
    exclude_tokens: BTreeSet<String>,
}

#[derive(Debug, Clone)]
struct ProfitSplitConfig {
    compound_bps: u16,
    buyback_account: String,
    buyback_bps: u16,
    operator_account: String,
    operator_bps: u16,
    min_profit_hive_raw: u128,
    reserve_hive_raw: u128,
    interval_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProfitSplitPlan {
    allocations: Vec<TokenProfitAllocation>,
    compound_total_raw: u128,
    buyback_total_raw: u128,
    operator_total_raw: u128,
}

struct SharedState {
    account: String,
    config_path: Option<PathBuf>,
    config_mtime: RwLock<Option<SystemTime>>,
    markets: RwLock<BTreeMap<String, ResolvedMarketConfig>>,
    toml_market_symbols: RwLock<BTreeSet<String>>,
    disabled_market_symbols: RwLock<BTreeSet<String>>,
    static_allowed_tokens: BTreeSet<String>,
    allowed_tokens: RwLock<BTreeSet<String>>,
    allow_all_tokens: bool,
    fund_allowlist: BTreeSet<String>,
    curve_enabled: bool,
    limit_bids_enabled: bool,
    buyback: Option<BuybackConfig>,
    fee_sweeper: Option<FeeSweeperConfig>,
    profit_split: Option<ProfitSplitConfig>,
    dry_run: bool,
    auto_list_new_tokens: bool,
    auto_seed_hive_raw: u128,
    auto_refund_failed_fills: bool,
    solver_url: String,
    global_max_single_buy_hive_raw: u128,
    global_daily_cap_hive_raw: u128,
    /// Latest live computed 10-level LadderPlan per token (updated every poll tick).
    live_ladders: RwLock<BTreeMap<String, LadderPlan>>,
    /// Cached token precisions from `/v1/tokens/{symbol}`.
    token_precisions: RwLock<BTreeMap<String, u8>>,
    /// Cached `(hive_per_mvests, fetched_unix)` from Hive L1 dynamic global properties.
    hive_per_mvests_cache: RwLock<Option<(f64, u64)>>,
    last_fund_scan_unix: RwLock<u64>,
    fund_backfill_done: AtomicBool,
    last_refund_scan_unix: RwLock<u64>,
    last_token_sync_unix: RwLock<u64>,
    last_dist_attempt_unix: RwLock<u64>,
    last_l2_fee_sweep_unix: RwLock<u64>,
    last_hive_forward_unix: RwLock<u64>,
    last_announce_tokens: RwLock<Vec<String>>,
    last_announce_attempt_unix: RwLock<u64>,
    /// Third-party solver accounts temporarily cooled down after letting a sweep intent expire unfilled.
    sweep_solver_cooldowns: RwLock<BTreeMap<String, u64>>,
    last_poll_unix: AtomicU64,
    ledger: Arc<MmLedger>,
    rpc_client: Client,
    hivedex_rpc_url: String,
    hive: HiveBroadcaster,
    active_key: Option<HivePrivateKey>,
    auth_key_cache: RwLock<Option<CachedAuthKeys>>,
}

#[derive(Deserialize)]
struct StatusResp {
    synced_block: u64,
    blocks_behind: u64,
    #[serde(default)]
    state_root: String,
}

#[derive(Deserialize)]
struct TokenResp {
    token: TokenRecord,
}

#[derive(Deserialize)]
struct TokensListResp {
    #[serde(default)]
    tokens: Vec<TokenRecord>,
}

#[derive(Deserialize)]
struct EventsListResp {
    #[serde(default)]
    events: Vec<EventApiItem>,
}

#[derive(Deserialize)]
struct EventApiItem {
    event_id: u64,
    #[serde(default)]
    block_num: u64,
    #[serde(default)]
    tx_id: String,
    #[serde(default)]
    op_index: u32,
    #[serde(default)]
    details: serde_json::Value,
}

#[derive(Deserialize)]
struct SolversListResp {
    #[serde(default)]
    solvers: Vec<SolverApiItem>,
}

#[derive(Deserialize)]
struct SolverApiItem {
    account: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    tokens: Vec<String>,
}

#[derive(Deserialize)]
struct SolverQuoteEnvelope {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    quote: Option<SolverQuoteRespItem>,
}

#[derive(Deserialize)]
struct SolverQuoteRespItem {
    #[serde(default)]
    solver: String,
    #[serde(default)]
    token: String,
    #[serde(default)]
    hive_out_raw: String,
    #[serde(default)]
    ttl_blocks: u64,
}

#[derive(Deserialize)]
struct NodesResp {
    #[serde(default)]
    nodes: Vec<NodeRecord>,
}

#[derive(Deserialize)]
struct StakersResp {
    #[serde(default)]
    stakers: Vec<StakerSummary>,
}

#[derive(Deserialize)]
struct PointsLeaderboardEnvelope {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    data: Option<PointsLeaderboardData>,
    #[serde(default)]
    rows: Option<Vec<PointsLeaderboardRow>>,
    /// Set by `hivedexd` when the window held more trades than it reads.
    #[serde(default)]
    truncated: bool,
}

#[derive(Deserialize)]
struct PointsLeaderboardData {
    #[serde(default)]
    rows: Vec<PointsLeaderboardRow>,
}

#[derive(Deserialize)]
struct PointsLeaderboardRow {
    username: String,
    #[serde(rename = "totalPoints", default)]
    total_points: f64,
    #[serde(default)]
    hive_volume_raw: Option<String>,
}

#[derive(Deserialize)]
struct NodeHealthProbe {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    synced_block: u64,
    #[serde(default)]
    blocks_behind: u64,
    #[serde(default)]
    state_root: String,
}

#[derive(Deserialize)]
struct StateRootAtResp {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    state_root: String,
}

#[derive(Deserialize)]
struct ChallengeCheckpointsResp {
    #[serde(default)]
    checkpoints: Vec<u64>,
}

#[derive(Deserialize)]
struct ChallengeResp {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    operator: String,
    #[serde(default)]
    block: u64,
    #[serde(default)]
    response: String,
}

#[derive(Deserialize)]
struct CandlesResp {
    #[serde(default)]
    candles: Vec<CandleRecord>,
}

#[derive(Deserialize)]
struct IntentsResp {
    #[serde(default)]
    intents: Vec<IntentRecord>,
}

#[derive(Deserialize)]
struct OrdersResp {
    #[serde(default)]
    orders: Vec<OrderRecord>,
    #[serde(default)]
    active_claims: Vec<ClaimRecord>,
}

#[derive(Deserialize)]
struct BalancesResp {
    #[serde(default)]
    balances: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct QuoteQuery {
    token: Option<String>,
    sell_amount: Option<String>,
}

#[derive(Deserialize)]
struct BidsQuery {
    token: Option<String>,
}

#[derive(Serialize)]
struct PublicBidView {
    bid_id: u64,
    solver: String,
    token: String,
    token_precision: u8,
    total_tokens_raw: String,
    remaining_tokens_raw: String,
    total_hive_raw: String,
    remaining_hive_raw: String,
    price_hive: f64,
    created_at_unix: u64,
    expires_at_unix: u64,
    is_strategy: bool,
}

impl PublicBidView {
    fn from_record(solver: &str, rec: &LimitBidRecord) -> Self {
        Self {
            bid_id: rec.bid_id,
            solver: solver.to_string(),
            token: rec.token.clone(),
            token_precision: rec.token_precision,
            total_tokens_raw: rec.total_tokens_raw.to_string(),
            remaining_tokens_raw: rec.remaining_tokens_raw.to_string(),
            total_hive_raw: rec.total_hive_raw.to_string(),
            remaining_hive_raw: rec.remaining_hive_raw.to_string(),
            price_hive: limit_bid_unit_price_hive(rec),
            created_at_unix: rec.created_at_unix,
            expires_at_unix: rec.expires_at_unix,
            is_strategy: rec.bid_id >= STRATEGY_BID_ID_BASE,
        }
    }
}

#[derive(Deserialize)]
struct CreateBidRequest {
    account: String,
    token: String,
    tokens_raw: String,
    hive_raw: String,
    #[serde(default = "default_bid_ttl_secs")]
    ttl_secs: u64,
    timestamp_ms: u64,
    nonce: String,
    signature: String,
}

fn default_bid_ttl_secs() -> u64 {
    604_800 // 7 days
}

#[derive(Deserialize)]
struct CancelBidRequest {
    account: String,
    bid_id: u64,
    timestamp_ms: u64,
    nonce: String,
    signature: String,
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn now_utc_date() -> String {
    format_utc_date(now_unix_secs())
}

async fn is_token_allowed(st: &SharedState, sym: &str) -> bool {
    if st.allow_all_tokens {
        return true;
    }
    if st.allowed_tokens.read().await.contains(sym) {
        return true;
    }
    st.markets.read().await.contains_key(sym)
}

async fn verify_operator_signature(
    st: &Arc<SharedState>,
    account: &str,
    timestamp_ms: u64,
    nonce: &str,
    canonical_msg: &str,
    signature_hex: &str,
) -> std::result::Result<(), (StatusCode, String)> {
    let clean_acct = account.trim().to_ascii_lowercase();
    if clean_acct != st.account {
        return Err((
            StatusCode::FORBIDDEN,
            format!("only operator @{} can manage bids on this bot", st.account),
        ));
    }
    if nonce.trim().is_empty() || nonce.len() > 64 {
        return Err((StatusCode::BAD_REQUEST, "invalid nonce".into()));
    }
    let now_secs = now_unix_secs();
    let now_ms = now_secs * 1_000;
    if now_ms.abs_diff(timestamp_ms) > 300_000 {
        return Err((
            StatusCode::UNAUTHORIZED,
            "signed request expired (clock drift > 5 minutes)".into(),
        ));
    }

    let recovered = recover_hive_buffer_signer(canonical_msg, signature_hex)
        .map_err(|e| (StatusCode::UNAUTHORIZED, format!("invalid Hive signature: {e}")))?;

    let authorized_keys = {
        let cached = st.auth_key_cache.read().await;
        cached.as_ref().and_then(|c| {
            if now_secs.saturating_sub(c.fetched_unix) < 60 {
                Some(c.keys.clone())
            } else {
                None
            }
        })
    };
    let keys = match authorized_keys {
        Some(k) => k,
        None => {
            let fresh = st
                .hive
                .get_account_authorized_pubkeys(&st.account)
                .await
                .map_err(|e| {
                    warn!(error = %e, "failed to fetch on-chain Hive keys");
                    (
                        StatusCode::BAD_GATEWAY,
                        "failed to verify on-chain Hive keys".to_string(),
                    )
                })?;
            *st.auth_key_cache.write().await = Some(CachedAuthKeys {
                keys: fresh.clone(),
                fetched_unix: now_secs,
            });
            fresh
        }
    };

    if !keys.iter().any(|k| k == &recovered) {
        return Err((
            StatusCode::UNAUTHORIZED,
            format!("signature key {recovered} is not authorized on @{}", st.account),
        ));
    }

    let fresh_nonce = st
        .ledger
        .check_and_record_nonce(nonce.trim(), now_secs)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("ledger error: {e}")))?;
    if !fresh_nonce {
        return Err((StatusCode::CONFLICT, "replayed request nonce".into()));
    }
    Ok(())
}

/// Collect all active bids for `token` (custom Keychain Limit Buys + live 10-level strategy bid ladder).
async fn collect_combined_bids_for_token(
    st: &Arc<SharedState>,
    token: &str,
) -> Result<(Vec<LimitBidRecord>, u16, u128)> {
    let mut combined = st
        .ledger
        .list_open_limit_bids(Some(token), now_unix_secs())?;
    let mut eff_spread = 0u16;
    let mut max_single = st.global_max_single_buy_hive_raw;

    if st.curve_enabled {
        if let Some(plan) = st.live_ladders.read().await.get(token) {
            eff_spread = plan.effective_min_spread_bps;
            combined.extend(plan.bid_rungs.iter().cloned());
        }
        if let Some(mcfg) = st.markets.read().await.get(token).cloned() {
            let eff = st
                .ledger
                .load_or_init_token_state(token, mcfg.initial_price_hive)
                .map(|ts| effective_market_config(&mcfg, &ts))
                .unwrap_or(mcfg);
            if eff.max_single_buy_hive_raw > 0 {
                max_single = if max_single > 0 {
                    max_single.min(eff.max_single_buy_hive_raw)
                } else {
                    eff.max_single_buy_hive_raw
                };
            }
        }
    }

    Ok((combined, eff_spread, max_single))
}

async fn compute_best_bid_match(
    st: &Arc<SharedState>,
    token: &str,
    sell_amount_raw: u128,
) -> Result<Option<BidBookMatch>> {
    let (combined, eff_spread, max_single) = collect_combined_bids_for_token(st, token).await?;
    Ok(quote_combined_bids(
        &st.account,
        token,
        sell_amount_raw,
        &combined,
        max_single,
        eff_spread,
    ))
}

/// The most HIVE we pay for a sell we now quote at `quoted_hive_raw`. Only pure strategy-ladder bids may slip:
/// a custom Limit Bid never pays more than its owner's price.
fn max_payable_hive_raw(quoted_hive_raw: u128, ladder_only: bool) -> u128 {
    if ladder_only {
        quoted_hive_raw.saturating_add(quoted_hive_raw.saturating_mul(INTENT_PRICE_TOLERANCE_BPS) / 10_000)
    } else {
        quoted_hive_raw
    }
}

/// Enforce the same risk caps on `/quote` that `poll_once` enforces before filling an intent.
/// Returns `Some(reason)` when the quote would be unfillable and `/quote` must return HTTP 400.
#[allow(clippy::too_many_arguments)]
fn check_quote_risk_caps(
    token: &str,
    quoted_hive_raw: u128,
    used_strategy_ladder: bool,
    global_daily_spent_raw: u128,
    global_daily_cap_raw: u128,
    token_daily_spent_raw: u128,
    token_daily_cap_raw: u128,
    token_net_spent_raw: u128,
    token_hive_budget_raw: u128,
    circuit_breaker_active: bool,
) -> Option<String> {
    if global_daily_cap_raw > 0
        && global_daily_spent_raw.saturating_add(quoted_hive_raw) > global_daily_cap_raw
    {
        return Some(format!(
            "Global daily HIVE buy cap reached (spent {} / cap {}, quote {})",
            format_hive_l1(global_daily_spent_raw),
            format_hive_l1(global_daily_cap_raw),
            format_hive_l1(quoted_hive_raw),
        ));
    }
    if used_strategy_ladder {
        if circuit_breaker_active {
            return Some(format!(
                "Circuit breaker active for {token}; buys paused"
            ));
        }
        if token_hive_budget_raw > 0
            && token_net_spent_raw.saturating_add(quoted_hive_raw) > token_hive_budget_raw
        {
            return Some(format!(
                "Per-token HIVE budget exhausted for {token} (remaining {}, quote {})",
                format_hive_l1(token_hive_budget_raw.saturating_sub(token_net_spent_raw)),
                format_hive_l1(quoted_hive_raw),
            ));
        }
        if token_daily_cap_raw > 0
            && token_daily_spent_raw.saturating_add(quoted_hive_raw) > token_daily_cap_raw
        {
            return Some(format!(
                "Daily HIVE buy cap reached for {token} (spent {} / cap {}, quote {})",
                format_hive_l1(token_daily_spent_raw),
                format_hive_l1(token_daily_cap_raw),
                format_hive_l1(quoted_hive_raw),
            ));
        }
    }
    None
}

fn mm_client_ip(req: &Request) -> IpAddr {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    // Trust X-Forwarded-For only when the direct peer is loopback/private (e.g., Caddy proxy).
    let peer_is_local = match peer {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => v6.is_loopback(),
    };
    if peer_is_local {
        if let Some(xff) = req.headers().get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(ip) = xff
                .rsplit(',')
                .filter_map(|part| part.trim().parse::<IpAddr>().ok())
                .next()
            {
                return ip;
            }
        }
    }
    peer
}

type MmRateBuckets = Arc<std::sync::Mutex<BTreeMap<IpAddr, (u64, u32)>>>;

async fn mm_rate_limit_middleware(
    State(buckets): State<MmRateBuckets>,
    req: Request,
    next: Next,
) -> Response {
    let ip = mm_client_ip(&req);
    let now = now_unix_secs();
    let allowed = match buckets.lock() {
        Ok(mut map) => {
            if map.len() >= MM_HTTP_RATE_TABLE_CAP && !map.contains_key(&ip) {
                map.retain(|_, (ts, _)| *ts == now);
                if map.len() >= MM_HTTP_RATE_TABLE_CAP {
                    map.clear();
                }
            }
            let entry = map.entry(ip).or_insert((now, 0));
            if entry.0 != now {
                *entry = (now, 1);
                true
            } else if entry.1 < MM_HTTP_RATE_LIMIT_RPS {
                entry.1 += 1;
                true
            } else {
                false
            }
        }
        Err(_) => true,
    };
    if !allowed {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "ok": false, "error": "rate limit exceeded" })),
        )
            .into_response();
    }
    next.run(req).await
}

async fn health_handler(State(st): State<Arc<SharedState>>) -> Response {
    let today = now_utc_date();
    let global_daily_spent_raw = st.ledger.daily_spent_hive(&today).unwrap_or(0);
    let global_daily_remaining = if st.global_daily_cap_hive_raw > 0 {
        format_hive_l1(
            st.global_daily_cap_hive_raw
                .saturating_sub(global_daily_spent_raw),
        )
    } else {
        "unlimited".to_string()
    };

    let ladders = st.live_ladders.read().await;
    let markets_cfg = st.markets.read().await;
    let markets_summary: BTreeMap<String, serde_json::Value> = ladders
        .iter()
        .map(|(sym, plan)| {
            let (
                budget_raw,
                extra_raw,
                remaining_raw,
                tok_daily_cap_raw,
                tok_daily_spent_raw,
                pending_profit_raw,
                compounded_profit_raw,
                swept_profit_raw,
            ) =
                markets_cfg
                    .get(sym)
                    .map(|cfg| {
                        let ts = st.ledger.get_token_state(sym).ok().flatten();
                        let eff = ts
                            .as_ref()
                            .map(|s| effective_market_config(cfg, s))
                            .unwrap_or_else(|| cfg.clone());
                        let extra = ts.as_ref().map(|s| s.extra_hive_budget_raw).unwrap_or(0);
                        let spent = ts.as_ref().map(|s| s.net_hive_spent_raw).unwrap_or(0);
                        let pending_profit =
                            ts.as_ref().map(|s| s.pending_profit_hive_raw).unwrap_or(0);
                        let compounded_profit =
                            ts.as_ref().map(|s| s.compounded_profit_hive_raw).unwrap_or(0);
                        let swept_profit =
                            ts.as_ref().map(|s| s.swept_profit_hive_raw).unwrap_or(0);
                        let total = eff.hive_budget_raw;
                        let tok_daily_spent =
                            st.ledger.token_daily_spent_hive(sym, &today).unwrap_or(0);
                        (
                            total,
                            extra,
                            total.saturating_sub(spent),
                            eff.daily_buy_cap_hive_raw,
                            tok_daily_spent,
                            pending_profit,
                            compounded_profit,
                            swept_profit,
                        )
                    })
                    .unwrap_or((0, 0, 0, 0, 0, 0, 0, 0));
            let tok_daily_remaining = if tok_daily_cap_raw > 0 {
                format_hive_l1(tok_daily_cap_raw.saturating_sub(tok_daily_spent_raw))
            } else {
                "unlimited".to_string()
            };
            (
                sym.clone(),
                json!({
                    "fair_price_hive": plan.fair_price_hive,
                    "reservation_price_hive": plan.reservation_price_hive,
                    "inventory_ratio": plan.inventory_ratio,
                    "skew_bps": plan.skew_bps,
                    "realized_vol_bps": plan.realized_vol_bps,
                    "velocity_sell_15m_hive": format_hive_l1(plan.velocity_sell_15m_hive_raw),
                    "effective_min_spread_bps": plan.effective_min_spread_bps,
                    "circuit_breaker_active": plan.circuit_breaker_active,
                    "bid_rungs": plan.bid_rungs.len(),
                    "ask_rungs": plan.ask_rungs.len(),
                    "hive_budget_hive": format_hive_l1(budget_raw),
                    "extra_funded_hive": format_hive_l1(extra_raw),
                    "remaining_hive_budget_hive": format_hive_l1(remaining_raw),
                    "pending_profit_hive": format_hive_l1(pending_profit_raw),
                    "compounded_profit_hive": format_hive_l1(compounded_profit_raw),
                    "swept_profit_hive": format_hive_l1(swept_profit_raw),
                    "daily_buy_cap_hive": format_hive_l1(tok_daily_cap_raw),
                    "daily_spent_hive": format_hive_l1(tok_daily_spent_raw),
                    "daily_remaining_hive": tok_daily_remaining,
                }),
            )
        })
        .collect();
    let first_spot = ladders
        .values()
        .next()
        .map(|p| format!("{:.6}", p.reservation_price_hive));
    let custom_bids = st
        .ledger
        .list_open_limit_bids(None, now_unix_secs())
        .map(|v| v.len())
        .unwrap_or(0);

    let last_poll = st.last_poll_unix.load(Ordering::Relaxed);
    let poll_age_secs = if last_poll > 0 {
        Some(now_unix_secs().saturating_sub(last_poll))
    } else {
        None
    };

    Json(json!({
        "ok": true,
        "engine": "hivedex-mm-rust-v2",
        "account": st.account,
        "utc_date": today,
        "poll_age_secs": poll_age_secs,
        "curve_enabled": st.curve_enabled,
        "daily_buy_cap_hive": format_hive_l1(st.global_daily_cap_hive_raw),
        "daily_spent_hive": format_hive_l1(global_daily_spent_raw),
        "daily_remaining_hive": global_daily_remaining,
        "buyback": st.buyback.as_ref().map(|b| json!({
            "token": b.token,
            "interval_secs": b.interval_secs,
            "pct_bps": b.pct_bps,
            "burn_bps": b.burn_bps,
            "staker_bps": b.staker_bps,
            "node_bps": b.node_bps,
            "usage_bps": b.usage_bps,
        })),
        "fee_sweeper": st.fee_sweeper.as_ref().map(|f| json!({
            "forward_to": f.forward_to,
            "min_forward_hive": format_hive_l1(f.min_forward_hive_raw),
            "reserve_hive": format_hive_l1(f.reserve_hive_raw),
            "forward_interval_secs": f.forward_interval_secs,
            "exclude_tokens": f.exclude_tokens,
        })),
        "profit_split": st.profit_split.as_ref().map(|ps| json!({
            "compound_bps": ps.compound_bps,
            "buyback_account": ps.buyback_account,
            "buyback_bps": ps.buyback_bps,
            "operator_account": ps.operator_account,
            "operator_bps": ps.operator_bps,
            "min_profit_hive": format_hive_l1(ps.min_profit_hive_raw),
            "reserve_hive": format_hive_l1(ps.reserve_hive_raw),
            "interval_secs": ps.interval_secs,
            "pending_sweep_id": st.ledger.pending_profit_split().ok().flatten().map(|p| p.sweep_id),
        })),
        "limit_bids_supported": true,
        "custom_limit_bids": custom_bids,
        "spot_price_hive": first_spot,
        "markets": markets_summary,
        "max_single_hive": format_hive_l1(st.global_max_single_buy_hive_raw).trim_end_matches(" HIVE"),
        "dry_run": st.dry_run,
    }))
    .into_response()
}

async fn quote_handler(
    State(st): State<Arc<SharedState>>,
    Query(q): Query<QuoteQuery>,
) -> Response {
    let tok = q.token.unwrap_or_default().trim().to_ascii_uppercase();
    let amt_str = q.sell_amount.unwrap_or_default();
    if tok.is_empty() || !is_token_allowed(&st, &tok).await {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": format!("Unsupported token {tok}") })),
        )
            .into_response();
    }
    let Ok(sell_amount_raw) = amt_str.trim().parse::<u128>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "sell_amount must be an unsigned integer raw amount" })),
        )
            .into_response();
    };

    let today = now_utc_date();
    let now = now_unix_secs();
    let global_daily_spent_raw = match st.ledger.daily_spent_hive(&today) {
        Ok(v) => v,
        Err(e) => {
            warn!(token = %tok, error = %e, "quote daily spend read error");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": "quote unavailable" })),
            )
                .into_response();
        }
    };
    let mcfg_opt = st.markets.read().await.get(&tok).cloned();
    let (tok_daily_spent_raw, tok_daily_cap_raw, tok_net_spent_raw, tok_hive_budget_raw, cb_active) =
        if let Some(ref base_mcfg) = mcfg_opt {
            let tok_st = st
                .ledger
                .load_or_init_token_state(&tok, base_mcfg.initial_price_hive)
                .ok();
            let eff = tok_st
                .as_ref()
                .map(|s| effective_market_config(base_mcfg, s))
                .unwrap_or_else(|| base_mcfg.clone());
            let tok_daily = st.ledger.token_daily_spent_hive(&tok, &today).unwrap_or(0);
            let plan_cb = st
                .live_ladders
                .read()
                .await
                .get(&tok)
                .map(|p| p.circuit_breaker_active)
                .unwrap_or(false);
            let persisted_cb = tok_st
                .as_ref()
                .map(|s| s.circuit_breaker_until_unix > now)
                .unwrap_or(false);
            let net_spent = tok_st.as_ref().map(|s| s.net_hive_spent_raw).unwrap_or(0);
            (
                tok_daily,
                eff.daily_buy_cap_hive_raw,
                net_spent,
                eff.hive_budget_raw,
                plan_cb || persisted_cb,
            )
        } else {
            (0, 0, 0, 0, false)
        };

    match compute_best_bid_match(&st, &tok, sell_amount_raw).await {
        Ok(Some(m)) => {
            let quoted_hive_raw: u128 = m.quote.hive_out_raw.parse().unwrap_or(0);
            if let Some(reason) = check_quote_risk_caps(
                &tok,
                quoted_hive_raw,
                m.used_strategy_ladder,
                global_daily_spent_raw,
                st.global_daily_cap_hive_raw,
                tok_daily_spent_raw,
                tok_daily_cap_raw,
                tok_net_spent_raw,
                tok_hive_budget_raw,
                cb_active,
            ) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": reason })),
                )
                    .into_response();
            }
            Json(json!({ "ok": true, "quote": m.quote })).into_response()
        }
        Ok(None) => {
            let err_msg = if st.global_daily_cap_hive_raw > 0
                && global_daily_spent_raw >= st.global_daily_cap_hive_raw
            {
                format!(
                    "Global daily HIVE buy cap reached (spent {} / cap {})",
                    format_hive_l1(global_daily_spent_raw),
                    format_hive_l1(st.global_daily_cap_hive_raw),
                )
            } else if cb_active {
                format!("Circuit breaker active for {tok}; buys paused")
            } else if tok_daily_cap_raw > 0 && tok_daily_spent_raw >= tok_daily_cap_raw {
                format!(
                    "Daily HIVE buy cap reached for {tok} (spent {} / cap {})",
                    format_hive_l1(tok_daily_spent_raw),
                    format_hive_l1(tok_daily_cap_raw),
                )
            } else {
                "Amount out of solver bid depth or risk caps".to_string()
            };
            (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": err_msg })),
            )
                .into_response()
        }
        Err(e) => {
            warn!(token = %tok, error = %e, "quote error");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": "quote unavailable" })),
            )
                .into_response()
        }
    }
}

async fn list_bids_handler(
    State(st): State<Arc<SharedState>>,
    Query(q): Query<BidsQuery>,
) -> Response {
    let tok_filter = q
        .token
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty());

    let mut all_bids = match st
        .ledger
        .list_open_limit_bids(tok_filter.as_deref(), now_unix_secs())
    {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": format!("failed to read bids: {e}") })),
            )
                .into_response();
        }
    };

    if st.curve_enabled {
        let ladders = st.live_ladders.read().await;
        for (sym, plan) in ladders.iter() {
            if tok_filter.as_deref().map_or(true, |f| f == sym) {
                all_bids.extend(plan.bid_rungs.iter().cloned());
            }
        }
    }

    all_bids.sort_by(|a, b| {
        let pa = limit_bid_unit_price_hive(a);
        let pb = limit_bid_unit_price_hive(b);
        pb.partial_cmp(&pa).unwrap_or(std::cmp::Ordering::Equal)
    });
    let views: Vec<PublicBidView> = all_bids
        .iter()
        .map(|b| PublicBidView::from_record(&st.account, b))
        .collect();
    Json(json!({ "ok": true, "solver": st.account, "bids": views })).into_response()
}

async fn create_bid_handler(
    State(st): State<Arc<SharedState>>,
    Json(req): Json<CreateBidRequest>,
) -> Response {
    if !st.limit_bids_enabled {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "ok": false, "error": "custom limit bids disabled on this bot instance" })),
        )
            .into_response();
    }
    let Ok(sym) = Symbol::parse(&req.token.trim().to_ascii_uppercase()) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "invalid token symbol" })),
        )
            .into_response();
    };
    let tok = sym.as_str().to_string();
    if !is_token_allowed(&st, &tok).await {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": format!("token {tok} not enabled on this bot") })),
        )
            .into_response();
    }
    let Ok(tokens_raw) = req.tokens_raw.trim().parse::<u128>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "tokens_raw must be unsigned integer" })),
        )
            .into_response();
    };
    let Ok(hive_raw) = req.hive_raw.trim().parse::<u128>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "hive_raw must be unsigned integer" })),
        )
            .into_response();
    };
    if tokens_raw == 0 || hive_raw < MIN_INTENT_HIVE_RAW {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "bid must be >= 0.100 HIVE and > 0 tokens" })),
        )
            .into_response();
    }
    if st.global_max_single_buy_hive_raw > 0 && hive_raw > st.global_max_single_buy_hive_raw {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "ok": false,
                "error": format!("bid exceeds MM_MAX_SINGLE_BUY_HIVE ({})", format_hive_l1(st.global_max_single_buy_hive_raw))
            })),
        )
            .into_response();
    }
    let ttl_secs = req.ttl_secs.clamp(300, 30 * 86_400);

    let canonical_msg = format!(
        "hivedex-mm:create_bid:{}:{}:{}:{}:{}:{}:{}",
        req.account.trim().to_ascii_lowercase(),
        tok,
        tokens_raw,
        hive_raw,
        ttl_secs,
        req.timestamp_ms,
        req.nonce.trim()
    );
    if let Err((code, msg)) = verify_operator_signature(
        &st,
        &req.account,
        req.timestamp_ms,
        &req.nonce,
        &canonical_msg,
        &req.signature,
    )
    .await
    {
        return (code, Json(json!({ "ok": false, "error": msg }))).into_response();
    }

    let prec = match fetch_token_precision(&st, &tok).await {
        Ok(p) => p,
        Err(e) => {
            warn!(token = %tok, error = %e, "token lookup failed");
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": format!("token {tok} lookup failed") })),
            )
                .into_response();
        }
    };

    let now = now_unix_secs();
    match st
        .ledger
        .insert_limit_bid(tok, prec, tokens_raw, hive_raw, now, now + ttl_secs)
    {
        Ok(rec) => {
            info!(
                bid_id = rec.bid_id,
                token = %rec.token,
                tokens_raw = rec.total_tokens_raw,
                hive = %format_hive_l1(rec.total_hive_raw),
                "created Keychain-signed Limit Buy order"
            );
            Json(json!({ "ok": true, "bid": PublicBidView::from_record(&st.account, &rec) }))
                .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": format!("failed to save bid: {e}") })),
        )
            .into_response(),
    }
}

async fn cancel_bid_handler(
    State(st): State<Arc<SharedState>>,
    Json(req): Json<CancelBidRequest>,
) -> Response {
    if !st.limit_bids_enabled {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "ok": false, "error": "custom Limit Buy orders are disabled on this bot" })),
        )
            .into_response();
    }
    if req.bid_id >= STRATEGY_BID_ID_BASE {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "strategy ladder rungs are managed via mm.toml" })),
        )
            .into_response();
    }
    let canonical_msg = format!(
        "hivedex-mm:cancel_bid:{}:{}:{}:{}",
        req.account.trim().to_ascii_lowercase(),
        req.bid_id,
        req.timestamp_ms,
        req.nonce.trim()
    );
    if let Err((code, msg)) = verify_operator_signature(
        &st,
        &req.account,
        req.timestamp_ms,
        &req.nonce,
        &canonical_msg,
        &req.signature,
    )
    .await
    {
        return (code, Json(json!({ "ok": false, "error": msg }))).into_response();
    }

    match st.ledger.delete_limit_bid(req.bid_id) {
        Ok(true) => {
            info!(bid_id = req.bid_id, "cancelled Limit Buy order");
            Json(json!({ "ok": true, "cancelled": req.bid_id })).into_response()
        }
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "bid not found" })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": format!("failed to cancel bid: {e}") })),
        )
            .into_response(),
    }
}

async fn fetch_token_record(st: &Arc<SharedState>, sym: &str) -> Result<TokenRecord> {
    let tok_resp: TokenResp = st
        .rpc_client
        .get(format!("{}/v1/tokens/{}", st.hivedex_rpc_url, sym))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    st.token_precisions
        .write()
        .await
        .insert(sym.to_string(), tok_resp.token.precision);
    Ok(tok_resp.token)
}

async fn get_cached_hive_per_mvests(st: &Arc<SharedState>, now: u64) -> f64 {
    if let Some((ratio, ts)) = *st.hive_per_mvests_cache.read().await {
        if now.saturating_sub(ts) < 60 {
            return ratio;
        }
    }
    if let Ok(dgp) = st.hive.get_dynamic_global_properties().await {
        if let Some(ratio) = dgp.hive_per_mvests() {
            *st.hive_per_mvests_cache.write().await = Some((ratio, now));
            return ratio;
        }
    }
    st.hive_per_mvests_cache
        .read()
        .await
        .map(|(r, _)| r)
        .unwrap_or(0.0)
}

async fn fetch_token_precision(st: &Arc<SharedState>, sym: &str) -> Result<u8> {
    if let Some(&p) = st.token_precisions.read().await.get(sym) {
        return Ok(p);
    }
    let tok_resp: TokenResp = st
        .rpc_client
        .get(format!("{}/v1/tokens/{}", st.hivedex_rpc_url, sym))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let p = tok_resp.token.precision;
    st.token_precisions.write().await.insert(sym.to_string(), p);
    Ok(p)
}

/// Reconcile live `markets`, `live_ladders`, and `allowed_tokens` when `mm.toml` hot-reloads:
/// - Prunes any market removed or marked `enabled = false` in `mm.toml` (and drops its live ladder).
/// - Reconciles `allowed_tokens` while preserving explicitly configured `MM_TOKENS` and auto-listed markets.
#[allow(clippy::too_many_arguments)]
fn reconcile_hot_reloaded_markets(
    cur_markets: &mut BTreeMap<String, ResolvedMarketConfig>,
    cur_ladders: &mut BTreeMap<String, LadderPlan>,
    cur_allowed: &mut BTreeSet<String>,
    prev_toml_symbols: &mut BTreeSet<String>,
    disabled_symbols: &mut BTreeSet<String>,
    new_enabled: BTreeMap<String, ResolvedMarketConfig>,
    new_disabled: BTreeSet<String>,
    static_allowed_tokens: &BTreeSet<String>,
) -> (usize, usize) {
    let mut removed = 0usize;
    let to_prune: Vec<String> = prev_toml_symbols
        .iter()
        .filter(|sym| !new_enabled.contains_key(*sym))
        .chain(new_disabled.iter())
        .cloned()
        .collect();
    for sym in to_prune {
        if cur_markets.remove(&sym).is_some() {
            removed += 1;
        }
        cur_ladders.remove(&sym);
        if !static_allowed_tokens.contains(&sym) {
            cur_allowed.remove(&sym);
        }
    }

    let mut next_toml_symbols = BTreeSet::new();
    for (sym, cfg) in new_enabled {
        next_toml_symbols.insert(sym.clone());
        cur_allowed.insert(sym.clone());
        cur_markets.insert(sym, cfg);
    }
    *prev_toml_symbols = next_toml_symbols;
    *disabled_symbols = new_disabled;
    (prev_toml_symbols.len(), removed)
}

async fn hot_reload_toml_if_changed(st: &Arc<SharedState>) {
    let Some(ref path) = st.config_path else {
        return;
    };
    let Ok(meta) = std::fs::metadata(path) else {
        return;
    };
    let Ok(mtime) = meta.modified() else {
        return;
    };
    if *st.config_mtime.read().await == Some(mtime) {
        return;
    }
    match load_markets_from_toml_with_disabled(path) {
        Ok((new_markets, new_disabled)) => {
            let (count, removed) = {
                let mut cur_markets = st.markets.write().await;
                let mut cur_ladders = st.live_ladders.write().await;
                let mut cur_allowed = st.allowed_tokens.write().await;
                let mut prev_toml = st.toml_market_symbols.write().await;
                let mut disabled = st.disabled_market_symbols.write().await;
                reconcile_hot_reloaded_markets(
                    &mut cur_markets,
                    &mut cur_ladders,
                    &mut cur_allowed,
                    &mut prev_toml,
                    &mut disabled,
                    new_markets,
                    new_disabled,
                    &st.static_allowed_tokens,
                )
            };
            *st.config_mtime.write().await = Some(mtime);
            info!(
                path = %path.display(),
                markets = count,
                removed,
                "hot-reloaded mm.toml"
            );
        }
        Err(e) => {
            warn!(path = %path.display(), error = %e, "ignoring invalid mm.toml reload");
        }
    }
}

fn is_fund_sender_allowed(
    sender: &str,
    operator_account: &str,
    allowlist: &BTreeSet<String>,
) -> bool {
    let normalized = sender.trim().trim_start_matches('@').to_ascii_lowercase();
    if normalized.is_empty() {
        return false;
    }
    allowlist.contains("*")
        || normalized.eq_ignore_ascii_case(operator_account)
        || allowlist.contains(&normalized)
}

fn parse_fund_memo(memo: &str) -> Option<String> {
    const PREFIX: &[u8] = b"mm:fund:";
    let trimmed = memo.trim();
    let head = trimmed.as_bytes().get(..PREFIX.len())?;
    if !head.eq_ignore_ascii_case(PREFIX) {
        return None;
    }
    // Safe: `head` matched 8 ASCII bytes, so byte offset 8 is guaranteed a UTF-8 char boundary.
    let sym = trimmed[PREFIX.len()..].trim().to_ascii_uppercase();
    if sym.is_empty() {
        return None;
    }
    Symbol::parse(&sym).ok()?;
    Some(sym)
}

/// Apply operator-authorized extra HIVE budget (`mm:fund:<SYMBOL>`) to `hive_budget_raw` ONLY.
/// Never scales risk caps (`circuit_breaker_15m_hive_raw`, `max_single_buy_hive_raw`,
/// `daily_buy_cap_hive_raw`) upward from deposits.
fn effective_market_config(
    cfg: &ResolvedMarketConfig,
    tok_st: &TokenMarketState,
) -> ResolvedMarketConfig {
    let mut out = cfg.clone();
    if tok_st.extra_hive_budget_raw == 0 {
        return out;
    }
    out.hive_budget_raw = cfg
        .hive_budget_raw
        .saturating_add(tok_st.extra_hive_budget_raw);
    out
}

/// `(max_single_buy, daily_buy_cap, circuit_breaker_15m)` in raw HIVE for an auto-created market.
/// A market with no seed (created by an `mm:fund:` deposit while auto-listing is off) keeps the
/// minimum caps: 0 would mean "no limit" downstream.
fn auto_market_risk_caps(seed_hive_raw: u128) -> (u128, u128, u128) {
    let cap = |scaled: u128, floor: u128| {
        if seed_hive_raw == 0 {
            floor
        } else {
            scaled.max(floor).min(seed_hive_raw)
        }
    };
    (
        cap(seed_hive_raw / 5, 5_000),
        cap(seed_hive_raw / 2, 10_000),
        cap((seed_hive_raw * 3) / 10, 5_000),
    )
}

fn build_auto_market_config(tok: &TokenRecord, seed_hive_raw: u128) -> ResolvedMarketConfig {
    let scale = 10f64.powi(tok.precision as i32);
    let max_whole = (tok.max_supply as f64) / scale;
    let seed_hive = (seed_hive_raw as f64) / 1_000.0;
    let init_price = if max_whole > 0.0 && max_whole.is_finite() {
        (seed_hive / max_whole).clamp(1e-12, 100.0)
    } else {
        0.001
    };
    let (max_single, daily_cap, breaker_15m) = auto_market_risk_caps(seed_hive_raw);
    ResolvedMarketConfig {
        symbol: tok.symbol.clone(),
        initial_price_hive: init_price,
        hive_budget_raw: seed_hive_raw,
        token_budget_str: "0".into(),
        ladder_levels: 10,
        min_spread_bps: 250,
        max_range_bps: 4_500,
        max_spread_bps: 2_000,
        size_curve_power: 1.8,
        inventory_skew_bps: 1_000,
        reprice_drift_bps: 150,
        velocity_window_secs: 900,
        circuit_breaker_15m_hive_raw: breaker_15m,
        circuit_cooldown_secs: 900,
        max_single_buy_hive_raw: max_single,
        daily_buy_cap_hive_raw: daily_cap,
        post_ask_ladder: true,
        post_bid_ladder: true,
        hp_adaptive_floor: tok.hp_launch.is_some(),
        hp_curation_apr_bps: 800,
        hp_floor_discount_ratio: 0.50,
        // Never clamp floor upward above implied `seed_hive / max_whole` so solvency_cap governs high-supply tokens.
        min_price_hive: 0.0,
        max_price_hive: 0.0,
    }
}

async fn sync_auto_listed_markets(st: &Arc<SharedState>, now: u64) {
    if !st.auto_list_new_tokens || !st.curve_enabled {
        return;
    }
    {
        let last = *st.last_token_sync_unix.read().await;
        if now < last.saturating_add(30) {
            return;
        }
    }
    *st.last_token_sync_unix.write().await = now;

    let tokens_resp: TokensListResp = match st
        .rpc_client
        .get(format!("{}/v1/tokens", st.hivedex_rpc_url))
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => match r.json().await {
            Ok(v) => v,
            Err(_) => return,
        },
        _ => return,
    };

    let mut added: Vec<String> = Vec::new();
    {
        let disabled = st.disabled_market_symbols.read().await;
        let mut mkts = st.markets.write().await;
        let mut allowed = st.allowed_tokens.write().await;
        for tok in &tokens_resp.tokens {
            if disabled.contains(&tok.symbol) {
                continue;
            }
            if !mkts.contains_key(&tok.symbol) {
                let cfg = build_auto_market_config(tok, st.auto_seed_hive_raw);
                info!(
                    token = %tok.symbol,
                    seed_hive = %format_hive_l1(cfg.hive_budget_raw),
                    init_price = cfg.initial_price_hive,
                    hp_adaptive = cfg.hp_adaptive_floor,
                    "auto-listed new HiveDEX token on market maker"
                );
                mkts.insert(tok.symbol.clone(), cfg);
                allowed.insert(tok.symbol.clone());
                added.push(tok.symbol.clone());
            }
        }
    }

    // If configured with MM_SOLVER_URL, keep on-chain solver.announce in sync with all active markets.
    if st.solver_url.is_empty() || st.dry_run {
        return;
    }
    let desired_tokens: Vec<String> = st.markets.read().await.keys().cloned().collect();
    if desired_tokens.is_empty() {
        return;
    }
    if added.is_empty() && *st.last_announce_tokens.read().await == desired_tokens {
        return;
    }
    let announced_tokens: Vec<String> = match st
        .rpc_client
        .get(format!("{}/v1/solvers", st.hivedex_rpc_url))
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r
            .json::<SolversListResp>()
            .await
            .ok()
            .and_then(|res| {
                res.solvers
                    .into_iter()
                    .find(|s| s.account == st.account)
                    .map(|s| {
                        let mut t = s.tokens;
                        t.sort();
                        t
                    })
            })
            .unwrap_or_default(),
        _ => return,
    };
    if announced_tokens == desired_tokens {
        *st.last_announce_tokens.write().await = desired_tokens;
        return;
    }
    // Respect HiveDEX's 20-block (~60s) DIR_UPDATE_COOLDOWN_BLOCKS between solver.announce updates,
    // and only cache `last_announce_tokens` once `/v1/solvers` actually confirms the new list.
    {
        let last_attempt = *st.last_announce_attempt_unix.read().await;
        if now < last_attempt.saturating_add(75) {
            return;
        }
    }
    let Some(key) = st.active_key.as_ref() else {
        return;
    };
    let payload = json!({
        "op": "solver.announce",
        "url": st.solver_url,
        "tokens": desired_tokens,
        "label": "HiveSwap Official MM & Solver",
        "spread_bps": 250,
    });
    let op = HiveOperation::CustomJson {
        required_auths: vec![st.account.clone()],
        required_posting_auths: vec![],
        id: PROTOCOL_ID.to_string(),
        json: payload.to_string(),
    };
    *st.last_announce_attempt_unix.write().await = now;
    match st.hive.broadcast_ops(&[op], key).await {
        Ok(tx_id) => {
            info!(tokens = ?desired_tokens, tx_id = %tx_id, "broadcast updated solver.announce (awaiting on-chain confirmation)");
        }
        Err(e) => warn!(error = %e, "failed to broadcast updated solver.announce"),
    }
}

async fn sync_market_funding_and_fills(st: &Arc<SharedState>, now: u64) {
    if !st.curve_enabled {
        return;
    }
    {
        let last = *st.last_fund_scan_unix.read().await;
        if now < last.saturating_add(15) {
            return;
        }
    }
    *st.last_fund_scan_unix.write().await = now;

    // 1. Watch incoming `mm:fund:<SYMBOL>` HIVE transfers to this MM account.
    // Use a deeper 500-transfer backfill on the first successful scan after startup so deposits
    // made while offline or before an allowlist update are recovered cleanly (redb deduplicates).
    let backfill_done = st.fund_backfill_done.load(Ordering::Relaxed);
    let transfer_limit = if backfill_done { 100 } else { 500 };
    if let Ok(transfers) = st
        .hive
        .list_recent_incoming_hive_transfers(&st.account, transfer_limit)
        .await
    {
        if !backfill_done {
            st.fund_backfill_done.store(true, Ordering::Relaxed);
        }
        for tr in transfers {
            if tr.amount_hive_raw < MIN_INTENT_HIVE_RAW {
                continue;
            }
            let Some(sym) = parse_fund_memo(&tr.memo) else {
                continue;
            };
            if !is_fund_sender_allowed(&tr.from, &st.account, &st.fund_allowlist) {
                warn!(
                    token = %sym,
                    from = %tr.from,
                    amount = %format_hive_l1(tr.amount_hive_raw),
                    "ignoring unauthorized mm:fund deposit (sender not in operator/MM_FUND_ALLOWLIST)"
                );
                continue;
            }
            if st.disabled_market_symbols.read().await.contains(&sym) {
                warn!(
                    token = %sym,
                    from = %tr.from,
                    "ignoring mm:fund deposit for market disabled in mm.toml"
                );
                continue;
            }
            let dedupe_key = if !tr.tx_id.is_empty() {
                format!("{}:{}", tr.tx_id, tr.op_in_trx)
            } else {
                format!("seq:{}", tr.seq)
            };
            let mut mcfg_opt = st.markets.read().await.get(&sym).cloned();
            if mcfg_opt.is_none() {
                if let Ok(tok) = fetch_token_record(st, &sym).await {
                    let seed = if st.auto_list_new_tokens {
                        st.auto_seed_hive_raw
                    } else {
                        0
                    };
                    let cfg = build_auto_market_config(&tok, seed);
                    st.markets.write().await.insert(sym.clone(), cfg.clone());
                    st.allowed_tokens.write().await.insert(sym.clone());
                    mcfg_opt = Some(cfg);
                }
            }
            let Some(mcfg) = mcfg_opt else {
                continue;
            };
            match st.ledger.credit_market_funding(
                &dedupe_key,
                &sym,
                tr.amount_hive_raw,
                mcfg.initial_price_hive,
            ) {
                Ok(Some(new_extra)) => {
                    info!(
                        token = %sym,
                        from = %tr.from,
                        amount = %format_hive_l1(tr.amount_hive_raw),
                        total_budget = %format_hive_l1(mcfg.hive_budget_raw.saturating_add(new_extra)),
                        "credited mm:fund HIVE deposit to market budget"
                    );
                }
                Ok(None) => {}
                Err(e) => warn!(token = %sym, error = %e, "failed to credit mm:fund deposit"),
            }
        }
    }

    // 2. Replenish per-market budget when buyers fill our on-chain ask ladder (`order.filled`).
    if let Ok(resp) = st
        .rpc_client
        .get(format!("{}/v1/events?kind=order.filled&limit=50", st.hivedex_rpc_url))
        .send()
        .await
    {
        if resp.status().is_success() {
            if let Ok(ev_list) = resp.json::<EventsListResp>().await {
                for ev in ev_list.events {
                    if ev.details.get("seller").and_then(|v| v.as_str()) != Some(st.account.as_str()) {
                        continue;
                    }
                    let Some(sym) = ev.details.get("token").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    let Some(hive_raw) = ev
                        .details
                        .get("hive_amount")
                        .and_then(|v| v.as_str())
                        .and_then(|s| s.parse::<u128>().ok())
                    else {
                        continue;
                    };
                    let init_price = st
                        .markets
                        .read()
                        .await
                        .get(sym)
                        .map(|c| c.initial_price_hive)
                        .unwrap_or(0.001);
                    if ev.tx_id.is_empty() {
                        continue;
                    }
                    let tx_key = format!("{}:{}", ev.tx_id, ev.op_index);
                    if let Ok(true) = st.ledger.credit_ask_fill_proceeds(
                        &tx_key,
                        ev.event_id,
                        sym,
                        hive_raw,
                        init_price,
                    ) {
                        info!(
                            token = %sym,
                            event_id = ev.event_id,
                            hive_replenished = %format_hive_l1(hive_raw),
                            "replenished market HIVE budget from ask-ladder fill"
                        );
                    }
                }
            }
        }
    }
}

/// Dust floor (`0.010 HIVE`) and single-tx safety cap (`500.000 HIVE`) for automatic unmatched-fill refunds.
const MIN_AUTO_REFUND_HIVE_RAW: u128 = 10;
const MAX_AUTO_REFUND_HIVE_RAW: u128 = 500_000;
const AUTO_REFUND_MAX_AGE_BLOCKS: u64 = 28_800;

#[derive(Debug, Clone, PartialEq, Eq)]
struct RefundCandidate {
    event_id: u64,
    /// The unmatched L1 transfer (`"{tx_id}:{op_index}"`): identical on every node, unlike `event_id`.
    tx_key: String,
    claim_id: u64,
    buyer: String,
    amount_raw: u128,
}

fn parse_refundable_unmatched_fill(
    ev: &EventApiItem,
    our_account: &str,
    synced_block: u64,
) -> Option<RefundCandidate> {
    if ev.block_num == 0 || synced_block.saturating_sub(ev.block_num) > AUTO_REFUND_MAX_AGE_BLOCKS {
        return None;
    }
    if ev.tx_id.is_empty() {
        return None;
    }
    if ev.details.get("asset").and_then(|v| v.as_str()) != Some("HIVE") {
        return None;
    }
    if ev.details.get("to").and_then(|v| v.as_str()) != Some(our_account) {
        return None;
    }
    let claim_id = ev.details.get("claim_id").and_then(|v| v.as_u64())?;
    let buyer = ev
        .details
        .get("from")
        .and_then(|v| v.as_str())?
        .trim()
        .to_ascii_lowercase();
    if buyer.is_empty() || buyer == our_account || AccountName::parse(&buyer).is_err() {
        return None;
    }
    let amount_raw = ev
        .details
        .get("amount")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<u128>().ok())?;
    if !(MIN_AUTO_REFUND_HIVE_RAW..=MAX_AUTO_REFUND_HIVE_RAW).contains(&amount_raw) {
        return None;
    }
    Some(RefundCandidate {
        event_id: ev.event_id,
        tx_key: format!("{}:{}", ev.tx_id, ev.op_index),
        claim_id,
        buyer,
        amount_raw,
    })
}

/// Automatically refund buyers whose irreversible `hivedex:fill:<claim_id>` HIVE transfer to this
/// MM account was rejected by consensus (e.g. expired or already-filled claim). Uses two-layer
/// idempotency, both keyed by the unmatched L1 transfer: write-ahead `redb` ledger + Hive L1
/// `get_account_history` memo check. A refund left `pending:*` is checked against L1 again once
/// its transaction has expired, then finalized or re-sent.
async fn refund_unmatched_fills(st: &Arc<SharedState>, status: &StatusResp, now: u64) {
    if !st.auto_refund_failed_fills || !st.curve_enabled {
        return;
    }
    {
        let last = *st.last_refund_scan_unix.read().await;
        if now < last.saturating_add(30) {
            return;
        }
    }
    *st.last_refund_scan_unix.write().await = now;

    // Paginate recipient-filtered `fill.unmatched` events backward so cheap spam (to other accounts
    // or tiny sub-minimum transfers) cannot eclipse older refundable fills within the window.
    let mut candidates: Vec<RefundCandidate> = Vec::new();
    let mut before_event_id: Option<u64> = None;
    let min_block = status
        .synced_block
        .saturating_sub(AUTO_REFUND_MAX_AGE_BLOCKS);
    for _page in 0..5 {
        let mut url = format!(
            "{}/v1/events?kind=fill.unmatched&to={}&limit=100",
            st.hivedex_rpc_url, st.account
        );
        if let Some(cursor) = before_event_id {
            url.push_str(&format!("&before_event_id={cursor}"));
        }
        let Ok(resp) = st.rpc_client.get(&url).send().await else {
            break;
        };
        if !resp.status().is_success() {
            break;
        }
        let Ok(ev_list) = resp.json::<EventsListResp>().await else {
            break;
        };
        if ev_list.events.is_empty() {
            break;
        }
        let mut oldest_id: Option<u64> = None;
        let mut reached_age_limit = false;
        for ev in &ev_list.events {
            oldest_id = Some(oldest_id.map_or(ev.event_id, |prev| prev.min(ev.event_id)));
            if ev.block_num > 0 && ev.block_num < min_block {
                reached_age_limit = true;
            }
            if let Some(cand) =
                parse_refundable_unmatched_fill(ev, &st.account, status.synced_block)
            {
                candidates.push(cand);
            }
        }
        if reached_age_limit || ev_list.events.len() < 100 || oldest_id.unwrap_or(0) == 0 {
            break;
        }
        before_event_id = oldest_id;
    }
    if candidates.is_empty() {
        return;
    }

    let mut liquid_hive_raw = match st.hive.get_account_l1_balances(&st.account).await {
        Ok((h, _)) => h,
        Err(e) => {
            warn!(error = %e, "skipping unmatched-fill refund scan: failed to read liquid HIVE balance");
            return;
        }
    };

    let mut sent_this_tick = 0usize;
    for cand in candidates {
        if sent_this_tick >= 5 {
            break;
        }
        let memo = format!("hivedex:refund:fill:{}:tx:{}", cand.claim_id, cand.tx_key);
        // Memo format of earlier releases, so a refund they sent is still recognized.
        let legacy_memo = format!("hivedex:refund:fill:{}:ev:{}", cand.claim_id, cand.event_id);
        let memos = [memo.as_str(), legacy_memo.as_str()];
        let on_chain = match st.ledger.fill_refund_marker(&cand.tx_key, cand.event_id) {
            Ok(None) => st
                .hive
                .find_sent_transfer_by_memo(&st.account, &cand.buyer, &memos, 100)
                .await,
            // A refund left pending is sent again only once L1 shows it never landed.
            Ok(Some(marker)) if pending_ready(&marker, now_unix_secs()) => {
                let since = pending_since(&marker).unwrap_or(u64::MAX);
                match st
                    .hive
                    .sent_transfer_since(&st.account, &cand.buyer, &memos, since)
                    .await
                {
                    SentTransfer::Found(tx_id) => Ok(Some(tx_id)),
                    SentTransfer::Absent => Ok(None),
                    SentTransfer::Unknown => continue,
                }
            }
            Ok(Some(_)) => continue,
            Err(e) => {
                warn!(event_id = cand.event_id, error = %e, "failed to read refund ledger");
                continue;
            }
        };
        match on_chain {
            Ok(Some(existing_tx)) => {
                let _ = st.ledger.mark_fill_refund_sent(&cand.tx_key, &existing_tx);
                continue;
            }
            Ok(None) => {}
            Err(e) => {
                warn!(event_id = cand.event_id, error = %e, "skipping refund: failed on-chain duplicate check");
                continue;
            }
        }
        if cand.amount_raw > liquid_hive_raw {
            warn!(
                event_id = cand.event_id,
                claim_id = cand.claim_id,
                buyer = %cand.buyer,
                amount = %format_hive_l1(cand.amount_raw),
                "insufficient liquid HIVE for automatic unmatched-fill refund"
            );
            continue;
        }
        if st.dry_run {
            info!(
                event_id = cand.event_id,
                claim_id = cand.claim_id,
                buyer = %cand.buyer,
                amount = %format_hive_l1(cand.amount_raw),
                "DRY_RUN: would refund unmatched hivedex:fill transfer"
            );
            sent_this_tick += 1;
            continue;
        }
        let Some(key) = st.active_key.as_ref() else {
            return;
        };
        if let Err(e) = st.ledger.mark_fill_refund_pending(&cand.tx_key, now_unix_secs()) {
            warn!(event_id = cand.event_id, error = %e, "failed to pre-commit refund pending state");
            continue;
        }
        let op = HiveOperation::Transfer {
            from: st.account.clone(),
            to: cand.buyer.clone(),
            amount_hive_raw: cand.amount_raw,
            memo,
        };
        match st.hive.broadcast_ops(&[op], key).await {
            Ok(tx_id) => {
                let _ = st.ledger.mark_fill_refund_sent(&cand.tx_key, &tx_id);
                liquid_hive_raw = liquid_hive_raw.saturating_sub(cand.amount_raw);
                sent_this_tick += 1;
                info!(
                    event_id = cand.event_id,
                    claim_id = cand.claim_id,
                    buyer = %cand.buyer,
                    amount = %format_hive_l1(cand.amount_raw),
                    tx_id = %tx_id,
                    "auto-refunded unmatched hivedex:fill transfer"
                );
            }
            Err(e) if e.is::<BroadcastOutcomeUnknown>() => {
                warn!(
                    event_id = cand.event_id,
                    claim_id = cand.claim_id,
                    buyer = %cand.buyer,
                    error = %e,
                    "unmatched-fill refund broadcast outcome unknown (left pending in ledger; re-checked against L1 once the transaction has expired)"
                );
            }
            Err(e) => {
                let _ = st.ledger.clear_fill_refund_pending(&cand.tx_key);
                warn!(
                    event_id = cand.event_id,
                    claim_id = cand.claim_id,
                    buyer = %cand.buyer,
                    error = %e,
                    "unmatched-fill refund not signed; cleared pending marker for retry"
                );
            }
        }
    }
}

fn is_public_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, _, _] = v4.octets();
    !v4.is_private()
        && !v4.is_loopback()
        && !v4.is_link_local()
        && !v4.is_broadcast()
        && !v4.is_documentation()
        && !v4.is_unspecified()
        && !v4.is_multicast()
        && !(a == 100 && (64..=127).contains(&b)) // RFC 6598 CGNAT
        && !(a == 0) // 0.0.0.0/8 "this network"
        && !(a >= 240) // 240.0.0.0/4 reserved
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => {
            // Canonicalize IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1) so they cannot bypass IPv4 checks.
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ipv4(v4);
            }
            let segs = v6.segments();
            let seg0 = segs[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00; // fc00::/7
            let is_link_local = (seg0 & 0xffc0) == 0xfe80; // fe80::/10
            let is_doc = seg0 == 0x2001 && segs[1] == 0x0db8; // 2001:db8::/32
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && !is_ula
                && !is_link_local
                && !is_doc
        }
    }
}

/// Extract normalized `(host, port, vetted_ip)` from an `https://` URL and verify all resolved
/// DNS A/AAAA records are public IPs. Callers should pass `(host, port, ip)` to
/// `build_pinned_probe_client` so `reqwest` connects only to the vetted IP (no DNS rebinding TOCTOU).
async fn resolve_safe_https_host(url_str: &str) -> Option<(String, u16, IpAddr)> {
    let trimmed = url_str.trim().trim_end_matches('/');
    let rest = trimmed.strip_prefix("https://")?;
    let authority = rest.split('/').next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>().ok()?;
        if port == 0 {
            return None;
        }
        (h.to_ascii_lowercase(), port)
    } else {
        (authority.to_ascii_lowercase(), 443u16)
    };
    if host.is_empty() || host.contains('[') || host.contains(']') {
        return None;
    }
    let addrs = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await
    .ok()?
    .ok()?;
    let mut first_ip: Option<IpAddr> = None;
    for sa in addrs {
        if !is_public_ip(sa.ip()) {
            return None;
        }
        if first_ip.is_none() {
            first_ip = Some(sa.ip());
        }
    }
    first_ip.map(|ip| (host, port, ip))
}

/// Build a hardened no-redirect HTTPS client pinned to a single already-vetted `(host -> ip:port)`
/// mapping, preserving TLS SNI and Host header while eliminating DNS-rebinding TOCTOU.
fn build_pinned_probe_client(host: &str, port: u16, ip: IpAddr) -> Option<Client> {
    Client::builder()
        .timeout(Duration::from_secs(4))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("hivedex-mm-probe/0.2")
        .resolve(host, SocketAddr::new(ip, port))
        .build()
        .ok()
}

/// Compute a manipulation-resistant reference price from recent 1h candles matching `mm.toml.example`:
/// - Requires `>= 4` valid distinct-hour candles within the last 24h (`28,800` blocks),
/// - Requires the newest candle to be `< ~3h` old (`<= 3,600` blocks behind `synced_block`),
/// - Requires `>= 1.000 HIVE` cumulative volume across those valid candles,
/// - Returns `min(median_close, vwap)` so neither single-candle wash volume nor end-of-hour close
///   painting can lift the buyback anti-spike ceiling.
fn compute_buyback_candle_reference(
    candles: &[CandleRecord],
    synced_block: u64,
    token_precision: u8,
) -> Option<f64> {
    candle_median_close_and_vwap(candles, synced_block, token_precision).map(|(m, v)| m.min(v))
}

/// Reference price for SELLING a token: the higher of the 24h median close and VWAP, so neither
/// thin low closes nor cheap low-priced volume alone can lower it.
fn compute_sweep_candle_reference(
    candles: &[CandleRecord],
    synced_block: u64,
    token_precision: u8,
) -> Option<f64> {
    candle_median_close_and_vwap(candles, synced_block, token_precision).map(|(m, v)| m.max(v))
}

/// `(median close, VWAP)` of the valid 1h candles in the 24h window; `None` (fail closed) without
/// enough recent candles or volume.
fn candle_median_close_and_vwap(
    candles: &[CandleRecord],
    synced_block: u64,
    token_precision: u8,
) -> Option<(f64, f64)> {
    if synced_block == 0 {
        return None;
    }
    // Deduplicate by bucket_block so duplicate buckets cannot inflate the valid candle count.
    let mut by_bucket: BTreeMap<u64, &CandleRecord> = BTreeMap::new();
    for c in candles {
        if !c.close.is_finite()
            || c.close <= 0.0
            || c.volume_hive == 0
            || c.volume_token == 0
            || c.trades == 0
            || c.bucket_block == 0
        {
            continue;
        }
        if c.bucket_block > synced_block.saturating_add(1_200) {
            continue;
        }
        if synced_block.saturating_sub(c.bucket_block) > BUYBACK_MAX_CANDLE_WINDOW_BLOCKS {
            continue;
        }
        by_bucket.insert(c.bucket_block, c);
    }

    if by_bucket.len() < BUYBACK_MIN_VALID_CANDLES {
        return None;
    }
    let newest_bucket = *by_bucket.keys().next_back()?;
    if synced_block.saturating_sub(newest_bucket) > BUYBACK_MAX_NEWEST_CANDLE_AGE_BLOCKS {
        return None;
    }

    let mut closes: Vec<f64> = Vec::with_capacity(by_bucket.len());
    let mut total_hive_raw: u128 = 0;
    let mut total_tok_raw: u128 = 0;
    for c in by_bucket.values() {
        closes.push(c.close);
        total_hive_raw = total_hive_raw.saturating_add(c.volume_hive);
        total_tok_raw = total_tok_raw.saturating_add(c.volume_token);
    }
    if total_hive_raw < BUYBACK_MIN_CUMULATIVE_VOLUME_HIVE_RAW || total_tok_raw == 0 {
        return None;
    }

    closes.sort_by(|a, b| a.total_cmp(b));
    // Lower median on even counts prevents 50% wash-spike candles from lifting the reference.
    let median_close = closes[(closes.len() - 1) / 2];

    let tok_scale = 10f64.powi(token_precision as i32);
    let total_hive = (total_hive_raw as f64) / 1_000.0;
    let total_tok = (total_tok_raw as f64) / tok_scale;
    if !total_tok.is_finite() || total_tok <= 0.0 {
        return None;
    }
    let vwap = total_hive / total_tok;
    if !vwap.is_finite() || vwap <= 0.0 {
        return None;
    }
    Some((median_close, vwap))
}

/// Cap an L2 fee token sell amount so a single sweep tick never exceeds `max_hive_raw` at `ref_price`.
fn cap_l2_fee_sell_slice_raw(
    gross_raw: u128,
    precision: u8,
    candle_ref_hive: Option<f64>,
    max_hive_raw: u128,
) -> u128 {
    if gross_raw == 0 {
        return 0;
    }
    let Some(ref_price) = candle_ref_hive.filter(|p| p.is_finite() && *p > 0.0) else {
        return gross_raw;
    };
    let tok_scale = 10f64.powi(precision as i32);
    let max_hive = (max_hive_raw as f64) / 1_000.0;
    let max_tokens_raw_f = (max_hive / ref_price) * tok_scale;
    if !max_tokens_raw_f.is_finite() || max_tokens_raw_f <= 0.0 || max_tokens_raw_f >= gross_raw as f64 {
        return gross_raw;
    }
    (max_tokens_raw_f.floor() as u128).max(1)
}

/// Maximum multiple of the official solver quote (or candle ref) accepted from a third-party solver
/// during L2 fee sweeping; rejects fake highball quotes intended to grief-lock fee tokens.
const L2_FEE_SWEEP_MAX_THIRD_PARTY_PREMIUM: f64 = 1.5;
const L2_FEE_SWEEP_SOLVER_COOLDOWN_SECS: u64 = 1_800;

/// Returns `Some(rem_hive_raw)` when `ord` is strictly claimable within `max_hive_raw`
/// (enough blocks before expiry, remaining depth >= effective min_fill, and min_fill affordable).
fn claimable_ask_rem_hive(
    ord: &OrderRecord,
    head_block: u64,
    active_min_order_hive: u128,
    max_hive_raw: u128,
) -> Option<u128> {
    if ord.sell_available == 0 || ord.sell_total == 0 || ord.want_hive == 0 {
        return None;
    }
    // Require MIN_CLAIM_REMAINING_ORDER_BLOCKS (30) + 20 blocks headroom past live Hive head.
    if ord.expiry_block < head_block.saturating_add(MIN_CLAIM_REMAINING_ORDER_BLOCKS + 20) {
        return None;
    }
    let rem_hive_u256 =
        (U256::from(ord.sell_available) * U256::from(ord.want_hive)) / U256::from(ord.sell_total);
    let rem_hive = u128::try_from(rem_hive_u256).ok()?;
    let min_req = ord.min_fill_hive.max(active_min_order_hive);
    if rem_hive < min_req {
        return None;
    }
    if max_hive_raw > 0 && min_req > max_hive_raw {
        return None;
    }
    Some(rem_hive)
}

/// Choose the highest valid solver quote for sweeping an L2 fee token to HIVE.
/// - Rejects dust quotes below `MIN_INTENT_HIVE_RAW` (0.100 HIVE).
/// - When a 1h candle reference exists, rejects rogue/lowball quotes below `L2_FEE_SWEEP_MIN_CANDLE_RATIO` (60%).
/// - When no candle history exists yet, only trusts quotes from `OFFICIAL_RPC_ACCOUNT` (`hive-swap.com`).
/// - A third-party quote is accepted only when `OFFICIAL_RPC_ACCOUNT` also returned a valid quote
///   for the same slice, AND the third-party quote does not exceed `1.5x` the official quote (or
///   `1.5x` the candle reference), blocking fake highball griefing.
fn select_best_l2_fee_sweep_quote(
    quotes: &[(String, u128, u64)],
    net_sell_raw: u128,
    precision: u8,
    candle_ref_hive: Option<f64>,
) -> Option<(String, u128, u64)> {
    if net_sell_raw == 0 {
        return None;
    }
    let net_tokens = (net_sell_raw as f64) / 10f64.powi(precision as i32);
    if !net_tokens.is_finite() || net_tokens <= 0.0 {
        return None;
    }
    let valid_ref = candle_ref_hive.filter(|p| p.is_finite() && *p > 0.0);

    let mut official_best: Option<(u128, u64)> = None;
    for (solver, hive_out_raw, ttl_blocks) in quotes {
        if solver != OFFICIAL_RPC_ACCOUNT || *hive_out_raw < MIN_INTENT_HIVE_RAW {
            continue;
        }
        let eff_price = ((*hive_out_raw as f64) / 1_000.0) / net_tokens;
        if !eff_price.is_finite() || eff_price <= 0.0 {
            continue;
        }
        if let Some(ref_p) = valid_ref {
            if eff_price < ref_p * L2_FEE_SWEEP_MIN_CANDLE_RATIO {
                continue;
            }
        }
        if official_best.map_or(true, |(bh, _)| *hive_out_raw > bh) {
            official_best = Some((*hive_out_raw, *ttl_blocks));
        }
    }
    let (official_hive_raw, official_ttl) = official_best?;
    let mut best = (OFFICIAL_RPC_ACCOUNT.to_string(), official_hive_raw, official_ttl);
    let Some(ref_p) = valid_ref else {
        return Some(best);
    };

    let max_third_party_hive = ((official_hive_raw as f64) * L2_FEE_SWEEP_MAX_THIRD_PARTY_PREMIUM)
        .floor() as u128;
    for (solver, hive_out_raw, ttl_blocks) in quotes {
        if solver == OFFICIAL_RPC_ACCOUNT || *hive_out_raw < MIN_INTENT_HIVE_RAW {
            continue;
        }
        if *hive_out_raw > max_third_party_hive {
            continue;
        }
        let eff_price = ((*hive_out_raw as f64) / 1_000.0) / net_tokens;
        if !eff_price.is_finite()
            || eff_price < ref_p * L2_FEE_SWEEP_MIN_CANDLE_RATIO
            || eff_price > ref_p * L2_FEE_SWEEP_MAX_THIRD_PARTY_PREMIUM
        {
            continue;
        }
        if *hive_out_raw > best.1 {
            best = (solver.clone(), *hive_out_raw, *ttl_blocks);
        }
    }
    Some(best)
}

/// Returns `Some((root, count))` if at least 2 distinct staked peers at our exact `synced_block`
/// agree on a different `state_root` AND their combined staked SWAP weight exceeds the combined
/// staked weight of peers matching our own node's `state_root`.
fn has_peer_consensus_divergence(
    matching_weight: u128,
    divergent_roots: &BTreeMap<String, (usize, u128)>,
) -> Option<(String, usize)> {
    divergent_roots
        .iter()
        .filter(|(_, &(cnt, weight))| cnt >= 2 && weight > matching_weight)
        .max_by_key(|(_, &(cnt, weight))| (weight, cnt))
        .map(|(root, &(cnt, _))| (root.clone(), cnt))
}

/// Accept a candidate's `/v1/challenge` answer only if it is for the on-chain announcer `operator`,
/// the challenged checkpoint `block`, and equals `expected` (computed by our own node for the same
/// fresh nonce). A response relayed from another operator's node or for another nonce differs.
fn check_challenge_response(
    got: &ChallengeResp,
    operator: &str,
    block: u64,
    expected: &str,
) -> Result<(), String> {
    if !got.ok || got.operator != operator || got.block != block {
        return Err(format!(
            "response is for operator {:?} block {} (want {operator:?} block {block})",
            got.operator, got.block
        ));
    }
    if expected.len() != 64 || got.response != expected {
        return Err("challenge response does not match".into());
    }
    Ok(())
}

async fn fetch_challenge(
    client: &Client,
    base_url: &str,
    operator: &str,
    nonce: &str,
    block: u64,
) -> Result<ChallengeResp, String> {
    let url = format!("{base_url}/v1/challenge?operator={operator}&nonce={nonce}&block={block}");
    match client
        .get(&url)
        .timeout(Duration::from_secs(3))
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            read_bounded_json::<ChallengeResp>(resp, MAX_HEALTH_PROBE_BYTES)
                .await
                .ok_or_else(|| "unreadable challenge response".to_string())
        }
        Ok(resp) => Err(format!(
            "challenge returned HTTP {}",
            resp.status().as_u16()
        )),
        Err(e) => Err(format!("challenge request failed: {e}")),
    }
}

/// Proof-of-indexing: challenge the candidate node at `base_url` for `operator` (the on-chain
/// announcer) at the newest checkpoint both nodes hold, with a fresh random nonce, and compare
/// against our own node (`hivedex_rpc_url`, which must be the internal listener).
async fn verify_node_challenge(
    st: &SharedState,
    peer_client: &Client,
    base_url: &str,
    operator: &str,
    own_checkpoints: &[u64],
) -> Result<u64, String> {
    let theirs: Vec<u64> = match peer_client
        .get(format!("{base_url}/v1/challenge/checkpoints"))
        .timeout(Duration::from_secs(3))
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            read_bounded_json::<ChallengeCheckpointsResp>(resp, MAX_HEALTH_PROBE_BYTES)
                .await
                .map(|r| r.checkpoints)
                .ok_or_else(|| "unreadable challenge checkpoints".to_string())?
        }
        Ok(resp) => {
            return Err(format!(
                "challenge checkpoints returned HTTP {}",
                resp.status().as_u16()
            ))
        }
        Err(e) => return Err(format!("challenge checkpoints request failed: {e}")),
    };
    let block = own_checkpoints
        .iter()
        .copied()
        .filter(|b| theirs.contains(b))
        .max()
        .ok_or_else(|| "no checkpoint in common with our node".to_string())?;
    let mut nonce = [0u8; 32];
    getrandom::getrandom(&mut nonce).map_err(|e| format!("rng failed: {e}"))?;
    let nonce = hex::encode(nonce);
    let got = fetch_challenge(peer_client, base_url, operator, &nonce, block).await?;
    let expected = fetch_challenge(&st.rpc_client, &st.hivedex_rpc_url, operator, &nonce, block)
        .await
        .map_err(|e| format!("own node could not compute the expected value ({e}); HIVEDEX_RPC_URL must be the internal listener"))?;
    check_challenge_response(&got, operator, block, &expected.response)?;
    Ok(block)
}

/// Stream an HTTP response up to `max_bytes` before deserializing JSON (prevents 64 MB container OOM).
async fn read_bounded_json<T: DeserializeOwned>(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Option<T> {
    if let Some(len) = resp.content_length() {
        if (len as usize) > max_bytes {
            return None;
        }
    }
    let mut buf = Vec::with_capacity(max_bytes.min(4096));
    while let Ok(Some(chunk)) = resp.chunk().await {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return None;
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&buf).ok()
}

/// Select missing ask rungs that fit within the operator's current liquid token balance so
/// `reconcile_ask_ladder` never broadcasts guaranteed-to-fail `order.create` ops every 20 blocks.
fn select_affordable_missing_rungs<'a>(
    missing_rungs: &[&'a TargetAskRung],
    liquid_tokens_raw: u128,
    max_ops: usize,
) -> Vec<&'a TargetAskRung> {
    let mut remaining = liquid_tokens_raw;
    let mut selected = Vec::new();
    for &rung in missing_rungs {
        if selected.len() >= max_ops {
            break;
        }
        if rung.sell_tokens_raw == 0 || rung.sell_tokens_raw > remaining {
            continue;
        }
        remaining = remaining.saturating_sub(rung.sell_tokens_raw);
        selected.push(rung);
    }
    selected
}

/// Reconcile live on-chain sell orders against target 10-level Ask Ladder using smart drift-threshold repricing.
#[allow(clippy::too_many_arguments)]
async fn reconcile_ask_ladder(
    st: &Arc<SharedState>,
    cfg: &ResolvedMarketConfig,
    plan: &LadderPlan,
    token_precision: u8,
    liquid_tokens_raw: u128,
    synced_block: u64,
    head_block: u64,
    my_open_orders: &[OrderRecord],
) -> Result<()> {
    if !cfg.post_ask_ladder || st.dry_run || (plan.ask_rungs.is_empty() && my_open_orders.is_empty()) {
        return Ok(());
    }
    let Some(key) = st.active_key.as_ref() else {
        return Ok(());
    };
    // Wait for prior ask reconciliation tx to reach LIB before re-evaluating (prevents 15-20x duplicate order spam).
    let last_rec_blk = st.ledger.last_ask_reconcile_block(&cfg.symbol)?;
    if synced_block < last_rec_blk.saturating_add(20) {
        return Ok(());
    }

    let tok_scale = 10f64.powi(token_precision as i32);
    let drift_frac = (cfg.reprice_drift_bps as f64) / 10_000.0;

    // Match each existing open sell order to the closest unclaimed target rung within `reprice_drift_bps`
    let mut matched_target = vec![false; plan.ask_rungs.len()];
    let mut stale_order_ids = Vec::new();

    for order in my_open_orders {
        if order.sell_claimed > 0 {
            continue; // never touch an order currently locked by an active buyer claim
        }
        let ord_tok = (order.sell_total as f64) / tok_scale;
        let ord_hive = (order.want_hive as f64) / 1_000.0;
        let ord_price = if ord_tok > 0.0 { ord_hive / ord_tok } else { 0.0 };

        let mut found_match = false;
        for (idx, rung) in plan.ask_rungs.iter().enumerate() {
            if matched_target[idx] {
                continue;
            }
            let price_diff = ((ord_price - rung.price_hive).abs()) / rung.price_hive.max(1e-9);
            let avail_ratio = if rung.sell_tokens_raw > 0 {
                (order.sell_available as f64) / (rung.sell_tokens_raw as f64)
            } else {
                0.0
            };
            // Keep existing order if price within drift tolerance AND > 50% of target rung size remains
            if price_diff <= drift_frac && avail_ratio >= 0.50 {
                matched_target[idx] = true;
                found_match = true;
                break;
            }
        }
        if !found_match {
            stale_order_ids.push(order.order_id);
        }
    }

    let missing_rungs: Vec<_> = plan
        .ask_rungs
        .iter()
        .enumerate()
        .filter(|(idx, _)| !matched_target[*idx])
        .map(|(_, r)| r)
        .collect();

    if stale_order_ids.is_empty() && missing_rungs.is_empty() {
        return Ok(());
    }

    // Batch cancels first (frees locked token balance), then post missing rungs (max 5 custom_json ops/block on Hive L1)
    let mut ops: Vec<HiveOperation> = Vec::new();
    for oid in stale_order_ids.iter().take(MAX_OPS_PER_DIST_TX) {
        let payload = json!({ "op": "order.cancel", "order_id": oid });
        ops.push(HiveOperation::CustomJson {
            required_auths: vec![st.account.clone()],
            required_posting_auths: vec![],
            id: hivedex_protocol::constants::PROTOCOL_ID.to_string(),
            json: payload.to_string(),
        });
    }
    if !ops.is_empty() {
        let tx_id = st.hive.broadcast_ops(&ops, key).await?;
        let _ = st.ledger.set_last_ask_reconcile_block(&cfg.symbol, head_block);
        info!(
            token = %cfg.symbol,
            cancelled = ops.len(),
            tx_id = %tx_id,
            "cancelled drifted/depleted ask ladder rungs"
        );
        // Wait for next block tick so freed tokens appear in liquid balance before reposting
        return Ok(());
    }

    // Post missing ask rungs that fit within liquid balance (up to 5 per tx for Hive L1's block limit)
    let affordable_rungs =
        select_affordable_missing_rungs(&missing_rungs, liquid_tokens_raw, MAX_OPS_PER_DIST_TX);
    let mut create_ops: Vec<HiveOperation> = Vec::new();
    for rung in affordable_rungs {
        let payload = json!({
            "op": "order.create",
            "token": cfg.symbol,
            "sell_amount": rung.sell_tokens_raw.to_string(),
            "want_hive": rung.want_hive_raw.to_string(),
            "expiry_block": head_block + 28_800,
        });
        create_ops.push(HiveOperation::CustomJson {
            required_auths: vec![st.account.clone()],
            required_posting_auths: vec![],
            id: hivedex_protocol::constants::PROTOCOL_ID.to_string(),
            json: payload.to_string(),
        });
    }
    if !create_ops.is_empty() {
        let tx_id = st.hive.broadcast_ops(&create_ops, key).await?;
        let _ = st.ledger.set_last_ask_reconcile_block(&cfg.symbol, head_block);
        info!(
            token = %cfg.symbol,
            posted_rungs = create_ops.len(),
            spread_bps = plan.effective_min_spread_bps,
            reservation_price = plan.reservation_price_hive,
            tx_id = %tx_id,
            "posted ask ladder rungs on HiveDEX Order Book"
        );
    }

    Ok(())
}

/// Auto-convert accumulated L1 HBD fees (`>= 1.000 HBD`) to native HIVE on the Hive Internal
/// Market using a bounded fill-or-kill order guarded by an 8% witness-median deviation cap.
/// Returns `true` if a conversion order was broadcast (or logged in dry-run).
async fn convert_l1_hbd_to_hive(st: &Arc<SharedState>, hbd_raw: u128, now: u64) -> bool {
    if hbd_raw < MIN_HBD_CONVERT_RAW {
        return false;
    }
    let slice_hbd = hbd_raw.min(MAX_HBD_CONVERT_PER_TICK_RAW);
    if let (Ok(ask_hbd_per_hive), Ok(median_hbd_per_hive)) = (
        st.hive.get_l1_lowest_ask_hbd_per_hive().await,
        st.hive.get_l1_median_feed_hbd_per_hive().await,
    ) {
        let dev = (ask_hbd_per_hive - median_hbd_per_hive).abs() / median_hbd_per_hive.max(1e-9);
        if dev <= 0.08 {
            let min_hive_raw = (((slice_hbd as f64) / ask_hbd_per_hive) * 0.990)
                .floor()
                .max(1.0) as u128;
            if st.dry_run {
                info!(
                    slice_hbd,
                    min_hive_raw,
                    ask_hbd_per_hive,
                    "[DRY-RUN] would convert L1 HBD fees to HIVE on internal market"
                );
                return true;
            } else if let Some(key) = st.active_key.as_ref() {
                let op = HiveOperation::LimitOrderCreate {
                    owner: st.account.clone(),
                    orderid: (now & 0xFFFF_FFFF) as u32,
                    amount_to_sell_raw: slice_hbd,
                    sell_is_hbd: true,
                    min_to_receive_raw: min_hive_raw,
                    receive_is_hbd: false,
                    fill_or_kill: true,
                    expiration_unix: u32::try_from(now.saturating_add(60)).unwrap_or(u32::MAX),
                };
                match st.hive.broadcast_ops(&[op], key).await {
                    Ok(tx_id) => {
                        info!(
                            slice_hbd,
                            min_hive_raw,
                            tx_id = %tx_id,
                            "converted L1 HBD fees to HIVE on Hive Internal Market"
                        );
                        return true;
                    }
                    Err(e) => {
                        warn!(error = %e, "L1 HBD -> HIVE FOK skipped; continuing");
                    }
                }
            }
        } else {
            warn!(
                ask_hbd_per_hive,
                median_hbd_per_hive,
                "skipping L1 HBD -> HIVE conversion: lowest_ask deviates >8% from witness median feed"
            );
        }
    }
    false
}

/// Anchor an automated sweep `intent.sell` expiry to live Hive L1 `head_block` (+55..=80 blocks)
/// so the intent still has `>= 25` blocks of runway AFTER ~20 blocks of LIB confirmation, while
/// staying well inside `MAX_INTENT_TTL_BLOCKS` (120).
fn compute_sweep_intent_expiry_block(head_block: u64, synced_block: u64, ttl_blocks: u64) -> u64 {
    head_block
        .max(synced_block)
        .saturating_add(ttl_blocks.clamp(55, 80))
}

/// Auto-convert liquid L2 fee tokens (except `exclude_tokens`) to native HIVE by polling live
/// solver quotes (`>= 0.100 HIVE` net) and submitting at most one bounded `intent.sell` per tick.
/// Returns `true` if a sweep intent was broadcast (or logged in dry-run).
async fn sweep_l2_fee_tokens_to_hive(
    st: &Arc<SharedState>,
    status: &StatusResp,
    head_block: u64,
    bal_map: &BTreeMap<String, String>,
    exclude_tokens: &BTreeSet<String>,
    now: u64,
) -> bool {
    let l2_fee_candidates: Vec<(String, u128)> = bal_map
        .iter()
        .filter_map(|(sym, raw_s)| {
            let upper = sym.to_ascii_uppercase();
            if exclude_tokens.contains(&upper) {
                return None;
            }
            let raw = raw_s.parse::<u128>().ok()?;
            (raw > 0).then_some((upper, raw))
        })
        .collect();
    let last_l2_sweep = *st.last_l2_fee_sweep_unix.read().await;
    if l2_fee_candidates.is_empty()
        || now < last_l2_sweep.saturating_add(L2_FEE_SWEEP_INTERVAL_SECS)
    {
        return false;
    }
    *st.last_l2_fee_sweep_unix.write().await = now;

    let open_intent_tokens: BTreeSet<String> = match st
        .rpc_client
        .get(format!(
            "{}/v1/intents?seller={}&status=open&limit=200",
            st.hivedex_rpc_url, st.account
        ))
        .timeout(Duration::from_secs(4))
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r
            .json::<IntentsResp>()
            .await
            .map(|ir| {
                ir.intents
                    .into_iter()
                    .filter(|i| {
                        i.status == hivedex_engine::IntentStatus::Open && i.seller == st.account
                    })
                    .map(|i| i.token.to_ascii_uppercase())
                    .collect()
            })
            .unwrap_or_default(),
        _ => BTreeSet::new(),
    };
    let mut solvers: Vec<SolverApiItem> = match st
        .rpc_client
        .get(format!("{}/v1/solvers", st.hivedex_rpc_url))
        .timeout(Duration::from_secs(4))
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r
            .json::<SolversListResp>()
            .await
            .map(|sr| sr.solvers)
            .unwrap_or_default(),
        _ => vec![],
    };
    // Record cooldowns for third-party solvers that recently let our sweep intents expire unfilled.
    if let Ok(r) = st
        .rpc_client
        .get(format!(
            "{}/v1/intents?seller={}&status=expired&limit=50",
            st.hivedex_rpc_url, st.account
        ))
        .timeout(Duration::from_secs(4))
        .send()
        .await
    {
        if r.status().is_success() {
            if let Ok(ir) = r.json::<IntentsResp>().await {
                let recent_cutoff = status.synced_block.saturating_sub(600); // last ~30 min
                let mut cds = st.sweep_solver_cooldowns.write().await;
                cds.retain(|_, &mut until| until > now);
                for intent in ir.intents {
                    if intent.solver != OFFICIAL_RPC_ACCOUNT
                        && intent.expiry_block >= recent_cutoff
                    {
                        cds.insert(
                            intent.solver,
                            now.saturating_add(L2_FEE_SWEEP_SOLVER_COOLDOWN_SECS),
                        );
                    }
                }
            }
        }
    }

    let cooled_down_solvers = st.sweep_solver_cooldowns.read().await.clone();
    // Probe the official solver first: no quote is accepted without its own.
    solvers.sort_by_key(|s| s.account != OFFICIAL_RPC_ACCOUNT);

    // Tokens and solvers not reached within the budget wait for the next sweep.
    let probe_deadline = Instant::now() + Duration::from_secs(L2_FEE_SWEEP_PROBE_BUDGET_SECS);
    for (sym, gross_raw) in l2_fee_candidates {
        if Instant::now() >= probe_deadline {
            break;
        }
        if open_intent_tokens.contains(&sym) {
            continue;
        }
        let Ok(prec) = fetch_token_precision(st, &sym).await else {
            continue;
        };
        let candle_ref: Option<f64> = match st
            .rpc_client
            .get(format!(
                "{}/v1/markets/{}/candles?interval=1h&limit=24",
                st.hivedex_rpc_url, sym
            ))
            .timeout(Duration::from_secs(4))
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => r
                .json::<CandlesResp>()
                .await
                .ok()
                .and_then(|cr| compute_sweep_candle_reference(&cr.candles, status.synced_block, prec)),
            _ => None,
        };

        let sell_gross_raw = cap_l2_fee_sell_slice_raw(
            gross_raw,
            prec,
            candle_ref,
            MAX_L2_FEE_SWEEP_HIVE_RAW,
        );
        let proto_fee = compute_bps_ceil(sell_gross_raw, PROTOCOL_TRADE_FEE_BPS)
            .unwrap_or(0)
            .min(sell_gross_raw.saturating_sub(1));
        let net_sell_raw = sell_gross_raw.saturating_sub(proto_fee);
        if net_sell_raw == 0 {
            continue;
        }

        // Probe matching solvers concurrently with a strict 4s per-token cap so stalling solvers on
        // an alphabetically-early dust token cannot exhaust the overall 20s probe budget.
        let mut join_set = tokio::task::JoinSet::new();
        for solver in solvers.iter().take(16) {
            if solver.account == st.account || solver.url.trim().is_empty() {
                continue;
            }
            if solver.account != OFFICIAL_RPC_ACCOUNT
                && cooled_down_solvers
                    .get(&solver.account)
                    .is_some_and(|&until| until > now)
            {
                continue;
            }
            if !solver.tokens.is_empty()
                && !solver.tokens.iter().any(|t| t.eq_ignore_ascii_case(&sym))
            {
                continue;
            }
            let solver_acct = solver.account.clone();
            let base_url = solver.url.trim().trim_end_matches('/').to_string();
            let sym_clone = sym.clone();
            join_set.spawn(async move {
                let (host, port, ip) = resolve_safe_https_host(&base_url).await?;
                let client = build_pinned_probe_client(&host, port, ip)?;
                let quote_url =
                    format!("{base_url}/quote?token={sym_clone}&sell_amount={net_sell_raw}");
                let resp = client
                    .get(&quote_url)
                    .timeout(Duration::from_secs(3))
                    .send()
                    .await
                    .ok()?;
                if !resp.status().is_success() {
                    return None;
                }
                let q = read_bounded_json::<SolverQuoteEnvelope>(resp, MAX_HEALTH_PROBE_BYTES)
                    .await
                    .filter(|e| e.ok)
                    .and_then(|e| e.quote)?;
                if q.solver != solver_acct || !q.token.eq_ignore_ascii_case(&sym_clone) {
                    return None;
                }
                let hive_out_raw = q.hive_out_raw.trim().parse::<u128>().ok()?;
                Some((solver_acct, hive_out_raw, q.ttl_blocks))
            });
        }
        let mut candidate_quotes: Vec<(String, u128, u64)> = Vec::new();
        let token_cap = probe_deadline.min(Instant::now() + Duration::from_secs(4));
        let _ = tokio::time::timeout_at(tokio::time::Instant::from_std(token_cap), async {
            while let Some(res) = join_set.join_next().await {
                if let Ok(Some(q)) = res {
                    candidate_quotes.push(q);
                }
            }
        })
        .await;
        join_set.abort_all();

        if let Some((best_solver, best_hive_raw, ttl_blocks)) = select_best_l2_fee_sweep_quote(
            &candidate_quotes,
            net_sell_raw,
            prec,
            candle_ref,
        ) {
            let min_hive = best_hive_raw
                .saturating_mul(10_000 - L2_FEE_SWEEP_SLIPPAGE_BPS)
                / 10_000;
            let min_hive = min_hive.max(MIN_INTENT_HIVE_RAW);
            let expiry_block =
                compute_sweep_intent_expiry_block(head_block, status.synced_block, ttl_blocks);
            if st.dry_run {
                info!(
                    token = %sym,
                    sell_gross_raw,
                    best_solver = %best_solver,
                    est_hive = %format_hive_l1(best_hive_raw),
                    min_hive = %format_hive_l1(min_hive),
                    "[DRY-RUN] would sweep L2 fee token to HIVE via solver intent"
                );
                return true;
            } else if let Some(key) = st.active_key.as_ref() {
                let payload = json!({
                    "op": "intent.sell",
                    "token": sym,
                    "sell_amount": sell_gross_raw.to_string(),
                    "min_hive": min_hive.to_string(),
                    "solver": best_solver,
                    "expiry_block": expiry_block,
                });
                let op = HiveOperation::CustomJson {
                    required_auths: vec![st.account.clone()],
                    required_posting_auths: vec![],
                    id: PROTOCOL_ID.to_string(),
                    json: payload.to_string(),
                };
                match st.hive.broadcast_ops(&[op], key).await {
                    Ok(tx_id) => {
                        info!(
                            token = %sym,
                            sell_gross_raw,
                            solver = %best_solver,
                            est_hive = %format_hive_l1(best_hive_raw),
                            min_hive = %format_hive_l1(min_hive),
                            tx_id = %tx_id,
                            "swept L2 fee token to HIVE via solver intent"
                        );
                        return true;
                    }
                    Err(e) => {
                        warn!(token = %sym, error = %e, "L2 fee token sweep broadcast failed; continuing");
                    }
                }
            }
        }
    }
    false
}

/// Compute how much native L1 HIVE (raw milli-HIVE) is eligible to forward above `reserve_hive_raw`,
/// returning `None` if below `min_forward_hive_raw`.
fn compute_forwardable_hive_raw(
    hive_raw: u128,
    reserve_hive_raw: u128,
    min_forward_hive_raw: u128,
) -> Option<u128> {
    let available = hive_raw.saturating_sub(reserve_hive_raw);
    (available >= min_forward_hive_raw && available > 0).then_some(available)
}

/// Dedicated Fee-Sweeper & HIVE Forwarder (e.g. `@crypt0gnome-fees` -> HIVE -> `@crypt0gnome`).
///
/// 1. Converts accumulated L1 HBD fees (`>= 1.000 HBD`) to native HIVE on the Hive Internal Market.
/// 2. Sweeps liquid L2 fee tokens (leaving tokens without an active `>= 0.100 HIVE` solver bid untouched)
///    to native HIVE via best live solver quotes.
/// 3. Forwards accumulated liquid HIVE (`>= min_forward_hive_raw` above `reserve_hive_raw`) to `fs.forward_to`,
///    or through v4v.app when that is a Lightning address.
async fn run_fee_sweeper_tick(
    st: &Arc<SharedState>,
    fs: &FeeSweeperConfig,
    status: &StatusResp,
    head_block: u64,
    bal_map: &BTreeMap<String, String>,
    now: u64,
) -> Result<()> {
    // 1. Convert accumulated L1 HBD -> HIVE
    let (hive_raw, hbd_raw) = st.hive.get_account_l1_balances(&st.account).await?;
    if convert_l1_hbd_to_hive(st, hbd_raw, now).await {
        return Ok(());
    }

    // 2. Sweep liquid L2 fee tokens -> HIVE via best live solver quote
    if sweep_l2_fee_tokens_to_hive(st, status, head_block, bal_map, &fs.exclude_tokens, now).await {
        return Ok(());
    }

    // 3. Forward accumulated liquid HIVE -> `fs.forward_to`
    let last_fwd = *st.last_hive_forward_unix.read().await;
    if now < last_fwd.saturating_add(fs.forward_interval_secs) {
        return Ok(());
    }
    let Some(amount_raw) = compute_forwardable_hive_raw(
        hive_raw,
        fs.reserve_hive_raw,
        fs.min_forward_hive_raw,
    ) else {
        return Ok(());
    };
    *st.last_hive_forward_unix.write().await = now;

    let (to, amount_raw, memo) = if fs.forward_to.contains('@') {
        let Some(p) = lightning::prepare_payout(&st.rpc_client, &fs.forward_to, amount_raw).await? else {
            info!(to = %fs.forward_to, "swept fee HIVE is below the smallest Lightning payout");
            return Ok(());
        };
        info!(to = %fs.forward_to, sats = p.sats, "got a Lightning invoice for swept fee HIVE");
        (lightning::V4V_ACCOUNT.to_string(), p.transfer_hive_raw, p.invoice)
    } else {
        let memo = format!("HiveSwap frontend fees auto-sweep from @{}", st.account);
        (fs.forward_to.clone(), amount_raw, memo)
    };

    if st.dry_run {
        info!(
            to = %fs.forward_to,
            amount = %format_hive_l1(amount_raw),
            "[DRY-RUN] would forward swept fee HIVE"
        );
        return Ok(());
    }
    if let Some(key) = st.active_key.as_ref() {
        let op = HiveOperation::Transfer {
            from: st.account.clone(),
            to,
            amount_hive_raw: amount_raw,
            memo,
        };
        match st.hive.broadcast_ops(&[op], key).await {
            Ok(tx_id) => {
                info!(
                    to = %fs.forward_to,
                    amount = %format_hive_l1(amount_raw),
                    tx_id = %tx_id,
                    "forwarded swept fee HIVE"
                );
            }
            Err(e) => {
                warn!(
                    to = %fs.forward_to,
                    amount = %format_hive_l1(amount_raw),
                    error = %e,
                    "fee-sweeper HIVE forward transfer failed"
                );
            }
        }
    }
    Ok(())
}

/// Compute a collateral-safe 3-way realized MM profit split across originating markets,
/// the protocol buyback account, and the operator fee account.
///
/// Guarantees that after compounding `compound_total_raw` into originating market budgets
/// and transferring `buyback_total_raw + operator_total_raw` out of `MM_ACCOUNT`, the remaining
/// liquid HIVE still covers `total_remaining_budgets_raw + compound_total_raw + reserve_hive_raw`
/// (plus any in-flight `pending_intent_hive_raw`).
fn compute_profit_split_plan(
    token_pending_profits: &[(String, u128)],
    liquid_hive_raw: u128,
    total_remaining_budgets_raw: u128,
    pending_intent_hive_raw: u128,
    cfg: &ProfitSplitConfig,
) -> Option<ProfitSplitPlan> {
    let active: Vec<(String, u128)> = token_pending_profits
        .iter()
        .filter(|(_, amt)| *amt > 0)
        .cloned()
        .collect();
    if active.is_empty() {
        return None;
    }

    let total_pending: u128 = active
        .iter()
        .fold(0u128, |acc, (_, amt)| acc.saturating_add(*amt));
    let balance_surplus = liquid_hive_raw
        .saturating_sub(pending_intent_hive_raw)
        .saturating_sub(total_remaining_budgets_raw)
        .saturating_sub(cfg.reserve_hive_raw);
    let distributable = total_pending.min(balance_surplus);
    if distributable < cfg.min_profit_hive_raw || distributable == 0 {
        return None;
    }

    // Scale per-token settled profit proportionally when surplus < total_pending, preserving exact sum.
    let mut settled_per_token: Vec<(String, u128)> = Vec::with_capacity(active.len());
    let mut assigned_total: u128 = 0;
    for (sym, pending) in &active {
        let share = if distributable >= total_pending {
            *pending
        } else {
            let num = U256::from(*pending) * U256::from(distributable);
            let q = num / U256::from(total_pending);
            u128::try_from(q).unwrap_or(0).min(*pending)
        };
        assigned_total = assigned_total.saturating_add(share);
        settled_per_token.push((sym.clone(), share));
    }
    let mut remainder = distributable.saturating_sub(assigned_total);
    if remainder > 0 {
        // Assign integer-division dust (at most 1 raw unit per token) to tokens with largest remaining pending profit.
        let mut order: Vec<usize> = (0..active.len()).collect();
        order.sort_by(|&a, &b| active[b].1.cmp(&active[a].1).then_with(|| active[a].0.cmp(&active[b].0)));
        for idx in order {
            if remainder == 0 {
                break;
            }
            if settled_per_token[idx].1 < active[idx].1 {
                settled_per_token[idx].1 = settled_per_token[idx].1.saturating_add(1);
                remainder -= 1;
            }
        }
    }

    let mut allocations = Vec::new();
    let mut compound_total_raw: u128 = 0;
    let mut buyback_total_raw: u128 = 0;
    let mut operator_total_raw: u128 = 0;

    for (sym, settled) in settled_per_token {
        if settled == 0 {
            continue;
        }
        let buyback_raw = if cfg.buyback_bps == 0 {
            0
        } else {
            settled
                .saturating_mul(cfg.buyback_bps as u128)
                .saturating_add(5_000)
                / 10_000
        }
        .min(settled);
        let rem_after_buyback = settled.saturating_sub(buyback_raw);
        let (operator_raw, compound_raw) = if cfg.compound_bps == 0 {
            if cfg.operator_bps == 0 {
                (0, 0)
            } else {
                (rem_after_buyback, 0)
            }
        } else {
            let op = if cfg.operator_bps == 0 {
                0
            } else {
                (settled
                    .saturating_mul(cfg.operator_bps as u128)
                    .saturating_add(5_000)
                    / 10_000)
                    .min(rem_after_buyback)
            };
            (op, rem_after_buyback.saturating_sub(op))
        };
        let actual_settled = compound_raw
            .saturating_add(buyback_raw)
            .saturating_add(operator_raw);
        if actual_settled == 0 {
            continue;
        }
        compound_total_raw = compound_total_raw.saturating_add(compound_raw);
        buyback_total_raw = buyback_total_raw.saturating_add(buyback_raw);
        operator_total_raw = operator_total_raw.saturating_add(operator_raw);
        allocations.push(TokenProfitAllocation {
            token: sym,
            settled_profit_raw: actual_settled,
            compound_raw,
            buyback_raw,
            operator_raw,
        });
    }

    if allocations.is_empty() {
        return None;
    }

    Some(ProfitSplitPlan {
        allocations,
        compound_total_raw,
        buyback_total_raw,
        operator_total_raw,
    })
}

fn build_profit_split_transfer_ops(
    from: &str,
    sweep_id: u64,
    cfg: &ProfitSplitConfig,
    buyback_total_raw: u128,
    operator_total_raw: u128,
) -> (Vec<HiveOperation>, String) {
    let memo = format!("hivedex:mm_profit:{sweep_id}");
    let mut ops = Vec::new();
    let mut check_to = String::new();
    if buyback_total_raw > 0
        && operator_total_raw > 0
        && cfg.buyback_account == cfg.operator_account
    {
        check_to = cfg.buyback_account.clone();
        ops.push(HiveOperation::Transfer {
            from: from.to_string(),
            to: cfg.buyback_account.clone(),
            amount_hive_raw: buyback_total_raw.saturating_add(operator_total_raw),
            memo,
        });
        return (ops, check_to);
    }
    if buyback_total_raw > 0 {
        check_to = cfg.buyback_account.clone();
        ops.push(HiveOperation::Transfer {
            from: from.to_string(),
            to: cfg.buyback_account.clone(),
            amount_hive_raw: buyback_total_raw,
            memo: memo.clone(),
        });
    }
    if operator_total_raw > 0 {
        if check_to.is_empty() {
            check_to = cfg.operator_account.clone();
        }
        ops.push(HiveOperation::Transfer {
            from: from.to_string(),
            to: cfg.operator_account.clone(),
            amount_hive_raw: operator_total_raw,
            memo,
        });
    }
    (ops, check_to)
}

async fn reconcile_pending_profit_split(st: &Arc<SharedState>) {
    let pending = match st.ledger.pending_profit_split() {
        Ok(Some(p)) => p,
        Ok(None) => return,
        Err(e) => {
            warn!(error = %e, "failed to read pending profit split");
            return;
        }
    };
    let now = now_unix_secs();
    if !pending.ready(now) {
        return;
    }
    let memo = format!("hivedex:mm_profit:{}", pending.sweep_id);
    let outcome = match st
        .hive
        .sent_transfer_since(&st.account, &pending.check_to, &[&memo], pending.since_unix)
        .await
    {
        SentTransfer::Found(tx_id) => st
            .ledger
            .complete_profit_split_pending(pending.sweep_id, &tx_id)
            .map(|_| "confirmed on L1"),
        SentTransfer::Absent => st
            .ledger
            .rollback_profit_split_pending(pending.sweep_id)
            .map(|rb| if rb { "not on L1; rolled back" } else { "already settled" }),
        SentTransfer::Unknown => return,
    };
    match outcome {
        Ok(msg) => info!(
            sweep_id = pending.sweep_id,
            buyback = %format_hive_l1(pending.buyback_total_raw),
            operator = %format_hive_l1(pending.operator_total_raw),
            outcome = msg,
            "reconciled pending MM profit split"
        ),
        Err(e) => warn!(
            sweep_id = pending.sweep_id,
            error = %e,
            "failed to reconcile pending MM profit split"
        ),
    }
}

/// Periodic 3-way realized MM spread profit splitter:
/// 1/3 compounded back into each originating token's budget, 1/3 to `buyback_account`,
/// and 1/3 to `operator_account` (fully configurable bps, collateral-safe, crash-safe).
async fn run_profit_split_tick(
    st: &Arc<SharedState>,
    ps: &ProfitSplitConfig,
    now: u64,
) -> Result<()> {
    if !st.curve_enabled {
        return Ok(());
    }
    if st.ledger.pending_profit_split()?.is_some() {
        return Ok(());
    }
    let last_split = st.ledger.last_profit_split_unix()?;
    if now < last_split.saturating_add(ps.interval_secs) {
        return Ok(());
    }

    let market_list: Vec<ResolvedMarketConfig> =
        st.markets.read().await.values().cloned().collect();
    if market_list.is_empty() {
        return Ok(());
    }

    let mut token_pending_profits: Vec<(String, u128)> = Vec::new();
    let mut total_remaining_budgets_raw: u128 = 0;
    for cfg in &market_list {
        let tok_st = st
            .ledger
            .load_or_init_token_state(&cfg.symbol, cfg.initial_price_hive)?;
        let eff_cfg = effective_market_config(cfg, &tok_st);
        let rem = eff_cfg
            .hive_budget_raw
            .saturating_sub(tok_st.net_hive_spent_raw);
        total_remaining_budgets_raw = total_remaining_budgets_raw.saturating_add(rem);
        if tok_st.pending_profit_hive_raw > 0 {
            token_pending_profits.push((cfg.symbol.clone(), tok_st.pending_profit_hive_raw));
        }
    }
    if token_pending_profits.is_empty() {
        return Ok(());
    }

    let total_pending_check: u128 = token_pending_profits
        .iter()
        .fold(0u128, |acc, (_, amt)| acc.saturating_add(*amt));
    if total_pending_check < ps.min_profit_hive_raw {
        return Ok(());
    }

    let (liquid_hive_raw, _) = st.hive.get_account_l1_balances(&st.account).await?;
    let pending_intent_hive_raw: u128 = st
        .ledger
        .pending_intent_fills()?
        .iter()
        .fold(0u128, |acc, p| acc.saturating_add(p.hive_spent_raw));

    let Some(plan) = compute_profit_split_plan(
        &token_pending_profits,
        liquid_hive_raw,
        total_remaining_budgets_raw,
        pending_intent_hive_raw,
        ps,
    ) else {
        return Ok(());
    };

    if st.dry_run {
        info!(
            tokens = plan.allocations.len(),
            compounded = %format_hive_l1(plan.compound_total_raw),
            buyback_to = %ps.buyback_account,
            buyback = %format_hive_l1(plan.buyback_total_raw),
            operator_to = %ps.operator_account,
            operator = %format_hive_l1(plan.operator_total_raw),
            "[DRY-RUN] would execute 3-way MM profit split"
        );
        return Ok(());
    }

    let external_total = plan
        .buyback_total_raw
        .saturating_add(plan.operator_total_raw);
    if external_total > 0 && st.active_key.is_none() {
        return Ok(());
    }

    let check_to = if plan.buyback_total_raw > 0 {
        ps.buyback_account.as_str()
    } else {
        ps.operator_account.as_str()
    };
    let Some(pending) = st.ledger.begin_profit_split_pending(
        now,
        check_to,
        &plan.allocations,
        plan.buyback_total_raw,
        plan.operator_total_raw,
    )? else {
        return Ok(());
    };

    if external_total == 0 {
        info!(
            sweep_id = pending.sweep_id,
            tokens = plan.allocations.len(),
            compounded = %format_hive_l1(plan.compound_total_raw),
            "executed compound-only MM profit split"
        );
        return Ok(());
    }

    let Some(key) = st.active_key.as_ref() else {
        let _ = st.ledger.rollback_profit_split_pending(pending.sweep_id);
        return Ok(());
    };
    let (ops, _) = build_profit_split_transfer_ops(
        &st.account,
        pending.sweep_id,
        ps,
        plan.buyback_total_raw,
        plan.operator_total_raw,
    );
    match st.hive.broadcast_ops(&ops, key).await {
        Ok(tx_id) => {
            if let Err(e) = st
                .ledger
                .complete_profit_split_pending(pending.sweep_id, &tx_id)
            {
                warn!(
                    sweep_id = pending.sweep_id,
                    tx_id = %tx_id,
                    error = %e,
                    "profit split broadcast succeeded but finalizing pending marker failed"
                );
            }
            info!(
                sweep_id = pending.sweep_id,
                tx_id = %tx_id,
                tokens = plan.allocations.len(),
                compounded = %format_hive_l1(plan.compound_total_raw),
                buyback_to = %ps.buyback_account,
                buyback = %format_hive_l1(plan.buyback_total_raw),
                operator_to = %ps.operator_account,
                operator = %format_hive_l1(plan.operator_total_raw),
                "executed 3-way MM profit split"
            );
        }
        Err(e) if e.is::<BroadcastOutcomeUnknown>() => {
            warn!(
                sweep_id = pending.sweep_id,
                error = %e,
                "MM profit split broadcast outcome unknown; keeping pending lock for reconciliation"
            );
        }
        Err(e) => {
            if let Err(rb_err) = st.ledger.rollback_profit_split_pending(pending.sweep_id) {
                error!(
                    sweep_id = pending.sweep_id,
                    error = %rb_err,
                    "CRITICAL: failed to roll back rejected MM profit split"
                );
            }
            warn!(
                sweep_id = pending.sweep_id,
                error = %e,
                "MM profit split broadcast failed before landing on-chain; rolled back"
            );
        }
    }
    Ok(())
}

/// Periodic TWAP Buyback & 75/10/15 Distribution Worker (e.g. `@hive-swap-fees` -> `SWAP`).
///
/// 1. Distributes/burns any already-acquired liquid buyback tokens (`75%` burn, `10%` staker pool, `15%` verified active nodes).
/// 2. Completes L1 HIVE payment for any active buyback claim opened by this account (crash-safe anti-double-pay).
/// 3. Auto-converts accumulated L1 HBD fees (`>= 1.000 HBD`) to HIVE on the native Hive L1 Internal Market (`fill_or_kill`).
/// 4. Every `bb.interval_secs` (default 5 min), claims `bb.pct_bps` (default 1%) of liquid HIVE against the cheapest Ask,
///    subject to a `+max_premium_bps` (default +5%) 1h TWAP anti-spike ceiling.
async fn run_buyback_tick(
    st: &Arc<SharedState>,
    bb: &BuybackConfig,
    status: &StatusResp,
    head_block: u64,
    bal_map: &BTreeMap<String, String>,
    now: u64,
) -> Result<()> {
    // ── Step B FIRST: Settle any open buyback claim initiated by this account before Step A probes can stall it ──
    let orders_resp: OrdersResp = match st
        .rpc_client
        .get(format!(
            "{}/v1/orders?token={}&status=open&limit=100&claim_buyer={}",
            st.hivedex_rpc_url, bb.token, st.account
        ))
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r.json().await?,
        _ => return Ok(()),
    };

    for claim in &orders_resp.active_claims {
        if claim.status != ClaimStatus::Active || claim.buyer != st.account {
            continue;
        }
        // Refresh Hive head right before deciding to pay so any stall earlier in `poll_once`
        // cannot push the transfer past `claim.expires_block`.
        let live_head = st
            .hive
            .get_dynamic_global_properties()
            .await
            .map(|d| d.head_block_number)
            .unwrap_or(head_block)
            .max(head_block);
        // CRITICAL: Never send L1 HIVE for an expired or nearly-expired claim (`TX_EXPIRATION_SECS = 60s` = 20 blocks).
        if claim.expires_block < live_head.saturating_add(BUYBACK_FILL_EXPIRY_MARGIN_BLOCKS) {
            warn!(
                claim_id = claim.claim_id,
                expires_block = claim.expires_block,
                head_block = live_head,
                "skipping TWAP buyback claim payment: too close to or past Hive L1 head expiry"
            );
            continue;
        }
        if st.ledger.is_buyback_claim_paid(claim.claim_id)? {
            return Ok(());
        }
        let today = format_utc_date(now);
        let memo = format!("hivedex:fill:{}", claim.claim_id);
        if let Some(existing_tx) = st
            .hive
            .find_sent_transfer_by_memo(&st.account, &claim.seller, &[&memo], 500)
            .await?
        {
            st.ledger.mark_buyback_claim_paid_existing(
                claim.claim_id,
                &existing_tx,
                &today,
                claim.expected_hive,
            )?;
            return Ok(());
        }
        if st.dry_run {
            info!(
                claim_id = claim.claim_id,
                seller = %claim.seller,
                pay_hive = %format_hive_l1(claim.expected_hive),
                "[DRY-RUN] would pay TWAP buyback claim"
            );
            return Ok(());
        }
        if let Some(key) = st.active_key.as_ref() {
            // Pre-commit pending record + daily spend floor BEFORE L1 broadcast to eliminate crash/timeout double-pay.
            let added_floor_spend = st.ledger.mark_buyback_claim_pending_with_spend_floor(
                claim.claim_id,
                &today,
                now,
                claim.expected_hive,
            )?;
            let op = HiveOperation::Transfer {
                from: st.account.clone(),
                to: claim.seller.clone(),
                amount_hive_raw: claim.expected_hive,
                memo,
            };
            let max_sign_head = claim
                .expires_block
                .saturating_sub(BUYBACK_FILL_EXPIRY_MARGIN_BLOCKS);
            let tx_id = match st
                .hive
                .broadcast_ops_before(&[op], key, Some(max_sign_head))
                .await
            {
                Ok(tx_id) => tx_id,
                Err(e) if e.is::<BroadcastOutcomeUnknown>() => {
                    return Err(e);
                }
                Err(e) => {
                    let _ = st.ledger.rollback_buyback_claim_pending(
                        claim.claim_id,
                        &today,
                        added_floor_spend,
                    );
                    return Err(e);
                }
            };
            st.ledger.mark_buyback_claim_paid(claim.claim_id, &tx_id)?;
            info!(
                claim_id = claim.claim_id,
                seller = %claim.seller,
                pay_hive = %format_hive_l1(claim.expected_hive),
                tx_id = %tx_id,
                "paid TWAP buyback claim on Hive L1"
            );
        }
        return Ok(());
    }

    // ── Step A: Distribute / burn accumulated buyback & fee tokens on RC-friendly cadence ──
    let acquired_raw: u128 = bal_map
        .get(&bb.token)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let last_dist_blk = st.ledger.last_distribution_block()?;
    let last_dist_attempt = *st.last_dist_attempt_unix.read().await;
    let dist_due = last_dist_blk == 0
        || status.synced_block >= last_dist_blk.saturating_add(bb.dist_interval_blocks);

    if acquired_raw > 0
        && dist_due
        && now >= last_dist_attempt.saturating_add(DIST_FAILURE_BACKOFF_SECS)
    {
        let tok_resp_opt: Option<TokenResp> = match st
            .rpc_client
            .get(format!("{}/v1/tokens/{}", st.hivedex_rpc_url, bb.token))
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => r.json().await.ok(),
            _ => None,
        };
        if let Some(tok_resp) = tok_resp_opt {
            let min_dist_raw =
                parse_decimal_to_raw(&bb.min_dist_tokens_str, tok_resp.token.precision)
                    .unwrap_or(0);
            if acquired_raw < min_dist_raw {
                // Keep accumulating until at least `min_dist_raw` to avoid wasting RC on dust rounds.
            } else {
            let min_node_stake_raw = MIN_NODE_REWARD_STAKE_WHOLE
                .saturating_mul(10u128.pow(tok_resp.token.precision as u32));
            let has_stakers = tok_resp.token.unstake_cooldown_blocks > 0
                && tok_resp.token.stake_rewards.total_owned_stake > 0;

            let mut active_node_weights: Vec<(String, u128)> = Vec::new();
            if bb.node_bps > 0 && has_stakers {
                let staker_weights: BTreeMap<String, u128> = match st
                    .rpc_client
                    .get(format!(
                        "{}/v1/stakers/{}?limit=500",
                        st.hivedex_rpc_url, bb.token
                    ))
                    .send()
                    .await
                {
                    Ok(r) if r.status().is_success() => r
                        .json::<StakersResp>()
                        .await
                        .map(|sr| {
                            sr.stakers
                                .into_iter()
                                .filter(|s| s.effective_stake >= min_node_stake_raw)
                                .map(|s| (s.account, s.effective_stake))
                                .collect()
                        })
                        .unwrap_or_default(),
                    _ => BTreeMap::new(),
                };

                let nodes: Vec<NodeRecord> = match st
                    .rpc_client
                    .get(format!("{}/v1/nodes", st.hivedex_rpc_url))
                    .send()
                    .await
                {
                    Ok(r) if r.status().is_success() => r
                        .json::<NodesResp>()
                        .await
                        .map(|nr| nr.nodes)
                        .unwrap_or_default(),
                    _ => vec![],
                };

                // Checkpoints our own node holds challenge digests for (proof-of-indexing below).
                let own_checkpoints: Vec<u64> = match st
                    .rpc_client
                    .get(format!("{}/v1/challenge/checkpoints", st.hivedex_rpc_url))
                    .send()
                    .await
                {
                    Ok(r) if r.status().is_success() => r
                        .json::<ChallengeCheckpointsResp>()
                        .await
                        .map(|c| c.checkpoints)
                        .unwrap_or_default(),
                    _ => vec![],
                };
                if own_checkpoints.is_empty() {
                    warn!(
                        "own node holds no challenge checkpoints yet; no node rewards this round"
                    );
                }

                // Pre-filter and sort eligible nodes by descending staked SWAP weight so
                // alphabetically-early low-stake sybils cannot starve honest high-stake nodes.
                let mut eligible_nodes: Vec<(u128, NodeRecord)> = nodes
                    .into_iter()
                    .filter_map(|node| {
                        let &weight = staker_weights.get(&node.account)?;
                        if weight < min_node_stake_raw {
                            return None;
                        }
                        let recent_hb = node
                            .last_heartbeat_block
                            .is_some_and(|hb| status.synced_block.saturating_sub(hb) <= 28_800);
                        if !recent_hb {
                            return None;
                        }
                        Some((weight, node))
                    })
                    .collect();
                eligible_nodes
                    .sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.account.cmp(&b.1.account)));

                let mut seen_accts = BTreeSet::new();
                let mut seen_hosts = BTreeSet::new();
                let mut seen_ips = BTreeSet::new();
                let mut matching_weight: u128 = 0;
                let mut divergent_roots: BTreeMap<String, (usize, u128)> = BTreeMap::new();
                let mut own_roots_cache: BTreeMap<u64, Option<String>> = BTreeMap::new();
                let mut probe_budget = 0usize;
                let probe_started = Instant::now();
                for (weight, node) in eligible_nodes {
                    if probe_budget >= 128 || probe_started.elapsed() >= Duration::from_secs(25) {
                        break;
                    }
                    if !seen_accts.insert(node.account.clone()) {
                        continue;
                    }
                    let base_url = node.url.trim().trim_end_matches('/');
                    let Some((host, port, ip)) = resolve_safe_https_host(base_url).await else {
                        continue;
                    };
                    // Block free-riding on the official HiveSwap RPC URL or sharing one server across Sybil accounts.
                    if host == OFFICIAL_RPC_HOST && node.account != OFFICIAL_RPC_ACCOUNT {
                        continue;
                    }
                    // Check without inserting yet: only verified nodes claim a host/IP slot so a
                    // higher-stake decoy pointing at a victim's URL/IP cannot disqualify the victim.
                    if seen_hosts.contains(&host) || seen_ips.contains(&ip) {
                        continue;
                    }
                    let Some(peer_client) = build_pinned_probe_client(&host, port, ip) else {
                        continue;
                    };
                    probe_budget += 1;
                    let health_url = format!("{base_url}/health");
                    let probe = match peer_client
                        .get(&health_url)
                        .timeout(Duration::from_secs(3))
                        .send()
                        .await
                    {
                        Ok(resp) if resp.status().is_success() => {
                            read_bounded_json::<NodeHealthProbe>(resp, MAX_HEALTH_PROBE_BYTES).await
                        }
                        _ => None,
                    };
                    let mut divergent_root_seen: Option<String> = None;
                    let live_ok = match probe {
                        Some(p)
                            if p.ok
                                && p.blocks_behind <= 20
                                && p.synced_block > 0
                                && !p.state_root.is_empty()
                                && !status.state_root.is_empty() =>
                        {
                            if status.synced_block.abs_diff(p.synced_block) > 20 {
                                warn!(
                                    account = %node.account,
                                    url = %base_url,
                                    peer_block = p.synced_block,
                                    own_block = status.synced_block,
                                    "node synced_block differs by >20 blocks from local node; no reward this round"
                                );
                                false
                            } else if p.synced_block == status.synced_block {
                                if p.state_root == status.state_root {
                                    true
                                } else {
                                    divergent_root_seen = Some(p.state_root.clone());
                                    warn!(
                                        account = %node.account,
                                        url = %base_url,
                                        block = p.synced_block,
                                        peer_root = %p.state_root,
                                        own_root = %status.state_root,
                                        "node state_root mismatch at synced_block; no reward this round"
                                    );
                                    false
                                }
                            } else if p.synced_block < status.synced_block {
                                // Peer is 1..=20 blocks behind our snapshot: compare against our node's root at peer's block.
                                let own_root_at_peer = if let Some(cached) =
                                    own_roots_cache.get(&p.synced_block)
                                {
                                    cached.clone()
                                } else {
                                    let url = format!(
                                        "{}/v1/state-root/{}",
                                        st.hivedex_rpc_url, p.synced_block
                                    );
                                    let fetched = match st
                                        .rpc_client
                                        .get(&url)
                                        .timeout(Duration::from_secs(3))
                                        .send()
                                        .await
                                    {
                                        Ok(r) if r.status().is_success() => {
                                            read_bounded_json::<StateRootAtResp>(
                                                r,
                                                MAX_HEALTH_PROBE_BYTES,
                                            )
                                            .await
                                            .filter(|sr| sr.ok && !sr.state_root.is_empty())
                                            .map(|sr| sr.state_root)
                                        }
                                        _ => None,
                                    };
                                    own_roots_cache.insert(p.synced_block, fetched.clone());
                                    fetched
                                };
                                match own_root_at_peer {
                                    Some(expected) if expected == p.state_root => true,
                                    Some(expected) => {
                                        warn!(
                                            account = %node.account,
                                            url = %base_url,
                                            block = p.synced_block,
                                            peer_root = %p.state_root,
                                            own_root = %expected,
                                            "node state_root mismatch at peer synced_block; no reward this round"
                                        );
                                        false
                                    }
                                    None => {
                                        warn!(
                                            account = %node.account,
                                            url = %base_url,
                                            block = p.synced_block,
                                            "could not fetch local state_root at peer synced_block; no reward this round"
                                        );
                                        false
                                    }
                                }
                            } else {
                                // Peer is 1..=20 blocks ahead of our pre-loop snapshot: ask peer for its root at our synced_block.
                                let peer_root_url = format!(
                                    "{base_url}/v1/state-root/{}",
                                    status.synced_block
                                );
                                let peer_root_at_own = match peer_client
                                    .get(&peer_root_url)
                                    .timeout(Duration::from_secs(3))
                                    .send()
                                    .await
                                {
                                    Ok(r) if r.status().is_success() => {
                                        read_bounded_json::<StateRootAtResp>(
                                            r,
                                            MAX_HEALTH_PROBE_BYTES,
                                        )
                                        .await
                                        .filter(|sr| sr.ok && !sr.state_root.is_empty())
                                        .map(|sr| sr.state_root)
                                    }
                                    _ => None,
                                };
                                match peer_root_at_own {
                                    Some(pr) if pr == status.state_root => true,
                                    Some(pr) => {
                                        divergent_root_seen = Some(pr.clone());
                                        warn!(
                                            account = %node.account,
                                            url = %base_url,
                                            block = status.synced_block,
                                            peer_root = %pr,
                                            own_root = %status.state_root,
                                            "node state_root mismatch at local synced_block; no reward this round"
                                        );
                                        false
                                    }
                                    None => {
                                        warn!(
                                            account = %node.account,
                                            url = %base_url,
                                            block = status.synced_block,
                                            peer_block = p.synced_block,
                                            "peer did not return state_root at local synced_block; no reward this round"
                                        );
                                        false
                                    }
                                }
                            }
                        }
                        Some(p) => {
                            warn!(
                                account = %node.account,
                                url = %base_url,
                                ok = p.ok,
                                blocks_behind = p.blocks_behind,
                                peer_block = p.synced_block,
                                "node failed health check; no reward this round"
                            );
                            false
                        }
                        None => {
                            warn!(
                                account = %node.account,
                                url = %base_url,
                                "node /health probe unreachable or non-200; no reward this round"
                            );
                            false
                        }
                    };
                    if let Some(div_root) = divergent_root_seen {
                        let entry = divergent_roots.entry(div_root).or_insert((0, 0));
                        entry.0 += 1;
                        entry.1 = entry.1.saturating_add(weight);
                    }
                    if !live_ok || own_checkpoints.is_empty() {
                        continue;
                    }
                    // `node.account` is the on-chain announcer; `base_url` its announced URL.
                    match verify_node_challenge(
                        st,
                        &peer_client,
                        base_url,
                        &node.account,
                        &own_checkpoints,
                    )
                    .await
                    {
                        Ok(block) => {
                            // Claim host & IP only after full health + challenge verification.
                            if !seen_hosts.insert(host) || !seen_ips.insert(ip) {
                                continue;
                            }
                            matching_weight = matching_weight.saturating_add(weight);
                            info!(account = %node.account, block, "node passed proof-of-indexing challenge");
                            active_node_weights.push((node.account, weight));
                        }
                        Err(reason) => {
                            warn!(account = %node.account, url = %base_url, %reason, "node failed proof-of-indexing challenge; no reward this round");
                        }
                    }
                }
                if let Some((peer_root, peer_cnt)) =
                    has_peer_consensus_divergence(matching_weight, &divergent_roots)
                {
                    error!(
                        own_root = %status.state_root,
                        peer_root = %peer_root,
                        divergent_peers = peer_cnt,
                        matching_weight,
                        "stake-weighted peer consensus divergence detected at synced_block; pausing node rewards this round"
                    );
                    active_node_weights.clear();
                }
            }

            let mut usage_weights: Vec<(String, u128)> = Vec::new();
            if bb.usage_bps > 0 {
                // Default to hivedexd's deterministic on-chain `/v1/leaderboard/usage` endpoint;
                // only call an external HTTPS URL if the operator explicitly configured `MM_BUYBACK_POINTS_URL`
                // and it resolves to a vetted public IP.
                let resp_res = if bb.points_url.starts_with("https://") {
                    if let Some((host, port, ip)) = resolve_safe_https_host(&bb.points_url).await {
                        if let Some(pinned) = build_pinned_probe_client(&host, port, ip) {
                            Some(
                                pinned
                                    .get(&bb.points_url)
                                    .timeout(Duration::from_secs(4))
                                    .send()
                                    .await,
                            )
                        } else {
                            None
                        }
                    } else {
                        warn!(url = %bb.points_url, "skipping MM_BUYBACK_POINTS_URL: failed safe public-IP validation");
                        None
                    }
                } else {
                    Some(
                        st.rpc_client
                            .get(format!("{}/v1/leaderboard/usage?limit=25", st.hivedex_rpc_url))
                            .timeout(Duration::from_secs(4))
                            .send()
                            .await,
                    )
                };
                if let Some(Ok(resp)) = resp_res {
                    if resp.status().is_success() {
                        if let Some(env) =
                            read_bounded_json::<PointsLeaderboardEnvelope>(resp, MAX_POINTS_RESP_BYTES)
                                .await
                        {
                            if env.ok {
                                if env.truncated {
                                    warn!("usage leaderboard is truncated: weights cover only the newest trades of the window");
                                }
                                let rows = env
                                    .data
                                    .map(|d| d.rows)
                                    .or(env.rows)
                                    .unwrap_or_default();
                                let mut seen = BTreeSet::new();
                                for r in rows.into_iter().take(25) {
                                    let acct = r.username.trim().to_ascii_lowercase();
                                    if acct.is_empty()
                                        || acct == st.account
                                        || AccountName::parse(&acct).is_err()
                                        || !seen.insert(acct.clone())
                                    {
                                        continue;
                                    }
                                    if let Some(raw_w) = r
                                        .hive_volume_raw
                                        .as_deref()
                                        .and_then(|s| s.parse::<u128>().ok())
                                        .filter(|&w| w > 0)
                                    {
                                        usage_weights.push((acct, raw_w));
                                    } else if r.total_points.is_finite()
                                        && r.total_points > 0.0
                                        && r.total_points <= 1e12
                                    {
                                        // Bound points to a finite sane ceiling to prevent f64 -> u128 saturation overflow.
                                        let w = (r.total_points * 100.0).round() as u128;
                                        if w > 0 {
                                            usage_weights.push((acct, w));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            let (burn_raw, staker_raw, node_payouts, usage_payouts) = compute_twap_buyback_split(
                acquired_raw,
                bb.burn_bps,
                bb.staker_bps,
                bb.node_bps,
                bb.usage_bps,
                has_stakers,
                &active_node_weights,
                &usage_weights,
            );

            let mut ops: Vec<HiveOperation> = Vec::new();
            if burn_raw > 0 {
                let payload = json!({
                    "op": "token.burn",
                    "symbol": bb.token,
                    "amount": burn_raw.to_string(),
                });
                ops.push(HiveOperation::CustomJson {
                    required_auths: vec![st.account.clone()],
                    required_posting_auths: vec![],
                    id: PROTOCOL_ID.to_string(),
                    json: payload.to_string(),
                });
            }
            if staker_raw > 0 {
                let payload = json!({
                    "op": "token.distribute_stakers",
                    "symbol": bb.token,
                    "amount": staker_raw.to_string(),
                    "memo": "HiveSwap TWAP buyback staker yield",
                });
                ops.push(HiveOperation::CustomJson {
                    required_auths: vec![st.account.clone()],
                    required_posting_auths: vec![],
                    id: PROTOCOL_ID.to_string(),
                    json: payload.to_string(),
                });
            }
            let use_batch_transfers = status.synced_block >= BATCH_TOKEN_OPS_ACTIVATION_BLOCK
                && head_block >= BATCH_TOKEN_OPS_ACTIVATION_BLOCK;
            for payload in build_payout_transfer_payloads(
                &bb.token,
                &node_payouts,
                "HiveSwap verified node reward",
                use_batch_transfers,
            ) {
                ops.push(HiveOperation::CustomJson {
                    required_auths: vec![st.account.clone()],
                    required_posting_auths: vec![],
                    id: PROTOCOL_ID.to_string(),
                    json: payload,
                });
            }
            for payload in build_payout_transfer_payloads(
                &bb.token,
                &usage_payouts,
                "HiveSwap points usage reward",
                use_batch_transfers,
            ) {
                ops.push(HiveOperation::CustomJson {
                    required_auths: vec![st.account.clone()],
                    required_posting_auths: vec![],
                    id: PROTOCOL_ID.to_string(),
                    json: payload,
                });
            }

            if !ops.is_empty() {
                if st.dry_run {
                    info!(
                        token = %bb.token,
                        burn_raw,
                        staker_raw,
                        nodes_paid = node_payouts.len(),
                        usage_paid = usage_payouts.len(),
                        "[DRY-RUN] would distribute/burn TWAP buyback tokens"
                    );
                } else if let Some(key) = st.active_key.as_ref() {
                    *st.last_dist_attempt_unix.write().await = now;
                    // Hive L1 caps every account at 5 `custom_json` ops per block (`HIVE_CUSTOM_OP_BLOCK_LIMIT`).
                    // Send <= 5 ops per tx and pause 4s (>1 Hive block) between chunks.
                    let chunks: Vec<&[HiveOperation]> = ops.chunks(MAX_OPS_PER_DIST_TX).collect();
                    let total_chunks = chunks.len();
                    let mut succeeded_chunks = 0usize;
                    for (idx, chunk) in chunks.into_iter().enumerate() {
                        if idx > 0 {
                            tokio::time::sleep(Duration::from_secs(DIST_CHUNK_SLEEP_SECS)).await;
                        }
                        let mut res = st.hive.broadcast_ops(chunk, key).await;
                        // Retry once after an extra block sleep if a missed witness block left us in the same block.
                        if let Err(ref e) = res {
                            let msg = e.to_string();
                            if msg.contains("HIVE_CUSTOM_OP_BLOCK_LIMIT")
                                || msg.contains("already submitted")
                            {
                                tokio::time::sleep(Duration::from_secs(DIST_CHUNK_SLEEP_SECS))
                                    .await;
                                res = st.hive.broadcast_ops(chunk, key).await;
                            }
                        }
                        match res {
                            Ok(tx_id) => {
                                succeeded_chunks += 1;
                                info!(
                                    token = %bb.token,
                                    chunk = idx + 1,
                                    total_chunks,
                                    ops_count = chunk.len(),
                                    tx_id = %tx_id,
                                    "distributed & burned TWAP buyback batch"
                                );
                            }
                            Err(e) => {
                                warn!(
                                    token = %bb.token,
                                    chunk = idx + 1,
                                    total_chunks,
                                    error = %e,
                                    "TWAP buyback distribution batch error"
                                );
                                break;
                            }
                        }
                    }
                    if succeeded_chunks > 0 {
                        let _ = st.ledger.set_last_distribution_block(head_block);
                    }
                }
                return Ok(());
            }
            }
        }
    }

    // ── Step C: Auto-convert accumulated L1 HBD fees -> HIVE (bounded slice + median feed sanity check) ──
    let (hive_raw, hbd_raw) = st.hive.get_account_l1_balances(&st.account).await?;
    if convert_l1_hbd_to_hive(st, hbd_raw, now).await {
        return Ok(());
    }

    // ── Step C2: Auto-convert non-SWAP L2 fee tokens -> HIVE via best live solver quote ──
    let mut exclude_tokens = BTreeSet::new();
    exclude_tokens.insert(bb.token.to_ascii_uppercase());
    if sweep_l2_fee_tokens_to_hive(st, status, head_block, bal_map, &exclude_tokens, now).await {
        return Ok(());
    }

    // ── Step D: Periodic 1% TWAP Buyback Claim against cheapest Ask ──
    let last_ts = st.ledger.last_buyback_unix()?;
    if now < last_ts.saturating_add(bb.interval_secs) {
        return Ok(());
    }
    let Some(slice_hive_raw) = compute_twap_slice_hive_raw(hive_raw, bb.pct_bps, bb.min_hive_raw)
    else {
        return Ok(());
    };

    let Ok(prec) = fetch_token_precision(st, &bb.token).await else {
        return Ok(());
    };
    let tok_scale = 10f64.powi(prec as i32);

    let active_min_order_hive = if status.synced_block >= UNIFIED_MIN_TRADE_ACTIVATION_BLOCK {
        MIN_ORDER_HIVE_V2_RAW
    } else {
        DEFAULT_MIN_FILL_HIVE
    };
    // Pick cheapest strictly claimable open Ask order not owned by this account whose min_fill fits our slice
    let mut best: Option<(&OrderRecord, u128, f64)> = None;
    for ord in &orders_resp.orders {
        if ord.seller == st.account {
            continue;
        }
        let Some(rem_hive) =
            claimable_ask_rem_hive(ord, head_block, active_min_order_hive, slice_hive_raw)
        else {
            continue;
        };
        let price_hive =
            ((ord.want_hive as f64) / 1_000.0) / ((ord.sell_total as f64) / tok_scale);
        if !price_hive.is_finite() || price_hive <= 0.0 {
            continue;
        }
        if best.map_or(true, |(_, _, bp)| price_hive < bp) {
            best = Some((ord, rem_hive, price_hive));
        }
    }

    let Some((best_ord, best_rem_hive, best_price_hive)) = best else {
        return Ok(());
    };

    // Robust multi-candle anti-spike guard: fetch up to 24 recent 1h candles and anchor to the
    // median close (or min of 2) so a single wash-trade candle cannot lift the buyback ceiling.
    // Fails closed if `max_premium_bps > 0` and no absolute `max_price_hive` ceiling is set.
    let mut max_allowed = bb.max_price_hive;
    if bb.max_premium_bps > 0 {
        let mut candle_ref: Option<f64> = None;
        if let Ok(resp) = st
            .rpc_client
            .get(format!(
                "{}/v1/markets/{}/candles?interval=1h&limit=24",
                st.hivedex_rpc_url, bb.token
            ))
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(parsed) = resp.json::<CandlesResp>().await {
                    candle_ref = compute_buyback_candle_reference(
                        &parsed.candles,
                        status.synced_block,
                        prec,
                    );
                }
            }
        }
        if let Some(ref_close) = candle_ref {
            let candle_cap = ref_close * (1.0 + (bb.max_premium_bps as f64) / 10_000.0);
            max_allowed = Some(match max_allowed {
                Some(abs_cap) => abs_cap.min(candle_cap),
                None => candle_cap,
            });
        } else if max_allowed.is_none() {
            warn!(
                token = %bb.token,
                "skipping TWAP buyback: insufficient fresh/liquid 1h candles (>= 4 within 24h, newest <= 3h, >= 1.000 HIVE vol) and no absolute MM_BUYBACK_MAX_PRICE_HIVE set"
            );
            return Ok(());
        }
    }
    if let Some(cap) = max_allowed {
        if best_price_hive > cap {
            warn!(
                token = %bb.token,
                best_price_hive,
                max_allowed = cap,
                "skipping TWAP buyback: cheapest Ask exceeds anti-spike / absolute ceiling"
            );
            return Ok(());
        }
    }

    let min_req = best_ord.min_fill_hive.max(active_min_order_hive);
    let buy_hive = slice_hive_raw.min(best_rem_hive);
    if buy_hive < min_req {
        return Ok(());
    }
    let lock_fee = required_claim_burn_for_block(buy_hive, status.synced_block)?;
    if hive_raw < buy_hive.saturating_add(lock_fee) {
        return Ok(());
    }
    let today = format_utc_date(now);
    let commit_hive = buy_hive.saturating_add(lock_fee);
    if bb.daily_cap_hive_raw > 0
        && st
            .ledger
            .buyback_daily_spent_hive(&today)?
            .saturating_add(commit_hive)
            > bb.daily_cap_hive_raw
    {
        warn!(token = %bb.token, "skipping TWAP buyback: daily buyback HIVE cap reached");
        return Ok(());
    }

    let memo = format!("hivedex:claim:{}:{buy_hive}", best_ord.order_id);
    if st.dry_run {
        info!(
            token = %bb.token,
            order_id = best_ord.order_id,
            buy_hive = %format_hive_l1(buy_hive),
            lock_fee = %format_hive_l1(lock_fee),
            "[DRY-RUN] would open TWAP buyback claim"
        );
        return Ok(());
    }

    if let Some(key) = st.active_key.as_ref() {
        let op = HiveOperation::Transfer {
            from: st.account.clone(),
            to: CLAIM_FEE_ACCOUNT.to_string(),
            amount_hive_raw: lock_fee,
            memo,
        };
        // Atomically pre-commit BOTH the buyback interval AND the daily HIVE commitment BEFORE
        // broadcast so a crash or BroadcastOutcomeUnknown never drops daily-cap accounting.
        st.ledger
            .begin_buyback_claim_open_pending(&today, now, commit_hive)?;
        let tx_id = match st.hive.broadcast_ops(&[op], key).await {
            Ok(tx_id) => tx_id,
            Err(e) if e.is::<BroadcastOutcomeUnknown>() => {
                // The claim may have opened on-chain: keep daily spend committed conservatively.
                return Err(e);
            }
            Err(e) => {
                // Definitive non-send rejection: roll back daily spend while keeping cooldown.
                let _ = st.ledger.rollback_buyback_spend(&today, commit_hive);
                return Err(e);
            }
        };
        info!(
            token = %bb.token,
            order_id = best_ord.order_id,
            buy_hive = %format_hive_l1(buy_hive),
            lock_fee = %format_hive_l1(lock_fee),
            tx_id = %tx_id,
            "opened periodic TWAP buyback claim on Hive L1"
        );
    }

    Ok(())
}

/// Settle intent fills left `pending:*` once their transaction has expired: confirm those whose
/// transfer is in L1 history, release the pre-committed spend of those whose transfer is not.
async fn reconcile_pending_intent_fills(st: &Arc<SharedState>) {
    let pending = match st.ledger.pending_intent_fills() {
        Ok(p) => p,
        Err(e) => {
            warn!(error = %e, "failed to read pending intent fills");
            return;
        }
    };
    let now = now_unix_secs();
    for p in pending.iter().filter(|p| p.ready(now)) {
        let memo = format!("hivedex:fill_intent:{}", p.intent_id);
        let settled = match st
            .hive
            .sent_transfer_since(&st.account, &p.seller, &[&memo], p.since_unix)
            .await
        {
            SentTransfer::Found(tx_id) => st
                .ledger
                .finalize_intent_fill(p.intent_id, &tx_id)
                .map(|_| "confirmed on L1"),
            SentTransfer::Absent => st
                .ledger
                .release_pending_intent_fill(p)
                .map(|released| if released { "not on L1; spend released" } else { "already settled" }),
            SentTransfer::Unknown => continue,
        };
        match settled {
            Ok(outcome) => info!(
                intent_id = p.intent_id,
                token = %p.token,
                amount = %format_hive_l1(p.hive_spent_raw),
                outcome,
                "settled pending intent fill"
            ),
            Err(e) => warn!(intent_id = p.intent_id, error = %e, "pending intent fill not settled yet"),
        }
    }
}

async fn poll_once(st: &Arc<SharedState>) -> Result<()> {
    hot_reload_toml_if_changed(st).await;

    let status: StatusResp = st
        .rpc_client
        .get(format!("{}/v1/status", st.hivedex_rpc_url))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

    if status.blocks_behind > 10 {
        warn!(
            blocks_behind = status.blocks_behind,
            "pausing MM fill loop: indexer behind LIB"
        );
        return Ok(());
    }

    let now = now_unix_secs();
    let today = now_utc_date();

    sync_auto_listed_markets(st, now).await;
    sync_market_funding_and_fills(st, now).await;
    refund_unmatched_fills(st, &status, now).await;
    reconcile_pending_intent_fills(st).await;
    reconcile_pending_profit_split(st).await;

    // Fetch live Hive L1 `head_block_number` (CRITICAL: LIB trails head by ~15-21 blocks!).
    let head_block = match st.hive.get_dynamic_global_properties().await {
        Ok(dgp) => dgp.head_block_number.max(status.synced_block),
        Err(e) => {
            warn!(error = %e, "pausing MM tick: unable to fetch Hive L1 head_block_number");
            return Ok(());
        }
    };

    // Fetch operator's liquid balances once per tick
    let bal_map: BTreeMap<String, String> = match st
        .rpc_client
        .get(format!("{}/v1/balances/{}", st.hivedex_rpc_url, st.account))
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r
            .json::<BalancesResp>()
            .await
            .map(|b| b.balances)
            .unwrap_or_default(),
        _ => BTreeMap::new(),
    };

    // 1. Recompute 10-level Avellaneda-Stoikov + Velocity/Volatility Ladder for every configured market
    if st.curve_enabled {
        let market_list: Vec<ResolvedMarketConfig> =
            st.markets.read().await.values().cloned().collect();
        let mut next_ladders = BTreeMap::new();

        for cfg in &market_list {
            let token_rec_opt = fetch_token_record(st, &cfg.symbol).await.ok();
            let prec = if let Some(ref tr) = token_rec_opt {
                tr.precision
            } else {
                let Ok(p) = fetch_token_precision(st, &cfg.symbol).await else {
                    continue;
                };
                p
            };
            let mut tok_st = st
                .ledger
                .load_or_init_token_state(&cfg.symbol, cfg.initial_price_hive)?;
            let eff_cfg = effective_market_config(cfg, &tok_st);
            // Prune flow samples older than 1 hour
            tok_st
                .recent_flows
                .retain(|f| f.ts_unix >= now.saturating_sub(3_600));

            let rem_budget = eff_cfg
                .hive_budget_raw
                .saturating_sub(tok_st.net_hive_spent_raw);
            let circ_supply_raw = token_rec_opt.as_ref().map(|tr| tr.supply).unwrap_or(0);

            // Block-by-block HP Launch adaptive floor (acts as a floor, never overwrites upward market discovery)
            let mut price_floor = eff_cfg.min_price_hive;
            if eff_cfg.hp_adaptive_floor {
                if let Some(ref tr) = token_rec_opt {
                    if let Some(ref hp) = tr.hp_launch {
                        // Record at most 1 snapshot every 15 minutes; prune older than 7 days
                        let should_sample = tok_st
                            .hp_vests_samples
                            .last()
                            .map_or(true, |(ts, _)| now >= ts.saturating_add(900));
                        if should_sample {
                            tok_st.hp_vests_samples.push((now, hp.total_delegated_vests));
                            tok_st
                                .hp_vests_samples
                                .retain(|(ts, _)| *ts >= now.saturating_sub(7 * 86_400));
                            let _ = st.ledger.save_token_state(&eff_cfg.symbol, &tok_st);
                        }
                        // Use rolling minimum over recent samples (min with current live vests) so 1-block flash HP cannot spike bids
                        let rolling_min_vests = tok_st
                            .hp_vests_samples
                            .iter()
                            .map(|(_, v)| *v)
                            .min()
                            .unwrap_or(hp.total_delegated_vests)
                            .min(hp.total_delegated_vests);
                        let hpm = get_cached_hive_per_mvests(st, now).await;
                        let hp_floor = compute_hp_adaptive_fair_price_with_vests(
                            &eff_cfg,
                            hp,
                            rolling_min_vests,
                            tr.supply,
                            tr.precision,
                            rem_budget,
                            hpm,
                        );
                        price_floor = price_floor.max(hp_floor);
                    }
                }
            }

            // Fetch recent 5m candles (short-term volatility) and 1h candles (24h volume-gated VWAP anchor)
            let candle_closes: Vec<f64> = match st
                .rpc_client
                .get(format!(
                    "{}/v1/markets/{}/candles?interval=5m&limit=12",
                    st.hivedex_rpc_url, cfg.symbol
                ))
                .send()
                .await
            {
                Ok(r) if r.status().is_success() => r
                    .json::<CandlesResp>()
                    .await
                    .map(|cr| cr.candles.into_iter().map(|c| c.close).collect())
                    .unwrap_or_default(),
                _ => vec![],
            };
            let hourly_candles: Vec<CandleRecord> = match st
                .rpc_client
                .get(format!(
                    "{}/v1/markets/{}/candles?interval=1h&limit=24",
                    st.hivedex_rpc_url, cfg.symbol
                ))
                .send()
                .await
            {
                Ok(r) if r.status().is_success() => r
                    .json::<CandlesResp>()
                    .await
                    .map(|cr| cr.candles)
                    .unwrap_or_default(),
                _ => vec![],
            };

            let prev_fair = tok_st.fair_price_hive;
            let next_fair = blend_fair_with_market_candles(
                prev_fair,
                price_floor,
                &hourly_candles,
                status.synced_block,
                rem_budget,
                circ_supply_raw,
                prec,
                eff_cfg.max_price_hive,
                fair_step_limit(tok_st.fair_stepped_block, status.synced_block),
            );
            if next_fair != prev_fair {
                tok_st.fair_stepped_block = status.synced_block;
            }
            tok_st.fair_price_hive = next_fair;
            if prev_fair > 0.0 && ((next_fair - prev_fair).abs() / prev_fair) >= 0.005 {
                let _ = st.ledger.save_token_state(&eff_cfg.symbol, &tok_st);
            }

            let liquid_raw: u128 = bal_map
                .get(&cfg.symbol)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);

            // Fetch open sell orders for this token to check external best ask, and fetch our own
            // open sell orders directly via `seller=` so deep books (>200 asks) never hide our inventory.
            let orders_resp: OrdersResp = match st
                .rpc_client
                .get(format!(
                    "{}/v1/orders?token={}&status=open&limit=500",
                    st.hivedex_rpc_url, cfg.symbol
                ))
                .send()
                .await
            {
                Ok(r) if r.status().is_success() => r.json().await.unwrap_or(OrdersResp {
                    orders: vec![],
                    active_claims: vec![],
                }),
                _ => OrdersResp {
                    orders: vec![],
                    active_claims: vec![],
                },
            };
            let my_orders_resp: Option<OrdersResp> = match st
                .rpc_client
                .get(format!(
                    "{}/v1/orders?token={}&seller={}&status=open&limit=500",
                    st.hivedex_rpc_url, cfg.symbol, st.account
                ))
                .send()
                .await
            {
                Ok(r) if r.status().is_success() => r.json().await.ok(),
                _ => None,
            };
            let tok_scale = 10f64.powi(prec as i32);
            let min_ask_hive_raw = if status.synced_block >= UNIFIED_MIN_TRADE_ACTIVATION_BLOCK {
                MIN_ORDER_HIVE_V2_RAW
            } else {
                DEFAULT_MIN_FILL_HIVE
            };
            let best_external_ask_hive = orders_resp
                .orders
                .iter()
                .filter(|o| {
                    o.seller != st.account
                        && claimable_ask_rem_hive(
                            o,
                            head_block,
                            min_ask_hive_raw,
                            eff_cfg.max_single_buy_hive_raw,
                        )
                        .is_some()
                })
                .map(|o| ((o.want_hive as f64) / 1_000.0) / ((o.sell_total as f64) / tok_scale))
                .filter(|p| p.is_finite() && *p > 0.0)
                .fold(None::<f64>, |acc, p| Some(acc.map_or(p, |m| m.min(p))));

            let my_orders: Vec<OrderRecord> = my_orders_resp
                .map(|r| r.orders)
                .unwrap_or(orders_resp.orders)
                .into_iter()
                .filter(|o| o.seller == st.account)
                .collect();
            let locked_in_asks: u128 = my_orders.iter().map(|o| o.sell_available).sum();
            let total_tok_inv = liquid_raw.saturating_add(locked_in_asks);

            let candle_anchor_hive =
                compute_candle_market_anchor(&hourly_candles, status.synced_block);
            let market_ask_floor_hive = match (candle_anchor_hive, best_external_ask_hive) {
                (Some(anchor), Some(ext)) => Some(anchor.min(ext)),
                (Some(anchor), None) => Some(anchor),
                _ => None,
            };

            let plan = build_market_ladder_with_context(
                &eff_cfg,
                &tok_st,
                prec,
                total_tok_inv,
                &candle_closes,
                now,
                min_ask_hive_raw,
                best_external_ask_hive,
                market_ask_floor_hive,
            );
            next_ladders.insert(eff_cfg.symbol.clone(), plan.clone());

            // Reconcile 10-level Ask Ladder on the HiveDEX Order Book (smart drift-threshold repricing)
            if let Err(e) = reconcile_ask_ladder(
                st,
                &eff_cfg,
                &plan,
                prec,
                liquid_raw,
                status.synced_block,
                head_block,
                &my_orders,
            )
            .await
            {
                warn!(token = %cfg.symbol, error = %e, "ask ladder reconciliation error");
            }
        }
        *st.live_ladders.write().await = next_ladders;
    }

    // 1b. Optional periodic TWAP Buyback & 75/10/10/5 Distribution Engine (e.g. @hive-swap-fees -> SWAP)
    if let Some(ref bb) = st.buyback {
        if let Err(e) = run_buyback_tick(st, bb, &status, head_block, &bal_map, now).await {
            warn!(token = %bb.token, error = %e, "TWAP buyback tick error");
        }
    }

    // 1c. Optional Fee-Sweeper & HIVE Forwarding Engine (e.g. @crypt0gnome-fees -> HIVE -> @crypt0gnome)
    if let Some(ref fs) = st.fee_sweeper {
        if let Err(e) = run_fee_sweeper_tick(st, fs, &status, head_block, &bal_map, now).await {
            warn!(forward_to = %fs.forward_to, error = %e, "fee-sweeper tick error");
        }
    }

    // 1d. Optional 3-Way Realized MM Profit Split (originating-market compound / buyback / operator fees)
    if let Some(ref ps) = st.profit_split {
        if let Err(e) = run_profit_split_tick(st, ps, now).await {
            warn!(error = %e, "MM profit split tick error");
        }
    }

    // Pure buyback / fee-sweeper bots (no curve & no limit bids) never act as sell-intent solvers.
    if !st.curve_enabled && !st.limit_bids_enabled {
        return Ok(());
    }

    // 2. Fill open 1-click sell intents designated to this solver. Query each allowed token separately at the
    //    API max (200) so a flood of dust intents on one token cannot push real intents out of the window.
    let token_filters: Vec<Option<String>> = if st.allow_all_tokens {
        vec![None]
    } else {
        let mut syms = st.allowed_tokens.read().await.clone();
        syms.extend(st.markets.read().await.keys().cloned());
        syms.into_iter().map(Some).collect()
    };
    let mut open_intents: Vec<IntentRecord> = Vec::new();
    for tok in &token_filters {
        let mut cursor: Option<(u64, u64)> = None;
        for _page in 0..10 {
            let mut intents_url = format!(
                "{}/v1/intents?solver={}&status=open&limit=200",
                st.hivedex_rpc_url, st.account
            );
            if let Some(sym) = tok {
                intents_url.push_str(&format!("&token={sym}"));
            }
            if let Some((after_exp, after_iid)) = cursor {
                intents_url.push_str(&format!(
                    "&after_expiry_block={after_exp}&after_intent_id={after_iid}"
                ));
            }
            let resp: Result<IntentsResp> = async {
                Ok(st
                    .rpc_client
                    .get(&intents_url)
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?)
            }
            .await;
            match resp {
                Ok(r) => {
                    let count = r.intents.len();
                    let next_cursor = r
                        .intents
                        .last()
                        .map(|last| (last.expiry_block, last.intent_id));
                    open_intents.extend(r.intents);
                    if count < 200 {
                        break;
                    }
                    cursor = next_cursor;
                }
                Err(e) => {
                    warn!(token = ?tok, error = %e, "failed to fetch open solver intents");
                    break;
                }
            }
        }
    }

    // Track tokens that already filled 1 strategy-ladder intent this tick so the ladder/skew/circuit breaker recomputes before another fill.
    let mut filled_strategy_tokens: BTreeSet<String> = BTreeSet::new();

    for intent in open_intents {
        if !is_token_allowed(st, &intent.token).await {
            continue;
        }
        if st.ledger.is_intent_paid(intent.intent_id)? {
            continue;
        }
        // CRITICAL (C1): Verify expiry against live Hive L1 `head_block` (+25 blocks safety margin), NOT LIB!
        if intent.expiry_block < head_block.saturating_add(25) {
            warn!(
                intent_id = intent.intent_id,
                expiry_block = intent.expiry_block,
                head_block,
                "skipping intent: too close to or past Hive L1 head expiry"
            );
            continue;
        }

        // Subtract protocol (0.25%) + optional partner (0..0.75%) fees deducted on-chain before pricing our bid!
        let proto_fee = compute_bps_ceil(intent.sell_amount, PROTOCOL_TRADE_FEE_BPS)
            .unwrap_or(0)
            .min(intent.sell_amount.saturating_sub(1));
        let rem_after_proto = intent.sell_amount.saturating_sub(proto_fee);
        let partner_bps = intent.fee_bps.min(MAX_PARTNER_FEE_BPS);
        let partner_fee = if intent.fee_to.is_some() && partner_bps > 0 {
            compute_bps_ceil(intent.sell_amount, partner_bps)
                .unwrap_or(0)
                .min(rem_after_proto.saturating_sub(1))
        } else {
            0
        };
        let net_tokens_received = intent
            .sell_amount
            .saturating_sub(proto_fee)
            .saturating_sub(partner_fee);
        if net_tokens_received == 0 {
            continue;
        }

        let Some(matched) = compute_best_bid_match(st, &intent.token, net_tokens_received).await?
        else {
            warn!(
                intent_id = intent.intent_id,
                token = %intent.token,
                "skipping intent: outside bid ladder / Limit Buy depth"
            );
            continue;
        };
        if matched.used_strategy_ladder && filled_strategy_tokens.contains(&intent.token) {
            // Re-evaluate ladder, skew, spread & circuit breaker on the next 3s tick.
            continue;
        }
        let quoted_hive_raw: u128 = matched.quote.hive_out_raw.parse().unwrap_or(0);
        let ladder_only = matched.used_strategy_ladder && matched.custom_consumptions.is_empty();
        if max_payable_hive_raw(quoted_hive_raw, ladder_only) < intent.min_hive {
            warn!(
                intent_id = intent.intent_id,
                min_hive = intent.min_hive,
                live_bid = quoted_hive_raw,
                "skipping intent: min_hive exceeds live bid"
            );
            continue;
        }

        // Enforce global daily HIVE cap
        let spent_global = st.ledger.daily_spent_hive(&today)?;
        if st.global_daily_cap_hive_raw > 0
            && spent_global.saturating_add(intent.min_hive) > st.global_daily_cap_hive_raw
        {
            warn!(
                intent_id = intent.intent_id,
                token = %intent.token,
                spent_global = %format_hive_l1(spent_global),
                cap = %format_hive_l1(st.global_daily_cap_hive_raw),
                intent_min_hive = %format_hive_l1(intent.min_hive),
                "global daily HIVE cap reached"
            );
            continue;
        }

        // Enforce strict per-token isolated budget & daily cap & circuit breaker
        let mcfg_opt = st.markets.read().await.get(&intent.token).cloned();
        let mut updated_tok_state: Option<TokenMarketState> = None;
        if let Some(ref base_mcfg) = mcfg_opt {
            let mut tok_st = st
                .ledger
                .load_or_init_token_state(&intent.token, base_mcfg.initial_price_hive)?;
            let mcfg = effective_market_config(base_mcfg, &tok_st);
            if matched.used_strategy_ladder {
                if tok_st.circuit_breaker_until_unix > now {
                    warn!(
                        intent_id = intent.intent_id,
                        token = %intent.token,
                        "circuit breaker active; holding buy"
                    );
                    continue;
                }
                if tok_st.net_hive_spent_raw.saturating_add(intent.min_hive) > mcfg.hive_budget_raw
                {
                    warn!(
                        intent_id = intent.intent_id,
                        token = %intent.token,
                        "per-token HIVE budget exhausted; holding buy"
                    );
                    continue;
                }
                let tok_daily = st.ledger.token_daily_spent_hive(&intent.token, &today)?;
                if mcfg.daily_buy_cap_hive_raw > 0
                    && tok_daily.saturating_add(intent.min_hive) > mcfg.daily_buy_cap_hive_raw
                {
                    warn!(
                        intent_id = intent.intent_id,
                        token = %intent.token,
                        spent_token = %format_hive_l1(tok_daily),
                        cap = %format_hive_l1(mcfg.daily_buy_cap_hive_raw),
                        intent_min_hive = %format_hive_l1(intent.min_hive),
                        "per-token daily cap reached"
                    );
                    continue;
                }
            }

            // Only charge strategy budget/flow & adjust strategy fair price when the fill actually
            // hit the strategy ladder (never let custom Limit Bids eat strategy budgets).
            if matched.used_strategy_ladder {
                tok_st.net_hive_spent_raw =
                    tok_st.net_hive_spent_raw.saturating_add(intent.min_hive);
                tok_st.recent_flows.push(FlowSample {
                    ts_unix: now,
                    is_sell_into_bot: true,
                    hive_raw: intent.min_hive,
                });
                tok_st
                    .recent_flows
                    .retain(|f| f.ts_unix >= now.saturating_sub(3_600));

                // Compute actual executed unit price; a sell INTO the bot may move fair_price_hive
                // downward, never upward, and has no minimum dust alpha floor.
                let tok_prec = fetch_token_precision(st, &intent.token).await.unwrap_or(3);
                let net_tok_whole = (net_tokens_received as f64) / 10f64.powi(tok_prec as i32);
                let exec_price = if net_tok_whole > 0.0 && net_tok_whole.is_finite() {
                    ((intent.min_hive as f64) / 1_000.0) / net_tok_whole
                } else {
                    0.0
                };
                if exec_price > 0.0 && exec_price.is_finite() && exec_price < tok_st.fair_price_hive
                {
                    let ref_vol = ((mcfg.hive_budget_raw as f64) * 0.25).max(10_000.0);
                    let alpha = ((intent.min_hive as f64) / ref_vol).clamp(0.0, 0.30);
                    let mut next_fair =
                        (tok_st.fair_price_hive * (1.0 - alpha)) + (exec_price * alpha);
                    next_fair = next_fair.max(mcfg.min_price_hive).max(1e-12);
                    if mcfg.max_price_hive > 0.0 {
                        next_fair = next_fair.min(mcfg.max_price_hive);
                    }
                    tok_st.fair_price_hive = next_fair;
                }
                let recent_15m =
                    rolling_sell_flow_hive(&tok_st.recent_flows, now, mcfg.velocity_window_secs);
                if mcfg.circuit_breaker_15m_hive_raw > 0
                    && recent_15m >= mcfg.circuit_breaker_15m_hive_raw
                {
                    tok_st.circuit_breaker_until_unix = now + mcfg.circuit_cooldown_secs;
                    warn!(
                        token = %intent.token,
                        cooldown_secs = mcfg.circuit_cooldown_secs,
                        "15m sell velocity circuit breaker tripped; pausing buys for cooldown"
                    );
                }
                updated_tok_state = Some(tok_st);
            }
        }

        let memo = format!("hivedex:fill_intent:{}", intent.intent_id);
        match st
            .hive
            .find_sent_transfer_by_memo(&st.account, &intent.seller, &[&memo], 500)
            .await
        {
            Ok(Some(existing_tx)) => {
                // Account for the recovered L1 transfer atomically (daily caps, budget/flow/CB, custom bids).
                st.ledger.record_intent_fill_atomic(&IntentFillCommit {
                    intent_id: intent.intent_id,
                    tx_id: &existing_tx,
                    token: &intent.token,
                    utc_date: &today,
                    hive_spent_raw: intent.min_hive,
                    custom_bid_consumptions: &matched.custom_consumptions,
                    updated_token_state: updated_tok_state.as_ref(),
                })?;
                if matched.used_strategy_ladder {
                    filled_strategy_tokens.insert(intent.token.clone());
                }
                continue;
            }
            Ok(None) => {}
            Err(e) => {
                warn!(intent_id = intent.intent_id, error = %e, "skipping intent: L1 history check failed");
                continue;
            }
        }

        if st.dry_run {
            info!(
                intent_id = intent.intent_id,
                seller = %intent.seller,
                token = %intent.token,
                source = %matched.quote.source,
                amount = %format_hive_l1(intent.min_hive),
                "[DRY-RUN] would fill intent"
            );
            continue;
        }

        let Some(key) = st.active_key.as_ref() else {
            continue;
        };

        info!(
            intent_id = intent.intent_id,
            seller = %intent.seller,
            token = %intent.token,
            source = %matched.quote.source,
            amount = %format_hive_l1(intent.min_hive),
            "broadcasting native L1 HIVE fill_intent transfer"
        );

        // Atomically pre-commit pending marker + daily caps + per-token budget/flow/circuit-breaker
        // + custom Limit Bid consumption BEFORE L1 broadcast so crash or BroadcastOutcomeUnknown
        // can never double-pay or bypass risk caps.
        let pending_marker = intent_pending_marker(
            now_unix_secs(),
            &today,
            &intent.token,
            intent.min_hive,
            updated_tok_state.is_some(),
            &intent.seller,
        );
        let rollback_snap = st.ledger.begin_intent_fill_pending(&IntentFillCommit {
            intent_id: intent.intent_id,
            tx_id: &pending_marker,
            token: &intent.token,
            utc_date: &today,
            hive_spent_raw: intent.min_hive,
            custom_bid_consumptions: &matched.custom_consumptions,
            updated_token_state: updated_tok_state.as_ref(),
        })?;
        let op = HiveOperation::Transfer {
            from: st.account.clone(),
            to: intent.seller.clone(),
            amount_hive_raw: intent.min_hive,
            memo,
        };
        // Same margin as the check above, re-applied to the head the transaction is built from:
        // earlier work in this tick may have taken many blocks.
        let latest_head = intent.expiry_block.saturating_sub(25);
        let tx_id = match st.hive.broadcast_ops_before(&[op], key, Some(latest_head)).await {
            Ok(tx_id) => {
                st.ledger.finalize_intent_fill(intent.intent_id, &tx_id)?;
                tx_id
            }
            Err(e) if e.is::<BroadcastOutcomeUnknown>() => {
                // The transfer may have been relayed: keep the pre-committed pending marker and
                // all daily-cap / budget / flow / circuit-breaker / custom-bid mutations intact
                // until `reconcile_pending_intent_fills` settles it.
                warn!(
                    intent_id = intent.intent_id,
                    error = %e,
                    "fill_intent broadcast outcome unknown; keeping pre-committed spend & pending marker"
                );
                if matched.used_strategy_ladder {
                    filled_strategy_tokens.insert(intent.token.clone());
                }
                continue;
            }
            Err(e) => {
                // Nothing was signed; roll back pending marker and spend/state.
                if let Err(rb_err) = st.ledger.rollback_intent_fill_pending(&rollback_snap) {
                    error!(
                        intent_id = intent.intent_id,
                        error = %rb_err,
                        "failed to roll back pending intent fill after definitive broadcast error"
                    );
                }
                warn!(intent_id = intent.intent_id, error = %e, "fill_intent transfer not signed; rolled back pending commit");
                continue;
            }
        };

        if matched.used_strategy_ladder {
            filled_strategy_tokens.insert(intent.token.clone());
        }
        info!(
            intent_id = intent.intent_id,
            tx_id = %tx_id,
            "filled sell intent on Hive L1"
        );
    }

    Ok(())
}

/// Load the operator's Hive Active WIF private key from `MM_ACTIVE_KEY_FILE` (preferred, enforced
/// `0400`/`0600` on Unix) or fall back to `MM_ACTIVE_KEY`.
fn load_active_key(key_file: Option<&std::path::Path>, key_env: &str) -> Result<HivePrivateKey> {
    if let Some(path) = key_file.filter(|p| !p.as_os_str().is_empty()) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(path)
                .with_context(|| format!("cannot stat MM_ACTIVE_KEY_FILE {}", path.display()))?;
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                bail!(
                    "MM_ACTIVE_KEY_FILE {} has overly broad permissions ({:04o}); run `chmod 0400` or `0600`",
                    path.display(),
                    mode
                );
            }
        }
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read MM_ACTIVE_KEY_FILE {}", path.display()))?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!("MM_ACTIVE_KEY_FILE {} is empty", path.display());
        }
        return HivePrivateKey::from_wif(trimmed)
            .with_context(|| format!("invalid WIF in MM_ACTIVE_KEY_FILE {}", path.display()));
    }
    if key_env.trim().is_empty() {
        bail!("MM_ACTIVE_KEY_FILE or MM_ACTIVE_KEY is required unless MM_DRY_RUN=true");
    }
    warn!("loading active key from MM_ACTIVE_KEY env var; prefer MM_ACTIVE_KEY_FILE (0400 secret file)");
    HivePrivateKey::from_wif(key_env).context("invalid MM_ACTIVE_KEY")
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "hivedex_mm=info".into()),
        )
        .init();

    let args = Args::parse();

    let account = AccountName::parse(&args.account.trim().to_ascii_lowercase())
        .map_err(|e| anyhow::anyhow!("invalid MM_ACCOUNT: {e}"))?
        .as_str()
        .to_string();

    let global_max_single_raw = parse_decimal_to_raw(&args.max_single_buy_hive, 3)
        .map_err(|e| anyhow::anyhow!("invalid MM_MAX_SINGLE_BUY_HIVE: {e}"))?;
    let global_daily_cap_raw = parse_decimal_to_raw(&args.daily_buy_cap_hive, 3)
        .map_err(|e| anyhow::anyhow!("invalid MM_DAILY_BUY_CAP_HIVE: {e}"))?;
    let auto_seed_hive_raw = parse_decimal_to_raw(&args.auto_seed_hive, 3)
        .map_err(|e| anyhow::anyhow!("invalid MM_AUTO_SEED_HIVE: {e}"))?;

    let mut markets: BTreeMap<String, ResolvedMarketConfig> = BTreeMap::new();
    let mut toml_market_symbols: BTreeSet<String> = BTreeSet::new();
    let mut disabled_market_symbols: BTreeSet<String> = BTreeSet::new();
    let mut config_mtime = None;

    if let Some(ref cfg_path) = args.config {
        if cfg_path.exists() {
            let (enabled, disabled) = load_markets_from_toml_with_disabled(cfg_path)?;
            toml_market_symbols = enabled.keys().cloned().collect();
            disabled_market_symbols = disabled;
            markets = enabled;
            config_mtime = std::fs::metadata(cfg_path).ok().and_then(|m| m.modified().ok());
            info!(
                path = %cfg_path.display(),
                markets = markets.len(),
                disabled = disabled_market_symbols.len(),
                "loaded multi-token mm.toml"
            );
        }
    }

    // Backwards-compatible .env single-token fallback if no mm.toml markets loaded
    if markets.is_empty() && !args.token.trim().is_empty() {
        let vh: f64 = args.virtual_hive.trim().parse().unwrap_or(100.0);
        let vt: f64 = args.virtual_tokens.trim().parse().unwrap_or(100_000.0);
        let init_price = if vt > 0.0 { (vh / vt).max(1e-8) } else { 0.001 };
        let entry = MarketFileConfig {
            symbol: args.token.trim().to_ascii_uppercase(),
            enabled: true,
            initial_price_hive: init_price,
            hive_budget: args.virtual_hive.clone(),
            token_budget: args.order_sell_tokens.clone(),
            ladder_levels: Some(args.ladder_levels),
            min_spread_bps: Some(args.spread_bps),
            max_range_bps: Some(args.max_range_bps),
            max_spread_bps: Some(args.max_spread_bps),
            size_curve_power: Some(1.5),
            inventory_skew_bps: Some(args.inventory_skew_bps),
            reprice_drift_bps: Some(args.reprice_drift_bps),
            circuit_breaker_15m_hive: None,
            max_single_buy_hive: Some(args.max_single_buy_hive.clone()),
            daily_buy_cap_hive: Some(args.daily_buy_cap_hive.clone()),
            post_ask_ladder: args.order_sell_tokens.trim() != "0"
                && !args.order_sell_tokens.trim().is_empty(),
            post_bid_ladder: true,
            hp_adaptive_floor: false,
            hp_curation_apr_bps: None,
            hp_floor_discount_ratio: None,
            min_price_hive: None,
            max_price_hive: None,
        };
        let resolved = ResolvedMarketConfig::from_file_entry(&entry, &StrategyDefaults::default())?;
        markets.insert(resolved.symbol.clone(), resolved);
    }

    let mut static_allowed_tokens = BTreeSet::new();
    let mut allowed_tokens = BTreeSet::new();
    let mut allow_all_tokens = false;
    for sym in markets.keys() {
        allowed_tokens.insert(sym.clone());
    }
    for raw_tok in args.tokens.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if raw_tok == "*" {
            allow_all_tokens = true;
        } else {
            let sym = Symbol::parse(&raw_tok.to_ascii_uppercase())
                .map_err(|e| anyhow::anyhow!("invalid symbol in MM_TOKENS ({raw_tok}): {e}"))?;
            static_allowed_tokens.insert(sym.as_str().to_string());
            allowed_tokens.insert(sym.as_str().to_string());
        }
    }
    let mut fund_allowlist = BTreeSet::new();
    for raw_acct in args
        .fund_allowlist
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        if raw_acct == "*" || raw_acct.eq_ignore_ascii_case("any") || raw_acct.eq_ignore_ascii_case("public") {
            fund_allowlist.insert("*".to_string());
            continue;
        }
        let acct = AccountName::parse(raw_acct.trim_start_matches('@'))
            .map_err(|e| anyhow::anyhow!("invalid account in MM_FUND_ALLOWLIST ({raw_acct}): {e}"))?;
        fund_allowlist.insert(acct.as_str().to_string());
    }
    let buyback = if !args.buyback_token.trim().is_empty() {
        let sym = Symbol::parse(&args.buyback_token.trim().to_ascii_uppercase())
            .map_err(|e| anyhow::anyhow!("invalid MM_BUYBACK_TOKEN: {e}"))?
            .as_str()
            .to_string();
        let min_hive_raw = parse_decimal_to_raw(&args.buyback_min_hive, 3)
            .map_err(|e| anyhow::anyhow!("invalid MM_BUYBACK_MIN_HIVE: {e}"))?
            .max(MIN_ORDER_HIVE_V2_RAW);
        let max_price_hive = match args.buyback_max_price_hive.trim() {
            "" => None,
            raw => {
                let p: f64 = raw
                    .parse()
                    .map_err(|e| anyhow::anyhow!("invalid MM_BUYBACK_MAX_PRICE_HIVE: {e}"))?;
                if !p.is_finite() || p < 0.0 {
                    bail!("invalid MM_BUYBACK_MAX_PRICE_HIVE: must be a finite price >= 0");
                }
                (p > 0.0).then_some(p)
            }
        };
        let daily_cap_hive_raw = parse_decimal_to_raw(&args.buyback_daily_cap_hive, 3)
            .map_err(|e| anyhow::anyhow!("invalid MM_BUYBACK_DAILY_CAP_HIVE: {e}"))?;
        let min_dist_tokens_str = args.buyback_min_dist_tokens.trim().to_string();
        parse_decimal_to_raw(&min_dist_tokens_str, 8)
            .map_err(|e| anyhow::anyhow!("invalid MM_BUYBACK_MIN_DIST_TOKENS: {e}"))?;
        let dist_interval_blocks = (args.buyback_dist_interval_secs.max(60) / 3).max(20);
        Some(BuybackConfig {
            token: sym,
            interval_secs: args.buyback_interval_secs.max(30),
            pct_bps: args.buyback_pct_bps.clamp(10, 5_000),
            min_hive_raw,
            max_premium_bps: args.buyback_max_premium_bps.min(50_000),
            max_price_hive,
            daily_cap_hive_raw,
            burn_bps: args.buyback_burn_bps,
            staker_bps: args.buyback_staker_bps,
            node_bps: args.buyback_node_bps,
            usage_bps: args.buyback_usage_bps,
            points_url: args.buyback_points_url.trim().to_string(),
            dist_interval_blocks,
            min_dist_tokens_str,
        })
    } else {
        None
    };

    let fee_sweeper = if !args.fee_sweep_forward_to.trim().is_empty() {
        let raw_to = args.fee_sweep_forward_to.trim().trim_start_matches('@');
        let forward_to = if raw_to.contains('@') {
            let address = raw_to.to_ascii_lowercase();
            lightning::lnurlp_url(&address).context("invalid MM_FEE_SWEEP_FORWARD_TO")?;
            address
        } else {
            AccountName::parse(raw_to)
                .map_err(|e| anyhow::anyhow!("invalid MM_FEE_SWEEP_FORWARD_TO: {e}"))?
                .as_str()
                .to_string()
        };
        if forward_to == account {
            bail!("MM_FEE_SWEEP_FORWARD_TO cannot equal MM_ACCOUNT ({account})");
        }
        if buyback.is_some() {
            bail!("MM_FEE_SWEEP_FORWARD_TO and MM_BUYBACK_TOKEN cannot both be enabled on the same bot");
        }
        let min_forward_hive_raw = parse_decimal_to_raw(&args.fee_sweep_min_forward_hive, 3)
            .map_err(|e| anyhow::anyhow!("invalid MM_FEE_SWEEP_MIN_FORWARD_HIVE: {e}"))?
            .max(1);
        let reserve_hive_raw = parse_decimal_to_raw(&args.fee_sweep_reserve_hive, 3)
            .map_err(|e| anyhow::anyhow!("invalid MM_FEE_SWEEP_RESERVE_HIVE: {e}"))?;
        let mut exclude_tokens = BTreeSet::new();
        for raw_tok in args
            .fee_sweep_exclude_tokens
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            let sym = Symbol::parse(&raw_tok.to_ascii_uppercase())
                .map_err(|e| anyhow::anyhow!("invalid symbol in MM_FEE_SWEEP_EXCLUDE_TOKENS ({raw_tok}): {e}"))?;
            exclude_tokens.insert(sym.as_str().to_string());
        }
        Some(FeeSweeperConfig {
            forward_to,
            min_forward_hive_raw,
            reserve_hive_raw,
            forward_interval_secs: args.fee_sweep_forward_interval_secs.max(30),
            exclude_tokens,
        })
    } else {
        None
    };

    let profit_split = if args.profit_split_enabled {
        let total_bps = (args.profit_compound_bps as u32)
            + (args.profit_buyback_bps as u32)
            + (args.profit_operator_bps as u32);
        if total_bps != 10_000 {
            bail!(
                "MM_PROFIT_COMPOUND_BPS + MM_PROFIT_BUYBACK_BPS + MM_PROFIT_OPERATOR_BPS must equal 10000 (got {total_bps})"
            );
        }
        let buyback_account = if args.profit_buyback_bps > 0 {
            let acct = AccountName::parse(
                args.profit_buyback_account.trim().trim_start_matches('@'),
            )
            .map_err(|e| anyhow::anyhow!("invalid MM_PROFIT_BUYBACK_ACCOUNT: {e}"))?
            .as_str()
            .to_string();
            if acct == account {
                bail!("MM_PROFIT_BUYBACK_ACCOUNT cannot equal MM_ACCOUNT ({account})");
            }
            acct
        } else {
            String::new()
        };
        let operator_account = if args.profit_operator_bps > 0 {
            let acct = AccountName::parse(
                args.profit_operator_account.trim().trim_start_matches('@'),
            )
            .map_err(|e| anyhow::anyhow!("invalid MM_PROFIT_OPERATOR_ACCOUNT: {e}"))?
            .as_str()
            .to_string();
            if acct == account {
                bail!("MM_PROFIT_OPERATOR_ACCOUNT cannot equal MM_ACCOUNT ({account})");
            }
            acct
        } else {
            String::new()
        };
        let min_profit_hive_raw = parse_decimal_to_raw(&args.profit_min_hive, 3)
            .map_err(|e| anyhow::anyhow!("invalid MM_PROFIT_MIN_HIVE: {e}"))?
            .max(1);
        let reserve_hive_raw = parse_decimal_to_raw(&args.profit_reserve_hive, 3)
            .map_err(|e| anyhow::anyhow!("invalid MM_PROFIT_RESERVE_HIVE: {e}"))?;
        Some(ProfitSplitConfig {
            compound_bps: args.profit_compound_bps,
            buyback_account,
            buyback_bps: args.profit_buyback_bps,
            operator_account,
            operator_bps: args.profit_operator_bps,
            min_profit_hive_raw,
            reserve_hive_raw,
            interval_secs: args.profit_split_interval_secs.max(60),
        })
    } else {
        None
    };

    if !allow_all_tokens && allowed_tokens.is_empty() {
        if !args.curve_enabled && args.limit_bids_enabled {
            allow_all_tokens = true;
        } else if buyback.is_none() && fee_sweeper.is_none() {
            bail!("Configure MM_CONFIG (mm.toml), MM_TOKEN, MM_BUYBACK_TOKEN, MM_FEE_SWEEP_FORWARD_TO, or MM_LIMIT_BIDS_ENABLED=true");
        }
    }

    let active_key_file = (!args.active_key_file.trim().is_empty())
        .then(|| PathBuf::from(args.active_key_file.trim()));
    let active_key = if args.dry_run {
        None
    } else {
        Some(load_active_key(active_key_file.as_deref(), &args.active_key)?)
    };

    let nodes: Vec<String> = args
        .hive_api_nodes
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let hive = HiveBroadcaster::new(nodes)?;
    let ledger = Arc::new(MmLedger::open(&args.state_dir)?);
    let rpc_client = Client::builder()
        .timeout(Duration::from_secs(8))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("hivedex-mm/0.2")
        .build()?;

    let market_count = markets.len();
    let shared = Arc::new(SharedState {
        account: account.clone(),
        config_path: args.config,
        config_mtime: RwLock::new(config_mtime),
        markets: RwLock::new(markets),
        toml_market_symbols: RwLock::new(toml_market_symbols),
        disabled_market_symbols: RwLock::new(disabled_market_symbols),
        static_allowed_tokens,
        allowed_tokens: RwLock::new(allowed_tokens),
        allow_all_tokens,
        fund_allowlist,
        curve_enabled: args.curve_enabled,
        limit_bids_enabled: args.limit_bids_enabled,
        buyback,
        fee_sweeper,
        profit_split,
        dry_run: args.dry_run,
        auto_list_new_tokens: args.auto_list_new_tokens,
        auto_seed_hive_raw,
        auto_refund_failed_fills: args.auto_refund_failed_fills,
        solver_url: args.solver_url.trim().trim_end_matches('/').to_string(),
        global_max_single_buy_hive_raw: global_max_single_raw,
        global_daily_cap_hive_raw: global_daily_cap_raw,
        live_ladders: RwLock::new(BTreeMap::new()),
        token_precisions: RwLock::new(BTreeMap::new()),
        hive_per_mvests_cache: RwLock::new(None),
        last_fund_scan_unix: RwLock::new(0),
        fund_backfill_done: AtomicBool::new(false),
        last_refund_scan_unix: RwLock::new(0),
        last_token_sync_unix: RwLock::new(0),
        last_dist_attempt_unix: RwLock::new(0),
        last_l2_fee_sweep_unix: RwLock::new(0),
        last_hive_forward_unix: RwLock::new(0),
        last_announce_tokens: RwLock::new(Vec::new()),
        last_announce_attempt_unix: RwLock::new(0),
        sweep_solver_cooldowns: RwLock::new(BTreeMap::new()),
        last_poll_unix: AtomicU64::new(0),
        ledger,
        rpc_client,
        hivedex_rpc_url: args.hivedex_rpc_url.trim_end_matches('/').to_string(),
        hive,
        active_key,
        auth_key_cache: RwLock::new(None),
    });

    let poll_state = Arc::clone(&shared);
    let poll_ms = args.poll_ms.max(1500);
    // Supervise the polling task so any unexpected panic logs and restarts cleanly instead of
    // leaving /health alive while all MM/buyback/refund polling stops permanently.
    tokio::spawn(async move {
        loop {
            let st_task = Arc::clone(&poll_state);
            let handle = tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_millis(poll_ms));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    interval.tick().await;
                    st_task
                        .last_poll_unix
                        .store(now_unix_secs(), Ordering::Relaxed);
                    if let Err(err) = poll_once(&st_task).await {
                        error!(error = %err, "MM poll tick error");
                    }
                }
            });
            match handle.await {
                Ok(()) => break,
                Err(join_err) => {
                    error!(error = %join_err, "MM poll task panicked; restarting in 5s");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
    });

    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    let rate_limiter = Arc::new(std::sync::Mutex::new(BTreeMap::<IpAddr, (u64, u32)>::new()));
    let app = Router::new()
        .route("/", get(health_handler))
        .route("/health", get(health_handler))
        .route("/quote", get(quote_handler))
        .route("/bids", get(list_bids_handler).post(create_bid_handler))
        .route("/bids/cancel", post(cancel_bid_handler))
        .layer(DefaultBodyLimit::max(MAX_MM_HTTP_BODY_BYTES))
        .layer(ConcurrencyLimitLayer::new(32))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(5),
        ))
        .layer(middleware::from_fn_with_state(
            rate_limiter,
            mm_rate_limit_middleware,
        ))
        .layer(cors)
        .with_state(shared);

    let addr: SocketAddr = format!("{}:{}", args.bind_host, args.port)
        .parse()
        .context("invalid bind address")?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    info!(
        addr = %addr,
        account = %account,
        markets = market_count,
        curve_enabled = args.curve_enabled,
        allow_all_tokens = allow_all_tokens,
        dry_run = args.dry_run,
        "hivedex-mm v2 (10-level ladder + skew + velocity) listening"
    );

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
        info!("shutting down hivedex-mm");
    })
    .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hivedex_engine::challenge_response_hash;

    // Ways the price tolerance could go wrong: it still refuses a sell our own quote just missed, pays a sell far
    // above the bid, pays more than a custom Limit Bid allows, rounds up in the seller's favour, or overflows.
    #[test]
    fn price_tolerance_fills_small_slips_only() {
        // Real sells: #659 and #545 missed by a hair, #604 by 0.66%.
        assert!(max_payable_hive_raw(13_187, true) >= 13_191);
        assert!(max_payable_hive_raw(2_353, true) >= 2_354);
        assert!(max_payable_hive_raw(2_560, true) < 2_577);
        assert_eq!(max_payable_hive_raw(100_000, true), 100_100);
        assert_eq!(max_payable_hive_raw(100_000, false), 100_000);
        assert_eq!(max_payable_hive_raw(999, true), 999);
        assert_eq!(max_payable_hive_raw(0, true), 0);
        assert_eq!(max_payable_hive_raw(u128::MAX, true), u128::MAX);
    }

    fn resp(operator: &str, block: u64, response: String) -> ChallengeResp {
        ChallengeResp {
            ok: true,
            operator: operator.into(),
            block,
            response,
        }
    }

    #[test]
    fn challenge_check_accepts_correct_and_rejects_relayed_or_foreign() {
        let digest = [7u8; 32];
        let nonce = [9u8; 32];
        let block = 112_552_000;
        let candidate = "node-alice";
        let expected = challenge_response_hash(candidate, &nonce, block, &digest)
            .to_hex()
            .to_string();

        // Honest node configured for the candidate account.
        assert!(check_challenge_response(
            &resp(candidate, block, expected.clone()),
            candidate,
            block,
            &expected
        )
        .is_ok());

        // Relayed: an honest node only answers for its own operator, so a fake node relaying to it
        // gets (and returns) a response bound to that other account.
        let relayed = challenge_response_hash("honest-bob", &nonce, block, &digest)
            .to_hex()
            .to_string();
        assert!(check_challenge_response(
            &resp(candidate, block, relayed.clone()),
            candidate,
            block,
            &expected
        )
        .is_err());
        assert!(check_challenge_response(
            &resp("honest-bob", block, relayed),
            candidate,
            block,
            &expected
        )
        .is_err());

        // Foreign operator field, replayed nonce, other checkpoint, other state, not ok.
        assert!(check_challenge_response(
            &resp("node-carol", block, expected.clone()),
            candidate,
            block,
            &expected
        )
        .is_err());
        let replay = challenge_response_hash(candidate, &[1u8; 32], block, &digest)
            .to_hex()
            .to_string();
        assert!(check_challenge_response(
            &resp(candidate, block, replay),
            candidate,
            block,
            &expected
        )
        .is_err());
        assert!(check_challenge_response(
            &resp(candidate, block - 1_000, expected.clone()),
            candidate,
            block,
            &expected
        )
        .is_err());
        let wrong_state = challenge_response_hash(candidate, &nonce, block, &[8u8; 32])
            .to_hex()
            .to_string();
        assert!(check_challenge_response(
            &resp(candidate, block, wrong_state),
            candidate,
            block,
            &expected
        )
        .is_err());
        let mut not_ok = resp(candidate, block, expected.clone());
        not_ok.ok = false;
        assert!(check_challenge_response(&not_ok, candidate, block, &expected).is_err());
        // An empty expected value (own node failed) never matches an empty response.
        assert!(check_challenge_response(
            &resp(candidate, block, String::new()),
            candidate,
            block,
            ""
        )
        .is_err());
    }

    #[test]
    fn fund_memo_allowlist_and_unscaled_risk_caps() {
        assert_eq!(parse_fund_memo("mm:fund:SWAP"), Some("SWAP".into()));
        assert_eq!(parse_fund_memo("  MM:FUND:pizza  "), Some("PIZZA".into()));
        assert_eq!(parse_fund_memo("mm:fund:HIVE"), None); // reserved symbol
        assert_eq!(parse_fund_memo("mm:fund:"), None);
        assert_eq!(parse_fund_memo("hello"), None);

        // Sender allowlist: operator itself is always allowed; strangers rejected unless explicitly allowlisted.
        let mut allowlist = BTreeSet::new();
        assert!(is_fund_sender_allowed("hive-swap.com", "hive-swap.com", &allowlist));
        assert!(!is_fund_sender_allowed("mallory", "hive-swap.com", &allowlist));
        assert!(!is_fund_sender_allowed("", "hive-swap.com", &allowlist));
        allowlist.insert("crypt0gnome".into());
        assert!(is_fund_sender_allowed("crypt0gnome", "hive-swap.com", &allowlist));
        assert!(is_fund_sender_allowed("@Crypt0Gnome", "hive-swap.com", &allowlist));
        assert!(!is_fund_sender_allowed("mallory", "hive-swap.com", &allowlist));

        // Wildcard `"*"` allows any non-empty account to sponsor liquidity while still rejecting empty sender.
        let mut public_allow = BTreeSet::new();
        public_allow.insert("*".into());
        assert!(is_fund_sender_allowed("centtoken", "hive-swap.com", &public_allow));
        assert!(is_fund_sender_allowed("cwow2", "hive-swap.com", &public_allow));
        assert!(!is_fund_sender_allowed("", "hive-swap.com", &public_allow));

        let base = ResolvedMarketConfig {
            symbol: "PIZZA".into(),
            initial_price_hive: 0.001,
            hive_budget_raw: 50_000,
            token_budget_str: "0".into(),
            ladder_levels: 10,
            min_spread_bps: 250,
            max_range_bps: 4_500,
            max_spread_bps: 2_000,
            size_curve_power: 1.8,
            inventory_skew_bps: 1_000,
            reprice_drift_bps: 150,
            velocity_window_secs: 900,
            circuit_breaker_15m_hive_raw: 15_000,
            circuit_cooldown_secs: 900,
            max_single_buy_hive_raw: 10_000,
            daily_buy_cap_hive_raw: 25_000,
            post_ask_ladder: true,
            post_bid_ladder: true,
            hp_adaptive_floor: false,
            hp_curation_apr_bps: 800,
            hp_floor_discount_ratio: 0.5,
            min_price_hive: 1e-6,
            max_price_hive: 0.0,
        };
        let ts = TokenMarketState {
            fair_price_hive: 0.001,
            net_hive_spent_raw: 0,
            extra_hive_budget_raw: 150_000, // +150 HIVE -> 200 HIVE total
            circuit_breaker_until_unix: 0,
            recent_flows: vec![],
            hp_vests_samples: vec![],
            fair_stepped_block: 0,
            pending_profit_hive_raw: 0,
            compounded_profit_hive_raw: 0,
            swept_profit_hive_raw: 0,
        };
        let eff = effective_market_config(&base, &ts);
        // Budget grows with authorized deposits, but risk caps MUST NOT scale upward!
        assert_eq!(eff.hive_budget_raw, 200_000);
        assert_eq!(eff.max_single_buy_hive_raw, 10_000);
        assert_eq!(eff.daily_buy_cap_hive_raw, 25_000);
        assert_eq!(eff.circuit_breaker_15m_hive_raw, 15_000);
    }

    #[test]
    fn active_key_file_enforces_permissions_and_overrides_env() {
        use std::os::unix::fs::PermissionsExt;
        // Build a valid test WIF (version 0x80 + 32-byte secret + 4-byte double-SHA256 checksum).
        use sha2::{Digest, Sha256};
        let mut payload = Vec::with_capacity(33);
        payload.push(0x80);
        payload.extend_from_slice(&[0x42u8; 32]);
        let csum = Sha256::digest(Sha256::digest(&payload));
        payload.extend_from_slice(&csum[..4]);
        let valid_wif = bs58::encode(&payload).into_string();

        let dir = std::env::temp_dir().join(format!(
            "hivedex-mm-keyfile-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let key_path = dir.join("active.key");
        std::fs::write(&key_path, format!("  {valid_wif}\n")).unwrap();

        // Overly broad permissions (0644) must fail closed.
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_active_key(Some(&key_path), "").is_err());

        // Strict 0600 succeeds and overrides invalid env value.
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load_active_key(Some(&key_path), "not-a-wif").is_ok());

        // Missing both fails.
        assert!(load_active_key(None, "").is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unmatched_fill_refund_filter_enforces_bounds_and_ownership() {
        let mk = |block_num: u64, details: serde_json::Value| EventApiItem {
            event_id: 77,
            block_num,
            tx_id: "aa11".into(),
            op_index: 1,
            details,
        };
        let valid = mk(
            112_560_000,
            json!({
                "asset": "HIVE",
                "from": "alice",
                "to": "mm-bot",
                "amount": "2500",
                "claim_id": 42
            }),
        );
        assert_eq!(
            parse_refundable_unmatched_fill(&valid, "mm-bot", 112_560_100),
            Some(RefundCandidate {
                event_id: 77,
                tx_key: "aa11:1".into(),
                claim_id: 42,
                buyer: "alice".into(),
                amount_raw: 2_500,
            })
        );
        // An event without its L1 transaction id cannot be keyed and is never refunded.
        assert_eq!(
            parse_refundable_unmatched_fill(
                &EventApiItem { tx_id: String::new(), ..mk(112_560_000, valid.details.clone()) },
                "mm-bot",
                112_560_100
            ),
            None
        );
        // Dust (< 0.010 HIVE), huge (> 500 HIVE), HBD, foreign recipient, self, stale, or fill_intent -> None
        assert_eq!(
            parse_refundable_unmatched_fill(
                &mk(112_560_000, json!({"asset":"HIVE","from":"alice","to":"mm-bot","amount":"9","claim_id":42})),
                "mm-bot",
                112_560_100
            ),
            None
        );
        assert_eq!(
            parse_refundable_unmatched_fill(
                &mk(112_560_000, json!({"asset":"HIVE","from":"alice","to":"mm-bot","amount":"500001","claim_id":42})),
                "mm-bot",
                112_560_100
            ),
            None
        );
        assert_eq!(
            parse_refundable_unmatched_fill(
                &mk(112_560_000, json!({"asset":"HBD","from":"alice","to":"mm-bot","amount":"2500","claim_id":42})),
                "mm-bot",
                112_560_100
            ),
            None
        );
        assert_eq!(
            parse_refundable_unmatched_fill(
                &mk(112_560_000, json!({"asset":"HIVE","from":"alice","to":"someone-else","amount":"2500","claim_id":42})),
                "mm-bot",
                112_560_100
            ),
            None
        );
        assert_eq!(
            parse_refundable_unmatched_fill(
                &mk(112_560_000, json!({"asset":"HIVE","from":"mm-bot","to":"mm-bot","amount":"2500","claim_id":42})),
                "mm-bot",
                112_560_100
            ),
            None
        );
        assert_eq!(
            parse_refundable_unmatched_fill(
                &mk(112_560_000, json!({"asset":"HIVE","from":"alice","to":"mm-bot","amount":"2500","intent_id":9})),
                "mm-bot",
                112_560_100
            ),
            None
        );
        assert_eq!(
            parse_refundable_unmatched_fill(&valid, "mm-bot", 112_560_000 + AUTO_REFUND_MAX_AGE_BLOCKS + 1),
            None
        );
    }

    #[test]
    fn peer_consensus_divergence_triggers_only_on_quorum_disagreement() {
        let mut div = BTreeMap::new();
        // Single disagreeing peer does not halt rewards even with high stake.
        div.insert("aaaa".to_string(), (1, 10_000));
        assert_eq!(has_peer_consensus_divergence(1_000, &div), None);
        // Two peers agreeing on a different root with higher combined stake -> halt!
        div.insert("aaaa".to_string(), (2, 2_000));
        assert_eq!(has_peer_consensus_divergence(1_000, &div), Some(("aaaa".to_string(), 2)));
        // Multiple low-stake Sybils cannot outvote a higher-stake matching set -> no halt.
        div.insert("aaaa".to_string(), (10, 1_000));
        assert_eq!(has_peer_consensus_divergence(5_000, &div), None);
    }

    #[test]
    fn parse_fund_memo_handles_multibyte_utf8_without_panicking() {
        // Multi-byte UTF-8 straddling byte index 8 (previously panicked on trimmed[..8]).
        assert_eq!(parse_fund_memo("mm:fundé"), None);
        assert_eq!(parse_fund_memo("🚀🎉🔥abcdef"), None);
        assert_eq!(parse_fund_memo("1234567é"), None);
        assert_eq!(parse_fund_memo("mm:fund:"), None);
        assert_eq!(parse_fund_memo("mm:fund:   "), None);
        assert_eq!(parse_fund_memo("MM:FUND:swap"), Some("SWAP".to_string()));
        assert_eq!(parse_fund_memo("  mm:fund:BEE  "), Some("BEE".to_string()));
    }

    #[test]
    fn is_public_ip_rejects_ipv4_mapped_and_reserved_ranges() {
        assert!(!is_public_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_public_ip("::ffff:10.0.0.1".parse().unwrap()));
        assert!(!is_public_ip("::ffff:192.168.1.5".parse().unwrap()));
        assert!(!is_public_ip("::ffff:169.254.169.254".parse().unwrap()));
        assert!(!is_public_ip("2001:db8::1".parse().unwrap()));
        assert!(!is_public_ip("fc00::1".parse().unwrap()));
        assert!(!is_public_ip("fe80::1".parse().unwrap()));
        assert!(!is_public_ip("0.0.0.1".parse().unwrap()));
        assert!(!is_public_ip("240.0.0.1".parse().unwrap()));
        assert!(is_public_ip("1.1.1.1".parse().unwrap()));
        assert!(is_public_ip("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn buyback_candle_reference_resists_wash_spikes_and_fails_closed() {
        let synced = 112_640_000u64;
        // Helper producing a 1h candle with exact trade VWAP == price (prec = 3).
        let mk_c = |bucket_block: u64, close: f64, vol_hive_raw: u128, trade_price: f64| {
            let vol_tok_raw = (((vol_hive_raw as f64) / 1_000.0) / trade_price * 1_000.0).round() as u128;
            CandleRecord {
                bucket_block,
                timestamp: "2026-12-17T00:00:00".into(),
                open: trade_price,
                high: close.max(trade_price),
                low: close.min(trade_price),
                close,
                volume_token: vol_tok_raw.max(1),
                volume_hive: vol_hive_raw,
                trades: 1,
            }
        };

        // Fewer than 4 distinct valid candles fails closed.
        assert_eq!(compute_buyback_candle_reference(&[], synced, 3), None);
        assert_eq!(
            compute_buyback_candle_reference(
                &[
                    mk_c(synced - 2_400, 0.01, 500, 0.01),
                    mk_c(synced - 1_200, 0.01, 500, 0.01),
                    mk_c(synced, 0.01, 500, 0.01),
                ],
                synced,
                3
            ),
            None
        );

        // Duplicate bucket_block entries cannot fake >= 4 candles.
        assert_eq!(
            compute_buyback_candle_reference(
                &[
                    mk_c(synced, 0.01, 500, 0.01),
                    mk_c(synced, 0.01, 500, 0.01),
                    mk_c(synced, 0.01, 500, 0.01),
                    mk_c(synced, 0.01, 500, 0.01),
                ],
                synced,
                3
            ),
            None
        );

        // Stale newest candle (> 3h = 3,600 blocks behind synced_block) fails closed.
        assert_eq!(
            compute_buyback_candle_reference(
                &[
                    mk_c(synced - 7_200, 0.01, 500, 0.01),
                    mk_c(synced - 6_000, 0.01, 500, 0.01),
                    mk_c(synced - 4_800, 0.01, 500, 0.01),
                    mk_c(synced - 3_601, 0.01, 500, 0.01),
                ],
                synced,
                3
            ),
            None
        );

        // Cumulative volume below 1.000 HIVE (1_000 raw) fails closed.
        assert_eq!(
            compute_buyback_candle_reference(
                &[
                    mk_c(synced - 3_600, 0.01, 200, 0.01),
                    mk_c(synced - 2_400, 0.01, 200, 0.01),
                    mk_c(synced - 1_200, 0.01, 200, 0.01),
                    mk_c(synced, 0.01, 200, 0.01),
                ],
                synced,
                3
            ),
            None
        );

        // 1 huge wash-spike candle raises VWAP, but min(median_close, vwap) stays anchored at median_close!
        let wash_ref = compute_buyback_candle_reference(
            &[
                mk_c(synced - 3_600, 0.01, 1_000, 0.01),
                mk_c(synced - 2_400, 0.01, 1_000, 0.01),
                mk_c(synced - 1_200, 0.012, 1_000, 0.012),
                mk_c(synced, 100.0, 500_000, 100.0),
            ],
            synced,
            3,
        )
        .expect("4 valid fresh liquid candles");
        assert!((wash_ref - 0.01).abs() < 1e-9, "got {wash_ref}");

        // End-of-hour close painting across all 4 candles raises median_close, but min(median_close, vwap) stays anchored at VWAP!
        let paint_ref = compute_buyback_candle_reference(
            &[
                mk_c(synced - 3_600, 1.0, 1_000, 0.01),
                mk_c(synced - 2_400, 1.0, 1_000, 0.01),
                mk_c(synced - 1_200, 1.0, 1_000, 0.01),
                mk_c(synced, 1.0, 1_000, 0.01),
            ],
            synced,
            3,
        )
        .expect("4 valid fresh liquid candles");
        assert!((paint_ref - 0.01).abs() < 1e-6, "got {paint_ref}");
    }

    #[test]
    fn ledger_clear_pending_only_clears_pending_not_confirmed_tx() {
        let dir = std::env::temp_dir().join(format!(
            "hivedex_mm_pending_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let ledger = MmLedger::open(&dir).unwrap();

        ledger.mark_fill_refund_pending("t10:0", 1_700_000_000).unwrap();
        assert!(ledger.fill_refund_marker("t10:0", 10).unwrap().is_some());
        ledger.clear_fill_refund_pending("t10:0").unwrap();
        assert!(ledger.fill_refund_marker("t10:0", 10).unwrap().is_none());

        ledger.mark_fill_refund_sent("t11:0", "deadbeef1234").unwrap();
        ledger.clear_fill_refund_pending("t11:0").unwrap();
        assert!(ledger.fill_refund_marker("t11:0", 11).unwrap().is_some());

        ledger.mark_buyback_claim_pending(20, 1_700_000_000).unwrap();
        assert!(ledger.is_buyback_claim_paid(20).unwrap());
        ledger.clear_buyback_claim_pending(20).unwrap();
        assert!(!ledger.is_buyback_claim_paid(20).unwrap());

        ledger.mark_buyback_claim_paid(21, "cafebabe5678").unwrap();
        ledger.clear_buyback_claim_pending(21).unwrap();
        assert!(ledger.is_buyback_claim_paid(21).unwrap());

        ledger.mark_intent_pending(30, 1_700_000_000).unwrap();
        assert!(ledger.is_intent_paid(30).unwrap());
        ledger.clear_intent_pending(30).unwrap();
        assert!(!ledger.is_intent_paid(30).unwrap());

        ledger.mark_intent_paid_existing(31, "feedface9012").unwrap();
        ledger.clear_intent_pending(31).unwrap();
        assert!(ledger.is_intent_paid(31).unwrap());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn l2_fee_sweep_caps_slices_and_rejects_lowball_or_untrusted_quotes() {
        // 1. Slice cap: 1,000 tokens @ 0.25 HIVE each = 250 HIVE -> capped to 50 HIVE = 200 tokens.
        assert_eq!(
            cap_l2_fee_sell_slice_raw(1_000_000, 3, Some(0.25), 50_000),
            200_000
        );
        // Smaller than 50 HIVE cap -> unchanged.
        assert_eq!(
            cap_l2_fee_sell_slice_raw(10_000, 3, Some(0.25), 50_000),
            10_000
        );

        // 2. With candle reference (1.0 HIVE/tok), 10 tokens (10_000 raw, prec=3):
        //    - rogue solver quoting 4.0 HIVE (40% of ref) is rejected (<60% floor)
        //    - dust quote (<100 raw = 0.100 HIVE) is rejected
        //    - highest fair solver wins (9.5 HIVE beats 8.8 HIVE)
        let quotes = vec![
            ("rogue".to_string(), 4_000, 20),
            ("dust".to_string(), 99, 20),
            ("hive-swap.com".to_string(), 8_800, 20),
            ("hashscore-market".to_string(), 9_500, 25),
        ];
        assert_eq!(
            select_best_l2_fee_sweep_quote(&quotes, 10_000, 3, Some(1.0)),
            Some(("hashscore-market".to_string(), 9_500, 25))
        );

        //    A third-party quote wins only next to an official quote that itself clears the floor.
        assert_eq!(
            select_best_l2_fee_sweep_quote(&quotes[3..], 10_000, 3, Some(1.0)),
            None
        );
        let weak_official = vec![
            ("hive-swap.com".to_string(), 4_000, 20),
            ("hashscore-market".to_string(), 9_500, 25),
        ];
        assert_eq!(
            select_best_l2_fee_sweep_quote(&weak_official, 10_000, 3, Some(1.0)),
            None
        );

        //    Fake highball third-party quotes (>1.5x official or candle ref) are rejected so a
        //    griefing solver cannot lock fee tokens into unfillable intents.
        let highball_quotes = vec![
            ("hive-swap.com".to_string(), 8_800, 20),
            ("griefer-solver".to_string(), 100_000, 20),
        ];
        assert_eq!(
            select_best_l2_fee_sweep_quote(&highball_quotes, 10_000, 3, Some(1.0)),
            Some(("hive-swap.com".to_string(), 8_800, 20))
        );

        // 3. Without candle history (brand-new token), untrusted third-party solvers are ignored;
        //    official solver quote >= 0.100 HIVE is accepted.
        let new_tok_quotes = vec![
            ("unknown-solver".to_string(), 5_000, 20),
            ("hive-swap.com".to_string(), 2_000, 20),
        ];
        assert_eq!(
            select_best_l2_fee_sweep_quote(&new_tok_quotes, 10_000, 3, None),
            Some(("hive-swap.com".to_string(), 2_000, 20))
        );
    }

    #[test]
    fn sweep_candle_reference_takes_the_higher_of_median_close_and_vwap() {
        let synced = 112_640_000u64;
        let mk_c = |bucket_block: u64, close: f64, vol_hive_raw: u128, trade_price: f64| {
            let vol_tok_raw = (((vol_hive_raw as f64) / 1_000.0) / trade_price * 1_000.0).round() as u128;
            CandleRecord {
                bucket_block,
                timestamp: "2026-12-17T00:00:00".into(),
                open: trade_price,
                high: close.max(trade_price),
                low: close.min(trade_price),
                close,
                volume_token: vol_tok_raw.max(1),
                volume_hive: vol_hive_raw,
                trades: 1,
            }
        };
        let steady = |n: u64| mk_c(synced - n * 1_200, 0.01, 500, 0.01);
        let close_enough = |got: Option<f64>, want: f64| (got.unwrap() - want).abs() < want * 1e-6;

        // Agreeing closes and volume: both references equal the traded price.
        let flat = [steady(3), steady(2), steady(1), steady(0)];
        assert!(close_enough(compute_sweep_candle_reference(&flat, synced, 3), 0.01));
        assert!(close_enough(compute_buyback_candle_reference(&flat, synced, 3), 0.01));

        // Cheap volume that leaves closes alone lowers the VWAP: the buy-side reference follows it
        // down, the sell-side reference stays at the median close.
        let low_volume = [steady(3), steady(2), steady(1), mk_c(synced, 0.01, 2_000, 0.0001)];
        assert!(compute_buyback_candle_reference(&low_volume, synced, 3).unwrap() < 0.001);
        assert!(close_enough(compute_sweep_candle_reference(&low_volume, synced, 3), 0.01));

        // Low closes on thin candles next to real volume at a higher price: sell-side follows the VWAP.
        let low_closes = [
            mk_c(synced - 3_600, 0.0001, 500, 0.01),
            mk_c(synced - 2_400, 0.0001, 500, 0.01),
            mk_c(synced - 1_200, 0.0001, 500, 0.01),
            mk_c(synced, 0.01, 500, 0.01),
        ];
        assert!(close_enough(compute_sweep_candle_reference(&low_closes, synced, 3), 0.01));
        assert!(close_enough(compute_buyback_candle_reference(&low_closes, synced, 3), 0.0001));

        // Same fail-closed rules as the buy side.
        assert_eq!(compute_sweep_candle_reference(&flat[..3], synced, 3), None);
        assert_eq!(compute_sweep_candle_reference(&[], synced, 3), None);
    }

    #[test]
    fn auto_market_risk_caps_are_never_zero() {
        // Seeded markets keep their existing caps.
        assert_eq!(auto_market_risk_caps(50_000), (10_000, 25_000, 15_000));
        assert_eq!(auto_market_risk_caps(3_000), (3_000, 3_000, 3_000));
        // A market with no seed gets the minimum caps, not 0 (which downstream means "no limit").
        assert_eq!(auto_market_risk_caps(0), (5_000, 10_000, 5_000));
    }

    #[test]
    fn fee_sweeper_forwardable_hive_respects_reserve_and_minimum() {
        assert_eq!(compute_forwardable_hive_raw(999, 0, 1_000), None);
        assert_eq!(compute_forwardable_hive_raw(1_000, 0, 1_000), Some(1_000));
        assert_eq!(compute_forwardable_hive_raw(5_500, 1_000, 1_000), Some(4_500));
        assert_eq!(compute_forwardable_hive_raw(1_500, 1_000, 1_000), None);
        assert_eq!(compute_forwardable_hive_raw(500, 1_000, 1_000), None);
    }

    #[test]
    fn sweep_intent_expiry_anchors_to_live_head_with_solver_runway() {
        // LIB trails head by 21 blocks; even if solver quotes ttl=20, expiry must clear ~20 LIB
        // blocks + 25-block solver safety margin while staying <= MAX_INTENT_TTL_BLOCKS (120).
        let exp = compute_sweep_intent_expiry_block(112_637_055, 112_637_034, 20);
        assert_eq!(exp, 112_637_055 + 55);
        assert_eq!(
            compute_sweep_intent_expiry_block(112_637_055, 112_637_034, 120),
            112_637_055 + 80
        );
    }

    #[test]
    fn quote_risk_caps_reject_daily_caps_budget_and_circuit_breaker() {
        // Fits inside all caps -> allowed.
        assert_eq!(
            check_quote_risk_caps(
                "SCRAP", 8_906, true, 200_000, 250_000, 50_000, 150_000, 10_000, 1_050_000, false
            ),
            None
        );

        // Global daily cap exceeded -> rejected even for custom limit bids.
        let global_err = check_quote_risk_caps(
            "SCRAP", 8_906, false, 242_000, 250_000, 50_000, 150_000, 10_000, 1_050_000, false,
        )
        .expect("should reject on global daily cap");
        assert!(global_err.contains("Global daily HIVE buy cap reached"));

        // Global cap disabled (0) -> unlimited.
        assert_eq!(
            check_quote_risk_caps(
                "SCRAP", 8_906, true, 999_000, 0, 50_000, 0, 10_000, 1_050_000, false
            ),
            None
        );

        // Strategy ladder rejects on circuit breaker, per-token budget, and per-token daily cap.
        let cb_err = check_quote_risk_caps(
            "SCRAP", 8_906, true, 0, 250_000, 0, 150_000, 0, 1_050_000, true,
        )
        .expect("should reject on circuit breaker");
        assert!(cb_err.contains("Circuit breaker active"));

        let budget_err = check_quote_risk_caps(
            "SCRAP", 8_906, true, 0, 250_000, 0, 150_000, 1_045_000, 1_050_000, false,
        )
        .expect("should reject on per-token budget");
        assert!(budget_err.contains("Per-token HIVE budget exhausted"));

        let tok_daily_err = check_quote_risk_caps(
            "SCRAP", 8_906, true, 50_000, 250_000, 145_000, 150_000, 0, 1_050_000, false,
        )
        .expect("should reject on per-token daily cap");
        assert!(tok_daily_err.contains("Daily HIVE buy cap reached for SCRAP"));

        // Custom-only bid bypasses strategy-only gates when global cap has room.
        assert_eq!(
            check_quote_risk_caps(
                "SCRAP", 8_906, false, 50_000, 250_000, 145_000, 150_000, 1_045_000, 1_050_000,
                true
            ),
            None
        );
    }

    #[test]
    fn select_affordable_missing_rungs_never_exceeds_liquid_or_max_ops() {
        let r = |level: usize, sell_tokens_raw: u128| crate::strategy::TargetAskRung {
            level,
            offset_bps: 100,
            price_hive: 0.01,
            sell_tokens_raw,
            want_hive_raw: 100,
        };
        let r0 = r(0, 100);
        let r1 = r(1, 300);
        let r2 = r(2, 150);
        let r3 = r(3, 50);
        let r4 = r(4, 25);
        let r5 = r(5, 10);
        let missing = vec![&r0, &r1, &r2, &r3, &r4, &r5];

        // 280 liquid: picks r0 (100), skips r1 (300 > 180), picks r2 (150), skips r3 (50 > 30), picks r4 (25) -> 275 total.
        let picked: Vec<usize> = select_affordable_missing_rungs(&missing, 280, 5)
            .into_iter()
            .map(|x| x.level)
            .collect();
        assert_eq!(picked, vec![0, 2, 4]);

        // Plenty of liquid, capped at max_ops = 5.
        let capped = select_affordable_missing_rungs(&missing, 10_000, 5);
        assert_eq!(capped.len(), 5);

        // Insufficient for every rung -> empty (zero wasted order.create broadcasts).
        assert!(select_affordable_missing_rungs(&missing, 9, 5).is_empty());
    }

    #[test]
    fn atomic_pre_broadcast_commit_and_definitive_rollback() {
        let dir = std::env::temp_dir().join(format!(
            "hivedex_mm_atomic_precommit_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let ledger = MmLedger::open(&dir).unwrap();

        // Seed an initial token state and a custom Limit Bid.
        let mut init_ts = ledger.load_or_init_token_state("SCRAP", 0.0001).unwrap();
        init_ts.net_hive_spent_raw = 5_000;
        ledger.save_token_state("SCRAP", &init_ts).unwrap();
        let bid_id = ledger
            .insert_limit_bid(
                "SCRAP".to_string(),
                3,
                100_000,
                10_000,
                1_700_000_000,
                1_700_003_600,
            )
            .unwrap()
            .bid_id;

        // 1. Pre-commit pending intent fill -> spend, token state, CB, and custom bid are ALL
        //    immediately persisted BEFORE broadcast.
        let mut next_ts = init_ts.clone();
        next_ts.net_hive_spent_raw = 15_000;
        next_ts.circuit_breaker_until_unix = 1_700_000_900;
        let snap = ledger
            .begin_intent_fill_pending(&IntentFillCommit {
                intent_id: 501,
                tx_id: "pending:1700000000",
                token: "SCRAP",
                utc_date: "2026-12-18",
                hive_spent_raw: 10_000,
                custom_bid_consumptions: &[(bid_id, 100_000, 10_000)],
                updated_token_state: Some(&next_ts),
            })
            .unwrap();
        assert!(ledger.is_intent_paid(501).unwrap());
        assert_eq!(ledger.daily_spent_hive("2026-12-18").unwrap(), 10_000);
        assert_eq!(
            ledger.token_daily_spent_hive("SCRAP", "2026-12-18").unwrap(),
            10_000
        );
        assert!(ledger
            .list_open_limit_bids(Some("SCRAP"), 1_700_000_000)
            .unwrap()
            .is_empty());
        let ts_after = ledger.load_or_init_token_state("SCRAP", 0.0001).unwrap();
        assert_eq!(ts_after.net_hive_spent_raw, 15_000);
        assert_eq!(ts_after.circuit_breaker_until_unix, 1_700_000_900);

        // 2. Definitive non-send failure -> rollback restores exact pre-broadcast state.
        assert!(ledger.rollback_intent_fill_pending(&snap).unwrap());
        assert!(!ledger.is_intent_paid(501).unwrap());
        assert_eq!(ledger.daily_spent_hive("2026-12-18").unwrap(), 0);
        assert_eq!(
            ledger.token_daily_spent_hive("SCRAP", "2026-12-18").unwrap(),
            0
        );
        let restored_bids = ledger
            .list_open_limit_bids(Some("SCRAP"), 1_700_000_000)
            .unwrap();
        assert_eq!(restored_bids.len(), 1);
        assert_eq!(restored_bids[0].remaining_hive_raw, 10_000);
        let ts_restored = ledger.load_or_init_token_state("SCRAP", 0.0001).unwrap();
        assert_eq!(ts_restored.net_hive_spent_raw, 5_000);
        assert_eq!(ts_restored.circuit_breaker_until_unix, 0);

        // 3. Re-commit and finalize -> rollback MUST refuse to touch a finalized tx!
        let snap2 = ledger
            .begin_intent_fill_pending(&IntentFillCommit {
                intent_id: 502,
                tx_id: "pending:1700000010",
                token: "SCRAP",
                utc_date: "2026-12-18",
                hive_spent_raw: 10_000,
                custom_bid_consumptions: &[(bid_id, 100_000, 10_000)],
                updated_token_state: Some(&next_ts),
            })
            .unwrap();
        ledger.finalize_intent_fill(502, "confirmedtx502").unwrap();
        assert!(!ledger.rollback_intent_fill_pending(&snap2).unwrap());
        assert!(ledger.is_intent_paid(502).unwrap());
        assert_eq!(ledger.daily_spent_hive("2026-12-18").unwrap(), 10_000);

        // 4. Buyback Step D pre-commit + rollback, and Step B floor recovery (no double-count).
        ledger
            .begin_buyback_claim_open_pending("2026-12-18", 1_700_000_100, 5_050)
            .unwrap();
        assert_eq!(ledger.last_buyback_unix().unwrap(), 1_700_000_100);
        assert_eq!(ledger.buyback_daily_spent_hive("2026-12-18").unwrap(), 5_050);
        // Step B payment floor sees 5_050 >= 5_000 -> adds 0 delta (no double-count).
        let delta = ledger
            .mark_buyback_claim_pending_with_spend_floor(77, "2026-12-18", 1_700_000_105, 5_000)
            .unwrap();
        assert_eq!(delta, 0);
        assert_eq!(ledger.buyback_daily_spent_hive("2026-12-18").unwrap(), 5_050);
        ledger.rollback_buyback_spend("2026-12-18", 5_050).unwrap();
        assert_eq!(ledger.buyback_daily_spent_hive("2026-12-18").unwrap(), 0);
        // On a wiped/empty spend day, Step B floor adds expected_hive and rolls it back on definitive failure.
        let delta2 = ledger
            .mark_buyback_claim_pending_with_spend_floor(78, "2026-12-18", 1_700_000_110, 5_000)
            .unwrap();
        assert_eq!(delta2, 5_000);
        assert_eq!(ledger.buyback_daily_spent_hive("2026-12-18").unwrap(), 5_000);
        assert!(ledger
            .rollback_buyback_claim_pending(78, "2026-12-18", delta2)
            .unwrap());
        assert!(!ledger.is_buyback_claim_paid(78).unwrap());
        assert_eq!(ledger.buyback_daily_spent_hive("2026-12-18").unwrap(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hot_reload_prunes_disabled_and_deleted_markets_and_reconciles_allowed_tokens() {
        let mk_cfg = |sym: &str| ResolvedMarketConfig {
            symbol: sym.into(),
            initial_price_hive: 0.01,
            hive_budget_raw: 50_000,
            token_budget_str: "0".into(),
            ladder_levels: 5,
            min_spread_bps: 100,
            max_range_bps: 2_000,
            max_spread_bps: 500,
            size_curve_power: 1.0,
            inventory_skew_bps: 200,
            reprice_drift_bps: 100,
            velocity_window_secs: 900,
            circuit_breaker_15m_hive_raw: 10_000,
            circuit_cooldown_secs: 300,
            max_single_buy_hive_raw: 10_000,
            daily_buy_cap_hive_raw: 25_000,
            post_ask_ladder: true,
            post_bid_ladder: true,
            hp_adaptive_floor: false,
            hp_curation_apr_bps: 800,
            hp_floor_discount_ratio: 0.5,
            min_price_hive: 0.001,
            max_price_hive: 0.0,
        };
        let empty_ladder = LadderPlan {
            fair_price_hive: 0.01,
            reservation_price_hive: 0.01,
            inventory_ratio: 0.5,
            skew_bps: 0.0,
            realized_vol_bps: 0.0,
            velocity_sell_15m_hive_raw: 0,
            effective_min_spread_bps: 100,
            circuit_breaker_active: false,
            bid_rungs: vec![],
            ask_rungs: vec![],
        };

        let mut cur_markets = BTreeMap::new();
        cur_markets.insert("SWAP".into(), mk_cfg("SWAP"));
        cur_markets.insert("OLD".into(), mk_cfg("OLD"));
        cur_markets.insert("SCAM".into(), mk_cfg("SCAM"));
        cur_markets.insert("AUTO".into(), mk_cfg("AUTO"));

        let mut cur_ladders = BTreeMap::new();
        for s in ["SWAP", "OLD", "SCAM", "AUTO"] {
            cur_ladders.insert(s.to_string(), empty_ladder.clone());
        }

        let mut cur_allowed: BTreeSet<String> =
            ["SWAP", "OLD", "SCAM", "AUTO", "STATIC"]
                .into_iter()
                .map(str::to_string)
                .collect();
        let mut prev_toml: BTreeSet<String> = ["SWAP", "OLD"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let mut disabled = BTreeSet::new();
        let static_allowed: BTreeSet<String> = ["STATIC", "OLD"]
            .into_iter()
            .map(str::to_string)
            .collect();

        // Reload: OLD deleted from toml, SCAM explicitly marked enabled=false, NEW added.
        let mut new_enabled = BTreeMap::new();
        new_enabled.insert("SWAP".into(), mk_cfg("SWAP"));
        new_enabled.insert("NEW".into(), mk_cfg("NEW"));
        let new_disabled: BTreeSet<String> = ["SCAM".to_string()].into_iter().collect();

        let (active_toml, removed) = reconcile_hot_reloaded_markets(
            &mut cur_markets,
            &mut cur_ladders,
            &mut cur_allowed,
            &mut prev_toml,
            &mut disabled,
            new_enabled,
            new_disabled,
            &static_allowed,
        );
        assert_eq!(active_toml, 2);
        assert_eq!(removed, 2); // OLD + SCAM
        assert!(!cur_markets.contains_key("OLD"));
        assert!(!cur_markets.contains_key("SCAM"));
        assert!(!cur_ladders.contains_key("OLD"));
        assert!(!cur_ladders.contains_key("SCAM"));
        assert!(cur_markets.contains_key("SWAP"));
        assert!(cur_markets.contains_key("NEW"));
        assert!(cur_markets.contains_key("AUTO")); // auto-listed non-disabled preserved
        assert!(cur_allowed.contains("NEW"));
        assert!(cur_allowed.contains("OLD")); // preserved because in static MM_TOKENS
        assert!(cur_allowed.contains("STATIC"));
        assert!(!cur_allowed.contains("SCAM")); // pruned from allowed_tokens
        assert!(disabled.contains("SCAM"));
    }

    #[test]
    fn profit_split_plan_splits_thirds_per_originating_market_and_respects_collateral() {
        let cfg = ProfitSplitConfig {
            compound_bps: 3334,
            buyback_account: "hive-swap-fees".into(),
            buyback_bps: 3333,
            operator_account: "crypt0gnome-fees".into(),
            operator_bps: 3333,
            min_profit_hive_raw: 1_000,
            reserve_hive_raw: 10_000,
            interval_secs: 14_400,
        };
        let profits = vec![
            ("SCRAP".to_string(), 6_000u128),
            ("SWAP".to_string(), 12_000u128),
        ];

        // Full collateral + reserve + 18 HIVE surplus: each token gets exact 1/3 compounded to itself.
        let plan = compute_profit_split_plan(&profits, 128_000, 100_000, 0, &cfg)
            .expect("full surplus clears minimum");
        assert_eq!(plan.compound_total_raw, 6_000);
        assert_eq!(plan.buyback_total_raw, 6_000);
        assert_eq!(plan.operator_total_raw, 6_000);
        assert_eq!(plan.allocations.len(), 2);
        assert_eq!(plan.allocations[0].token, "SCRAP");
        assert_eq!(plan.allocations[0].compound_raw, 2_000);
        assert_eq!(plan.allocations[1].token, "SWAP");
        assert_eq!(plan.allocations[1].compound_raw, 4_000);

        // Partial surplus (only 9 HIVE above budgets + reserve) scales proportionally per token
        // while keeping total compound + external == 9 HIVE (100% collateralized).
        let partial = compute_profit_split_plan(&profits, 119_000, 100_000, 0, &cfg)
            .expect("9 HIVE surplus clears 3 HIVE min");
        assert_eq!(partial.compound_total_raw, 3_000);
        assert_eq!(partial.buyback_total_raw, 3_000);
        assert_eq!(partial.operator_total_raw, 3_000);
        assert_eq!(partial.allocations[0].settled_profit_raw, 3_000); // SCRAP: 1/3 of 9
        assert_eq!(partial.allocations[0].compound_raw, 1_000);
        assert_eq!(partial.allocations[1].settled_profit_raw, 6_000); // SWAP: 2/3 of 9
        assert_eq!(partial.allocations[1].compound_raw, 2_000);

        // In-flight pending intent fills reduce available surplus so open fills are never swept.
        assert!(compute_profit_split_plan(&profits, 119_000, 100_000, 8_500, &cfg).is_none());

        // Insufficient collateral (liquid == budgets + reserve) blocks sweeping completely.
        assert!(compute_profit_split_plan(&profits, 110_000, 100_000, 0, &cfg).is_none());

        // Atomic transfer builder emits two transfers with identical sweep memo.
        let (ops, check_to) = build_profit_split_transfer_ops(
            "hive-swap.com",
            7,
            &cfg,
            plan.buyback_total_raw,
            plan.operator_total_raw,
        );
        assert_eq!(check_to, "hive-swap-fees");
        assert_eq!(ops.len(), 2);
    }
}
