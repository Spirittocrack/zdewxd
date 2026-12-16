use hivedex_protocol::{u128_str, EmissionCurve, TokenMetadata};
use serde::{Deserialize, Serialize};

/// Consensus state for a 100% zero-custody Hive Power (HP) Delegation Fair Launch attached to a token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HpLaunchState {
    pub delegatee: String,
    pub start_block: u64,
    pub duration_blocks: u64,
    pub active_blocks_elapsed: u64,
    pub last_reward_block: u64,
    pub emission_curve: EmissionCurve,
    pub stake_on_claim: bool,
    #[serde(with = "u128_str")]
    pub creator_alloc: u128,
    #[serde(with = "u128_str")]
    pub launch_supply: u128,
    #[serde(with = "u128_str")]
    pub total_emitted: u128,
    #[serde(with = "u128_str")]
    pub claimed_total: u128,
    #[serde(with = "u128_str")]
    pub total_delegated_vests: u128,
    /// `U256` base-10 string scaled by `REWARD_ACC_SCALE` (`10^18`).
    pub acc_tokens_per_vest: String,
    /// SECURITY_V5: carried remainder (`< total_delegated_vests`) of
    /// `(emitted * 10^18 + rem) % total_delegated_vests`, omitted when zero so pre-activation JSON is unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acc_remainder: Option<String>,
}

/// Per-delegator HP Delegation Fair Launch state persisted in `HP_DELEGATORS`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HpDelegatorRecord {
    pub account: String,
    pub symbol: String,
    #[serde(with = "u128_str")]
    pub delegated_vests: u128,
    /// `U256` base-10 string: `delegated_vests * acc_tokens_per_vest / 10^18`.
    pub reward_debt: String,
    #[serde(with = "u128_str")]
    pub pending_claimable: u128,
    #[serde(with = "u128_str")]
    pub total_claimed: u128,
}

/// Live RPC view for an account's HP Delegation Fair Launch status (computed up to `synced_block`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HpLaunchAccountView {
    pub account: String,
    pub symbol: String,
    #[serde(with = "u128_str")]
    pub delegated_vests: u128,
    #[serde(with = "u128_str")]
    pub claimable_now: u128,
    #[serde(with = "u128_str")]
    pub total_claimed: u128,
    pub synced_block: u64,
}

/// Consensus O(1) Staker Reward Pool state embedded on stakeable `TokenRecord`s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StakeRewardPoolState {
    #[serde(with = "u128_str")]
    pub total_owned_stake: u128,
    /// `U256` base-10 string scaled by `REWARD_ACC_SCALE` (`10^18`).
    pub acc_reward_per_share: String,
    #[serde(with = "u128_str")]
    pub total_distributed: u128,
    #[serde(with = "u128_str")]
    pub total_claimed: u128,
    /// SECURITY_V5: carried remainder (`< total_owned_stake`) of
    /// `(amount * 10^18 + rem) % total_owned_stake`, omitted when zero so pre-activation JSON is unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acc_remainder: Option<String>,
}

impl Default for StakeRewardPoolState {
    fn default() -> Self {
        Self {
            total_owned_stake: 0,
            acc_reward_per_share: "0".into(),
            total_distributed: 0,
            total_claimed: 0,
            acc_remainder: None,
        }
    }
}

/// Per-staker O(1) dividend state persisted in `STAKE_REWARD_ACCOUNTS`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StakeRewardAccountRecord {
    pub account: String,
    pub symbol: String,
    /// `U256` base-10 string: `owned_stake * acc_reward_per_share / 10^18`.
    pub reward_debt: String,
    #[serde(with = "u128_str")]
    pub pending_claimable: u128,
    #[serde(with = "u128_str")]
    pub total_claimed: u128,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenRecord {
    pub symbol: String,
    pub issuer: String,
    pub precision: u8,
    #[serde(with = "u128_str")]
    pub max_supply: u128,
    #[serde(with = "u128_str")]
    pub supply: u128,
    pub mintable: bool,
    /// Immutable unstake/undelegate cooldown in Hive blocks (`0` = staking disabled).
    #[serde(default)]
    pub unstake_cooldown_blocks: u64,
    pub created_block: u64,
    #[serde(default)]
    pub last_meta_block: u64,
    pub metadata: TokenMetadata,
    #[serde(default)]
    pub hp_launch: Option<HpLaunchState>,
    #[serde(default)]
    pub stake_rewards: StakeRewardPoolState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnstakeKind {
    Unstake,
    Undelegate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnstakeStatus {
    Pending,
    Completed,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnstakeRecord {
    pub unstake_id: u64,
    pub kind: UnstakeKind,
    pub account: String,
    pub symbol: String,
    #[serde(with = "u128_str")]
    pub amount: u128,
    pub created_block: u64,
    pub unlock_block: u64,
    pub status: UnstakeStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StakerSummary {
    pub account: String,
    #[serde(with = "u128_str")]
    pub staked: u128,
    #[serde(with = "u128_str")]
    pub delegated_in: u128,
    #[serde(with = "u128_str")]
    pub delegated_out: u128,
    #[serde(with = "u128_str")]
    pub effective_stake: u128,
    #[serde(with = "u128_str")]
    pub pending_unstake: u128,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenHolderSummary {
    pub account: String,
    #[serde(with = "u128_str")]
    pub liquid: u128,
    /// Total owned staked balance (`staked_balances + delegated_out`).
    #[serde(with = "u128_str")]
    pub staked: u128,
    #[serde(with = "u128_str")]
    pub delegated_out: u128,
    #[serde(with = "u128_str")]
    pub pending_unstake: u128,
    /// Tokens locked in open sell limit orders and open sell intents.
    #[serde(with = "u128_str")]
    pub in_orders: u128,
    #[serde(with = "u128_str")]
    pub total: u128,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReservationRecord {
    pub symbol: String,
    pub reserver: String,
    pub paid_to: String,
    #[serde(with = "u128_str")]
    pub paid_hive_raw: u128,
    pub reserved_block: u64,
    pub expires_block: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrderStatus {
    Open,
    Filled,
    Cancelled,
    Expired,
}

/// Zero-custody Token -> Native L1 HIVE sell order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderRecord {
    pub order_id: u64,
    pub seller: String,
    pub token: String,
    #[serde(with = "u128_str")]
    pub sell_total: u128,
    #[serde(with = "u128_str")]
    pub sell_available: u128,
    #[serde(with = "u128_str")]
    pub sell_claimed: u128,
    #[serde(with = "u128_str")]
    pub want_hive: u128,
    #[serde(with = "u128_str")]
    pub min_fill_hive: u128,
    pub created_block: u64,
    pub expiry_block: u64,
    pub status: OrderStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimStatus {
    Active,
    Filled,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimRecord {
    pub claim_id: u64,
    pub order_id: u64,
    pub buyer: String,
    pub seller: String,
    pub token: String,
    #[serde(with = "u128_str")]
    pub token_amount: u128,
    #[serde(with = "u128_str")]
    pub expected_hive: u128,
    pub fee_to: Option<String>,
    #[serde(default)]
    pub fee_bps: u16,
    pub created_block: u64,
    pub expires_block: u64,
    pub status: ClaimStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentStatus {
    Open,
    Filled,
    Cancelled,
    Expired,
}

/// 1-click designated-solver sell intent settled directly in native L1 HIVE.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntentRecord {
    pub intent_id: u64,
    pub seller: String,
    pub token: String,
    #[serde(with = "u128_str")]
    pub sell_amount: u128,
    #[serde(with = "u128_str")]
    pub min_hive: u128,
    pub solver: String,
    pub fee_to: Option<String>,
    #[serde(default)]
    pub fee_bps: u16,
    pub created_block: u64,
    pub expiry_block: u64,
    pub status: IntentStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventRecord {
    pub event_id: u64,
    pub block_num: u64,
    pub tx_id: String,
    pub op_index: u32,
    pub kind: String,
    pub actor: String,
    pub details: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxOpResult {
    pub block_num: u64,
    pub op_index: u32,
    pub op_kind: String,
    pub ok: bool,
    pub error: Option<String>,
    pub event_ids: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxSummaryRecord {
    pub tx_id: String,
    pub block_num: u64,
    pub op_count: usize,
    pub ok_count: usize,
    pub failed_count: usize,
    pub op_kinds: Vec<String>,
    pub results: Vec<TxOpResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRecord {
    pub account: String,
    pub url: String,
    pub label: Option<String>,
    pub region: Option<String>,
    pub archive: bool,
    pub contact: Option<String>,
    pub announced_block: u64,
    pub updated_block: u64,
    #[serde(default)]
    pub last_heartbeat_block: Option<u64>,
    #[serde(default)]
    pub last_heartbeat_root: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolverRecord {
    pub account: String,
    pub url: String,
    pub tokens: Vec<String>,
    pub label: Option<String>,
    pub spread_bps: Option<u16>,
    pub contact: Option<String>,
    pub announced_block: u64,
    pub updated_block: u64,
    #[serde(default)]
    pub last_heartbeat_block: Option<u64>,
    #[serde(default)]
    pub last_heartbeat_root: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeStatusSnapshot {
    pub protocol_id: String,
    pub version: String,
    pub genesis_block: u64,
    pub synced_block: u64,
    pub state_root: String,
    pub checkpoint_root: String,
    pub op_count: u64,
}

/// Deterministic on-chain trader usage aggregate derived from fee-backed swap events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageLeaderboardRow {
    pub account: String,
    /// Total fee-backed HIVE volume in raw milli-HIVE (`1_000` = `1.000 HIVE`).
    pub hive_volume_raw: u128,
    pub swaps: u64,
}

/// Non-consensus local node storage configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineConfig {
    /// Days of non-consensus `EVENTS`, `TX_RESULTS`, and short candles to retain.
    /// `0` = Full Archive Mode (keep all history & candles since `genesis_block` forever).
    pub history_days: u64,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self { history_days: 7 }
    }
}

/// Supported block-aligned OHLCV candlestick intervals (3-second Hive blocks).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CandleInterval {
    #[serde(rename = "5m")]
    M5,
    #[serde(rename = "15m")]
    M15,
    #[serde(rename = "1h")]
    H1,
    #[serde(rename = "4h")]
    H4,
    #[serde(rename = "1d")]
    D1,
}

impl CandleInterval {
    pub const ALL: [CandleInterval; 5] = [
        CandleInterval::M5,
        CandleInterval::M15,
        CandleInterval::H1,
        CandleInterval::H4,
        CandleInterval::D1,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            CandleInterval::M5 => "5m",
            CandleInterval::M15 => "15m",
            CandleInterval::H1 => "1h",
            CandleInterval::H4 => "4h",
            CandleInterval::D1 => "1d",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "5m" => Some(CandleInterval::M5),
            "15m" => Some(CandleInterval::M15),
            "1h" => Some(CandleInterval::H1),
            "4h" => Some(CandleInterval::H4),
            "1d" => Some(CandleInterval::D1),
            _ => None,
        }
    }

    pub fn blocks(self) -> u64 {
        match self {
            CandleInterval::M5 => 100,
            CandleInterval::M15 => 300,
            CandleInterval::H1 => 1_200,
            CandleInterval::H4 => 4_800,
            CandleInterval::D1 => 28_800,
        }
    }

    pub fn light_retention_blocks(self) -> Option<u64> {
        match self {
            CandleInterval::M5 => Some(7 * 28_800),
            CandleInterval::M15 => Some(30 * 28_800),
            CandleInterval::H1 => Some(180 * 28_800),
            CandleInterval::H4 => None,
            CandleInterval::D1 => None,
        }
    }
}

/// Native HIVE OHLCV candlestick recorded from settled orderbook fills and solver sell intents.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CandleRecord {
    pub bucket_block: u64,
    pub timestamp: String,
    pub open: f64,
    pub high: f64,
    pub low: f64,
    pub close: f64,
    #[serde(with = "u128_str")]
    pub volume_token: u128,
    #[serde(with = "u128_str")]
    pub volume_hive: u128,
    pub trades: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MarketStatsRecord {
    pub symbol: String,
    pub last_price_hive: f64,
    pub last_trade_block: u64,
    #[serde(with = "u128_str")]
    pub total_volume_token: u128,
    #[serde(with = "u128_str")]
    pub total_volume_hive: u128,
    pub total_trades: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MarketSummaryRecord {
    pub symbol: String,
    pub last_price_hive: Option<f64>,
    pub best_ask_hive: Option<f64>,
    pub open_orders_count: usize,
    #[serde(with = "u128_str")]
    pub open_sell_depth_hive: u128,
    #[serde(with = "u128_str")]
    pub volume_24h_hive: u128,
    pub price_change_24h_pct: Option<f64>,
    #[serde(with = "u128_str")]
    pub total_volume_hive: u128,
    pub total_trades: u64,
}
