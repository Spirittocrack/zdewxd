use redb::TableDefinition;

pub const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
pub const STATE_ROOTS: TableDefinition<u64, &[u8]> = TableDefinition::new("state_roots");
pub const TOKENS: TableDefinition<&str, &[u8]> = TableDefinition::new("tokens");
pub const RESERVATIONS: TableDefinition<&str, &[u8]> = TableDefinition::new("reservations");
pub const BALANCES: TableDefinition<&str, u128> = TableDefinition::new("balances");

/// Owned staked balance (excluding delegated_out and pending_unstake): `"{account}:{symbol}" -> u128`.
pub const STAKED_BALANCES: TableDefinition<&str, u128> = TableDefinition::new("staked_balances");
/// Exact delegation edge: `"{from}:{to}:{symbol}" -> u128`.
pub const DELEGATIONS: TableDefinition<&str, u128> = TableDefinition::new("delegations");
/// Aggregate delegated-out total: `"{account}:{symbol}" -> u128`.
pub const DELEGATED_OUT: TableDefinition<&str, u128> = TableDefinition::new("delegated_out");
/// Aggregate delegated-in weight: `"{account}:{symbol}" -> u128`.
pub const DELEGATED_IN: TableDefinition<&str, u128> = TableDefinition::new("delegated_in");
/// Aggregate pending unstake + undelegate total: `"{account}:{symbol}" -> u128`.
pub const PENDING_UNSTAKE_TOTALS: TableDefinition<&str, u128> =
    TableDefinition::new("pending_unstake_totals");
/// Pending/completed/cancelled unstake & undelegate records keyed by `unstake_id`.
pub const UNSTAKES: TableDefinition<u64, &[u8]> = TableDefinition::new("unstakes");
/// Secondary unlock index `(unlock_block, unstake_id) -> ()` for O(K) per-block release hooks.
pub const PENDING_UNSTAKES_BY_UNLOCK: TableDefinition<(u64, u64), ()> =
    TableDefinition::new("pending_unstakes_by_unlock");
/// Per `(account, symbol)` pending unstake/undelegate entry count (capped at 10).
pub const ACCOUNT_PENDING_UNSTAKES: TableDefinition<&str, u64> =
    TableDefinition::new("account_pending_unstakes");
/// Secondary index `(symbol, account) -> ()` for O(k) `GET /v1/stakers/{symbol}` snapshots.
pub const STAKERS_BY_SYMBOL: TableDefinition<(&str, &str), ()> =
    TableDefinition::new("stakers_by_symbol");

/// Active HP Delegation Fair Launches indexed by `(delegatee, symbol) -> ()` for O(1) L1 delegation matching.
pub const HP_LAUNCHES_BY_DELEGATEE: TableDefinition<(&str, &str), ()> =
    TableDefinition::new("hp_launches_by_delegatee");
/// Per-delegator HP Fair Launch accounting keyed by `"{symbol}:{delegator}" -> HpDelegatorRecord JSON`.
pub const HP_DELEGATORS: TableDefinition<&str, &[u8]> = TableDefinition::new("hp_delegators");
/// Per-staker O(1) dividend accounting keyed by `"{symbol}:{account}" -> StakeRewardAccountRecord JSON`.
pub const STAKE_REWARD_ACCOUNTS: TableDefinition<&str, &[u8]> =
    TableDefinition::new("stake_reward_accounts");

/// Zero-custody Token -> Native L1 HIVE sell orders keyed by `order_id`.
pub const ORDERS: TableDefinition<u64, &[u8]> = TableDefinition::new("orders");
/// Secondary expiry index `(expiry_block, order_id) -> ()` for O(K) per-block expiry hooks.
pub const OPEN_ORDERS_BY_EXPIRY: TableDefinition<(u64, u64), ()> =
    TableDefinition::new("open_orders_by_expiry");
/// Per-account open order counter for enforcing `MAX_OPEN_ORDERS_PER_ACCOUNT`.
pub const ACCOUNT_OPEN_ORDERS: TableDefinition<&str, u64> =
    TableDefinition::new("account_open_orders");

/// Active/filled/expired exclusive buyer claims on sell orders keyed by `claim_id`.
pub const CLAIMS: TableDefinition<u64, &[u8]> = TableDefinition::new("claims");
/// Secondary expiry index `(expires_block, claim_id) -> ()` for O(K) per-block claim expiry.
pub const ACTIVE_CLAIMS_BY_EXPIRY: TableDefinition<(u64, u64), ()> =
    TableDefinition::new("active_claims_by_expiry");

/// 1-click designated-solver sell intents keyed by `intent_id`.
pub const INTENTS: TableDefinition<u64, &[u8]> = TableDefinition::new("intents");
/// Secondary expiry index `(expiry_block, intent_id) -> ()` for O(K) per-block intent expiry.
pub const OPEN_INTENTS_BY_EXPIRY: TableDefinition<(u64, u64), ()> =
    TableDefinition::new("open_intents_by_expiry");
/// Per-account open intent counter for enforcing `MAX_OPEN_INTENTS_PER_ACCOUNT`.
pub const ACCOUNT_OPEN_INTENTS: TableDefinition<&str, u64> =
    TableDefinition::new("account_open_intents");

// ---------------------------------------------------------------------------
// Non-Consensus Local Indexer Tables (never alter `state_root` / `checkpoint_root`)
// ---------------------------------------------------------------------------
pub const EVENTS: TableDefinition<u64, &[u8]> = TableDefinition::new("events");
pub const EVENTS_BY_BLOCK: TableDefinition<(u64, u64), ()> =
    TableDefinition::new("events_by_block");
pub const EVENTS_BY_TX: TableDefinition<(&str, u64), ()> = TableDefinition::new("events_by_tx");
pub const EVENTS_BY_ACTOR: TableDefinition<(&str, u64), ()> =
    TableDefinition::new("events_by_actor");
pub const EVENTS_BY_RECIPIENT: TableDefinition<(&str, u64), ()> =
    TableDefinition::new("events_by_recipient");
pub const EVENTS_BY_KIND: TableDefinition<(&str, u64), ()> = TableDefinition::new("events_by_kind");
pub const EVENTS_BY_TOKEN: TableDefinition<(&str, u64), ()> =
    TableDefinition::new("events_by_token");
pub const EVENTS_BY_TOKEN_KIND: TableDefinition<(&str, &str, u64), ()> =
    TableDefinition::new("events_by_token_kind");
pub const EVENTS_BY_ACTOR_KIND: TableDefinition<(&str, &str, u64), ()> =
    TableDefinition::new("events_by_actor_kind");
pub const TX_RESULTS: TableDefinition<&str, &[u8]> = TableDefinition::new("tx_results");
pub const TX_RESULTS_BY_BLOCK: TableDefinition<(u64, &str), ()> =
    TableDefinition::new("tx_results_by_block");

/// Native HIVE OHLCV candlesticks keyed by `(symbol, interval, bucket_block) -> CandleRecord JSON`.
pub const CANDLES: TableDefinition<(&str, &str, u64), &[u8]> = TableDefinition::new("candles");
/// Secondary index `(interval, bucket_block, symbol) -> ()` for O(K) short-candle pruning.
pub const CANDLES_BY_BUCKET: TableDefinition<(&str, u64, &str), ()> =
    TableDefinition::new("candles_by_bucket");
/// Cumulative per-token HIVE market stats (`symbol -> MarketStatsRecord JSON`).
pub const MARKET_STATS: TableDefinition<&str, &[u8]> = TableDefinition::new("market_stats");

/// `(due_block, table tag, id) -> ()`: finished orders, claims, intents and unstakes to examine
/// for removal from `due_block` on (STATE_PRUNE). Hashed in `checkpoint_root` from
/// `STATE_PRUNE_ACTIVATION_BLOCK`.
pub const PRUNE_QUEUE: TableDefinition<(u64, u8, u64), ()> = TableDefinition::new("prune_queue");
/// `(table tag, id) -> due_block`: latest `PRUNE_QUEUE` due block for a finished record so
/// rewriting a record supersedes its earlier queue entry. Hashed in `checkpoint_root` from
/// `STATE_PRUNE_ACTIVATION_BLOCK`.
pub const PRUNE_DUE: TableDefinition<(u8, u64), u64> = TableDefinition::new("prune_due");

/// Public indexer / RPC directory keyed by Hive `account -> NodeRecord JSON`.
pub const NODES: TableDefinition<&str, &[u8]> = TableDefinition::new("nodes");
/// Public Market Maker / Solver quote endpoint directory keyed by Hive `account -> SolverRecord JSON`.
pub const SOLVERS: TableDefinition<&str, &[u8]> = TableDefinition::new("solvers");
/// Private node-challenge digest per checkpoint block (`block -> 32 bytes`), last 3 checkpoints only.
/// Never served raw, never part of `state_root` / `checkpoint_root`.
pub const CHALLENGE_DIGESTS: TableDefinition<u64, &[u8]> =
    TableDefinition::new("challenge_digests");

pub fn balance_key(account: &str, symbol: &str) -> String {
    format!("{account}:{symbol}")
}

pub fn delegation_key(from: &str, to: &str, symbol: &str) -> String {
    format!("{from}:{to}:{symbol}")
}

pub fn symbol_account_key(symbol: &str, account: &str) -> String {
    format!("{symbol}:{account}")
}
