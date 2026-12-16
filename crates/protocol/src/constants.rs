// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
//! Protocol-wide immutable consensus constants for HiveDEX v1 (100% Zero-Custody Native L1 HIVE).

pub const PROTOCOL_ID: &str = "hivedex";
pub const PROTOCOL_VERSION: &str = "1.0.0";

/// Hive L1 block the public HiveDEX mainnet state is derived from. Every mainnet node must replay
/// from this block to reach the canonical `state_root` (default for `hivedexd --genesis-block`).
pub const MAINNET_GENESIS_BLOCK: u64 = 112_549_930;

/// SECURITY_V2 consensus upgrade height. Blocks below this replay byte-for-byte under the original
/// rules; from this block on: inclusive claim/intent fill expiry, overpaid and late L1 fills, canonical
/// memo numbers, invisible-character token names rejected, finished HP launches pruned from the
/// delegatee index, and consensus index tables + `META` id counters folded into `checkpoint_root`.
pub const SECURITY_V2_ACTIVATION_BLOCK: u64 = 112_553_450;

/// UNIFIED_MIN_TRADE consensus upgrade height. From this block on, standing sell orders (`order.create`)
/// match the 1-click intent floor (`0.100 HIVE` = `MIN_ORDER_HIVE_V2_RAW`) and the minimum claim-lock
/// fee floor drops from `0.010 HIVE` to `0.001 HIVE` (`MIN_CLAIM_BURN_V2_RAW`, keeping the `0.10%`
/// proportional fee unchanged for >= 10 HIVE claims).
pub const UNIFIED_MIN_TRADE_ACTIVATION_BLOCK: u64 = 112_554_200;

/// SECURITY_V3 consensus upgrade height (emergency security activation). Blocks below this replay
/// byte-for-byte under prior rules; from this block on: finished HP-launch delegations short-circuit
/// cleanly after index pruning, stale Active claims cannot settle cancelled/expired orders past
/// `expires_block`, expiry processing capacity increases to `MAX_EXPIRIES_PER_BLOCK_V3`, and
/// metadata URLs/descriptions reject invisible Unicode format (`Cf`) characters.
pub const SECURITY_V3_ACTIVATION_BLOCK: u64 = 112_604_500;

/// BATCH_TOKEN_OPS consensus upgrade height. Blocks below this ignore `token.transfer_many`,
/// `token.issue_many`, and `token.stake_many` identically to prior releases; from this block on,
/// all three batch ops execute atomically for up to `MAX_BATCH_RECIPIENTS` recipients per `custom_json`.
pub const BATCH_TOKEN_OPS_ACTIVATION_BLOCK: u64 = 112_606_500;

/// SECURITY_V4 consensus upgrade height. Blocks below this replay byte-for-byte under prior rules;
/// from this block on: `token.claim_stake_rewards` and `token.claim_launch` never lower an account's
/// `reward_debt` and keep any amount above what the pool has left in `pending_claimable`, and a
/// partial `hivedex:claim` sets `expected_hive` to the exact price of the tokens it reserves
/// (`ceil(token_amount * want_hive / sell_total)`, never more than the requested amount).
pub const SECURITY_V4_ACTIVATION_BLOCK: u64 = 112_649_500;

/// STATE_PRUNE consensus upgrade height. Blocks below this replay byte-for-byte under prior rules;
/// from this block on, orders, claims, intents and unstakes that can no longer change are removed
/// from consensus state `TERMINAL_RECORD_RETENTION_BLOCKS` after the block that last wrote them
/// (records finished before this height: that long after it), at most `MAX_RECORD_PRUNES_PER_BLOCK`
/// per block.
pub const STATE_PRUNE_ACTIVATION_BLOCK: u64 = 112_760_000;

/// SECURITY_V5 consensus upgrade height. Blocks below this replay byte-for-byte under prior rules;
/// from this block on: `token.distribute_stakers` and HP launch emission carry forward scaled
/// division remainders so zero dust is trapped on high-stake/high-vest pools, order fills that
/// leave unclaimable dust (`sell_available > 0`, `sell_claimed == 0`, `floor(rem_hive) == 0`)
/// refund the dust to the seller and close the order, and partial claims adjusted by `SECURITY_V4`
/// must still satisfy `order.min_fill_hive`.
pub const SECURITY_V5_ACTIVATION_BLOCK: u64 = 112_770_000;

/// STAKED_ORDER_LIMITS consensus upgrade height. Blocks below this replay byte-for-byte under
/// prior rules (`MAX_OPEN_ORDERS_PER_ACCOUNT_TOKEN = 25`); from this block on, an account's
/// per-market open sell order limit scales with its effective staked `SWAP` (`staked + delegated_in`,
/// 8 decimals) according to `ORDER_LIMIT_SWAP_TIERS` (25 / 50 / 100 / 200 / 300), subject to
/// `MAX_OPEN_ORDERS_GLOBAL_PER_ACCOUNT`.
pub const STAKED_ORDER_LIMITS_ACTIVATION_BLOCK: u64 = 112_810_000;

/// Blocks a finished order, claim, intent or unstake stays in consensus state: the history
/// retention window plus one day (~8 days).
pub const TERMINAL_RECORD_RETENTION_BLOCKS: u64 = HISTORY_RETENTION_BLOCKS + 28_800;

/// Finished records examined for removal per block.
pub const MAX_RECORD_PRUNES_PER_BLOCK: usize = 1_000;

/// Ordered list of consensus upgrade `(name, activation_block)` pairs compiled into this binary.
/// Stored in each node's non-consensus `META` table so `hivedexd` detects on startup whenever a
/// newly deployed binary added, removed, or moved an activation height behind `synced_block` and
/// automatically replays cleanly from genesis.
pub const CONSENSUS_ACTIVATIONS: &[(&str, u64)] = &[
    ("SECURITY_V2", SECURITY_V2_ACTIVATION_BLOCK),
    ("UNIFIED_MIN_TRADE", UNIFIED_MIN_TRADE_ACTIVATION_BLOCK),
    ("SECURITY_V3", SECURITY_V3_ACTIVATION_BLOCK),
    ("BATCH_TOKEN_OPS", BATCH_TOKEN_OPS_ACTIVATION_BLOCK),
    ("SECURITY_V4", SECURITY_V4_ACTIVATION_BLOCK),
    ("STATE_PRUNE", STATE_PRUNE_ACTIVATION_BLOCK),
    ("SECURITY_V5", SECURITY_V5_ACTIVATION_BLOCK),
    ("STAKED_ORDER_LIMITS", STAKED_ORDER_LIMITS_ACTIVATION_BLOCK),
];

/// Canonical mainnet `(block_num, state_root_hex)` checkpoints verified across independent nodes.
/// Checked strictly at startup when `genesis_block == MAINNET_GENESIS_BLOCK` (non-consensus:
/// never alters block execution or roots). A mismatch triggers automatic replay from genesis so
/// nodes that crossed a past activation on an older binary self-heal on upgrade.
pub const MAINNET_CHECKPOINTS: &[(u64, &str)] = &[
    // Block 112,611,000 (post BATCH_TOKEN_OPS activation & initial batch ops; independently
    // verified across rpc.hive-swap.com, hiveswap.hashscore.fun, and hsrpc.filoz.info)
    (
        112_611_000,
        "dd477b8b6652387cc2ab5a10ff05de7cdfdebc4c6f3edbf4d5edb52e9eaf275f",
    ),
];

/// Hive's native burn account.
pub const NULL_ACCOUNT: &str = "null";

/// Token creation fee destination (`50.000 HIVE` symbol reservation -> `@hive-swap.com`).
pub const TOKEN_CREATE_FEE_ACCOUNT: &str = "hive-swap.com";

/// Minimum and maximum Hive Power (HP) Delegation Fair-Launch duration in Hive blocks (1 day to ~5 years; 4 years = 42,048,000 blocks).
pub const MIN_HP_LAUNCH_DURATION_BLOCKS: u64 = 28_800;
pub const MAX_HP_LAUNCH_DURATION_BLOCKS: u64 = 52_560_000;

/// Maximum optional start delay for an HP Delegation Fair Launch (~7 days).
pub const MAX_HP_LAUNCH_START_DELAY_BLOCKS: u64 = 201_600;

/// Maximum optional creator/treasury allocation on an HP Delegation Fair-Launch token (20.00% = 2_000 bps; 0% = 100% Fair Launch).
pub const HP_LAUNCH_MAX_CREATOR_BPS: u16 = 2_000;

/// Maximum simultaneous active HP Delegation Fair Launches per Hive `delegatee` account (keeps L1 delegation indexing O(1)).
pub const MAX_ACTIVE_HP_LAUNCHES_PER_DELEGATEE: usize = 3;

/// Fixed-point accumulator scale (`10^18`) used by O(1) HP Delegation Launch and Staker Reward pools.
pub const REWARD_ACC_SCALE: u128 = 1_000_000_000_000_000_000;

/// Anti-griefing order claim-lock fee destination (`max(0.010, 0.10%)` HIVE -> `@hive-swap-fees`).
pub const CLAIM_FEE_ACCOUNT: &str = "hive-swap-fees";

/// Native Hive/Steem L1 symbols permanently reserved so L2 tokens cannot impersonate them.
pub const RESERVED_SYMBOLS: &[&str] = &["HIVE", "HBD", "VESTS", "HP", "STEEM", "SBD"];

/// Maximum custom_json UTF-8 byte length accepted by the protocol.
pub const MAX_PAYLOAD_BYTES: usize = 8_192;

/// Maximum recipient entries per `token.transfer_many` / `token.issue_many` op.
/// Fits comfortably inside `MAX_PAYLOAD_BYTES` (8,192 B) for typical Hive account names and amounts
/// while bounding per-op execution work.
pub const MAX_BATCH_RECIPIENTS: usize = 200;

/// Maximum optional memo byte length on L2 ops.
pub const MAX_MEMO_BYTES: usize = 256;

/// Token metadata field UTF-8 byte caps (also shared by future NFT collection metadata).
pub const MAX_META_NAME_BYTES: usize = 64;
pub const MAX_META_DESCRIPTION_BYTES: usize = 280;
pub const MAX_META_URL_BYTES: usize = 256;

/// Token symbol reservation fee: `50.000 HIVE` (`50_000` raw) sent to `TOKEN_CREATE_FEE_ACCOUNT`
/// (`@hive-swap.com`) with memo `hivedex:reserve:<SYMBOL>`.
pub const SYMBOL_RESERVE_HIVE_RAW: u128 = 50_000;

/// How many Hive blocks a symbol reservation remains valid before expiring (~50 min).
pub const RESERVATION_TTL_BLOCKS: u64 = 1_000;

/// Maximum token decimal precision (matches Bitcoin & Hive Engine).
pub const MAX_TOKEN_PRECISION: u8 = 8;

/// Hive L1 HIVE precision (always 3 decimals).
pub const HIVE_L1_PRECISION: u8 = 3;

/// Maximum raw token supply (10^27) so any `u128 * u128` fits comfortably in `U256`.
pub const MAX_SUPPLY_CAP: u128 = 1_000_000_000_000_000_000_000_000_000;

/// Minimum and maximum unstake/undelegate cooldown window for stakeable tokens (1 hour to 28 days).
pub const MIN_UNSTAKE_COOLDOWN_BLOCKS: u64 = 1_200;
pub const MAX_UNSTAKE_COOLDOWN_BLOCKS: u64 = 806_400;

/// Maximum concurrent pending unstake/undelegate entries per `(account, symbol)` to prevent queue spam.
pub const MAX_PENDING_UNSTAKES_PER_ACCOUNT_TOKEN: u64 = 10;

/// Cooldown in blocks between `token.set_meta` updates per token (~5 min).
pub const SET_META_COOLDOWN_BLOCKS: u64 = 100;

/// Basis-point denominator (100% = 10_000 bps).
pub const BPS_DENOM: u128 = 10_000;

/// Minimum L1 HIVE sell order fill amount before `UNIFIED_MIN_TRADE_ACTIVATION_BLOCK` (1.000 HIVE = 1_000 raw units).
pub const DEFAULT_MIN_FILL_HIVE: u128 = 1_000;

/// Minimum L1 HIVE sell order & fill amount from `UNIFIED_MIN_TRADE_ACTIVATION_BLOCK` (0.100 HIVE = 100 raw units).
pub const MIN_ORDER_HIVE_V2_RAW: u128 = 100;

/// Minimum and maximum HIVE orderbook TTL in Hive blocks (~3 minutes to ~30 days).
pub const MIN_ORDER_TTL_BLOCKS: u64 = 60;
pub const MAX_ORDER_TTL_BLOCKS: u64 = 864_000;

/// Maximum simultaneously open sell orders per `(account, token)` market before
/// `STAKED_ORDER_LIMITS_ACTIVATION_BLOCK` (and base tier for accounts with `< 100 SWAP` effective stake).
pub const MAX_OPEN_ORDERS_PER_ACCOUNT_TOKEN: u64 = 25;

/// Protocol stake token used to scale per-market open sell order limits from
/// `STAKED_ORDER_LIMITS_ACTIVATION_BLOCK` (`SWAP`, 8 decimals = `100_000_000` raw per whole token).
pub const ORDER_LIMIT_STAKE_SYMBOL: &str = "SWAP";
pub const ORDER_LIMIT_STAKE_UNIT: u128 = 100_000_000;

/// Ordered `(min_effective_swap_stake_raw, max_open_orders_per_market)` tiers, highest first.
pub const ORDER_LIMIT_SWAP_TIERS: &[(u128, u64)] = &[
    (50_000 * ORDER_LIMIT_STAKE_UNIT, 300),
    (10_000 * ORDER_LIMIT_STAKE_UNIT, 200),
    (1_000 * ORDER_LIMIT_STAKE_UNIT, 100),
    (100 * ORDER_LIMIT_STAKE_UNIT, 50),
    (0, MAX_OPEN_ORDERS_PER_ACCOUNT_TOKEN),
];

/// Compute the maximum simultaneously open sell orders an account may hold in a single market
/// from `STAKED_ORDER_LIMITS_ACTIVATION_BLOCK`, given its effective `SWAP` stake
/// (`staked + delegated_in`, in 8-decimal raw units).
pub fn max_open_orders_per_market(effective_swap_stake_raw: u128) -> u64 {
    for &(min_raw, cap) in ORDER_LIMIT_SWAP_TIERS {
        if effective_swap_stake_raw >= min_raw {
            return cap;
        }
    }
    MAX_OPEN_ORDERS_PER_ACCOUNT_TOKEN
}

/// Global safety ceiling on open sell orders per account across all markets combined.
pub const MAX_OPEN_ORDERS_GLOBAL_PER_ACCOUNT: u64 = 2_000;

/// Minimum L1 HIVE output on a 1-click designated-solver sell intent (0.100 HIVE = 100 raw units).
pub const MIN_INTENT_HIVE_RAW: u128 = 100;

/// Minimum and maximum TTL for 1-click sell intents (~15s to ~6 minutes).
pub const MIN_INTENT_TTL_BLOCKS: u64 = 5;
pub const MAX_INTENT_TTL_BLOCKS: u64 = 120;

/// Maximum simultaneously open sell intents per `(account, token)` market.
pub const MAX_OPEN_INTENTS_PER_ACCOUNT_TOKEN: u64 = 10;

/// Global safety ceiling on open sell intents per account across all markets combined.
pub const MAX_OPEN_INTENTS_GLOBAL_PER_ACCOUNT: u64 = 200;

/// Deterministic cap on order/claim/intent/unstake expirations processed per block before `SECURITY_V3`.
pub const MAX_EXPIRIES_PER_BLOCK: usize = 500;

/// Expanded per-block expiry cap from `SECURITY_V3_ACTIVATION_BLOCK` to prevent queue starvation.
pub const MAX_EXPIRIES_PER_BLOCK_V3: usize = 5_000;

/// Anti-griefing L1 claim-lock fee to `CLAIM_FEE_ACCOUNT`:
/// - Before `UNIFIED_MIN_TRADE_ACTIVATION_BLOCK`: `max(0.010 HIVE, 0.10% of hive_amount)`.
/// - From `UNIFIED_MIN_TRADE_ACTIVATION_BLOCK`: `max(0.001 HIVE, 0.10% of hive_amount)`.
pub const MIN_CLAIM_BURN_RAW: u128 = 10;
pub const MIN_CLAIM_BURN_V2_RAW: u128 = 1;
pub const CLAIM_BURN_BPS: u16 = 10;

/// Exclusive reservation window for an L1 HIVE order claim (60 Hive blocks ≈ 3 minutes).
pub const CLAIM_WINDOW_BLOCKS: u64 = 60;

/// Minimum remaining blocks on an order required to accept a new claim (~90s).
pub const MIN_CLAIM_REMAINING_ORDER_BLOCKS: u64 = 30;

/// Base protocol fee on ALL HiveDEX L2 swaps (order fills & solver sell intents): `0.25%` (`25 bps`) -> `CLAIM_FEE_ACCOUNT` (`@hive-swap-fees`).
pub const PROTOCOL_TRADE_FEE_BPS: u16 = 25;

/// Maximum optional partner / integrator frontend fee on top of the 0.25% base fee: `0.75%` (`75 bps`, for `1.00%` max total).
pub const MAX_PARTNER_FEE_BPS: u16 = 75;

/// Legacy alias kept for SDK / backwards compatibility (`25 bps`).
pub const TRADE_REFERRER_BPS: u16 = PROTOCOL_TRADE_FEE_BPS;

/// Full-state checkpoint root interval in blocks.
pub const CHECKPOINT_INTERVAL: u64 = 1_000;

/// Non-consensus history retention window for `EVENTS` and `TX_RESULTS` on light nodes (~7 days).
pub const HISTORY_RETENTION_BLOCKS: u64 = 201_600;
