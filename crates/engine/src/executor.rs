// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;
use std::sync::RwLock;

use hivedex_protocol::*;
use redb::{Database, ReadableTable, ReadableTableMetadata, WriteTransaction};
use ruint::aliases::{U256, U512};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::state::*;
use crate::store::*;

const MAX_EVENT_SCAN: usize = 10_000;
const EVENT_INDEX_VERSION: u64 = 1;
const MAX_HISTORY_SCAN: usize = 2_000;
const MAX_L1_EXPLORER_EVENTS_PER_BLOCK: usize = 64;
const MAX_PRUNE_PER_BLOCK: usize = 2_000;
const MIN_CANDLE_PRICE_HIVE_RAW: u128 = MIN_INTENT_HIVE_RAW; // 0.100 HIVE minimum trade size (matches min swap) to record candle OHLC / 24h vol
const HP_DELEGATEE_SELF_ENFORCE_BLOCK: u64 = 112_550_500;
const MAX_ERROR_LEN: usize = 128;
const DIR_UPDATE_COOLDOWN_BLOCKS: u64 = 20;
const MAX_DIRECTORY_ENTRIES: usize = 500;
/// Blocks (~24h) without an announce or heartbeat after which a node entry may be replaced by
/// a new one once the directory is full. `hivedexd` heartbeats every ~6h.
const NODE_STALE_BLOCKS: u64 = 28_800;
/// Domain of the private node-challenge digest: same traversal as `checkpoint_root`, different
/// prefix, so it cannot be derived from any public root.
const CHALLENGE_DIGEST_DOMAIN: &[u8] = b"hivedex:challenge-digest:v1";
const CHALLENGE_RESPONSE_DOMAIN: &[u8] = b"hivedex:challenge:v1";
/// Checkpoints whose challenge digest is kept.
pub const CHALLENGE_DIGESTS_KEPT: usize = 3;

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("storage error: {0}")]
    Storage(String),
    /// The database itself could not be read or written (I/O failure, corruption). Unlike
    /// [`EngineError::Storage`], which also covers errors that depend only on the data involved,
    /// this is never a verdict on an op: block application stops and the block is retried.
    #[error("storage error: {0}")]
    StorageFault(String),
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    #[error("non-contiguous block: expected {expected}, got {got}")]
    NonContiguousBlock { expected: u64, got: u64 },
    #[error("broken block hash chain at block {block_num}")]
    BrokenHashChain { block_num: u64 },
    #[error("genesis block mismatch: db has {db_genesis}, cli requested {cli_genesis}")]
    GenesisMismatch { db_genesis: u64, cli_genesis: u64 },
    #[error("genesis_block must be > 0 when initializing a new database")]
    InvalidGenesisBlock,
    #[error("rejected: {0}")]
    Rejected(String),
    #[error("state root at mainnet checkpoint block {block_num} does not match the canonical root")]
    CheckpointMismatch { block_num: u64 },
}

impl From<redb::Error> for EngineError {
    fn from(e: redb::Error) -> Self {
        match e {
            redb::Error::Io(_) | redb::Error::PreviousIo | redb::Error::Corrupted(_) => {
                Self::StorageFault(e.to_string())
            }
            _ => Self::Storage(e.to_string()),
        }
    }
}
impl From<redb::DatabaseError> for EngineError {
    fn from(e: redb::DatabaseError) -> Self {
        Self::Storage(e.to_string())
    }
}
impl From<redb::TransactionError> for EngineError {
    fn from(e: redb::TransactionError) -> Self {
        Self::Storage(e.to_string())
    }
}
impl From<redb::TableError> for EngineError {
    fn from(e: redb::TableError) -> Self {
        match e {
            redb::TableError::Storage(s) => s.into(),
            _ => Self::Storage(e.to_string()),
        }
    }
}
impl From<redb::StorageError> for EngineError {
    fn from(e: redb::StorageError) -> Self {
        match e {
            redb::StorageError::Io(_)
            | redb::StorageError::PreviousIo
            | redb::StorageError::Corrupted(_) => Self::StorageFault(e.to_string()),
            _ => Self::Storage(e.to_string()),
        }
    }
}
impl From<redb::CommitError> for EngineError {
    fn from(e: redb::CommitError) -> Self {
        Self::Storage(e.to_string())
    }
}
impl From<redb::CompactionError> for EngineError {
    fn from(e: redb::CompactionError) -> Self {
        Self::Storage(e.to_string())
    }
}

struct Blake3Writer<'a>(&'a mut blake3::Hasher);

impl io::Write for Blake3Writer<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn truncate_err(s: &str) -> String {
    let mut out: String = s.chars().take(MAX_ERROR_LEN).collect();
    if s.chars().count() > MAX_ERROR_LEN {
        out.push('…');
    }
    out
}

#[derive(Debug, Clone)]
pub struct BlockSummary {
    pub block_num: u64,
    pub state_root: String,
    pub checkpoint_root: Option<String>,
    pub ops_applied: u64,
    /// Transaction IDs indexed in this block (both L2 consensus ops and non-consensus HiveSwap L1 swaps/directory ops).
    pub tx_ids: Vec<String>,
    /// Distinct event/op kinds emitted in this block (e.g. `l1.swap`, `order.filled`, `intent.filled`).
    pub event_kinds: Vec<String>,
    /// Distinct accounts involved in ops in this block (for live WebSocket client refresh triggers).
    pub accounts: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct OpMutations {
    balances: BTreeMap<String, u128>,
    staked_balances: BTreeMap<String, u128>,
    delegations: BTreeMap<String, u128>,
    delegated_out: BTreeMap<String, u128>,
    delegated_in: BTreeMap<String, u128>,
    pending_unstake_totals: BTreeMap<String, u128>,
    unstakes: BTreeMap<u64, UnstakeRecord>,
    pending_unstakes_unlock_add: BTreeSet<(u64, u64)>,
    pending_unstakes_unlock_del: BTreeSet<(u64, u64)>,
    account_pending_unstakes: BTreeMap<String, u64>,
    stakers_by_symbol_add: BTreeSet<(String, String)>,
    stakers_by_symbol_del: BTreeSet<(String, String)>,
    hp_launches_by_delegatee_add: BTreeSet<(String, String)>,
    /// SECURITY_V2 only (finished launches); omitted from the hashed JSON when empty so roots of
    /// pre-activation blocks are unchanged.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    hp_launches_by_delegatee_del: BTreeSet<(String, String)>,
    hp_delegators: BTreeMap<String, HpDelegatorRecord>,
    stake_reward_accounts: BTreeMap<String, StakeRewardAccountRecord>,
    tokens: BTreeMap<String, TokenRecord>,
    reservations_set: BTreeMap<String, ReservationRecord>,
    reservations_del: BTreeSet<String>,
    orders: BTreeMap<u64, OrderRecord>,
    open_orders_expiry_add: BTreeSet<(u64, u64)>,
    open_orders_expiry_del: BTreeSet<(u64, u64)>,
    account_open_orders: BTreeMap<String, u64>,
    claims: BTreeMap<u64, ClaimRecord>,
    active_claims_expiry_add: BTreeSet<(u64, u64)>,
    active_claims_expiry_del: BTreeSet<(u64, u64)>,
    intents: BTreeMap<u64, IntentRecord>,
    open_intents_expiry_add: BTreeSet<(u64, u64)>,
    open_intents_expiry_del: BTreeSet<(u64, u64)>,
    account_open_intents: BTreeMap<String, u64>,
    next_order_id: Option<u64>,
    next_claim_id: Option<u64>,
    next_intent_id: Option<u64>,
    next_unstake_id: Option<u64>,
    /// STATE_PRUNE only (finished records leaving state); omitted from the hashed JSON when
    /// empty so roots of pre-activation blocks are unchanged.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    orders_del: BTreeSet<u64>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    claims_del: BTreeSet<u64>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    intents_del: BTreeSet<u64>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    unstakes_del: BTreeSet<u64>,
    events: Vec<(String, String, serde_json::Value)>,
}

/// Settled trade recorded into non-consensus native HIVE OHLCV candles & market stats.
struct SettledTrade {
    symbol: String,
    token_amount: u128,
    hive_amount: u128,
}

impl OpMutations {
    fn is_empty(&self) -> bool {
        self.balances.is_empty()
            && self.staked_balances.is_empty()
            && self.delegations.is_empty()
            && self.delegated_out.is_empty()
            && self.delegated_in.is_empty()
            && self.pending_unstake_totals.is_empty()
            && self.unstakes.is_empty()
            && self.pending_unstakes_unlock_add.is_empty()
            && self.pending_unstakes_unlock_del.is_empty()
            && self.account_pending_unstakes.is_empty()
            && self.stakers_by_symbol_add.is_empty()
            && self.stakers_by_symbol_del.is_empty()
            && self.hp_launches_by_delegatee_add.is_empty()
            && self.hp_launches_by_delegatee_del.is_empty()
            && self.hp_delegators.is_empty()
            && self.stake_reward_accounts.is_empty()
            && self.tokens.is_empty()
            && self.reservations_set.is_empty()
            && self.reservations_del.is_empty()
            && self.orders.is_empty()
            && self.open_orders_expiry_add.is_empty()
            && self.open_orders_expiry_del.is_empty()
            && self.account_open_orders.is_empty()
            && self.claims.is_empty()
            && self.active_claims_expiry_add.is_empty()
            && self.active_claims_expiry_del.is_empty()
            && self.intents.is_empty()
            && self.open_intents_expiry_add.is_empty()
            && self.open_intents_expiry_del.is_empty()
            && self.account_open_intents.is_empty()
            && self.next_order_id.is_none()
            && self.next_claim_id.is_none()
            && self.next_intent_id.is_none()
            && self.next_unstake_id.is_none()
            && self.orders_del.is_empty()
            && self.claims_del.is_empty()
            && self.intents_del.is_empty()
            && self.unstakes_del.is_empty()
            && self.events.is_empty()
    }
}

pub struct Engine {
    db: RwLock<Database>,
    genesis_block: u64,
    history_days: u64,
    history_retention_blocks: Option<u64>,
}

impl Engine {
    fn begin_read(&self) -> Result<redb::ReadTransaction, EngineError> {
        let guard = self
            .db
            .read()
            .map_err(|_| EngineError::Storage("db rwlock poisoned".into()))?;
        Ok(guard.begin_read()?)
    }

    fn begin_write(&self) -> Result<WriteTransaction, EngineError> {
        let guard = self
            .db
            .read()
            .map_err(|_| EngineError::Storage("db rwlock poisoned".into()))?;
        Ok(guard.begin_write()?)
    }

    pub fn compact(&self) -> Result<bool, EngineError> {
        let mut guard = self
            .db
            .write()
            .map_err(|_| EngineError::Storage("db rwlock poisoned".into()))?;
        Ok(guard.compact()?)
    }

    pub fn history_days(&self) -> u64 {
        self.history_days
    }

    pub fn open<P: AsRef<Path>>(path: P, genesis_block: u64) -> Result<Self, EngineError> {
        Self::open_with_config(path, genesis_block, EngineConfig::default())
    }

    pub fn open_with_config<P: AsRef<Path>>(
        path: P,
        genesis_block: u64,
        config: EngineConfig,
    ) -> Result<Self, EngineError> {
        if let Some(parent) = path.as_ref().parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| EngineError::Storage(e.to_string()))?;
            }
        }
        let db = Database::create(path)?;
        let persisted_genesis = init_or_verify_tables(&db, genesis_block)?;
        let history_retention_blocks = if config.history_days == 0 {
            None
        } else {
            Some(config.history_days.saturating_mul(28_800))
        };
        Ok(Self {
            db: RwLock::new(db),
            genesis_block: persisted_genesis,
            history_days: config.history_days,
            history_retention_blocks,
        })
    }

    pub fn probe_genesis<P: AsRef<Path>>(path: P) -> Result<Option<u64>, EngineError> {
        if !path.as_ref().exists() {
            return Ok(None);
        }
        let db = Database::open(path)?;
        let r = db.begin_read()?;
        let Ok(meta) = r.open_table(META) else {
            return Ok(None);
        };
        let res = meta
            .get("genesis_block")?
            .map(|existing| -> Result<u64, EngineError> {
                let bytes: [u8; 8] = existing
                    .value()
                    .try_into()
                    .map_err(|_| EngineError::Storage("corrupt genesis_block".into()))?;
                Ok(u64::from_be_bytes(bytes))
            })
            .transpose()?;
        Ok(res)
    }

    /// Inspect an existing database before opening to determine whether it must replay from
    /// genesis because its local state diverged at a canonical mainnet checkpoint or crossed a
    /// consensus activation height under different rules.
    ///
    /// Returns `Ok(None)` when the database does not exist, has a different genesis (so the
    /// normal `GenesisMismatch` guard runs instead), or is verified consistent with this binary.
    pub fn check_resync_needed<P: AsRef<Path>>(
        path: P,
        cli_genesis: u64,
    ) -> Result<Option<String>, EngineError> {
        Self::check_resync_needed_with(
            path,
            cli_genesis,
            CONSENSUS_ACTIVATIONS,
            MAINNET_CHECKPOINTS,
        )
    }

    /// Testable core of [`Engine::check_resync_needed`] with injectable activation & checkpoint tables.
    pub fn check_resync_needed_with<P: AsRef<Path>>(
        path: P,
        cli_genesis: u64,
        compiled_activations: &[(&str, u64)],
        mainnet_checkpoints: &[(u64, &str)],
    ) -> Result<Option<String>, EngineError> {
        if !path.as_ref().exists() {
            return Ok(None);
        }
        let db = Database::open(path)?;
        let r = db.begin_read()?;
        let Ok(meta) = r.open_table(META) else {
            return Ok(None);
        };
        let Some(db_genesis) = meta
            .get("genesis_block")?
            .map(|existing| -> Result<u64, EngineError> {
                let bytes: [u8; 8] = existing
                    .value()
                    .try_into()
                    .map_err(|_| EngineError::Storage("corrupt genesis_block".into()))?;
                Ok(u64::from_be_bytes(bytes))
            })
            .transpose()?
        else {
            return Ok(None);
        };
        if cli_genesis != 0 && cli_genesis != db_genesis {
            return Ok(None);
        }
        let synced_block = read_u64_meta(&meta, "synced_block")?;

        // 1. Canonical mainnet checkpoint verification (for mainnet DBs only).
        let mut max_verified_cp: Option<u64> = None;
        if db_genesis == MAINNET_GENESIS_BLOCK {
            if let Ok(roots) = r.open_table(STATE_ROOTS) {
                for &(cp_block, expected_hex) in mainnet_checkpoints {
                    if synced_block < cp_block {
                        continue;
                    }
                    if let Some(raw_root) = roots.get(cp_block)? {
                        let actual_hex = hex::encode(raw_root.value());
                        if actual_hex != expected_hex {
                            return Ok(Some(format!(
                                "state_root mismatch at mainnet checkpoint block {cp_block} \
                                 (got {}, expected {})",
                                &actual_hex[..actual_hex.len().min(16)],
                                &expected_hex[..expected_hex.len().min(16)],
                            )));
                        }
                        max_verified_cp = Some(max_verified_cp.map_or(cp_block, |m| m.max(cp_block)));
                    }
                }
            }
        }

        // 2. Consensus activation-height comparison against what this DB ran with.
        if let Some(raw_acts) = meta.get("consensus_activations")? {
            let recorded: BTreeMap<String, u64> = serde_json::from_slice(raw_acts.value())
                .map_err(|e| EngineError::Storage(format!("corrupt consensus_activations: {e}")))?;
            if let Some(reason) =
                find_activation_mismatch(&recorded, compiled_activations, synced_block)
            {
                return Ok(Some(reason));
            }
        } else if db_genesis == MAINNET_GENESIS_BLOCK {
            // Legacy pre-v0.5.2 mainnet DB (no `consensus_activations` in META): every compiled
            // activation from BATCH_TOKEN_OPS onward that lies at or behind `synced_block` must
            // be covered by a verified mainnet checkpoint at or after that activation.
            for &(name, act_blk) in compiled_activations {
                if act_blk >= BATCH_TOKEN_OPS_ACTIVATION_BLOCK
                    && synced_block >= act_blk
                    && max_verified_cp.is_none_or(|cp| cp < act_blk)
                {
                    return Ok(Some(format!(
                        "legacy mainnet database at block {synced_block} has no verifiable \
                         post-activation checkpoint for {name} ({act_blk})"
                    )));
                }
            }
        }

        Ok(None)
    }

    pub fn synced_block(&self) -> Result<u64, EngineError> {
        let r = self.begin_read()?;
        let meta = r.open_table(META)?;
        read_u64_meta(&meta, "synced_block")
    }

    pub fn genesis_block(&self) -> u64 {
        self.genesis_block
    }

    pub fn status(&self) -> Result<NodeStatusSnapshot, EngineError> {
        let r = self.begin_read()?;
        let meta = r.open_table(META)?;
        let synced_block = read_u64_meta(&meta, "synced_block")?;
        let op_count = read_u64_meta(&meta, "op_count")?;
        let state_root = read_hex_meta(&meta, "state_root")?;
        let checkpoint_root = read_hex_meta(&meta, "checkpoint_root")?;
        Ok(NodeStatusSnapshot {
            protocol_id: PROTOCOL_ID.to_string(),
            version: PROTOCOL_VERSION.to_string(),
            genesis_block: self.genesis_block,
            synced_block,
            state_root,
            checkpoint_root,
            op_count,
        })
    }

    /// Checkpoint blocks this node holds a private challenge digest for, ascending.
    pub fn challenge_checkpoints(&self) -> Result<Vec<u64>, EngineError> {
        let r = self.begin_read()?;
        let t = r.open_table(CHALLENGE_DIGESTS)?;
        t.iter()?
            .map(|e| e.map(|(k, _)| k.value()).map_err(EngineError::from))
            .collect()
    }

    /// Node challenge response for `operator` and `nonce` at `checkpoint_block`, or `None` when
    /// this node holds no digest for that block. The digest itself is never returned.
    pub fn challenge_response(
        &self,
        operator: &str,
        nonce: &[u8; 32],
        checkpoint_block: u64,
    ) -> Result<Option<blake3::Hash>, EngineError> {
        let r = self.begin_read()?;
        let t = r.open_table(CHALLENGE_DIGESTS)?;
        let Some(v) = t.get(checkpoint_block)? else {
            return Ok(None);
        };
        let digest: [u8; 32] = v
            .value()
            .try_into()
            .map_err(|_| EngineError::Storage("corrupt challenge digest".into()))?;
        Ok(Some(challenge_response_hash(
            operator,
            nonce,
            checkpoint_block,
            &digest,
        )))
    }

    pub fn get_state_root_at(&self, block_num: u64) -> Result<Option<String>, EngineError> {
        let r = self.begin_read()?;
        let t = r.open_table(STATE_ROOTS)?;
        Ok(t.get(block_num)?.map(|v| hex::encode(v.value())))
    }

    pub fn get_token(&self, symbol: &str) -> Result<Option<TokenRecord>, EngineError> {
        let r = self.begin_read()?;
        let t = r.open_table(TOKENS)?;
        let res = match t.get(symbol)? {
            Some(v) => Some(
                serde_json::from_slice(v.value())
                    .map_err(|e| EngineError::Storage(e.to_string()))?,
            ),
            None => None,
        };
        Ok(res)
    }

    pub fn list_tokens(&self) -> Result<Vec<TokenRecord>, EngineError> {
        self.list_tokens_paginated(usize::MAX, 0)
    }

    pub fn list_tokens_paginated(
        &self,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<TokenRecord>, EngineError> {
        let r = self.begin_read()?;
        let t = r.open_table(TOKENS)?;
        let mut out = Vec::new();
        for entry in t.iter()?.skip(offset).take(limit) {
            let (_, v) = entry?;
            out.push(
                serde_json::from_slice(v.value())
                    .map_err(|e| EngineError::Storage(e.to_string()))?,
            );
        }
        Ok(out)
    }

    pub fn get_balance(&self, account: &str, symbol: &str) -> Result<u128, EngineError> {
        let r = self.begin_read()?;
        let t = r.open_table(BALANCES)?;
        let key = balance_key(account, symbol);
        let res = t.get(key.as_str())?.map(|v| v.value()).unwrap_or(0);
        Ok(res)
    }

    pub fn get_hp_launch_account(
        &self,
        symbol: &str,
        account: &str,
    ) -> Result<Option<HpLaunchAccountView>, EngineError> {
        let r = self.begin_read()?;
        let tok_tbl = r.open_table(TOKENS)?;
        let Some(tv) = tok_tbl.get(symbol)? else {
            return Ok(None);
        };
        let tok: TokenRecord =
            serde_json::from_slice(tv.value()).map_err(|e| EngineError::Storage(e.to_string()))?;
        let Some(mut hp) = tok.hp_launch else {
            return Ok(None);
        };
        let meta = r.open_table(META)?;
        let synced_block = read_u64_meta(&meta, "synced_block")?;
        advance_hp_launch_pool(&mut hp, synced_block)?;

        let dk = symbol_account_key(symbol, account);
        let del_tbl = r.open_table(HP_DELEGATORS)?;
        let rec = match del_tbl.get(dk.as_str())? {
            Some(v) => serde_json::from_slice::<HpDelegatorRecord>(v.value())
                .map_err(|e| EngineError::Storage(e.to_string()))?,
            None => HpDelegatorRecord {
                account: account.to_string(),
                symbol: symbol.to_string(),
                delegated_vests: 0,
                reward_debt: "0".into(),
                pending_claimable: 0,
                total_claimed: 0,
            },
        };
        let acc = parse_u256_str(&hp.acc_tokens_per_vest)?;
        let debt = parse_u256_str(&rec.reward_debt)?;
        let entitled = mul_div_floor_u512(rec.delegated_vests, acc, REWARD_ACC_SCALE)?;
        let newly_earned = u128::try_from(entitled.saturating_sub(debt)).unwrap_or(0);
        let claimable_now = rec.pending_claimable.saturating_add(newly_earned);

        Ok(Some(HpLaunchAccountView {
            account: account.to_string(),
            symbol: symbol.to_string(),
            delegated_vests: rec.delegated_vests,
            claimable_now,
            total_claimed: rec.total_claimed,
            synced_block,
        }))
    }

    pub fn list_hp_launch_delegators(
        &self,
        symbol: &str,
        limit: usize,
    ) -> Result<Vec<HpDelegatorRecord>, EngineError> {
        let r = self.begin_read()?;
        let t = r.open_table(HP_DELEGATORS)?;
        let prefix = format!("{symbol}:");
        let mut out = Vec::new();
        for entry in t.range(prefix.as_str()..)? {
            let (k, v) = entry?;
            if !k.value().starts_with(&prefix) {
                break;
            }
            let rec: HpDelegatorRecord = serde_json::from_slice(v.value())
                .map_err(|e| EngineError::Storage(e.to_string()))?;
            if rec.delegated_vests > 0 || rec.pending_claimable > 0 {
                out.push(rec);
            }
        }
        out.sort_by_key(|a| std::cmp::Reverse(a.delegated_vests));
        out.truncate(limit);
        Ok(out)
    }

    pub fn list_account_claimable_stake_rewards(
        &self,
        account: &str,
    ) -> Result<BTreeMap<String, u128>, EngineError> {
        let staked = self.list_account_staked(account)?;
        let del_out = self.list_account_delegated_out(account)?;
        let mut syms: BTreeSet<String> = staked.keys().cloned().collect();
        syms.extend(del_out.keys().cloned());

        let r = self.begin_read()?;
        let tok_tbl = r.open_table(TOKENS)?;
        let sr_tbl = r.open_table(STAKE_REWARD_ACCOUNTS)?;
        // Also include tokens where the user unstaked 100% yet still has `pending_claimable > 0`.
        // Keys are `SYMBOL:account`, so probe one point key per token (O(tokens)) instead of
        // scanning every staker's reward record on the chain.
        for entry in tok_tbl.iter()? {
            let (k, _) = entry?;
            let sym = k.value();
            if syms.contains(sym) {
                continue;
            }
            if let Some(v) = sr_tbl.get(symbol_account_key(sym, account).as_str())? {
                if let Ok(rec) = serde_json::from_slice::<StakeRewardAccountRecord>(v.value()) {
                    if rec.pending_claimable > 0 {
                        syms.insert(sym.to_string());
                    }
                }
            }
        }
        let mut out = BTreeMap::new();
        for sym in syms {
            let Some(tv) = tok_tbl.get(sym.as_str())? else {
                continue;
            };
            let tok: TokenRecord = serde_json::from_slice(tv.value())
                .map_err(|e| EngineError::Storage(e.to_string()))?;
            let owned = staked
                .get(&sym)
                .copied()
                .unwrap_or(0)
                .saturating_add(del_out.get(&sym).copied().unwrap_or(0));
            let sk = symbol_account_key(&sym, account);
            let rec = match sr_tbl.get(sk.as_str())? {
                Some(v) => Some(
                    serde_json::from_slice::<StakeRewardAccountRecord>(v.value())
                        .map_err(|e| EngineError::Storage(e.to_string()))?,
                ),
                None => None,
            };
            let acc = parse_u256_str(&tok.stake_rewards.acc_reward_per_share)?;
            let debt = match &rec {
                Some(r_rec) => parse_u256_str(&r_rec.reward_debt)?,
                None => U256::ZERO,
            };
            let pend = rec.map(|r_rec| r_rec.pending_claimable).unwrap_or(0);
            let entitled = mul_div_floor_u512(owned, acc, REWARD_ACC_SCALE)?;
            let claimable = pend.saturating_add(u128::try_from(entitled.saturating_sub(debt)).unwrap_or(0));
            if claimable > 0 {
                out.insert(sym, claimable);
            }
        }
        Ok(out)
    }

    fn list_account_u128_prefix(
        &self,
        table: redb::TableDefinition<&str, u128>,
        account: &str,
    ) -> Result<BTreeMap<String, u128>, EngineError> {
        let r = self.begin_read()?;
        let t = r.open_table(table)?;
        let prefix = format!("{account}:");
        let end = format!("{account};");
        let mut out = BTreeMap::new();
        for entry in t.range(prefix.as_str()..end.as_str())? {
            let (k, v) = entry?;
            let val = v.value();
            if val > 0 {
                if let Some(sym) = k.value().strip_prefix(&prefix) {
                    out.insert(sym.to_string(), val);
                }
            }
        }
        Ok(out)
    }

    pub fn list_account_balances(&self, account: &str) -> Result<BTreeMap<String, u128>, EngineError> {
        self.list_account_u128_prefix(BALANCES, account)
    }

    pub fn list_account_staked(&self, account: &str) -> Result<BTreeMap<String, u128>, EngineError> {
        self.list_account_u128_prefix(STAKED_BALANCES, account)
    }

    pub fn list_account_delegated_out(
        &self,
        account: &str,
    ) -> Result<BTreeMap<String, u128>, EngineError> {
        self.list_account_u128_prefix(DELEGATED_OUT, account)
    }

    pub fn list_account_delegated_in(
        &self,
        account: &str,
    ) -> Result<BTreeMap<String, u128>, EngineError> {
        self.list_account_u128_prefix(DELEGATED_IN, account)
    }

    pub fn list_account_pending_unstake_totals(
        &self,
        account: &str,
    ) -> Result<BTreeMap<String, u128>, EngineError> {
        self.list_account_u128_prefix(PENDING_UNSTAKE_TOTALS, account)
    }

    pub fn list_account_pending_unstakes(
        &self,
        account: &str,
        limit: usize,
    ) -> Result<Vec<UnstakeRecord>, EngineError> {
        let r = self.begin_read()?;
        // The unlock index is global (no per-account key), so first read this account's
        // consensus-maintained pending counts (`account:symbol -> n`, a prefix range): return
        // immediately when it has none, and stop the global scan once all of them are found.
        let counts = r.open_table(ACCOUNT_PENDING_UNSTAKES)?;
        let prefix = format!("{account}:");
        let end = format!("{account};");
        let mut expected: u64 = 0;
        for entry in counts.range(prefix.as_str()..end.as_str())? {
            expected = expected.saturating_add(entry?.1.value());
        }
        let want = usize::try_from(expected).unwrap_or(usize::MAX).min(limit);
        let mut out = Vec::new();
        if want == 0 {
            return Ok(out);
        }

        // Peek only `account`/`status` and fully decode matches only.
        #[derive(Deserialize)]
        struct UnstakePeek<'a> {
            #[serde(borrow)]
            account: std::borrow::Cow<'a, str>,
            status: UnstakeStatus,
        }
        let idx = r.open_table(PENDING_UNSTAKES_BY_UNLOCK)?;
        let t = r.open_table(UNSTAKES)?;
        for entry in idx.iter()? {
            let (k, _) = entry?;
            let (_, uid) = k.value();
            if let Some(v) = t.get(uid)? {
                let p: UnstakePeek = serde_json::from_slice(v.value())
                    .map_err(|e| EngineError::Storage(e.to_string()))?;
                if p.account != account || p.status != UnstakeStatus::Pending {
                    continue;
                }
                let rec: UnstakeRecord = serde_json::from_slice(v.value())
                    .map_err(|e| EngineError::Storage(e.to_string()))?;
                out.push(rec);
                if out.len() >= want {
                    break;
                }
            }
        }
        Ok(out)
    }

    pub fn list_symbol_stakers(
        &self,
        symbol: &str,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<StakerSummary>, EngineError> {
        let r = self.begin_read()?;
        let idx = r.open_table(STAKERS_BY_SYMBOL)?;
        let staked_t = r.open_table(STAKED_BALANCES)?;
        let del_in_t = r.open_table(DELEGATED_IN)?;
        let del_out_t = r.open_table(DELEGATED_OUT)?;
        let pend_t = r.open_table(PENDING_UNSTAKE_TOTALS)?;

        let mut out = Vec::new();
        for entry in idx.range((symbol, "")..=(symbol, "\u{10ffff}"))? {
            let (k, _) = entry?;
            let (_, acct) = k.value();
            let bk = balance_key(acct, symbol);
            let staked = staked_t.get(bk.as_str())?.map(|v| v.value()).unwrap_or(0);
            let delegated_in = del_in_t.get(bk.as_str())?.map(|v| v.value()).unwrap_or(0);
            let delegated_out = del_out_t.get(bk.as_str())?.map(|v| v.value()).unwrap_or(0);
            let pending_unstake = pend_t.get(bk.as_str())?.map(|v| v.value()).unwrap_or(0);
            let effective_stake = staked.saturating_add(delegated_in);
            if effective_stake > 0 || delegated_out > 0 || pending_unstake > 0 {
                out.push(StakerSummary {
                    account: acct.to_string(),
                    staked,
                    delegated_in,
                    delegated_out,
                    effective_stake,
                    pending_unstake,
                });
            }
        }
        out.sort_by(|a, b| {
            b.effective_stake
                .cmp(&a.effective_stake)
                .then_with(|| a.account.cmp(&b.account))
        });
        Ok(out.into_iter().skip(offset).take(limit).collect())
    }

    /// Return the ranked token holder rich list for `symbol` (`liquid + owned_staked +
    /// pending_unstake + open orders/intents`), along with total non-zero holder count.
    /// Read-only over existing consensus tables — does not modify state or `state_root`.
    pub fn list_symbol_holders(
        &self,
        symbol: &str,
        limit: usize,
        offset: usize,
    ) -> Result<(Vec<TokenHolderSummary>, usize), EngineError> {
        let r = self.begin_read()?;
        let bal_t = r.open_table(BALANCES)?;
        let staker_idx = r.open_table(STAKERS_BY_SYMBOL)?;
        let staked_t = r.open_table(STAKED_BALANCES)?;
        let del_out_t = r.open_table(DELEGATED_OUT)?;
        let pend_t = r.open_table(PENDING_UNSTAKE_TOTALS)?;
        let open_orders_idx = r.open_table(OPEN_ORDERS_BY_EXPIRY)?;
        let orders_t = r.open_table(ORDERS)?;
        let open_intents_idx = r.open_table(OPEN_INTENTS_BY_EXPIRY)?;
        let intents_t = r.open_table(INTENTS)?;

        #[derive(Default)]
        struct Acc {
            liquid: u128,
            staked: u128,
            delegated_out: u128,
            pending_unstake: u128,
            in_orders: u128,
        }

        let mut by_acct: BTreeMap<String, Acc> = BTreeMap::new();
        let suffix = format!(":{symbol}");

        // 1. Liquid balances (`"{account}:{symbol}" -> u128`)
        for entry in bal_t.iter()? {
            let (k, v) = entry?;
            let val = v.value();
            if val == 0 {
                continue;
            }
            if let Some(acct) = k.value().strip_suffix(suffix.as_str()) {
                if !acct.is_empty() {
                    by_acct.entry(acct.to_string()).or_default().liquid = val;
                }
            }
        }

        // 2. Owned stake (self-staked + delegated_out) and pending unstake/undelegate
        for entry in staker_idx.range((symbol, "")..=(symbol, "\u{10ffff}"))? {
            let (k, _) = entry?;
            let (_, acct) = k.value();
            let bk = balance_key(acct, symbol);
            let self_staked = staked_t.get(bk.as_str())?.map(|v| v.value()).unwrap_or(0);
            let del_out = del_out_t.get(bk.as_str())?.map(|v| v.value()).unwrap_or(0);
            let pend = pend_t.get(bk.as_str())?.map(|v| v.value()).unwrap_or(0);
            let owned_staked = self_staked.saturating_add(del_out);
            if owned_staked > 0 || pend > 0 {
                let acc = by_acct.entry(acct.to_string()).or_default();
                acc.staked = owned_staked;
                acc.delegated_out = del_out;
                acc.pending_unstake = pend;
            }
        }

        // 3. Tokens locked in open sell limit orders (available + claimed)
        #[derive(Deserialize)]
        struct OrderHolderPeek<'a> {
            #[serde(borrow)]
            seller: std::borrow::Cow<'a, str>,
            #[serde(borrow)]
            token: std::borrow::Cow<'a, str>,
            status: OrderStatus,
            #[serde(with = "u128_str")]
            sell_available: u128,
            #[serde(with = "u128_str")]
            sell_claimed: u128,
        }
        for entry in open_orders_idx.iter()? {
            let (k, _) = entry?;
            let (_, oid) = k.value();
            if let Some(v) = orders_t.get(oid)? {
                let p: OrderHolderPeek = serde_json::from_slice(v.value())
                    .map_err(|e| EngineError::Storage(e.to_string()))?;
                if p.status == OrderStatus::Open && p.token == symbol {
                    let locked = p.sell_available.saturating_add(p.sell_claimed);
                    if locked > 0 {
                        let acc = by_acct.entry(p.seller.into_owned()).or_default();
                        acc.in_orders = acc.in_orders.saturating_add(locked);
                    }
                }
            }
        }

        // 4. Tokens locked in open sell intents
        #[derive(Deserialize)]
        struct IntentHolderPeek<'a> {
            #[serde(borrow)]
            seller: std::borrow::Cow<'a, str>,
            #[serde(borrow)]
            token: std::borrow::Cow<'a, str>,
            status: IntentStatus,
            #[serde(with = "u128_str")]
            sell_amount: u128,
        }
        for entry in open_intents_idx.iter()? {
            let (k, _) = entry?;
            let (_, iid) = k.value();
            if let Some(v) = intents_t.get(iid)? {
                let p: IntentHolderPeek = serde_json::from_slice(v.value())
                    .map_err(|e| EngineError::Storage(e.to_string()))?;
                if p.status == IntentStatus::Open && p.token == symbol && p.sell_amount > 0 {
                    let acc = by_acct.entry(p.seller.into_owned()).or_default();
                    acc.in_orders = acc.in_orders.saturating_add(p.sell_amount);
                }
            }
        }

        let mut out: Vec<TokenHolderSummary> = by_acct
            .into_iter()
            .filter_map(|(account, acc)| {
                let total = acc
                    .liquid
                    .saturating_add(acc.staked)
                    .saturating_add(acc.pending_unstake)
                    .saturating_add(acc.in_orders);
                if total == 0 {
                    return None;
                }
                Some(TokenHolderSummary {
                    account,
                    liquid: acc.liquid,
                    staked: acc.staked,
                    delegated_out: acc.delegated_out,
                    pending_unstake: acc.pending_unstake,
                    in_orders: acc.in_orders,
                    total,
                })
            })
            .collect();

        let total_holders = out.len();
        out.sort_by(|a, b| b.total.cmp(&a.total).then_with(|| a.account.cmp(&b.account)));
        let page = out.into_iter().skip(offset).take(limit).collect();
        Ok((page, total_holders))
    }

    pub fn list_orders(
        &self,
        token: Option<&str>,
        status: Option<OrderStatus>,
        limit: usize,
    ) -> Result<Vec<OrderRecord>, EngineError> {
        self.list_orders_filtered(token, None, status, limit)
    }

    pub fn list_orders_filtered(
        &self,
        token: Option<&str>,
        seller: Option<&str>,
        status: Option<OrderStatus>,
        limit: usize,
    ) -> Result<Vec<OrderRecord>, EngineError> {
        let r = self.begin_read()?;
        let t = r.open_table(ORDERS)?;
        let mut out = Vec::new();
        if status == Some(OrderStatus::Open) {
            // O(open) indexed lookup sorted by cheapest unit price ascending (prevents Sybil newest-ID pagination eclipse).
            // The scan is deliberately not capped (a cap by expiry order would re-open that eclipse),
            // but each order is only peeked for the ranking fields, filtered before any full
            // decode, and kept in a bounded top-`limit` heap: O(limit) memory, no full sort.
            #[derive(Deserialize)]
            struct OrderPeek<'a> {
                #[serde(borrow)]
                seller: std::borrow::Cow<'a, str>,
                #[serde(borrow)]
                token: std::borrow::Cow<'a, str>,
                status: OrderStatus,
                #[serde(with = "u128_str")]
                sell_total: u128,
                #[serde(with = "u128_str")]
                want_hive: u128,
            }
            #[derive(PartialEq, Eq)]
            struct Ranked {
                want_hive: u128,
                sell_total: u128,
                order_id: u64,
            }
            impl Ord for Ranked {
                fn cmp(&self, b: &Self) -> std::cmp::Ordering {
                    let lhs = U256::from(self.want_hive).saturating_mul(U256::from(b.sell_total));
                    let rhs = U256::from(b.want_hive).saturating_mul(U256::from(self.sell_total));
                    lhs.cmp(&rhs).then_with(|| self.order_id.cmp(&b.order_id))
                }
            }
            impl PartialOrd for Ranked {
                fn partial_cmp(&self, b: &Self) -> Option<std::cmp::Ordering> {
                    Some(self.cmp(b))
                }
            }

            let idx = r.open_table(OPEN_ORDERS_BY_EXPIRY)?;
            let mut best = std::collections::BinaryHeap::with_capacity(limit.saturating_add(1));
            for entry in idx.iter()? {
                let (k, _) = entry?;
                let oid = k.value().1;
                let Some(v) = t.get(oid)? else {
                    continue;
                };
                let p: OrderPeek = serde_json::from_slice(v.value())
                    .map_err(|e| EngineError::Storage(e.to_string()))?;
                if p.status != OrderStatus::Open {
                    continue;
                }
                if let Some(tok) = token {
                    if p.token != tok {
                        continue;
                    }
                }
                if let Some(sel) = seller {
                    if !p.seller.eq_ignore_ascii_case(sel) {
                        continue;
                    }
                }
                best.push(Ranked {
                    want_hive: p.want_hive,
                    sell_total: p.sell_total,
                    order_id: oid,
                });
                if best.len() > limit {
                    best.pop();
                }
            }
            for ranked in best.into_sorted_vec() {
                let Some(v) = t.get(ranked.order_id)? else {
                    continue;
                };
                out.push(
                    serde_json::from_slice(v.value())
                        .map_err(|e| EngineError::Storage(e.to_string()))?,
                );
            }
            return Ok(out);
        }
        for entry in t.iter()?.rev().take(MAX_HISTORY_SCAN) {
            let (_, v) = entry?;
            let o: OrderRecord =
                serde_json::from_slice(v.value()).map_err(|e| EngineError::Storage(e.to_string()))?;
            if let Some(tok) = token {
                if o.token != tok {
                    continue;
                }
            }
            if let Some(sel) = seller {
                if !o.seller.eq_ignore_ascii_case(sel) {
                    continue;
                }
            }
            if let Some(st) = status {
                if o.status != st {
                    continue;
                }
            }
            out.push(o);
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    pub fn list_active_claims(
        &self,
        token: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ClaimRecord>, EngineError> {
        self.list_active_claims_filtered(token, None, limit)
    }

    pub fn list_active_claims_filtered(
        &self,
        token: Option<&str>,
        buyer: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ClaimRecord>, EngineError> {
        let r = self.begin_read()?;
        let t = r.open_table(CLAIMS)?;
        let idx = r.open_table(ACTIVE_CLAIMS_BY_EXPIRY)?;
        let mut out = Vec::new();
        for entry in idx.iter()? {
            let (k, _) = entry?;
            let cid = k.value().1;
            let Some(v) = t.get(cid)? else {
                continue;
            };
            let c: ClaimRecord =
                serde_json::from_slice(v.value()).map_err(|e| EngineError::Storage(e.to_string()))?;
            if c.status != ClaimStatus::Active {
                continue;
            }
            if let Some(tok) = token {
                if c.token != tok {
                    continue;
                }
            }
            if let Some(b) = buyer {
                if c.buyer != b {
                    continue;
                }
            }
            out.push(c);
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    pub fn list_intents(
        &self,
        token: Option<&str>,
        seller: Option<&str>,
        solver: Option<&str>,
        status: Option<IntentStatus>,
        limit: usize,
    ) -> Result<Vec<IntentRecord>, EngineError> {
        self.list_intents_paged(token, seller, solver, status, None, limit)
    }

    /// Paginated intent listing. When `status == Some(IntentStatus::Open)` and `after_cursor`
    /// is `Some((expiry_block, intent_id))`, resumes strictly after that `(expiry_block, intent_id)`
    /// in `OPEN_INTENTS_BY_EXPIRY` so solvers can walk past short-TTL spam pages.
    pub fn list_intents_paged(
        &self,
        token: Option<&str>,
        seller: Option<&str>,
        solver: Option<&str>,
        status: Option<IntentStatus>,
        after_cursor: Option<(u64, u64)>,
        limit: usize,
    ) -> Result<Vec<IntentRecord>, EngineError> {
        let r = self.begin_read()?;
        let t = r.open_table(INTENTS)?;
        let mut out = Vec::new();
        let cap = limit.clamp(1, 200);
        if status == Some(IntentStatus::Open) {
            let idx = r.open_table(OPEN_INTENTS_BY_EXPIRY)?;
            let start = match after_cursor {
                Some((exp, u64::MAX)) => (exp.saturating_add(1), 0u64),
                Some((exp, iid)) => (exp, iid + 1),
                None => (0u64, 0u64),
            };
            for entry in idx.range(start..)? {
                let (k, _) = entry?;
                let iid = k.value().1;
                let Some(v) = t.get(iid)? else {
                    continue;
                };
                let rec: IntentRecord = serde_json::from_slice(v.value())
                    .map_err(|e| EngineError::Storage(e.to_string()))?;
                if rec.status != IntentStatus::Open {
                    continue;
                }
                if let Some(tok) = token {
                    if rec.token != tok {
                        continue;
                    }
                }
                if let Some(s) = seller {
                    if rec.seller != s {
                        continue;
                    }
                }
                if let Some(sv) = solver {
                    if rec.solver != sv {
                        continue;
                    }
                }
                out.push(rec);
                if out.len() >= cap {
                    break;
                }
            }
            return Ok(out);
        }
        for entry in t.iter()?.rev().take(MAX_HISTORY_SCAN) {
            let (_, v) = entry?;
            let rec: IntentRecord =
                serde_json::from_slice(v.value()).map_err(|e| EngineError::Storage(e.to_string()))?;
            if let Some(tok) = token {
                if rec.token != tok {
                    continue;
                }
            }
            if let Some(s) = seller {
                if rec.seller != s {
                    continue;
                }
            }
            if let Some(sv) = solver {
                if rec.solver != sv {
                    continue;
                }
            }
            if let Some(st) = status {
                if rec.status != st {
                    continue;
                }
            }
            out.push(rec);
            if out.len() >= cap {
                break;
            }
        }
        Ok(out)
    }

    pub fn list_market_candles(
        &self,
        symbol: &str,
        interval: CandleInterval,
        limit: usize,
    ) -> Result<Vec<CandleRecord>, EngineError> {
        let r = self.begin_read()?;
        let t = r.open_table(CANDLES)?;
        let iv = interval.as_str();
        let cap = limit.clamp(1, 500);
        let mut out = Vec::new();
        for entry in t.range((symbol, iv, 0u64)..=(symbol, iv, u64::MAX))?.rev() {
            let (_, v) = entry?;
            let rec: CandleRecord =
                serde_json::from_slice(v.value()).map_err(|e| EngineError::Storage(e.to_string()))?;
            out.push(rec);
            if out.len() >= cap {
                break;
            }
        }
        out.reverse();
        Ok(out)
    }

    pub fn list_markets(&self) -> Result<Vec<MarketSummaryRecord>, EngineError> {
        let r = self.begin_read()?;
        let meta = r.open_table(META)?;
        let synced = read_u64_meta(&meta, "synced_block")?;
        let cutoff_24h = synced.saturating_sub(28_800);

        let tok_tbl = r.open_table(TOKENS)?;
        let stats_tbl = r.open_table(MARKET_STATS)?;
        let orders_tbl = r.open_table(ORDERS)?;
        let candles_tbl = r.open_table(CANDLES)?;

        // Pre-aggregate open sell order stats by symbol
        let mut ask_by_sym: BTreeMap<String, (Option<f64>, usize, u128)> = BTreeMap::new();
        let mut prec_by_sym: BTreeMap<String, u8> = BTreeMap::new();
        let mut symbols: Vec<String> = Vec::new();
        for entry in tok_tbl.iter()? {
            let (_, v) = entry?;
            let tok: TokenRecord = serde_json::from_slice(v.value())
                .map_err(|e| EngineError::Storage(e.to_string()))?;
            prec_by_sym.insert(tok.symbol.clone(), tok.precision);
            symbols.push(tok.symbol);
        }

        // Aggregation needs every open order, so decode only the fields it uses
        // (no per-order `seller` String); the API layer additionally caches the result per block.
        #[derive(Deserialize)]
        struct OrderPeek<'a> {
            #[serde(borrow)]
            token: std::borrow::Cow<'a, str>,
            status: OrderStatus,
            #[serde(with = "u128_str")]
            sell_total: u128,
            #[serde(with = "u128_str")]
            sell_available: u128,
            #[serde(with = "u128_str")]
            want_hive: u128,
        }
        let open_orders_idx = r.open_table(OPEN_ORDERS_BY_EXPIRY)?;
        for entry in open_orders_idx.iter()? {
            let (k, _) = entry?;
            let oid = k.value().1;
            let Some(v) = orders_tbl.get(oid)? else {
                continue;
            };
            let o: OrderPeek = serde_json::from_slice(v.value())
                .map_err(|e| EngineError::Storage(e.to_string()))?;
            if o.status != OrderStatus::Open || o.sell_available == 0 || o.sell_total == 0 {
                continue;
            }
            let prec = prec_by_sym.get(o.token.as_ref()).copied().unwrap_or(3);
            let tok_whole = (o.sell_total as f64) / 10f64.powi(prec as i32);
            let hive_whole = (o.want_hive as f64) / 1_000.0;
            let unit_price = if tok_whole > 0.0 {
                hive_whole / tok_whole
            } else {
                0.0
            };
            let rem_hive_u256 = U256::from(o.sell_available)
                .saturating_mul(U256::from(o.want_hive))
                / U256::from(o.sell_total);
            let rem_hive = u128::try_from(rem_hive_u256).unwrap_or(u128::MAX);
            // Skip unclaimable dust orders (`rem_hive == 0`) so they cannot pin `best_ask_hive`.
            if rem_hive == 0 {
                continue;
            }
            let slot = ask_by_sym.entry(o.token.into_owned()).or_insert((None, 0, 0));
            if unit_price > 0.0 {
                slot.0 = Some(match slot.0 {
                    Some(cur) => cur.min(unit_price),
                    None => unit_price,
                });
            }
            slot.1 += 1;
            slot.2 = slot.2.saturating_add(rem_hive);
        }

        let mut out = Vec::new();
        for sym in symbols {
            let stats: Option<MarketStatsRecord> = match stats_tbl.get(sym.as_str())? {
                Some(v) => Some(
                    serde_json::from_slice(v.value())
                        .map_err(|e| EngineError::Storage(e.to_string()))?,
                ),
                None => None,
            };

            // Compute 24h HIVE volume & 24h price change from 1h candles
            let mut vol_24h_hive: u128 = 0;
            let mut open_24h: Option<f64> = None;
            let mut close_24h: Option<f64> = None;
            for entry in candles_tbl.range((sym.as_str(), "1h", cutoff_24h)..=(sym.as_str(), "1h", u64::MAX))? {
                let (_, v) = entry?;
                let c: CandleRecord = serde_json::from_slice(v.value())
                    .map_err(|e| EngineError::Storage(e.to_string()))?;
                vol_24h_hive = vol_24h_hive.saturating_add(c.volume_hive);
                if open_24h.is_none() && c.open > 0.0 {
                    open_24h = Some(c.open);
                }
                if c.close > 0.0 {
                    close_24h = Some(c.close);
                }
            }
            let price_change_24h_pct = match (open_24h, close_24h) {
                (Some(o), Some(c)) if o > 0.0 => Some(((c - o) / o) * 100.0),
                _ => None,
            };

            let (best_ask_hive, open_orders_count, open_sell_depth_hive) =
                ask_by_sym.get(&sym).copied().unwrap_or((None, 0, 0));

            out.push(MarketSummaryRecord {
                symbol: sym,
                last_price_hive: stats.as_ref().map(|s| s.last_price_hive).filter(|p| *p > 0.0),
                best_ask_hive,
                open_orders_count,
                open_sell_depth_hive,
                volume_24h_hive: vol_24h_hive,
                price_change_24h_pct,
                total_volume_hive: stats.as_ref().map(|s| s.total_volume_hive).unwrap_or(0),
                total_trades: stats.as_ref().map(|s| s.total_trades).unwrap_or(0),
            });
        }

        out.sort_by(|a, b| {
            b.volume_24h_hive
                .cmp(&a.volume_24h_hive)
                .then_with(|| b.open_sell_depth_hive.cmp(&a.open_sell_depth_hive))
                .then_with(|| a.symbol.cmp(&b.symbol))
        });
        Ok(out)
    }

    pub fn list_nodes(&self) -> Result<Vec<NodeRecord>, EngineError> {
        let r = self.begin_read()?;
        let t = r.open_table(NODES)?;
        let mut out = Vec::new();
        for entry in t.iter()? {
            let (_, v) = entry?;
            let rec: NodeRecord = serde_json::from_slice(v.value())
                .map_err(|e| EngineError::Storage(e.to_string()))?;
            out.push(rec);
        }
        out.sort_by(|a, b| {
            b.updated_block
                .cmp(&a.updated_block)
                .then_with(|| a.account.cmp(&b.account))
        });
        Ok(out)
    }

    pub fn list_solvers(&self, token: Option<&str>) -> Result<Vec<SolverRecord>, EngineError> {
        let r = self.begin_read()?;
        let t = r.open_table(SOLVERS)?;
        let mut out = Vec::new();
        for entry in t.iter()? {
            let (_, v) = entry?;
            let rec: SolverRecord = serde_json::from_slice(v.value())
                .map_err(|e| EngineError::Storage(e.to_string()))?;
            if let Some(tok) = token {
                if !rec.tokens.iter().any(|s| s == tok) {
                    continue;
                }
            }
            out.push(rec);
        }
        out.sort_by(|a, b| {
            b.updated_block
                .cmp(&a.updated_block)
                .then_with(|| a.account.cmp(&b.account))
        });
        Ok(out)
    }

    pub fn list_events(
        &self,
        account: Option<&str>,
        block_num: Option<u64>,
        limit: usize,
    ) -> Result<Vec<EventRecord>, EngineError> {
        self.list_events_filtered(account, block_num, None, None, limit)
    }

    pub fn list_events_filtered(
        &self,
        account: Option<&str>,
        block_num: Option<u64>,
        kind: Option<&str>,
        tx_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<EventRecord>, EngineError> {
        self.list_events_filtered_paged(account, None, block_num, kind, tx_id, None, limit)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn list_events_filtered_paged(
        &self,
        account: Option<&str>,
        to: Option<&str>,
        block_num: Option<u64>,
        kind: Option<&str>,
        tx_id: Option<&str>,
        before_event_id: Option<u64>,
        limit: usize,
    ) -> Result<Vec<EventRecord>, EngineError> {
        self.list_events_query(EventsFilter {
            account,
            to,
            block_num,
            kind,
            token: None,
            tx_id,
            before_event_id,
            limit,
        })
    }

    pub fn list_events_query(&self, filter: EventsFilter<'_>) -> Result<Vec<EventRecord>, EngineError> {
        let account = filter.account.map(str::trim).filter(|s| !s.is_empty());
        let to = filter.to.map(str::trim).filter(|s| !s.is_empty());
        let kind = filter.kind.map(str::trim).filter(|s| !s.is_empty());
        let token_owned = filter
            .token
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty());
        let token = token_owned.as_deref();
        let tx_id = filter.tx_id.map(str::trim).filter(|s| !s.is_empty());
        let cap = filter.limit.clamp(1, 200);
        let max_id = match filter.before_event_id {
            Some(0) => return Ok(Vec::new()),
            Some(c) => c - 1,
            None => u64::MAX,
        };

        let r = self.begin_read()?;
        let t = r.open_table(EVENTS)?;
        let mut out = Vec::new();
        let matches = |rec: &EventRecord| -> bool {
            if let Some(acct) = account {
                if !rec.actor.eq_ignore_ascii_case(acct) {
                    return false;
                }
            }
            if let Some(recipient) = to {
                let single_match = rec
                    .details
                    .get("to")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case(recipient));
                let batch_match = !single_match
                    && rec
                        .details
                        .get("recipients")
                        .and_then(|v| v.as_array())
                        .is_some_and(|arr| {
                            arr.iter().any(|item| {
                                item.as_array()
                                    .and_then(|pair| pair.first())
                                    .and_then(|v| v.as_str())
                                    .is_some_and(|s| s.eq_ignore_ascii_case(recipient))
                            })
                        });
                if !single_match && !batch_match {
                    return false;
                }
            }
            if let Some(k) = kind {
                if rec.kind != k && !rec.kind.starts_with(k) {
                    return false;
                }
            }
            if let Some(tok) = token {
                if event_token_symbol(&rec.details).as_deref() != Some(tok) {
                    return false;
                }
            }
            if let Some(tid) = tx_id {
                if rec.tx_id != tid {
                    return false;
                }
            }
            true
        };

        let push_if_match = |ev_id: u64, out: &mut Vec<EventRecord>| -> Result<bool, EngineError> {
            let Some(v) = t.get(ev_id)? else {
                return Ok(false);
            };
            let rec: EventRecord = serde_json::from_slice(v.value())
                .map_err(|e| EngineError::Storage(e.to_string()))?;
            if matches(&rec) {
                out.push(rec);
            }
            Ok(out.len() >= cap)
        };

        // 1. Block filter (ascending within block, matching historical behavior).
        if let Some(bn) = filter.block_num {
            let idx = r.open_table(EVENTS_BY_BLOCK)?;
            for entry in idx.range((bn, 0u64)..=(bn, max_id))? {
                let (k, _) = entry?;
                let (_, ev_id) = k.value();
                if push_if_match(ev_id, &mut out)? {
                    break;
                }
            }
            return Ok(out);
        }

        // 2. Exact tx_id filter.
        if let Some(tid) = tx_id {
            let idx = r.open_table(EVENTS_BY_TX)?;
            let mut scanned = 0usize;
            for entry in idx.range((tid, 0u64)..=(tid, max_id))?.rev() {
                scanned += 1;
                if scanned > MAX_EVENT_SCAN {
                    break;
                }
                let (k, _) = entry?;
                if push_if_match(k.value().1, &mut out)? {
                    break;
                }
            }
            return Ok(out);
        }

        // 3. Composite token + kind index (prefix-aware k-way descending merge).
        if let (Some(tok), Some(k)) = (token, kind) {
            let idx = r.open_table(EVENTS_BY_TOKEN_KIND)?;
            let matching_kinds = matching_kinds_for_pair_prefix(&idx, tok, k)?;
            let mut iters = Vec::with_capacity(matching_kinds.len());
            for mk in &matching_kinds {
                iters.push(idx.range((tok, mk.as_str(), 0u64)..=(tok, mk.as_str(), max_id))?.rev());
            }
            let mut heads: Vec<Option<u64>> = Vec::with_capacity(iters.len());
            for it in &mut iters {
                let next_id = match it.next() {
                    Some(Ok((key, _))) => Some(key.value().2),
                    Some(Err(e)) => return Err(e.into()),
                    None => None,
                };
                heads.push(next_id);
            }
            let mut scanned = 0usize;
            while scanned < MAX_EVENT_SCAN {
                let Some((best_i, best_id)) = heads
                    .iter()
                    .enumerate()
                    .filter_map(|(i, v)| v.map(|id| (i, id)))
                    .max_by_key(|&(_, id)| id)
                else {
                    break;
                };
                heads[best_i] = match iters[best_i].next() {
                    Some(Ok((key, _))) => Some(key.value().2),
                    Some(Err(e)) => return Err(e.into()),
                    None => None,
                };
                scanned += 1;
                if push_if_match(best_id, &mut out)? {
                    break;
                }
            }
            return Ok(out);
        }

        // 4. Composite actor + kind index (prefix-aware k-way descending merge).
        if let (Some(acct), Some(k)) = (account, kind) {
            let acct_low = acct.to_ascii_lowercase();
            let idx = r.open_table(EVENTS_BY_ACTOR_KIND)?;
            let matching_kinds = matching_kinds_for_pair_prefix(&idx, &acct_low, k)?;
            let mut iters = Vec::with_capacity(matching_kinds.len());
            for mk in &matching_kinds {
                iters.push(
                    idx.range((acct_low.as_str(), mk.as_str(), 0u64)..=(acct_low.as_str(), mk.as_str(), max_id))?
                        .rev(),
                );
            }
            let mut heads: Vec<Option<u64>> = Vec::with_capacity(iters.len());
            for it in &mut iters {
                let next_id = match it.next() {
                    Some(Ok((key, _))) => Some(key.value().2),
                    Some(Err(e)) => return Err(e.into()),
                    None => None,
                };
                heads.push(next_id);
            }
            let mut scanned = 0usize;
            while scanned < MAX_EVENT_SCAN {
                let Some((best_i, best_id)) = heads
                    .iter()
                    .enumerate()
                    .filter_map(|(i, v)| v.map(|id| (i, id)))
                    .max_by_key(|&(_, id)| id)
                else {
                    break;
                };
                heads[best_i] = match iters[best_i].next() {
                    Some(Ok((key, _))) => Some(key.value().2),
                    Some(Err(e)) => return Err(e.into()),
                    None => None,
                };
                scanned += 1;
                if push_if_match(best_id, &mut out)? {
                    break;
                }
            }
            return Ok(out);
        }

        // 5. Recipient (`to`) index.
        if let Some(recipient) = to {
            let rec_low = recipient.to_ascii_lowercase();
            let idx = r.open_table(EVENTS_BY_RECIPIENT)?;
            let mut scanned = 0usize;
            for entry in idx.range((rec_low.as_str(), 0u64)..=(rec_low.as_str(), max_id))?.rev() {
                scanned += 1;
                if scanned > MAX_EVENT_SCAN {
                    break;
                }
                let (k, _) = entry?;
                if push_if_match(k.value().1, &mut out)? {
                    break;
                }
            }
            return Ok(out);
        }

        // 6. Token index.
        if let Some(tok) = token {
            let idx = r.open_table(EVENTS_BY_TOKEN)?;
            let mut scanned = 0usize;
            for entry in idx.range((tok, 0u64)..=(tok, max_id))?.rev() {
                scanned += 1;
                if scanned > MAX_EVENT_SCAN {
                    break;
                }
                let (k, _) = entry?;
                if push_if_match(k.value().1, &mut out)? {
                    break;
                }
            }
            return Ok(out);
        }

        // 7. Actor (`account`) index.
        if let Some(acct) = account {
            let acct_low = acct.to_ascii_lowercase();
            let idx = r.open_table(EVENTS_BY_ACTOR)?;
            let mut scanned = 0usize;
            for entry in idx.range((acct_low.as_str(), 0u64)..=(acct_low.as_str(), max_id))?.rev() {
                scanned += 1;
                if scanned > MAX_EVENT_SCAN {
                    break;
                }
                let (k, _) = entry?;
                if push_if_match(k.value().1, &mut out)? {
                    break;
                }
            }
            return Ok(out);
        }

        // 8. Kind index (prefix-aware k-way descending merge).
        if let Some(k) = kind {
            let idx = r.open_table(EVENTS_BY_KIND)?;
            let matching_kinds = matching_kinds_for_prefix(&idx, k)?;
            let mut iters = Vec::with_capacity(matching_kinds.len());
            for mk in &matching_kinds {
                iters.push(idx.range((mk.as_str(), 0u64)..=(mk.as_str(), max_id))?.rev());
            }
            let mut heads: Vec<Option<u64>> = Vec::with_capacity(iters.len());
            for it in &mut iters {
                let next_id = match it.next() {
                    Some(Ok((key, _))) => Some(key.value().1),
                    Some(Err(e)) => return Err(e.into()),
                    None => None,
                };
                heads.push(next_id);
            }
            let mut scanned = 0usize;
            while scanned < MAX_EVENT_SCAN {
                let Some((best_i, best_id)) = heads
                    .iter()
                    .enumerate()
                    .filter_map(|(i, v)| v.map(|id| (i, id)))
                    .max_by_key(|&(_, id)| id)
                else {
                    break;
                };
                heads[best_i] = match iters[best_i].next() {
                    Some(Ok((key, _))) => Some(key.value().1),
                    Some(Err(e)) => return Err(e.into()),
                    None => None,
                };
                scanned += 1;
                if push_if_match(best_id, &mut out)? {
                    break;
                }
            }
            return Ok(out);
        }

        // 9. Unfiltered scan from head (or cursor).
        let mut scanned = 0usize;
        for entry in t.range(0u64..=max_id)?.rev() {
            scanned += 1;
            if scanned > MAX_EVENT_SCAN {
                break;
            }
            let (_, v) = entry?;
            let rec: EventRecord =
                serde_json::from_slice(v.value()).map_err(|e| EngineError::Storage(e.to_string()))?;
            if !matches(&rec) {
                continue;
            }
            out.push(rec);
            if out.len() >= cap {
                break;
            }
        }
        Ok(out)
    }

    /// Compute a deterministic, non-consensus usage leaderboard over recent fee-backed swap events
    /// (`order.filled`, `intent.filled` on `SWAP`, and `l1.swap`). Every `hivedexd` node retaining
    /// the window computes identical rankings without any external database or price oracle.
    ///
    /// The last value is `true` when the window holds more scored events than are read; the
    /// rows then cover only the newest ones.
    pub fn usage_leaderboard(
        &self,
        window_blocks: u64,
        limit: usize,
    ) -> Result<(u64, u64, Vec<UsageLeaderboardRow>, bool), EngineError> {
        const MAX_LEADERBOARD_EVENTS_SCAN: usize = 20_000;
        self.usage_leaderboard_scan(window_blocks, limit, MAX_LEADERBOARD_EVENTS_SCAN)
    }

    pub(crate) fn usage_leaderboard_scan(
        &self,
        window_blocks: u64,
        limit: usize,
        max_scan: usize,
    ) -> Result<(u64, u64, Vec<UsageLeaderboardRow>, bool), EngineError> {
        const MAX_SINGLE_EVENT_HIVE_RAW: u128 = 250_000_000; // 250,000.000 HIVE cap per trade

        let r = self.begin_read()?;
        let meta = r.open_table(META)?;
        let synced_block = read_u64_meta(&meta, "synced_block")?;
        let window = window_blocks.clamp(1, HISTORY_RETENTION_BLOCKS);
        let from_block = synced_block.saturating_sub(window);
        let cap = limit.clamp(1, 100);

        let kind_idx = r.open_table(EVENTS_BY_KIND)?;
        let events_tbl = r.open_table(EVENTS)?;
        let claims_tbl = r.open_table(CLAIMS)?;
        let intents_tbl = r.open_table(INTENTS)?;
        let tokens_tbl = r.open_table(TOKENS)?;
        let candles_tbl = r.open_table(CANDLES)?;

        // Median recent 1h SWAP close (when >= 2 candles exist) bounds `intent.filled` SWAP
        // scoring so a tiny dust SWAP intent with an inflated `min_hive` cannot farm volume.
        let swap_prec: u8 = tokens_tbl
            .get("SWAP")?
            .and_then(|v| serde_json::from_slice::<TokenRecord>(v.value()).ok())
            .map(|t| t.precision)
            .unwrap_or(8);
        let swap_ref_price: Option<f64> = {
            let mut closes: Vec<f64> = Vec::new();
            for entry in candles_tbl
                .range(("SWAP", "1h", 0u64)..=("SWAP", "1h", u64::MAX))?
                .rev()
                .take(24)
            {
                let (_, v) = entry?;
                if let Ok(c) = serde_json::from_slice::<CandleRecord>(v.value()) {
                    if c.close.is_finite() && c.close > 0.0 {
                        closes.push(c.close);
                    }
                }
            }
            if closes.len() >= 2 {
                closes.sort_by(|a, b| a.total_cmp(b));
                if closes.len() == 2 {
                    Some(closes[0])
                } else {
                    Some(closes[closes.len() / 2])
                }
            } else {
                None
            }
        };

        let is_excluded = |acct: &str| -> bool {
            acct.is_empty()
                || acct == CLAIM_FEE_ACCOUNT
                || acct == TOKEN_CREATE_FEE_ACCOUNT
                || acct == NULL_ACCOUNT
        };

        let mut totals: BTreeMap<String, (u128, u64)> = BTreeMap::new();
        let mut scanned = 0usize;
        let mut truncated = false;

        // Newest scored events first, whatever their kind: event ids grow with block order.
        let mut ids: Vec<u64> = Vec::new();
        for scored_kind in ["order.filled", "intent.filled", "l1.swap"] {
            for entry in kind_idx
                .range((scored_kind, 0u64)..=(scored_kind, u64::MAX))?
                .rev()
                .take(max_scan.saturating_add(1))
            {
                ids.push(entry?.0.value().1);
            }
        }
        ids.sort_unstable_by(|a, b| b.cmp(a));
            for ev_id in ids {
                let Some(v) = events_tbl.get(ev_id)? else {
                    continue;
                };
                let rec: EventRecord = serde_json::from_slice(v.value())
                    .map_err(|e| EngineError::Storage(e.to_string()))?;
                if rec.block_num > synced_block {
                    continue;
                }
                if rec.block_num < from_block {
                    break;
                }
                scanned += 1;
                if scanned > max_scan {
                    truncated = true;
                    break;
                }

                let scored: Option<(&str, u128)> = match rec.kind.as_str() {
                "order.filled" => {
                    let buyer = rec.actor.as_str();
                    let seller = rec.details.get("seller").and_then(|v| v.as_str()).unwrap_or("");
                    let proto_fee = rec
                        .details
                        .get("protocol_fee")
                        .and_then(|v| v.as_str())
                        .and_then(|s| s.parse::<u128>().ok())
                        .unwrap_or(0);
                    let event_hive = rec
                        .details
                        .get("hive_amount")
                        .and_then(|v| v.as_str())
                        .and_then(|s| s.parse::<u128>().ok())
                        .unwrap_or(0);
                    // Score contractual `claim.expected_hive`, never seller overpayment tips.
                    // Never fall back to raw `event_hive` if the claim record is absent.
                    let claim_expected = rec
                        .details
                        .get("claim_id")
                        .and_then(|v| v.as_u64())
                        .and_then(|cid| claims_tbl.get(cid).ok().flatten())
                        .and_then(|v| serde_json::from_slice::<ClaimRecord>(v.value()).ok())
                        .map(|c| c.expected_hive);
                    let hive_amt = claim_expected.map_or(0, |exp| event_hive.min(exp));
                    if !is_excluded(buyer) && buyer != seller && proto_fee > 0 && hive_amt > 0 {
                        Some((buyer, hive_amt.min(MAX_SINGLE_EVENT_HIVE_RAW)))
                    } else {
                        None
                    }
                }
                "intent.filled" => {
                    let solver = rec.actor.as_str();
                    let seller = rec.details.get("seller").and_then(|v| v.as_str()).unwrap_or("");
                    let token = rec.details.get("token").and_then(|v| v.as_str()).unwrap_or("");
                    let proto_fee = rec
                        .details
                        .get("protocol_fee")
                        .and_then(|v| v.as_str())
                        .and_then(|s| s.parse::<u128>().ok())
                        .unwrap_or(0);
                    let event_hive = rec
                        .details
                        .get("hive_amount")
                        .and_then(|v| v.as_str())
                        .and_then(|s| s.parse::<u128>().ok())
                        .unwrap_or(0);
                    let token_amt = rec
                        .details
                        .get("token_amount")
                        .and_then(|v| v.as_str())
                        .and_then(|s| s.parse::<u128>().ok())
                        .unwrap_or(0);
                    // Score contractual `intent.min_hive`, never solver overpayment tips, and bound
                    // by the SWAP median reference price when established so dust-token intents
                    // cannot fabricate arbitrary HIVE volume. Never fall back to raw `event_hive`.
                    let intent_min = rec
                        .details
                        .get("intent_id")
                        .and_then(|v| v.as_u64())
                        .and_then(|iid| intents_tbl.get(iid).ok().flatten())
                        .and_then(|v| serde_json::from_slice::<IntentRecord>(v.value()).ok())
                        .map(|i| i.min_hive);
                    let mut hive_amt = intent_min.map_or(0, |min_h| event_hive.min(min_h));
                    if let Some(ref_p) = swap_ref_price {
                        let tok_whole = (token_amt as f64) / 10f64.powi(swap_prec as i32);
                        let cap_hive_f = tok_whole * ref_p * 2.5 * 1_000.0;
                        if cap_hive_f.is_finite() && cap_hive_f >= 0.0 {
                            let ref_cap = cap_hive_f.round() as u128;
                            hive_amt = hive_amt.min(ref_cap);
                        }
                    }
                    if !is_excluded(seller)
                        && seller != solver
                        && token == "SWAP"
                        && proto_fee > 0
                        && hive_amt > 0
                    {
                        Some((seller, hive_amt.min(MAX_SINGLE_EVENT_HIVE_RAW)))
                    } else {
                        None
                    }
                }
                "l1.swap" => {
                    let acct = rec.actor.as_str();
                    let fee_amt = rec
                        .details
                        .get("fee_amount")
                        .and_then(|v| v.as_str())
                        .and_then(|s| s.parse::<u128>().ok())
                        .unwrap_or(0);
                    let fee_asset = rec.details.get("fee_asset").and_then(|v| v.as_str()).unwrap_or("");
                    let sell_asset = rec.details.get("sell_asset").and_then(|v| v.as_str()).unwrap_or("");
                    let sell_amt = rec
                        .details
                        .get("sell_amount")
                        .and_then(|v| v.as_str())
                        .and_then(|s| s.parse::<u128>().ok())
                        .unwrap_or(0);
                    let recv_asset = rec
                        .details
                        .get("min_receive_asset")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let recv_amt = rec
                        .details
                        .get("min_receive_amount")
                        .and_then(|v| v.as_str())
                        .and_then(|s| s.parse::<u128>().ok())
                        .unwrap_or(0);
                    if !is_excluded(acct) && fee_amt > 0 {
                        let verified = if sell_asset == "HIVE" && fee_asset == "HIVE" {
                            sell_amt
                                .min(fee_amt.saturating_mul(1_000))
                                .min(MAX_SINGLE_EVENT_HIVE_RAW)
                        } else if sell_asset == "HBD" && recv_asset == "HIVE" && sell_amt > 0 && recv_amt > 0 {
                            let backed = if fee_asset == "HBD" {
                                let fee_cap_hbd = fee_amt.saturating_mul(1_000);
                                if fee_cap_hbd >= sell_amt {
                                    recv_amt
                                } else {
                                    recv_amt.saturating_mul(fee_cap_hbd) / sell_amt
                                }
                            } else if fee_asset == "HIVE" {
                                recv_amt.min(fee_amt.saturating_mul(1_000))
                            } else {
                                0
                            };
                            backed.min(MAX_SINGLE_EVENT_HIVE_RAW)
                        } else {
                            0
                        };
                        if verified > 0 {
                            Some((acct, verified))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
                _ => None,
            };

            if let Some((acct, vol_raw)) = scored {
                let entry = totals.entry(acct.to_string()).or_insert((0, 0));
                entry.0 = entry.0.saturating_add(vol_raw);
                entry.1 = entry.1.saturating_add(1);
            }
            }

        let mut rows: Vec<UsageLeaderboardRow> = totals
            .into_iter()
            .map(|(account, (hive_volume_raw, swaps))| UsageLeaderboardRow {
                account,
                hive_volume_raw,
                swaps,
            })
            .collect();
        rows.sort_by(|a, b| {
            b.hive_volume_raw
                .cmp(&a.hive_volume_raw)
                .then_with(|| b.swaps.cmp(&a.swaps))
                .then_with(|| a.account.cmp(&b.account))
        });
        rows.truncate(cap);
        Ok((from_block, synced_block, rows, truncated))
    }

    pub fn list_recent_txs(
        &self,
        block_num: Option<u64>,
        limit: usize,
    ) -> Result<Vec<TxSummaryRecord>, EngineError> {
        let r = self.begin_read()?;
        let idx = r.open_table(TX_RESULTS_BY_BLOCK)?;
        let tr = r.open_table(TX_RESULTS)?;
        let cap = limit.clamp(1, 100);
        let mut out = Vec::new();

        let mut push_tx = |bn: u64, tid: &str| -> Result<bool, EngineError> {
            let Some(v) = tr.get(tid)? else {
                return Ok(false);
            };
            let results: Vec<TxOpResult> = serde_json::from_slice(v.value())
                .map_err(|e| EngineError::Storage(e.to_string()))?;
            let ok_count = results.iter().filter(|r| r.ok).count();
            let failed_count = results.len().saturating_sub(ok_count);
            let op_kinds = results.iter().map(|r| r.op_kind.clone()).collect();
            out.push(TxSummaryRecord {
                tx_id: tid.to_string(),
                block_num: bn,
                op_count: results.len(),
                ok_count,
                failed_count,
                op_kinds,
                results,
            });
            Ok(out.len() >= cap)
        };

        if let Some(bn) = block_num {
            for entry in idx.range((bn, "")..=(bn, "\u{10ffff}"))? {
                let (k, _) = entry?;
                let (b, tid) = k.value();
                if push_tx(b, tid)? {
                    break;
                }
            }
        } else {
            for entry in idx.iter()?.rev() {
                let (k, _) = entry?;
                let (b, tid) = k.value();
                if push_tx(b, tid)? {
                    break;
                }
            }
        }
        Ok(out)
    }

    pub fn get_tx_results(&self, tx_id: &str) -> Result<Option<Vec<TxOpResult>>, EngineError> {
        let r = self.begin_read()?;
        let t = r.open_table(TX_RESULTS)?;
        let res = match t.get(tx_id)? {
            Some(v) => Some(
                serde_json::from_slice(v.value())
                    .map_err(|e| EngineError::Storage(e.to_string()))?,
            ),
            None => None,
        };
        Ok(res)
    }

    /// Deterministically apply a single irreversible Hive L1 block inside one ACID transaction.
    pub fn apply_block(&self, block: &HiveBlock) -> Result<BlockSummary, EngineError> {
        let w = self.begin_write()?;
        let (expected, last_block_id) = {
            let meta = w.open_table(META)?;
            let synced = read_u64_meta(&meta, "synced_block")?;
            let expected = synced.checked_add(1).ok_or(ProtocolError::Overflow)?;
            let prev_id = meta
                .get("last_block_id")?
                .map(|v| String::from_utf8_lossy(v.value()).to_string())
                .unwrap_or_default();
            (expected, prev_id)
        };
        if block.block_num != expected {
            return Err(EngineError::NonContiguousBlock {
                expected,
                got: block.block_num,
            });
        }
        if !last_block_id.is_empty() && !block.previous.is_empty() && block.previous != last_block_id {
            return Err(EngineError::BrokenHashChain {
                block_num: block.block_num,
            });
        }

        let prev_root = {
            let meta = w.open_table(META)?;
            read_bytes_meta(&meta, "state_root")?
        };
        let mut hasher = blake3::Hasher::new();
        hasher.update(&prev_root);
        hasher.update(&block.block_num.to_be_bytes());
        hasher.update(block.block_id.as_bytes());

        let mut ops_applied: u64 = 0;
        let mut block_tx_ids: Vec<String> = Vec::new();
        let mut block_event_kinds: BTreeSet<String> = BTreeSet::new();
        let mut block_accounts: BTreeSet<String> = BTreeSet::new();

        // 1. Deterministic indexed per-block lifecycle hooks (claims, orders, intents, unstakes).
        let hook_muts = run_block_hooks(&w, block.block_num)?;
        if !hook_muts.is_empty() {
            for ev in &hook_muts.events {
                block_event_kinds.insert(ev.0.clone());
                block_accounts.insert(ev.1.clone());
            }
            apply_mutations(&w, &hook_muts, block.block_num, "system", 0, &mut hasher)?;
        }

        // 2. Execute transactions & operations in canonical Hive block order.
        let mut l1_explorer_events_in_block: usize = 0;
        let mut unmatched_fill_events_in_block: usize = 0;
        for tx in &block.transactions {
            let mut tx_results = Vec::new();

            // Pre-scan tx for HiveSwap L1 fee / multi-route markers so `limit_order_create` ops
            // placed via HiveSwap (HBD <-> HIVE & Multi-Route Leg 1) are logged cleanly in the Explorer.
            let mut tx_l1_fee: Option<(u128, L1Asset, bool)> = None;
            let mut tx_has_hivedex_claim = false;
            for scan_op in &tx.operations {
                if let HiveOperation::Transfer(tr) = scan_op {
                    if tr.to == CLAIM_FEE_ACCOUNT && tr.memo.starts_with("hiveswap:l1_fee") {
                        let is_mr = tr.memo.contains("multiroute");
                        tx_l1_fee = Some((tr.amount_raw, tr.asset, is_mr));
                    } else if tr.to == CLAIM_FEE_ACCOUNT && tr.memo.starts_with("hivedex:claim:") {
                        tx_has_hivedex_claim = true;
                    }
                }
            }

            for (op_idx, op) in tx.operations.iter().enumerate() {
                let op_idx_u32 = op_idx as u32;
                match op {
                    HiveOperation::CustomJson(cj) => match parse_custom_json(cj) {
                        Ok(None) | Err(_) => {}
                        Ok(Some(parsed)) => {
                            if block.block_num < BATCH_TOKEN_OPS_ACTIVATION_BLOCK
                                && matches!(
                                    parsed.op,
                                    ProtocolOp::TokenIssueMany { .. }
                                        | ProtocolOp::TokenTransferMany { .. }
                                        | ProtocolOp::TokenStakeMany { .. }
                                )
                            {
                                continue;
                            }
                            let kind = op_kind_name(&parsed.op).to_string();
                            block_accounts.insert(parsed.sender.as_str().to_string());
                            if matches!(
                                parsed.op,
                                ProtocolOp::NodeAnnounce { .. }
                                    | ProtocolOp::NodeRemove
                                    | ProtocolOp::NodeHeartbeat { .. }
                                    | ProtocolOp::SolverAnnounce { .. }
                                    | ProtocolOp::SolverRemove
                            ) {
                                // Non-consensus public directory op: never alters `state_root`.
                                match execute_directory_op(
                                    &w,
                                    block.block_num,
                                    &tx.tx_id,
                                    op_idx_u32,
                                    &parsed,
                                ) {
                                    Ok(event_ids) => {
                                        block_event_kinds.insert(kind.clone());
                                        tx_results.push(TxOpResult {
                                            block_num: block.block_num,
                                            op_index: op_idx_u32,
                                            op_kind: kind,
                                            ok: true,
                                            error: None,
                                            event_ids,
                                        });
                                    }
                                    Err(e @ EngineError::StorageFault(_)) => return Err(e),
                                    Err(e) => {
                                        tx_results.push(TxOpResult {
                                            block_num: block.block_num,
                                            op_index: op_idx_u32,
                                            op_kind: kind,
                                            ok: false,
                                            error: Some(truncate_err(&e.to_string())),
                                            event_ids: vec![],
                                        });
                                    }
                                }
                                continue;
                            }
                            match execute_protocol_op(&w, block.block_num, &parsed) {
                                Ok(muts) => {
                                    for ev in &muts.events {
                                        block_event_kinds.insert(ev.0.clone());
                                        block_accounts.insert(ev.1.clone());
                                    }
                                    match &parsed.op {
                                        ProtocolOp::TokenIssueMany { recipients, .. }
                                        | ProtocolOp::TokenTransferMany { recipients, .. }
                                        | ProtocolOp::TokenStakeMany { recipients, .. } => {
                                            for r in recipients {
                                                block_accounts.insert(r.to.as_str().to_string());
                                            }
                                        }
                                        _ => {}
                                    }
                                    let event_ids = apply_mutations(
                                        &w,
                                        &muts,
                                        block.block_num,
                                        &tx.tx_id,
                                        op_idx_u32,
                                        &mut hasher,
                                    )?;
                                    ops_applied += 1;
                                    tx_results.push(TxOpResult {
                                        block_num: block.block_num,
                                        op_index: op_idx_u32,
                                        op_kind: kind,
                                        ok: true,
                                        error: None,
                                        event_ids,
                                    });
                                }
                                Err(e @ EngineError::StorageFault(_)) => return Err(e),
                                Err(e) => {
                                    tx_results.push(TxOpResult {
                                        block_num: block.block_num,
                                        op_index: op_idx_u32,
                                        op_kind: kind,
                                        ok: false,
                                        error: Some(truncate_err(&e.to_string())),
                                        event_ids: vec![],
                                    });
                                }
                            }
                        }
                    },
                    HiveOperation::Transfer(tr) => {
                        match execute_l1_transfer(&w, block.block_num, tr) {
                            Ok(Some((kind, muts, settled_trade))) => {
                                block_accounts.insert(tr.from.clone());
                                block_accounts.insert(tr.to.clone());
                                for ev in &muts.events {
                                    block_event_kinds.insert(ev.0.clone());
                                    block_accounts.insert(ev.1.clone());
                                }
                                let event_ids = apply_mutations(
                                    &w,
                                    &muts,
                                    block.block_num,
                                    &tx.tx_id,
                                    op_idx_u32,
                                    &mut hasher,
                                )?;
                                if let Some(trade) = settled_trade {
                                    record_market_trade(
                                        &w,
                                        block.block_num,
                                        &block.timestamp,
                                        &trade,
                                    )?;
                                }
                                ops_applied += 1;
                                tx_results.push(TxOpResult {
                                    block_num: block.block_num,
                                    op_index: op_idx_u32,
                                    op_kind: kind,
                                    ok: true,
                                    error: None,
                                    event_ids,
                                });
                            }
                            Ok(None) => {
                                // Only a fill memo paid in HBD, or (SECURITY_V2) with a non-canonical number.
                                let reason = if tr.asset != L1Asset::Hive {
                                    "fill must be paid in HIVE"
                                } else {
                                    "non-canonical number in memo"
                                };
                                if let Some(event_ids) = record_unmatched_fill(
                                    &w,
                                    block.block_num,
                                    &tx.tx_id,
                                    op_idx_u32,
                                    tr,
                                    reason,
                                    &mut unmatched_fill_events_in_block,
                                )? {
                                    block_event_kinds.insert("fill.unmatched".into());
                                    tx_results.push(TxOpResult {
                                        block_num: block.block_num,
                                        op_index: op_idx_u32,
                                        op_kind: "l1.transfer".into(),
                                        ok: false,
                                        error: Some(reason.into()),
                                        event_ids,
                                    });
                                }
                            }
                            Err(e @ EngineError::StorageFault(_)) => return Err(e),
                            Err(e) => {
                                let error = truncate_err(&e.to_string());
                                let event_ids = record_unmatched_fill(
                                    &w,
                                    block.block_num,
                                    &tx.tx_id,
                                    op_idx_u32,
                                    tr,
                                    &error,
                                    &mut unmatched_fill_events_in_block,
                                )?;
                                if event_ids.is_some() {
                                    block_event_kinds.insert("fill.unmatched".into());
                                }
                                tx_results.push(TxOpResult {
                                    block_num: block.block_num,
                                    op_index: op_idx_u32,
                                    op_kind: "l1.transfer".into(),
                                    ok: false,
                                    error: Some(error),
                                    event_ids: event_ids.unwrap_or_default(),
                                });
                            }
                        }
                    }
                    HiveOperation::DelegateVestingShares(dv) => {
                        match execute_l1_delegate_vests(&w, block.block_num, dv) {
                            Ok(Some(muts)) => {
                                block_accounts.insert(dv.delegator.clone());
                                block_accounts.insert(dv.delegatee.clone());
                                for ev in &muts.events {
                                    block_event_kinds.insert(ev.0.clone());
                                }
                                let event_ids = apply_mutations(
                                    &w,
                                    &muts,
                                    block.block_num,
                                    &tx.tx_id,
                                    op_idx_u32,
                                    &mut hasher,
                                )?;
                                ops_applied += 1;
                                tx_results.push(TxOpResult {
                                    block_num: block.block_num,
                                    op_index: op_idx_u32,
                                    op_kind: "l1.delegate_vesting_shares".into(),
                                    ok: true,
                                    error: None,
                                    event_ids,
                                });
                            }
                            Ok(None) => {}
                            Err(e @ EngineError::StorageFault(_)) => return Err(e),
                            Err(e) => {
                                tx_results.push(TxOpResult {
                                    block_num: block.block_num,
                                    op_index: op_idx_u32,
                                    op_kind: "l1.delegate_vesting_shares".into(),
                                    ok: false,
                                    error: Some(truncate_err(&e.to_string())),
                                    event_ids: vec![],
                                });
                            }
                        }
                    }
                    HiveOperation::LimitOrderCreate(lo) => {
                        // Non-consensus HiveSwap L1 Internal Market Explorer logging (never alters `state_root`):
                        // Matches txs carrying HiveSwap's fee memo (`hiveswap:l1_fee`), multi-route `hivedex:claim:`,
                        // or HiveSwap's `0x4853xxxx` ("HS") orderid tag (0%-fee swaps & standing L1 limit orders).
                        const HIVESWAP_ORDERID_MASK: u32 = 0xFFFF_0000;
                        const HIVESWAP_ORDERID_PREFIX: u32 = 0x4853_0000;
                        let is_hiveswap_tagged = (lo.orderid & HIVESWAP_ORDERID_MASK) == HIVESWAP_ORDERID_PREFIX;
                        if (tx_l1_fee.is_some() || tx_has_hivedex_claim || is_hiveswap_tagged)
                            && l1_explorer_events_in_block < MAX_L1_EXPLORER_EVENTS_PER_BLOCK
                        {
                            l1_explorer_events_in_block += 1;
                            let kind = if lo.fill_or_kill {
                                "l1.swap".to_string()
                            } else {
                                "l1.limit_order".to_string()
                            };
                            let sell_asset_str = match lo.sell_asset {
                                L1Asset::Hive => "HIVE",
                                L1Asset::Hbd => "HBD",
                            };
                            let recv_asset_str = match lo.receive_asset {
                                L1Asset::Hive => "HIVE",
                                L1Asset::Hbd => "HBD",
                            };
                            let (fee_amount, fee_asset, multiroute) = match tx_l1_fee.take() {
                                Some((amt, asset, mr)) => (
                                    amt.to_string(),
                                    match asset {
                                        L1Asset::Hive => "HIVE",
                                        L1Asset::Hbd => "HBD",
                                    },
                                    mr || tx_has_hivedex_claim,
                                ),
                                None => ("0".to_string(), sell_asset_str, tx_has_hivedex_claim),
                            };
                            let details = serde_json::json!({
                                "owner": lo.owner,
                                "order_id": lo.orderid,
                                "sell_amount": lo.amount_to_sell_raw.to_string(),
                                "sell_asset": sell_asset_str,
                                "min_receive_amount": lo.min_to_receive_raw.to_string(),
                                "min_receive_asset": recv_asset_str,
                                "fee_amount": fee_amount,
                                "fee_asset": fee_asset,
                                "fill_or_kill": lo.fill_or_kill,
                                "multiroute": multiroute,
                            });
                            let ev_id = append_non_consensus_event(
                                &w,
                                block.block_num,
                                &tx.tx_id,
                                op_idx_u32,
                                &kind,
                                &lo.owner,
                                details,
                            )?;
                            block_event_kinds.insert(kind.clone());
                            block_accounts.insert(lo.owner.clone());
                            tx_results.push(TxOpResult {
                                block_num: block.block_num,
                                op_index: op_idx_u32,
                                op_kind: kind,
                                ok: true,
                                error: None,
                                event_ids: vec![ev_id],
                            });
                        }
                    }
                    HiveOperation::LimitOrderCancel(lc) => {
                        const HIVESWAP_ORDERID_MASK: u32 = 0xFFFF_0000;
                        const HIVESWAP_ORDERID_PREFIX: u32 = 0x4853_0000;
                        if (lc.orderid & HIVESWAP_ORDERID_MASK) == HIVESWAP_ORDERID_PREFIX
                            && l1_explorer_events_in_block < MAX_L1_EXPLORER_EVENTS_PER_BLOCK
                        {
                            l1_explorer_events_in_block += 1;
                            let kind = "l1.limit_cancel".to_string();
                            let details = serde_json::json!({
                                "owner": lc.owner,
                                "order_id": lc.orderid,
                            });
                            let ev_id = append_non_consensus_event(
                                &w,
                                block.block_num,
                                &tx.tx_id,
                                op_idx_u32,
                                &kind,
                                &lc.owner,
                                details,
                            )?;
                            block_event_kinds.insert(kind.clone());
                            block_accounts.insert(lc.owner.clone());
                            tx_results.push(TxOpResult {
                                block_num: block.block_num,
                                op_index: op_idx_u32,
                                op_kind: kind,
                                ok: true,
                                error: None,
                                event_ids: vec![ev_id],
                            });
                        }
                    }
                    HiveOperation::Other => {}
                }
            }
            if !tx_results.is_empty() {
                block_tx_ids.push(tx.tx_id.clone());
                let mut tr_tbl = w.open_table(TX_RESULTS)?;
                let mut tr_idx = w.open_table(TX_RESULTS_BY_BLOCK)?;
                let bytes = serde_json::to_vec(&tx_results)
                    .map_err(|e| EngineError::Storage(e.to_string()))?;
                tr_tbl.insert(tx.tx_id.as_str(), bytes.as_slice())?;
                tr_idx.insert((block.block_num, tx.tx_id.as_str()), ())?;
            }
        }

        // 3. Optional rolling non-consensus history & short-candle pruning (disabled in archive mode).
        prune_old_history(&w, block.block_num, self.history_retention_blocks)?;

        // 4. Finalize rolling state_root and periodic checkpoint_root.
        let new_root = hasher.finalize();
        if checkpoint_mismatch(
            self.genesis_block,
            block.block_num,
            new_root.as_bytes(),
            MAINNET_CHECKPOINTS,
        )
        .is_some()
        {
            // Not committed: the node stays on the block before, as it would at the next startup check.
            return Err(EngineError::CheckpointMismatch {
                block_num: block.block_num,
            });
        }
        {
            let mut meta = w.open_table(META)?;
            meta.insert("synced_block", block.block_num.to_be_bytes().as_slice())?;
            meta.insert("state_root", new_root.as_bytes().as_slice())?;
            if !block.block_id.is_empty() {
                meta.insert("last_block_id", block.block_id.as_bytes())?;
            }
            let total_ops = read_u64_meta(&meta, "op_count")? + ops_applied;
            meta.insert("op_count", total_ops.to_be_bytes().as_slice())?;
        }
        {
            let mut roots = w.open_table(STATE_ROOTS)?;
            roots.insert(block.block_num, new_root.as_bytes().as_slice())?;
            if block.block_num > 10_000 {
                let prune_before = block.block_num - 10_000;
                let stale: Vec<u64> = roots
                    .range(..prune_before)?
                    .filter_map(|e| match e {
                        Ok((k, _)) => {
                            let b = k.value();
                            if self.genesis_block == MAINNET_GENESIS_BLOCK
                                && MAINNET_CHECKPOINTS.iter().any(|(cp_blk, _)| *cp_blk == b)
                            {
                                None
                            } else {
                                Some(Ok(b))
                            }
                        }
                        Err(err) => Some(Err(err)),
                    })
                    .take(64)
                    .collect::<Result<_, _>>()?;
                for b in stale {
                    roots.remove(b)?;
                }
            }
        }

        let checkpoint_root = if block.block_num.is_multiple_of(CHECKPOINT_INTERVAL) {
            let (cp, challenge_digest) = compute_checkpoint_hashes(&w, block.block_num)?;
            let mut meta = w.open_table(META)?;
            meta.insert("checkpoint_root", cp.as_bytes().as_slice())?;
            // Non-consensus: private node-challenge digest, last CHALLENGE_DIGESTS_KEPT checkpoints.
            let mut digests = w.open_table(CHALLENGE_DIGESTS)?;
            digests.insert(block.block_num, challenge_digest.as_bytes().as_slice())?;
            let excess = (digests.len()? as usize).saturating_sub(CHALLENGE_DIGESTS_KEPT);
            let stale: Vec<u64> = digests
                .iter()?
                .take(excess)
                .map(|e| e.map(|(k, _)| k.value()))
                .collect::<Result<_, _>>()?;
            for b in stale {
                digests.remove(b)?;
            }
            Some(cp.to_hex().to_string())
        } else {
            None
        };

        w.commit()?;
        Ok(BlockSummary {
            block_num: block.block_num,
            state_root: new_root.to_hex().to_string(),
            checkpoint_root,
            ops_applied,
            tx_ids: block_tx_ids,
            event_kinds: block_event_kinds.into_iter().collect(),
            accounts: block_accounts.into_iter().collect(),
        })
    }
}

/// The canonical root for `block_num` if it is a mainnet checkpoint that `root` does not match.
fn checkpoint_mismatch<'a>(
    genesis_block: u64,
    block_num: u64,
    root: &[u8],
    checkpoints: &[(u64, &'a str)],
) -> Option<&'a str> {
    if genesis_block != MAINNET_GENESIS_BLOCK {
        return None;
    }
    checkpoints
        .iter()
        .find(|(cp_block, expected_hex)| *cp_block == block_num && hex::encode(root) != *expected_hex)
        .map(|(_, expected_hex)| *expected_hex)
}

fn init_or_verify_tables(db: &Database, cli_genesis: u64) -> Result<u64, EngineError> {
    let w = db.begin_write()?;
    let persisted_genesis = {
        let mut meta = w.open_table(META)?;
        let _ = w.open_table(STATE_ROOTS)?;
        let _ = w.open_table(TOKENS)?;
        let _ = w.open_table(RESERVATIONS)?;
        let _ = w.open_table(BALANCES)?;
        let _ = w.open_table(STAKED_BALANCES)?;
        let _ = w.open_table(DELEGATIONS)?;
        let _ = w.open_table(DELEGATED_OUT)?;
        let _ = w.open_table(DELEGATED_IN)?;
        let _ = w.open_table(PENDING_UNSTAKE_TOTALS)?;
        let _ = w.open_table(UNSTAKES)?;
        let _ = w.open_table(PENDING_UNSTAKES_BY_UNLOCK)?;
        let _ = w.open_table(ACCOUNT_PENDING_UNSTAKES)?;
        let _ = w.open_table(STAKERS_BY_SYMBOL)?;
        let _ = w.open_table(HP_LAUNCHES_BY_DELEGATEE)?;
        let _ = w.open_table(HP_DELEGATORS)?;
        let _ = w.open_table(STAKE_REWARD_ACCOUNTS)?;
        let _ = w.open_table(ORDERS)?;
        let _ = w.open_table(OPEN_ORDERS_BY_EXPIRY)?;
        let _ = w.open_table(ACCOUNT_OPEN_ORDERS)?;
        let _ = w.open_table(CLAIMS)?;
        let _ = w.open_table(ACTIVE_CLAIMS_BY_EXPIRY)?;
        let _ = w.open_table(INTENTS)?;
        let _ = w.open_table(OPEN_INTENTS_BY_EXPIRY)?;
        let _ = w.open_table(ACCOUNT_OPEN_INTENTS)?;
        let _ = w.open_table(EVENTS)?;
        let _ = w.open_table(EVENTS_BY_BLOCK)?;
        let _ = w.open_table(EVENTS_BY_TX)?;
        let _ = w.open_table(EVENTS_BY_ACTOR)?;
        let _ = w.open_table(EVENTS_BY_RECIPIENT)?;
        let _ = w.open_table(EVENTS_BY_KIND)?;
        let _ = w.open_table(EVENTS_BY_TOKEN)?;
        let _ = w.open_table(EVENTS_BY_TOKEN_KIND)?;
        let _ = w.open_table(EVENTS_BY_ACTOR_KIND)?;
        let _ = w.open_table(TX_RESULTS)?;
        let _ = w.open_table(TX_RESULTS_BY_BLOCK)?;
        let _ = w.open_table(CANDLES)?;
        let _ = w.open_table(CANDLES_BY_BUCKET)?;
        let _ = w.open_table(MARKET_STATS)?;
        let _ = w.open_table(PRUNE_QUEUE)?;
        let _ = w.open_table(PRUNE_DUE)?;
        let _ = w.open_table(NODES)?;
        let _ = w.open_table(SOLVERS)?;
        let _ = w.open_table(CHALLENGE_DIGESTS)?;

        let existing_genesis = meta
            .get("genesis_block")?
            .map(|existing| -> Result<u64, EngineError> {
                let bytes: [u8; 8] = existing
                    .value()
                    .try_into()
                    .map_err(|_| EngineError::Storage("corrupt genesis_block".into()))?;
                Ok(u64::from_be_bytes(bytes))
            })
            .transpose()?;

        if let Some(db_genesis) = existing_genesis {
            if cli_genesis != 0 && cli_genesis != db_genesis {
                return Err(EngineError::GenesisMismatch {
                    db_genesis,
                    cli_genesis,
                });
            }
            if let Some(raw_acts) = meta.get("consensus_activations")? {
                let recorded: BTreeMap<String, u64> = serde_json::from_slice(raw_acts.value())
                    .map_err(|e| EngineError::Storage(format!("corrupt consensus_activations: {e}")))?;
                let synced = read_u64_meta(&meta, "synced_block")?;
                if let Some(reason) =
                    find_activation_mismatch(&recorded, CONSENSUS_ACTIVATIONS, synced)
                {
                    return Err(EngineError::Storage(format!(
                        "consensus activation mismatch (resync required): {reason}"
                    )));
                }
            }
            let acts_bytes = encode_consensus_activations(CONSENSUS_ACTIVATIONS)?;
            meta.insert("consensus_activations", acts_bytes.as_slice())?;
            db_genesis
        } else {
            if cli_genesis == 0 {
                return Err(EngineError::InvalidGenesisBlock);
            }
            meta.insert("genesis_block", cli_genesis.to_be_bytes().as_slice())?;
            let start = cli_genesis.saturating_sub(1);
            meta.insert("synced_block", start.to_be_bytes().as_slice())?;
            let genesis_hash = blake3::hash(format!("hivedex:v1:genesis:{cli_genesis}").as_bytes());
            meta.insert("state_root", genesis_hash.as_bytes().as_slice())?;
            meta.insert("checkpoint_root", genesis_hash.as_bytes().as_slice())?;
            meta.insert("op_count", 0u64.to_be_bytes().as_slice())?;
            meta.insert("next_order_id", 1u64.to_be_bytes().as_slice())?;
            meta.insert("next_claim_id", 1u64.to_be_bytes().as_slice())?;
            meta.insert("next_intent_id", 1u64.to_be_bytes().as_slice())?;
            meta.insert("next_unstake_id", 1u64.to_be_bytes().as_slice())?;
            meta.insert("next_event_id", 1u64.to_be_bytes().as_slice())?;
            let acts_bytes = encode_consensus_activations(CONSENSUS_ACTIVATIONS)?;
            meta.insert("consensus_activations", acts_bytes.as_slice())?;
            cli_genesis
        }
    };
    backfill_event_indexes_if_needed(&w)?;
    w.commit()?;
    Ok(persisted_genesis)
}

fn encode_consensus_activations(activations: &[(&str, u64)]) -> Result<Vec<u8>, EngineError> {
    let map: BTreeMap<&str, u64> = activations.iter().copied().collect();
    serde_json::to_vec(&map).map_err(|e| EngineError::Storage(e.to_string()))
}

/// Compare recorded `(name -> activation_block)` entries stored in a DB against the binary's
/// compiled `CONSENSUS_ACTIVATIONS`. Returns `Some(reason)` whenever `synced_block` has already
/// reached or passed an activation height that was added, removed, or moved.
pub fn find_activation_mismatch(
    recorded: &BTreeMap<String, u64>,
    compiled: &[(&str, u64)],
    synced_block: u64,
) -> Option<String> {
    let compiled_map: BTreeMap<&str, u64> = compiled.iter().copied().collect();
    for (&name, &compiled_blk) in &compiled_map {
        match recorded.get(name) {
            None => {
                if synced_block >= compiled_blk {
                    return Some(format!(
                        "missed activation {name} at block {compiled_blk} (db already at {synced_block})"
                    ));
                }
            }
            Some(&rec_blk) if rec_blk != compiled_blk => {
                let earliest = rec_blk.min(compiled_blk);
                if synced_block >= earliest {
                    return Some(format!(
                        "activation {name} changed ({rec_blk} -> {compiled_blk}) behind synced_block {synced_block}"
                    ));
                }
            }
            _ => {}
        }
    }
    for (name, &rec_blk) in recorded {
        if !compiled_map.contains_key(name.as_str()) && synced_block >= rec_blk {
            return Some(format!(
                "db includes unknown activation {name} at block {rec_blk} (synced_block {synced_block})"
            ));
        }
    }
    None
}

fn run_block_hooks(w: &WriteTransaction, block_num: u64) -> Result<OpMutations, EngineError> {
    let mut m = OpMutations::default();
    // From SECURITY_V2, claims and intents remain fillable during their expiry block (inclusive),
    // so they are expired at the start of the following block instead.
    let fill_expiry_cutoff = if block_num >= SECURITY_V2_ACTIVATION_BLOCK {
        block_num - 1
    } else {
        block_num
    };
    let max_expiries = if block_num >= SECURITY_V3_ACTIVATION_BLOCK {
        MAX_EXPIRIES_PER_BLOCK_V3
    } else {
        MAX_EXPIRIES_PER_BLOCK
    };

    // 1. Expire active claims whose window ended.
    let expired_claim_keys: Vec<(u64, u64)> = {
        let idx = w.open_table(ACTIVE_CLAIMS_BY_EXPIRY)?;
        idx.range(..=(fill_expiry_cutoff, u64::MAX))?
            .take(max_expiries)
            .map(|e| e.map(|(k, _)| k.value()))
            .collect::<Result<_, _>>()?
    };
    for (exp_blk, cid) in expired_claim_keys {
        m.active_claims_expiry_del.insert((exp_blk, cid));
        let Some(mut claim) = read_claim_w(w, cid)? else {
            continue;
        };
        if claim.status != ClaimStatus::Active {
            continue;
        }
        claim.status = ClaimStatus::Expired;
        let tok_amt = claim.token_amount;
        let oid = claim.order_id;
        m.claims.insert(cid, claim);

        if let Some(mut order) = staged_order(w, &m, oid)? {
            order.sell_claimed = order.sell_claimed.saturating_sub(tok_amt);
            if order.status == OrderStatus::Open && order.expiry_block > block_num {
                order.sell_available = order
                    .sell_available
                    .checked_add(tok_amt)
                    .ok_or(ProtocolError::Overflow)?;
            } else {
                let bal = staged_balance(w, &m, &order.seller, &order.token)?
                    .checked_add(tok_amt)
                    .ok_or(ProtocolError::Overflow)?;
                m.balances.insert(balance_key(&order.seller, &order.token), bal);
            }
            m.orders.insert(oid, order);
        }
        m.events.push((
            "claim.expired".into(),
            "system".into(),
            serde_json::json!({ "claim_id": cid, "order_id": oid }),
        ));
    }

    // 2. Expire open sell orders whose TTL elapsed.
    let expired_order_keys: Vec<(u64, u64)> = {
        let idx = w.open_table(OPEN_ORDERS_BY_EXPIRY)?;
        idx.range(..=(block_num, u64::MAX))?
            .take(max_expiries)
            .map(|e| e.map(|(k, _)| k.value()))
            .collect::<Result<_, _>>()?
    };
    for (exp_blk, oid) in expired_order_keys {
        m.open_orders_expiry_del.insert((exp_blk, oid));
        let Some(mut order) = staged_order(w, &m, oid)? else {
            continue;
        };
        if order.status != OrderStatus::Open {
            continue;
        }
        let refund = order.sell_available;
        order.sell_available = 0;
        order.status = OrderStatus::Expired;
        let seller = order.seller.clone();
        let token = order.token.clone();
        m.orders.insert(oid, order);

        let open_global = staged_open_order_count(w, &m, &seller)?;
        m.account_open_orders
            .insert(seller.clone(), open_global.saturating_sub(1));
        let mkt_key = balance_key(&seller, &token);
        let open_mkt = staged_open_order_count(w, &m, &mkt_key)?;
        m.account_open_orders
            .insert(mkt_key, open_mkt.saturating_sub(1));

        if refund > 0 {
            let bal = staged_balance(w, &m, &seller, &token)?
                .checked_add(refund)
                .ok_or(ProtocolError::Overflow)?;
            m.balances.insert(balance_key(&seller, &token), bal);
        }
        m.events.push((
            "order.expired".into(),
            seller,
            serde_json::json!({ "order_id": oid, "refunded": refund.to_string() }),
        ));
    }

    // 3. Expire unfilled 1-click sell intents and refund tokens immediately to seller.
    let expired_intent_keys: Vec<(u64, u64)> = {
        let idx = w.open_table(OPEN_INTENTS_BY_EXPIRY)?;
        idx.range(..=(fill_expiry_cutoff, u64::MAX))?
            .take(max_expiries)
            .map(|e| e.map(|(k, _)| k.value()))
            .collect::<Result<_, _>>()?
    };
    for (exp_blk, iid) in expired_intent_keys {
        m.open_intents_expiry_del.insert((exp_blk, iid));
        let Some(mut intent) = staged_intent(w, &m, iid)? else {
            continue;
        };
        if intent.status != IntentStatus::Open {
            continue;
        }
        let refund = intent.sell_amount;
        let seller = intent.seller.clone();
        let token = intent.token.clone();
        intent.status = IntentStatus::Expired;
        m.intents.insert(iid, intent);

        let open_global = staged_open_intent_count(w, &m, &seller)?;
        m.account_open_intents
            .insert(seller.clone(), open_global.saturating_sub(1));
        let mkt_key = balance_key(&seller, &token);
        let open_mkt = staged_open_intent_count(w, &m, &mkt_key)?;
        m.account_open_intents
            .insert(mkt_key, open_mkt.saturating_sub(1));

        if refund > 0 {
            let bal = staged_balance(w, &m, &seller, &token)?
                .checked_add(refund)
                .ok_or(ProtocolError::Overflow)?;
            m.balances.insert(balance_key(&seller, &token), bal);
        }
        m.events.push((
            "intent.expired".into(),
            seller,
            serde_json::json!({ "intent_id": iid, "token": token, "refunded": refund.to_string() }),
        ));
    }

    // 4. Complete matured unstakes and undelegates.
    let matured_unstake_keys: Vec<(u64, u64)> = {
        let idx = w.open_table(PENDING_UNSTAKES_BY_UNLOCK)?;
        idx.range(..=(block_num, u64::MAX))?
            .take(max_expiries)
            .map(|e| e.map(|(k, _)| k.value()))
            .collect::<Result<_, _>>()?
    };
    for (unlock_blk, uid) in matured_unstake_keys {
        m.pending_unstakes_unlock_del.insert((unlock_blk, uid));
        let Some(mut rec) = staged_unstake(w, &m, uid)? else {
            continue;
        };
        if rec.status != UnstakeStatus::Pending {
            continue;
        }
        rec.status = UnstakeStatus::Completed;
        let acct = rec.account.clone();
        let sym = rec.symbol.clone();
        let amt = rec.amount;
        let kind = rec.kind;
        m.unstakes.insert(uid, rec);

        let bk = balance_key(&acct, &sym);
        let cur_pend = staged_u128_table(w, &m.pending_unstake_totals, PENDING_UNSTAKE_TOTALS, &bk)?;
        m.pending_unstake_totals
            .insert(bk.clone(), cur_pend.saturating_sub(amt));
        let cur_cnt = staged_pending_unstake_count(w, &m, &acct, &sym)?;
        m.account_pending_unstakes
            .insert(bk.clone(), cur_cnt.saturating_sub(1));

        match kind {
            UnstakeKind::Unstake => {
                let bal = staged_balance(w, &m, &acct, &sym)?
                    .checked_add(amt)
                    .ok_or(ProtocolError::Overflow)?;
                m.balances.insert(bk.clone(), bal);
                m.events.push((
                    "token.unstake_completed".into(),
                    acct.clone(),
                    serde_json::json!({
                        "unstake_id": uid,
                        "symbol": sym,
                        "amount": amt.to_string(),
                    }),
                ));
            }
            UnstakeKind::Undelegate => {
                if let Some(mut tok) = staged_token(w, &m, &sym)? {
                    adjust_owned_stake_for_rewards(w, &mut m, &mut tok, &acct, amt, 0)?;
                    m.tokens.insert(sym.clone(), tok);
                }
                let stk = staged_staked(w, &m, &acct, &sym)?
                    .checked_add(amt)
                    .ok_or(ProtocolError::Overflow)?;
                m.staked_balances.insert(bk.clone(), stk);
                m.events.push((
                    "token.undelegate_completed".into(),
                    acct.clone(),
                    serde_json::json!({
                        "unstake_id": uid,
                        "symbol": sym,
                        "amount": amt.to_string(),
                    }),
                ));
            }
        }
        sync_staker_index(w, &mut m, &acct, &sym)?;
    }

    // 5. Remove finished records whose retention period is over.
    if block_num >= STATE_PRUNE_ACTIVATION_BLOCK {
        prune_finished_records(w, &mut m, block_num)?;
    }

    Ok(m)
}

/// `PRUNE_QUEUE` tags of the tables finished records are removed from.
const PRUNE_ORDER: u8 = 0;
const PRUNE_CLAIM: u8 = 1;
const PRUNE_INTENT: u8 = 2;
const PRUNE_UNSTAKE: u8 = 3;

#[cfg(test)]
thread_local! {
    static TEST_TERMINAL_RETENTION: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// Tests on this thread keep finished records for `blocks` instead of the protocol constant.
#[cfg(test)]
pub(crate) fn set_terminal_retention_for_test(blocks: Option<u64>) {
    TEST_TERMINAL_RETENTION.set(blocks);
}

fn terminal_retention_blocks() -> u64 {
    #[cfg(test)]
    if let Some(blocks) = TEST_TERMINAL_RETENTION.get() {
        return blocks;
    }
    TERMINAL_RECORD_RETENTION_BLOCKS
}

/// Schedule `(tag, id)` for prune examination at `due`, superseding any earlier queued entry.
fn schedule_prune(
    queue: &mut redb::Table<(u64, u8, u64), ()>,
    due_tbl: &mut redb::Table<(u8, u64), u64>,
    tag: u8,
    id: u64,
    due: u64,
) -> Result<(), EngineError> {
    if let Some(prev) = due_tbl.insert((tag, id), due)? {
        let old_due = prev.value();
        if old_due != due {
            queue.remove((old_due, tag, id))?;
        }
    }
    queue.insert((due, tag, id), ())?;
    Ok(())
}

/// Queue every record of `table` that `finished` accepts for examination at `due`.
fn queue_finished_records<S: serde::de::DeserializeOwned>(
    w: &WriteTransaction,
    queue: &mut redb::Table<(u64, u8, u64), ()>,
    due_tbl: &mut redb::Table<(u8, u64), u64>,
    table: redb::TableDefinition<u64, &[u8]>,
    tag: u8,
    due: u64,
    finished: impl Fn(&S) -> bool,
) -> Result<(), EngineError> {
    #[derive(Deserialize)]
    struct StatusOnly<S> {
        status: S,
    }
    let t = w.open_table(table)?;
    for entry in t.iter()? {
        let (k, v) = entry?;
        let rec: StatusOnly<S> = serde_json::from_slice(v.value())
            .map_err(|e| EngineError::Storage(e.to_string()))?;
        if finished(&rec.status) {
            schedule_prune(queue, due_tbl, tag, k.value(), due)?;
        }
    }
    Ok(())
}

/// STATE_PRUNE: examine up to `MAX_RECORD_PRUNES_PER_BLOCK` due queue entries and stage the removal of
/// the records that can no longer change:
/// - an order that is not open and has no tokens reserved by claims,
/// - a filled claim, or an expired claim whose order is not open (while the order is open the
///   claim can still be paid late, so it is examined again after that order's lifetime),
/// - an intent that is not open, an unstake that is not pending.
///
/// A record written in this block is skipped: writing it queues it again.
fn prune_finished_records(
    w: &WriteTransaction,
    m: &mut OpMutations,
    block_num: u64,
) -> Result<(), EngineError> {
    let retention = terminal_retention_blocks();
    let mut queue = w.open_table(PRUNE_QUEUE)?;
    let mut due_tbl = w.open_table(PRUNE_DUE)?;
    if block_num == STATE_PRUNE_ACTIVATION_BLOCK {
        // Records that finished before activation were never queued: one retention period from now.
        let due = block_num.saturating_add(retention);
        queue_finished_records(
            w,
            &mut queue,
            &mut due_tbl,
            ORDERS,
            PRUNE_ORDER,
            due,
            |s: &OrderStatus| *s != OrderStatus::Open,
        )?;
        queue_finished_records(
            w,
            &mut queue,
            &mut due_tbl,
            CLAIMS,
            PRUNE_CLAIM,
            due,
            |s: &ClaimStatus| *s != ClaimStatus::Active,
        )?;
        queue_finished_records(
            w,
            &mut queue,
            &mut due_tbl,
            INTENTS,
            PRUNE_INTENT,
            due,
            |s: &IntentStatus| *s != IntentStatus::Open,
        )?;
        queue_finished_records(
            w,
            &mut queue,
            &mut due_tbl,
            UNSTAKES,
            PRUNE_UNSTAKE,
            due,
            |s: &UnstakeStatus| *s != UnstakeStatus::Pending,
        )?;
    }

    let due_keys: Vec<(u64, u8, u64)> = queue
        .range(..=(block_num, u8::MAX, u64::MAX))?
        .take(MAX_RECORD_PRUNES_PER_BLOCK)
        .map(|e| e.map(|(k, _)| k.value()))
        .collect::<Result<_, _>>()?;
    for key in due_keys {
        queue.remove(key)?;
        let (due, tag, id) = key;
        if due_tbl.get((tag, id))?.map(|v| v.value()) != Some(due) {
            continue;
        }
        let mut rescheduled = false;
        match tag {
            PRUNE_ORDER => {
                if !m.orders.contains_key(&id)
                    && read_order_w(w, id)?
                        .is_some_and(|o| o.status != OrderStatus::Open && o.sell_claimed == 0)
                {
                    m.orders_del.insert(id);
                }
            }
            PRUNE_CLAIM => {
                if !m.claims.contains_key(&id) {
                    if let Some(claim) = read_claim_w(w, id)? {
                        match claim.status {
                            ClaimStatus::Active => {}
                            ClaimStatus::Filled => {
                                m.claims_del.insert(id);
                            }
                            ClaimStatus::Expired => match staged_order(w, m, claim.order_id)? {
                                Some(order) if order.status == OrderStatus::Open => {
                                    let again =
                                        order.expiry_block.max(block_num).saturating_add(retention);
                                    schedule_prune(
                                        &mut queue,
                                        &mut due_tbl,
                                        PRUNE_CLAIM,
                                        id,
                                        again,
                                    )?;
                                    rescheduled = true;
                                }
                                _ => {
                                    m.claims_del.insert(id);
                                }
                            },
                        }
                    }
                }
            }
            PRUNE_INTENT => {
                if !m.intents.contains_key(&id)
                    && read_intent_w(w, id)?.is_some_and(|i| i.status != IntentStatus::Open)
                {
                    m.intents_del.insert(id);
                }
            }
            _ => {
                if !m.unstakes.contains_key(&id)
                    && read_unstake_w(w, id)?.is_some_and(|u| u.status != UnstakeStatus::Pending)
                {
                    m.unstakes_del.insert(id);
                }
            }
        }
        if !rescheduled {
            due_tbl.remove((tag, id))?;
        }
    }
    Ok(())
}

fn prune_old_history(
    w: &WriteTransaction,
    block_num: u64,
    retention_blocks: Option<u64>,
) -> Result<(), EngineError> {
    let Some(ret_blocks) = retention_blocks else {
        return Ok(());
    };
    if block_num <= ret_blocks {
        return Ok(());
    }
    let cutoff = block_num - ret_blocks;

    let stale_events: Vec<(u64, u64)> = {
        let idx = w.open_table(EVENTS_BY_BLOCK)?;
        idx.range(..=(cutoff, u64::MAX))?
            .take(MAX_PRUNE_PER_BLOCK)
            .map(|e| e.map(|(k, _)| k.value()))
            .collect::<Result<_, _>>()?
    };
    if !stale_events.is_empty() {
        let mut idx = w.open_table(EVENTS_BY_BLOCK)?;
        let mut ev_tbl = w.open_table(EVENTS)?;
        let mut sec_idx = EventIndexWriters::open(w)?;
        for (b, ev_id) in stale_events {
            idx.remove((b, ev_id))?;
            if let Some(val) = ev_tbl.remove(ev_id)? {
                if let Ok(rec) = serde_json::from_slice::<EventRecord>(val.value()) {
                    sec_idx.remove(&rec)?;
                }
            }
        }
    }

    let stale_txs: Vec<(u64, String)> = {
        let idx = w.open_table(TX_RESULTS_BY_BLOCK)?;
        idx.range(..=(cutoff, "\u{10ffff}"))?
            .take(MAX_PRUNE_PER_BLOCK)
            .map(|e| e.map(|(k, _)| (k.value().0, k.value().1.to_string())))
            .collect::<Result<_, _>>()?
    };
    if !stale_txs.is_empty() {
        let mut idx = w.open_table(TX_RESULTS_BY_BLOCK)?;
        let mut tr_tbl = w.open_table(TX_RESULTS)?;
        for (b, tx_id) in stale_txs {
            idx.remove((b, tx_id.as_str()))?;
            tr_tbl.remove(tx_id.as_str())?;
        }
    }

    for iv in CandleInterval::ALL {
        let Some(candle_ret) = iv.light_retention_blocks() else {
            continue;
        };
        if block_num <= candle_ret {
            continue;
        }
        let c_cutoff = block_num - candle_ret;
        let iv_str = iv.as_str();
        let stale_candles: Vec<(u64, String)> = {
            let idx = w.open_table(CANDLES_BY_BUCKET)?;
            idx.range((iv_str, 0u64, "")..=(iv_str, c_cutoff, "\u{10ffff}"))?
                .take(MAX_EXPIRIES_PER_BLOCK)
                .map(|e| e.map(|(k, _)| (k.value().1, k.value().2.to_string())))
                .collect::<Result<_, _>>()?
        };
        if !stale_candles.is_empty() {
            let mut idx = w.open_table(CANDLES_BY_BUCKET)?;
            let mut c_tbl = w.open_table(CANDLES)?;
            for (bucket, sym) in stale_candles {
                idx.remove((iv_str, bucket, sym.as_str()))?;
                c_tbl.remove((sym.as_str(), iv_str, bucket))?;
            }
        }
    }
    Ok(())
}

/// Record a settled native-HIVE trade into local non-consensus OHLCV candles & market stats.
fn record_market_trade(
    w: &WriteTransaction,
    block_num: u64,
    timestamp: &str,
    trade: &SettledTrade,
) -> Result<(), EngineError> {
    if trade.token_amount == 0 || trade.hive_amount == 0 {
        return Ok(());
    }
    let prec = read_token_w(w, &trade.symbol)?.map(|t| t.precision).unwrap_or(3);
    let tok_whole = (trade.token_amount as f64) / 10f64.powi(prec as i32);
    let hive_whole = (trade.hive_amount as f64) / 1_000.0;
    if !tok_whole.is_finite() || tok_whole <= 0.0 || !hive_whole.is_finite() || hive_whole <= 0.0 {
        return Ok(());
    }
    let price_hive = hive_whole / tok_whole;
    if !price_hive.is_finite() || price_hive <= 0.0 {
        return Ok(());
    }
    let mut stats_tbl = w.open_table(MARKET_STATS)?;
    let mut st: MarketStatsRecord = match stats_tbl.get(trade.symbol.as_str())? {
        Some(v) => serde_json::from_slice(v.value())
            .map_err(|e| EngineError::Storage(e.to_string()))?,
        None => MarketStatsRecord {
            symbol: trade.symbol.clone(),
            ..Default::default()
        },
    };
    // Require >= MIN_CANDLE_PRICE_HIVE_RAW to move candle OHLC/close, and ignore extreme >5x
    // outlier spikes from tiny (< 1.000 HIVE) trades once a market has an established price.
    let dust_outlier = st.total_trades >= 3
        && st.last_price_hive > 0.0
        && trade.hive_amount < 1_000
        && (price_hive > st.last_price_hive * 5.0 || price_hive < st.last_price_hive * 0.2);
    let updates_price = trade.hive_amount >= MIN_CANDLE_PRICE_HIVE_RAW && !dust_outlier;

    let mut c_tbl = w.open_table(CANDLES)?;
    let mut c_idx = w.open_table(CANDLES_BY_BUCKET)?;
    for iv in CandleInterval::ALL {
        let iv_str = iv.as_str();
        let span = iv.blocks();
        let bucket = (block_num / span) * span;
        let existing: Option<CandleRecord> = match c_tbl.get((trade.symbol.as_str(), iv_str, bucket))? {
            Some(v) => Some(
                serde_json::from_slice(v.value())
                    .map_err(|e| EngineError::Storage(e.to_string()))?,
            ),
            None => None,
        };
        let updated = match existing {
            Some(mut c) => {
                if updates_price {
                    if price_hive > c.high {
                        c.high = price_hive;
                    }
                    if price_hive < c.low {
                        c.low = price_hive;
                    }
                    c.close = price_hive;
                }
                c.volume_token = c.volume_token.saturating_add(trade.token_amount);
                c.volume_hive = c.volume_hive.saturating_add(trade.hive_amount);
                c.trades = c.trades.saturating_add(1);
                c
            }
            None => {
                if !updates_price {
                    continue;
                }
                CandleRecord {
                    bucket_block: bucket,
                    timestamp: timestamp.to_string(),
                    open: price_hive,
                    high: price_hive,
                    low: price_hive,
                    close: price_hive,
                    volume_token: trade.token_amount,
                    volume_hive: trade.hive_amount,
                    trades: 1,
                }
            }
        };
        let bytes = serde_json::to_vec(&updated).map_err(|e| EngineError::Storage(e.to_string()))?;
        c_tbl.insert((trade.symbol.as_str(), iv_str, bucket), bytes.as_slice())?;
        c_idx.insert((iv_str, bucket, trade.symbol.as_str()), ())?;
    }

    if updates_price || st.last_price_hive <= 0.0 {
        st.last_price_hive = price_hive;
    }
    st.last_trade_block = block_num;
    st.total_volume_token = st.total_volume_token.saturating_add(trade.token_amount);
    st.total_volume_hive = st.total_volume_hive.saturating_add(trade.hive_amount);
    st.total_trades = st.total_trades.saturating_add(1);
    let st_bytes = serde_json::to_vec(&st).map_err(|e| EngineError::Storage(e.to_string()))?;
    stats_tbl.insert(trade.symbol.as_str(), st_bytes.as_slice())?;

    Ok(())
}

// ---------------------------------------------------------------------------
// Protocol Operation Execution (Consensus)
// ---------------------------------------------------------------------------

fn execute_protocol_op(
    w: &WriteTransaction,
    block_num: u64,
    parsed: &ParsedCustomJson,
) -> Result<OpMutations, EngineError> {
    let mut m = OpMutations::default();
    let sender = parsed.sender.as_str();

    match &parsed.op {
        ProtocolOp::TokenCreate {
            symbol,
            precision,
            max_supply,
            mintable,
            initial_supply,
            unstake_cooldown_blocks,
            metadata,
            hp_launch,
        } => {
            if block_num >= SECURITY_V3_ACTIVATION_BLOCK {
                if let Some(meta) = metadata {
                    meta.validate_v3()?;
                }
            } else if block_num >= SECURITY_V2_ACTIVATION_BLOCK {
                if let Some(meta) = metadata {
                    meta.validate_name_v2()?;
                }
            }
            if *precision > MAX_TOKEN_PRECISION {
                return Err(EngineError::Rejected("precision exceeds 8".into()));
            }
            if *max_supply == 0 || *max_supply > MAX_SUPPLY_CAP {
                return Err(EngineError::Rejected("max_supply out of bounds".into()));
            }
            if read_token_w(w, symbol.as_str())?.is_some() {
                return Err(EngineError::Rejected("token symbol already exists".into()));
            }
            let res = read_reservation_w(w, symbol.as_str())?
                .ok_or_else(|| EngineError::Rejected("symbol not reserved with 50.000 HIVE".into()))?;
            if res.reserver != sender || res.expires_block < block_num {
                return Err(EngineError::Rejected("reservation expired or wrong account".into()));
            }

            let init_supply = initial_supply.unwrap_or(0);
            if init_supply > *max_supply {
                return Err(EngineError::Rejected("initial_supply exceeds max_supply".into()));
            }
            let cooldown = unstake_cooldown_blocks.unwrap_or(0);
            if cooldown != 0
                && !(MIN_UNSTAKE_COOLDOWN_BLOCKS..=MAX_UNSTAKE_COOLDOWN_BLOCKS).contains(&cooldown)
            {
                return Err(EngineError::Rejected(
                    "unstake_cooldown_blocks must be 0 or 1200..=806400".into(),
                ));
            }

            let hp_state = if let Some(cfg) = hp_launch {
                if *mintable {
                    return Err(EngineError::Rejected(
                        "HP-launch tokens must have mintable=false".into(),
                    ));
                }
                if cfg.delegatee.as_str() == NULL_ACCOUNT {
                    return Err(EngineError::Rejected("hp_launch delegatee cannot be @null".into()));
                }
                if block_num >= HP_DELEGATEE_SELF_ENFORCE_BLOCK && cfg.delegatee.as_str() != sender {
                    return Err(EngineError::Rejected(
                        "hp_launch delegatee must match the token creator account".into(),
                    ));
                }
                if !(MIN_HP_LAUNCH_DURATION_BLOCKS..=MAX_HP_LAUNCH_DURATION_BLOCKS)
                    .contains(&cfg.duration_blocks)
                {
                    return Err(EngineError::Rejected(
                        "hp_launch duration_blocks must be 28800 (1d) ..= 52560000 (~5y)".into(),
                    ));
                }
                if cfg.start_delay_blocks > MAX_HP_LAUNCH_START_DELAY_BLOCKS {
                    return Err(EngineError::Rejected(
                        "hp_launch start_delay_blocks exceeds 201600 (~7d)".into(),
                    ));
                }
                if cfg.stake_on_claim && cooldown == 0 {
                    return Err(EngineError::Rejected(
                        "hp_launch stake_on_claim requires unstake_cooldown_blocks > 0".into(),
                    ));
                }
                let max_creator = compute_bps_floor(*max_supply, HP_LAUNCH_MAX_CREATOR_BPS)?;
                if init_supply > max_creator {
                    return Err(EngineError::Rejected(
                        "HP-launch creator allocation cannot exceed 20% of max_supply".into(),
                    ));
                }
                let launch_supply = max_supply
                    .checked_sub(init_supply)
                    .ok_or(ProtocolError::Overflow)?;
                if launch_supply == 0 {
                    return Err(EngineError::Rejected(
                        "hp_launch requires launch_supply > 0".into(),
                    ));
                }
                let active_for_del =
                    count_active_hp_launches_for_delegatee(w, &mut m, cfg.delegatee.as_str(), block_num)?;
                if active_for_del >= MAX_ACTIVE_HP_LAUNCHES_PER_DELEGATEE {
                    return Err(EngineError::Rejected(
                        "max 3 simultaneous HP launches per delegatee account".into(),
                    ));
                }
                let start_block = block_num
                    .checked_add(cfg.start_delay_blocks)
                    .ok_or(ProtocolError::Overflow)?;
                m.hp_launches_by_delegatee_add
                    .insert((cfg.delegatee.as_str().to_string(), symbol.as_str().to_string()));
                Some(HpLaunchState {
                    delegatee: cfg.delegatee.as_str().to_string(),
                    start_block,
                    duration_blocks: cfg.duration_blocks,
                    active_blocks_elapsed: 0,
                    last_reward_block: start_block,
                    emission_curve: cfg.emission_curve,
                    stake_on_claim: cfg.stake_on_claim,
                    creator_alloc: init_supply,
                    launch_supply,
                    total_emitted: 0,
                    claimed_total: 0,
                    total_delegated_vests: 0,
                    acc_tokens_per_vest: "0".into(),
                    acc_remainder: None,
                })
            } else {
                if !*mintable && init_supply == 0 {
                    return Err(EngineError::Rejected(
                        "non-mintable token requires initial_supply > 0".into(),
                    ));
                }
                None
            };

            let rec = TokenRecord {
                symbol: symbol.as_str().to_string(),
                issuer: sender.to_string(),
                precision: *precision,
                max_supply: *max_supply,
                supply: init_supply,
                mintable: *mintable,
                unstake_cooldown_blocks: cooldown,
                created_block: block_num,
                last_meta_block: block_num,
                metadata: metadata.clone().unwrap_or_default(),
                hp_launch: hp_state.clone(),
                stake_rewards: StakeRewardPoolState::default(),
            };
            m.tokens.insert(symbol.as_str().to_string(), rec);
            m.reservations_del.insert(symbol.as_str().to_string());
            if init_supply > 0 {
                let bal = staged_balance(w, &m, sender, symbol.as_str())?
                    .checked_add(init_supply)
                    .ok_or(ProtocolError::Overflow)?;
                m.balances.insert(balance_key(sender, symbol.as_str()), bal);
            }
            m.events.push((
                "token.created".into(),
                sender.to_string(),
                serde_json::json!({
                    "symbol": symbol.as_str(),
                    "precision": precision,
                    "max_supply": max_supply.to_string(),
                    "initial_supply": init_supply.to_string(),
                    "unstake_cooldown_blocks": cooldown,
                    "hp_launch": hp_state.as_ref().map(|hp| serde_json::json!({
                        "delegatee": hp.delegatee,
                        "start_block": hp.start_block,
                        "duration_blocks": hp.duration_blocks,
                        "emission_curve": hp.emission_curve,
                        "launch_supply": hp.launch_supply.to_string(),
                        "stake_on_claim": hp.stake_on_claim,
                    })),
                }),
            ));
        }

        ProtocolOp::TokenClaimLaunch { symbol } => {
            let mut tok = read_token_w(w, symbol.as_str())?
                .ok_or_else(|| EngineError::Rejected("token not found".into()))?;
            let Some(mut hp) = tok.hp_launch.clone() else {
                return Err(EngineError::Rejected("token does not have an HP delegation launch".into()));
            };
            advance_hp_launch_pool(&mut hp, block_num)?;
            if block_num >= SECURITY_V2_ACTIVATION_BLOCK && hp.active_blocks_elapsed >= hp.duration_blocks {
                m.hp_launches_by_delegatee_del
                    .insert((hp.delegatee.clone(), symbol.as_str().to_string()));
            }

            let dk = symbol_account_key(symbol.as_str(), sender);
            let mut del_rec = read_hp_delegator_w(w, &dk)?.unwrap_or(HpDelegatorRecord {
                account: sender.to_string(),
                symbol: symbol.as_str().to_string(),
                delegated_vests: 0,
                reward_debt: "0".into(),
                pending_claimable: 0,
                total_claimed: 0,
            });
            let acc = parse_u256_str(&hp.acc_tokens_per_vest)?;
            let debt = parse_u256_str(&del_rec.reward_debt)?;
            let entitled = mul_div_floor_u512(del_rec.delegated_vests, acc, REWARD_ACC_SCALE)?;
            let newly_earned = u128::try_from(entitled.saturating_sub(debt))
                .map_err(|_| ProtocolError::Overflow)?;
            let total_payout = del_rec
                .pending_claimable
                .checked_add(newly_earned)
                .ok_or(ProtocolError::Overflow)?;
            // Cap strictly at remaining emitted (and launch) supply as an extra safety invariant
            let rem_emitted = hp
                .total_emitted
                .min(hp.launch_supply)
                .saturating_sub(hp.claimed_total);
            let payout = total_payout.min(rem_emitted);
            if payout == 0 {
                return Err(EngineError::Rejected("no claimable HP-launch rewards yet".into()));
            }
            let new_supply = tok
                .supply
                .checked_add(payout)
                .ok_or(ProtocolError::Overflow)?;
            if new_supply > tok.max_supply {
                return Err(EngineError::Rejected("claim exceeds token max_supply".into()));
            }

            if block_num >= SECURITY_V4_ACTIVATION_BLOCK {
                // What the cap withheld stays claimable, and a claim never lowers the debt.
                del_rec.pending_claimable = total_payout - payout;
                del_rec.reward_debt = entitled.max(debt).to_string();
            } else {
                del_rec.pending_claimable = 0;
                del_rec.reward_debt = entitled.to_string();
            }
            del_rec.total_claimed = del_rec
                .total_claimed
                .checked_add(payout)
                .ok_or(ProtocolError::Overflow)?;
            hp.claimed_total = hp
                .claimed_total
                .checked_add(payout)
                .ok_or(ProtocolError::Overflow)?;
            tok.supply = new_supply;
            let stake_on_claim = hp.stake_on_claim;
            tok.hp_launch = Some(hp);

            if stake_on_claim {
                adjust_owned_stake_for_rewards(w, &mut m, &mut tok, sender, payout, 0)?;
                let cur_stk = staged_staked(w, &m, sender, symbol.as_str())?;
                let new_stk = cur_stk.checked_add(payout).ok_or(ProtocolError::Overflow)?;
                m.staked_balances
                    .insert(balance_key(sender, symbol.as_str()), new_stk);
                sync_staker_index(w, &mut m, sender, symbol.as_str())?;
            } else {
                let bal = staged_balance(w, &m, sender, symbol.as_str())?
                    .checked_add(payout)
                    .ok_or(ProtocolError::Overflow)?;
                m.balances.insert(balance_key(sender, symbol.as_str()), bal);
            }
            m.hp_delegators.insert(dk, del_rec);
            m.tokens.insert(symbol.as_str().to_string(), tok);
            m.events.push((
                "token.launch_claimed".into(),
                sender.to_string(),
                serde_json::json!({
                    "symbol": symbol.as_str(),
                    "amount": payout.to_string(),
                    "staked": stake_on_claim,
                }),
            ));
        }

        ProtocolOp::TokenDistributeStakers {
            symbol,
            amount,
            memo,
        } => {
            if *amount == 0 {
                return Err(EngineError::Rejected("amount must be > 0".into()));
            }
            let mut tok = read_token_w(w, symbol.as_str())?
                .ok_or_else(|| EngineError::Rejected("token not found".into()))?;
            if tok.unstake_cooldown_blocks == 0 {
                return Err(EngineError::Rejected("staking is disabled for this token".into()));
            }
            if tok.stake_rewards.total_owned_stake == 0 {
                return Err(EngineError::Rejected("no active stakers to distribute rewards to".into()));
            }
            let from_bal = staged_balance(w, &m, sender, symbol.as_str())?;
            if from_bal < *amount {
                return Err(EngineError::Rejected("insufficient liquid balance".into()));
            }
            m.balances
                .insert(balance_key(sender, symbol.as_str()), from_bal - *amount);

            let prev_acc = parse_u256_str(&tok.stake_rewards.acc_reward_per_share)?;
            let next_acc = if block_num >= SECURITY_V5_ACTIVATION_BLOCK {
                let total_stake = U256::from(tok.stake_rewards.total_owned_stake);
                let prev_rem = match tok.stake_rewards.acc_remainder.as_deref() {
                    Some(s) => parse_u256_str(s)?,
                    None => U256::ZERO,
                };
                let scaled = U256::from(*amount)
                    .checked_mul(U256::from(REWARD_ACC_SCALE))
                    .and_then(|v| v.checked_add(prev_rem))
                    .ok_or(ProtocolError::Overflow)?;
                let delta = scaled / total_stake;
                let next_rem = scaled % total_stake;
                tok.stake_rewards.acc_remainder = if next_rem.is_zero() {
                    None
                } else {
                    Some(next_rem.to_string())
                };
                prev_acc.checked_add(delta).ok_or(ProtocolError::Overflow)?
            } else {
                let delta = (U256::from(*amount) * U256::from(REWARD_ACC_SCALE))
                    / U256::from(tok.stake_rewards.total_owned_stake);
                if delta.is_zero() {
                    return Err(EngineError::Rejected(
                        "distribution amount too small for current total_owned_stake".into(),
                    ));
                }
                prev_acc.checked_add(delta).ok_or(ProtocolError::Overflow)?
            };
            tok.stake_rewards.acc_reward_per_share = next_acc.to_string();
            tok.stake_rewards.total_distributed = tok
                .stake_rewards
                .total_distributed
                .checked_add(*amount)
                .ok_or(ProtocolError::Overflow)?;
            m.tokens.insert(symbol.as_str().to_string(), tok);
            m.events.push((
                "token.stakers_distributed".into(),
                sender.to_string(),
                serde_json::json!({
                    "symbol": symbol.as_str(),
                    "amount": amount.to_string(),
                    "memo": memo,
                }),
            ));
        }

        ProtocolOp::TokenClaimStakeRewards { symbol } => {
            let mut tok = read_token_w(w, symbol.as_str())?
                .ok_or_else(|| EngineError::Rejected("token not found".into()))?;
            if tok.unstake_cooldown_blocks == 0 {
                return Err(EngineError::Rejected("staking is disabled for this token".into()));
            }
            let owned = staged_owned_stake(w, &m, sender, symbol.as_str())?;
            let sk = symbol_account_key(symbol.as_str(), sender);
            let mut sr_rec = read_stake_reward_acct_w(w, &sk)?.unwrap_or(StakeRewardAccountRecord {
                account: sender.to_string(),
                symbol: symbol.as_str().to_string(),
                reward_debt: "0".into(),
                pending_claimable: 0,
                total_claimed: 0,
            });
            let acc = parse_u256_str(&tok.stake_rewards.acc_reward_per_share)?;
            let debt = parse_u256_str(&sr_rec.reward_debt)?;
            let entitled = mul_div_floor_u512(owned, acc, REWARD_ACC_SCALE)?;
            let newly_earned = u128::try_from(entitled.saturating_sub(debt))
                .map_err(|_| ProtocolError::Overflow)?;
            let rem_pool = tok
                .stake_rewards
                .total_distributed
                .saturating_sub(tok.stake_rewards.total_claimed);
            let total_payout = sr_rec
                .pending_claimable
                .checked_add(newly_earned)
                .ok_or(ProtocolError::Overflow)?;
            let payout = total_payout.min(rem_pool);
            if payout == 0 {
                return Err(EngineError::Rejected("no claimable staking rewards".into()));
            }

            if block_num >= SECURITY_V4_ACTIVATION_BLOCK {
                // What the cap withheld stays claimable, and a claim never lowers the debt.
                sr_rec.pending_claimable = total_payout - payout;
                sr_rec.reward_debt = entitled.max(debt).to_string();
            } else {
                sr_rec.pending_claimable = 0;
                sr_rec.reward_debt = entitled.to_string();
            }
            sr_rec.total_claimed = sr_rec
                .total_claimed
                .checked_add(payout)
                .ok_or(ProtocolError::Overflow)?;
            tok.stake_rewards.total_claimed = tok
                .stake_rewards
                .total_claimed
                .checked_add(payout)
                .ok_or(ProtocolError::Overflow)?;

            let bal = staged_balance(w, &m, sender, symbol.as_str())?
                .checked_add(payout)
                .ok_or(ProtocolError::Overflow)?;
            m.balances.insert(balance_key(sender, symbol.as_str()), bal);
            m.stake_reward_accounts.insert(sk, sr_rec);
            m.tokens.insert(symbol.as_str().to_string(), tok);
            m.events.push((
                "token.stake_rewards_claimed".into(),
                sender.to_string(),
                serde_json::json!({
                    "symbol": symbol.as_str(),
                    "amount": payout.to_string(),
                }),
            ));
        }

        ProtocolOp::TokenIssue {
            symbol,
            to,
            amount,
            memo,
        } => {
            if *amount == 0 {
                return Err(EngineError::Rejected("amount must be > 0".into()));
            }
            if to.as_str() == NULL_ACCOUNT {
                return Err(EngineError::Rejected("cannot issue to @null".into()));
            }
            let mut tok = read_token_w(w, symbol.as_str())?
                .ok_or_else(|| EngineError::Rejected("token not found".into()))?;
            if tok.issuer != sender {
                return Err(EngineError::Rejected("only issuer can mint".into()));
            }
            if !tok.mintable {
                return Err(EngineError::Rejected("token minting is permanently disabled".into()));
            }
            let new_supply = tok
                .supply
                .checked_add(*amount)
                .ok_or(ProtocolError::Overflow)?;
            if new_supply > tok.max_supply {
                return Err(EngineError::Rejected("exceeds max_supply".into()));
            }
            tok.supply = new_supply;
            m.tokens.insert(symbol.as_str().to_string(), tok);
            let bal = staged_balance(w, &m, to.as_str(), symbol.as_str())?
                .checked_add(*amount)
                .ok_or(ProtocolError::Overflow)?;
            m.balances
                .insert(balance_key(to.as_str(), symbol.as_str()), bal);
            m.events.push((
                "token.issued".into(),
                sender.to_string(),
                serde_json::json!({
                    "symbol": symbol.as_str(),
                    "to": to.as_str(),
                    "amount": amount.to_string(),
                    "memo": memo,
                }),
            ));
        }

        ProtocolOp::TokenIssueMany {
            symbol,
            recipients,
            memo,
        } => {
            if block_num < BATCH_TOKEN_OPS_ACTIVATION_BLOCK {
                return Err(EngineError::Rejected(
                    "batch token ops not active yet".into(),
                ));
            }
            if recipients.is_empty() || recipients.len() > MAX_BATCH_RECIPIENTS {
                return Err(EngineError::Rejected(
                    "recipients must contain 1..=200 entries".into(),
                ));
            }
            let mut tok = read_token_w(w, symbol.as_str())?
                .ok_or_else(|| EngineError::Rejected("token not found".into()))?;
            if tok.issuer != sender {
                return Err(EngineError::Rejected("only issuer can mint".into()));
            }
            if !tok.mintable {
                return Err(EngineError::Rejected(
                    "token minting is permanently disabled".into(),
                ));
            }
            let mut total: u128 = 0;
            for entry in recipients {
                if entry.amount == 0 {
                    return Err(EngineError::Rejected("amount must be > 0".into()));
                }
                if entry.to.as_str() == NULL_ACCOUNT {
                    return Err(EngineError::Rejected("cannot issue to @null".into()));
                }
                total = total
                    .checked_add(entry.amount)
                    .ok_or(ProtocolError::Overflow)?;
            }
            let new_supply = tok
                .supply
                .checked_add(total)
                .ok_or(ProtocolError::Overflow)?;
            if new_supply > tok.max_supply {
                return Err(EngineError::Rejected("exceeds max_supply".into()));
            }
            tok.supply = new_supply;
            m.tokens.insert(symbol.as_str().to_string(), tok);
            let mut ev_recipients = Vec::with_capacity(recipients.len());
            for entry in recipients {
                let bal = staged_balance(w, &m, entry.to.as_str(), symbol.as_str())?
                    .checked_add(entry.amount)
                    .ok_or(ProtocolError::Overflow)?;
                m.balances
                    .insert(balance_key(entry.to.as_str(), symbol.as_str()), bal);
                ev_recipients.push(serde_json::json!([
                    entry.to.as_str(),
                    entry.amount.to_string(),
                ]));
            }
            m.events.push((
                "token.issued_many".into(),
                sender.to_string(),
                serde_json::json!({
                    "symbol": symbol.as_str(),
                    "total_amount": total.to_string(),
                    "count": recipients.len(),
                    "recipients": ev_recipients,
                    "memo": memo,
                }),
            ));
        }

        ProtocolOp::TokenRenounceMint { symbol } => {
            let mut tok = read_token_w(w, symbol.as_str())?
                .ok_or_else(|| EngineError::Rejected("token not found".into()))?;
            if tok.issuer != sender {
                return Err(EngineError::Rejected("only issuer can renounce mint".into()));
            }
            tok.mintable = false;
            m.tokens.insert(symbol.as_str().to_string(), tok);
            m.events.push((
                "token.mint_renounced".into(),
                sender.to_string(),
                serde_json::json!({ "symbol": symbol.as_str() }),
            ));
        }

        ProtocolOp::TokenTransferIssuer { symbol, new_issuer } => {
            let mut tok = read_token_w(w, symbol.as_str())?
                .ok_or_else(|| EngineError::Rejected("token not found".into()))?;
            if tok.issuer != sender {
                return Err(EngineError::Rejected("only issuer can transfer issuer role".into()));
            }
            tok.issuer = new_issuer.as_str().to_string();
            if new_issuer.as_str() == NULL_ACCOUNT {
                tok.mintable = false;
            }
            m.tokens.insert(symbol.as_str().to_string(), tok);
            m.events.push((
                "token.issuer_transferred".into(),
                sender.to_string(),
                serde_json::json!({ "symbol": symbol.as_str(), "new_issuer": new_issuer.as_str() }),
            ));
        }

        ProtocolOp::TokenTransfer {
            symbol,
            to,
            amount,
            memo,
        } => {
            if *amount == 0 {
                return Err(EngineError::Rejected("amount must be > 0".into()));
            }
            if to.as_str() == NULL_ACCOUNT {
                return Err(EngineError::Rejected("use token.burn instead of transferring to @null".into()));
            }
            if to.as_str() == sender {
                return Err(EngineError::Rejected("cannot transfer to self".into()));
            }
            if read_token_w(w, symbol.as_str())?.is_none() {
                return Err(EngineError::Rejected("token not found".into()));
            }
            let from_bal = staged_balance(w, &m, sender, symbol.as_str())?;
            if from_bal < *amount {
                return Err(EngineError::Rejected("insufficient balance".into()));
            }
            m.balances
                .insert(balance_key(sender, symbol.as_str()), from_bal - *amount);
            let to_bal = staged_balance(w, &m, to.as_str(), symbol.as_str())?
                .checked_add(*amount)
                .ok_or(ProtocolError::Overflow)?;
            m.balances
                .insert(balance_key(to.as_str(), symbol.as_str()), to_bal);
            m.events.push((
                "token.transferred".into(),
                sender.to_string(),
                serde_json::json!({
                    "symbol": symbol.as_str(),
                    "to": to.as_str(),
                    "amount": amount.to_string(),
                    "memo": memo,
                }),
            ));
        }

        ProtocolOp::TokenTransferMany {
            symbol,
            recipients,
            memo,
        } => {
            if block_num < BATCH_TOKEN_OPS_ACTIVATION_BLOCK {
                return Err(EngineError::Rejected(
                    "batch token ops not active yet".into(),
                ));
            }
            if recipients.is_empty() || recipients.len() > MAX_BATCH_RECIPIENTS {
                return Err(EngineError::Rejected(
                    "recipients must contain 1..=200 entries".into(),
                ));
            }
            if read_token_w(w, symbol.as_str())?.is_none() {
                return Err(EngineError::Rejected("token not found".into()));
            }
            let mut total: u128 = 0;
            for entry in recipients {
                if entry.amount == 0 {
                    return Err(EngineError::Rejected("amount must be > 0".into()));
                }
                if entry.to.as_str() == NULL_ACCOUNT {
                    return Err(EngineError::Rejected(
                        "use token.burn instead of transferring to @null".into(),
                    ));
                }
                if entry.to.as_str() == sender {
                    return Err(EngineError::Rejected("cannot transfer to self".into()));
                }
                total = total
                    .checked_add(entry.amount)
                    .ok_or(ProtocolError::Overflow)?;
            }
            let from_bal = staged_balance(w, &m, sender, symbol.as_str())?;
            if from_bal < total {
                return Err(EngineError::Rejected("insufficient balance".into()));
            }
            m.balances
                .insert(balance_key(sender, symbol.as_str()), from_bal - total);
            let mut ev_recipients = Vec::with_capacity(recipients.len());
            for entry in recipients {
                let to_bal = staged_balance(w, &m, entry.to.as_str(), symbol.as_str())?
                    .checked_add(entry.amount)
                    .ok_or(ProtocolError::Overflow)?;
                m.balances
                    .insert(balance_key(entry.to.as_str(), symbol.as_str()), to_bal);
                ev_recipients.push(serde_json::json!([
                    entry.to.as_str(),
                    entry.amount.to_string(),
                ]));
            }
            m.events.push((
                "token.transferred_many".into(),
                sender.to_string(),
                serde_json::json!({
                    "symbol": symbol.as_str(),
                    "total_amount": total.to_string(),
                    "count": recipients.len(),
                    "recipients": ev_recipients,
                    "memo": memo,
                }),
            ));
        }

        ProtocolOp::TokenBurn {
            symbol,
            amount,
            memo,
        } => {
            if *amount == 0 {
                return Err(EngineError::Rejected("amount must be > 0".into()));
            }
            let mut tok = read_token_w(w, symbol.as_str())?
                .ok_or_else(|| EngineError::Rejected("token not found".into()))?;
            let from_bal = staged_balance(w, &m, sender, symbol.as_str())?;
            if from_bal < *amount {
                return Err(EngineError::Rejected("insufficient balance".into()));
            }
            m.balances
                .insert(balance_key(sender, symbol.as_str()), from_bal - *amount);
            tok.supply = tok.supply.saturating_sub(*amount);
            m.tokens.insert(symbol.as_str().to_string(), tok);
            m.events.push((
                "token.burned".into(),
                sender.to_string(),
                serde_json::json!({
                    "symbol": symbol.as_str(),
                    "amount": amount.to_string(),
                    "memo": memo,
                }),
            ));
        }

        ProtocolOp::TokenSetMeta { symbol, metadata } => {
            if block_num >= SECURITY_V3_ACTIVATION_BLOCK {
                metadata.validate_v3()?;
            } else if block_num >= SECURITY_V2_ACTIVATION_BLOCK {
                metadata.validate_name_v2()?;
            }
            let mut tok = read_token_w(w, symbol.as_str())?
                .ok_or_else(|| EngineError::Rejected("token not found".into()))?;
            if tok.issuer != sender {
                return Err(EngineError::Rejected("only issuer can update metadata".into()));
            }
            if block_num < tok.last_meta_block.saturating_add(SET_META_COOLDOWN_BLOCKS) {
                return Err(EngineError::Rejected("metadata update cooldown active".into()));
            }
            tok.metadata = metadata.clone();
            tok.last_meta_block = block_num;
            m.tokens.insert(symbol.as_str().to_string(), tok);
            m.events.push((
                "token.meta_updated".into(),
                sender.to_string(),
                serde_json::json!({ "symbol": symbol.as_str() }),
            ));
        }

        ProtocolOp::TokenStake { symbol, amount, to } => {
            if *amount == 0 {
                return Err(EngineError::Rejected("amount must be > 0".into()));
            }
            let mut tok = read_token_w(w, symbol.as_str())?
                .ok_or_else(|| EngineError::Rejected("token not found".into()))?;
            if tok.unstake_cooldown_blocks == 0 {
                return Err(EngineError::Rejected("staking is disabled for this token".into()));
            }
            let target = to.as_ref().map(|a| a.as_str()).unwrap_or(sender);
            if target == NULL_ACCOUNT {
                return Err(EngineError::Rejected("cannot stake to @null".into()));
            }
            let bal = staged_balance(w, &m, sender, symbol.as_str())?;
            if bal < *amount {
                return Err(EngineError::Rejected("insufficient liquid balance".into()));
            }
            adjust_owned_stake_for_rewards(w, &mut m, &mut tok, target, *amount, 0)?;
            m.tokens.insert(symbol.as_str().to_string(), tok);
            m.balances
                .insert(balance_key(sender, symbol.as_str()), bal - *amount);
            let cur_stk = staged_staked(w, &m, target, symbol.as_str())?;
            let new_stk = cur_stk.checked_add(*amount).ok_or(ProtocolError::Overflow)?;
            m.staked_balances
                .insert(balance_key(target, symbol.as_str()), new_stk);
            sync_staker_index(w, &mut m, target, symbol.as_str())?;
            m.events.push((
                "token.staked".into(),
                sender.to_string(),
                serde_json::json!({
                    "symbol": symbol.as_str(),
                    "to": target,
                    "amount": amount.to_string(),
                }),
            ));
        }

        ProtocolOp::TokenStakeMany {
            symbol,
            recipients,
            memo,
        } => {
            if block_num < BATCH_TOKEN_OPS_ACTIVATION_BLOCK {
                return Err(EngineError::Rejected(
                    "batch token ops not active yet".into(),
                ));
            }
            if recipients.is_empty() || recipients.len() > MAX_BATCH_RECIPIENTS {
                return Err(EngineError::Rejected(
                    "recipients must contain 1..=200 entries".into(),
                ));
            }
            let mut tok = read_token_w(w, symbol.as_str())?
                .ok_or_else(|| EngineError::Rejected("token not found".into()))?;
            if tok.unstake_cooldown_blocks == 0 {
                return Err(EngineError::Rejected("staking is disabled for this token".into()));
            }
            let mut total: u128 = 0;
            for entry in recipients {
                if entry.amount == 0 {
                    return Err(EngineError::Rejected("amount must be > 0".into()));
                }
                if entry.to.as_str() == NULL_ACCOUNT {
                    return Err(EngineError::Rejected("cannot stake to @null".into()));
                }
                total = total
                    .checked_add(entry.amount)
                    .ok_or(ProtocolError::Overflow)?;
            }
            let bal = staged_balance(w, &m, sender, symbol.as_str())?;
            if bal < total {
                return Err(EngineError::Rejected("insufficient liquid balance".into()));
            }
            m.balances
                .insert(balance_key(sender, symbol.as_str()), bal - total);
            let mut ev_recipients = Vec::with_capacity(recipients.len());
            for entry in recipients {
                let target = entry.to.as_str();
                adjust_owned_stake_for_rewards(w, &mut m, &mut tok, target, entry.amount, 0)?;
                let cur_stk = staged_staked(w, &m, target, symbol.as_str())?;
                let new_stk = cur_stk
                    .checked_add(entry.amount)
                    .ok_or(ProtocolError::Overflow)?;
                m.staked_balances
                    .insert(balance_key(target, symbol.as_str()), new_stk);
                sync_staker_index(w, &mut m, target, symbol.as_str())?;
                ev_recipients.push(serde_json::json!([
                    target,
                    entry.amount.to_string(),
                ]));
            }
            m.tokens.insert(symbol.as_str().to_string(), tok);
            m.events.push((
                "token.staked_many".into(),
                sender.to_string(),
                serde_json::json!({
                    "symbol": symbol.as_str(),
                    "total_amount": total.to_string(),
                    "count": recipients.len(),
                    "recipients": ev_recipients,
                    "memo": memo,
                }),
            ));
        }

        ProtocolOp::TokenUnstake { symbol, amount } => {
            if *amount == 0 {
                return Err(EngineError::Rejected("amount must be > 0".into()));
            }
            let mut tok = read_token_w(w, symbol.as_str())?
                .ok_or_else(|| EngineError::Rejected("token not found".into()))?;
            if tok.unstake_cooldown_blocks == 0 {
                return Err(EngineError::Rejected("staking is disabled for this token".into()));
            }
            let stk = staged_staked(w, &m, sender, symbol.as_str())?;
            if stk < *amount {
                return Err(EngineError::Rejected("insufficient staked balance".into()));
            }
            let cur_cnt = staged_pending_unstake_count(w, &m, sender, symbol.as_str())?;
            if cur_cnt >= MAX_PENDING_UNSTAKES_PER_ACCOUNT_TOKEN {
                return Err(EngineError::Rejected("max 10 pending unstakes per token".into()));
            }
            let uid = read_meta_u64_w(w, "next_unstake_id")?;
            let unlock_block = block_num
                .checked_add(tok.unstake_cooldown_blocks)
                .ok_or(ProtocolError::Overflow)?;
            adjust_owned_stake_for_rewards(w, &mut m, &mut tok, sender, 0, *amount)?;
            m.tokens.insert(symbol.as_str().to_string(), tok);
            let bk = balance_key(sender, symbol.as_str());
            m.staked_balances.insert(bk.clone(), stk - *amount);
            let cur_pend = staged_u128_table(w, &m.pending_unstake_totals, PENDING_UNSTAKE_TOTALS, &bk)?;
            m.pending_unstake_totals.insert(
                bk.clone(),
                cur_pend.checked_add(*amount).ok_or(ProtocolError::Overflow)?,
            );
            m.account_pending_unstakes.insert(bk, cur_cnt + 1);
            m.unstakes.insert(
                uid,
                UnstakeRecord {
                    unstake_id: uid,
                    kind: UnstakeKind::Unstake,
                    account: sender.to_string(),
                    symbol: symbol.as_str().to_string(),
                    amount: *amount,
                    created_block: block_num,
                    unlock_block,
                    status: UnstakeStatus::Pending,
                },
            );
            m.pending_unstakes_unlock_add.insert((unlock_block, uid));
            m.next_unstake_id = Some(uid + 1);
            sync_staker_index(w, &mut m, sender, symbol.as_str())?;
            m.events.push((
                "token.unstake_started".into(),
                sender.to_string(),
                serde_json::json!({
                    "unstake_id": uid,
                    "symbol": symbol.as_str(),
                    "amount": amount.to_string(),
                    "unlock_block": unlock_block,
                }),
            ));
        }

        ProtocolOp::TokenCancelUnstake { unstake_id } => {
            let mut rec = read_unstake_w(w, *unstake_id)?
                .ok_or_else(|| EngineError::Rejected("unstake not found".into()))?;
            if rec.account != sender {
                return Err(EngineError::Rejected("only owner can cancel unstake".into()));
            }
            if rec.status != UnstakeStatus::Pending || rec.kind != UnstakeKind::Unstake {
                return Err(EngineError::Rejected("unstake is not cancellable".into()));
            }
            if block_num >= rec.unlock_block {
                return Err(EngineError::Rejected("unstake has already matured".into()));
            }
            rec.status = UnstakeStatus::Cancelled;
            let amt = rec.amount;
            let sym = rec.symbol.clone();
            let unlock_blk = rec.unlock_block;
            m.unstakes.insert(*unstake_id, rec);
            m.pending_unstakes_unlock_del.insert((unlock_blk, *unstake_id));

            let bk = balance_key(sender, &sym);
            let cur_pend = staged_u128_table(w, &m.pending_unstake_totals, PENDING_UNSTAKE_TOTALS, &bk)?;
            m.pending_unstake_totals
                .insert(bk.clone(), cur_pend.saturating_sub(amt));
            let cur_cnt = staged_pending_unstake_count(w, &m, sender, &sym)?;
            m.account_pending_unstakes
                .insert(bk.clone(), cur_cnt.saturating_sub(1));
            if let Some(mut tok) = read_token_w(w, &sym)? {
                adjust_owned_stake_for_rewards(w, &mut m, &mut tok, sender, amt, 0)?;
                m.tokens.insert(sym.clone(), tok);
            }
            let stk = staged_staked(w, &m, sender, &sym)?
                .checked_add(amt)
                .ok_or(ProtocolError::Overflow)?;
            m.staked_balances.insert(bk, stk);
            sync_staker_index(w, &mut m, sender, &sym)?;
            m.events.push((
                "token.unstake_cancelled".into(),
                sender.to_string(),
                serde_json::json!({ "unstake_id": unstake_id, "symbol": sym, "amount": amt.to_string() }),
            ));
        }

        ProtocolOp::TokenDelegate { symbol, to, amount } => {
            if *amount == 0 {
                return Err(EngineError::Rejected("amount must be > 0".into()));
            }
            if to.as_str() == sender || to.as_str() == NULL_ACCOUNT {
                return Err(EngineError::Rejected("invalid delegate target".into()));
            }
            let tok = read_token_w(w, symbol.as_str())?
                .ok_or_else(|| EngineError::Rejected("token not found".into()))?;
            if tok.unstake_cooldown_blocks == 0 {
                return Err(EngineError::Rejected("staking is disabled for this token".into()));
            }
            let stk = staged_staked(w, &m, sender, symbol.as_str())?;
            if stk < *amount {
                return Err(EngineError::Rejected("insufficient staked balance".into()));
            }
            let sender_bk = balance_key(sender, symbol.as_str());
            let to_bk = balance_key(to.as_str(), symbol.as_str());
            let dk = delegation_key(sender, to.as_str(), symbol.as_str());

            m.staked_balances.insert(sender_bk.clone(), stk - *amount);
            let cur_del = staged_u128_table(w, &m.delegations, DELEGATIONS, &dk)?;
            m.delegations
                .insert(dk, cur_del.checked_add(*amount).ok_or(ProtocolError::Overflow)?);
            let cur_out = staged_u128_table(w, &m.delegated_out, DELEGATED_OUT, &sender_bk)?;
            m.delegated_out
                .insert(sender_bk, cur_out.checked_add(*amount).ok_or(ProtocolError::Overflow)?);
            let cur_in = staged_u128_table(w, &m.delegated_in, DELEGATED_IN, &to_bk)?;
            m.delegated_in
                .insert(to_bk, cur_in.checked_add(*amount).ok_or(ProtocolError::Overflow)?);

            sync_staker_index(w, &mut m, sender, symbol.as_str())?;
            sync_staker_index(w, &mut m, to.as_str(), symbol.as_str())?;
            m.events.push((
                "token.delegated".into(),
                sender.to_string(),
                serde_json::json!({ "symbol": symbol.as_str(), "to": to.as_str(), "amount": amount.to_string() }),
            ));
        }

        ProtocolOp::TokenUndelegate {
            symbol,
            from,
            amount,
        } => {
            if *amount == 0 {
                return Err(EngineError::Rejected("amount must be > 0".into()));
            }
            let mut tok = read_token_w(w, symbol.as_str())?
                .ok_or_else(|| EngineError::Rejected("token not found".into()))?;
            let dk = delegation_key(sender, from.as_str(), symbol.as_str());
            let cur_del = staged_u128_table(w, &m.delegations, DELEGATIONS, &dk)?;
            if cur_del < *amount {
                return Err(EngineError::Rejected("insufficient delegated amount".into()));
            }
            let cur_cnt = staged_pending_unstake_count(w, &m, sender, symbol.as_str())?;
            if cur_cnt >= MAX_PENDING_UNSTAKES_PER_ACCOUNT_TOKEN {
                return Err(EngineError::Rejected("max 10 pending unstakes per token".into()));
            }
            let uid = read_meta_u64_w(w, "next_unstake_id")?;
            let unlock_block = block_num
                .checked_add(tok.unstake_cooldown_blocks)
                .ok_or(ProtocolError::Overflow)?;
            adjust_owned_stake_for_rewards(w, &mut m, &mut tok, sender, 0, *amount)?;
            m.tokens.insert(symbol.as_str().to_string(), tok);

            let sender_bk = balance_key(sender, symbol.as_str());
            let from_bk = balance_key(from.as_str(), symbol.as_str());
            m.delegations.insert(dk, cur_del - *amount);
            let cur_out = staged_u128_table(w, &m.delegated_out, DELEGATED_OUT, &sender_bk)?;
            m.delegated_out
                .insert(sender_bk.clone(), cur_out.saturating_sub(*amount));
            let cur_in = staged_u128_table(w, &m.delegated_in, DELEGATED_IN, &from_bk)?;
            m.delegated_in
                .insert(from_bk, cur_in.saturating_sub(*amount));

            let cur_pend = staged_u128_table(w, &m.pending_unstake_totals, PENDING_UNSTAKE_TOTALS, &sender_bk)?;
            m.pending_unstake_totals.insert(
                sender_bk.clone(),
                cur_pend.checked_add(*amount).ok_or(ProtocolError::Overflow)?,
            );
            m.account_pending_unstakes.insert(sender_bk, cur_cnt + 1);
            m.unstakes.insert(
                uid,
                UnstakeRecord {
                    unstake_id: uid,
                    kind: UnstakeKind::Undelegate,
                    account: sender.to_string(),
                    symbol: symbol.as_str().to_string(),
                    amount: *amount,
                    created_block: block_num,
                    unlock_block,
                    status: UnstakeStatus::Pending,
                },
            );
            m.pending_unstakes_unlock_add.insert((unlock_block, uid));
            m.next_unstake_id = Some(uid + 1);
            sync_staker_index(w, &mut m, sender, symbol.as_str())?;
            sync_staker_index(w, &mut m, from.as_str(), symbol.as_str())?;
            m.events.push((
                "token.undelegate_started".into(),
                sender.to_string(),
                serde_json::json!({
                    "unstake_id": uid,
                    "symbol": symbol.as_str(),
                    "from": from.as_str(),
                    "amount": amount.to_string(),
                    "unlock_block": unlock_block,
                }),
            ));
        }

        ProtocolOp::OrderCreate {
            token,
            sell_amount,
            want_hive,
            min_fill_hive,
            expiry_block,
        } => {
            let min_order_hive = if block_num >= UNIFIED_MIN_TRADE_ACTIVATION_BLOCK {
                MIN_ORDER_HIVE_V2_RAW
            } else {
                DEFAULT_MIN_FILL_HIVE
            };
            if *sell_amount == 0 || *want_hive < min_order_hive {
                return Err(EngineError::Rejected(format!(
                    "order requires sell_amount > 0 and want_hive >= {}",
                    if min_order_hive == MIN_ORDER_HIVE_V2_RAW {
                        "0.100 HIVE"
                    } else {
                        "1.000 HIVE"
                    }
                )));
            }
            if read_token_w(w, token.as_str())?.is_none() {
                return Err(EngineError::Rejected("token not found".into()));
            }
            let min_fill = min_fill_hive.unwrap_or(min_order_hive);
            if min_fill < min_order_hive || min_fill > *want_hive {
                return Err(EngineError::Rejected(format!(
                    "min_fill_hive must be {}..=want_hive",
                    if min_order_hive == MIN_ORDER_HIVE_V2_RAW {
                        "0.100 HIVE"
                    } else {
                        "1.000 HIVE"
                    }
                )));
            }
            let ttl = expiry_block.saturating_sub(block_num);
            if !(MIN_ORDER_TTL_BLOCKS..=MAX_ORDER_TTL_BLOCKS).contains(&ttl) {
                return Err(EngineError::Rejected(
                    "order expiry must be 60..=864000 blocks ahead".into(),
                ));
            }
            let mkt_key = balance_key(sender, token.as_str());
            let open_mkt = staged_open_order_count(w, &m, &mkt_key)?;
            let market_limit = if block_num >= STAKED_ORDER_LIMITS_ACTIVATION_BLOCK {
                let bk_swap = balance_key(sender, ORDER_LIMIT_STAKE_SYMBOL);
                let staked = staged_staked(w, &m, sender, ORDER_LIMIT_STAKE_SYMBOL)?;
                let delegated_in = staged_u128_table(w, &m.delegated_in, DELEGATED_IN, &bk_swap)?;
                max_open_orders_per_market(staked.saturating_add(delegated_in))
            } else {
                MAX_OPEN_ORDERS_PER_ACCOUNT_TOKEN
            };
            if open_mkt >= market_limit {
                return Err(EngineError::Rejected(format!(
                    "max {market_limit} open orders per account in this market"
                )));
            }
            let open_global = staged_open_order_count(w, &m, sender)?;
            if open_global >= MAX_OPEN_ORDERS_GLOBAL_PER_ACCOUNT {
                return Err(EngineError::Rejected(format!(
                    "max {MAX_OPEN_ORDERS_GLOBAL_PER_ACCOUNT} total open orders per account"
                )));
            }
            let bal = staged_balance(w, &m, sender, token.as_str())?;
            if bal < *sell_amount {
                return Err(EngineError::Rejected("insufficient balance".into()));
            }

            let order_id = read_meta_u64_w(w, "next_order_id")?;
            m.balances
                .insert(balance_key(sender, token.as_str()), bal - *sell_amount);
            m.orders.insert(
                order_id,
                OrderRecord {
                    order_id,
                    seller: sender.to_string(),
                    token: token.as_str().to_string(),
                    sell_total: *sell_amount,
                    sell_available: *sell_amount,
                    sell_claimed: 0,
                    want_hive: *want_hive,
                    min_fill_hive: min_fill,
                    created_block: block_num,
                    expiry_block: *expiry_block,
                    status: OrderStatus::Open,
                },
            );
            m.open_orders_expiry_add.insert((*expiry_block, order_id));
            m.account_open_orders
                .insert(sender.to_string(), open_global + 1);
            m.account_open_orders.insert(mkt_key, open_mkt + 1);
            m.next_order_id = Some(order_id + 1);
            m.events.push((
                "order.created".into(),
                sender.to_string(),
                serde_json::json!({
                    "order_id": order_id,
                    "token": token.as_str(),
                    "sell_amount": sell_amount.to_string(),
                    "want_hive": want_hive.to_string(),
                }),
            ));
        }

        ProtocolOp::OrderCancel { order_id } => {
            let mut order = read_order_w(w, *order_id)?
                .ok_or_else(|| EngineError::Rejected("order not found".into()))?;
            if order.seller != sender {
                return Err(EngineError::Rejected("only seller can cancel".into()));
            }
            if order.status != OrderStatus::Open {
                return Err(EngineError::Rejected("order is not open".into()));
            }
            let refund = order.sell_available;
            order.sell_available = 0;
            order.status = OrderStatus::Cancelled;
            m.open_orders_expiry_del
                .insert((order.expiry_block, *order_id));
            let open_global = staged_open_order_count(w, &m, sender)?;
            m.account_open_orders
                .insert(sender.to_string(), open_global.saturating_sub(1));
            let mkt_key = balance_key(sender, &order.token);
            let open_mkt = staged_open_order_count(w, &m, &mkt_key)?;
            m.account_open_orders
                .insert(mkt_key, open_mkt.saturating_sub(1));
            if refund > 0 {
                let bal = staged_balance(w, &m, sender, &order.token)?
                    .checked_add(refund)
                    .ok_or(ProtocolError::Overflow)?;
                m.balances.insert(balance_key(sender, &order.token), bal);
            }
            m.orders.insert(*order_id, order);
            m.events.push((
                "order.cancelled".into(),
                sender.to_string(),
                serde_json::json!({
                    "order_id": order_id,
                    "refunded": refund.to_string(),
                }),
            ));
        }

        ProtocolOp::IntentSell {
            token,
            sell_amount,
            min_hive,
            solver,
            expiry_block,
            fee_to,
            fee_bps,
        } => {
            if *sell_amount == 0 || *min_hive < MIN_INTENT_HIVE_RAW {
                return Err(EngineError::Rejected(
                    "intent requires sell_amount > 0 and min_hive >= 0.100 HIVE".into(),
                ));
            }
            let raw_fee_bps = fee_bps.unwrap_or(0);
            if raw_fee_bps > MAX_PARTNER_FEE_BPS {
                return Err(EngineError::Rejected(format!(
                    "partner fee_bps exceeds maximum {MAX_PARTNER_FEE_BPS} bps (0.75%)"
                )));
            }
            if solver.as_str() == sender || solver.as_str() == NULL_ACCOUNT {
                return Err(EngineError::Rejected("invalid designated solver account".into()));
            }
            if read_token_w(w, token.as_str())?.is_none() {
                return Err(EngineError::Rejected("token not found".into()));
            }
            let ttl = expiry_block.saturating_sub(block_num);
            if !(MIN_INTENT_TTL_BLOCKS..=MAX_INTENT_TTL_BLOCKS).contains(&ttl) {
                return Err(EngineError::Rejected(
                    "intent expiry must be 5..=120 blocks ahead".into(),
                ));
            }
            let mkt_key = balance_key(sender, token.as_str());
            let open_mkt = staged_open_intent_count(w, &m, &mkt_key)?;
            if open_mkt >= MAX_OPEN_INTENTS_PER_ACCOUNT_TOKEN {
                return Err(EngineError::Rejected(format!(
                    "max {MAX_OPEN_INTENTS_PER_ACCOUNT_TOKEN} open sell intents per account in this market"
                )));
            }
            let open_global = staged_open_intent_count(w, &m, sender)?;
            if open_global >= MAX_OPEN_INTENTS_GLOBAL_PER_ACCOUNT {
                return Err(EngineError::Rejected(format!(
                    "max {MAX_OPEN_INTENTS_GLOBAL_PER_ACCOUNT} total open sell intents per account"
                )));
            }
            let bal = staged_balance(w, &m, sender, token.as_str())?;
            if bal < *sell_amount {
                return Err(EngineError::Rejected("insufficient balance".into()));
            }
            let valid_fee_to = fee_to.as_ref().and_then(|f| {
                let s = f.as_str();
                if s != sender
                    && s != solver.as_str()
                    && s != NULL_ACCOUNT
                    && s != CLAIM_FEE_ACCOUNT
                {
                    Some(s.to_string())
                } else {
                    None
                }
            });
            let (valid_fee_to, eff_fee_bps) = match (valid_fee_to, *fee_bps) {
                (Some(_), Some(0)) => (None, 0),
                (Some(acct), Some(bps)) => (Some(acct), bps),
                (Some(acct), None) => (Some(acct), PROTOCOL_TRADE_FEE_BPS),
                (None, _) => (None, 0),
            };

            let intent_id = read_meta_u64_w(w, "next_intent_id")?;
            m.balances
                .insert(balance_key(sender, token.as_str()), bal - *sell_amount);
            m.intents.insert(
                intent_id,
                IntentRecord {
                    intent_id,
                    seller: sender.to_string(),
                    token: token.as_str().to_string(),
                    sell_amount: *sell_amount,
                    min_hive: *min_hive,
                    solver: solver.as_str().to_string(),
                    fee_to: valid_fee_to,
                    fee_bps: eff_fee_bps,
                    created_block: block_num,
                    expiry_block: *expiry_block,
                    status: IntentStatus::Open,
                },
            );
            m.open_intents_expiry_add.insert((*expiry_block, intent_id));
            m.account_open_intents
                .insert(sender.to_string(), open_global + 1);
            m.account_open_intents.insert(mkt_key, open_mkt + 1);
            m.next_intent_id = Some(intent_id + 1);
            m.events.push((
                "intent.created".into(),
                sender.to_string(),
                serde_json::json!({
                    "intent_id": intent_id,
                    "token": token.as_str(),
                    "sell_amount": sell_amount.to_string(),
                    "min_hive": min_hive.to_string(),
                    "solver": solver.as_str(),
                }),
            ));
        }

        ProtocolOp::IntentCancel { intent_id } => {
            let mut intent = read_intent_w(w, *intent_id)?
                .ok_or_else(|| EngineError::Rejected("intent not found".into()))?;
            if intent.seller != sender {
                return Err(EngineError::Rejected("only seller can cancel intent".into()));
            }
            if intent.status != IntentStatus::Open {
                return Err(EngineError::Rejected("intent is not open".into()));
            }
            let fill_window_open = if block_num >= SECURITY_V2_ACTIVATION_BLOCK {
                block_num <= intent.expiry_block
            } else {
                block_num < intent.expiry_block
            };
            if fill_window_open {
                return Err(EngineError::Rejected(
                    "open sell intent cannot be cancelled before expiry_block".into(),
                ));
            }
            let refund = intent.sell_amount;
            let token = intent.token.clone();
            intent.status = IntentStatus::Cancelled;
            m.open_intents_expiry_del
                .insert((intent.expiry_block, *intent_id));
            let open_global = staged_open_intent_count(w, &m, sender)?;
            m.account_open_intents
                .insert(sender.to_string(), open_global.saturating_sub(1));
            let mkt_key = balance_key(sender, &token);
            let open_mkt = staged_open_intent_count(w, &m, &mkt_key)?;
            m.account_open_intents
                .insert(mkt_key, open_mkt.saturating_sub(1));
            let bal = staged_balance(w, &m, sender, &token)?
                .checked_add(refund)
                .ok_or(ProtocolError::Overflow)?;
            m.balances.insert(balance_key(sender, &token), bal);
            m.intents.insert(*intent_id, intent);
            m.events.push((
                "intent.cancelled".into(),
                sender.to_string(),
                serde_json::json!({ "intent_id": intent_id, "refunded": refund.to_string() }),
            ));
        }

        ProtocolOp::NodeAnnounce { .. }
        | ProtocolOp::NodeRemove
        | ProtocolOp::NodeHeartbeat { .. }
        | ProtocolOp::SolverAnnounce { .. }
        | ProtocolOp::SolverRemove => {}
    }

    Ok(m)
}

fn execute_directory_op(
    w: &WriteTransaction,
    block_num: u64,
    tx_id: &str,
    op_index: u32,
    parsed: &ParsedCustomJson,
) -> Result<Vec<u64>, EngineError> {
    let sender = parsed.sender.as_str();
    let clean_opt = |o: &Option<String>| {
        o.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };

    let (ev_kind, ev_details) = match &parsed.op {
        ProtocolOp::NodeAnnounce {
            url,
            label,
            region,
            archive,
            contact,
        } => {
            let mut tbl = w.open_table(NODES)?;
            let existing = match tbl.get(sender)? {
                Some(v) => Some(
                    serde_json::from_slice::<NodeRecord>(v.value())
                        .map_err(|e| EngineError::Storage(e.to_string()))?,
                ),
                None => None,
            };
            let mut replaced: Option<String> = None;
            if let Some(prev) = &existing {
                if block_num < prev.updated_block.saturating_add(DIR_UPDATE_COOLDOWN_BLOCKS) {
                    return Err(EngineError::Rejected(
                        "node.announce cooldown: wait 20 blocks between updates".into(),
                    ));
                }
            } else if tbl.len()? as usize >= MAX_DIRECTORY_ENTRIES {
                // Full: the entry updated longest ago (first by account on ties) gives up its
                // place, but only if it has gone NODE_STALE_BLOCKS without an update.
                let mut stalest: Option<(u64, String)> = None;
                for entry in tbl.iter()? {
                    let (k, v) = entry?;
                    let updated = serde_json::from_slice::<NodeRecord>(v.value())
                        .map_err(|e| EngineError::Storage(e.to_string()))?
                        .updated_block;
                    if stalest.as_ref().is_none_or(|(best, _)| updated < *best) {
                        stalest = Some((updated, k.value().to_string()));
                    }
                }
                match stalest {
                    Some((updated, account))
                        if block_num >= updated.saturating_add(NODE_STALE_BLOCKS) =>
                    {
                        tbl.remove(account.as_str())?;
                        replaced = Some(account);
                    }
                    _ => return Err(EngineError::Rejected("public node directory full".into())),
                }
            }
            let rec = NodeRecord {
                account: sender.to_string(),
                url: url.clone(),
                label: clean_opt(label),
                region: clean_opt(region),
                archive: *archive,
                contact: clean_opt(contact),
                announced_block: existing.as_ref().map(|e| e.announced_block).unwrap_or(block_num),
                updated_block: block_num,
                last_heartbeat_block: existing.as_ref().and_then(|e| e.last_heartbeat_block),
                last_heartbeat_root: existing.as_ref().and_then(|e| e.last_heartbeat_root.clone()),
            };
            let bytes =
                serde_json::to_vec(&rec).map_err(|e| EngineError::Storage(e.to_string()))?;
            tbl.insert(sender, bytes.as_slice())?;
            let mut details =
                serde_json::json!({ "url": rec.url, "label": rec.label, "archive": rec.archive });
            if let Some(account) = replaced {
                details["replaced"] = account.into();
            }
            ("node.announced".to_string(), details)
        }
        ProtocolOp::NodeRemove => {
            let mut tbl = w.open_table(NODES)?;
            if tbl.remove(sender)?.is_none() {
                return Err(EngineError::Rejected("no announced node found".into()));
            }
            ("node.removed".to_string(), serde_json::json!({ "account": sender }))
        }
        ProtocolOp::NodeHeartbeat {
            block_num: hb_block,
            state_root,
        } => {
            let mut tbl = w.open_table(NODES)?;
            let mut rec = match tbl.get(sender)? {
                Some(v) => serde_json::from_slice::<NodeRecord>(v.value())
                    .map_err(|e| EngineError::Storage(e.to_string()))?,
                None => {
                    return Err(EngineError::Rejected(
                        "announce node before submitting heartbeat".into(),
                    ))
                }
            };
            if rec.last_heartbeat_block.is_some()
                && block_num < rec.updated_block.saturating_add(DIR_UPDATE_COOLDOWN_BLOCKS)
            {
                return Err(EngineError::Rejected(
                    "node.heartbeat cooldown: wait 20 blocks between heartbeats".into(),
                ));
            }
            if let Some(prev_hb) = rec.last_heartbeat_block {
                if *hb_block <= prev_hb {
                    return Err(EngineError::Rejected(
                        "heartbeat block must advance past previous heartbeat".into(),
                    ));
                }
            }
            if *hb_block > block_num {
                return Err(EngineError::Rejected("heartbeat block is in the future".into()));
            }
            let roots = w.open_table(STATE_ROOTS)?;
            let expected = roots
                .get(*hb_block)?
                .map(|v| hex::encode(v.value()))
                .ok_or_else(|| {
                    EngineError::Rejected("state_root for heartbeat block not retained".into())
                })?;
            if expected != *state_root {
                return Err(EngineError::Rejected("heartbeat state_root mismatch".into()));
            }
            rec.last_heartbeat_block = Some(*hb_block);
            rec.last_heartbeat_root = Some(state_root.clone());
            rec.updated_block = block_num;
            let bytes =
                serde_json::to_vec(&rec).map_err(|e| EngineError::Storage(e.to_string()))?;
            tbl.insert(sender, bytes.as_slice())?;
            (
                "node.heartbeat".to_string(),
                serde_json::json!({
                    "account": sender,
                    "block_num": hb_block,
                    "state_root": state_root,
                }),
            )
        }
        ProtocolOp::SolverAnnounce {
            url,
            tokens,
            label,
            spread_bps,
            contact,
        } => {
            let mut tbl = w.open_table(SOLVERS)?;
            let existing = match tbl.get(sender)? {
                Some(v) => Some(
                    serde_json::from_slice::<SolverRecord>(v.value())
                        .map_err(|e| EngineError::Storage(e.to_string()))?,
                ),
                None => None,
            };
            if let Some(prev) = &existing {
                if block_num < prev.updated_block.saturating_add(DIR_UPDATE_COOLDOWN_BLOCKS) {
                    return Err(EngineError::Rejected(
                        "solver.announce cooldown: wait 20 blocks between updates".into(),
                    ));
                }
            } else if tbl.len()? as usize >= MAX_DIRECTORY_ENTRIES {
                return Err(EngineError::Rejected("public solver directory full".into()));
            }
            let mut uniq_tokens: Vec<String> = tokens
                .iter()
                .map(|s| s.as_str().to_string())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            uniq_tokens.sort();
            let rec = SolverRecord {
                account: sender.to_string(),
                url: url.clone(),
                tokens: uniq_tokens,
                label: clean_opt(label),
                spread_bps: *spread_bps,
                contact: clean_opt(contact),
                announced_block: existing.as_ref().map(|e| e.announced_block).unwrap_or(block_num),
                updated_block: block_num,
                last_heartbeat_block: existing.as_ref().and_then(|e| e.last_heartbeat_block),
                last_heartbeat_root: existing.as_ref().and_then(|e| e.last_heartbeat_root.clone()),
            };
            let bytes =
                serde_json::to_vec(&rec).map_err(|e| EngineError::Storage(e.to_string()))?;
            tbl.insert(sender, bytes.as_slice())?;
            (
                "solver.announced".to_string(),
                serde_json::json!({ "url": rec.url, "tokens": rec.tokens, "label": rec.label }),
            )
        }
        ProtocolOp::SolverRemove => {
            let mut tbl = w.open_table(SOLVERS)?;
            if tbl.remove(sender)?.is_none() {
                return Err(EngineError::Rejected("no announced solver found".into()));
            }
            ("solver.removed".to_string(), serde_json::json!({ "account": sender }))
        }
        _ => return Ok(vec![]),
    };

    let ev_id = append_non_consensus_event(
        w,
        block_num,
        tx_id,
        op_index,
        &ev_kind,
        sender,
        ev_details,
    )?;
    Ok(vec![ev_id])
}

/// Append a non-consensus event (directory ops & HiveSwap L1 internal-market swaps) to `EVENTS`.
/// Never alters `state_root` or `checkpoint_root`.
fn append_non_consensus_event(
    w: &WriteTransaction,
    block_num: u64,
    tx_id: &str,
    op_index: u32,
    ev_kind: &str,
    actor: &str,
    ev_details: serde_json::Value,
) -> Result<u64, EngineError> {
    let mut next_ev = read_meta_u64_w(w, "next_event_id")?;
    let mut ev_tbl = w.open_table(EVENTS)?;
    let mut ev_idx = w.open_table(EVENTS_BY_BLOCK)?;
    let mut sec_idx = EventIndexWriters::open(w)?;
    let rec = EventRecord {
        event_id: next_ev,
        block_num,
        tx_id: tx_id.to_string(),
        op_index,
        kind: ev_kind.to_string(),
        actor: actor.to_string(),
        details: ev_details,
    };
    let b = serde_json::to_vec(&rec).map_err(|e| EngineError::Storage(e.to_string()))?;
    ev_tbl.insert(next_ev, b.as_slice())?;
    ev_idx.insert((block_num, next_ev), ())?;
    sec_idx.insert(&rec)?;
    let ev_id = next_ev;
    next_ev += 1;
    let mut meta = w.open_table(META)?;
    meta.insert("next_event_id", next_ev.to_be_bytes().as_slice())?;
    Ok(ev_id)
}

/// Trace a `hivedex:fill:` / `hivedex:fill_intent:` L1 transfer that did not settle (wrong amount,
/// asset, sender or recipient; unknown, filled or unsettleable claim/intent) as a `fill.unmatched`
/// event. Like every `append_non_consensus_event` it bypasses `OpMutations`, so it never alters
/// `state_root` or `checkpoint_root` and needs no activation gate. Returns `None` for non-fill memos;
/// at most `MAX_L1_EXPLORER_EVENTS_PER_BLOCK` events per block (then an empty id list).
fn record_unmatched_fill(
    w: &WriteTransaction,
    block_num: u64,
    tx_id: &str,
    op_index: u32,
    tr: &L1TransferOp,
    reason: &str,
    events_in_block: &mut usize,
) -> Result<Option<Vec<u64>>, EngineError> {
    let (target_key, target_id) = match parse_l1_memo(&tr.memo) {
        Some(L1MemoAction::FillClaim { claim_id }) => ("claim_id", claim_id),
        Some(L1MemoAction::FillIntent { intent_id }) => ("intent_id", intent_id),
        _ => return Ok(None),
    };
    if *events_in_block >= MAX_L1_EXPLORER_EVENTS_PER_BLOCK {
        return Ok(Some(vec![]));
    }
    *events_in_block += 1;
    let asset = match tr.asset {
        L1Asset::Hive => "HIVE",
        L1Asset::Hbd => "HBD",
    };
    let mut details = serde_json::json!({
        "tx_id": tx_id,
        "from": tr.from,
        "to": tr.to,
        "amount": tr.amount_raw.to_string(),
        "asset": asset,
        "memo": tr.memo,
        "reason": reason,
    });
    details[target_key] = serde_json::json!(target_id);
    let ev_id = append_non_consensus_event(
        w,
        block_num,
        tx_id,
        op_index,
        "fill.unmatched",
        &tr.from,
        details,
    )?;
    Ok(Some(vec![ev_id]))
}

// ---------------------------------------------------------------------------
// Native Hive L1 HIVE Transfer Triggers
// ---------------------------------------------------------------------------

fn execute_l1_transfer(
    w: &WriteTransaction,
    block_num: u64,
    tr: &L1TransferOp,
) -> Result<Option<(String, OpMutations, Option<SettledTrade>)>, EngineError> {
    // HiveDEX settles strictly in native L1 HIVE.
    if tr.asset != L1Asset::Hive {
        return Ok(None);
    }
    let action = if block_num >= SECURITY_V2_ACTIVATION_BLOCK {
        parse_l1_memo_canonical(&tr.memo)
    } else {
        parse_l1_memo(&tr.memo)
    };
    let Some(action) = action else {
        return Ok(None);
    };

    let mut m = OpMutations::default();

    match action {
        L1MemoAction::ReserveSymbol { symbol } => {
            if tr.to != TOKEN_CREATE_FEE_ACCOUNT || tr.amount_raw < SYMBOL_RESERVE_HIVE_RAW {
                return Ok(None);
            }
            if read_token_w(w, symbol.as_str())?.is_some() {
                return Err(EngineError::Rejected("symbol already exists".into()));
            }
            if let Some(existing) = read_reservation_w(w, symbol.as_str())? {
                if existing.expires_block >= block_num {
                    return Err(EngineError::Rejected("symbol reservation already active".into()));
                }
            }
            let expires_block = block_num.saturating_add(RESERVATION_TTL_BLOCKS);
            m.reservations_set.insert(
                symbol.as_str().to_string(),
                ReservationRecord {
                    symbol: symbol.as_str().to_string(),
                    reserver: tr.from.clone(),
                    paid_to: tr.to.clone(),
                    paid_hive_raw: tr.amount_raw,
                    reserved_block: block_num,
                    expires_block,
                },
            );
            m.events.push((
                "token.reserved".into(),
                tr.from.clone(),
                serde_json::json!({
                    "symbol": symbol.as_str(),
                    "paid_hive": tr.amount_raw.to_string(),
                    "expires_block": expires_block,
                }),
            ));
            Ok(Some(("l1.reserve_symbol".into(), m, None)))
        }

        L1MemoAction::ClaimOrder {
            order_id,
            hive_amount,
            fee_to,
            fee_bps,
        } => {
            if tr.to != CLAIM_FEE_ACCOUNT {
                return Ok(None);
            }
            let mut order = read_order_w(w, order_id)?
                .ok_or_else(|| EngineError::Rejected("order not found".into()))?;
            if order.status != OrderStatus::Open {
                return Err(EngineError::Rejected("order is not open".into()));
            }
            if order.expiry_block < block_num.saturating_add(MIN_CLAIM_REMAINING_ORDER_BLOCKS) {
                return Err(EngineError::Rejected("order too close to expiry to claim".into()));
            }
            if tr.from == order.seller {
                return Err(EngineError::Rejected("seller cannot claim own order".into()));
            }
            let min_req = required_claim_burn_for_block(hive_amount, block_num)?;
            if tr.amount_raw < min_req {
                return Err(EngineError::Rejected("insufficient HIVE claim-lock fee".into()));
            }
            let max_rem_hive_u256 = floor_div(
                U256::from(order.sell_available)
                    .checked_mul(U256::from(order.want_hive))
                    .ok_or(ProtocolError::Overflow)?,
                U256::from(order.sell_total),
            )?;
            let max_rem_hive = u128::try_from(max_rem_hive_u256).unwrap_or(u128::MAX);
            if hive_amount == 0 || hive_amount > max_rem_hive {
                return Err(EngineError::Rejected("hive_amount exceeds remaining order".into()));
            }
            if hive_amount < order.min_fill_hive && hive_amount < max_rem_hive {
                return Err(EngineError::Rejected("hive_amount below order min_fill_hive".into()));
            }

            // On a full-sweep claim (`hive_amount == max_rem_hive`), allocate all remaining `sell_available`
            // so rounding dust never leaves an unclaimable zombie order open.
            let tok_amt = if hive_amount == max_rem_hive {
                order.sell_available
            } else {
                compute_order_token_amount(hive_amount, order.sell_total, order.want_hive)?
            };
            if tok_amt == 0 || tok_amt > order.sell_available {
                return Err(EngineError::Rejected("invalid claim token amount".into()));
            }
            // SECURITY_V4: a partial claim owes the exact price of the tokens it reserves, which the
            // rounding above can leave below the requested amount. A full sweep owes what it asked for.
            let expected_hive = if block_num >= SECURITY_V4_ACTIVATION_BLOCK && hive_amount != max_rem_hive {
                compute_order_claim_price(tok_amt, order.sell_total, order.want_hive)?
            } else {
                hive_amount
            };
            // SECURITY_V5: after SECURITY_V4 adjusts a partial claim's price downward, ensure it
            // still satisfies the order's `min_fill_hive` (full sweeps are exempt).
            if block_num >= SECURITY_V5_ACTIVATION_BLOCK
                && expected_hive < order.min_fill_hive
                && tok_amt < order.sell_available
            {
                return Err(EngineError::Rejected(
                    "adjusted expected_hive below order min_fill_hive".into(),
                ));
            }

            let claim_id = read_meta_u64_w(w, "next_claim_id")?;
            let expires_block = block_num.saturating_add(CLAIM_WINDOW_BLOCKS);
            order.sell_available -= tok_amt;
            order.sell_claimed = order
                .sell_claimed
                .checked_add(tok_amt)
                .ok_or(ProtocolError::Overflow)?;
            let token_sym = order.token.clone();
            let seller = order.seller.clone();
            m.orders.insert(order_id, order);

            let valid_fee_to = fee_to.and_then(|f| {
                let s = f.as_str();
                if s != tr.from
                    && s != seller
                    && s != NULL_ACCOUNT
                    && s != CLAIM_FEE_ACCOUNT
                {
                    Some(s.to_string())
                } else {
                    None
                }
            });
            let eff_fee_bps = if valid_fee_to.is_some() {
                fee_bps.min(MAX_PARTNER_FEE_BPS)
            } else {
                0
            };
            m.claims.insert(
                claim_id,
                ClaimRecord {
                    claim_id,
                    order_id,
                    buyer: tr.from.clone(),
                    seller: seller.clone(),
                    token: token_sym.clone(),
                    token_amount: tok_amt,
                    expected_hive,
                    fee_to: valid_fee_to,
                    fee_bps: eff_fee_bps,
                    created_block: block_num,
                    expires_block,
                    status: ClaimStatus::Active,
                },
            );
            m.active_claims_expiry_add.insert((expires_block, claim_id));
            m.next_claim_id = Some(claim_id + 1);
            m.events.push((
                "order.claimed".into(),
                tr.from.clone(),
                serde_json::json!({
                    "claim_id": claim_id,
                    "order_id": order_id,
                    "token": token_sym,
                    "token_amount": tok_amt.to_string(),
                    "expected_hive": expected_hive.to_string(),
                    "expires_block": expires_block,
                }),
            ));
            Ok(Some(("l1.claim_order".into(), m, None)))
        }

        L1MemoAction::FillClaim { claim_id } => {
            let mut claim = read_claim_w(w, claim_id)?
                .ok_or_else(|| EngineError::Rejected("claim not found".into()))?;
            // SECURITY_V2 late payment for an already-expired claim: settled from the order's unclaimed
            // tokens (the expiry hook has already moved this claim's tokens back into `sell_available`).
            let mut late_order: Option<OrderRecord> = None;
            if block_num < SECURITY_V2_ACTIVATION_BLOCK {
                if claim.status != ClaimStatus::Active || block_num >= claim.expires_block {
                    return Err(EngineError::Rejected("claim is not active".into()));
                }
                if tr.from != claim.buyer
                    || tr.to != claim.seller
                    || tr.amount_raw != claim.expected_hive
                {
                    return Err(EngineError::Rejected("L1 HIVE transfer does not match claim".into()));
                }
            } else {
                if tr.from != claim.buyer || tr.to != claim.seller {
                    return Err(EngineError::Rejected(
                        "fill sender/recipient does not match claim buyer/seller".into(),
                    ));
                }
                // Overpayment settles normally; the seller keeps the excess.
                if tr.amount_raw < claim.expected_hive {
                    return Err(EngineError::Rejected("fill amount below claim expected_hive".into()));
                }
                match claim.status {
                    // Tokens are still reserved for this claim: on or before `expires_block` (the hook
                    // expires claims one block later), or past it while the expiry hook is backlogged.
                    ClaimStatus::Active => {
                        if block_num >= SECURITY_V3_ACTIVATION_BLOCK && block_num > claim.expires_block {
                            let order_still_open = read_order_w(w, claim.order_id)?
                                .is_some_and(|o| {
                                    o.status == OrderStatus::Open && o.expiry_block > block_num
                                });
                            if !order_still_open {
                                return Err(EngineError::Rejected(
                                    "claim expired and its order is no longer open".into(),
                                ));
                            }
                        }
                    }
                    ClaimStatus::Expired => {
                        let order = read_order_w(w, claim.order_id)?
                            .filter(|o| {
                                o.status == OrderStatus::Open
                                    && o.expiry_block > block_num
                                    && o.sell_available >= claim.token_amount
                            })
                            .ok_or_else(|| {
                                EngineError::Rejected(
                                    "claim expired and its order can no longer cover it".into(),
                                )
                            })?;
                        late_order = Some(order);
                    }
                    ClaimStatus::Filled => {
                        return Err(EngineError::Rejected("claim already filled".into()));
                    }
                }
            }
            let late = late_order.is_some();

            claim.status = ClaimStatus::Filled;
            let token_sym = claim.token.clone();
            let tok_amt = claim.token_amount;
            let buyer = claim.buyer.clone();
            let seller = claim.seller.clone();
            let oid = claim.order_id;
            let fee_to = claim.fee_to.clone();
            let partner_bps = claim.fee_bps.min(MAX_PARTNER_FEE_BPS);
            let exp_blk = claim.expires_block;
            let expected_hive = claim.expected_hive;
            m.claims.insert(claim_id, claim);
            if !late {
                m.active_claims_expiry_del.insert((exp_blk, claim_id));
            }

            // Base 0.25% protocol fee ALWAYS routes to `CLAIM_FEE_ACCOUNT` (`@hive-swap-fees`),
            // plus optional partner fee up to 0.75% (`75 bps`, 1.00% max total).
            // Use ceiling division capped strictly below `tok_amt` so `< 400` raw trades cannot evade fees.
            let raw_protocol_fee = compute_bps_ceil(tok_amt, PROTOCOL_TRADE_FEE_BPS)?;
            let protocol_fee = raw_protocol_fee.min(tok_amt.saturating_sub(1));
            let rem_after_proto = tok_amt.saturating_sub(protocol_fee);
            let partner_fee = if fee_to.is_some() && partner_bps > 0 {
                compute_bps_ceil(tok_amt, partner_bps)?.min(rem_after_proto.saturating_sub(1))
            } else {
                0
            };
            let buyer_net = tok_amt
                .saturating_sub(protocol_fee)
                .saturating_sub(partner_fee);

            let buyer_bal = staged_balance(w, &m, &buyer, &token_sym)?
                .checked_add(buyer_net)
                .ok_or(ProtocolError::Overflow)?;
            m.balances.insert(balance_key(&buyer, &token_sym), buyer_bal);
            if protocol_fee > 0 {
                let pb = staged_balance(w, &m, CLAIM_FEE_ACCOUNT, &token_sym)?
                    .checked_add(protocol_fee)
                    .ok_or(ProtocolError::Overflow)?;
                m.balances
                    .insert(balance_key(CLAIM_FEE_ACCOUNT, &token_sym), pb);
            }
            if let Some(ref_acct) = &fee_to {
                if partner_fee > 0 {
                    let rb = staged_balance(w, &m, ref_acct, &token_sym)?
                        .checked_add(partner_fee)
                        .ok_or(ProtocolError::Overflow)?;
                    m.balances.insert(balance_key(ref_acct, &token_sym), rb);
                }
            }

            let order = match late_order {
                Some(mut o) => {
                    o.sell_available -= tok_amt;
                    Some(o)
                }
                None => read_order_w(w, oid)?.map(|mut o| {
                    o.sell_claimed = o.sell_claimed.saturating_sub(tok_amt);
                    o
                }),
            };
            let mut dust_refunded = 0u128;
            if let Some(mut order) = order {
                if block_num >= SECURITY_V5_ACTIVATION_BLOCK
                    && order.status == OrderStatus::Open
                    && order.sell_claimed == 0
                    && order.sell_available > 0
                {
                    let rem_hive_u256 = floor_div(
                        U256::from(order.sell_available)
                            .checked_mul(U256::from(order.want_hive))
                            .ok_or(ProtocolError::Overflow)?,
                        U256::from(order.sell_total),
                    )?;
                    if rem_hive_u256.is_zero() {
                        dust_refunded = order.sell_available;
                        let seller_bal = staged_balance(w, &m, &order.seller, &order.token)?
                            .checked_add(dust_refunded)
                            .ok_or(ProtocolError::Overflow)?;
                        m.balances
                            .insert(balance_key(&order.seller, &order.token), seller_bal);
                        order.sell_available = 0;
                    }
                }
                if order.sell_available == 0 && order.sell_claimed == 0 && order.status == OrderStatus::Open {
                    order.status = OrderStatus::Filled;
                    m.open_orders_expiry_del.insert((order.expiry_block, oid));
                    let open_global = staged_open_order_count(w, &m, &order.seller)?;
                    m.account_open_orders
                        .insert(order.seller.clone(), open_global.saturating_sub(1));
                    let mkt_key = balance_key(&order.seller, &order.token);
                    let open_mkt = staged_open_order_count(w, &m, &mkt_key)?;
                    m.account_open_orders
                        .insert(mkt_key, open_mkt.saturating_sub(1));
                }
                m.orders.insert(oid, order);
            }

            let mut details = serde_json::json!({
                "claim_id": claim_id,
                "order_id": oid,
                "seller": seller,
                "token": token_sym,
                "token_amount": tok_amt.to_string(),
                "hive_amount": tr.amount_raw.to_string(),
                "protocol_fee": protocol_fee.to_string(),
                "partner_fee": partner_fee.to_string(),
                "partner_fee_to": fee_to,
                "referrer_fee": (protocol_fee + partner_fee).to_string(),
            });
            if late {
                details["late"] = serde_json::Value::Bool(true);
            }
            if dust_refunded > 0 {
                details["dust_refunded"] = serde_json::json!(dust_refunded.to_string());
            }
            m.events.push(("order.filled".into(), buyer, details));
            // Candles use the order's price; any overpayment is a tip to the seller, not a trade price.
            let trade = SettledTrade {
                symbol: token_sym,
                token_amount: tok_amt,
                hive_amount: expected_hive,
            };
            Ok(Some(("l1.fill_order".into(), m, Some(trade))))
        }

        L1MemoAction::FillIntent { intent_id } => {
            let mut intent = read_intent_w(w, intent_id)?
                .ok_or_else(|| EngineError::Rejected("intent not found".into()))?;
            let past_expiry = if block_num >= SECURITY_V2_ACTIVATION_BLOCK {
                block_num > intent.expiry_block
            } else {
                block_num >= intent.expiry_block
            };
            if intent.status != IntentStatus::Open || past_expiry {
                return Err(EngineError::Rejected("intent is not open".into()));
            }
            if tr.from != intent.solver
                || tr.to != intent.seller
                || tr.amount_raw < intent.min_hive
            {
                return Err(EngineError::Rejected(
                    "L1 HIVE transfer does not match designated solver, seller, or min_hive".into(),
                ));
            }

            intent.status = IntentStatus::Filled;
            let token_sym = intent.token.clone();
            let sell_amt = intent.sell_amount;
            let min_hive = intent.min_hive;
            let seller = intent.seller.clone();
            let solver = intent.solver.clone();
            let fee_to = intent.fee_to.clone();
            let partner_bps = intent.fee_bps.min(MAX_PARTNER_FEE_BPS);
            let exp_blk = intent.expiry_block;
            m.intents.insert(intent_id, intent);
            m.open_intents_expiry_del.insert((exp_blk, intent_id));

            let open_global = staged_open_intent_count(w, &m, &seller)?;
            m.account_open_intents
                .insert(seller.clone(), open_global.saturating_sub(1));
            let mkt_key = balance_key(&seller, &token_sym);
            let open_mkt = staged_open_intent_count(w, &m, &mkt_key)?;
            m.account_open_intents
                .insert(mkt_key, open_mkt.saturating_sub(1));

            let raw_protocol_fee = compute_bps_ceil(sell_amt, PROTOCOL_TRADE_FEE_BPS)?;
            let protocol_fee = raw_protocol_fee.min(sell_amt.saturating_sub(1));
            let rem_after_proto = sell_amt.saturating_sub(protocol_fee);
            let partner_fee = if fee_to.is_some() && partner_bps > 0 {
                compute_bps_ceil(sell_amt, partner_bps)?.min(rem_after_proto.saturating_sub(1))
            } else {
                0
            };
            let solver_net = sell_amt
                .saturating_sub(protocol_fee)
                .saturating_sub(partner_fee);

            let solver_bal = staged_balance(w, &m, &solver, &token_sym)?
                .checked_add(solver_net)
                .ok_or(ProtocolError::Overflow)?;
            m.balances.insert(balance_key(&solver, &token_sym), solver_bal);
            if protocol_fee > 0 {
                let pb = staged_balance(w, &m, CLAIM_FEE_ACCOUNT, &token_sym)?
                    .checked_add(protocol_fee)
                    .ok_or(ProtocolError::Overflow)?;
                m.balances
                    .insert(balance_key(CLAIM_FEE_ACCOUNT, &token_sym), pb);
            }
            if let Some(ref_acct) = &fee_to {
                if partner_fee > 0 {
                    let rb = staged_balance(w, &m, ref_acct, &token_sym)?
                        .checked_add(partner_fee)
                        .ok_or(ProtocolError::Overflow)?;
                    m.balances.insert(balance_key(ref_acct, &token_sym), rb);
                }
            }

            m.events.push((
                "intent.filled".into(),
                solver,
                serde_json::json!({
                    "intent_id": intent_id,
                    "seller": seller,
                    "token": token_sym,
                    "token_amount": sell_amt.to_string(),
                    "hive_amount": tr.amount_raw.to_string(),
                    "protocol_fee": protocol_fee.to_string(),
                    "partner_fee": partner_fee.to_string(),
                    "partner_fee_to": fee_to,
                    "referrer_fee": (protocol_fee + partner_fee).to_string(),
                }),
            ));
            // Candles use the intent's contractual `min_hive`; any overpayment is a tip to the seller, not a trade price.
            let trade = SettledTrade {
                symbol: token_sym,
                token_amount: sell_amt,
                hive_amount: min_hive,
            };
            Ok(Some(("l1.fill_intent".into(), m, Some(trade))))
        }
    }
}

// ---------------------------------------------------------------------------
// Mutation Persistence & Deterministic Hashing
// ---------------------------------------------------------------------------

fn apply_mutations(
    w: &WriteTransaction,
    m: &OpMutations,
    block_num: u64,
    tx_id: &str,
    op_index: u32,
    hasher: &mut blake3::Hasher,
) -> Result<Vec<u64>, EngineError> {
    if !m.balances.is_empty() {
        let mut t = w.open_table(BALANCES)?;
        for (k, v) in &m.balances {
            if *v == 0 {
                t.remove(k.as_str())?;
            } else {
                t.insert(k.as_str(), *v)?;
            }
        }
    }
    if !m.staked_balances.is_empty() {
        let mut t = w.open_table(STAKED_BALANCES)?;
        for (k, v) in &m.staked_balances {
            if *v == 0 {
                t.remove(k.as_str())?;
            } else {
                t.insert(k.as_str(), *v)?;
            }
        }
    }
    if !m.delegations.is_empty() {
        let mut t = w.open_table(DELEGATIONS)?;
        for (k, v) in &m.delegations {
            if *v == 0 {
                t.remove(k.as_str())?;
            } else {
                t.insert(k.as_str(), *v)?;
            }
        }
    }
    if !m.delegated_out.is_empty() {
        let mut t = w.open_table(DELEGATED_OUT)?;
        for (k, v) in &m.delegated_out {
            if *v == 0 {
                t.remove(k.as_str())?;
            } else {
                t.insert(k.as_str(), *v)?;
            }
        }
    }
    if !m.delegated_in.is_empty() {
        let mut t = w.open_table(DELEGATED_IN)?;
        for (k, v) in &m.delegated_in {
            if *v == 0 {
                t.remove(k.as_str())?;
            } else {
                t.insert(k.as_str(), *v)?;
            }
        }
    }
    if !m.pending_unstake_totals.is_empty() {
        let mut t = w.open_table(PENDING_UNSTAKE_TOTALS)?;
        for (k, v) in &m.pending_unstake_totals {
            if *v == 0 {
                t.remove(k.as_str())?;
            } else {
                t.insert(k.as_str(), *v)?;
            }
        }
    }
    if !m.unstakes.is_empty() {
        let mut t = w.open_table(UNSTAKES)?;
        for (k, v) in &m.unstakes {
            let b = serde_json::to_vec(v).map_err(|e| EngineError::Storage(e.to_string()))?;
            t.insert(*k, b.as_slice())?;
        }
    }
    if !m.pending_unstakes_unlock_add.is_empty() || !m.pending_unstakes_unlock_del.is_empty() {
        let mut t = w.open_table(PENDING_UNSTAKES_BY_UNLOCK)?;
        for k in &m.pending_unstakes_unlock_del {
            t.remove(*k)?;
        }
        for k in &m.pending_unstakes_unlock_add {
            t.insert(*k, ())?;
        }
    }
    if !m.account_pending_unstakes.is_empty() {
        let mut t = w.open_table(ACCOUNT_PENDING_UNSTAKES)?;
        for (k, v) in &m.account_pending_unstakes {
            if *v == 0 {
                t.remove(k.as_str())?;
            } else {
                t.insert(k.as_str(), *v)?;
            }
        }
    }
    if !m.stakers_by_symbol_add.is_empty() || !m.stakers_by_symbol_del.is_empty() {
        let mut t = w.open_table(STAKERS_BY_SYMBOL)?;
        for (s, a) in &m.stakers_by_symbol_del {
            t.remove((s.as_str(), a.as_str()))?;
        }
        for (s, a) in &m.stakers_by_symbol_add {
            t.insert((s.as_str(), a.as_str()), ())?;
        }
    }
    if !m.hp_launches_by_delegatee_add.is_empty() || !m.hp_launches_by_delegatee_del.is_empty() {
        let mut t = w.open_table(HP_LAUNCHES_BY_DELEGATEE)?;
        for (del, sym) in &m.hp_launches_by_delegatee_del {
            t.remove((del.as_str(), sym.as_str()))?;
        }
        for (del, sym) in &m.hp_launches_by_delegatee_add {
            t.insert((del.as_str(), sym.as_str()), ())?;
        }
    }
    if !m.hp_delegators.is_empty() {
        let mut t = w.open_table(HP_DELEGATORS)?;
        for (k, v) in &m.hp_delegators {
            let b = serde_json::to_vec(v).map_err(|e| EngineError::Storage(e.to_string()))?;
            t.insert(k.as_str(), b.as_slice())?;
        }
    }
    if !m.stake_reward_accounts.is_empty() {
        let mut t = w.open_table(STAKE_REWARD_ACCOUNTS)?;
        for (k, v) in &m.stake_reward_accounts {
            let b = serde_json::to_vec(v).map_err(|e| EngineError::Storage(e.to_string()))?;
            t.insert(k.as_str(), b.as_slice())?;
        }
    }
    if !m.tokens.is_empty() {
        let mut t = w.open_table(TOKENS)?;
        for (k, v) in &m.tokens {
            let b = serde_json::to_vec(v).map_err(|e| EngineError::Storage(e.to_string()))?;
            t.insert(k.as_str(), b.as_slice())?;
        }
    }
    if !m.reservations_set.is_empty() || !m.reservations_del.is_empty() {
        let mut t = w.open_table(RESERVATIONS)?;
        for k in &m.reservations_del {
            t.remove(k.as_str())?;
        }
        for (k, v) in &m.reservations_set {
            let b = serde_json::to_vec(v).map_err(|e| EngineError::Storage(e.to_string()))?;
            t.insert(k.as_str(), b.as_slice())?;
        }
    }
    if !m.orders.is_empty() {
        let mut t = w.open_table(ORDERS)?;
        for (k, v) in &m.orders {
            let b = serde_json::to_vec(v).map_err(|e| EngineError::Storage(e.to_string()))?;
            t.insert(*k, b.as_slice())?;
        }
    }
    if !m.open_orders_expiry_add.is_empty() || !m.open_orders_expiry_del.is_empty() {
        let mut t = w.open_table(OPEN_ORDERS_BY_EXPIRY)?;
        for k in &m.open_orders_expiry_del {
            t.remove(*k)?;
        }
        for k in &m.open_orders_expiry_add {
            t.insert(*k, ())?;
        }
    }
    if !m.account_open_orders.is_empty() {
        let mut t = w.open_table(ACCOUNT_OPEN_ORDERS)?;
        for (k, v) in &m.account_open_orders {
            if *v == 0 {
                t.remove(k.as_str())?;
            } else {
                t.insert(k.as_str(), *v)?;
            }
        }
    }
    if !m.claims.is_empty() {
        let mut t = w.open_table(CLAIMS)?;
        for (k, v) in &m.claims {
            let b = serde_json::to_vec(v).map_err(|e| EngineError::Storage(e.to_string()))?;
            t.insert(*k, b.as_slice())?;
        }
    }
    if !m.active_claims_expiry_add.is_empty() || !m.active_claims_expiry_del.is_empty() {
        let mut t = w.open_table(ACTIVE_CLAIMS_BY_EXPIRY)?;
        for k in &m.active_claims_expiry_del {
            t.remove(*k)?;
        }
        for k in &m.active_claims_expiry_add {
            t.insert(*k, ())?;
        }
    }
    if !m.intents.is_empty() {
        let mut t = w.open_table(INTENTS)?;
        for (k, v) in &m.intents {
            let b = serde_json::to_vec(v).map_err(|e| EngineError::Storage(e.to_string()))?;
            t.insert(*k, b.as_slice())?;
        }
    }
    if !m.open_intents_expiry_add.is_empty() || !m.open_intents_expiry_del.is_empty() {
        let mut t = w.open_table(OPEN_INTENTS_BY_EXPIRY)?;
        for k in &m.open_intents_expiry_del {
            t.remove(*k)?;
        }
        for k in &m.open_intents_expiry_add {
            t.insert(*k, ())?;
        }
    }
    if !m.account_open_intents.is_empty() {
        let mut t = w.open_table(ACCOUNT_OPEN_INTENTS)?;
        for (k, v) in &m.account_open_intents {
            if *v == 0 {
                t.remove(k.as_str())?;
            } else {
                t.insert(k.as_str(), *v)?;
            }
        }
    }
    if m.next_order_id.is_some()
        || m.next_claim_id.is_some()
        || m.next_intent_id.is_some()
        || m.next_unstake_id.is_some()
    {
        let mut meta = w.open_table(META)?;
        if let Some(v) = m.next_order_id {
            meta.insert("next_order_id", v.to_be_bytes().as_slice())?;
        }
        if let Some(v) = m.next_claim_id {
            meta.insert("next_claim_id", v.to_be_bytes().as_slice())?;
        }
        if let Some(v) = m.next_intent_id {
            meta.insert("next_intent_id", v.to_be_bytes().as_slice())?;
        }
        if let Some(v) = m.next_unstake_id {
            meta.insert("next_unstake_id", v.to_be_bytes().as_slice())?;
        }
    }

    let mut event_ids = Vec::new();
    if !m.events.is_empty() {
        let mut next_ev = read_meta_u64_w(w, "next_event_id")?;
        let mut ev_tbl = w.open_table(EVENTS)?;
        let mut ev_idx = w.open_table(EVENTS_BY_BLOCK)?;
        let mut sec_idx = EventIndexWriters::open(w)?;
        for (kind, actor, details) in &m.events {
            let rec = EventRecord {
                event_id: next_ev,
                block_num,
                tx_id: tx_id.to_string(),
                op_index,
                kind: kind.clone(),
                actor: actor.clone(),
                details: details.clone(),
            };
            let b = serde_json::to_vec(&rec).map_err(|e| EngineError::Storage(e.to_string()))?;
            ev_tbl.insert(next_ev, b.as_slice())?;
            ev_idx.insert((block_num, next_ev), ())?;
            sec_idx.insert(&rec)?;
            event_ids.push(next_ev);
            next_ev += 1;
        }
        let mut meta = w.open_table(META)?;
        meta.insert("next_event_id", next_ev.to_be_bytes().as_slice())?;
    }

    if block_num >= STATE_PRUNE_ACTIVATION_BLOCK {
        // Every finished record written here is examined one retention period from now.
        let orders = m.orders.iter().filter(|(_, r)| r.status != OrderStatus::Open);
        let claims = m.claims.iter().filter(|(_, r)| r.status != ClaimStatus::Active);
        let intents = m.intents.iter().filter(|(_, r)| r.status != IntentStatus::Open);
        let unstakes = m.unstakes.iter().filter(|(_, r)| r.status != UnstakeStatus::Pending);
        let finished: Vec<(u8, u64)> = orders
            .map(|(id, _)| (PRUNE_ORDER, *id))
            .chain(claims.map(|(id, _)| (PRUNE_CLAIM, *id)))
            .chain(intents.map(|(id, _)| (PRUNE_INTENT, *id)))
            .chain(unstakes.map(|(id, _)| (PRUNE_UNSTAKE, *id)))
            .collect();
        if !finished.is_empty() {
            let due = block_num.saturating_add(terminal_retention_blocks());
            let mut queue = w.open_table(PRUNE_QUEUE)?;
            let mut due_tbl = w.open_table(PRUNE_DUE)?;
            for (tag, id) in finished {
                schedule_prune(&mut queue, &mut due_tbl, tag, id, due)?;
            }
        }
    }
    for (table, ids) in [
        (ORDERS, &m.orders_del),
        (CLAIMS, &m.claims_del),
        (INTENTS, &m.intents_del),
        (UNSTAKES, &m.unstakes_del),
    ] {
        if !ids.is_empty() {
            let mut t = w.open_table(table)?;
            for id in ids {
                t.remove(*id)?;
            }
        }
    }

    serde_json::to_writer(Blake3Writer(hasher), m)
        .map_err(|e| EngineError::Storage(e.to_string()))?;
    Ok(event_ids)
}

trait HashSink {
    fn update(&mut self, data: &[u8]);
}

impl HashSink for blake3::Hasher {
    fn update(&mut self, data: &[u8]) {
        blake3::Hasher::update(self, data);
    }
}

/// Feeds the same bytes to the public `checkpoint_root` hasher and the private challenge-digest
/// hasher, so one state traversal yields both. They differ only in their domain prefix.
struct CheckpointHashers {
    root: blake3::Hasher,
    challenge: blake3::Hasher,
}

impl HashSink for CheckpointHashers {
    fn update(&mut self, data: &[u8]) {
        self.root.update(data);
        self.challenge.update(data);
    }
}

fn hash_framed(h: &mut impl HashSink, data: &[u8]) {
    h.update(&(data.len() as u64).to_be_bytes());
    h.update(data);
}

#[cfg(test)]
fn compute_checkpoint_root(w: &WriteTransaction, block_num: u64) -> Result<blake3::Hash, EngineError> {
    Ok(compute_checkpoint_hashes(w, block_num)?.0)
}

/// `(checkpoint_root, private challenge digest)` over the same full-state traversal.
fn compute_checkpoint_hashes(
    w: &WriteTransaction,
    block_num: u64,
) -> Result<(blake3::Hash, blake3::Hash), EngineError> {
    let mut h = CheckpointHashers {
        root: blake3::Hasher::new(),
        challenge: blake3::Hasher::new(),
    };
    hash_framed(&mut h.root, b"hivedex:checkpoint:v1");
    hash_framed(&mut h.challenge, CHALLENGE_DIGEST_DOMAIN);

    macro_rules! hash_str_bytes {
        ($label:expr, $tbl:expr) => {{
            hash_framed(&mut h, $label);
            let t = w.open_table($tbl)?;
            for entry in t.iter()? {
                let (k, v) = entry?;
                hash_framed(&mut h, k.value().as_bytes());
                hash_framed(&mut h, v.value());
            }
        }};
    }
    macro_rules! hash_str_u128 {
        ($label:expr, $tbl:expr) => {{
            hash_framed(&mut h, $label);
            let t = w.open_table($tbl)?;
            for entry in t.iter()? {
                let (k, v) = entry?;
                hash_framed(&mut h, k.value().as_bytes());
                h.update(&v.value().to_be_bytes());
            }
        }};
    }
    macro_rules! hash_u64_bytes {
        ($label:expr, $tbl:expr) => {{
            hash_framed(&mut h, $label);
            let t = w.open_table($tbl)?;
            for entry in t.iter()? {
                let (k, v) = entry?;
                h.update(&k.value().to_be_bytes());
                hash_framed(&mut h, v.value());
            }
        }};
    }

    hash_str_bytes!(b"tokens", TOKENS);
    hash_str_bytes!(b"reservations", RESERVATIONS);
    hash_str_bytes!(b"hp_delegators", HP_DELEGATORS);
    hash_str_bytes!(b"stake_reward_accounts", STAKE_REWARD_ACCOUNTS);
    hash_str_u128!(b"balances", BALANCES);
    hash_str_u128!(b"staked_balances", STAKED_BALANCES);
    hash_str_u128!(b"delegations", DELEGATIONS);
    hash_str_u128!(b"delegated_out", DELEGATED_OUT);
    hash_str_u128!(b"delegated_in", DELEGATED_IN);
    hash_str_u128!(b"pending_unstake_totals", PENDING_UNSTAKE_TOTALS);
    hash_u64_bytes!(b"unstakes", UNSTAKES);
    hash_u64_bytes!(b"orders", ORDERS);
    hash_u64_bytes!(b"claims", CLAIMS);
    hash_u64_bytes!(b"intents", INTENTS);

    // SECURITY_V2: also commit to the consensus id counters and the index tables the executor reads
    // (open/pending caps, HP launch matching, staker sets, expiry/unlock queues). `next_event_id` is
    // left out on purpose: events are non-consensus.
    if block_num >= SECURITY_V2_ACTIVATION_BLOCK {
        hash_framed(&mut h, b"meta");
        {
            let meta = w.open_table(META)?;
            for key in ["next_order_id", "next_claim_id", "next_intent_id", "next_unstake_id"] {
                hash_framed(&mut h, key.as_bytes());
                h.update(&read_u64_meta(&meta, key)?.to_be_bytes());
            }
        }
        macro_rules! hash_str_u64 {
            ($label:expr, $tbl:expr) => {{
                hash_framed(&mut h, $label);
                let t = w.open_table($tbl)?;
                for entry in t.iter()? {
                    let (k, v) = entry?;
                    hash_framed(&mut h, k.value().as_bytes());
                    h.update(&v.value().to_be_bytes());
                }
            }};
        }
        macro_rules! hash_str_pair_set {
            ($label:expr, $tbl:expr) => {{
                hash_framed(&mut h, $label);
                let t = w.open_table($tbl)?;
                for entry in t.iter()? {
                    let (k, _) = entry?;
                    let (a, b) = k.value();
                    hash_framed(&mut h, a.as_bytes());
                    hash_framed(&mut h, b.as_bytes());
                }
            }};
        }
        hash_str_u64!(b"account_open_orders", ACCOUNT_OPEN_ORDERS);
        hash_str_u64!(b"account_open_intents", ACCOUNT_OPEN_INTENTS);
        hash_str_u64!(b"account_pending_unstakes", ACCOUNT_PENDING_UNSTAKES);
        hash_str_pair_set!(b"hp_launches_by_delegatee", HP_LAUNCHES_BY_DELEGATEE);
        hash_str_pair_set!(b"stakers_by_symbol", STAKERS_BY_SYMBOL);
        macro_rules! hash_u64_pair_set {
            ($label:expr, $tbl:expr) => {{
                hash_framed(&mut h, $label);
                let t = w.open_table($tbl)?;
                for entry in t.iter()? {
                    let (k, _) = entry?;
                    let (a, b) = k.value();
                    h.update(&a.to_be_bytes());
                    h.update(&b.to_be_bytes());
                }
            }};
        }
        hash_u64_pair_set!(b"open_orders_by_expiry", OPEN_ORDERS_BY_EXPIRY);
        hash_u64_pair_set!(b"active_claims_by_expiry", ACTIVE_CLAIMS_BY_EXPIRY);
        hash_u64_pair_set!(b"open_intents_by_expiry", OPEN_INTENTS_BY_EXPIRY);
        hash_u64_pair_set!(b"pending_unstakes_by_unlock", PENDING_UNSTAKES_BY_UNLOCK);
    }

    // STATE_PRUNE: cover the prune schedule tables in checkpoints so any queue divergence is
    // caught immediately at the next checkpoint instead of waiting `TERMINAL_RECORD_RETENTION_BLOCKS`.
    if block_num >= STATE_PRUNE_ACTIVATION_BLOCK {
        hash_framed(&mut h, b"prune_queue");
        {
            let t = w.open_table(PRUNE_QUEUE)?;
            for entry in t.iter()? {
                let (k, _) = entry?;
                let (due, tag, id) = k.value();
                h.update(&due.to_be_bytes());
                h.update(&[tag]);
                h.update(&id.to_be_bytes());
            }
        }
        hash_framed(&mut h, b"prune_due");
        {
            let t = w.open_table(PRUNE_DUE)?;
            for entry in t.iter()? {
                let (k, v) = entry?;
                let (tag, id) = k.value();
                h.update(&[tag]);
                h.update(&id.to_be_bytes());
                h.update(&v.value().to_be_bytes());
            }
        }
    }

    Ok((h.root.finalize(), h.challenge.finalize()))
}

/// Node challenge response: `blake3(domain || operator || nonce || checkpoint_block || digest)`,
/// every field length-framed. Binding the operator account means a node can only answer for the
/// account it is configured for, and the private digest means it must hold the full state.
pub fn challenge_response_hash(
    operator: &str,
    nonce: &[u8; 32],
    checkpoint_block: u64,
    digest: &[u8; 32],
) -> blake3::Hash {
    let mut h = blake3::Hasher::new();
    hash_framed(&mut h, CHALLENGE_RESPONSE_DOMAIN);
    hash_framed(&mut h, operator.as_bytes());
    hash_framed(&mut h, nonce);
    hash_framed(&mut h, &checkpoint_block.to_be_bytes());
    hash_framed(&mut h, digest);
    h.finalize()
}

// ---------------------------------------------------------------------------
// Read Helpers
// ---------------------------------------------------------------------------

fn read_u64_meta(t: &impl ReadableTable<&'static str, &'static [u8]>, key: &str) -> Result<u64, EngineError> {
    let v = t
        .get(key)?
        .ok_or_else(|| EngineError::Storage(format!("missing meta key {key}")))?;
    let bytes: [u8; 8] = v
        .value()
        .try_into()
        .map_err(|_| EngineError::Storage(format!("corrupt meta key {key}")))?;
    Ok(u64::from_be_bytes(bytes))
}

fn read_meta_u64_w(w: &WriteTransaction, key: &str) -> Result<u64, EngineError> {
    let t = w.open_table(META)?;
    read_u64_meta(&t, key)
}

fn read_bytes_meta(
    t: &impl ReadableTable<&'static str, &'static [u8]>,
    key: &str,
) -> Result<Vec<u8>, EngineError> {
    let v = t
        .get(key)?
        .ok_or_else(|| EngineError::Storage(format!("missing meta key {key}")))?;
    Ok(v.value().to_vec())
}

fn read_hex_meta(
    t: &impl ReadableTable<&'static str, &'static [u8]>,
    key: &str,
) -> Result<String, EngineError> {
    Ok(hex::encode(read_bytes_meta(t, key)?))
}

fn read_token_w(w: &WriteTransaction, sym: &str) -> Result<Option<TokenRecord>, EngineError> {
    let t = w.open_table(TOKENS)?;
    let res = match t.get(sym)? {
        Some(v) => Some(
            serde_json::from_slice(v.value()).map_err(|e| EngineError::Storage(e.to_string()))?,
        ),
        None => None,
    };
    Ok(res)
}

fn read_reservation_w(
    w: &WriteTransaction,
    sym: &str,
) -> Result<Option<ReservationRecord>, EngineError> {
    let t = w.open_table(RESERVATIONS)?;
    let res = match t.get(sym)? {
        Some(v) => Some(
            serde_json::from_slice(v.value()).map_err(|e| EngineError::Storage(e.to_string()))?,
        ),
        None => None,
    };
    Ok(res)
}

fn read_order_w(w: &WriteTransaction, oid: u64) -> Result<Option<OrderRecord>, EngineError> {
    let t = w.open_table(ORDERS)?;
    let res = match t.get(oid)? {
        Some(v) => Some(
            serde_json::from_slice(v.value()).map_err(|e| EngineError::Storage(e.to_string()))?,
        ),
        None => None,
    };
    Ok(res)
}

fn read_claim_w(w: &WriteTransaction, cid: u64) -> Result<Option<ClaimRecord>, EngineError> {
    let t = w.open_table(CLAIMS)?;
    let res = match t.get(cid)? {
        Some(v) => Some(
            serde_json::from_slice(v.value()).map_err(|e| EngineError::Storage(e.to_string()))?,
        ),
        None => None,
    };
    Ok(res)
}

fn read_intent_w(w: &WriteTransaction, iid: u64) -> Result<Option<IntentRecord>, EngineError> {
    let t = w.open_table(INTENTS)?;
    let res = match t.get(iid)? {
        Some(v) => Some(
            serde_json::from_slice(v.value()).map_err(|e| EngineError::Storage(e.to_string()))?,
        ),
        None => None,
    };
    Ok(res)
}

fn read_unstake_w(w: &WriteTransaction, uid: u64) -> Result<Option<UnstakeRecord>, EngineError> {
    let t = w.open_table(UNSTAKES)?;
    let res = match t.get(uid)? {
        Some(v) => Some(
            serde_json::from_slice(v.value()).map_err(|e| EngineError::Storage(e.to_string()))?,
        ),
        None => None,
    };
    Ok(res)
}

fn staged_u128_table(
    w: &WriteTransaction,
    staged: &BTreeMap<String, u128>,
    tbl: redb::TableDefinition<&str, u128>,
    key: &str,
) -> Result<u128, EngineError> {
    if let Some(v) = staged.get(key) {
        return Ok(*v);
    }
    let t = w.open_table(tbl)?;
    let res = t.get(key)?.map(|v| v.value()).unwrap_or(0);
    Ok(res)
}

fn staged_balance(
    w: &WriteTransaction,
    m: &OpMutations,
    acct: &str,
    sym: &str,
) -> Result<u128, EngineError> {
    staged_u128_table(w, &m.balances, BALANCES, &balance_key(acct, sym))
}

fn staged_staked(
    w: &WriteTransaction,
    m: &OpMutations,
    acct: &str,
    sym: &str,
) -> Result<u128, EngineError> {
    staged_u128_table(w, &m.staked_balances, STAKED_BALANCES, &balance_key(acct, sym))
}

fn staged_order(
    w: &WriteTransaction,
    m: &OpMutations,
    oid: u64,
) -> Result<Option<OrderRecord>, EngineError> {
    if let Some(o) = m.orders.get(&oid) {
        return Ok(Some(o.clone()));
    }
    read_order_w(w, oid)
}

fn staged_intent(
    w: &WriteTransaction,
    m: &OpMutations,
    iid: u64,
) -> Result<Option<IntentRecord>, EngineError> {
    if let Some(i) = m.intents.get(&iid) {
        return Ok(Some(i.clone()));
    }
    read_intent_w(w, iid)
}

fn staged_unstake(
    w: &WriteTransaction,
    m: &OpMutations,
    uid: u64,
) -> Result<Option<UnstakeRecord>, EngineError> {
    if let Some(u) = m.unstakes.get(&uid) {
        return Ok(Some(u.clone()));
    }
    read_unstake_w(w, uid)
}

fn staged_open_order_count(
    w: &WriteTransaction,
    m: &OpMutations,
    acct: &str,
) -> Result<u64, EngineError> {
    if let Some(c) = m.account_open_orders.get(acct) {
        return Ok(*c);
    }
    let t = w.open_table(ACCOUNT_OPEN_ORDERS)?;
    let res = t.get(acct)?.map(|v| v.value()).unwrap_or(0);
    Ok(res)
}

fn staged_open_intent_count(
    w: &WriteTransaction,
    m: &OpMutations,
    acct: &str,
) -> Result<u64, EngineError> {
    if let Some(c) = m.account_open_intents.get(acct) {
        return Ok(*c);
    }
    let t = w.open_table(ACCOUNT_OPEN_INTENTS)?;
    let res = t.get(acct)?.map(|v| v.value()).unwrap_or(0);
    Ok(res)
}

fn staged_pending_unstake_count(
    w: &WriteTransaction,
    m: &OpMutations,
    acct: &str,
    sym: &str,
) -> Result<u64, EngineError> {
    let bk = balance_key(acct, sym);
    if let Some(c) = m.account_pending_unstakes.get(&bk) {
        return Ok(*c);
    }
    let t = w.open_table(ACCOUNT_PENDING_UNSTAKES)?;
    let res = t.get(bk.as_str())?.map(|v| v.value()).unwrap_or(0);
    Ok(res)
}

fn sync_staker_index(
    w: &WriteTransaction,
    m: &mut OpMutations,
    acct: &str,
    sym: &str,
) -> Result<(), EngineError> {
    let bk = balance_key(acct, sym);
    let stk = staged_staked(w, m, acct, sym)?;
    let din = staged_u128_table(w, &m.delegated_in, DELEGATED_IN, &bk)?;
    let dout = staged_u128_table(w, &m.delegated_out, DELEGATED_OUT, &bk)?;
    let pend = staged_u128_table(w, &m.pending_unstake_totals, PENDING_UNSTAKE_TOTALS, &bk)?;
    let pair = (sym.to_string(), acct.to_string());
    if stk > 0 || din > 0 || dout > 0 || pend > 0 {
        m.stakers_by_symbol_del.remove(&pair);
        m.stakers_by_symbol_add.insert(pair);
    } else {
        m.stakers_by_symbol_add.remove(&pair);
        m.stakers_by_symbol_del.insert(pair);
    }
    Ok(())
}

fn op_kind_name(op: &ProtocolOp) -> &'static str {
    match op {
        ProtocolOp::TokenCreate { .. } => "token.create",
        ProtocolOp::TokenClaimLaunch { .. } => "token.claim_launch",
        ProtocolOp::TokenDistributeStakers { .. } => "token.distribute_stakers",
        ProtocolOp::TokenClaimStakeRewards { .. } => "token.claim_stake_rewards",
        ProtocolOp::TokenIssue { .. } => "token.issue",
        ProtocolOp::TokenIssueMany { .. } => "token.issue_many",
        ProtocolOp::TokenRenounceMint { .. } => "token.renounce_mint",
        ProtocolOp::TokenTransferIssuer { .. } => "token.transfer_issuer",
        ProtocolOp::TokenTransfer { .. } => "token.transfer",
        ProtocolOp::TokenTransferMany { .. } => "token.transfer_many",
        ProtocolOp::TokenBurn { .. } => "token.burn",
        ProtocolOp::TokenSetMeta { .. } => "token.set_meta",
        ProtocolOp::TokenStake { .. } => "token.stake",
        ProtocolOp::TokenStakeMany { .. } => "token.stake_many",
        ProtocolOp::TokenUnstake { .. } => "token.unstake",
        ProtocolOp::TokenCancelUnstake { .. } => "token.cancel_unstake",
        ProtocolOp::TokenDelegate { .. } => "token.delegate",
        ProtocolOp::TokenUndelegate { .. } => "token.undelegate",
        ProtocolOp::OrderCreate { .. } => "order.create",
        ProtocolOp::OrderCancel { .. } => "order.cancel",
        ProtocolOp::IntentSell { .. } => "intent.sell",
        ProtocolOp::IntentCancel { .. } => "intent.cancel",
        ProtocolOp::NodeAnnounce { .. } => "node.announce",
        ProtocolOp::NodeRemove => "node.remove",
        ProtocolOp::NodeHeartbeat { .. } => "node.heartbeat",
        ProtocolOp::SolverAnnounce { .. } => "solver.announce",
        ProtocolOp::SolverRemove => "solver.remove",
    }
}

// ---------------------------------------------------------------------------
// O(1) HP Delegation Fair Launch & Staker Reward Pool Helpers
// ---------------------------------------------------------------------------

fn parse_u256_str(s: &str) -> Result<U256, EngineError> {
    if s.is_empty() {
        return Ok(U256::ZERO);
    }
    U256::from_str_radix(s, 10).map_err(|_| EngineError::Storage(format!("corrupt U256: {s}")))
}

fn u512_to_u256(v: U512) -> Result<U256, ProtocolError> {
    let limbs = v.as_limbs();
    if limbs[4] != 0 || limbs[5] != 0 || limbs[6] != 0 || limbs[7] != 0 {
        return Err(ProtocolError::Overflow);
    }
    Ok(U256::from_limbs([limbs[0], limbs[1], limbs[2], limbs[3]]))
}

/// Overflow-safe `floor((shares * acc) / scale)` computed in `U512`.
fn mul_div_floor_u512(shares: u128, acc: U256, scale: u128) -> Result<U256, ProtocolError> {
    if scale == 0 {
        return Err(ProtocolError::DivisionByZero);
    }
    if shares == 0 || acc.is_zero() {
        return Ok(U256::ZERO);
    }
    let prod = U512::from(shares) * U512::from(acc);
    let q = prod / U512::from(scale);
    u512_to_u256(q)
}

/// Overflow-safe `ceil((shares * acc) / scale)` computed in `U512`.
/// Used for `reward_debt` on share updates so joining/increasing stake never gains a fractional overhang.
fn mul_div_ceil_u512(shares: u128, acc: U256, scale: u128) -> Result<U256, ProtocolError> {
    if scale == 0 {
        return Err(ProtocolError::DivisionByZero);
    }
    if shares == 0 || acc.is_zero() {
        return Ok(U256::ZERO);
    }
    let prod = U512::from(shares) * U512::from(acc);
    let den = U512::from(scale);
    let q = prod / den;
    let r = prod % den;
    let out = if r.is_zero() { q } else { q + U512::from(1u8) };
    u512_to_u256(out)
}

/// Advance an HP Delegation Fair Launch accumulator up to `block_num` in O(1) pure `U256` math.
/// Idle blocks while `total_delegated_vests == 0` do not consume `active_blocks_elapsed`, so 100%
/// of `launch_supply` flows strictly to real delegators with zero wasted supply.
fn advance_hp_launch_pool(hp: &mut HpLaunchState, block_num: u64) -> Result<(), EngineError> {
    if block_num <= hp.start_block || block_num <= hp.last_reward_block {
        return Ok(());
    }
    let eff_from = hp.last_reward_block.max(hp.start_block);
    let dt = block_num.saturating_sub(eff_from);
    if hp.total_delegated_vests > 0 && dt > 0 && hp.active_blocks_elapsed < hp.duration_blocks {
        let old_elapsed = hp.active_blocks_elapsed;
        let new_elapsed = old_elapsed.saturating_add(dt).min(hp.duration_blocks);
        let emitted = compute_hp_launch_emission_delta(
            hp.launch_supply,
            hp.duration_blocks,
            hp.emission_curve,
            old_elapsed,
            new_elapsed,
        )?;
        if emitted > 0 || (block_num >= SECURITY_V5_ACTIVATION_BLOCK && hp.acc_remainder.is_some()) {
            let prev_acc = parse_u256_str(&hp.acc_tokens_per_vest)?;
            let vests = U256::from(hp.total_delegated_vests);
            let delta_acc = if block_num >= SECURITY_V5_ACTIVATION_BLOCK {
                let prev_rem = match hp.acc_remainder.as_deref() {
                    Some(s) => parse_u256_str(s)?,
                    None => U256::ZERO,
                };
                let scaled = U256::from(emitted)
                    .checked_mul(U256::from(REWARD_ACC_SCALE))
                    .and_then(|v| v.checked_add(prev_rem))
                    .ok_or(ProtocolError::Overflow)?;
                let delta = scaled / vests;
                let next_rem = scaled % vests;
                hp.acc_remainder = if next_rem.is_zero() {
                    None
                } else {
                    Some(next_rem.to_string())
                };
                delta
            } else {
                (U256::from(emitted) * U256::from(REWARD_ACC_SCALE)) / vests
            };
            let next_acc = prev_acc
                .checked_add(delta_acc)
                .ok_or(ProtocolError::Overflow)?;
            hp.acc_tokens_per_vest = next_acc.to_string();
            hp.total_emitted = hp
                .total_emitted
                .checked_add(emitted)
                .ok_or(ProtocolError::Overflow)?;
        }
        hp.active_blocks_elapsed = new_elapsed;
    }
    hp.last_reward_block = block_num;
    Ok(())
}

fn read_hp_delegator_w(
    w: &WriteTransaction,
    key: &str,
) -> Result<Option<HpDelegatorRecord>, EngineError> {
    let t = w.open_table(HP_DELEGATORS)?;
    let res = match t.get(key)? {
        Some(v) => Some(
            serde_json::from_slice(v.value()).map_err(|e| EngineError::Storage(e.to_string()))?,
        ),
        None => None,
    };
    Ok(res)
}

fn read_stake_reward_acct_w(
    w: &WriteTransaction,
    key: &str,
) -> Result<Option<StakeRewardAccountRecord>, EngineError> {
    let t = w.open_table(STAKE_REWARD_ACCOUNTS)?;
    let res = match t.get(key)? {
        Some(v) => Some(
            serde_json::from_slice(v.value()).map_err(|e| EngineError::Storage(e.to_string()))?,
        ),
        None => None,
    };
    Ok(res)
}

fn staged_token(
    w: &WriteTransaction,
    m: &OpMutations,
    symbol: &str,
) -> Result<Option<TokenRecord>, EngineError> {
    if let Some(t) = m.tokens.get(symbol) {
        return Ok(Some(t.clone()));
    }
    read_token_w(w, symbol)
}

fn staged_owned_stake(
    w: &WriteTransaction,
    m: &OpMutations,
    account: &str,
    symbol: &str,
) -> Result<u128, EngineError> {
    let bk = balance_key(account, symbol);
    let stk = staged_staked(w, m, account, symbol)?;
    let dout = staged_u128_table(w, &m.delegated_out, DELEGATED_OUT, &bk)?;
    Ok(stk.saturating_add(dout))
}

fn count_active_hp_launches_for_delegatee(
    w: &WriteTransaction,
    m: &mut OpMutations,
    delegatee: &str,
    block_num: u64,
) -> Result<usize, EngineError> {
    let v2 = block_num >= SECURITY_V2_ACTIVATION_BLOCK;
    let idx = w.open_table(HP_LAUNCHES_BY_DELEGATEE)?;
    let mut syms = BTreeSet::new();
    for entry in idx.range((delegatee, "")..=(delegatee, "\u{10ffff}"))? {
        let (k, _) = entry?;
        syms.insert(k.value().1.to_string());
    }
    for (del, sym) in &m.hp_launches_by_delegatee_add {
        if del == delegatee {
            syms.insert(sym.clone());
        }
    }
    let mut active = 0usize;
    for sym in syms {
        if let Some(tok) = staged_token(w, m, &sym)? {
            if let Some(mut hp) = tok.hp_launch {
                // SECURITY_V2: judge by the launch's state at `block_num` and prune finished ones.
                if v2 {
                    advance_hp_launch_pool(&mut hp, block_num)?;
                }
                if hp.active_blocks_elapsed < hp.duration_blocks {
                    active += 1;
                } else if v2 {
                    m.hp_launches_by_delegatee_del
                        .insert((delegatee.to_string(), sym));
                }
            }
        }
    }
    Ok(active)
}

/// Settle an account's accrued O(1) staker reward dividends BEFORE its `owned_stake` changes by
/// `+delta_pos - delta_neg`, then update `tok.stake_rewards.total_owned_stake` and `reward_debt`.
fn adjust_owned_stake_for_rewards(
    w: &WriteTransaction,
    m: &mut OpMutations,
    tok: &mut TokenRecord,
    account: &str,
    delta_pos: u128,
    delta_neg: u128,
) -> Result<(), EngineError> {
    let old_owned = staged_owned_stake(w, m, account, &tok.symbol)?;
    let new_owned = old_owned
        .checked_add(delta_pos)
        .ok_or(ProtocolError::Overflow)?
        .saturating_sub(delta_neg);
    let sk = symbol_account_key(&tok.symbol, account);
    let mut rec = if let Some(staged) = m.stake_reward_accounts.get(&sk) {
        staged.clone()
    } else {
        read_stake_reward_acct_w(w, &sk)?.unwrap_or(StakeRewardAccountRecord {
            account: account.to_string(),
            symbol: tok.symbol.clone(),
            reward_debt: "0".into(),
            pending_claimable: 0,
            total_claimed: 0,
        })
    };
    let acc = parse_u256_str(&tok.stake_rewards.acc_reward_per_share)?;
    let debt = parse_u256_str(&rec.reward_debt)?;
    let entitled = mul_div_floor_u512(old_owned, acc, REWARD_ACC_SCALE)?;
    let newly_earned =
        u128::try_from(entitled.saturating_sub(debt)).map_err(|_| ProtocolError::Overflow)?;
    rec.pending_claimable = rec
        .pending_claimable
        .checked_add(newly_earned)
        .ok_or(ProtocolError::Overflow)?;
    // Round new reward_debt UP so joining/increasing stake never acquires an unearned fractional overhang.
    let new_debt = mul_div_ceil_u512(new_owned, acc, REWARD_ACC_SCALE)?;
    rec.reward_debt = new_debt.to_string();

    tok.stake_rewards.total_owned_stake = tok
        .stake_rewards
        .total_owned_stake
        .checked_add(delta_pos)
        .ok_or(ProtocolError::Overflow)?
        .saturating_sub(delta_neg);

    m.stake_reward_accounts.insert(sk, rec);
    Ok(())
}

/// Process a native Hive L1 `delegate_vesting_shares` op for any active HP Delegation Fair Launches
/// targeting `dv.delegatee`. Returns `Ok(None)` in O(1) for unrelated Hive delegations.
fn execute_l1_delegate_vests(
    w: &WriteTransaction,
    block_num: u64,
    dv: &L1DelegateVestsOp,
) -> Result<Option<OpMutations>, EngineError> {
    let symbols: Vec<String> = {
        let idx = w.open_table(HP_LAUNCHES_BY_DELEGATEE)?;
        idx.range((dv.delegatee.as_str(), "")..=(dv.delegatee.as_str(), "\u{10ffff}"))?
            .map(|e| e.map(|(k, _)| k.value().1.to_string()))
            .collect::<Result<_, _>>()?
    };
    if symbols.is_empty() {
        return Ok(None);
    }

    let mut m = OpMutations::default();
    let mut touched = false;

    for sym in symbols {
        let Some(mut tok) = read_token_w(w, &sym)? else {
            continue;
        };
        let Some(mut hp) = tok.hp_launch.clone() else {
            continue;
        };
        // Settle pool emissions up to `block_num` before updating delegator shares
        advance_hp_launch_pool(&mut hp, block_num)?;
        // SECURITY_V2: a finished launch emits nothing more, so delegation changes no longer affect
        // anyone's rewards (claims read `HP_DELEGATORS`, not this index). Drop it from the index so
        // this lookup stays bounded by the delegatee's active launches.
        if block_num >= SECURITY_V2_ACTIVATION_BLOCK && hp.active_blocks_elapsed >= hp.duration_blocks {
            m.hp_launches_by_delegatee_del
                .insert((dv.delegatee.clone(), sym.clone()));
            touched = true;
            if block_num >= SECURITY_V3_ACTIVATION_BLOCK {
                continue;
            }
        }

        let dk = symbol_account_key(&sym, &dv.delegator);
        let mut rec = read_hp_delegator_w(w, &dk)?.unwrap_or(HpDelegatorRecord {
            account: dv.delegator.clone(),
            symbol: sym.clone(),
            delegated_vests: 0,
            reward_debt: "0".into(),
            pending_claimable: 0,
            total_claimed: 0,
        });

        let old_vests = rec.delegated_vests;
        let new_vests = dv.vesting_shares_raw;
        if old_vests == new_vests {
            continue;
        }

        let acc = parse_u256_str(&hp.acc_tokens_per_vest)?;
        let old_debt = parse_u256_str(&rec.reward_debt)?;
        let entitled = mul_div_floor_u512(old_vests, acc, REWARD_ACC_SCALE)?;
        let earned =
            u128::try_from(entitled.saturating_sub(old_debt)).map_err(|_| ProtocolError::Overflow)?;
        rec.pending_claimable = rec
            .pending_claimable
            .checked_add(earned)
            .ok_or(ProtocolError::Overflow)?;

        hp.total_delegated_vests = hp
            .total_delegated_vests
            .saturating_sub(old_vests)
            .checked_add(new_vests)
            .ok_or(ProtocolError::Overflow)?;
        rec.delegated_vests = new_vests;
        // Round new reward_debt UP so delegation updates never gain an unearned fractional overhang.
        let new_debt = mul_div_ceil_u512(new_vests, acc, REWARD_ACC_SCALE)?;
        rec.reward_debt = new_debt.to_string();

        tok.hp_launch = Some(hp);
        m.tokens.insert(sym.clone(), tok);
        m.hp_delegators.insert(dk, rec);
        m.events.push((
            "hp_launch.delegation_updated".into(),
            dv.delegator.clone(),
            serde_json::json!({
                "symbol": sym,
                "delegatee": dv.delegatee,
                "vesting_shares": new_vests.to_string(),
            }),
        ));
        touched = true;
    }

    if touched {
        Ok(Some(m))
    } else {
        Ok(None)
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct EventsFilter<'a> {
    pub account: Option<&'a str>,
    pub to: Option<&'a str>,
    pub block_num: Option<u64>,
    pub kind: Option<&'a str>,
    pub token: Option<&'a str>,
    pub tx_id: Option<&'a str>,
    pub before_event_id: Option<u64>,
    pub limit: usize,
}

fn event_token_symbol(details: &serde_json::Value) -> Option<String> {
    details
        .get("token")
        .or_else(|| details.get("symbol"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty())
}

fn event_recipients(details: &serde_json::Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(to) = details.get("to").and_then(|v| v.as_str()) {
        let low = to.trim().to_ascii_lowercase();
        if !low.is_empty() {
            out.push(low);
        }
    }
    if let Some(arr) = details.get("recipients").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(acct) = item
                .as_array()
                .and_then(|pair| pair.first())
                .and_then(|v| v.as_str())
            {
                let low = acct.trim().to_ascii_lowercase();
                if !low.is_empty() && !out.contains(&low) {
                    out.push(low);
                }
            }
        }
    }
    out
}

struct EventIndexWriters<'txn> {
    by_tx: redb::Table<'txn, (&'static str, u64), ()>,
    by_actor: redb::Table<'txn, (&'static str, u64), ()>,
    by_recipient: redb::Table<'txn, (&'static str, u64), ()>,
    by_kind: redb::Table<'txn, (&'static str, u64), ()>,
    by_token: redb::Table<'txn, (&'static str, u64), ()>,
    by_token_kind: redb::Table<'txn, (&'static str, &'static str, u64), ()>,
    by_actor_kind: redb::Table<'txn, (&'static str, &'static str, u64), ()>,
}

impl<'txn> EventIndexWriters<'txn> {
    fn open(w: &'txn WriteTransaction) -> Result<Self, EngineError> {
        Ok(Self {
            by_tx: w.open_table(EVENTS_BY_TX)?,
            by_actor: w.open_table(EVENTS_BY_ACTOR)?,
            by_recipient: w.open_table(EVENTS_BY_RECIPIENT)?,
            by_kind: w.open_table(EVENTS_BY_KIND)?,
            by_token: w.open_table(EVENTS_BY_TOKEN)?,
            by_token_kind: w.open_table(EVENTS_BY_TOKEN_KIND)?,
            by_actor_kind: w.open_table(EVENTS_BY_ACTOR_KIND)?,
        })
    }

    fn insert(&mut self, rec: &EventRecord) -> Result<(), EngineError> {
        let ev_id = rec.event_id;
        let actor = rec.actor.to_ascii_lowercase();
        let kind = rec.kind.to_ascii_lowercase();
        if !rec.tx_id.is_empty() {
            self.by_tx.insert((rec.tx_id.as_str(), ev_id), ())?;
        }
        if !actor.is_empty() {
            self.by_actor.insert((actor.as_str(), ev_id), ())?;
            if !kind.is_empty() {
                self.by_actor_kind
                    .insert((actor.as_str(), kind.as_str(), ev_id), ())?;
            }
        }
        if !kind.is_empty() {
            self.by_kind.insert((kind.as_str(), ev_id), ())?;
        }
        for recipient in event_recipients(&rec.details) {
            self.by_recipient.insert((recipient.as_str(), ev_id), ())?;
        }
        if let Some(tok) = event_token_symbol(&rec.details) {
            self.by_token.insert((tok.as_str(), ev_id), ())?;
            if !kind.is_empty() {
                self.by_token_kind
                    .insert((tok.as_str(), kind.as_str(), ev_id), ())?;
            }
        }
        Ok(())
    }

    fn remove(&mut self, rec: &EventRecord) -> Result<(), EngineError> {
        let ev_id = rec.event_id;
        let actor = rec.actor.to_ascii_lowercase();
        let kind = rec.kind.to_ascii_lowercase();
        if !rec.tx_id.is_empty() {
            self.by_tx.remove((rec.tx_id.as_str(), ev_id))?;
        }
        if !actor.is_empty() {
            self.by_actor.remove((actor.as_str(), ev_id))?;
            if !kind.is_empty() {
                self.by_actor_kind
                    .remove((actor.as_str(), kind.as_str(), ev_id))?;
            }
        }
        if !kind.is_empty() {
            self.by_kind.remove((kind.as_str(), ev_id))?;
        }
        for recipient in event_recipients(&rec.details) {
            self.by_recipient.remove((recipient.as_str(), ev_id))?;
        }
        if let Some(tok) = event_token_symbol(&rec.details) {
            self.by_token.remove((tok.as_str(), ev_id))?;
            if !kind.is_empty() {
                self.by_token_kind
                    .remove((tok.as_str(), kind.as_str(), ev_id))?;
            }
        }
        Ok(())
    }
}

fn backfill_event_indexes_if_needed(w: &WriteTransaction) -> Result<(), EngineError> {
    let current = {
        let meta = w.open_table(META)?;
        let v = match meta.get("event_index_version")? {
            Some(v) => v
                .value()
                .try_into()
                .map(u64::from_be_bytes)
                .unwrap_or(0),
            None => 0,
        };
        v
    };
    if current >= EVENT_INDEX_VERSION {
        return Ok(());
    }
    {
        let ev_tbl = w.open_table(EVENTS)?;
        let mut sec_idx = EventIndexWriters::open(w)?;
        for entry in ev_tbl.iter()? {
            let (_, val) = entry?;
            if let Ok(rec) = serde_json::from_slice::<EventRecord>(val.value()) {
                sec_idx.insert(&rec)?;
            }
        }
    }
    let mut meta = w.open_table(META)?;
    meta.insert(
        "event_index_version",
        EVENT_INDEX_VERSION.to_be_bytes().as_slice(),
    )?;
    Ok(())
}

fn matching_kinds_for_prefix(
    tbl: &redb::ReadOnlyTable<(&str, u64), ()>,
    prefix: &str,
) -> Result<Vec<String>, EngineError> {
    let mut kinds = Vec::new();
    let mut seek = prefix.to_string();
    loop {
        let Some(entry) = tbl.range((seek.as_str(), 0u64)..)?.next() else {
            break;
        };
        let (k, _) = entry?;
        let kind_str = k.value().0;
        if !kind_str.starts_with(prefix) {
            break;
        }
        kinds.push(kind_str.to_string());
        seek = format!("{kind_str}\0");
    }
    Ok(kinds)
}

fn matching_kinds_for_pair_prefix(
    tbl: &redb::ReadOnlyTable<(&str, &str, u64), ()>,
    primary: &str,
    prefix: &str,
) -> Result<Vec<String>, EngineError> {
    let mut kinds = Vec::new();
    let mut seek = prefix.to_string();
    loop {
        let Some(entry) = tbl
            .range((primary, seek.as_str(), 0u64)..=(primary, "\u{10ffff}", u64::MAX))?
            .next()
        else {
            break;
        };
        let (k, _) = entry?;
        let (p, kind_str, _) = k.value();
        if p != primary || !kind_str.starts_with(prefix) {
            break;
        }
        kinds.push(kind_str.to_string());
        seek = format!("{kind_str}\0");
    }
    Ok(kinds)
}

#[cfg(test)]
#[path = "security_v2_tests.rs"]
mod security_v2_tests;

#[cfg(test)]
mod challenge_tests {
    use super::*;
    use tempfile::tempdir;

    fn empty_block(block_num: u64) -> HiveBlock {
        HiveBlock {
            block_num,
            block_id: format!("{block_num:040x}"),
            previous: format!("{:040x}", block_num - 1),
            timestamp: "2026-12-15T06:00:00".into(),
            witness: "w1".into(),
            transactions: vec![],
        }
    }

    #[test]
    fn challenge_digest_is_private_per_checkpoint_and_bound_to_operator_nonce_block() {
        let dir = tempdir().unwrap();
        let e = Engine::open(dir.path().join("c.redb"), 1).unwrap();
        assert!(e.challenge_checkpoints().unwrap().is_empty());
        let nonce = [5u8; 32];
        assert!(e
            .challenge_response("alice", &nonce, 1_000)
            .unwrap()
            .is_none());

        let mut checkpoint_roots = BTreeMap::new();
        for b in 1..=4_000 {
            let s = e.apply_block(&empty_block(b)).unwrap();
            if let Some(cp) = s.checkpoint_root {
                checkpoint_roots.insert(b, cp);
            }
        }
        // Only the last CHALLENGE_DIGESTS_KEPT checkpoints are kept.
        assert_eq!(
            e.challenge_checkpoints().unwrap(),
            vec![2_000, 3_000, 4_000]
        );
        assert!(e
            .challenge_response("alice", &nonce, 1_000)
            .unwrap()
            .is_none());
        assert!(e
            .challenge_response("alice", &nonce, 3_500)
            .unwrap()
            .is_none());

        let r = |op: &str, n: &[u8; 32], b: u64| e.challenge_response(op, n, b).unwrap().unwrap();
        let base = r("alice", &nonce, 4_000);
        assert_eq!(base, r("alice", &nonce, 4_000), "deterministic");
        assert_ne!(base, r("bob", &nonce, 4_000), "differs per operator");
        assert_ne!(base, r("alice", &[6u8; 32], 4_000), "differs per nonce");
        assert_ne!(base, r("alice", &nonce, 3_000), "differs per checkpoint");

        // The digest shares checkpoint_root's traversal but not its value, and the response is
        // not computable from the public checkpoint_root.
        let r_tx = e.begin_read().unwrap();
        let t = r_tx.open_table(CHALLENGE_DIGESTS).unwrap();
        let digest: [u8; 32] = t.get(4_000).unwrap().unwrap().value().try_into().unwrap();
        assert_ne!(hex::encode(digest), checkpoint_roots[&4_000]);
        assert_eq!(
            base,
            challenge_response_hash("alice", &nonce, 4_000, &digest)
        );
        let mut public_root = [0u8; 32];
        hex::decode_to_slice(&checkpoint_roots[&4_000], &mut public_root).unwrap();
        assert_ne!(
            base,
            challenge_response_hash("alice", &nonce, 4_000, &public_root)
        );
    }

    #[test]
    fn challenge_digests_do_not_change_state_or_checkpoint_roots() {
        // Same chain with and without the digest table populated: dropping every stored digest
        // mid-run must not change any later state_root or checkpoint_root.
        let run = |wipe: bool| {
            let dir = tempdir().unwrap();
            let e = Engine::open(dir.path().join("c.redb"), 1).unwrap();
            let mut out = Vec::new();
            for b in 1..=3_000 {
                if wipe && b % 700 == 0 {
                    let w = e.begin_write().unwrap();
                    w.delete_table(CHALLENGE_DIGESTS).unwrap();
                    w.commit().unwrap();
                }
                let s = e.apply_block(&empty_block(b)).unwrap();
                out.push((s.state_root, s.checkpoint_root));
            }
            out
        };
        assert_eq!(run(false), run(true));
    }
}

#[cfg(test)]
mod storage_fault_and_checkpoint_tests {
    use super::*;
    use tempfile::tempdir;

    fn empty_block(block_num: u64) -> HiveBlock {
        HiveBlock {
            block_num,
            block_id: format!("{block_num:040x}"),
            previous: String::new(),
            timestamp: "2026-12-15T06:00:00".into(),
            witness: "w1".into(),
            transactions: vec![],
        }
    }

    #[test]
    fn only_database_faults_convert_to_storage_fault() {
        let io = || io::Error::other("disk gone");
        let faults: Vec<EngineError> = vec![
            redb::StorageError::Io(io()).into(),
            redb::StorageError::PreviousIo.into(),
            redb::StorageError::Corrupted("bad page".into()).into(),
            redb::TableError::Storage(redb::StorageError::PreviousIo).into(),
            redb::Error::Io(io()).into(),
            redb::Error::PreviousIo.into(),
            redb::Error::Corrupted("bad page".into()).into(),
        ];
        for e in &faults {
            assert!(matches!(e, EngineError::StorageFault(_)), "{e:?}");
            assert!(e.to_string().starts_with("storage error: "), "{e}");
        }

        // Errors that depend only on what is being read or written keep their existing class.
        let not_faults: Vec<EngineError> = vec![
            redb::StorageError::ValueTooLarge(1).into(),
            redb::TableError::TableDoesNotExist("t".into()).into(),
            redb::Error::TableDoesNotExist("t".into()).into(),
            ProtocolError::Overflow.into(),
        ];
        for e in &not_faults {
            assert!(!matches!(e, EngineError::StorageFault(_)), "{e:?}");
        }
    }

    #[test]
    fn checkpoint_mismatch_applies_to_mainnet_checkpoint_blocks_only() {
        let root = [0xabu8; 32];
        let good = hex::encode(root);
        let bad = hex::encode([0xcdu8; 32]);
        let cps: &[(u64, &str)] = &[(500, good.as_str()), (900, bad.as_str())];
        let mainnet = MAINNET_GENESIS_BLOCK;

        assert_eq!(checkpoint_mismatch(mainnet, 500, &root, cps), None);
        assert_eq!(checkpoint_mismatch(mainnet, 900, &root, cps), Some(bad.as_str()));
        // Not a checkpoint block, no checkpoints, or another network's genesis.
        assert_eq!(checkpoint_mismatch(mainnet, 899, &root, cps), None);
        assert_eq!(checkpoint_mismatch(mainnet, 900, &root, &[]), None);
        assert_eq!(checkpoint_mismatch(mainnet + 1, 900, &root, cps), None);
        assert_eq!(checkpoint_mismatch(1, 900, &root, cps), None);
    }

    #[test]
    fn apply_block_refuses_a_mainnet_checkpoint_block_with_another_root() {
        let (cp_block, _) = MAINNET_CHECKPOINTS[0];

        // Mainnet database placed just below the checkpoint with state that is not mainnet's.
        let dir = tempdir().unwrap();
        let e = Engine::open(dir.path().join("m.redb"), MAINNET_GENESIS_BLOCK).unwrap();
        {
            let w = e.begin_write().unwrap();
            {
                let mut meta = w.open_table(META).unwrap();
                meta.insert("synced_block", (cp_block - 2).to_be_bytes().as_slice()).unwrap();
            }
            w.commit().unwrap();
        }
        e.apply_block(&empty_block(cp_block - 1)).unwrap();
        let before = e.status().unwrap();
        let err = e.apply_block(&empty_block(cp_block)).unwrap_err();
        assert!(
            matches!(err, EngineError::CheckpointMismatch { block_num } if block_num == cp_block),
            "{err:?}"
        );
        // Nothing of the refused block is kept, and retrying gives the same answer.
        let after = e.status().unwrap();
        assert_eq!(after.synced_block, cp_block - 1);
        assert_eq!(after.state_root, before.state_root);
        assert!(e.apply_block(&empty_block(cp_block)).is_err());

        // The same block on a database with another genesis is applied as before.
        let dir2 = tempdir().unwrap();
        let other = Engine::open(dir2.path().join("o.redb"), cp_block).unwrap();
        assert_eq!(other.apply_block(&empty_block(cp_block)).unwrap().block_num, cp_block);
    }
}
