// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
use std::path::Path;

use anyhow::{Context, Result};
use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};

const PAID_INTENTS: TableDefinition<u64, &str> = TableDefinition::new("paid_intents");
const PAID_BUYBACK_CLAIMS: TableDefinition<u64, &str> = TableDefinition::new("paid_buyback_claims");
const DAILY_SPENT_HIVE: TableDefinition<&str, u128> = TableDefinition::new("daily_spent_hive");
const TOKEN_DAILY_SPENT_HIVE: TableDefinition<&str, u128> =
    TableDefinition::new("token_daily_spent_hive");
const TOKEN_STATE: TableDefinition<&str, &str> = TableDefinition::new("token_state");
const LIMIT_BIDS: TableDefinition<u64, &str> = TableDefinition::new("limit_bids");
const META_U64: TableDefinition<&str, u64> = TableDefinition::new("meta_u64");
const USED_NONCES: TableDefinition<&str, u64> = TableDefinition::new("used_nonces");
const FUNDED_TRANSFERS: TableDefinition<&str, u128> = TableDefinition::new("funded_transfers");
const PROCESSED_ASK_FILLS: TableDefinition<u64, u128> = TableDefinition::new("processed_ask_fills");
const REFUNDED_FILLS: TableDefinition<u64, &str> = TableDefinition::new("refunded_fills");
// Keyed by the L1 transfer (`"{tx_id}:{op_index}"`), which every node reports identically. The two
// event-id tables above are read-only history from earlier releases.
const REFUNDED_FILLS_BY_TX: TableDefinition<&str, &str> =
    TableDefinition::new("refunded_fills_by_tx");
const PROCESSED_ASK_FILLS_BY_TX: TableDefinition<&str, u128> =
    TableDefinition::new("processed_ask_fills_by_tx");
const PROFIT_SPLITS: TableDefinition<u64, &str> = TableDefinition::new("profit_splits");
const META_STR: TableDefinition<&str, &str> = TableDefinition::new("meta_str");

/// A `pending:*` marker older than this is left alone: recent account history may no longer cover it.
pub const PENDING_RECONCILE_MAX_AGE_SECS: u64 = 3_600;

/// Whether a `pending:<unix>[:...]` marker is old enough that a transaction signed for it has
/// expired on chain, and recent enough to be checked against account history.
pub fn pending_ready(marker: &str, now_unix: u64) -> bool {
    pending_since(marker).is_some_and(|since| in_reconcile_window(since, now_unix))
}

/// When a `pending:<unix>[:...]` marker was written.
pub fn pending_since(marker: &str) -> Option<u64> {
    marker
        .strip_prefix("pending:")?
        .split(':')
        .next()?
        .parse()
        .ok()
}

fn in_reconcile_window(since_unix: u64, now_unix: u64) -> bool {
    (since_unix.saturating_add(crate::hive_tx::PENDING_SETTLE_SECS)
        ..=since_unix.saturating_add(PENDING_RECONCILE_MAX_AGE_SECS))
        .contains(&now_unix)
}

/// `pending:*` marker for an intent fill, carrying what `release_pending_intent_fill` needs.
pub fn intent_pending_marker(
    now_unix: u64,
    utc_date: &str,
    token: &str,
    hive_spent_raw: u128,
    budget_charged: bool,
    seller: &str,
) -> String {
    format!(
        "pending:{now_unix}:{utc_date}:{token}:{hive_spent_raw}:{}:{seller}",
        u8::from(budget_charged)
    )
}

/// A pre-committed intent fill whose L1 transfer is not confirmed yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingIntentFill {
    pub intent_id: u64,
    pub since_unix: u64,
    pub utc_date: String,
    pub token: String,
    pub hive_spent_raw: u128,
    /// Whether the fill was added to the token's `net_hive_spent_raw`.
    pub budget_charged: bool,
    pub seller: String,
}

impl PendingIntentFill {
    /// See [`pending_ready`].
    pub fn ready(&self, now_unix: u64) -> bool {
        in_reconcile_window(self.since_unix, now_unix)
    }

    fn parse(intent_id: u64, marker: &str) -> Option<Self> {
        let parts: Vec<&str> = marker.split(':').collect();
        let ["pending", since, utc_date, token, hive, charged, seller] = parts[..] else {
            return None;
        };
        Some(Self {
            intent_id,
            since_unix: since.parse().ok()?,
            utc_date: utc_date.to_string(),
            token: token.to_string(),
            hive_spent_raw: hive.parse().ok()?,
            budget_charged: charged == "1",
            seller: seller.to_string(),
        })
    }
}

const KEY_NEXT_BID_ID: &str = "next_bid_id";
const KEY_LAST_BUYBACK_UNIX: &str = "last_buyback_unix";
const KEY_LAST_DIST_BLOCK: &str = "last_dist_ok_block";
const KEY_NEXT_PROFIT_SPLIT_ID: &str = "next_profit_split_id";
const KEY_LAST_PROFIT_SPLIT_UNIX: &str = "last_profit_split_unix";
const KEY_PENDING_PROFIT_SPLIT: &str = "pending_profit_split";

/// Per-token allocation in one atomic 3-way MM profit split sweep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenProfitAllocation {
    pub token: String,
    pub settled_profit_raw: u128,
    pub compound_raw: u128,
    pub buyback_raw: u128,
    pub operator_raw: u128,
}

/// Pre-committed MM profit split awaiting L1 transfer confirmation (crash-safe anti-double-send).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingProfitSplit {
    pub sweep_id: u64,
    pub since_unix: u64,
    pub prev_last_split_unix: u64,
    pub check_to: String,
    pub buyback_total_raw: u128,
    pub operator_total_raw: u128,
    pub allocations: Vec<TokenProfitAllocation>,
}

impl PendingProfitSplit {
    /// Ready for reconciliation once the signed tx has expired on chain (`PENDING_SETTLE_SECS`).
    /// Unlike per-intent markers, has no upper age cap so a >1h outage cannot permanently deadlock
    /// future profit splits (`history_reaches_back` still fails closed as `Unknown` if history
    /// no longer covers `since_unix`).
    pub fn ready(&self, now_unix: u64) -> bool {
        now_unix >= self.since_unix.saturating_add(crate::hive_tx::PENDING_SETTLE_SECS)
    }
}

/// A resting Limit Buy order (either operator Keychain-signed or strategy-generated).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LimitBidRecord {
    pub bid_id: u64,
    pub token: String,
    pub token_precision: u8,
    pub total_tokens_raw: u128,
    pub remaining_tokens_raw: u128,
    pub total_hive_raw: u128,
    pub remaining_hive_raw: u128,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
}

/// Rolling flow event for velocity / circuit-breaker tracking (persisted per token).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowSample {
    pub ts_unix: u64,
    /// `true` = user sold tokens to our bot (we spent HIVE); `false` = user bought from our ask ladder.
    pub is_sell_into_bot: bool,
    pub hive_raw: u128,
}

/// Isolated per-token state persisted in `redb`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenMarketState {
    /// Current fair mid price in HIVE per whole token.
    pub fair_price_hive: f64,
    /// Cumulative HIVE spent buying this token (net of ask-ladder replenishments).
    pub net_hive_spent_raw: u128,
    /// Cumulative extra HIVE deposited to this market via `mm:fund:<SYMBOL>` transfers.
    #[serde(default)]
    pub extra_hive_budget_raw: u128,
    /// Timestamp until which buys are paused if the 15-min velocity circuit breaker tripped.
    pub circuit_breaker_until_unix: u64,
    /// Rolling recent fills (pruned to last 1 hour).
    #[serde(default)]
    pub recent_flows: Vec<FlowSample>,
    /// Rolling 7-day `(ts_unix, total_delegated_vests)` snapshots to block 1-block flash HP delegation spikes.
    #[serde(default)]
    pub hp_vests_samples: Vec<(u64, u128)>,
    /// Synced block at which market candles last moved `fair_price_hive`.
    #[serde(default)]
    pub fair_stepped_block: u64,
    /// Unsettled realized spread profit (raw HIVE) from ask fills exceeding `net_hive_spent_raw`.
    #[serde(default)]
    pub pending_profit_hive_raw: u128,
    /// Cumulative realized profit (raw HIVE) compounded into this token's `extra_hive_budget_raw`.
    #[serde(default)]
    pub compounded_profit_hive_raw: u128,
    /// Cumulative realized profit (raw HIVE) swept externally (buyback + operator fee accounts).
    #[serde(default)]
    pub swept_profit_hive_raw: u128,
}

/// Crash-safe embedded `redb` anti-double-pay ledger, Limit Buy book & isolated per-token MM state.
pub struct MmLedger {
    db: Database,
}

/// Parameters for atomically recording a settled sell intent fill in `redb`.
pub struct IntentFillCommit<'a> {
    pub intent_id: u64,
    pub tx_id: &'a str,
    pub token: &'a str,
    pub utc_date: &'a str,
    pub hive_spent_raw: u128,
    pub custom_bid_consumptions: &'a [(u64, u128, u128)],
    pub updated_token_state: Option<&'a TokenMarketState>,
}

/// Snapshot captured during `begin_intent_fill_pending` so a definitive pre-send/rejected L1
/// broadcast can atomically restore exact pre-broadcast state without losing or double-counting spend.
#[derive(Debug, Clone)]
pub struct IntentFillRollbackSnapshot {
    pub intent_id: u64,
    pub token: String,
    pub utc_date: String,
    pub hive_spent_raw: u128,
    pub prev_limit_bids: Vec<(u64, Option<String>)>,
    pub prev_token_state: Option<Option<String>>,
}

impl MmLedger {
    pub fn open(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("failed to create MM state dir {}", dir.display()))?;
        let db_path = dir.join("hivedex_mm.redb");
        let db = Database::create(&db_path)
            .with_context(|| format!("failed to open MM ledger {}", db_path.display()))?;
        let w = db.begin_write()?;
        {
            let _ = w.open_table(PAID_INTENTS)?;
            let _ = w.open_table(PAID_BUYBACK_CLAIMS)?;
            let _ = w.open_table(DAILY_SPENT_HIVE)?;
            let _ = w.open_table(TOKEN_DAILY_SPENT_HIVE)?;
            let _ = w.open_table(TOKEN_STATE)?;
            let _ = w.open_table(LIMIT_BIDS)?;
            let _ = w.open_table(META_U64)?;
            let _ = w.open_table(USED_NONCES)?;
            let _ = w.open_table(FUNDED_TRANSFERS)?;
            let _ = w.open_table(PROCESSED_ASK_FILLS)?;
            let _ = w.open_table(REFUNDED_FILLS)?;
            let _ = w.open_table(REFUNDED_FILLS_BY_TX)?;
            let _ = w.open_table(PROCESSED_ASK_FILLS_BY_TX)?;
            let _ = w.open_table(PROFIT_SPLITS)?;
            let _ = w.open_table(META_STR)?;
        }
        w.commit()?;
        Ok(Self { db })
    }

    pub fn is_intent_paid(&self, intent_id: u64) -> Result<bool> {
        let r = self.db.begin_read()?;
        let t = r.open_table(PAID_INTENTS)?;
        Ok(t.get(intent_id)?.is_some())
    }

    /// Refund marker (`pending:<unix>` or the refund's tx id) for the unmatched fill transfer
    /// `tx_key`, falling back to a marker an earlier release stored under `legacy_event_id`.
    pub fn fill_refund_marker(&self, tx_key: &str, legacy_event_id: u64) -> Result<Option<String>> {
        let r = self.db.begin_read()?;
        if let Some(v) = r.open_table(REFUNDED_FILLS_BY_TX)?.get(tx_key)? {
            return Ok(Some(v.value().to_string()));
        }
        Ok(r.open_table(REFUNDED_FILLS)?
            .get(legacy_event_id)?
            .map(|v| v.value().to_string()))
    }

    /// Pre-commit an unmatched fill refund as pending BEFORE broadcasting L1 HIVE (prevents double-refund on crash).
    pub fn mark_fill_refund_pending(&self, tx_key: &str, now_unix: u64) -> Result<()> {
        let w = self.db.begin_write()?;
        {
            let mut t = w.open_table(REFUNDED_FILLS_BY_TX)?;
            let val = format!("pending:{now_unix}");
            t.insert(tx_key, val.as_str())?;
        }
        w.commit()?;
        Ok(())
    }

    pub fn mark_fill_refund_sent(&self, tx_key: &str, tx_id: &str) -> Result<()> {
        let w = self.db.begin_write()?;
        {
            let mut t = w.open_table(REFUNDED_FILLS_BY_TX)?;
            t.insert(tx_key, tx_id)?;
        }
        w.commit()?;
        Ok(())
    }

    /// Clear a pre-committed `pending:*` refund marker when nothing was signed for it.
    /// Never removes a confirmed transaction ID.
    pub fn clear_fill_refund_pending(&self, tx_key: &str) -> Result<()> {
        let w = self.db.begin_write()?;
        {
            let mut t = w.open_table(REFUNDED_FILLS_BY_TX)?;
            let is_pending = t
                .get(tx_key)?
                .is_some_and(|v| v.value().starts_with("pending:"));
            if is_pending {
                t.remove(tx_key)?;
            }
        }
        w.commit()?;
        Ok(())
    }

    /// Pre-commit an intent as pending BEFORE broadcasting native L1 HIVE (test helper; production
    /// callers use `begin_intent_fill_pending` so caps/budget/bids commit atomically).
    #[cfg(test)]
    pub fn mark_intent_pending(&self, intent_id: u64, now_unix: u64) -> Result<()> {
        let w = self.db.begin_write()?;
        {
            let mut t = w.open_table(PAID_INTENTS)?;
            let val = format!("pending:{now_unix}");
            t.insert(intent_id, val.as_str())?;
        }
        w.commit()?;
        Ok(())
    }

    /// Pre-commit a buyback claim as pending BEFORE broadcasting native L1 HIVE (test helper).
    #[cfg(test)]
    pub fn mark_buyback_claim_pending(&self, claim_id: u64, now_unix: u64) -> Result<()> {
        let w = self.db.begin_write()?;
        {
            let mut t = w.open_table(PAID_BUYBACK_CLAIMS)?;
            let val = format!("pending:{now_unix}");
            t.insert(claim_id, val.as_str())?;
        }
        w.commit()?;
        Ok(())
    }

    pub fn last_distribution_block(&self) -> Result<u64> {
        let r = self.db.begin_read()?;
        let t = r.open_table(META_U64)?;
        Ok(t.get(KEY_LAST_DIST_BLOCK)?.map(|v| v.value()).unwrap_or(0))
    }

    pub fn set_last_distribution_block(&self, block_num: u64) -> Result<()> {
        let w = self.db.begin_write()?;
        {
            let mut t = w.open_table(META_U64)?;
            t.insert(KEY_LAST_DIST_BLOCK, block_num)?;
        }
        w.commit()?;
        Ok(())
    }

    pub fn last_ask_reconcile_block(&self, token: &str) -> Result<u64> {
        let r = self.db.begin_read()?;
        let t = r.open_table(META_U64)?;
        let key = format!("last_ask_reconcile:{token}");
        Ok(t.get(key.as_str())?.map(|v| v.value()).unwrap_or(0))
    }

    pub fn set_last_ask_reconcile_block(&self, token: &str, block_num: u64) -> Result<()> {
        let w = self.db.begin_write()?;
        {
            let mut t = w.open_table(META_U64)?;
            let key = format!("last_ask_reconcile:{token}");
            t.insert(key.as_str(), block_num)?;
        }
        w.commit()?;
        Ok(())
    }

    pub fn daily_spent_hive(&self, utc_date: &str) -> Result<u128> {
        let r = self.db.begin_read()?;
        let t = r.open_table(DAILY_SPENT_HIVE)?;
        Ok(t.get(utc_date)?.map(|v| v.value()).unwrap_or(0))
    }

    /// HIVE committed to TWAP buyback claims (claim amount + lock fee) on `utc_date`.
    /// Kept under a `buyback:` key so it never mixes with the MM intent-fill daily total.
    pub fn buyback_daily_spent_hive(&self, utc_date: &str) -> Result<u128> {
        self.daily_spent_hive(&format!("buyback:{utc_date}"))
    }

    /// Atomically pre-commit the buyback cooldown timestamp AND daily HIVE commitment BEFORE
    /// broadcasting `hivedex:claim:...` so a crash or `BroadcastOutcomeUnknown` never loses spend.
    pub fn begin_buyback_claim_open_pending(
        &self,
        utc_date: &str,
        now_unix: u64,
        commit_hive_raw: u128,
    ) -> Result<()> {
        let key = format!("buyback:{utc_date}");
        let w = self.db.begin_write()?;
        {
            let mut meta = w.open_table(META_U64)?;
            meta.insert(KEY_LAST_BUYBACK_UNIX, now_unix)?;
            let mut daily = w.open_table(DAILY_SPENT_HIVE)?;
            let prev = daily.get(key.as_str())?.map(|v| v.value()).unwrap_or(0);
            daily.insert(key.as_str(), prev.saturating_add(commit_hive_raw))?;
        }
        w.commit()?;
        Ok(())
    }

    /// Roll back a pre-committed buyback daily spend ONLY after a definitive non-send rejection
    /// (keeps `last_buyback_unix` intact so failed claims are not retried every 3s).
    pub fn rollback_buyback_spend(&self, utc_date: &str, commit_hive_raw: u128) -> Result<()> {
        let key = format!("buyback:{utc_date}");
        let w = self.db.begin_write()?;
        {
            let mut daily = w.open_table(DAILY_SPENT_HIVE)?;
            let prev = daily.get(key.as_str())?.map(|v| v.value()).unwrap_or(0);
            daily.insert(key.as_str(), prev.saturating_sub(commit_hive_raw))?;
        }
        w.commit()?;
        Ok(())
    }

    pub fn token_daily_spent_hive(&self, token: &str, utc_date: &str) -> Result<u128> {
        let key = format!("{token}:{utc_date}");
        let r = self.db.begin_read()?;
        let t = r.open_table(TOKEN_DAILY_SPENT_HIVE)?;
        Ok(t.get(key.as_str())?.map(|v| v.value()).unwrap_or(0))
    }

    /// Read-only lookup of per-token state (returns `None` if not yet initialized; never writes).
    pub fn get_token_state(&self, token: &str) -> Result<Option<TokenMarketState>> {
        let r = self.db.begin_read()?;
        let t = r.open_table(TOKEN_STATE)?;
        if let Some(v) = t.get(token)? {
            if let Ok(st) = serde_json::from_str::<TokenMarketState>(v.value()) {
                if st.fair_price_hive > 0.0 {
                    return Ok(Some(st));
                }
            }
        }
        Ok(None)
    }

    /// Load isolated per-token state, initializing with `initial_price_hive` on first sight.
    pub fn load_or_init_token_state(
        &self,
        token: &str,
        initial_price_hive: f64,
    ) -> Result<TokenMarketState> {
        let r = self.db.begin_read()?;
        let t = r.open_table(TOKEN_STATE)?;
        if let Some(v) = t.get(token)? {
            if let Ok(st) = serde_json::from_str::<TokenMarketState>(v.value()) {
                if st.fair_price_hive > 0.0 {
                    return Ok(st);
                }
            }
        }
        drop(t);
        drop(r);

        let fresh = TokenMarketState {
            fair_price_hive: initial_price_hive,
            net_hive_spent_raw: 0,
            extra_hive_budget_raw: 0,
            circuit_breaker_until_unix: 0,
            recent_flows: Vec::new(),
            hp_vests_samples: Vec::new(),
            fair_stepped_block: 0,
            pending_profit_hive_raw: 0,
            compounded_profit_hive_raw: 0,
            swept_profit_hive_raw: 0,
        };
        self.save_token_state(token, &fresh)?;
        Ok(fresh)
    }

    pub fn save_token_state(&self, token: &str, st: &TokenMarketState) -> Result<()> {
        let encoded = serde_json::to_string(st)?;
        let w = self.db.begin_write()?;
        {
            let mut t = w.open_table(TOKEN_STATE)?;
            t.insert(token, encoded.as_str())?;
        }
        w.commit()?;
        Ok(())
    }

    /// Atomically credit an incoming `mm:fund:<TOKEN>` HIVE deposit exactly once (idempotent on `dedupe_key`).
    /// Returns `Some(new_extra_hive_budget_raw)` when newly credited, or `None` if already processed.
    pub fn credit_market_funding(
        &self,
        dedupe_key: &str,
        token: &str,
        hive_raw: u128,
        fallback_initial_price: f64,
    ) -> Result<Option<u128>> {
        if hive_raw == 0 {
            return Ok(None);
        }
        let w = self.db.begin_write()?;
        let new_extra = {
            let mut funded = w.open_table(FUNDED_TRANSFERS)?;
            if funded.get(dedupe_key)?.is_some() {
                return Ok(None);
            }
            funded.insert(dedupe_key, hive_raw)?;

            let mut ts = w.open_table(TOKEN_STATE)?;
            let existing = ts
                .get(token)?
                .and_then(|v| serde_json::from_str::<TokenMarketState>(v.value()).ok())
                .filter(|s| s.fair_price_hive > 0.0);
            let mut st = existing.unwrap_or(TokenMarketState {
                fair_price_hive: fallback_initial_price.max(1e-9),
                net_hive_spent_raw: 0,
                extra_hive_budget_raw: 0,
                circuit_breaker_until_unix: 0,
                recent_flows: Vec::new(),
                hp_vests_samples: Vec::new(),
                fair_stepped_block: 0,
                pending_profit_hive_raw: 0,
                compounded_profit_hive_raw: 0,
                swept_profit_hive_raw: 0,
            });
            st.extra_hive_budget_raw = st.extra_hive_budget_raw.saturating_add(hive_raw);
            let encoded = serde_json::to_string(&st)?;
            ts.insert(token, encoded.as_str())?;
            st.extra_hive_budget_raw
        };
        w.commit()?;
        Ok(Some(new_extra))
    }

    /// Atomically replenish `net_hive_spent_raw` from an ask-ladder sale (`order.filled`), once per
    /// L1 transfer `tx_key`. Returns `true` if newly applied, `false` if already processed (also
    /// under `legacy_event_id` by an earlier release).
    pub fn credit_ask_fill_proceeds(
        &self,
        tx_key: &str,
        legacy_event_id: u64,
        token: &str,
        hive_raw: u128,
        fallback_initial_price: f64,
    ) -> Result<bool> {
        if hive_raw == 0 {
            return Ok(false);
        }
        let w = self.db.begin_write()?;
        {
            let mut fills = w.open_table(PROCESSED_ASK_FILLS_BY_TX)?;
            if fills.get(tx_key)?.is_some()
                || w.open_table(PROCESSED_ASK_FILLS)?.get(legacy_event_id)?.is_some()
            {
                return Ok(false);
            }
            fills.insert(tx_key, hive_raw)?;

            let mut ts = w.open_table(TOKEN_STATE)?;
            let existing = ts
                .get(token)?
                .and_then(|v| serde_json::from_str::<TokenMarketState>(v.value()).ok())
                .filter(|s| s.fair_price_hive > 0.0);
            let mut st = existing.unwrap_or(TokenMarketState {
                fair_price_hive: fallback_initial_price.max(1e-9),
                net_hive_spent_raw: 0,
                extra_hive_budget_raw: 0,
                circuit_breaker_until_unix: 0,
                recent_flows: Vec::new(),
                hp_vests_samples: Vec::new(),
                fair_stepped_block: 0,
                pending_profit_hive_raw: 0,
                compounded_profit_hive_raw: 0,
                swept_profit_hive_raw: 0,
            });
            let profit_raw = hive_raw.saturating_sub(st.net_hive_spent_raw);
            st.net_hive_spent_raw = st.net_hive_spent_raw.saturating_sub(hive_raw);
            if profit_raw > 0 {
                st.pending_profit_hive_raw = st.pending_profit_hive_raw.saturating_add(profit_raw);
            }
            let encoded = serde_json::to_string(&st)?;
            ts.insert(token, encoded.as_str())?;
        }
        w.commit()?;
        Ok(true)
    }

    /// Atomically pre-commit a pending intent fill (`pending:<now>`) TOGETHER with global & per-token
    /// daily spend, custom Limit Bid consumptions, and updated per-token budget/flow/circuit-breaker
    /// state BEFORE broadcasting native L1 HIVE. Returns a snapshot for exact rollback on definitive
    /// non-send rejection (never rolled back on `BroadcastOutcomeUnknown` or crash).
    pub fn begin_intent_fill_pending(
        &self,
        commit: &IntentFillCommit<'_>,
    ) -> Result<IntentFillRollbackSnapshot> {
        anyhow::ensure!(
            commit.tx_id.starts_with("pending:"),
            "begin_intent_fill_pending requires a pending:* marker"
        );
        let tok_day_key = format!("{}:{}", commit.token, commit.utc_date);
        let mut prev_limit_bids = Vec::with_capacity(commit.custom_bid_consumptions.len());
        let mut prev_token_state = None;

        let w = self.db.begin_write()?;
        {
            let mut paid = w.open_table(PAID_INTENTS)?;
            paid.insert(commit.intent_id, commit.tx_id)?;

            let mut daily = w.open_table(DAILY_SPENT_HIVE)?;
            let prev = daily.get(commit.utc_date)?.map(|v| v.value()).unwrap_or(0);
            daily.insert(commit.utc_date, prev.saturating_add(commit.hive_spent_raw))?;

            let mut tok_daily = w.open_table(TOKEN_DAILY_SPENT_HIVE)?;
            let prev_tok = tok_daily
                .get(tok_day_key.as_str())?
                .map(|v| v.value())
                .unwrap_or(0);
            tok_daily.insert(
                tok_day_key.as_str(),
                prev_tok.saturating_add(commit.hive_spent_raw),
            )?;

            if !commit.custom_bid_consumptions.is_empty() {
                let mut bids = w.open_table(LIMIT_BIDS)?;
                for &(bid_id, tok_taken, hive_taken) in commit.custom_bid_consumptions {
                    let existing_json = bids.get(bid_id)?.map(|v| v.value().to_string());
                    prev_limit_bids.push((bid_id, existing_json.clone()));
                    if let Some(raw_json) = existing_json {
                        if let Ok(mut rec) = serde_json::from_str::<LimitBidRecord>(&raw_json) {
                            rec.remaining_tokens_raw =
                                rec.remaining_tokens_raw.saturating_sub(tok_taken);
                            rec.remaining_hive_raw =
                                rec.remaining_hive_raw.saturating_sub(hive_taken);
                            if rec.remaining_tokens_raw == 0 || rec.remaining_hive_raw < 100 {
                                bids.remove(bid_id)?;
                            } else {
                                let updated = serde_json::to_string(&rec)?;
                                bids.insert(bid_id, updated.as_str())?;
                            }
                        }
                    }
                }
            }

            if let Some(st) = commit.updated_token_state {
                let mut ts = w.open_table(TOKEN_STATE)?;
                let existing_ts = ts.get(commit.token)?.map(|v| v.value().to_string());
                prev_token_state = Some(existing_ts);
                let encoded = serde_json::to_string(st)?;
                ts.insert(commit.token, encoded.as_str())?;
            }
        }
        w.commit()?;

        Ok(IntentFillRollbackSnapshot {
            intent_id: commit.intent_id,
            token: commit.token.to_string(),
            utc_date: commit.utc_date.to_string(),
            hive_spent_raw: commit.hive_spent_raw,
            prev_limit_bids,
            prev_token_state,
        })
    }

    /// Upgrade a pre-committed `pending:*` intent fill record to its confirmed L1 `tx_id` without
    /// double-counting spend/budget/bid mutations.
    pub fn finalize_intent_fill(&self, intent_id: u64, tx_id: &str) -> Result<()> {
        let w = self.db.begin_write()?;
        {
            let mut paid = w.open_table(PAID_INTENTS)?;
            paid.insert(intent_id, tx_id)?;
        }
        w.commit()?;
        Ok(())
    }

    /// Atomically roll back a pre-committed `pending:*` intent fill (marker, global/per-token daily
    /// spend, custom Limit Bids, and per-token state) ONLY on definitive pre-send/rejected errors.
    /// Refuses to roll back an already-finalized transaction ID.
    pub fn rollback_intent_fill_pending(
        &self,
        snap: &IntentFillRollbackSnapshot,
    ) -> Result<bool> {
        let tok_day_key = format!("{}:{}", snap.token, snap.utc_date);
        let w = self.db.begin_write()?;
        let rolled_back = {
            let mut paid = w.open_table(PAID_INTENTS)?;
            let is_pending = paid
                .get(snap.intent_id)?
                .is_some_and(|v| v.value().starts_with("pending:"));
            if !is_pending {
                false
            } else {
                paid.remove(snap.intent_id)?;

                let mut daily = w.open_table(DAILY_SPENT_HIVE)?;
                let prev = daily.get(snap.utc_date.as_str())?.map(|v| v.value()).unwrap_or(0);
                daily.insert(snap.utc_date.as_str(), prev.saturating_sub(snap.hive_spent_raw))?;

                let mut tok_daily = w.open_table(TOKEN_DAILY_SPENT_HIVE)?;
                let prev_tok = tok_daily
                    .get(tok_day_key.as_str())?
                    .map(|v| v.value())
                    .unwrap_or(0);
                tok_daily.insert(
                    tok_day_key.as_str(),
                    prev_tok.saturating_sub(snap.hive_spent_raw),
                )?;

                if !snap.prev_limit_bids.is_empty() {
                    let mut bids = w.open_table(LIMIT_BIDS)?;
                    for (bid_id, prev_opt) in snap.prev_limit_bids.iter().rev() {
                        match prev_opt {
                            Some(raw) => {
                                bids.insert(*bid_id, raw.as_str())?;
                            }
                            None => {
                                bids.remove(*bid_id)?;
                            }
                        }
                    }
                }

                if let Some(prev_ts_opt) = &snap.prev_token_state {
                    let mut ts = w.open_table(TOKEN_STATE)?;
                    match prev_ts_opt {
                        Some(raw) => {
                            ts.insert(snap.token.as_str(), raw.as_str())?;
                        }
                        None => {
                            ts.remove(snap.token.as_str())?;
                        }
                    }
                }
                true
            }
        };
        w.commit()?;
        Ok(rolled_back)
    }

    /// Pre-committed intent fills still marked `pending:*`, newest first, among the most recent
    /// 2,000 intents this bot has paid.
    pub fn pending_intent_fills(&self) -> Result<Vec<PendingIntentFill>> {
        let r = self.db.begin_read()?;
        let t = r.open_table(PAID_INTENTS)?;
        let mut out = Vec::new();
        for item in t.iter()?.rev().take(2_000) {
            let (k, v) = item?;
            if let Some(p) = PendingIntentFill::parse(k.value(), v.value()) {
                out.push(p);
            }
        }
        Ok(out)
    }

    /// Atomically undo a pre-committed intent fill whose transfer can no longer land: drop the marker
    /// and subtract its HIVE from the daily totals and, if it was charged, the token budget. Later
    /// state is kept as is. Returns `false` (and changes nothing) unless the marker is still pending.
    pub fn release_pending_intent_fill(&self, p: &PendingIntentFill) -> Result<bool> {
        let tok_day_key = format!("{}:{}", p.token, p.utc_date);
        let w = self.db.begin_write()?;
        let released = {
            let mut paid = w.open_table(PAID_INTENTS)?;
            let is_pending = paid
                .get(p.intent_id)?
                .is_some_and(|v| v.value().starts_with("pending:"));
            if is_pending {
                paid.remove(p.intent_id)?;

                let mut daily = w.open_table(DAILY_SPENT_HIVE)?;
                let prev = daily.get(p.utc_date.as_str())?.map(|v| v.value()).unwrap_or(0);
                daily.insert(p.utc_date.as_str(), prev.saturating_sub(p.hive_spent_raw))?;

                let mut tok_daily = w.open_table(TOKEN_DAILY_SPENT_HIVE)?;
                let prev_tok = tok_daily
                    .get(tok_day_key.as_str())?
                    .map(|v| v.value())
                    .unwrap_or(0);
                tok_daily.insert(tok_day_key.as_str(), prev_tok.saturating_sub(p.hive_spent_raw))?;

                if p.budget_charged {
                    let mut ts = w.open_table(TOKEN_STATE)?;
                    let existing = ts
                        .get(p.token.as_str())?
                        .and_then(|v| serde_json::from_str::<TokenMarketState>(v.value()).ok());
                    if let Some(mut st) = existing {
                        st.net_hive_spent_raw = st.net_hive_spent_raw.saturating_sub(p.hive_spent_raw);
                        let encoded = serde_json::to_string(&st)?;
                        ts.insert(p.token.as_str(), encoded.as_str())?;
                    }
                }
            }
            is_pending
        };
        w.commit()?;
        Ok(released)
    }

    /// Atomically record an intent fill (global + per-token daily spend, custom bid consumptions, and updated token state).
    pub fn record_intent_fill_atomic(&self, commit: &IntentFillCommit<'_>) -> Result<()> {
        let tok_day_key = format!("{}:{}", commit.token, commit.utc_date);
        let w = self.db.begin_write()?;
        {
            let mut paid = w.open_table(PAID_INTENTS)?;
            paid.insert(commit.intent_id, commit.tx_id)?;

            let mut daily = w.open_table(DAILY_SPENT_HIVE)?;
            let prev = daily.get(commit.utc_date)?.map(|v| v.value()).unwrap_or(0);
            daily.insert(commit.utc_date, prev.saturating_add(commit.hive_spent_raw))?;

            let mut tok_daily = w.open_table(TOKEN_DAILY_SPENT_HIVE)?;
            let prev_tok = tok_daily
                .get(tok_day_key.as_str())?
                .map(|v| v.value())
                .unwrap_or(0);
            tok_daily.insert(
                tok_day_key.as_str(),
                prev_tok.saturating_add(commit.hive_spent_raw),
            )?;

            if !commit.custom_bid_consumptions.is_empty() {
                let mut bids = w.open_table(LIMIT_BIDS)?;
                for &(bid_id, tok_taken, hive_taken) in commit.custom_bid_consumptions {
                    let existing_json = bids.get(bid_id)?.map(|v| v.value().to_string());
                    if let Some(raw_json) = existing_json {
                        if let Ok(mut rec) = serde_json::from_str::<LimitBidRecord>(&raw_json) {
                            rec.remaining_tokens_raw =
                                rec.remaining_tokens_raw.saturating_sub(tok_taken);
                            rec.remaining_hive_raw =
                                rec.remaining_hive_raw.saturating_sub(hive_taken);
                            if rec.remaining_tokens_raw == 0 || rec.remaining_hive_raw < 100 {
                                bids.remove(bid_id)?;
                            } else {
                                let updated = serde_json::to_string(&rec)?;
                                bids.insert(bid_id, updated.as_str())?;
                            }
                        }
                    }
                }
            }

            if let Some(st) = commit.updated_token_state {
                let encoded = serde_json::to_string(st)?;
                let mut ts = w.open_table(TOKEN_STATE)?;
                ts.insert(commit.token, encoded.as_str())?;
            }
        }
        w.commit()?;
        Ok(())
    }

    /// Record an already-paid intent discovered in Hive L1 history (test helper; production callers
    /// use `record_intent_fill_atomic` so daily caps, budget/flow/CB, and custom bids are accounted).
    #[cfg(test)]
    pub fn mark_intent_paid_existing(&self, intent_id: u64, tx_id: &str) -> Result<()> {
        let w = self.db.begin_write()?;
        {
            let mut paid = w.open_table(PAID_INTENTS)?;
            paid.insert(intent_id, tx_id)?;
        }
        w.commit()?;
        Ok(())
    }

    /// Clear a pre-committed `pending:*` intent marker after a definitive pre-send/rejected error (test helper).
    #[cfg(test)]
    pub fn clear_intent_pending(&self, intent_id: u64) -> Result<()> {
        let w = self.db.begin_write()?;
        {
            let mut paid = w.open_table(PAID_INTENTS)?;
            let is_pending = paid
                .get(intent_id)?
                .is_some_and(|v| v.value().starts_with("pending:"));
            if is_pending {
                paid.remove(intent_id)?;
            }
        }
        w.commit()?;
        Ok(())
    }

    pub fn is_buyback_claim_paid(&self, claim_id: u64) -> Result<bool> {
        let r = self.db.begin_read()?;
        let t = r.open_table(PAID_BUYBACK_CLAIMS)?;
        Ok(t.get(claim_id)?.is_some())
    }

    /// Pre-commit a buyback claim payment as `pending:*` AND ensure today's buyback daily spend
    /// reflects at least `expected_hive_raw` (no-op when Step D already committed `commit_hive`).
    /// Returns the extra delta added to `buyback:{utc_date}` so definitive non-send rollback is exact.
    pub fn mark_buyback_claim_pending_with_spend_floor(
        &self,
        claim_id: u64,
        utc_date: &str,
        now_unix: u64,
        expected_hive_raw: u128,
    ) -> Result<u128> {
        let key = format!("buyback:{utc_date}");
        let w = self.db.begin_write()?;
        let added_delta = {
            let mut t = w.open_table(PAID_BUYBACK_CLAIMS)?;
            let val = format!("pending:{now_unix}");
            t.insert(claim_id, val.as_str())?;

            let mut daily = w.open_table(DAILY_SPENT_HIVE)?;
            let prev = daily.get(key.as_str())?.map(|v| v.value()).unwrap_or(0);
            if prev < expected_hive_raw {
                daily.insert(key.as_str(), expected_hive_raw)?;
                expected_hive_raw - prev
            } else {
                0
            }
        };
        w.commit()?;
        Ok(added_delta)
    }

    /// Atomically roll back a pre-committed `pending:*` buyback claim marker (and any floor delta
    /// added during pre-commit) ONLY after a definitive non-send rejection.
    pub fn rollback_buyback_claim_pending(
        &self,
        claim_id: u64,
        utc_date: &str,
        added_spend_raw: u128,
    ) -> Result<bool> {
        let key = format!("buyback:{utc_date}");
        let w = self.db.begin_write()?;
        let rolled_back = {
            let mut t = w.open_table(PAID_BUYBACK_CLAIMS)?;
            let is_pending = t
                .get(claim_id)?
                .is_some_and(|v| v.value().starts_with("pending:"));
            if !is_pending {
                false
            } else {
                t.remove(claim_id)?;
                if added_spend_raw > 0 {
                    let mut daily = w.open_table(DAILY_SPENT_HIVE)?;
                    let prev = daily.get(key.as_str())?.map(|v| v.value()).unwrap_or(0);
                    daily.insert(key.as_str(), prev.saturating_sub(added_spend_raw))?;
                }
                true
            }
        };
        w.commit()?;
        Ok(rolled_back)
    }

    /// Atomically record an already-paid buyback claim discovered on Hive L1 history and ensure
    /// today's buyback daily spend is at least `expected_hive_raw`.
    pub fn mark_buyback_claim_paid_existing(
        &self,
        claim_id: u64,
        tx_id: &str,
        utc_date: &str,
        expected_hive_raw: u128,
    ) -> Result<()> {
        let key = format!("buyback:{utc_date}");
        let w = self.db.begin_write()?;
        {
            let mut t = w.open_table(PAID_BUYBACK_CLAIMS)?;
            t.insert(claim_id, tx_id)?;

            let mut daily = w.open_table(DAILY_SPENT_HIVE)?;
            let prev = daily.get(key.as_str())?.map(|v| v.value()).unwrap_or(0);
            if prev < expected_hive_raw {
                daily.insert(key.as_str(), expected_hive_raw)?;
            }
        }
        w.commit()?;
        Ok(())
    }

    pub fn mark_buyback_claim_paid(&self, claim_id: u64, tx_id: &str) -> Result<()> {
        let w = self.db.begin_write()?;
        {
            let mut t = w.open_table(PAID_BUYBACK_CLAIMS)?;
            t.insert(claim_id, tx_id)?;
        }
        w.commit()?;
        Ok(())
    }

    /// Clear a pre-committed `pending:*` buyback claim marker after a definitive pre-send/rejected error (test helper).
    #[cfg(test)]
    pub fn clear_buyback_claim_pending(&self, claim_id: u64) -> Result<()> {
        let w = self.db.begin_write()?;
        {
            let mut t = w.open_table(PAID_BUYBACK_CLAIMS)?;
            let is_pending = t
                .get(claim_id)?
                .is_some_and(|v| v.value().starts_with("pending:"));
            if is_pending {
                t.remove(claim_id)?;
            }
        }
        w.commit()?;
        Ok(())
    }

    pub fn last_buyback_unix(&self) -> Result<u64> {
        let r = self.db.begin_read()?;
        let t = r.open_table(META_U64)?;
        Ok(t.get(KEY_LAST_BUYBACK_UNIX)?.map(|v| v.value()).unwrap_or(0))
    }

    /// Replay-protection nonce check (rejects reused nonces and prunes nonces older than 10 min).
    pub fn check_and_record_nonce(&self, nonce: &str, now_unix: u64) -> Result<bool> {
        let w = self.db.begin_write()?;
        let accepted = {
            let mut nonces = w.open_table(USED_NONCES)?;
            if nonces.get(nonce)?.is_some() {
                false
            } else {
                let cutoff = now_unix.saturating_sub(600);
                let mut stale = Vec::new();
                for item in nonces.iter()? {
                    let (k, v) = item?;
                    if v.value() < cutoff {
                        stale.push(k.value().to_string());
                    }
                }
                for k in stale {
                    nonces.remove(k.as_str())?;
                }
                nonces.insert(nonce, now_unix)?;
                true
            }
        };
        w.commit()?;
        Ok(accepted)
    }

    pub fn insert_limit_bid(
        &self,
        token: String,
        token_precision: u8,
        total_tokens_raw: u128,
        total_hive_raw: u128,
        created_at_unix: u64,
        expires_at_unix: u64,
    ) -> Result<LimitBidRecord> {
        let w = self.db.begin_write()?;
        let rec = {
            let mut meta = w.open_table(META_U64)?;
            let next_id = meta.get(KEY_NEXT_BID_ID)?.map(|v| v.value()).unwrap_or(1);
            meta.insert(KEY_NEXT_BID_ID, next_id + 1)?;

            let rec = LimitBidRecord {
                bid_id: next_id,
                token,
                token_precision,
                total_tokens_raw,
                remaining_tokens_raw: total_tokens_raw,
                total_hive_raw,
                remaining_hive_raw: total_hive_raw,
                created_at_unix,
                expires_at_unix,
            };
            let encoded = serde_json::to_string(&rec)?;
            let mut bids = w.open_table(LIMIT_BIDS)?;
            bids.insert(next_id, encoded.as_str())?;
            rec
        };
        w.commit()?;
        Ok(rec)
    }

    pub fn list_open_limit_bids(
        &self,
        token_filter: Option<&str>,
        now_unix: u64,
    ) -> Result<Vec<LimitBidRecord>> {
        let r = self.db.begin_read()?;
        let t = r.open_table(LIMIT_BIDS)?;
        let mut out = Vec::new();
        for item in t.iter()? {
            let (_, val) = item?;
            if let Ok(rec) = serde_json::from_str::<LimitBidRecord>(val.value()) {
                if rec.expires_at_unix > now_unix
                    && rec.remaining_tokens_raw > 0
                    && rec.remaining_hive_raw >= 100
                    && token_filter.map_or(true, |sym| rec.token == sym)
                {
                    out.push(rec);
                }
            }
        }
        Ok(out)
    }

    pub fn delete_limit_bid(&self, bid_id: u64) -> Result<bool> {
        let w = self.db.begin_write()?;
        let existed = {
            let mut bids = w.open_table(LIMIT_BIDS)?;
            let found = bids.remove(bid_id)?.is_some();
            found
        };
        w.commit()?;
        Ok(existed)
    }

    pub fn last_profit_split_unix(&self) -> Result<u64> {
        let r = self.db.begin_read()?;
        let meta = r.open_table(META_U64)?;
        Ok(meta
            .get(KEY_LAST_PROFIT_SPLIT_UNIX)?
            .map(|v| v.value())
            .unwrap_or(0))
    }

    pub fn pending_profit_split(&self) -> Result<Option<PendingProfitSplit>> {
        let r = self.db.begin_read()?;
        let meta = r.open_table(META_STR)?;
        let Some(raw) = meta.get(KEY_PENDING_PROFIT_SPLIT)? else {
            return Ok(None);
        };
        let parsed: PendingProfitSplit = serde_json::from_str(raw.value())
            .context("corrupt pending_profit_split record in redb")?;
        Ok(Some(parsed))
    }

    /// Atomically apply per-token compounding + record a pending 3-way profit split BEFORE
    /// broadcasting external L1 HIVE transfers. Returns `Ok(None)` if a prior split is still pending.
    pub fn begin_profit_split_pending(
        &self,
        now_unix: u64,
        check_to: &str,
        allocations: &[TokenProfitAllocation],
        buyback_total_raw: u128,
        operator_total_raw: u128,
    ) -> Result<Option<PendingProfitSplit>> {
        anyhow::ensure!(!allocations.is_empty(), "empty profit split allocations");
        let w = self.db.begin_write()?;
        let pending = {
            let mut meta_str = w.open_table(META_STR)?;
            if meta_str.get(KEY_PENDING_PROFIT_SPLIT)?.is_some() {
                return Ok(None);
            }
            let mut meta_u64 = w.open_table(META_U64)?;
            let sweep_id = meta_u64
                .get(KEY_NEXT_PROFIT_SPLIT_ID)?
                .map(|v| v.value())
                .unwrap_or(1);
            let prev_last_split_unix = meta_u64
                .get(KEY_LAST_PROFIT_SPLIT_UNIX)?
                .map(|v| v.value())
                .unwrap_or(0);

            let mut ts = w.open_table(TOKEN_STATE)?;
            for alloc in allocations {
                if alloc.settled_profit_raw == 0 {
                    continue;
                }
                let raw_json = ts
                    .get(alloc.token.as_str())?
                    .map(|v| v.value().to_string())
                    .with_context(|| format!("missing token_state for {}", alloc.token))?;
                let mut st: TokenMarketState = serde_json::from_str(&raw_json)?;
                anyhow::ensure!(
                    st.pending_profit_hive_raw >= alloc.settled_profit_raw,
                    "pending profit for {} shrank below planned split ({} < {})",
                    alloc.token,
                    st.pending_profit_hive_raw,
                    alloc.settled_profit_raw
                );
                st.pending_profit_hive_raw = st
                    .pending_profit_hive_raw
                    .saturating_sub(alloc.settled_profit_raw);
                st.extra_hive_budget_raw = st
                    .extra_hive_budget_raw
                    .saturating_add(alloc.compound_raw);
                st.compounded_profit_hive_raw = st
                    .compounded_profit_hive_raw
                    .saturating_add(alloc.compound_raw);
                st.swept_profit_hive_raw = st
                    .swept_profit_hive_raw
                    .saturating_add(alloc.buyback_raw.saturating_add(alloc.operator_raw));
                let encoded = serde_json::to_string(&st)?;
                ts.insert(alloc.token.as_str(), encoded.as_str())?;
            }

            meta_u64.insert(KEY_NEXT_PROFIT_SPLIT_ID, sweep_id + 1)?;
            meta_u64.insert(KEY_LAST_PROFIT_SPLIT_UNIX, now_unix)?;

            let pending = PendingProfitSplit {
                sweep_id,
                since_unix: now_unix,
                prev_last_split_unix,
                check_to: check_to.to_string(),
                buyback_total_raw,
                operator_total_raw,
                allocations: allocations.to_vec(),
            };

            if buyback_total_raw.saturating_add(operator_total_raw) > 0 {
                let encoded = serde_json::to_string(&pending)?;
                meta_str.insert(KEY_PENDING_PROFIT_SPLIT, encoded.as_str())?;
            } else {
                let mut splits = w.open_table(PROFIT_SPLITS)?;
                splits.insert(sweep_id, "compound_only")?;
            }
            pending
        };
        w.commit()?;
        Ok(Some(pending))
    }

    pub fn complete_profit_split_pending(&self, sweep_id: u64, tx_id: &str) -> Result<()> {
        let w = self.db.begin_write()?;
        {
            let mut meta_str = w.open_table(META_STR)?;
            let matches = meta_str
                .get(KEY_PENDING_PROFIT_SPLIT)?
                .and_then(|v| serde_json::from_str::<PendingProfitSplit>(v.value()).ok())
                .is_some_and(|p| p.sweep_id == sweep_id);
            if matches {
                let _ = meta_str.remove(KEY_PENDING_PROFIT_SPLIT)?;
                let mut splits = w.open_table(PROFIT_SPLITS)?;
                splits.insert(sweep_id, tx_id)?;
            }
        }
        w.commit()?;
        Ok(())
    }

    /// Atomically roll back a pre-committed pending profit split when L1 broadcast definitely
    /// failed before landing on-chain.
    pub fn rollback_profit_split_pending(&self, sweep_id: u64) -> Result<bool> {
        let w = self.db.begin_write()?;
        let rolled_back = {
            let mut meta_str = w.open_table(META_STR)?;
            let pending = meta_str
                .get(KEY_PENDING_PROFIT_SPLIT)?
                .and_then(|v| serde_json::from_str::<PendingProfitSplit>(v.value()).ok());
            let Some(p) = pending.filter(|p| p.sweep_id == sweep_id) else {
                return Ok(false);
            };
            let mut ts = w.open_table(TOKEN_STATE)?;
            for alloc in &p.allocations {
                if alloc.settled_profit_raw == 0 {
                    continue;
                }
                let raw_json_opt = ts
                    .get(alloc.token.as_str())?
                    .map(|v| v.value().to_string());
                if let Some(raw_json) = raw_json_opt {
                    if let Ok(mut st) = serde_json::from_str::<TokenMarketState>(&raw_json) {
                        st.pending_profit_hive_raw = st
                            .pending_profit_hive_raw
                            .saturating_add(alloc.settled_profit_raw);
                        st.extra_hive_budget_raw = st
                            .extra_hive_budget_raw
                            .saturating_sub(alloc.compound_raw);
                        st.compounded_profit_hive_raw = st
                            .compounded_profit_hive_raw
                            .saturating_sub(alloc.compound_raw);
                        st.swept_profit_hive_raw = st
                            .swept_profit_hive_raw
                            .saturating_sub(alloc.buyback_raw.saturating_add(alloc.operator_raw));
                        let encoded = serde_json::to_string(&st)?;
                        ts.insert(alloc.token.as_str(), encoded.as_str())?;
                    }
                }
            }
            let mut meta_u64 = w.open_table(META_U64)?;
            meta_u64.insert(KEY_LAST_PROFIT_SPLIT_UNIX, p.prev_last_split_unix)?;
            let _ = meta_str.remove(KEY_PENDING_PROFIT_SPLIT)?;
            true
        };
        w.commit()?;
        Ok(rolled_back)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn ledger_isolates_per_token_state_and_persists_bids() {
        let dir = tempdir().unwrap();
        {
            let ledger = MmLedger::open(dir.path()).unwrap();
            let mut st_a = ledger.load_or_init_token_state("TOKA", 0.01).unwrap();
            let st_b = ledger.load_or_init_token_state("TOKB", 0.5).unwrap();
            assert_eq!(st_a.net_hive_spent_raw, 0);
            assert_eq!(st_b.net_hive_spent_raw, 0);

            st_a.net_hive_spent_raw = 5_000;
            ledger
                .record_intent_fill_atomic(&IntentFillCommit {
                    intent_id: 10,
                    tx_id: "tx10",
                    token: "TOKA",
                    utc_date: "2026-12-15",
                    hive_spent_raw: 5_000,
                    custom_bid_consumptions: &[],
                    updated_token_state: Some(&st_a),
                })
                .unwrap();

            assert!(ledger.is_intent_paid(10).unwrap());
            assert_eq!(ledger.token_daily_spent_hive("TOKA", "2026-12-15").unwrap(), 5_000);
            assert_eq!(ledger.token_daily_spent_hive("TOKB", "2026-12-15").unwrap(), 0);
            assert!(ledger.check_and_record_nonce("n1", 1000).unwrap());
            assert!(!ledger.check_and_record_nonce("n1", 1005).unwrap());
        }

        let ledger = MmLedger::open(dir.path()).unwrap();
        assert_eq!(ledger.load_or_init_token_state("TOKA", 1.0).unwrap().net_hive_spent_raw, 5_000);
        assert_eq!(ledger.load_or_init_token_state("TOKB", 1.0).unwrap().net_hive_spent_raw, 0);

        // Funding deposits are strictly idempotent and isolated per token.
        assert_eq!(
            ledger.credit_market_funding("tx1:0", "TOKA", 25_000, 1.0).unwrap(),
            Some(25_000)
        );
        assert_eq!(
            ledger.credit_market_funding("tx1:0", "TOKA", 25_000, 1.0).unwrap(),
            None
        );
        assert_eq!(
            ledger.load_or_init_token_state("TOKA", 1.0).unwrap().extra_hive_budget_raw,
            25_000
        );
        assert_eq!(
            ledger.load_or_init_token_state("TOKB", 1.0).unwrap().extra_hive_budget_raw,
            0
        );

        // Ask-ladder sales replenish net_hive_spent_raw exactly once per L1 transfer.
        assert!(ledger.credit_ask_fill_proceeds("tx9:0", 99, "TOKA", 2_000, 1.0).unwrap());
        assert!(!ledger.credit_ask_fill_proceeds("tx9:0", 99, "TOKA", 2_000, 1.0).unwrap());
        assert_eq!(ledger.load_or_init_token_state("TOKA", 1.0).unwrap().net_hive_spent_raw, 3_000);
    }

    #[test]
    fn refund_and_ask_fill_markers_key_on_l1_tx_and_honor_legacy_event_ids() {
        let dir = tempdir().unwrap();
        let ledger = MmLedger::open(dir.path()).unwrap();
        // Rows written by an earlier release, keyed by event id.
        {
            let w = ledger.db.begin_write().unwrap();
            {
                let mut refunds = w.open_table(REFUNDED_FILLS).unwrap();
                refunds.insert(41u64, "legacytx").unwrap();
                let mut fills = w.open_table(PROCESSED_ASK_FILLS).unwrap();
                fills.insert(77u64, 1_000u128).unwrap();
            }
            w.commit().unwrap();
        }

        assert_eq!(ledger.fill_refund_marker("aa:0", 1).unwrap(), None);
        assert_eq!(ledger.fill_refund_marker("aa:0", 41).unwrap().as_deref(), Some("legacytx"));

        // A marker keyed by L1 tx is found whatever event id the node reports for it.
        ledger.mark_fill_refund_pending("bb:1", 1_700_000_000).unwrap();
        for event_id in [5, 999] {
            assert_eq!(
                ledger.fill_refund_marker("bb:1", event_id).unwrap().as_deref(),
                Some("pending:1700000000")
            );
        }
        // Another op of the same transaction is a different transfer.
        assert_eq!(ledger.fill_refund_marker("bb:2", 5).unwrap(), None);

        ledger.clear_fill_refund_pending("bb:1").unwrap();
        assert_eq!(ledger.fill_refund_marker("bb:1", 5).unwrap(), None);
        ledger.mark_fill_refund_sent("bb:1", "deadbeef").unwrap();
        ledger.clear_fill_refund_pending("bb:1").unwrap();
        assert_eq!(ledger.fill_refund_marker("bb:1", 5).unwrap().as_deref(), Some("deadbeef"));

        // Ask fills: a legacy event id stays processed; a tx key is processed once under any event id.
        assert!(!ledger.credit_ask_fill_proceeds("cc:0", 77, "TOKA", 2_000, 1.0).unwrap());
        assert!(ledger.credit_ask_fill_proceeds("dd:0", 78, "TOKA", 2_000, 1.0).unwrap());
        assert!(!ledger.credit_ask_fill_proceeds("dd:0", 500, "TOKA", 2_000, 1.0).unwrap());
    }

    #[test]
    fn pending_marker_is_ready_only_inside_the_reconcile_window() {
        let settle = crate::hive_tx::PENDING_SETTLE_SECS;
        assert!(!pending_ready("pending:1000", 1_000 + settle - 1));
        assert!(pending_ready("pending:1000", 1_000 + settle));
        assert!(pending_ready("pending:1000", 1_000 + PENDING_RECONCILE_MAX_AGE_SECS));
        assert!(!pending_ready("pending:1000", 1_000 + PENDING_RECONCILE_MAX_AGE_SECS + 1));
        assert!(!pending_ready("pending:1000", 999));
        assert!(pending_ready(
            &intent_pending_marker(1_000, "2026-12-15", "TOKA", 5, true, "bob"),
            1_000 + settle
        ));
        // A confirmed tx id or a malformed marker is never ready.
        assert!(!pending_ready("deadbeef", 1_000 + settle));
        assert!(!pending_ready("pending:soon", 1_000 + settle));
    }

    #[test]
    fn pending_intent_fill_is_listed_and_released_once_with_exact_compensation() {
        let dir = tempdir().unwrap();
        let ledger = MmLedger::open(dir.path()).unwrap();
        let day = "2026-12-15";
        let commit = |intent_id: u64, marker: &str, hive: u128, st: Option<&TokenMarketState>| {
            ledger
                .begin_intent_fill_pending(&IntentFillCommit {
                    intent_id,
                    tx_id: marker,
                    token: "TOKA",
                    utc_date: day,
                    hive_spent_raw: hive,
                    custom_bid_consumptions: &[],
                    updated_token_state: st,
                })
                .unwrap();
        };

        let mut st = ledger.load_or_init_token_state("TOKA", 0.01).unwrap();
        st.net_hive_spent_raw = 2_000;
        commit(10, &intent_pending_marker(1_000, day, "TOKA", 2_000, true, "bob"), 2_000, Some(&st));
        // Later activity on the same token and day must survive the release untouched.
        st.net_hive_spent_raw = 3_500;
        st.fair_price_hive = 0.02;
        commit(11, &intent_pending_marker(1_100, day, "TOKA", 1_500, true, "carol"), 1_500, Some(&st));
        ledger.finalize_intent_fill(11, "tx11").unwrap();
        // Not charged to the per-token budget, and an old-format marker.
        commit(12, &intent_pending_marker(1_200, day, "TOKA", 700, false, "dave"), 700, None);
        ledger.mark_intent_pending(13, 900).unwrap();

        let pending = ledger.pending_intent_fills().unwrap();
        assert_eq!(pending.iter().map(|p| p.intent_id).collect::<Vec<_>>(), vec![12, 10]);
        let p10 = pending.iter().find(|p| p.intent_id == 10).unwrap();
        assert_eq!(
            (p10.since_unix, p10.seller.as_str(), p10.hive_spent_raw, p10.budget_charged),
            (1_000, "bob", 2_000, true)
        );

        assert!(ledger.release_pending_intent_fill(p10).unwrap());
        assert!(!ledger.is_intent_paid(10).unwrap());
        assert_eq!(ledger.daily_spent_hive(day).unwrap(), 2_200);
        assert_eq!(ledger.token_daily_spent_hive("TOKA", day).unwrap(), 2_200);
        let after = ledger.load_or_init_token_state("TOKA", 1.0).unwrap();
        assert_eq!(after.net_hive_spent_raw, 1_500);
        assert_eq!(after.fair_price_hive, 0.02);

        // Releasing twice, or releasing a fill that was confirmed meanwhile, changes nothing.
        assert!(!ledger.release_pending_intent_fill(p10).unwrap());
        let p12 = pending.iter().find(|p| p.intent_id == 12).unwrap();
        ledger.finalize_intent_fill(12, "tx12").unwrap();
        assert!(!ledger.release_pending_intent_fill(p12).unwrap());
        assert!(ledger.is_intent_paid(12).unwrap());
        assert_eq!(ledger.daily_spent_hive(day).unwrap(), 2_200);
        assert_eq!(ledger.load_or_init_token_state("TOKA", 1.0).unwrap().net_hive_spent_raw, 1_500);
    }

    #[test]
    fn releasing_an_uncharged_pending_intent_fill_leaves_the_token_budget_alone() {
        let dir = tempdir().unwrap();
        let ledger = MmLedger::open(dir.path()).unwrap();
        let day = "2026-12-15";
        let mut st = ledger.load_or_init_token_state("TOKA", 0.01).unwrap();
        st.net_hive_spent_raw = 900;
        ledger
            .begin_intent_fill_pending(&IntentFillCommit {
                intent_id: 20,
                tx_id: &intent_pending_marker(1_000, day, "TOKA", 700, false, "dave"),
                token: "TOKA",
                utc_date: day,
                hive_spent_raw: 700,
                custom_bid_consumptions: &[],
                updated_token_state: Some(&st),
            })
            .unwrap();
        let pending = ledger.pending_intent_fills().unwrap();
        assert!(ledger.release_pending_intent_fill(&pending[0]).unwrap());
        assert_eq!(ledger.daily_spent_hive(day).unwrap(), 0);
        assert_eq!(ledger.load_or_init_token_state("TOKA", 1.0).unwrap().net_hive_spent_raw, 900);
    }

    #[test]
    fn ask_fill_overflow_tracks_profit_and_split_commits_or_rolls_back_atomically() {
        let dir = tempdir().unwrap();
        let ledger = MmLedger::open(dir.path()).unwrap();

        let mut st = ledger.load_or_init_token_state("SWAP", 0.05).unwrap();
        st.net_hive_spent_raw = 10_000;
        ledger.save_token_state("SWAP", &st).unwrap();

        // Selling back for 13.000 HIVE recovers 10.000 principal and records 3.000 realized profit.
        assert!(ledger
            .credit_ask_fill_proceeds("tx1:0", 1, "SWAP", 13_000, 0.05)
            .unwrap());
        // Replay of the same ask fill is ignored.
        assert!(!ledger
            .credit_ask_fill_proceeds("tx1:0", 1, "SWAP", 13_000, 0.05)
            .unwrap());

        let after_fill = ledger.load_or_init_token_state("SWAP", 0.05).unwrap();
        assert_eq!(after_fill.net_hive_spent_raw, 0);
        assert_eq!(after_fill.pending_profit_hive_raw, 3_000);

        let allocs = vec![TokenProfitAllocation {
            token: "SWAP".into(),
            settled_profit_raw: 3_000,
            compound_raw: 1_000,
            buyback_raw: 1_000,
            operator_raw: 1_000,
        }];
        let p1 = ledger
            .begin_profit_split_pending(1_700_000_000, "hive-swap-fees", &allocs, 1_000, 1_000)
            .unwrap()
            .expect("first pending split accepted");
        assert_eq!(p1.sweep_id, 1);

        // Concurrent/overlapping split is blocked while pending.
        assert!(ledger
            .begin_profit_split_pending(1_700_000_005, "hive-swap-fees", &allocs, 1_000, 1_000)
            .unwrap()
            .is_none());

        let mid = ledger.load_or_init_token_state("SWAP", 0.05).unwrap();
        assert_eq!(mid.pending_profit_hive_raw, 0);
        assert_eq!(mid.extra_hive_budget_raw, 1_000);
        assert_eq!(mid.compounded_profit_hive_raw, 1_000);
        assert_eq!(mid.swept_profit_hive_raw, 2_000);
        assert_eq!(ledger.last_profit_split_unix().unwrap(), 1_700_000_000);

        // Rollback restores exact pre-split state and clears pending lock.
        assert!(ledger.rollback_profit_split_pending(p1.sweep_id).unwrap());
        assert!(!ledger.rollback_profit_split_pending(p1.sweep_id).unwrap());
        assert!(ledger.pending_profit_split().unwrap().is_none());
        let restored = ledger.load_or_init_token_state("SWAP", 0.05).unwrap();
        assert_eq!(restored.pending_profit_hive_raw, 3_000);
        assert_eq!(restored.extra_hive_budget_raw, 0);
        assert_eq!(restored.compounded_profit_hive_raw, 0);
        assert_eq!(restored.swept_profit_hive_raw, 0);
        assert_eq!(ledger.last_profit_split_unix().unwrap(), 0);

        // Retry and finalize succeeds and clears pending lock while keeping compounded budget.
        let p2 = ledger
            .begin_profit_split_pending(1_700_000_100, "hive-swap-fees", &allocs, 1_000, 1_000)
            .unwrap()
            .expect("second pending split accepted");
        assert_eq!(p2.sweep_id, 2);
        ledger.complete_profit_split_pending(p2.sweep_id, "abc123").unwrap();
        assert!(ledger.pending_profit_split().unwrap().is_none());
        let final_st = ledger.load_or_init_token_state("SWAP", 0.05).unwrap();
        assert_eq!(final_st.pending_profit_hive_raw, 0);
        assert_eq!(final_st.extra_hive_budget_raw, 1_000);
        assert_eq!(final_st.compounded_profit_hive_raw, 1_000);
        assert_eq!(final_st.swept_profit_hive_raw, 2_000);
    }
}
