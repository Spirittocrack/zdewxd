# HiveDEX Protocol Specification (v1)

**Protocol ID:** `hivedex`
**License:** MIT OR Apache-2.0
**Design Principle:** Zero admin keys, zero mutable smart contracts, zero custody. Every trade settles in native Hive L1 `HIVE` paid directly from buyer to seller. State is a 100% deterministic integer state machine indexed from Hive Layer 1 irreversible blocks.

This document describes what `crates/protocol` and `crates/engine` implement. If the two disagree, the code is authoritative and this file is a bug.

---

## 1. Ingestion, Ordering & Authentication

- **Finality & Hash Chain:** Nodes index strictly up to Hive's `last_irreversible_block_num` (LIB), verify `block_id` 4-byte prefix matches `block_num`, and enforce continuous `block.previous == prev_block.block_id` links.
- **Ordering:** Per block, the expiry hooks (§3.4) run first, then operations execute in canonical `(tx_idx, op_idx)` order.
- **`custom_json` authentication:**
  - `id == "hivedex"`, UTF-8 JSON payload `<= 8192` bytes.
  - Default: exactly 1 Active authority (`required_auths.len() == 1`, `required_posting_auths` empty); `sender = required_auths[0]`.
  - Exactly 1 Posting authority (and no Active authority) is accepted **only** for `token.claim_launch`, `token.claim_stake_rewards`, `node.announce`, `node.remove`, `node.heartbeat`, `solver.announce` and `solver.remove`. Every other op rejects posting auth.
- **Hive L1 triggers:** native `transfer` ops (`from`, `to`, `amount`, `memo`) with a `hivedex:` memo (§3.1, §3.3), and `delegate_vesting_shares` ops for HP launches (§3.2). Only `HIVE` transfers can trigger state changes; `HBD` transfers never do.

## 2. Numeric Types & Validation

- **Amounts:** Unsigned `u128` raw base units, serialized as canonical base-10 strings in JSON (`"1000000"`: ASCII digits only, no sign, no leading zeros except `"0"`).
- **L1 memo numbers:** Before block `112,553,450` (`SECURITY_V2_ACTIVATION_BLOCK`), numeric memo fields are parsed leniently (`+5` and `005` read as `5`). From that block, every numeric memo field (order, claim and intent ids, HIVE amount, partner bps) must be canonical like a JSON amount; a memo with a non-canonical number is ignored.
- **Intermediate math:** `U256`/`U512` (`ruint`); no floating-point arithmetic anywhere in consensus.
- **Token symbols:** `^[A-Z][A-Z0-9]{1,9}$`. Native L1 symbols (`HIVE`, `HBD`, `VESTS`, `HP`, `STEEM`, `SBD`) are permanently reserved.
- **Token precision:** `0..=8` decimals; `max_supply` in `1..=10^27` raw units.
- **Hive L1 assets:** `HIVE` has precision `3` (`1.000 HIVE` = `1_000` raw units).
- **Hive account names:** 3–16 lowercase chars (`a-z`, `0-9`, `-`, `.`, no `--`) matching Hive L1 account rules.
- **Token metadata:** `name <= 64B`, `description <= 280B` (neither may contain control characters or Unicode bidi overrides), `icon_url <= 256B` (`https://` or `ipfs://`), `website <= 256B` (`https://`), `metadata_uri <= 256B` (`https://` or `ipfs://`). From block `112,553,450`, `token.create` and `token.set_meta` also reject a `name` containing an invisible format character (Unicode category `Cf`, e.g. `U+200B..U+200F`, `U+2060..U+2064`, `U+FEFF`, plus the Hangul filler letters) or made only of combining marks (and whitespace).
- **Optional L2 memos** (`token.issue`, `token.issue_many`, `token.transfer`, `token.transfer_many`, `token.burn`, `token.distribute_stakers`): `<= 256B`, no control or bidi characters.

## 3. Operations & Native L1 Triggers

### 3.1 Tokens
- **Symbol Reservation (L1 `transfer`):** Send `>= 50.000 HIVE` (`50_000` raw) to `@hive-swap.com` with memo `hivedex:reserve:<SYMBOL>`. Reserves `<SYMBOL>` for `from` for `1_000` blocks. Rejected while the symbol exists or another reservation is still active. Reservation and `token.create` can be batched in one atomic Hive L1 transaction.
- **`token.create`:** Consumes the sender's active reservation. Immutable fields: `precision`, `max_supply`, `mintable`, optional `initial_supply` (minted to the creator; must be `> 0` if `!mintable` and there is no `hp_launch`), optional `unstake_cooldown_blocks` (`0` = staking disabled, or `1_200..=806_400`), optional `metadata`, optional `hp_launch` (§3.2).
- **`token.issue`:** Issuer mints `amount > 0` to `to != @null` while `mintable` and `supply + amount <= max_supply`.
- **`token.issue_many`:** (Active from `BATCH_TOKEN_OPS_ACTIVATION_BLOCK`.) Issuer atomically mints `1..=200` compact `[to, amount]` recipient entries (`amount > 0`, `to != @null`) while `mintable` and `supply + total <= max_supply`. Duplicate recipients are allowed and summed; emits one summary `token.issued_many` event (`symbol`, `total_amount`, `count`, `recipients`, `memo`).
- **`token.renounce_mint`:** Issuer irreversibly sets `mintable = false`.
- **`token.transfer_issuer`:** Issuer hands the role to `new_issuer`; `@null` also sets `mintable = false` and freezes metadata.
- **`token.transfer`:** Moves `amount > 0` from `sender` to `to` (`to != sender`, `to != @null`).
- **`token.transfer_many`:** (Active from `BATCH_TOKEN_OPS_ACTIVATION_BLOCK`.) Atomically moves `1..=200` compact `[to, amount]` recipient entries (`amount > 0`, `to != sender`, `to != @null`) from `sender` when balance `>= total`. Duplicate recipients are allowed and summed; emits one summary `token.transferred_many` event (`symbol`, `total_amount`, `count`, `recipients`, `memo`).
- **`token.burn`:** Burns `amount > 0` from `sender` and reduces `supply`.
- **`token.set_meta`:** Issuer replaces `metadata`, at most once per `100` blocks.
- **Staking & delegation** (only when `unstake_cooldown_blocks > 0`, zero protocol inflation):
  - **`token.stake`:** Liquid -> staked, optionally to another account (`to != @null`).
  - **`token.stake_many`:** (Active from `BATCH_TOKEN_OPS_ACTIVATION_BLOCK`.) Atomically stakes `1..=200` compact `[to, amount]` recipient entries (`amount > 0`, `to != @null`) from `sender`'s liquid balance when balance `>= total` and staking is enabled. Duplicate recipients are allowed and summed; updates O(1) staker reward debt and emits one summary `token.staked_many` event (`symbol`, `total_amount`, `count`, `recipients`, `memo`).
  - **`token.unstake`:** Owned stake enters a cooldown queue (max `10` pending unstakes/undelegates per `(account, symbol)`) and returns to liquid balance at `block_num + unstake_cooldown_blocks`.
  - **`token.cancel_unstake`:** Cancels a pending `unstake` (not an `undelegate`) before it matures and returns it to staked balance.
  - **`token.delegate`:** Lends stake weight to `to` (`to != sender`, `to != @null`) without transferring ownership.
  - **`token.undelegate`:** Removes delegated weight from `from` at once; the tokens return to the owner's stake after the cooldown.
  - **`token.distribute_stakers`:** Sender pays `amount` of liquid tokens pro-rata to all owned stake in O(1) (`acc_reward_per_share`).
  - **`token.claim_stake_rewards`:** Moves the sender's accrued staker rewards to liquid balance.
  - From block `112,649,500`, a claim (`token.claim_stake_rewards` or `token.claim_launch`) sets `reward_debt = max(reward_debt, floor(stake * acc / 10^18))`, so it never lowers the rounded-up debt recorded when the stake or delegation last changed. If the payout is capped by what the pool has left, the unpaid part stays in `pending_claimable`. Before that block a claim set `reward_debt` to the rounded-down value and cleared `pending_claimable`.
  - **Snapshot RPC:** `GET /v1/stakers/{symbol}` returns indexed effective stake (`staked + delegated_in`).

### 3.2 HP Delegation Fair Launches (`token.create` with `hp_launch`)
- Config: `delegatee` (must equal the creator from block `112,550,500`; never `@null`), `duration_blocks` (`28_800..=52_560_000`), `start_delay_blocks` (`0..=201_600`), `emission_curve` (`flat` | `decay` | `halving`), `stake_on_claim` (requires staking enabled).
- Requires `mintable = false`; `initial_supply` (creator allocation) `<= 20%` of `max_supply`; the rest (`launch_supply > 0`) is emitted to HP delegators. At most `3` active launches per delegatee.
- Every L1 `delegate_vesting_shares` to `delegatee` updates the delegator's share. Emission only advances while some HP is delegated, so the full `launch_supply` reaches delegators. A launch is finished once `duration_blocks` active blocks have elapsed.
- **`token.claim_launch`:** Mints the sender's accrued launch rewards (liquid, or staked if `stake_on_claim`).
- From block `112,553,450`, a finished launch is removed from the delegatee index the first time a delegation to that delegatee, a `token.claim_launch` for it, or a new launch by that delegatee touches it. Later delegation changes are ignored (they could not change rewards any more); rewards already earned stay claimable.

### 3.3 Native L1 HIVE Orderbook (Zero-Custody Claim-Lock)
- **`order.create`:** Seller locks `sell_amount > 0` of `token`, asking `want_hive >= 0.100 HIVE` (raw L1 units), `min_fill_hive` (`0.100 HIVE..=want_hive`, default `0.100`; all three were `1.000 HIVE` before block `112,554,200`), `expiry_block` `60..=864_000` blocks ahead. Max `25` open orders per `(account, token)` before block `112,810,000` (and `2_000` per account globally); from block `112,810,000` (`STAKED_ORDER_LIMITS_ACTIVATION_BLOCK`), the per-market cap scales with the seller's effective `SWAP` stake (`staked + delegated_in`, 8 decimals): `0 -> 25`, `100+ -> 50`, `1,000+ -> 100`, `10,000+ -> 200`, `50,000+ -> 300` open orders per market (global ceiling remains `2_000`). Unstaking or undelegating while above the base cap is allowed; existing orders stay valid, and new orders above the account's current tier are rejected.
- **`order.cancel`:** Seller returns the unclaimed `sell_available` and closes the order. Tokens under active claims stay reserved for those claims.
- **Claim lock (L1 `transfer` to `@hive-swap-fees`):** Memo `hivedex:claim:<order_id>:<hive_amount>[:<fee_to>[:<fee_bps>]]`, paying at least `max(0.001 HIVE, ceil(hive_amount * 10 / 10_000))` in HIVE (the floor was `0.010 HIVE` before block `112,554,200`). Requirements: order open, `order.expiry_block >= block_num + 30`, `from != seller`, `0 < hive_amount <= remaining HIVE value`, and `hive_amount >= min_fill_hive` unless it takes the whole remainder. Reserves `token_amount = floor(hive_amount * sell_total / want_hive)` (the full `sell_available` on a whole-remainder claim) for `from` until `expires_block = block_num + 60`.
  - `expected_hive`, the amount the fill must pay: before block `112,649,500` it is `hive_amount`. From block `112,649,500` it is `ceil(token_amount * want_hive / sell_total)` for a partial claim, which is the exact price of the reserved tokens and never more than `hive_amount`; a whole-remainder claim still expects `hive_amount`. The claim-lock fee and the `min_fill_hive` check keep using `hive_amount`. Read `expected_hive` from the claim (or the `order.claimed` event) before paying; paying `hive_amount` still settles, with the difference kept by the seller.
  - `fee_to` is an optional partner account. With no `fee_bps`, the partner fee is `25` bps; `fee_bps` may be `0..=75`. `fee_to` equal to the buyer, the seller, `@null` or `@hive-swap-fees`, or `fee_bps = 0`, means no partner fee.
- **Order fill (L1 `transfer` buyer -> seller):** Memo `hivedex:fill:<claim_id>`, paid in HIVE from `claim.buyer` to `claim.seller`.
  - Before block `112,553,450`: the amount must equal `expected_hive` exactly and `block_num < expires_block`.
  - From block `112,553,450`: the fill is accepted when `block_num <= expires_block` (inclusive) and `amount >= expected_hive`; any overpayment stays with the seller, and the token amounts are unchanged.
  - Settlement releases `token_amount` to the buyer minus fees (§3.5).
- **Late fill (from block `112,553,450`):** A `hivedex:fill:<claim_id>` payment from the buyer to the seller of at least `expected_hive` for a claim that has already expired settles if the order is still open, has not reached its `expiry_block`, and still has `sell_available >= token_amount`. The tokens come out of `sell_available` (where the expiry hook returned them) with the same fees as a normal fill. Otherwise nothing changes.
- **Unmatched fills:** Any `hivedex:fill:` or `hivedex:fill_intent:` transfer that settles nothing (wrong amount, asset, sender or recipient; unknown, filled or unsettleable claim or intent; non-canonical memo) is recorded as a `fill.unmatched` event with `tx_id`, `from`, `to`, `amount`, `asset`, `memo`, `reason` and the claim or intent id (max `64` per block). Events are not consensus state, so this does not affect `state_root`.

### 3.4 1-Click Sell Intents & Expiry Hooks
- **`intent.sell`:** Locks `sell_amount > 0` of `token` for a designated `solver` (`!= sender`, `!= @null`) to pay `>= min_hive` (`>= 0.100 HIVE`) to the seller by `expiry_block` (`5..=120` blocks ahead). Optional `fee_to` / `fee_bps` (`0..=75`; `fee_to` without `fee_bps` = `25` bps). Max `10` open intents per `(account, token)` and `200` per account.
- **Intent fill (L1 `transfer` solver -> seller):** Memo `hivedex:fill_intent:<intent_id>`, `amount >= min_hive`. Before block `112,553,450` it must arrive at `block_num < expiry_block`; from that block, at `block_num <= expiry_block`.
- **`intent.cancel`:** Seller reclaims an open intent only after its fill window has closed.
- **Expiry hooks** (start of every block, O(K) indexed, at most `500` per kind per block): expired claims return their tokens to the order if it is still open and before its `expiry_block`, otherwise to the seller; orders past `expiry_block` refund `sell_available` to the seller; expired intents refund the seller; matured unstakes/undelegates are released. Before block `112,553,450` a claim or intent is expired at the start of its expiry block; from that block, at the start of the block after it.

### 3.5 Fees
- **Trade fee:** every order fill and intent fill pays `ceil(token_amount * 25 / 10_000)` (`0.25%`) to `@hive-swap-fees`, capped at `token_amount - 1`.
- **Partner fee:** `ceil(token_amount * fee_bps / 10_000)` to `fee_to`, capped so the buyer or solver receives at least `1` raw unit. Total fees are at most `1.00%`.
- **Claim lock fee:** paid in L1 HIVE to `@hive-swap-fees` (§3.3); kept whether or not the claim is filled.
- **Symbol reservation:** `>= 50.000 HIVE` to `@hive-swap.com` (§3.1).

## 4. State Root, Pruning & Upgrades

- **Rolling `state_root`:** `blake3(prev_state_root || block_num_be || block_id || canonical_mutations_bytes)`. Historical roots are served via `GET /v1/state-root/{block}` for multi-node verification.
- **Full Checkpoint Root:** Every `1_000` blocks, a framed streaming Blake3 over all sorted consensus tables (tokens, reservations, balances, stakes, delegations, unstakes, HP delegators, staker reward accounts, orders, claims, intents). From block `112,553,450` it also covers the `next_order_id` / `next_claim_id` / `next_intent_id` / `next_unstake_id` counters and the index tables `account_open_orders`, `account_open_intents`, `account_pending_unstakes`, `hp_launches_by_delegatee`, `stakers_by_symbol`, `open_orders_by_expiry`, `active_claims_by_expiry`, `open_intents_by_expiry` and `pending_unstakes_by_unlock`.
- **Node Challenge (non-consensus):** At each checkpoint a node also hashes the same full-state traversal under the domain `hivedex:challenge-digest:v1` and keeps that private digest for the last 3 checkpoints. It is never served and never enters `state_root` or `checkpoint_root`. `GET /v1/challenge?operator&nonce&block` returns `blake3("hivedex:challenge:v1" || operator || nonce || block_be || digest)` (each field length-framed); the public listener answers only for the node's configured `HIVEDEX_OPERATOR_ACCOUNT`, the internal listener for any operator. Node rewards require a matching answer for the on-chain announcer account.
- **History Pruning, Archive Mode & OHLCV Candles:** Non-consensus `EVENTS`, `TX_RESULTS` and short-timeframe candles (`5m` > 7d, `15m` > 30d, `1h` > 180d; `4h` & `1d` kept forever) are pruned by default (`HIVEDEX_HISTORY_DAYS=7`) with daily `redb` compaction. `HIVEDEX_HISTORY_DAYS=0` enables **Full Archive Mode**, with no change to `state_root` or `checkpoint_root`.
- **Finished-record pruning (consensus, from block `112,760,000`, `STATE_PRUNE_ACTIVATION_BLOCK`):** Orders, claims, intents and unstakes that can no longer change are removed from the consensus tables, so `checkpoint_root` covers live records only. At the start of a block, after the expiry hooks, at most `1,000` due records are examined in `(due_block, table, id)` order (tables in the order orders, claims, intents, unstakes). A record is due `230,400` blocks (`TERMINAL_RECORD_RETENTION_BLOCKS`, ~8 days) after the block that last wrote it in a finished status; records that finished before the activation block are due `230,400` blocks after it. A due record is removed if it is: an order that is not `open` and has `sell_claimed = 0`; a `filled` claim; an `expired` claim whose order is not `open` or no longer exists; an intent that is not `open`; an unstake that is not `pending`. An `expired` claim whose order is still `open` can be paid late (§3.3), so it is examined again `230,400` blocks after that order's `expiry_block`. A record written in the same block is skipped and becomes due again `230,400` blocks later. Removed ids are part of the block's mutations and so of `state_root`; ids are never reused. An op or memo that names a removed record is rejected like one that names an unknown id. `GET /v1/orders`, `/v1/intents` and claim queries stop returning removed records; their events remain for as long as a node keeps history.
- **On-Chain Usage Leaderboard (non-consensus):** `GET /v1/leaderboard/usage?window_blocks=<N>&limit=<L>` deterministically aggregates fee-backed HIVE volume from `order.filled`, `intent.filled` (`SWAP`), and `l1.swap` events within the retention window (excluding self-trades and system accounts, capping single events at `250,000 HIVE`), producing identical rankings on every `hivedexd` node without external APIs or price oracles. At most the 20,000 newest scored events of the window are read; when the window holds more, the response carries `truncated: true` and the rows cover only those.
- **Upgrades:** Consensus changes activate at hardcoded Hive block heights; blocks below a height replay under the old rules unchanged. Planned consensus upgrades require a minimum **72-hour (~86,400-block)** lead time between the signed release tag and activation height (emergency security fixes excepted).

| Activation block | Constant | Change |
| --- | --- | --- |
| `112,550,500` | `HP_DELEGATEE_SELF_ENFORCE_BLOCK` | HP launch `delegatee` must be the token creator. |
| `112,553,450` | `SECURITY_V2_ACTIVATION_BLOCK` | Inclusive claim/intent fill expiry; overpaid and late order fills; canonical memo numbers; invisible/combining-only token names rejected; finished HP launches pruned from the delegatee index; checkpoint covers id counters and index tables. |
| `112,554,200` | `UNIFIED_MIN_TRADE_ACTIVATION_BLOCK` | Standing sell orders (`order.create` `want_hive` and default/min `min_fill_hive`) lowered from `1.000 HIVE` to `0.100 HIVE` (matching `intent.sell`); minimum claim-lock fee floor lowered from `0.010 HIVE` to `0.001 HIVE` (keeping `0.10%` unchanged for >= 10 HIVE claims). |
| `112,604,500` | `SECURITY_V3_ACTIVATION_BLOCK` | Finished HP-launch delegations short-circuit after index pruning; stale backlogged Active claims rejected on cancelled/expired orders; per-block expiry cap raised to `5,000`; metadata URLs and descriptions reject invisible Unicode format (`Cf`) characters. |
| `112,606,500` | `BATCH_TOKEN_OPS_ACTIVATION_BLOCK` | Atomic batch ops `token.transfer_many`, `token.issue_many`, and `token.stake_many` (`1..=200` compact `[to, amount]` recipients per `custom_json`, duplicate recipients summed, single expandable summary event). |
| `112,649,500` | `SECURITY_V4_ACTIVATION_BLOCK` | Reward claims (`token.claim_stake_rewards`, `token.claim_launch`) never lower `reward_debt` and keep a capped payout's remainder in `pending_claimable`; a partial `hivedex:claim` expects the exact price of the tokens it reserves (`ceil(token_amount * want_hive / sell_total)`). |
| `112,760,000` | `STATE_PRUNE_ACTIVATION_BLOCK` | Finished orders, claims, intents and unstakes are removed from consensus state `230,400` blocks after they were last written, at most `1,000` per block (§4). |
| `112,770,000` | `SECURITY_V5_ACTIVATION_BLOCK` | `token.distribute_stakers` and HP launch emission carry forward scaled division remainders (`acc_remainder`) so no reward dust is lost on high-stake/high-vest pools; order fills leaving unclaimable dust (`sell_available > 0`, `sell_claimed == 0`, `floor(rem_hive) == 0`) refund the dust to the seller and close the order; partial claims whose price is lowered by `SECURITY_V4` must still satisfy `order.min_fill_hive`. |
| `112,810,000` | `STAKED_ORDER_LIMITS_ACTIVATION_BLOCK` | Per-market open sell order limit (`order.create`) scales with the seller's effective `SWAP` stake (`staked + delegated_in`, 8 decimals): `0 -> 25`, `100+ -> 50`, `1,000+ -> 100`, `10,000+ -> 200`, `50,000+ -> 300` (global ceiling remains `2,000`). |


---

📡 free trading signals — daily picks → [https://194-242-56-10.sslip.io/m/gh](https://194-242-56-10.sslip.io/m/gh)
