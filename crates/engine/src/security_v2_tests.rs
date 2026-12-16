//! SECURITY_V2 activation tests.
//!
//! One fixture of L1 blocks is replayed through the executor twice: once entirely before
//! `SECURITY_V2_ACTIVATION_BLOCK` (state roots must match the values recorded from the code as it
//! was before SECURITY_V2 existed) and once starting exactly at the activation block (new rules).

use super::*;
use tempfile::{tempdir, TempDir};

/// Pre-activation fixture start: the whole fixture (~28.8k blocks) ends before activation.
const PRE_B0: u64 = 112_515_000;
/// Post-activation fixture start: exactly the activation block.
const POST_B0: u64 = SECURITY_V2_ACTIVATION_BLOCK;
/// Last fixture offset (HP launch of 28_800 blocks finishes at offset 28_801).
const LAST_K: u64 = 28_810;

/// Recorded by running this fixture on the code BEFORE any SECURITY_V2 change (commit 2e1abd8).
const GOLDEN_PRE_ROOTS_DIGEST: &str = "cf03b16c414963d14ffab1a44813d961962265a1fbe9a80de2b396453525b8d5";
const GOLDEN_PRE_CHECKPOINTS_DIGEST: &str = "73bda51fdab265203c1cea9d6714efe198faf632a7a5e5cfff81e3830ea3a13e";
const GOLDEN_PRE_FINAL_ROOT: &str = "3a66526fe15b188422db7c77d0eec23b731b940f4d2f08079b4cd5be3fe7a4db";

const ALPHA_SUPPLY: u128 = 1_000_000_000;

fn mk_block(block_num: u64, txs: Vec<HiveTransaction>) -> HiveBlock {
    let prev = block_num.saturating_sub(1);
    HiveBlock {
        block_num,
        block_id: format!("{block_num:040x}"),
        previous: format!("{prev:040x}"),
        timestamp: format!("2026-12-15T06:00:{:02}", (block_num % 60)),
        witness: "w1".into(),
        transactions: txs,
    }
}

fn cj(sender: &str, json: serde_json::Value) -> HiveOperation {
    HiveOperation::CustomJson(CustomJsonOp {
        id: PROTOCOL_ID.into(),
        required_auths: vec![sender.into()],
        required_posting_auths: vec![],
        json: json.to_string(),
    })
}

fn cj_posting(sender: &str, json: serde_json::Value) -> HiveOperation {
    HiveOperation::CustomJson(CustomJsonOp {
        id: PROTOCOL_ID.into(),
        required_auths: vec![],
        required_posting_auths: vec![sender.into()],
        json: json.to_string(),
    })
}

fn l1(from: &str, to: &str, amount_raw: u128, asset: L1Asset, memo: &str) -> HiveOperation {
    HiveOperation::Transfer(L1TransferOp {
        from: from.into(),
        to: to.into(),
        amount_raw,
        asset,
        memo: memo.into(),
    })
}

fn hive(from: &str, to: &str, amount_raw: u128, memo: &str) -> HiveOperation {
    l1(from, to, amount_raw, L1Asset::Hive, memo)
}

fn delegate(delegator: &str, delegatee: &str, vests_raw: u128) -> HiveOperation {
    HiveOperation::DelegateVestingShares(L1DelegateVestsOp {
        delegator: delegator.into(),
        delegatee: delegatee.into(),
        vesting_shares_raw: vests_raw,
    })
}

fn tx(id: String, operations: Vec<HiveOperation>) -> Vec<HiveTransaction> {
    vec![HiveTransaction { tx_id: id, operations }]
}

/// Fixture ops at offset `k` from the fixture start block `b0`.
fn fixture_ops(b0: u64, k: u64) -> Vec<HiveTransaction> {
    let id = |n: &str| format!("{n}-{k}");
    match k {
        0 => tx(
            id("setup"),
            vec![
                hive("alice", TOKEN_CREATE_FEE_ACCOUNT, SYMBOL_RESERVE_HIVE_RAW, "hivedex:reserve:ALPHA"),
                cj("alice", serde_json::json!({
                    "op": "token.create", "symbol": "ALPHA", "precision": 3,
                    "max_supply": ALPHA_SUPPLY.to_string(), "initial_supply": ALPHA_SUPPLY.to_string(),
                    "mintable": false
                })),
                // Order 1: 100,000.000 ALPHA for 100.000 HIVE. Order 2: 10,000.000 ALPHA for 10.000 HIVE.
                cj("alice", serde_json::json!({
                    "op": "order.create", "token": "ALPHA", "sell_amount": "100000000",
                    "want_hive": "100000", "expiry_block": b0 + 5_000
                })),
                cj("alice", serde_json::json!({
                    "op": "order.create", "token": "ALPHA", "sell_amount": "10000000",
                    "want_hive": "10000", "expiry_block": b0 + 5_000
                })),
                // Intents 1 & 2 both expire at b0 + 10.
                cj("alice", serde_json::json!({
                    "op": "intent.sell", "token": "ALPHA", "sell_amount": "1000000",
                    "min_hive": "1000", "solver": "solver1", "expiry_block": b0 + 10
                })),
                cj("alice", serde_json::json!({
                    "op": "intent.sell", "token": "ALPHA", "sell_amount": "1000000",
                    "min_hive": "1000", "solver": "solver1", "expiry_block": b0 + 10
                })),
                // HP launch by carol (delegatee == creator), 1 day, flat.
                hive("carol", TOKEN_CREATE_FEE_ACCOUNT, SYMBOL_RESERVE_HIVE_RAW, "hivedex:reserve:LNCH"),
                cj("carol", serde_json::json!({
                    "op": "token.create", "symbol": "LNCH", "precision": 3,
                    "max_supply": "28800000", "initial_supply": "0", "mintable": false,
                    "hp_launch": { "delegatee": "carol", "duration_blocks": 28800, "emission_curve": "flat" }
                })),
                // Token names with an invisible format char (U+200B) and combining-only marks.
                hive("dave", TOKEN_CREATE_FEE_ACCOUNT, SYMBOL_RESERVE_HIVE_RAW, "hivedex:reserve:ZWNAME"),
                cj("dave", serde_json::json!({
                    "op": "token.create", "symbol": "ZWNAME", "precision": 3,
                    "max_supply": "1000", "initial_supply": "1000", "mintable": false,
                    "metadata": { "name": "ZERO\u{200B}WIDTH" }
                })),
                hive("erin", TOKEN_CREATE_FEE_ACCOUNT, SYMBOL_RESERVE_HIVE_RAW, "hivedex:reserve:CMBNAME"),
                cj("erin", serde_json::json!({
                    "op": "token.create", "symbol": "CMBNAME", "precision": 3,
                    "max_supply": "1000", "initial_supply": "1000", "mintable": false,
                    "metadata": { "name": "\u{0301}\u{0301}" }
                })),
            ],
        ),
        1 => tx(
            id("claims"),
            vec![
                hive("bob", CLAIM_FEE_ACCOUNT, 10, "hivedex:claim:1:10000"), // c1: exact fill
                hive("bob", CLAIM_FEE_ACCOUNT, 10, "hivedex:claim:1:10000"), // c2: overpaid
                hive("bob", CLAIM_FEE_ACCOUNT, 10, "hivedex:claim:1:10000"), // c3: paid at expires_block
                hive("bob", CLAIM_FEE_ACCOUNT, 10, "hivedex:claim:1:10000"), // c4: HBD, then late HIVE
                hive("bob", CLAIM_FEE_ACCOUNT, 10, "hivedex:claim:2:10000"), // c5: late (same block as expiry hook)
                hive("bob", CLAIM_FEE_ACCOUNT, 10, "hivedex:claim:+1:10000"), // c6 pre-only (non-canonical)
                hive("bob", CLAIM_FEE_ACCOUNT, 10, "hivedex:claim:1:010000"), // c7 pre-only (non-canonical)
                delegate("dave", "carol", 1_000_000),
                delegate("gina", "nobody", 7),
            ],
        ),
        2 => tx(
            id("fills"),
            vec![
                hive("bob", "alice", 10_000, "hivedex:fill:1"),
                hive("bob", "alice", 10_001, "hivedex:fill:2"),
                l1("bob", "alice", 10_000, L1Asset::Hbd, "hivedex:fill:4"),
                hive("bob", "alice", 10_000, "hivedex:fill:1"),
                hive("mallory", "alice", 10_000, "hivedex:fill:3"),
                hive("bob", "carol", 10_000, "hivedex:fill:3"),
                hive("bob", "alice", 9_999, "hivedex:fill:3"),
                hive("bob", "alice", 10_000, "hivedex:fill:06"),
                hive("bob", "alice", 10_000, "hivedex:fill:999"),
            ],
        ),
        10 => tx(id("intent-at-expiry"), vec![hive("solver1", "alice", 1_000, "hivedex:fill_intent:1")]),
        11 => tx(id("intent-late"), vec![hive("solver1", "alice", 1_000, "hivedex:fill_intent:2")]),
        61 => tx(id("fill-at-expiry"), vec![hive("bob", "alice", 10_000, "hivedex:fill:3")]),
        62 => tx(id("late-same-block"), vec![hive("bob", "alice", 10_000, "hivedex:fill:5")]),
        70 => tx(id("late"), vec![hive("bob", "alice", 10_000, "hivedex:fill:4")]),
        150 => tx(
            id("set-meta"),
            vec![cj("alice", serde_json::json!({
                "op": "token.set_meta", "symbol": "ALPHA", "metadata": { "name": "AL\u{2060}PHA" }
            }))],
        ),
        28_805 => tx(
            id("post-launch-delegations"),
            vec![delegate("frank", "carol", 500_000), delegate("dave", "carol", 0)],
        ),
        28_806 => tx(
            id("launch-claims"),
            vec![
                cj_posting("dave", serde_json::json!({ "op": "token.claim_launch", "symbol": "LNCH" })),
                cj_posting("frank", serde_json::json!({ "op": "token.claim_launch", "symbol": "LNCH" })),
            ],
        ),
        _ => vec![],
    }
}

struct FixtureRun {
    _dir: TempDir,
    engine: Engine,
    summaries: Vec<BlockSummary>,
}

fn run_fixture(b0: u64, until_k: u64) -> FixtureRun {
    let dir = tempdir().unwrap();
    let engine = Engine::open(dir.path().join("sv2.redb"), b0).unwrap();
    let mut summaries = Vec::new();
    for k in 0..=until_k {
        summaries.push(engine.apply_block(&mk_block(b0 + k, fixture_ops(b0, k))).unwrap());
    }
    FixtureRun { _dir: dir, engine, summaries }
}

fn digest<'a>(items: impl Iterator<Item = &'a str>) -> String {
    let mut h = blake3::Hasher::new();
    for s in items {
        h.update(s.as_bytes());
        h.update(b"\n");
    }
    h.finalize().to_hex().to_string()
}

fn alpha_conserved(e: &Engine) -> u128 {
    ["alice", "bob", "solver1", CLAIM_FEE_ACCOUNT, "mallory", "carol"]
        .iter()
        .map(|a| e.get_balance(a, "ALPHA").unwrap())
        .sum()
}

#[test]
fn security_v2_pre_activation_replay_matches_recorded_roots() {
    const { assert!(PRE_B0 + LAST_K < SECURITY_V2_ACTIVATION_BLOCK) };
    let run = run_fixture(PRE_B0, LAST_K);
    let roots = digest(run.summaries.iter().map(|s| s.state_root.as_str()));
    let cps = digest(run.summaries.iter().filter_map(|s| s.checkpoint_root.as_deref()));
    let final_root = run.engine.status().unwrap().state_root;
    println!("PRE roots digest {roots}\nPRE checkpoints digest {cps}\nPRE final root {final_root}");
    assert_eq!(roots, GOLDEN_PRE_ROOTS_DIGEST);
    assert_eq!(cps, GOLDEN_PRE_CHECKPOINTS_DIGEST);
    assert_eq!(final_root, GOLDEN_PRE_FINAL_ROOT);

    // Legacy behaviour: only c1 (exact) and c6 (non-canonical `fill:06`) settled; no intent filled.
    let e = &run.engine;
    assert_eq!(e.get_balance("bob", "ALPHA").unwrap(), 2 * 9_975_000);
    assert_eq!(e.get_balance("solver1", "ALPHA").unwrap(), 0);
    assert!(e.get_token("ZWNAME").unwrap().is_some());
    assert!(e.get_token("CMBNAME").unwrap().is_some());
    assert_eq!(e.get_token("ALPHA").unwrap().unwrap().metadata.name, "AL\u{2060}PHA");
    assert_eq!(alpha_conserved(e), ALPHA_SUPPLY);
    assert_eq!(e.get_balance("dave", "LNCH").unwrap(), 28_800_000);

    // `fill.unmatched` is emitted pre-activation too (ungated): the roots above were recorded by
    // the code that had no such event, which proves it never reaches `state_root`/`checkpoint_root`.
    assert_eq!(unmatched(e, PRE_B0 + 2).len(), 7);
}

fn unmatched(e: &Engine, block_num: u64) -> Vec<EventRecord> {
    e.list_events_filtered(None, Some(block_num), Some("fill.unmatched"), None, 100)
        .unwrap()
}

fn read_order(e: &Engine, oid: u64) -> OrderRecord {
    let r = e.begin_read().unwrap();
    let t = r.open_table(ORDERS).unwrap();
    serde_json::from_slice(t.get(oid).unwrap().unwrap().value()).unwrap()
}

fn read_claim(e: &Engine, cid: u64) -> Option<ClaimRecord> {
    let r = e.begin_read().unwrap();
    let t = r.open_table(CLAIMS).unwrap();
    t.get(cid)
        .unwrap()
        .map(|v| serde_json::from_slice(v.value()).unwrap())
}

fn hp_index_len(e: &Engine, delegatee: &str) -> usize {
    let r = e.begin_read().unwrap();
    let t = r.open_table(HP_LAUNCHES_BY_DELEGATEE).unwrap();
    t.range((delegatee, "")..=(delegatee, "\u{10ffff}"))
        .unwrap()
        .count()
}

#[test]
fn security_v2_post_activation_rules() {
    let mut run = run_fixture(POST_B0, 1);
    let e = &run.engine;
    // Non-canonical claim memos (`+1`, `010000`) create no claim; invisible/combining names rejected.
    assert!(read_claim(e, 5).is_some());
    assert!(read_claim(e, 6).is_none());
    assert!(e.get_token("ZWNAME").unwrap().is_none());
    assert!(e.get_token("CMBNAME").unwrap().is_none());
    assert_eq!(hp_index_len(e, "carol"), 1);

    let step = |run: &mut FixtureRun, to_k: u64| {
        let from = run.summaries.len() as u64;
        for k in from..=to_k {
            let s = run
                .engine
                .apply_block(&mk_block(POST_B0 + k, fixture_ops(POST_B0, k)))
                .unwrap();
            run.summaries.push(s);
        }
    };

    // k=2: exact fill (c1) and overpayment (c2) settle; the other 7 fill transfers are traced.
    step(&mut run, 2);
    let e = &run.engine;
    assert_eq!(e.get_balance("bob", "ALPHA").unwrap(), 2 * 9_975_000);
    assert_eq!(read_claim(e, 2).unwrap().status, ClaimStatus::Filled);
    let ev = unmatched(e, POST_B0 + 2);
    let reasons: Vec<&str> = ev.iter().map(|x| x.details["reason"].as_str().unwrap()).collect();
    assert_eq!(
        reasons,
        vec![
            "fill must be paid in HIVE",
            "rejected: claim already filled",
            "rejected: fill sender/recipient does not match claim buyer/seller",
            "rejected: fill sender/recipient does not match claim buyer/seller",
            "rejected: fill amount below claim expected_hive",
            "non-canonical number in memo",
            "rejected: claim not found",
        ]
    );
    assert_eq!(ev[0].details["asset"], "HBD");
    assert_eq!(ev[0].details["claim_id"], 4);
    assert_eq!(ev[0].details["amount"], "10000");
    assert_eq!(ev[0].details["tx_id"], "fills-2");
    assert_eq!(ev[2].details["from"], "mallory");
    assert_eq!(ev[3].details["to"], "carol");

    // k=10: intent fill exactly at expiry_block is accepted; k=11 is too late for intent 2.
    step(&mut run, 9);
    assert_eq!(
        run.engine.list_intents(None, None, None, Some(IntentStatus::Open), 10).unwrap().len(),
        2
    );
    step(&mut run, 11);
    let e = &run.engine;
    assert_eq!(e.get_balance("solver1", "ALPHA").unwrap(), 997_500);
    assert_eq!(unmatched(e, POST_B0 + 11).len(), 1);
    assert_eq!(unmatched(e, POST_B0 + 11)[0].details["intent_id"], 2);

    // k=61 == claim.expires_block: the hook has not expired c3/c4/c5 yet; c3 pays on time.
    step(&mut run, 61);
    let e = &run.engine;
    assert_eq!(read_claim(e, 3).unwrap().status, ClaimStatus::Filled);
    assert_eq!(read_claim(e, 4).unwrap().status, ClaimStatus::Active);
    assert_eq!(read_claim(e, 5).unwrap().status, ClaimStatus::Active);
    assert_eq!(e.get_balance("bob", "ALPHA").unwrap(), 3 * 9_975_000);

    // k=62: the hook expires c4/c5 (tokens back to their orders) and, in the same block, the late
    // exact payment for c5 settles from order 2's unclaimed tokens: order 2 is filled, no double credit.
    let alice_before = run.engine.get_balance("alice", "ALPHA").unwrap();
    step(&mut run, 62);
    let e = &run.engine;
    assert_eq!(read_claim(e, 4).unwrap().status, ClaimStatus::Expired);
    assert_eq!(read_claim(e, 5).unwrap().status, ClaimStatus::Filled);
    let o2 = read_order(e, 2);
    assert_eq!((o2.sell_available, o2.sell_claimed, o2.status), (0, 0, OrderStatus::Filled));
    assert_eq!(e.get_balance("alice", "ALPHA").unwrap(), alice_before);
    assert_eq!(e.get_balance("bob", "ALPHA").unwrap(), 4 * 9_975_000);
    let late_ev = e
        .list_events_filtered(None, Some(POST_B0 + 62), Some("order.filled"), None, 10)
        .unwrap();
    assert_eq!(late_ev[0].details["late"], true);

    // k=70: late payment for c4 settles from order 1, which is still open with enough tokens.
    let o1_before = read_order(&run.engine, 1);
    step(&mut run, 70);
    let e = &run.engine;
    assert_eq!(read_claim(e, 4).unwrap().status, ClaimStatus::Filled);
    let o1 = read_order(e, 1);
    assert_eq!(o1.sell_available, o1_before.sell_available - 10_000_000);
    assert_eq!(o1.status, OrderStatus::Open);
    assert_eq!(e.get_balance("bob", "ALPHA").unwrap(), 5 * 9_975_000);

    // k=150: set_meta with U+2060 in the name is rejected.
    step(&mut run, 150);
    assert_eq!(run.engine.get_token("ALPHA").unwrap().unwrap().metadata.name, "");

    // HP launch finishes at k=28_801; the first delegation op after that prunes it from the index,
    // later delegation ops skip it, and the delegator's already-earned rewards stay claimable.
    step(&mut run, 28_804);
    assert_eq!(hp_index_len(&run.engine, "carol"), 1);
    step(&mut run, LAST_K);
    let e = &run.engine;
    assert_eq!(hp_index_len(e, "carol"), 0);
    assert_eq!(e.get_balance("dave", "LNCH").unwrap(), 28_800_000);
    assert_eq!(e.get_balance("frank", "LNCH").unwrap(), 0);
    let lnch = e.get_token("LNCH").unwrap().unwrap();
    assert_eq!(lnch.supply, 28_800_000);

    // Orders expired at b0 + 5000 and refunded: every ALPHA unit is accounted for.
    assert_eq!(alpha_conserved(e), ALPHA_SUPPLY);
    assert_ne!(
        run.engine.status().unwrap().state_root,
        GOLDEN_PRE_FINAL_ROOT,
        "sanity: different fixture block range"
    );
}

/// Claims and intents that straddle the activation block switch to the inclusive window cleanly.
#[test]
fn security_v2_activation_boundary_for_inclusive_expiry() {
    // Claims made at A - 60 expire at exactly A.
    let b0 = SECURITY_V2_ACTIVATION_BLOCK - 61;
    let dir = tempdir().unwrap();
    let e = Engine::open(dir.path().join("boundary.redb"), b0).unwrap();
    let ops = |k: u64| -> Vec<HiveTransaction> {
        match k {
            0 => tx(
                "setup".into(),
                vec![
                    hive("alice", TOKEN_CREATE_FEE_ACCOUNT, SYMBOL_RESERVE_HIVE_RAW, "hivedex:reserve:ALPHA"),
                    cj("alice", serde_json::json!({
                        "op": "token.create", "symbol": "ALPHA", "precision": 3,
                        "max_supply": "1000000000", "initial_supply": "1000000000", "mintable": false
                    })),
                    cj("alice", serde_json::json!({
                        "op": "order.create", "token": "ALPHA", "sell_amount": "100000000",
                        "want_hive": "100000", "expiry_block": b0 + 5_000
                    })),
                ],
            ),
            1 => tx(
                "claims".into(),
                vec![
                    hive("bob", CLAIM_FEE_ACCOUNT, 10, "hivedex:claim:1:10000"),
                    hive("bob", CLAIM_FEE_ACCOUNT, 10, "hivedex:claim:1:10000"),
                ],
            ),
            61 => tx("pay".into(), vec![hive("bob", "alice", 10_000, "hivedex:fill:1")]),
            _ => vec![],
        }
    };
    for k in 0..=61 {
        e.apply_block(&mk_block(b0 + k, ops(k))).unwrap();
    }
    assert_eq!(b0 + 61, SECURITY_V2_ACTIVATION_BLOCK);
    assert_eq!(read_claim(&e, 1).unwrap().expires_block, SECURITY_V2_ACTIVATION_BLOCK);
    assert_eq!(read_claim(&e, 1).unwrap().status, ClaimStatus::Filled);
    assert_eq!(read_claim(&e, 2).unwrap().status, ClaimStatus::Active);
    e.apply_block(&mk_block(b0 + 62, vec![])).unwrap();
    assert_eq!(read_claim(&e, 2).unwrap().status, ClaimStatus::Expired);
    assert_eq!(read_order(&e, 1).sell_claimed, 0);
}

/// From activation, `checkpoint_root` also commits to the `META` id counters and the nine consensus
/// index tables; before activation, changing them leaves the checkpoint untouched.
#[test]
fn security_v2_checkpoint_covers_meta_counters_and_index_tables() {
    let run = run_fixture(POST_B0, 1);
    let pre = SECURITY_V2_ACTIVATION_BLOCK - 1;
    let post = SECURITY_V2_ACTIVATION_BLOCK;
    let roots = |w: &WriteTransaction| {
        (
            compute_checkpoint_root(w, pre).unwrap(),
            compute_checkpoint_root(w, post).unwrap(),
        )
    };

    type Poke = fn(&WriteTransaction);
    let pokes: [(&str, Poke); 11] = [
        ("next_claim_id", |w| {
            w.open_table(META).unwrap().insert("next_claim_id", 99u64.to_be_bytes().as_slice()).unwrap();
        }),
        ("next_unstake_id", |w| {
            w.open_table(META).unwrap().insert("next_unstake_id", 99u64.to_be_bytes().as_slice()).unwrap();
        }),
        ("account_open_orders", |w| {
            w.open_table(ACCOUNT_OPEN_ORDERS).unwrap().insert("alice", 7u64).unwrap();
        }),
        ("account_open_intents", |w| {
            w.open_table(ACCOUNT_OPEN_INTENTS).unwrap().insert("alice", 7u64).unwrap();
        }),
        ("account_pending_unstakes", |w| {
            w.open_table(ACCOUNT_PENDING_UNSTAKES).unwrap().insert("alice:ALPHA", 1u64).unwrap();
        }),
        ("hp_launches_by_delegatee", |w| {
            w.open_table(HP_LAUNCHES_BY_DELEGATEE).unwrap().remove(("carol", "LNCH")).unwrap();
        }),
        ("stakers_by_symbol", |w| {
            w.open_table(STAKERS_BY_SYMBOL).unwrap().insert(("ALPHA", "zed"), ()).unwrap();
        }),
        ("open_orders_by_expiry", |w| {
            w.open_table(OPEN_ORDERS_BY_EXPIRY).unwrap().insert((1u64, 99u64), ()).unwrap();
        }),
        ("active_claims_by_expiry", |w| {
            w.open_table(ACTIVE_CLAIMS_BY_EXPIRY).unwrap().insert((1u64, 99u64), ()).unwrap();
        }),
        ("open_intents_by_expiry", |w| {
            w.open_table(OPEN_INTENTS_BY_EXPIRY).unwrap().insert((1u64, 99u64), ()).unwrap();
        }),
        ("pending_unstakes_by_unlock", |w| {
            w.open_table(PENDING_UNSTAKES_BY_UNLOCK).unwrap().insert((1u64, 99u64), ()).unwrap();
        }),
    ];
    for (name, poke) in pokes {
        let w = run.engine.begin_write().unwrap();
        let (pre_before, post_before) = roots(&w);
        assert_ne!(pre_before, post_before);
        poke(&w);
        let (pre_after, post_after) = roots(&w);
        assert_eq!(pre_before, pre_after, "{name} must not affect a pre-activation checkpoint");
        assert_ne!(post_before, post_after, "{name} must affect a post-activation checkpoint");
        w.abort().unwrap();
    }
    // `next_event_id` (non-consensus) stays out of both.
    let w = run.engine.begin_write().unwrap();
    let before = roots(&w);
    w.open_table(META).unwrap().insert("next_event_id", 999u64.to_be_bytes().as_slice()).unwrap();
    assert_eq!(before, roots(&w));
    w.abort().unwrap();
}

/// `token.create` with `hp_launch` counts the delegatee's active launches. From activation the
/// count judges each launch at the current block and prunes finished ones from the index.
#[test]
fn security_v2_active_launch_count_prunes_finished_launches() {
    let run = run_fixture(POST_B0, 1);
    let w = run.engine.begin_write().unwrap();
    // Make LNCH one active block short of finishing, with a live delegation.
    let mut tok = read_token_w(&w, "LNCH").unwrap().unwrap();
    let hp = tok.hp_launch.as_mut().unwrap();
    hp.active_blocks_elapsed = hp.duration_blocks - 1;
    hp.last_reward_block = POST_B0 + 1;
    hp.total_delegated_vests = 1_000_000;
    let b = serde_json::to_vec(&tok).unwrap();
    w.open_table(TOKENS).unwrap().insert("LNCH", b.as_slice()).unwrap();

    let mut m = OpMutations::default();
    // Legacy rule (stored state only): still counted as active, nothing pruned.
    assert_eq!(count_active_hp_launches_for_delegatee(&w, &mut m, "carol", POST_B0 - 1).unwrap(), 1);
    assert!(m.hp_launches_by_delegatee_del.is_empty());
    // SECURITY_V2 at a block where the launch has finished: not active, and pruned.
    assert_eq!(count_active_hp_launches_for_delegatee(&w, &mut m, "carol", POST_B0 + 2).unwrap(), 0);
    assert!(m
        .hp_launches_by_delegatee_del
        .contains(&("carol".to_string(), "LNCH".to_string())));
    w.abort().unwrap();
}

/// Overpaying a claim or SWAP intent by 250,000 HIVE must NEVER inflate `usage_leaderboard`
/// volume or `SWAP` OHLCV candles beyond contractual notional (`expected_hive` / `min_hive`).
#[test]
fn overpayment_tips_do_not_inflate_leaderboard_or_candles() {
    let dir = tempfile::tempdir().unwrap();
    let b0 = UNIFIED_MIN_TRADE_ACTIVATION_BLOCK + 10;
    let e = Engine::open(dir.path().join("db.redb"), b0).unwrap();

    e.apply_block(&mk_block(
        b0,
        tx(
            "setup".into(),
            vec![
                hive("alice", TOKEN_CREATE_FEE_ACCOUNT, 50_000, "hivedex:reserve:PWN"),
                hive("carol", TOKEN_CREATE_FEE_ACCOUNT, 50_000, "hivedex:reserve:SWAP"),
                cj(
                    "alice",
                    serde_json::json!({
                        "op": "token.create", "symbol": "PWN", "precision": 3,
                        "max_supply": "1000000", "initial_supply": "1000000", "mintable": false
                    }),
                ),
                cj(
                    "carol",
                    serde_json::json!({
                        "op": "token.create", "symbol": "SWAP", "precision": 3,
                        "max_supply": "1000000", "initial_supply": "1000000", "mintable": false
                    }),
                ),
                cj(
                    "alice",
                    serde_json::json!({
                        "op": "order.create", "token": "PWN",
                        "sell_amount": "1000", "want_hive": "100", "expiry_block": b0 + 500
                    }),
                ),
                cj(
                    "carol",
                    serde_json::json!({
                        "op": "intent.sell", "token": "SWAP",
                        "sell_amount": "1000", "min_hive": "100",
                        "solver": "dave", "expiry_block": b0 + 50
                    }),
                ),
            ],
        ),
    ))
    .unwrap();

    e.apply_block(&mk_block(
        b0 + 1,
        tx(
            "claim_and_overpay".into(),
            vec![
                hive("bob", CLAIM_FEE_ACCOUNT, 1, "hivedex:claim:1:100"),
                hive("bob", "alice", 250_000_000, "hivedex:fill:1"),
                hive("dave", "carol", 250_000_000, "hivedex:fill_intent:1"),
            ],
        ),
    ))
    .unwrap();

    // Leaderboard must score contractual 100 raw (0.100 HIVE), never the 250,000 HIVE tip.
    let (_, _, rows, _) = e.usage_leaderboard(10_000, 25).unwrap();
    let bob = rows.iter().find(|r| r.account == "bob").expect("bob scored");
    let carol = rows.iter().find(|r| r.account == "carol").expect("carol scored");
    assert_eq!(bob.hive_volume_raw, 100);
    assert_eq!(carol.hive_volume_raw, 100);

    // SWAP candle must reflect contractual 0.100 HIVE / 1.000 SWAP = 0.100 HIVE, never 250,000.
    let candles = e.list_market_candles("SWAP", CandleInterval::H1, 10).unwrap();
    assert_eq!(candles.len(), 1);
    assert!((candles[0].close - 0.1).abs() < 1e-9, "got close={}", candles[0].close);
    assert_eq!(candles[0].volume_hive, 100);
}

/// SECURITY_V3: finished HP-launch delegations prune the index and short-circuit without mutating
/// `HP_DELEGATORS` / `total_delegated_vests` or emitting `hp_launch.delegation_updated`.
#[test]
fn security_v3_finished_hp_launch_delegation_does_not_mutate_state() {
    let dir = tempfile::tempdir().unwrap();
    let b0 = SECURITY_V3_ACTIVATION_BLOCK;
    let e = Engine::open(dir.path().join("db.redb"), b0).unwrap();

    e.apply_block(&mk_block(
        b0,
        tx(
            "create".into(),
            vec![
                hive("carol", TOKEN_CREATE_FEE_ACCOUNT, 50_000, "hivedex:reserve:FIN"),
                cj(
                    "carol",
                    serde_json::json!({
                        "op": "token.create", "symbol": "FIN", "precision": 3,
                        "max_supply": "1000000", "initial_supply": "0", "mintable": false,
                        "hp_launch": { "delegatee": "carol", "duration_blocks": MIN_HP_LAUNCH_DURATION_BLOCKS }
                    }),
                ),
            ],
        ),
    ))
    .unwrap();

    // Fast-forward stored launch state to finished while still present in HP_LAUNCHES_BY_DELEGATEE.
    {
        let w = e.begin_write().unwrap();
        let mut tok = read_token_w(&w, "FIN").unwrap().unwrap();
        let hp = tok.hp_launch.as_mut().unwrap();
        hp.active_blocks_elapsed = hp.duration_blocks;
        hp.last_reward_block = b0;
        let b = serde_json::to_vec(&tok).unwrap();
        w.open_table(TOKENS).unwrap().insert("FIN", b.as_slice()).unwrap();
        w.commit().unwrap();
    }

    e.apply_block(&mk_block(
        b0 + 1,
        tx("late_del".into(), vec![delegate("dave", "carol", 5_000_000)]),
    ))
    .unwrap();

    // Index pruned, zero state mutation to HP_DELEGATORS or total_delegated_vests, no event emitted.
    let tok = e.get_token("FIN").unwrap().unwrap();
    assert_eq!(tok.hp_launch.unwrap().total_delegated_vests, 0);
    let evs = e
        .list_events_filtered(Some("dave"), None, Some("hp_launch.delegation_updated"), None, 10)
        .unwrap();
    assert!(evs.is_empty());
}

/// SECURITY_V3: metadata URLs and descriptions reject invisible format chars (`Cf`, incl. U+061C);
/// pre-V3 blocks preserve legacy acceptance.
#[test]
fn security_v3_rejects_invisible_format_chars_in_metadata_urls() {
    let meta = TokenMetadata {
        name: "Clean".into(),
        website: "https://ex\u{061C}ample.com".into(),
        ..Default::default()
    };
    assert!(meta.validate().is_ok());
    assert!(meta.validate_name_v2().is_ok());
    assert!(meta.validate_v3().is_err());

    let dir = tempfile::tempdir().unwrap();
    let b0 = SECURITY_V3_ACTIVATION_BLOCK - 1;
    let e = Engine::open(dir.path().join("db.redb"), b0).unwrap();
    e.apply_block(&mk_block(
        b0,
        tx(
            "pre_v3".into(),
            vec![
                hive("alice", TOKEN_CREATE_FEE_ACCOUNT, 50_000, "hivedex:reserve:PRE"),
                cj(
                    "alice",
                    serde_json::json!({
                        "op": "token.create", "symbol": "PRE", "precision": 3,
                        "max_supply": "1000", "initial_supply": "1000", "mintable": false,
                        "metadata": { "name": "Pre", "website": "https://ex\u{061C}ample.com" }
                    }),
                ),
            ],
        ),
    ))
    .unwrap();
    assert!(e.get_token("PRE").unwrap().is_some());

    e.apply_block(&mk_block(
        b0 + 1,
        tx(
            "post_v3".into(),
            vec![
                hive("alice", TOKEN_CREATE_FEE_ACCOUNT, 50_000, "hivedex:reserve:POST"),
                cj(
                    "alice",
                    serde_json::json!({
                        "op": "token.create", "symbol": "POST", "precision": 3,
                        "max_supply": "1000", "initial_supply": "1000", "mintable": false,
                        "metadata": { "name": "Post", "website": "https://ex\u{061C}ample.com" }
                    }),
                ),
            ],
        ),
    ))
    .unwrap();
    assert!(e.get_token("POST").unwrap().is_none());
}

/// Paged + recipient-filtered `list_events_filtered_paged` prevents 50+ spam `fill.unmatched`
/// transfers from eclipsing an older eligible refund for our account.
#[test]
fn fill_unmatched_recipient_filter_and_cursor_pagination() {
    let dir = tempfile::tempdir().unwrap();
    let b0 = SECURITY_V3_ACTIVATION_BLOCK;
    let e = Engine::open(dir.path().join("db.redb"), b0).unwrap();

    // 1 genuine unmatched fill to mm-bot, followed by 60 spam unmatched fills to another account.
    e.apply_block(&mk_block(
        b0,
        tx("victim".into(), vec![hive("alice", "mm-bot", 5_000, "hivedex:fill:999")]),
    ))
    .unwrap();
    for k in 1..=60u64 {
        e.apply_block(&mk_block(
            b0 + k,
            tx(format!("spam_{k}"), vec![hive("mallory", "mallory2", 1, "hivedex:fill:999")]),
        ))
        .unwrap();
    }

    // Unfiltered limit=50 misses the victim event; `to = Some("mm-bot")` finds it cleanly!
    let unfiltered = e
        .list_events_filtered(None, None, Some("fill.unmatched"), None, 50)
        .unwrap();
    assert!(!unfiltered.iter().any(|ev| ev.details["to"] == "mm-bot"));

    let filtered = e
        .list_events_filtered_paged(None, Some("mm-bot"), None, Some("fill.unmatched"), None, None, 50)
        .unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].details["from"], "alice");

    // Cursor pagination (`before_event_id`) walks past the newest page.
    let page1 = e
        .list_events_filtered_paged(None, None, None, Some("fill.unmatched"), None, None, 30)
        .unwrap();
    assert_eq!(page1.len(), 30);
    let cursor = page1.last().unwrap().event_id;
    let page2 = e
        .list_events_filtered_paged(None, None, None, Some("fill.unmatched"), None, Some(cursor), 35)
        .unwrap();
    assert_eq!(page2.len(), 31);
    assert!(page2.iter().any(|ev| ev.details["to"] == "mm-bot"));
}

/// SECURITY_V3: a backlogged Active claim past `expires_block` cannot settle if the underlying
/// order was cancelled or expired.
#[test]
fn security_v3_rejects_stale_active_claim_on_cancelled_order() {
    let dir = tempfile::tempdir().unwrap();
    let b0 = SECURITY_V3_ACTIVATION_BLOCK;
    let e = Engine::open(dir.path().join("db.redb"), b0).unwrap();

    e.apply_block(&mk_block(
        b0,
        tx(
            "setup".into(),
            vec![
                hive("alice", TOKEN_CREATE_FEE_ACCOUNT, 50_000, "hivedex:reserve:STALE"),
                cj(
                    "alice",
                    serde_json::json!({
                        "op": "token.create", "symbol": "STALE", "precision": 3,
                        "max_supply": "100000", "initial_supply": "100000", "mintable": false
                    }),
                ),
                cj(
                    "alice",
                    serde_json::json!({
                        "op": "order.create", "token": "STALE",
                        "sell_amount": "10000", "want_hive": "1000", "expiry_block": b0 + 500
                    }),
                ),
            ],
        ),
    ))
    .unwrap();

    e.apply_block(&mk_block(
        b0 + 1,
        tx(
            "claim_and_cancel".into(),
            vec![
                hive("bob", CLAIM_FEE_ACCOUNT, 1, "hivedex:claim:1:100"),
                cj("alice", serde_json::json!({ "op": "order.cancel", "order_id": 1 })),
            ],
        ),
    ))
    .unwrap();

    // Simulate a backlogged expiry hook: move claim #1's `expires_block` behind `b0 + 2` while
    // keeping its status `Active`, then try to fill it on block `b0 + 2`.
    {
        let w = e.begin_write().unwrap();
        let mut claim = read_claim_w(&w, 1).unwrap().unwrap();
        claim.expires_block = b0 + 1;
        let b = serde_json::to_vec(&claim).unwrap();
        w.open_table(CLAIMS).unwrap().insert(1, b.as_slice()).unwrap();
        w.commit().unwrap();
    }

    let r = e
        .apply_block(&mk_block(
            b0 + 2,
            tx("stale_fill".into(), vec![hive("bob", "alice", 100, "hivedex:fill:1")]),
        ))
        .unwrap();
    assert_eq!(r.ops_applied, 0);
    assert_eq!(read_claim(&e, 1).unwrap().status, ClaimStatus::Active);
}

// ---------------------------------------------------------------------------
// SECURITY_V4: reward claims and partial order claims.
// ---------------------------------------------------------------------------

/// Pre-activation fixture start. Offset 5 is a checkpoint block (112,620,000).
const V4_PRE_B0: u64 = 112_619_995;
const V4_LAST_K: u64 = 10;

/// Recorded by running this fixture on the code BEFORE any SECURITY_V4 change (commit 7745c63).
const V4_GOLDEN_PRE_ROOTS_DIGEST: &str = "49b30cd45cce2a1fc357012b08bd7f5bda461c1b76ac938f367c349e696c6a44";
const V4_GOLDEN_PRE_CHECKPOINTS_DIGEST: &str = "2221928294d82dfd909bfa3231a563a24ace4c5704ef9d2fc08702f4e9c23088";
const V4_GOLDEN_PRE_FINAL_ROOT: &str = "b090be156747bc024c0680ee0b5f6d933266ba73475396037430fd5fc351b546";

/// Fixture ops at offset `k` from the fixture start block `b0`.
///
/// - `STK` (precision 0, staking on): bob stakes 3 and carol 4, 10 STK are distributed, bob adds 1
///   stake and claims in the same block, 8 more STK are distributed, both claim.
/// - `LNCH` (HP launch, 1.000 LNCH per block): dave delegates 3 VESTS and frank 4, dave raises to 4
///   and claims in the same block, both claim two blocks later.
/// - `COARSE` (precision 0): order 1 sells 10 COARSE for 50.000 HIVE (5.000 HIVE each). Claim 1 asks
///   for 9.999 HIVE worth (1 COARSE), claim 2 for exactly 2 COARSE, claim 3 sweeps the rest.
fn v4_fixture_ops(b0: u64, k: u64) -> Vec<HiveTransaction> {
    let id = |n: &str| format!("v4-{n}-{k}");
    let reserve = |sym: &str| {
        hive("alice", TOKEN_CREATE_FEE_ACCOUNT, SYMBOL_RESERVE_HIVE_RAW, &format!("hivedex:reserve:{sym}"))
    };
    let claim_rewards = |who: &str| cj_posting(who, serde_json::json!({ "op": "token.claim_stake_rewards", "symbol": "STK" }));
    let claim_launch = |who: &str| cj_posting(who, serde_json::json!({ "op": "token.claim_launch", "symbol": "LNCH" }));
    let stake = |who: &str, amount: &str| cj(who, serde_json::json!({ "op": "token.stake", "symbol": "STK", "amount": amount }));
    let distribute = |amount: &str| cj("alice", serde_json::json!({ "op": "token.distribute_stakers", "symbol": "STK", "amount": amount }));
    match k {
        0 => tx(
            id("setup"),
            vec![
                reserve("STK"),
                cj("alice", serde_json::json!({
                    "op": "token.create", "symbol": "STK", "precision": 0,
                    "max_supply": "1000000", "initial_supply": "1000000", "mintable": false,
                    "unstake_cooldown_blocks": 1200
                })),
                cj("alice", serde_json::json!({ "op": "token.transfer", "symbol": "STK", "to": "bob", "amount": "1000" })),
                cj("alice", serde_json::json!({ "op": "token.transfer", "symbol": "STK", "to": "carol", "amount": "1000" })),
                reserve("LNCH"),
                cj("alice", serde_json::json!({
                    "op": "token.create", "symbol": "LNCH", "precision": 3,
                    "max_supply": "28800000", "initial_supply": "0", "mintable": false,
                    "hp_launch": {
                        "delegatee": "alice", "duration_blocks": 28800,
                        "emission_curve": "flat", "stake_on_claim": false
                    }
                })),
                reserve("COARSE"),
                cj("alice", serde_json::json!({
                    "op": "token.create", "symbol": "COARSE", "precision": 0,
                    "max_supply": "1000", "initial_supply": "1000", "mintable": false
                })),
                cj("alice", serde_json::json!({
                    "op": "order.create", "token": "COARSE", "sell_amount": "10",
                    "want_hive": "50000", "expiry_block": b0 + 5_000
                })),
            ],
        ),
        1 => tx(
            id("join"),
            vec![stake("bob", "3"), stake("carol", "4"), delegate("dave", "alice", 3), delegate("frank", "alice", 4)],
        ),
        2 => tx(id("distribute-1"), vec![distribute("10")]),
        3 => tx(
            id("raise-and-claim"),
            vec![stake("bob", "1"), claim_rewards("bob"), delegate("dave", "alice", 4), claim_launch("dave")],
        ),
        4 => tx(id("distribute-2"), vec![distribute("8")]),
        5 => tx(
            id("claims"),
            vec![claim_rewards("bob"), claim_rewards("carol"), claim_launch("dave"), claim_launch("frank")],
        ),
        6 => tx(id("partial-claim"), vec![hive("bob", CLAIM_FEE_ACCOUNT, 10, "hivedex:claim:1:9999")]),
        7 => tx(id("pay-exact-price"), vec![hive("bob", "alice", 5_000, "hivedex:fill:1")]),
        8 => tx(
            id("exact-and-sweep-claims"),
            vec![
                hive("bob", CLAIM_FEE_ACCOUNT, 10, "hivedex:claim:1:10000"),
                hive("carol", CLAIM_FEE_ACCOUNT, 35, "hivedex:claim:1:35000"),
            ],
        ),
        9 => tx(id("pay-requested"), vec![hive("bob", "alice", 9_999, "hivedex:fill:1")]),
        _ => vec![],
    }
}

fn run_v4_fixture(b0: u64, until_k: u64) -> FixtureRun {
    let dir = tempdir().unwrap();
    let engine = Engine::open(dir.path().join("sv4.redb"), b0).unwrap();
    let mut summaries = Vec::new();
    for k in 0..=until_k {
        summaries.push(engine.apply_block(&mk_block(b0 + k, v4_fixture_ops(b0, k))).unwrap());
    }
    FixtureRun { _dir: dir, engine, summaries }
}

fn stake_reward_rec(e: &Engine, symbol: &str, account: &str) -> StakeRewardAccountRecord {
    let r = e.begin_read().unwrap();
    let t = r.open_table(STAKE_REWARD_ACCOUNTS).unwrap();
    let key = symbol_account_key(symbol, account);
    serde_json::from_slice(t.get(key.as_str()).unwrap().unwrap().value()).unwrap()
}

fn hp_delegator_rec(e: &Engine, symbol: &str, account: &str) -> HpDelegatorRecord {
    let r = e.begin_read().unwrap();
    let t = r.open_table(HP_DELEGATORS).unwrap();
    let key = symbol_account_key(symbol, account);
    serde_json::from_slice(t.get(key.as_str()).unwrap().unwrap().value()).unwrap()
}

#[test]
fn security_v4_pre_activation_replay_matches_recorded_roots() {
    const { assert!(V4_PRE_B0 + V4_LAST_K < SECURITY_V4_ACTIVATION_BLOCK) };
    let run = run_v4_fixture(V4_PRE_B0, V4_LAST_K);
    let roots = digest(run.summaries.iter().map(|s| s.state_root.as_str()));
    let cps = digest(run.summaries.iter().filter_map(|s| s.checkpoint_root.as_deref()));
    let final_root = run.engine.status().unwrap().state_root;
    println!("V4 PRE roots digest {roots}\nV4 PRE checkpoints digest {cps}\nV4 PRE final root {final_root}");
    assert_eq!(roots, V4_GOLDEN_PRE_ROOTS_DIGEST);
    assert_eq!(cps, V4_GOLDEN_PRE_CHECKPOINTS_DIGEST);
    assert_eq!(final_root, V4_GOLDEN_PRE_FINAL_ROOT);

    // Prior rules. A claim stores the account's rounded-down entitlement as its reward debt.
    let e = &run.engine;
    assert_eq!(e.get_balance("bob", "STK").unwrap(), 1_000 - 4 + 4 + 4);
    assert_eq!(e.get_balance("carol", "STK").unwrap(), 1_000 - 4 + 9);
    assert_eq!(stake_reward_rec(e, "STK", "bob").reward_debt, "9");
    assert_eq!(e.get_balance("dave", "LNCH").unwrap(), 857 + 1_000);
    assert_eq!(e.get_balance("frank", "LNCH").unwrap(), 2_142);
    assert_eq!(hp_delegator_rec(e, "LNCH", "dave").reward_debt, "2142");

    // A partial claim expects the requested HIVE amount, so paying the exact price of the reserved
    // token does not settle it and paying the requested amount does.
    let c1 = read_claim(e, 1).unwrap();
    assert_eq!((c1.token_amount, c1.expected_hive, c1.status), (1, 9_999, ClaimStatus::Filled));
    assert_eq!(unmatched(e, V4_PRE_B0 + 7).len(), 1);
    assert_eq!(unmatched(e, V4_PRE_B0 + 9).len(), 0);
    assert_eq!((read_claim(e, 2).unwrap().token_amount, read_claim(e, 2).unwrap().expected_hive), (2, 10_000));
    assert_eq!((read_claim(e, 3).unwrap().token_amount, read_claim(e, 3).unwrap().expected_hive), (7, 35_000));
}

#[test]
fn security_v4_post_activation_rules() {
    let b0 = SECURITY_V4_ACTIVATION_BLOCK;
    let run = run_v4_fixture(b0, V4_LAST_K);
    let e = &run.engine;

    // A claim never lowers reward debt: bob's and dave's same-block claims keep the rounded-up debt
    // set when they raised their stake and delegation, so the next claim pays one unit less.
    assert_eq!(e.get_balance("bob", "STK").unwrap(), 1_000 - 4 + 4 + 3);
    assert_eq!(e.get_balance("carol", "STK").unwrap(), 1_000 - 4 + 9);
    assert_eq!(stake_reward_rec(e, "STK", "bob").reward_debt, "9");
    assert_eq!(stake_reward_rec(e, "STK", "bob").pending_claimable, 0);
    assert_eq!(e.get_balance("dave", "LNCH").unwrap(), 857 + 999);
    assert_eq!(e.get_balance("frank", "LNCH").unwrap(), 2_142);
    assert_eq!(hp_delegator_rec(e, "LNCH", "dave").reward_debt, "2142");
    let stk = e.get_token("STK").unwrap().unwrap().stake_rewards;
    assert_eq!((stk.total_distributed, stk.total_claimed), (18, 4 + 3 + 9));

    // A partial claim expects the exact price of the tokens it reserves: 1 COARSE = 5.000 HIVE.
    let c1 = read_claim(e, 1).unwrap();
    assert_eq!((c1.token_amount, c1.expected_hive, c1.status), (1, 5_000, ClaimStatus::Filled));
    assert_eq!(unmatched(e, b0 + 7).len(), 0);
    let claimed = e
        .list_events_filtered(None, Some(b0 + 6), Some("order.claimed"), None, 10)
        .unwrap();
    assert_eq!(claimed[0].details["expected_hive"], "5000");
    assert_eq!(claimed[0].details["token_amount"], "1");
    // The later payment of the requested amount finds the claim already settled.
    assert_eq!(unmatched(e, b0 + 9).len(), 1);
    // A claim for an exact number of tokens and a full sweep are priced as before.
    let (c2, c3) = (read_claim(e, 2).unwrap(), read_claim(e, 3).unwrap());
    assert_eq!((c2.token_amount, c2.expected_hive), (2, 10_000));
    assert_eq!((c3.token_amount, c3.expected_hive), (7, 35_000));
    assert_eq!(read_order(e, 1).sell_available, 0);
}

/// Replays the fixture to offset 2, credits `pending` to the account's reward record, then applies
/// one more block with that account's claim.
fn v4_claim_with_pending(b0: u64, stake_pending: u128, launch_pending: u128) -> FixtureRun {
    let run = run_v4_fixture(b0, 2);
    {
        let w = run.engine.begin_write().unwrap();
        {
            let mut t = w.open_table(STAKE_REWARD_ACCOUNTS).unwrap();
            let mut rec = stake_reward_rec(&run.engine, "STK", "bob");
            rec.pending_claimable = stake_pending;
            let key = symbol_account_key("STK", "bob");
            t.insert(key.as_str(), serde_json::to_vec(&rec).unwrap().as_slice()).unwrap();
            let mut t = w.open_table(HP_DELEGATORS).unwrap();
            let mut rec = hp_delegator_rec(&run.engine, "LNCH", "dave");
            rec.pending_claimable = launch_pending;
            let key = symbol_account_key("LNCH", "dave");
            t.insert(key.as_str(), serde_json::to_vec(&rec).unwrap().as_slice()).unwrap();
        }
        w.commit().unwrap();
    }
    let claims = tx(
        "v4-capped-claims".into(),
        vec![
            cj_posting("bob", serde_json::json!({ "op": "token.claim_stake_rewards", "symbol": "STK" })),
            cj_posting("dave", serde_json::json!({ "op": "token.claim_launch", "symbol": "LNCH" })),
        ],
    );
    run.engine.apply_block(&mk_block(b0 + 3, claims)).unwrap();
    run
}

#[test]
fn security_v4_capped_claim_keeps_the_unpaid_remainder() {
    // At offset 3 the STK pool holds 10 (bob newly earns 4) and LNCH has emitted 2,000 (dave newly
    // earns 857). With 25 and 5,000 already pending, both claims are capped by what is left.
    for (b0, bob_left, dave_left) in [
        (V4_PRE_B0, 0, 0),
        (SECURITY_V4_ACTIVATION_BLOCK, 25 + 4 - 10, 5_000 + 857 - 2_000),
    ] {
        let run = v4_claim_with_pending(b0, 25, 5_000);
        let e = &run.engine;
        assert_eq!(e.get_balance("bob", "STK").unwrap(), 1_000 - 3 + 10, "b0 {b0}");
        assert_eq!(e.get_balance("dave", "LNCH").unwrap(), 2_000, "b0 {b0}");
        let (bob, dave) = (stake_reward_rec(e, "STK", "bob"), hp_delegator_rec(e, "LNCH", "dave"));
        assert_eq!((bob.pending_claimable, bob.total_claimed), (bob_left, 10), "b0 {b0}");
        assert_eq!((dave.pending_claimable, dave.total_claimed), (dave_left, 2_000), "b0 {b0}");
        // Newly earned rewards are accounted once: paid or pending, with the debt moved up to match.
        assert_eq!((bob.reward_debt.as_str(), dave.reward_debt.as_str()), ("4", "857"), "b0 {b0}");
    }
}

// ---- STATE_PRUNE: finished orders, claims, intents and unstakes leave consensus state ----

/// Fixture start below the activation height (the fixture runs under SECURITY_V4 rules).
const PRUNE_PRE_B0: u64 = 112_700_000;
/// Last fixture offset of the pre-activation replay: past the unstake that completes at 2 + 1,200.
const PRUNE_LAST_K: u64 = 1_210;
/// Recorded by running this fixture on the commit before STATE_PRUNE was added.
const PRUNE_GOLDEN_PRE_ROOTS_DIGEST: &str = "cc5cc8eb409c0129e3b0ba4eea5f32e2c5d45e03fd1b191df8cf5fb2080905d4";
const PRUNE_GOLDEN_PRE_CHECKPOINTS_DIGEST: &str = "02e2fcdbea390ab52514b094d1a469e1a2aeb91b37305eef687b2a7a1d77f760";
const PRUNE_GOLDEN_PRE_FINAL_ROOT: &str = "12198c0753433505ed9dbf9352ac95e8957e1a1cdf0ea2890066cdb1d50fca25";

const GAMMA_SUPPLY: u128 = 1_000_000_000;

/// Fixture ops at offset `k` from the fixture start block `b0`. Token `GAMMA` (precision 3).
///
/// - Orders by alice, 100.000 GAMMA for 10.000 HIVE each: 1 stays open (cancelled at 200),
///   2 is cancelled at 3, 3 is swept and filled, 4 is cancelled at 6 while a claim on it is active.
/// - Claims by bob: 1 sweeps order 3 and is paid at 2; 2 (order 4), 3 and 4 (order 1) are left
///   to expire at 65; claim 3 is paid late at 180 while order 1 is still open.
/// - Intents to solver1 (expiry 10): 1 is filled at 5, 2 and 3 expire.
/// - Unstakes by bob: 1 (400) completes at 1,202; 2 (100) is cancelled at 3.
fn prune_fixture_ops(b0: u64, k: u64) -> Vec<HiveTransaction> {
    let id = |n: &str| format!("prune-{n}-{k}");
    let order = |expiry: u64| {
        cj("alice", serde_json::json!({
            "op": "order.create", "token": "GAMMA", "sell_amount": "100000",
            "want_hive": "10000", "expiry_block": expiry
        }))
    };
    let intent = || {
        cj("alice", serde_json::json!({
            "op": "intent.sell", "token": "GAMMA", "sell_amount": "1000000",
            "min_hive": "1000", "solver": "solver1", "expiry_block": b0 + 10
        }))
    };
    match k {
        0 => tx(
            id("setup"),
            vec![
                hive("alice", TOKEN_CREATE_FEE_ACCOUNT, SYMBOL_RESERVE_HIVE_RAW, "hivedex:reserve:GAMMA"),
                cj("alice", serde_json::json!({
                    "op": "token.create", "symbol": "GAMMA", "precision": 3,
                    "max_supply": GAMMA_SUPPLY.to_string(), "initial_supply": GAMMA_SUPPLY.to_string(),
                    "mintable": false, "unstake_cooldown_blocks": 1200
                })),
                cj("alice", serde_json::json!({ "op": "token.transfer", "symbol": "GAMMA", "to": "bob", "amount": "10000" })),
                order(b0 + 5_000),
                order(b0 + 5_000),
                order(b0 + 5_000),
                order(b0 + 5_000),
                intent(),
                intent(),
                intent(),
            ],
        ),
        1 => tx(
            id("sweep-and-stake"),
            vec![
                hive("bob", CLAIM_FEE_ACCOUNT, 10, "hivedex:claim:3:10000"),
                cj("bob", serde_json::json!({ "op": "token.stake", "symbol": "GAMMA", "amount": "1000" })),
            ],
        ),
        2 => tx(
            id("fill-and-unstake"),
            vec![
                hive("bob", "alice", 10_000, "hivedex:fill:1"),
                cj("bob", serde_json::json!({ "op": "token.unstake", "symbol": "GAMMA", "amount": "400" })),
                cj("bob", serde_json::json!({ "op": "token.unstake", "symbol": "GAMMA", "amount": "100" })),
            ],
        ),
        3 => tx(
            id("cancels"),
            vec![
                cj("alice", serde_json::json!({ "op": "order.cancel", "order_id": 2 })),
                cj("bob", serde_json::json!({ "op": "token.cancel_unstake", "unstake_id": 2 })),
            ],
        ),
        4 => tx(
            id("claims-left-to-expire"),
            vec![
                hive("bob", CLAIM_FEE_ACCOUNT, 5, "hivedex:claim:4:5000"),
                hive("bob", CLAIM_FEE_ACCOUNT, 1, "hivedex:claim:1:1000"),
                hive("bob", CLAIM_FEE_ACCOUNT, 1, "hivedex:claim:1:1000"),
            ],
        ),
        5 => tx(id("intent-fill"), vec![hive("solver1", "alice", 1_000, "hivedex:fill_intent:1")]),
        6 => tx(id("cancel-claimed-order"), vec![cj("alice", serde_json::json!({ "op": "order.cancel", "order_id": 4 }))]),
        175 => tx(id("pay-finished-claim-again"), vec![hive("bob", "alice", 10_000, "hivedex:fill:1")]),
        180 => tx(id("late-fill"), vec![hive("bob", "alice", 1_000, "hivedex:fill:3")]),
        200 => tx(id("cancel-open-order"), vec![cj("alice", serde_json::json!({ "op": "order.cancel", "order_id": 1 }))]),
        _ => vec![],
    }
}

fn run_prune_fixture(b0: u64, until_k: u64) -> FixtureRun {
    let dir = tempdir().unwrap();
    let engine = Engine::open(dir.path().join("prune.redb"), b0).unwrap();
    let mut summaries = Vec::new();
    for k in 0..=until_k {
        summaries.push(engine.apply_block(&mk_block(b0 + k, prune_fixture_ops(b0, k))).unwrap());
    }
    FixtureRun { _dir: dir, engine, summaries }
}

/// `(orders, claims, intents, unstakes)` ids present in consensus state.
fn stored_ids(e: &Engine) -> (Vec<u64>, Vec<u64>, Vec<u64>, Vec<u64>) {
    let r = e.begin_read().unwrap();
    let ids = |t: redb::ReadOnlyTable<u64, &[u8]>| -> Vec<u64> {
        t.iter().unwrap().map(|kv| kv.unwrap().0.value()).collect()
    };
    (
        ids(r.open_table(ORDERS).unwrap()),
        ids(r.open_table(CLAIMS).unwrap()),
        ids(r.open_table(INTENTS).unwrap()),
        ids(r.open_table(UNSTAKES).unwrap()),
    )
}

/// Liquid balances plus staked, unstaking and order-locked GAMMA.
fn gamma_accounted(e: &Engine) -> u128 {
    let liquid: u128 = ["alice", "bob", "solver1", CLAIM_FEE_ACCOUNT]
        .iter()
        .map(|a| e.get_balance(a, "GAMMA").unwrap())
        .sum();
    let (holders, _) = e.list_symbol_holders("GAMMA", 500, 0).unwrap();
    let locked: u128 = holders.iter().map(|h| h.staked + h.pending_unstake + h.in_orders).sum();
    liquid + locked
}

#[test]
fn state_prune_pre_activation_replay_matches_recorded_roots() {
    const { assert!(PRUNE_PRE_B0 + PRUNE_LAST_K < STATE_PRUNE_ACTIVATION_BLOCK) };
    let run = run_prune_fixture(PRUNE_PRE_B0, PRUNE_LAST_K);
    let roots = digest(run.summaries.iter().map(|s| s.state_root.as_str()));
    let cps = digest(run.summaries.iter().filter_map(|s| s.checkpoint_root.as_deref()));
    let final_root = run.engine.status().unwrap().state_root;
    println!("PRUNE PRE roots digest {roots}\nPRUNE PRE checkpoints digest {cps}\nPRUNE PRE final root {final_root}");

    // Prior rules: every record stays, whatever its status.
    let e = &run.engine;
    for k in [0u64, 1, 2, 3, 4, 5, 6, 180, 200] {
        for t in prune_fixture_ops(PRUNE_PRE_B0, k) {
            let failed: Vec<_> = e.get_tx_results(&t.tx_id).unwrap().unwrap().into_iter().filter(|r| !r.ok).collect();
            assert!(failed.is_empty(), "{}: {failed:?}", t.tx_id);
        }
    }
    // Paying an already filled claim again changes nothing.
    assert_eq!(unmatched(e, PRUNE_PRE_B0 + 175).len(), 1);
    assert_eq!(stored_ids(e), (vec![1, 2, 3, 4], vec![1, 2, 3, 4], vec![1, 2, 3], vec![1, 2]));
    assert_eq!(read_order(e, 1).status, OrderStatus::Cancelled);
    assert_eq!(read_order(e, 2).status, OrderStatus::Cancelled);
    assert_eq!(read_order(e, 3).status, OrderStatus::Filled);
    assert_eq!((read_order(e, 4).status, read_order(e, 4).sell_claimed), (OrderStatus::Cancelled, 0));
    let statuses: Vec<ClaimStatus> = (1..=4).map(|c| read_claim(e, c).unwrap().status).collect();
    assert_eq!(statuses, [ClaimStatus::Filled, ClaimStatus::Expired, ClaimStatus::Filled, ClaimStatus::Expired]);
    assert_eq!(gamma_accounted(e), GAMMA_SUPPLY);

    assert_eq!(roots, PRUNE_GOLDEN_PRE_ROOTS_DIGEST);
    assert_eq!(cps, PRUNE_GOLDEN_PRE_CHECKPOINTS_DIGEST);
    assert_eq!(final_root, PRUNE_GOLDEN_PRE_FINAL_ROOT);
}

/// Fixture chain that can be advanced block by block.
struct PruneChain {
    run: FixtureRun,
    b0: u64,
    next_k: u64,
}

impl PruneChain {
    /// Starts so that fixture offset `activation_k` is the activation block, with finished
    /// records kept for `retention` blocks on this thread instead of the production value.
    fn new(activation_k: u64, retention: u64) -> Self {
        set_terminal_retention_for_test(Some(retention));
        let b0 = STATE_PRUNE_ACTIVATION_BLOCK - activation_k;
        let dir = tempdir().unwrap();
        let engine = Engine::open(dir.path().join("prune.redb"), b0).unwrap();
        Self { run: FixtureRun { _dir: dir, engine, summaries: Vec::new() }, b0, next_k: 0 }
    }

    /// Applies fixture blocks up to and including offset `k`, then returns the stored ids.
    fn at(&mut self, k: u64) -> (Vec<u64>, Vec<u64>, Vec<u64>, Vec<u64>) {
        while self.next_k <= k {
            let block = mk_block(self.b0 + self.next_k, prune_fixture_ops(self.b0, self.next_k));
            self.run.summaries.push(self.run.engine.apply_block(&block).unwrap());
            self.next_k += 1;
        }
        stored_ids(&self.run.engine)
    }
}

#[test]
fn state_prune_removes_finished_records_after_the_retention_period() {
    // Activation at offset 70, retention 100 blocks: records finished before activation are
    // due at 170, later ones 100 blocks after the block that last wrote them.
    let mut chain = PruneChain::new(70, 100);
    assert_eq!(chain.at(169), (vec![1, 2, 3, 4], vec![1, 2, 3, 4], vec![1, 2, 3], vec![1, 2]));

    // 170: orders 2-4, the filled claim 1, claim 2 (its order is closed), all intents and the
    // cancelled unstake go. Order 1 is open, so claims 3 and 4 on it can still be paid late;
    // unstake 1 is pending.
    assert_eq!(chain.at(170), (vec![1], vec![3, 4], vec![], vec![1]));
    let e = &chain.run.engine;
    assert_eq!(read_order(e, 1).status, OrderStatus::Open);

    // 175: paying the removed claim 1 again is refused like any unknown claim.
    let bob_before = chain.run.engine.get_balance("bob", "GAMMA").unwrap();
    chain.at(175);
    let e = &chain.run.engine;
    assert_eq!(unmatched(e, chain.b0 + 175).len(), 1);
    assert_eq!(e.get_balance("bob", "GAMMA").unwrap(), bob_before);

    // 180: the late payment of claim 3 still settles; the claim then goes 100 blocks later.
    assert_eq!(chain.at(180), (vec![1], vec![3, 4], vec![], vec![1]));
    assert_eq!(read_claim(&chain.run.engine, 3).unwrap().status, ClaimStatus::Filled);
    assert!(chain.run.engine.get_balance("bob", "GAMMA").unwrap() > bob_before);
    assert_eq!(chain.at(279).1, vec![3, 4]);
    assert_eq!(chain.at(280).1, vec![4]);

    // 200: order 1 is cancelled and goes at 300.
    assert_eq!(chain.at(299).0, vec![1]);
    assert_eq!(chain.at(300), (vec![], vec![4], vec![], vec![1]));

    // Unstake 1 completes at 1,202 and goes at 1,302.
    assert_eq!(chain.at(1_301).3, vec![1]);
    assert_eq!(chain.at(1_302).3, Vec::<u64>::new());

    // Claim 4 was re-examined for the end of order 1's lifetime (5,000) plus the retention.
    assert_eq!(chain.at(5_099).1, vec![4]);
    assert_eq!(chain.at(5_100), (vec![], vec![], vec![], vec![]));

    // Nothing but the records themselves changed.
    let e = &chain.run.engine;
    assert_eq!(gamma_accounted(e), GAMMA_SUPPLY);
    assert_eq!(e.list_account_staked("bob").unwrap().get("GAMMA"), Some(&600));
    // New records keep getting fresh ids.
    let b = chain.b0 + 5_101;
    e.apply_block(&mk_block(b, tx("more".into(), vec![cj("alice", serde_json::json!({
        "op": "order.create", "token": "GAMMA", "sell_amount": "100000",
        "want_hive": "10000", "expiry_block": b + 5_000
    }))])))
    .unwrap();
    assert_eq!(stored_ids(e).0, vec![5]);
}

#[test]
fn state_prune_keeps_a_closed_order_until_its_claims_are_resolved() {
    // Activation at offset 10, retention 20 blocks. Order 4 was cancelled at 6 while claim 2
    // (expires at 65) was active on it.
    let mut chain = PruneChain::new(10, 20);
    assert_eq!(chain.at(29), (vec![1, 2, 3, 4], vec![1, 2, 3, 4], vec![1, 2, 3], vec![1, 2]));
    // 30: what finished before activation goes, except order 4.
    assert_eq!(chain.at(30), (vec![1, 4], vec![2, 3, 4], vec![2, 3], vec![1]));
    // Intents 2 and 3 expired at 11.
    assert_eq!(chain.at(31).2, Vec::<u64>::new());
    assert_eq!(chain.at(64), (vec![1, 4], vec![2, 3, 4], vec![], vec![1]));
    let e = &chain.run.engine;
    assert_eq!((read_order(e, 4).status, read_order(e, 4).sell_claimed), (OrderStatus::Cancelled, 50_000));

    // 65: the claims expire, which returns order 4's last tokens; 20 blocks later it goes
    // together with its claim.
    assert_eq!(chain.at(84), (vec![1, 4], vec![2, 3, 4], vec![], vec![1]));
    assert_eq!(read_order(&chain.run.engine, 4).sell_claimed, 0);
    assert_eq!(chain.at(85), (vec![1], vec![3, 4], vec![], vec![1]));
    assert_eq!(gamma_accounted(&chain.run.engine), GAMMA_SUPPLY);
}

#[test]
fn state_prune_removes_a_bounded_number_of_records_per_block() {
    set_terminal_retention_for_test(Some(10));
    let b0 = STATE_PRUNE_ACTIVATION_BLOCK - 100;
    let dir = tempdir().unwrap();
    let e = Engine::open(dir.path().join("cap.redb"), b0).unwrap();
    let total = MAX_RECORD_PRUNES_PER_BLOCK as u64 + 25;
    let mut next_id = 1u64;
    for k in 0..=111u64 {
        let ops = if k == 0 {
            vec![
                hive("alice", TOKEN_CREATE_FEE_ACCOUNT, SYMBOL_RESERVE_HIVE_RAW, "hivedex:reserve:GAMMA"),
                cj("alice", serde_json::json!({
                    "op": "token.create", "symbol": "GAMMA", "precision": 3,
                    "max_supply": GAMMA_SUPPLY.to_string(), "initial_supply": GAMMA_SUPPLY.to_string(),
                    "mintable": false
                })),
            ]
        } else if k % 2 == 1 && next_id <= total {
            // 25 orders (the per-token limit of open orders) ...
            (0..25).map(|_| cj("alice", serde_json::json!({
                "op": "order.create", "token": "GAMMA", "sell_amount": "100000",
                "want_hive": "10000", "expiry_block": b0 + 5_000
            }))).collect()
        } else if k % 2 == 0 && next_id <= total {
            // ... all cancelled in the next block.
            let ids: Vec<u64> = (next_id..next_id + 25).collect();
            next_id += 25;
            ids.into_iter().map(|oid| cj("alice", serde_json::json!({ "op": "order.cancel", "order_id": oid }))).collect()
        } else {
            vec![]
        };
        e.apply_block(&mk_block(b0 + k, tx(format!("cap-{k}"), ops))).unwrap();
        let stored = stored_ids(&e).0.len() as u64;
        match k {
            // All orders exist and are cancelled before activation (offset 100).
            90..=109 => assert_eq!(stored, total, "offset {k}"),
            110 => assert_eq!(stored, 25, "offset {k}"),
            111 => assert_eq!(stored, 0, "offset {k}"),
            _ => {}
        }
    }
    assert_eq!(e.get_balance("alice", "GAMMA").unwrap(), GAMMA_SUPPLY);
}

#[test]
fn state_prune_supersedes_stale_queue_entries_on_late_fill_and_preserves_overpay_cap() {
    set_terminal_retention_for_test(Some(100));
    let b0 = STATE_PRUNE_ACTIVATION_BLOCK;
    let dir = tempdir().unwrap();
    let e = Engine::open(dir.path().join("late-prune.redb"), b0).unwrap();

    // Block b0: create token & long-lived 0.100 HIVE open order.
    e.apply_block(&mk_block(
        b0,
        tx(
            "init".into(),
            vec![
                hive(
                    "alice",
                    TOKEN_CREATE_FEE_ACCOUNT,
                    SYMBOL_RESERVE_HIVE_RAW,
                    "hivedex:reserve:GAMMA",
                ),
                cj(
                    "alice",
                    serde_json::json!({
                        "op": "token.create", "symbol": "GAMMA", "precision": 3,
                        "max_supply": GAMMA_SUPPLY.to_string(),
                        "initial_supply": GAMMA_SUPPLY.to_string(),
                        "mintable": false
                    }),
                ),
                cj(
                    "alice",
                    serde_json::json!({
                        "op": "order.create", "token": "GAMMA", "sell_amount": "1000",
                        "want_hive": "100", "expiry_block": b0 + 5_000
                    }),
                ),
            ],
        ),
    ))
    .unwrap();

    // Block b0 + 1: bob claims order 1 (`expected_hive = 100`, expires at b0 + 61, hook at b0 + 62).
    e.apply_block(&mk_block(
        b0 + 1,
        tx(
            "claim".into(),
            vec![hive("bob", CLAIM_FEE_ACCOUNT, 1, "hivedex:claim:1:100")],
        ),
    ))
    .unwrap();

    // Advance until 1 block before the expired claim's original prune due block (b0 + 62 + 100 = b0 + 162).
    for b in (b0 + 2)..(b0 + 161) {
        e.apply_block(&mk_block(b, vec![])).unwrap();
    }
    assert_eq!(read_claim(&e, 1).unwrap().status, ClaimStatus::Expired);

    // Block b0 + 161: bob late-fills claim 1 with a huge 250,000 HIVE overpayment tip.
    e.apply_block(&mk_block(
        b0 + 161,
        tx(
            "late-fill".into(),
            vec![hive("bob", "alice", 250_000_000, "hivedex:fill:1")],
        ),
    ))
    .unwrap();
    assert_eq!(read_claim(&e, 1).unwrap().status, ClaimStatus::Filled);

    // Block b0 + 162 (old due block): stale expiry entry must have been superseded; claim 1 stays.
    e.apply_block(&mk_block(b0 + 162, vec![])).unwrap();
    assert_eq!(
        read_claim(&e, 1).map(|c| c.status),
        Some(ClaimStatus::Filled),
        "late-filled claim must not be deleted prematurely by stale expiry queue entry"
    );

    // Leaderboard must still cap volume at contractual expected_hive (100), not 250_000_000.
    let (_, _, rows, _) = e.usage_leaderboard(1_000, 10).unwrap();
    let bob_row = rows.iter().find(|r| r.account == "bob").unwrap();
    assert_eq!(bob_row.hive_volume_raw, 100);

    // Retention expires at b0 + 161 + 100 = b0 + 261.
    for b in (b0 + 163)..(b0 + 261) {
        e.apply_block(&mk_block(b, vec![])).unwrap();
    }
    assert!(read_claim(&e, 1).is_some());
    e.apply_block(&mk_block(b0 + 261, vec![])).unwrap();
    assert!(read_claim(&e, 1).is_none());
}

#[test]
fn state_prune_checkpoint_covers_prune_tables_and_guards_upgrades() {
    set_terminal_retention_for_test(Some(50));
    let b0 = STATE_PRUNE_ACTIVATION_BLOCK;
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("prune-cp.redb");
    let e = Engine::open(&db_path, b0).unwrap();

    e.apply_block(&mk_block(
        b0,
        tx(
            "init".into(),
            vec![
                hive(
                    "alice",
                    TOKEN_CREATE_FEE_ACCOUNT,
                    SYMBOL_RESERVE_HIVE_RAW,
                    "hivedex:reserve:GAMMA",
                ),
                cj(
                    "alice",
                    serde_json::json!({
                        "op": "token.create", "symbol": "GAMMA", "precision": 3,
                        "max_supply": GAMMA_SUPPLY.to_string(),
                        "initial_supply": GAMMA_SUPPLY.to_string(),
                        "mintable": false
                    }),
                ),
                cj(
                    "alice",
                    serde_json::json!({
                        "op": "order.create", "token": "GAMMA", "sell_amount": "1000",
                        "want_hive": "100", "expiry_block": b0 + 5_000
                    }),
                ),
                cj("alice", serde_json::json!({ "op": "order.cancel", "order_id": 1 })),
            ],
        ),
    ))
    .unwrap();

    let cp_before = {
        let w = e.begin_write().unwrap();
        let cp = compute_checkpoint_root(&w, b0).unwrap();
        drop(w);
        cp
    };
    // Mutating PRUNE_QUEUE must change checkpoint_root at >= STATE_PRUNE_ACTIVATION_BLOCK.
    let cp_after_queue_change = {
        let w = e.begin_write().unwrap();
        {
            let mut q = w.open_table(PRUNE_QUEUE).unwrap();
            q.insert((b0 + 999, PRUNE_ORDER, 999), ()).unwrap();
        }
        let cp = compute_checkpoint_root(&w, b0).unwrap();
        drop(w);
        cp
    };
    assert_ne!(cp_before, cp_after_queue_change);

    // Mutating PRUNE_DUE must also change checkpoint_root at >= STATE_PRUNE_ACTIVATION_BLOCK.
    let cp_after_due_change = {
        let w = e.begin_write().unwrap();
        {
            let mut d = w.open_table(PRUNE_DUE).unwrap();
            d.insert((PRUNE_ORDER, 999), b0 + 999).unwrap();
        }
        let cp = compute_checkpoint_root(&w, b0).unwrap();
        drop(w);
        cp
    };
    assert_ne!(cp_before, cp_after_due_change);
    drop(e);

    // Engine::open must refuse opening a DB whose recorded consensus_activations mismatch synced_block.
    {
        let db = redb::Database::open(&db_path).unwrap();
        let w = db.begin_write().unwrap();
        {
            let mut meta = w.open_table(META).unwrap();
            let old = encode_consensus_activations(&[("SECURITY_V2", SECURITY_V2_ACTIVATION_BLOCK)])
                .unwrap();
            meta.insert("consensus_activations", old.as_slice()).unwrap();
        }
        w.commit().unwrap();
    }
    assert!(
        Engine::open(&db_path, b0).is_err(),
        "Engine::open must not silently overwrite mismatched consensus_activations"
    );

    // Legacy mainnet DB (no consensus_activations) synced past SECURITY_V4 with only the
    // pre-V4 checkpoint 112_611_000 verified must still trigger resync.
    let leg_path = dir.path().join("legacy-v4.redb");
    let leg = Engine::open(&leg_path, MAINNET_GENESIS_BLOCK).unwrap();
    leg.apply_block(&mk_block(MAINNET_GENESIS_BLOCK, vec![])).unwrap();
    drop(leg);
    {
        let db = redb::Database::open(&leg_path).unwrap();
        let w = db.begin_write().unwrap();
        {
            let mut meta = w.open_table(META).unwrap();
            meta.remove("consensus_activations").unwrap();
            meta.insert(
                "synced_block",
                SECURITY_V4_ACTIVATION_BLOCK.to_be_bytes().as_slice(),
            )
            .unwrap();
            let mut roots = w.open_table(STATE_ROOTS).unwrap();
            let cp_bytes = hex::decode(MAINNET_CHECKPOINTS[0].1).unwrap();
            roots.insert(112_611_000u64, cp_bytes.as_slice()).unwrap();
        }
        w.commit().unwrap();
    }
    let reason = Engine::check_resync_needed(&leg_path, MAINNET_GENESIS_BLOCK).unwrap();
    assert!(
        reason.as_deref().is_some_and(|r| r.contains("SECURITY_V4")),
        "expected legacy DB past SECURITY_V4 to require resync, got {reason:?}"
    );
}

// ===========================================================================
// SECURITY_V5 activation tests
// ===========================================================================

const V5_PRE_B0: u64 = 112_765_000;
const V5_LAST_K: u64 = 1_010;
/// Recorded by running this fixture on the code BEFORE any SECURITY_V5 change (commit 19aadf7).
const V5_GOLDEN_PRE_ROOTS_DIGEST: &str = "adbda7d14d96dc6b4080ebd809dfecaf44a9d7a3a8002ab5501dcee5da9f8592";
const V5_GOLDEN_PRE_CHECKPOINTS_DIGEST: &str = "15b3be9e8c36a17e58d187b30c016924e1f9145c91bbbaf3bcfaead1539a8ac8";
const V5_GOLDEN_PRE_FINAL_ROOT: &str = "7bda51305ecdcecb14c8009c3a58622e05d2ec1fe99ab8052611a299308455f4";
const BIGSTK_SUPPLY: u128 = 2_000_000_000_000_000_000_000; // 2 * 10^21
const BIGSTK_STAKE: u128 = 1_000_000_000_000_000_000_000;  // 10^21 (> REWARD_ACC_SCALE = 10^18)
const DAVE_VESTS: u128 = 2_000_000_000_000_000_000;        // 2 * 10^18

fn v5_fixture_ops(b0: u64, k: u64) -> Vec<HiveTransaction> {
    let id = |n: &str| format!("v5-{n}-{k}");
    match k {
        0 => tx(
            id("setup"),
            vec![
                // 1) High-supply stakeable token BIGSTK (total_owned_stake = 10^21 > 10^18)
                hive("alice", TOKEN_CREATE_FEE_ACCOUNT, SYMBOL_RESERVE_HIVE_RAW, "hivedex:reserve:BIGSTK"),
                cj("alice", serde_json::json!({
                    "op": "token.create", "symbol": "BIGSTK", "precision": 8,
                    "max_supply": BIGSTK_SUPPLY.to_string(),
                    "initial_supply": BIGSTK_SUPPLY.to_string(),
                    "unstake_cooldown_blocks": 1200,
                    "mintable": false
                })),
                cj("alice", serde_json::json!({
                    "op": "token.stake", "symbol": "BIGSTK",
                    "amount": BIGSTK_STAKE.to_string()
                })),
                // 2) HP launch token HPREM emitting 1 raw token/block
                hive("carol", TOKEN_CREATE_FEE_ACCOUNT, SYMBOL_RESERVE_HIVE_RAW, "hivedex:reserve:HPREM"),
                cj("carol", serde_json::json!({
                    "op": "token.create", "symbol": "HPREM", "precision": 3,
                    "max_supply": "28800", "initial_supply": "0", "mintable": false,
                    "hp_launch": { "delegatee": "carol", "duration_blocks": 28800, "emission_curve": "flat" }
                })),
                // 3) Coarse-granularity token COARSE & Order 1 (2 tokens for 101 HIVE, min_fill 100)
                hive("alice", TOKEN_CREATE_FEE_ACCOUNT, SYMBOL_RESERVE_HIVE_RAW, "hivedex:reserve:COARSE"),
                cj("alice", serde_json::json!({
                    "op": "token.create", "symbol": "COARSE", "precision": 0,
                    "max_supply": "100", "initial_supply": "100", "mintable": false
                })),
                cj("alice", serde_json::json!({
                    "op": "order.create", "token": "COARSE",
                    "sell_amount": "2", "want_hive": "101", "min_fill_hive": "100",
                    "expiry_block": b0 + 5_000
                })),
                // 4) Order 2 on BIGSTK (1000 tokens for 201 HIVE, min_fill 100) for late-fill dust case
                cj("alice", serde_json::json!({
                    "op": "order.create", "token": "BIGSTK",
                    "sell_amount": "1000", "want_hive": "201", "min_fill_hive": "100",
                    "expiry_block": b0 + 5_000
                })),
            ],
        ),
        1 => tx(
            id("step1"),
            vec![
                // M3: distribute 1500 raw BIGSTK across 10^21 stake (delta = 1, rem = 500 * 10^18)
                cj("alice", serde_json::json!({
                    "op": "token.distribute_stakers", "symbol": "BIGSTK", "amount": "1500"
                })),
                // L5: dave delegates 2*10^18 vests to carol
                delegate("dave", "carol", DAVE_VESTS),
                // L1: bob claims 100 HIVE on Order 2 (claim_id = 1, 497 tokens, expected_hive = 100); expires at k=61
                hive("bob", CLAIM_FEE_ACCOUNT, 1, "hivedex:claim:2:100"),
            ],
        ),
        2 => tx(
            id("step2"),
            vec![
                // M3: distribute 500 raw BIGSTK (pre-V5 rejected delta==0; post-V5 folds rem -> delta=1)
                cj("alice", serde_json::json!({
                    "op": "token.distribute_stakers", "symbol": "BIGSTK", "amount": "500"
                })),
                // L5: touch HP launch after 1 block (emitted=1, delta_acc=0, rem=10^18)
                delegate("dave", "carol", DAVE_VESTS + 1),
            ],
        ),
        3 => tx(
            id("step3"),
            vec![
                // M3: alice claims BIGSTK staker rewards (pre-V5: 1000; post-V5: 2000)
                cj_posting("alice", serde_json::json!({
                    "op": "token.claim_stake_rewards", "symbol": "BIGSTK"
                })),
                // L5: touch HP launch after 1 more block (emitted=1, rem=2*10^18)
                delegate("dave", "carol", DAVE_VESTS),
            ],
        ),
        4 => tx(
            id("step4"),
            vec![
                // L5: dave claims HPREM launch rewards (pre-V5: 0 rejected; post-V5: 2 claimed)
                cj_posting("dave", serde_json::json!({
                    "op": "token.claim_launch", "symbol": "HPREM"
                })),
            ],
        ),
        63 => tx(
            id("step63"),
            vec![
                // L1: bob's claim 1 on Order 2 expired at k=62; carol claims 101 HIVE (claim_id = 2, 502 tokens)
                hive("carol", CLAIM_FEE_ACCOUNT, 1, "hivedex:claim:2:101"),
            ],
        ),
        64 => tx(
            id("step64"),
            vec![
                // Fill carol's claim 2 (502 tokens); leaves sell_available = 498 on Order 2
                hive("carol", "alice", 101, "hivedex:fill:2"),
            ],
        ),
        65 => tx(
            id("step65"),
            vec![
                // L1: bob late-fills his expired claim 1 on Order 2 (497 tokens), leaving 1 unclaimable dust token
                hive("bob", "alice", 100, "hivedex:fill:1"),
            ],
        ),
        66 => tx(
            id("step66"),
            vec![
                // L2: bob tries partial claim of 100 HIVE on Order 1 (1 token, V4 adjusts expected_hive to 51 < 100)
                hive("bob", CLAIM_FEE_ACCOUNT, 1, "hivedex:claim:1:100"),
            ],
        ),
        _ => vec![],
    }
}

#[test]
fn security_v5_pre_activation_replay_matches_recorded_roots() {
    const { assert!(V5_PRE_B0 + V5_LAST_K < SECURITY_V5_ACTIVATION_BLOCK) };
    let dir = tempdir().unwrap();
    let e = Engine::open(dir.path().join("v5-pre.redb"), V5_PRE_B0).unwrap();
    let mut summaries = Vec::new();
    for k in 0..=V5_LAST_K {
        summaries.push(e.apply_block(&mk_block(V5_PRE_B0 + k, v5_fixture_ops(V5_PRE_B0, k))).unwrap());
    }
    let roots = digest(summaries.iter().map(|s| s.state_root.as_str()));
    let cps = digest(summaries.iter().filter_map(|s| s.checkpoint_root.as_deref()));
    let final_root = e.status().unwrap().state_root;
    println!("V5 PRE roots digest {roots}\nV5 PRE checkpoints digest {cps}\nV5 PRE final root {final_root}");

    // Verify pre-V5 behaviors actually occurred:
    // M3: second distribution (500) rejected, only 1000 claimed
    let bigstk = e.get_token("BIGSTK").unwrap().unwrap();
    assert_eq!(bigstk.stake_rewards.total_distributed, 1_500);
    assert_eq!(bigstk.stake_rewards.total_claimed, 1_000);
    assert_eq!(bigstk.stake_rewards.acc_remainder, None);
    // L5: HP launch emitted 2 tokens across k=2,3 (k=4 claim rejected & rolled back), 0 claimed
    let hprem_hp = e.get_token("HPREM").unwrap().unwrap().hp_launch.unwrap();
    assert_eq!(hprem_hp.total_emitted, 2);
    assert_eq!(hprem_hp.acc_remainder, None);
    assert_eq!(e.get_balance("dave", "HPREM").unwrap(), 0);
    // L2: Order 1 partial claim (claim_id = 3) succeeded with expected_hive = 51 < min_fill_hive (100)
    assert_eq!(read_claim(&e, 3).unwrap().expected_hive, 51);
    // L1: Order 2 left Open with 1 unclaimable dust token
    let o2 = read_order(&e, 2);
    assert_eq!(o2.status, OrderStatus::Open);
    assert_eq!(o2.sell_available, 1);

    assert_eq!(roots, V5_GOLDEN_PRE_ROOTS_DIGEST);
    assert_eq!(cps, V5_GOLDEN_PRE_CHECKPOINTS_DIGEST);
    assert_eq!(final_root, V5_GOLDEN_PRE_FINAL_ROOT);
}

#[test]
fn security_v5_post_activation_rules() {
    let b0 = SECURITY_V5_ACTIVATION_BLOCK;
    let dir = tempdir().unwrap();
    let e = Engine::open(dir.path().join("v5-post.redb"), b0).unwrap();
    let mut alice_bal_before_k65 = 0u128;
    for k in 0..=V5_LAST_K {
        if k == 65 {
            alice_bal_before_k65 = e.get_balance("alice", "BIGSTK").unwrap();
        }
        e.apply_block(&mk_block(b0 + k, v5_fixture_ops(b0, k))).unwrap();
        if k == 1 {
            // After distributing 1500 across 10^21 stake: delta=1, remainder=500*10^18 carried
            let sr = e.get_token("BIGSTK").unwrap().unwrap().stake_rewards;
            assert_eq!(sr.acc_reward_per_share, "1");
            assert_eq!(sr.acc_remainder.as_deref(), Some("500000000000000000000"));
        }
        if k == 2 {
            // Distributing 500 folds carried remainder -> delta=1, acc=2, remainder cleared to None
            let sr = e.get_token("BIGSTK").unwrap().unwrap().stake_rewards;
            assert_eq!(sr.acc_reward_per_share, "2");
            assert_eq!(sr.acc_remainder, None);
            assert_eq!(sr.total_distributed, 2_000);
        }
        if k == 4 {
            // HP launch carried remainders from k=2,3 into k=4: emitted=3, dave claimed 2, rem=10^18
            let hp = e.get_token("HPREM").unwrap().unwrap().hp_launch.unwrap();
            assert_eq!(hp.total_emitted, 3);
            assert_eq!(hp.claimed_total, 2);
            assert_eq!(hp.acc_remainder.as_deref(), Some("1000000000000000000"));
            assert_eq!(e.get_balance("dave", "HPREM").unwrap(), 2);
        }
    }

    // M3: Alice claimed full 2000 (zero dust trapped)
    let bigstk = e.get_token("BIGSTK").unwrap().unwrap();
    assert_eq!(bigstk.stake_rewards.total_distributed, 2_000);
    assert_eq!(bigstk.stake_rewards.total_claimed, 2_000);
    assert_eq!(bigstk.stake_rewards.acc_remainder, None);

    // L1: Order 2 late fill refunded 1 unclaimable dust token to Alice and closed the order
    let o2 = read_order(&e, 2);
    assert_eq!(o2.status, OrderStatus::Filled);
    assert_eq!(o2.sell_available, 0);
    assert_eq!(o2.sell_claimed, 0);
    assert_eq!(e.get_balance("alice", "BIGSTK").unwrap(), alice_bal_before_k65 + 1);
    let fill_evs: Vec<_> = e
        .list_events(Some("bob"), Some(b0 + 65), 10)
        .unwrap()
        .into_iter()
        .filter(|ev| ev.kind == "order.filled")
        .collect();
    assert_eq!(fill_evs.len(), 1);
    assert_eq!(fill_evs[0].details["dust_refunded"], serde_json::json!("1"));

    // L2: Partial claim on Order 1 (100 HIVE -> 1 token, adjusted 51 < min_fill 100) was rejected
    assert!(read_claim(&e, 3).is_none());
    let step66 = e.get_tx_results("v5-step66-66").unwrap().unwrap();
    assert_eq!(step66.len(), 1);
    assert!(!step66[0].ok);
    assert!(
        step66[0].error.as_deref().is_some_and(|err| err.contains("min_fill_hive")),
        "unexpected error: {:?}",
        step66[0].error
    );

    // Full sweep of Order 1 (101 HIVE for all 2 tokens) succeeds cleanly post-V5, and HP launch
    // carries its final 10^18 remainder on block k=V5_LAST_K+1 into exact 100% conservation.
    let next_b = b0 + V5_LAST_K + 1;
    e.apply_block(&mk_block(
        next_b,
        tx(
            "v5-followup".into(),
            vec![
                hive("bob", CLAIM_FEE_ACCOUNT, 1, "hivedex:claim:1:101"),
                cj_posting("dave", serde_json::json!({
                    "op": "token.claim_launch", "symbol": "HPREM"
                })),
            ],
        ),
    ))
    .unwrap();
    let full_claim = read_claim(&e, 3).unwrap();
    assert_eq!(full_claim.token_amount, 2);
    assert_eq!(full_claim.expected_hive, 101);
    let hp_after = e.get_token("HPREM").unwrap().unwrap().hp_launch.unwrap();
    assert_eq!(hp_after.claimed_total, hp_after.total_emitted);
    assert_eq!(hp_after.acc_remainder, None);
    assert_eq!(e.get_balance("dave", "HPREM").unwrap(), hp_after.total_emitted);
}

// ===========================================================================
// STAKED_ORDER_LIMITS activation tests
// ===========================================================================

fn setup_swap_and_market(e: &Engine, b0: u64) {
    let swap_supply: u128 = 100_000 * ORDER_LIMIT_STAKE_UNIT;
    let beta_supply: u128 = 1_000_000_000;
    e.apply_block(&mk_block(
        b0,
        tx(
            "sol-setup".into(),
            vec![
                hive("alice", TOKEN_CREATE_FEE_ACCOUNT, SYMBOL_RESERVE_HIVE_RAW, "hivedex:reserve:SWAP"),
                cj("alice", serde_json::json!({
                    "op": "token.create", "symbol": "SWAP", "precision": 8,
                    "max_supply": swap_supply.to_string(),
                    "initial_supply": swap_supply.to_string(),
                    "unstake_cooldown_blocks": 1200,
                    "mintable": false
                })),
                hive("alice", TOKEN_CREATE_FEE_ACCOUNT, SYMBOL_RESERVE_HIVE_RAW, "hivedex:reserve:BETA"),
                cj("alice", serde_json::json!({
                    "op": "token.create", "symbol": "BETA", "precision": 3,
                    "max_supply": beta_supply.to_string(),
                    "initial_supply": beta_supply.to_string(),
                    "mintable": false
                })),
                // Give bob, carol, and dave liquid BETA to place sell orders
                cj("alice", serde_json::json!({
                    "op": "token.transfer", "symbol": "BETA", "to": "bob", "amount": "100000000"
                })),
                cj("alice", serde_json::json!({
                    "op": "token.transfer", "symbol": "BETA", "to": "carol", "amount": "100000000"
                })),
                cj("alice", serde_json::json!({
                    "op": "token.transfer", "symbol": "BETA", "to": "dave", "amount": "100000000"
                })),
                // Give bob 50,000 SWAP and carol 9,000 SWAP
                cj("alice", serde_json::json!({
                    "op": "token.transfer", "symbol": "SWAP", "to": "bob",
                    "amount": (50_000 * ORDER_LIMIT_STAKE_UNIT).to_string()
                })),
                cj("alice", serde_json::json!({
                    "op": "token.transfer", "symbol": "SWAP", "to": "carol",
                    "amount": (9_000 * ORDER_LIMIT_STAKE_UNIT).to_string()
                })),
            ],
        ),
    ))
    .unwrap();
}

fn mk_orders_ops(seller: &str, count: usize, start_hive: u128, expiry: u64) -> Vec<HiveOperation> {
    (0..count)
        .map(|i| {
            cj(
                seller,
                serde_json::json!({
                    "op": "order.create",
                    "token": "BETA",
                    "sell_amount": "1000",
                    "want_hive": (start_hive + i as u128).to_string(),
                    "expiry_block": expiry
                }),
            )
        })
        .collect()
}

#[test]
fn staked_order_limits_pre_activation_enforces_flat_25_even_for_whale_staker() {
    let b0 = STAKED_ORDER_LIMITS_ACTIVATION_BLOCK - 5;
    let dir = tempdir().unwrap();
    let e = Engine::open(dir.path().join("sol-pre.redb"), b0).unwrap();
    setup_swap_and_market(&e, b0);

    // Stake 50,000 SWAP for bob before activation, then try to create 26 orders in one block.
    let mut ops = vec![cj(
        "bob",
        serde_json::json!({
            "op": "token.stake", "symbol": "SWAP",
            "amount": (50_000 * ORDER_LIMIT_STAKE_UNIT).to_string()
        }),
    )];
    ops.extend(mk_orders_ops("bob", 26, 100, b0 + 5_000));
    e.apply_block(&mk_block(b0 + 1, tx("sol-pre-orders".into(), ops))).unwrap();

    let res = e.get_tx_results("sol-pre-orders").unwrap().unwrap();
    assert_eq!(res.len(), 27);
    assert!(res[..26].iter().all(|r| r.ok));
    assert!(!res[26].ok);
    assert_eq!(
        res[26].error.as_deref(),
        Some("rejected: max 25 open orders per account in this market")
    );
    assert_eq!(e.list_orders_filtered(Some("BETA"), Some("bob"), Some(OrderStatus::Open), 500).unwrap().len(), 25);
}

#[test]
fn staked_order_limits_post_activation_scales_with_effective_swap_stake_and_filters_by_seller() {
    let b0 = STAKED_ORDER_LIMITS_ACTIVATION_BLOCK;
    let dir = tempdir().unwrap();
    let e = Engine::open(dir.path().join("sol-post.redb"), b0).unwrap();
    setup_swap_and_market(&e, b0);
    let expiry = b0 + 50_000;

    // 1) dave (0 SWAP staked) stays at 25: 25 succeed, 26th rejected.
    e.apply_block(&mk_block(
        b0 + 1,
        tx("dave-26".into(), mk_orders_ops("dave", 26, 100, expiry)),
    ))
    .unwrap();
    let dave_res = e.get_tx_results("dave-26").unwrap().unwrap();
    assert!(dave_res[..25].iter().all(|r| r.ok));
    assert!(!dave_res[25].ok);
    assert_eq!(
        dave_res[25].error.as_deref(),
        Some("rejected: max 25 open orders per account in this market")
    );

    // 2) Same-block stake of 100 SWAP for alice unlocks 50 orders immediately (51st rejected).
    let mut alice_ops = vec![cj(
        "alice",
        serde_json::json!({
            "op": "token.stake", "symbol": "SWAP",
            "amount": (100 * ORDER_LIMIT_STAKE_UNIT).to_string()
        }),
    )];
    alice_ops.extend(mk_orders_ops("alice", 51, 200, expiry));
    e.apply_block(&mk_block(b0 + 2, tx("alice-51".into(), alice_ops))).unwrap();
    let alice_res = e.get_tx_results("alice-51").unwrap().unwrap();
    assert!(alice_res[..51].iter().all(|r| r.ok));
    assert!(!alice_res[51].ok);
    assert_eq!(
        alice_res[51].error.as_deref(),
        Some("rejected: max 50 open orders per account in this market")
    );

    // 3) Delegated-in effective stake: alice stakes + delegates 1,000 SWAP to dave (0 own stake)
    //    -> dave now qualifies for 100 orders (already has 25, so 75 more succeed and 76th fails).
    e.apply_block(&mk_block(
        b0 + 3,
        tx(
            "alice-del-dave".into(),
            vec![
                cj("alice", serde_json::json!({
                    "op": "token.stake", "symbol": "SWAP",
                    "amount": (1_000 * ORDER_LIMIT_STAKE_UNIT).to_string()
                })),
                cj("alice", serde_json::json!({
                    "op": "token.delegate", "symbol": "SWAP", "to": "dave",
                    "amount": (1_000 * ORDER_LIMIT_STAKE_UNIT).to_string()
                })),
            ],
        ),
    ))
    .unwrap();
    e.apply_block(&mk_block(
        b0 + 4,
        tx("dave-to-100".into(), mk_orders_ops("dave", 76, 300, expiry)),
    ))
    .unwrap();
    let dave2_res = e.get_tx_results("dave-to-100").unwrap().unwrap();
    assert!(dave2_res[..75].iter().all(|r| r.ok));
    assert!(!dave2_res[75].ok);
    assert_eq!(
        dave2_res[75].error.as_deref(),
        Some("rejected: max 100 open orders per account in this market")
    );

    // 4) Combined own staked (9,000) + delegated_in (1,000) = 10,000 SWAP -> carol unlocks 200 orders.
    e.apply_block(&mk_block(
        b0 + 5,
        tx(
            "carol-10k".into(),
            vec![
                cj("carol", serde_json::json!({
                    "op": "token.stake", "symbol": "SWAP",
                    "amount": (9_000 * ORDER_LIMIT_STAKE_UNIT).to_string()
                })),
                cj("alice", serde_json::json!({
                    "op": "token.stake", "symbol": "SWAP",
                    "amount": (1_000 * ORDER_LIMIT_STAKE_UNIT).to_string()
                })),
                cj("alice", serde_json::json!({
                    "op": "token.delegate", "symbol": "SWAP", "to": "carol",
                    "amount": (1_000 * ORDER_LIMIT_STAKE_UNIT).to_string()
                })),
            ],
        ),
    ))
    .unwrap();
    e.apply_block(&mk_block(
        b0 + 6,
        tx("carol-201".into(), mk_orders_ops("carol", 201, 500, expiry)),
    ))
    .unwrap();
    let carol_res = e.get_tx_results("carol-201").unwrap().unwrap();
    assert!(carol_res[..200].iter().all(|r| r.ok));
    assert!(!carol_res[200].ok);
    assert_eq!(
        carol_res[200].error.as_deref(),
        Some("rejected: max 200 open orders per account in this market")
    );

    // 5) 50,000 SWAP staked -> bob unlocks 300 orders (301st rejected), with higher prices so bob's
    //    asks sit behind dave/alice/carol's 350 cheaper orders on the global book.
    e.apply_block(&mk_block(
        b0 + 7,
        tx(
            "bob-stake".into(),
            vec![cj("bob", serde_json::json!({
                "op": "token.stake", "symbol": "SWAP",
                "amount": (50_000 * ORDER_LIMIT_STAKE_UNIT).to_string()
            }))],
        ),
    ))
    .unwrap();
    e.apply_block(&mk_block(
        b0 + 8,
        tx("bob-301".into(), mk_orders_ops("bob", 301, 5_000, expiry)),
    ))
    .unwrap();
    let bob_res = e.get_tx_results("bob-301").unwrap().unwrap();
    assert!(bob_res[..300].iter().all(|r| r.ok));
    assert!(!bob_res[300].ok);
    assert_eq!(
        bob_res[300].error.as_deref(),
        Some("rejected: max 300 open orders per account in this market")
    );

    // Verify `list_orders_filtered` with `seller = Some("bob")` returns all 300 of bob's orders
    // in ascending price order even though 350 cheaper orders from other sellers sit ahead of them!
    let bob_orders = e
        .list_orders_filtered(Some("BETA"), Some("bob"), Some(OrderStatus::Open), 500)
        .unwrap();
    assert_eq!(bob_orders.len(), 300);
    assert!(bob_orders.iter().all(|o| o.seller == "bob"));
    assert_eq!(bob_orders[0].want_hive, 5_000);
    assert_eq!(bob_orders[299].want_hive, 5_299);

    // 6) Unstaking while above base cap succeeds, existing orders remain cancellable, and creating
    //    a new order above the lowered tier is rejected.
    let first_bob_id = bob_orders[0].order_id;
    e.apply_block(&mk_block(
        b0 + 9,
        tx(
            "bob-unstake-and-check".into(),
            vec![
                cj("bob", serde_json::json!({
                    "op": "token.unstake", "symbol": "SWAP",
                    "amount": (50_000 * ORDER_LIMIT_STAKE_UNIT).to_string()
                })),
                cj("bob", serde_json::json!({ "op": "order.cancel", "order_id": first_bob_id })),
                cj("bob", serde_json::json!({
                    "op": "order.create", "token": "BETA", "sell_amount": "1000",
                    "want_hive": "9000", "expiry_block": expiry
                })),
            ],
        ),
    ))
    .unwrap();
    let post_unstake = e.get_tx_results("bob-unstake-and-check").unwrap().unwrap();
    assert!(post_unstake[0].ok, "unstake must succeed while open_mkt > base cap");
    assert!(post_unstake[1].ok, "existing orders stay cancellable after unstake");
    assert!(!post_unstake[2].ok, "new order above lowered tier must be rejected");
    assert_eq!(
        post_unstake[2].error.as_deref(),
        Some("rejected: max 25 open orders per account in this market")
    );
    assert_eq!(
        e.list_orders_filtered(Some("BETA"), Some("bob"), Some(OrderStatus::Open), 500)
            .unwrap()
            .len(),
        299
    );
}
