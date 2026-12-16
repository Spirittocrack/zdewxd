// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
pub mod executor;
pub mod state;
pub mod store;

pub use executor::*;
pub use state::*;

#[cfg(test)]
mod tests {
    use super::*;
    use hivedex_protocol::*;
    use tempfile::tempdir;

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

    fn l1_hive(from: &str, to: &str, amount_raw: u128, memo: &str) -> HiveOperation {
        HiveOperation::Transfer(L1TransferOp {
            from: from.into(),
            to: to.into(),
            amount_raw,
            asset: L1Asset::Hive,
            memo: memo.into(),
        })
    }

    #[test]
    fn full_zero_custody_lifecycle_orders_intents_candles_staking_and_determinism() {
        let d1 = tempdir().unwrap();
        let d2 = tempdir().unwrap();
        let e1 = Engine::open_with_config(d1.path().join("a.redb"), 1_000, EngineConfig { history_days: 0 }).unwrap();
        let e2 = Engine::open_with_config(d2.path().join("b.redb"), 1_000, EngineConfig { history_days: 7 }).unwrap();

        // Block 1000: Reserve + Create HONEYPOT + Post HIVE Sell Order
        let b1000 = mk_block(
            1_000,
            vec![HiveTransaction {
                tx_id: "tx1".into(),
                operations: vec![
                    l1_hive("alice", TOKEN_CREATE_FEE_ACCOUNT, SYMBOL_RESERVE_HIVE_RAW, "hivedex:reserve:HONEYPOT"),
                    cj("alice", serde_json::json!({
                        "op": "token.create",
                        "symbol": "HONEYPOT",
                        "precision": 3,
                        "max_supply": "1000000000",
                        "initial_supply": "500000000",
                        "mintable": true,
                        "unstake_cooldown_blocks": 1200
                    })),
                    // Sell 100,000.000 HONEYPOT for 100.000 HIVE (0.001 HIVE each)
                    cj("alice", serde_json::json!({
                        "op": "order.create",
                        "token": "HONEYPOT",
                        "sell_amount": "100000000",
                        "want_hive": "100000",
                        "expiry_block": 5000
                    })),
                    cj("alice", serde_json::json!({
                        "op": "token.stake",
                        "symbol": "HONEYPOT",
                        "amount": "50000000"
                    })),
                ],
            }],
        );
        e1.apply_block(&b1000).unwrap();
        e2.apply_block(&b1000).unwrap();

        // Block 1001: Bob claims 10.000 HIVE of Alice's order (lock fee 0.010 HIVE -> @hive-swap-fees)
        let b1001 = mk_block(
            1_001,
            vec![HiveTransaction {
                tx_id: "tx2".into(),
                operations: vec![l1_hive(
                    "bob",
                    CLAIM_FEE_ACCOUNT,
                    10,
                    "hivedex:claim:1:10000:hive-swap-fees",
                )],
            }],
        );
        e1.apply_block(&b1001).unwrap();
        e2.apply_block(&b1001).unwrap();

        // Block 1002: Bob sends 10.000 native L1 HIVE directly to Alice -> unlocks 10,000 HONEYPOT (minus 0.25% referrer fee)
        let b1002 = mk_block(
            1_002,
            vec![HiveTransaction {
                tx_id: "tx3".into(),
                operations: vec![l1_hive("bob", "alice", 10_000, "hivedex:fill:1")],
            }],
        );
        e1.apply_block(&b1002).unwrap();
        e2.apply_block(&b1002).unwrap();

        // Bob received 99.75% of 10,000,000 raw = 9,975,000; hive-swap-fees received 25,000
        assert_eq!(e1.get_balance("bob", "HONEYPOT").unwrap(), 9_975_000);
        assert_eq!(e1.get_balance("hive-swap-fees", "HONEYPOT").unwrap(), 25_000);

        // Block 1003: Bob broadcasts a 1-click Sell Intent to solver @mmbot for 4,000 HONEYPOT -> >= 3.800 HIVE
        let b1003 = mk_block(
            1_003,
            vec![HiveTransaction {
                tx_id: "tx4".into(),
                operations: vec![
                    cj_posting("mmbot", serde_json::json!({
                        "op": "solver.announce",
                        "url": "https://mm.example.com",
                        "tokens": ["HONEYPOT"],
                        "label": "Community MM",
                        "spread_bps": 100
                    })),
                    cj("bob", serde_json::json!({
                        "op": "intent.sell",
                        "token": "HONEYPOT",
                        "sell_amount": "4000000",
                        "min_hive": "3800",
                        "solver": "mmbot",
                        "expiry_block": 1025,
                        "fee_to": "hive-swap-fees"
                    })),
                ],
            }],
        );
        e1.apply_block(&b1003).unwrap();
        e2.apply_block(&b1003).unwrap();
        assert_eq!(e1.get_balance("bob", "HONEYPOT").unwrap(), 5_975_000);
        assert_eq!(e1.list_solvers(Some("HONEYPOT")).unwrap().len(), 1);

        // Block 1004: Wrong solver (@mallory) tries to fill -> ignored/rejected; @mmbot pays 3.900 HIVE -> succeeds!
        let b1004 = mk_block(
            1_004,
            vec![
                HiveTransaction {
                    tx_id: "tx5_bad".into(),
                    operations: vec![l1_hive("mallory", "bob", 3_900, "hivedex:fill_intent:1")],
                },
                HiveTransaction {
                    tx_id: "tx5_ok".into(),
                    operations: vec![l1_hive("mmbot", "bob", 3_900, "hivedex:fill_intent:1")],
                },
            ],
        );
        e1.apply_block(&b1004).unwrap();
        e2.apply_block(&b1004).unwrap();

        // mmbot receives 99.75% of 4,000,000 = 3,990,000; hive-swap-fees receives +10,000 = 35,000
        assert_eq!(e1.get_balance("mmbot", "HONEYPOT").unwrap(), 3_990_000);
        assert_eq!(e1.get_balance("hive-swap-fees", "HONEYPOT").unwrap(), 35_000);

        // Native HIVE market candles & summary record contractual notional (10_000 + 3_800 min_hive),
        // excluding the 100-raw solver overpayment tip.
        let candles = e1.list_market_candles("HONEYPOT", CandleInterval::H1, 10).unwrap();
        assert_eq!(candles.len(), 1);
        assert_eq!(candles[0].trades, 2);
        assert_eq!(candles[0].volume_hive, 13_800);

        let markets = e1.list_markets().unwrap();
        assert_eq!(markets.len(), 1);
        assert_eq!(markets[0].symbol, "HONEYPOT");
        assert_eq!(markets[0].total_trades, 2);
        assert_eq!(markets[0].total_volume_hive, 13_800);

        // Archive vs Light node consensus parity!
        assert_eq!(e1.status().unwrap().state_root, e2.status().unwrap().state_root);
    }

    #[test]
    fn intent_auto_refunds_on_expiry_if_solver_flakes() {
        let d = tempdir().unwrap();
        let e = Engine::open(d.path().join("exp.redb"), 100).unwrap();

        e.apply_block(&mk_block(
            100,
            vec![HiveTransaction {
                tx_id: "t1".into(),
                operations: vec![
                    l1_hive("alice", TOKEN_CREATE_FEE_ACCOUNT, SYMBOL_RESERVE_HIVE_RAW, "hivedex:reserve:BEE"),
                    cj("alice", serde_json::json!({
                        "op": "token.create",
                        "symbol": "BEE",
                        "precision": 3,
                        "max_supply": "1000000",
                        "initial_supply": "1000000",
                        "mintable": false
                    })),
                    cj("alice", serde_json::json!({
                        "op": "intent.sell",
                        "token": "BEE",
                        "sell_amount": "500000",
                        "min_hive": "1000",
                        "solver": "flakybot",
                        "expiry_block": 105
                    })),
                ],
            }],
        ))
        .unwrap();
        assert_eq!(e.get_balance("alice", "BEE").unwrap(), 500_000);

        for b in 101..=105 {
            e.apply_block(&mk_block(b, vec![])).unwrap();
        }
        // Full 500,000 refunded automatically at expiry block 105!
        assert_eq!(e.get_balance("alice", "BEE").unwrap(), 1_000_000);
        assert_eq!(
            e.list_intents(Some("BEE"), Some("alice"), None, Some(IntentStatus::Expired), 10)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn per_market_order_cap_allows_multi_token_ladders() {
        let d = tempdir().unwrap();
        let e = Engine::open(d.path().join("caps.redb"), 100).unwrap();

        // Create TOKA and TOKB
        e.apply_block(&mk_block(
            100,
            vec![HiveTransaction {
                tx_id: "t1".into(),
                operations: vec![
                    l1_hive("alice", TOKEN_CREATE_FEE_ACCOUNT, SYMBOL_RESERVE_HIVE_RAW, "hivedex:reserve:TOKA"),
                    cj("alice", serde_json::json!({
                        "op": "token.create", "symbol": "TOKA", "precision": 3,
                        "max_supply": "100000000", "initial_supply": "100000000", "mintable": false
                    })),
                    l1_hive("alice", TOKEN_CREATE_FEE_ACCOUNT, SYMBOL_RESERVE_HIVE_RAW, "hivedex:reserve:TOKB"),
                    cj("alice", serde_json::json!({
                        "op": "token.create", "symbol": "TOKB", "precision": 3,
                        "max_supply": "100000000", "initial_supply": "100000000", "mintable": false
                    })),
                ],
            }],
        ))
        .unwrap();

        // Open 25 orders in TOKA (all succeed) + 26th in TOKA (rejected!) + 10 orders in TOKB (all succeed!)
        let mut ops = Vec::new();
        for _ in 0..26 {
            ops.push(cj("alice", serde_json::json!({
                "op": "order.create", "token": "TOKA",
                "sell_amount": "1000", "want_hive": "1000", "expiry_block": 500
            })));
        }
        for _ in 0..10 {
            ops.push(cj("alice", serde_json::json!({
                "op": "order.create", "token": "TOKB",
                "sell_amount": "1000", "want_hive": "1000", "expiry_block": 500
            })));
        }
        e.apply_block(&mk_block(
            101,
            vec![HiveTransaction { tx_id: "t2".into(), operations: ops }],
        ))
        .unwrap();

        let toka_orders = e.list_orders(Some("TOKA"), Some(OrderStatus::Open), 100).unwrap();
        let tokb_orders = e.list_orders(Some("TOKB"), Some(OrderStatus::Open), 100).unwrap();
        assert_eq!(toka_orders.len(), 25); // capped at 25 per (account, token)
        assert_eq!(tokb_orders.len(), 10); // independent per-market quota works!
    }

    fn l1_delegate(delegator: &str, delegatee: &str, vests_raw: u128) -> HiveOperation {
        HiveOperation::DelegateVestingShares(L1DelegateVestsOp {
            delegator: delegator.into(),
            delegatee: delegatee.into(),
            vesting_shares_raw: vests_raw,
        })
    }

    #[test]
    fn hp_delegation_fair_launch_staker_rewards_and_node_heartbeat() {
        let d = tempdir().unwrap();
        let e = Engine::open(d.path().join("hp_launch.redb"), 1_000).unwrap();

        // Block 1000: Reject invalid HP launches (mintable=true, >20% creator alloc); create 100% fair-launch SWAP
        e.apply_block(&mk_block(
            1_000,
            vec![HiveTransaction {
                tx_id: "tx_init".into(),
                operations: vec![
                    l1_hive("hive-swap.com", TOKEN_CREATE_FEE_ACCOUNT, SYMBOL_RESERVE_HIVE_RAW, "hivedex:reserve:BADMINT"),
                    cj("hive-swap.com", serde_json::json!({
                        "op": "token.create", "symbol": "BADMINT", "precision": 3,
                        "max_supply": "100000000", "mintable": true,
                        "hp_launch": { "delegatee": "hive-swap.com", "duration_blocks": 28800, "emission_curve": "flat" }
                    })),
                    l1_hive("hive-swap.com", TOKEN_CREATE_FEE_ACCOUNT, SYMBOL_RESERVE_HIVE_RAW, "hivedex:reserve:SWAP"),
                    cj("hive-swap.com", serde_json::json!({
                        "op": "token.create", "symbol": "SWAP", "precision": 3,
                        "max_supply": "28800000", "initial_supply": "0", "mintable": false,
                        "unstake_cooldown_blocks": 1200,
                        "hp_launch": {
                            "delegatee": "hive-swap.com",
                            "duration_blocks": 28800,
                            "emission_curve": "flat",
                            "stake_on_claim": false
                        }
                    })),
                    cj_posting("node1", serde_json::json!({
                        "op": "node.announce",
                        "url": "https://rpc.example.com",
                        "archive": true
                    })),
                ],
            }],
        ))
        .unwrap();

        assert!(e.get_token("BADMINT").unwrap().is_none());
        let swap_tok = e.get_token("SWAP").unwrap().unwrap();
        assert_eq!(swap_tok.supply, 0);
        assert_eq!(swap_tok.hp_launch.as_ref().unwrap().launch_supply, 28_800_000);

        // Idle blocks 1001..=1009 (no delegators yet) -> must NOT waste emission!
        for b in 1_001..=1_009 {
            e.apply_block(&mk_block(b, vec![])).unwrap();
        }
        // Block 1010: Alice delegates 1,000,000 VESTS to @hive-swap.com
        e.apply_block(&mk_block(
            1_010,
            vec![HiveTransaction {
                tx_id: "tx_del_a".into(),
                operations: vec![l1_delegate("alice", "hive-swap.com", 1_000_000)],
            }],
        ))
        .unwrap();

        // Advance 10 blocks (1011..=1020): Alice is sole delegator -> earns 10 * 1,000 = 10,000 raw SWAP
        for b in 1_011..=1_019 {
            e.apply_block(&mk_block(b, vec![])).unwrap();
        }
        // Block 1020: Bob delegates 3,000,000 VESTS (now 1:3 split between Alice and Bob!)
        e.apply_block(&mk_block(
            1_020,
            vec![HiveTransaction {
                tx_id: "tx_del_b".into(),
                operations: vec![l1_delegate("bob", "hive-swap.com", 3_000_000)],
            }],
        ))
        .unwrap();

        // Advance 20 more blocks (1021..=1040): 20,000 raw emitted -> Alice +5,000 (15,000 total), Bob +15,000
        for b in 1_021..=1_039 {
            e.apply_block(&mk_block(b, vec![])).unwrap();
        }
        // Block 1040: Alice & Bob claim with Posting key!
        e.apply_block(&mk_block(
            1_040,
            vec![HiveTransaction {
                tx_id: "tx_claim".into(),
                operations: vec![
                    cj_posting("alice", serde_json::json!({ "op": "token.claim_launch", "symbol": "SWAP" })),
                    cj_posting("bob", serde_json::json!({ "op": "token.claim_launch", "symbol": "SWAP" })),
                ],
            }],
        ))
        .unwrap();
        assert_eq!(e.get_balance("alice", "SWAP").unwrap(), 15_000);
        assert_eq!(e.get_balance("bob", "SWAP").unwrap(), 15_000);

        // Block 1041: Alice stakes 10,000 SWAP & delegates 4,000 SWAP to @node1; Bob stakes 10,000 SWAP.
        // Then Bob distributes 2,000 SWAP to stakers (O(1) dividend pool) -> 50/50 owned stake => +1,000 each!
        e.apply_block(&mk_block(
            1_041,
            vec![HiveTransaction {
                tx_id: "tx_stake_div".into(),
                operations: vec![
                    cj("alice", serde_json::json!({ "op": "token.stake", "symbol": "SWAP", "amount": "10000" })),
                    cj("alice", serde_json::json!({ "op": "token.delegate", "symbol": "SWAP", "to": "node1", "amount": "4000" })),
                    cj("bob", serde_json::json!({ "op": "token.stake", "symbol": "SWAP", "amount": "10000" })),
                    cj("bob", serde_json::json!({ "op": "token.distribute_stakers", "symbol": "SWAP", "amount": "2000", "memo": "fee-buyback" })),
                ],
            }],
        ))
        .unwrap();

        let alice_rew = e.list_account_claimable_stake_rewards("alice").unwrap();
        let bob_rew = e.list_account_claimable_stake_rewards("bob").unwrap();
        assert_eq!(alice_rew.get("SWAP").copied(), Some(1_000)); // delegating stake still earns owned-stake dividends!
        assert_eq!(bob_rew.get("SWAP").copied(), Some(1_000));

        // Block 1042: Alice claims staking rewards via Posting key + node1 submits valid & invalid heartbeats
        let root_1041 = e.get_state_root_at(1_041).unwrap().unwrap();
        e.apply_block(&mk_block(
            1_042,
            vec![HiveTransaction {
                tx_id: "tx_claim_hb".into(),
                operations: vec![
                    cj_posting("alice", serde_json::json!({ "op": "token.claim_stake_rewards", "symbol": "SWAP" })),
                    cj_posting("node1", serde_json::json!({ "op": "node.heartbeat", "block_num": 1041, "state_root": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff" })),
                    cj_posting("node1", serde_json::json!({ "op": "node.heartbeat", "block_num": 1041, "state_root": root_1041 })),
                ],
            }],
        ))
        .unwrap();

        assert_eq!(e.get_balance("alice", "SWAP").unwrap(), 6_000); // 5,000 remaining + 1,000 claimed staking reward
        let nodes = e.list_nodes().unwrap();
        assert_eq!(nodes[0].last_heartbeat_block, Some(1_041));
        assert_eq!(nodes[0].last_heartbeat_root.as_deref(), Some(root_1041.as_str()));
    }

    #[test]
    fn hiveswap_l1_swaps_log_to_explorer_without_altering_state_root() {
        let dir_a = tempdir().unwrap();
        let dir_b = tempdir().unwrap();
        let e_a = Engine::open(dir_a.path().join("a.redb"), 2000).unwrap();
        let e_b = Engine::open(dir_b.path().join("b.redb"), 2000).unwrap();

        let sum_empty = e_a.apply_block(&mk_block(2000, vec![])).unwrap();
        let sum_with_l1 = e_b
            .apply_block(&mk_block(
                2000,
                vec![
                    HiveTransaction {
                        tx_id: "tx_l1_swap".into(),
                        operations: vec![
                            HiveOperation::Transfer(L1TransferOp {
                                from: "alice".into(),
                                to: CLAIM_FEE_ACCOUNT.into(),
                                amount_raw: 10,
                                asset: L1Asset::Hbd,
                                memo: "hiveswap:l1_fee".into(),
                            }),
                            HiveOperation::LimitOrderCreate(L1LimitOrderCreateOp {
                                owner: "alice".into(),
                                orderid: 0x4853_0001,
                                amount_to_sell_raw: 9_990,
                                sell_asset: L1Asset::Hbd,
                                min_to_receive_raw: 300_000,
                                receive_asset: L1Asset::Hive,
                                fill_or_kill: true,
                            }),
                        ],
                    },
                    HiveTransaction {
                        tx_id: "tx_l1_limit".into(),
                        operations: vec![
                            HiveOperation::LimitOrderCreate(L1LimitOrderCreateOp {
                                owner: "bob".into(),
                                orderid: 0x4853_0002,
                                amount_to_sell_raw: 50_000,
                                sell_asset: L1Asset::Hive,
                                min_to_receive_raw: 1_700,
                                receive_asset: L1Asset::Hbd,
                                fill_or_kill: false,
                            }),
                            HiveOperation::LimitOrderCancel(L1LimitOrderCancelOp {
                                owner: "bob".into(),
                                orderid: 0x4853_0002,
                            }),
                        ],
                    },
                    // Random external Hive L1 order (no fee memo, no HS tag) must NOT clutter Explorer
                    HiveTransaction {
                        tx_id: "tx_external".into(),
                        operations: vec![HiveOperation::LimitOrderCreate(L1LimitOrderCreateOp {
                            owner: "stranger".into(),
                            orderid: 999,
                            amount_to_sell_raw: 1_000,
                            sell_asset: L1Asset::Hive,
                            min_to_receive_raw: 33,
                            receive_asset: L1Asset::Hbd,
                            fill_or_kill: false,
                        })],
                    },
                ],
            ))
            .unwrap();

        // Consensus state_root must remain 100% bit-for-bit identical!
        assert_eq!(sum_empty.state_root, sum_with_l1.state_root);
        assert_eq!(sum_with_l1.tx_ids, vec!["tx_l1_swap", "tx_l1_limit"]);
        assert!(e_b.get_tx_results("tx_l1_swap").unwrap().is_some());
        assert!(e_b.get_tx_results("tx_l1_limit").unwrap().is_some());
        assert!(e_b.get_tx_results("tx_external").unwrap().is_none());

        let evs = e_b.list_events(None, Some(2000), 10).unwrap();
        assert_eq!(evs.len(), 3);
        let kinds: Vec<&str> = evs.iter().map(|e| e.kind.as_str()).collect();
        assert!(kinds.contains(&"l1.swap"));
        assert!(kinds.contains(&"l1.limit_order"));
        assert!(kinds.contains(&"l1.limit_cancel"));
    }

    #[test]
    fn base_protocol_fee_and_partner_fee_cap_at_one_percent() {
        let dir = tempdir().unwrap();
        let e = Engine::open(dir.path().join("fees.redb"), 3000).unwrap();

        // Block 3000: Reserve + create TEST token (100,000 raw to alice) + post sell order + intent
        e.apply_block(&mk_block(
            3000,
            vec![HiveTransaction {
                tx_id: "tx_setup".into(),
                operations: vec![
                    HiveOperation::Transfer(L1TransferOp {
                        from: "alice".into(),
                        to: TOKEN_CREATE_FEE_ACCOUNT.into(),
                        amount_raw: SYMBOL_RESERVE_HIVE_RAW,
                        asset: L1Asset::Hive,
                        memo: "hivedex:reserve:TEST".into(),
                    }),
                    cj("alice", serde_json::json!({
                        "op": "token.create",
                        "symbol": "TEST",
                        "precision": 3,
                        "max_supply": "1000000",
                        "initial_supply": "100000",
                        "mintable": false,
                        "unstake_cooldown_blocks": 1200
                    })),
                    cj("alice", serde_json::json!({
                        "op": "order.create",
                        "token": "TEST",
                        "sell_amount": "10000",
                        "want_hive": "10000",
                        "expiry_block": 5000
                    })),
                    // Partner PeakD sets max 75 bps (0.75%) on an intent.sell
                    cj("alice", serde_json::json!({
                        "op": "intent.sell",
                        "token": "TEST",
                        "sell_amount": "10000",
                        "min_hive": "5000",
                        "solver": "mmbot",
                        "expiry_block": 3050,
                        "fee_to": "peakd",
                        "fee_bps": 75
                    })),
                    // Exceeding 75 bps (76 bps) must fail cleanly
                    cj("alice", serde_json::json!({
                        "op": "intent.sell",
                        "token": "TEST",
                        "sell_amount": "1000",
                        "min_hive": "1000",
                        "solver": "mmbot",
                        "expiry_block": 3050,
                        "fee_to": "peakd",
                        "fee_bps": 76
                    })),
                ],
            }],
        ))
        .unwrap();

        // Block 3001: Bob claims order #1 via PeakD (75 bps partner fee), pays Alice, and mmbot fills intent #1
        e.apply_block(&mk_block(
            3001,
            vec![
                HiveTransaction {
                    tx_id: "tx_claim_fill".into(),
                    operations: vec![
                        HiveOperation::Transfer(L1TransferOp {
                            from: "bob".into(),
                            to: CLAIM_FEE_ACCOUNT.into(),
                            amount_raw: 10,
                            asset: L1Asset::Hive,
                            memo: "hivedex:claim:1:10000:peakd:75".into(),
                        }),
                        HiveOperation::Transfer(L1TransferOp {
                            from: "bob".into(),
                            to: "alice".into(),
                            amount_raw: 10_000,
                            asset: L1Asset::Hive,
                            memo: "hivedex:fill:1".into(),
                        }),
                        HiveOperation::Transfer(L1TransferOp {
                            from: "mmbot".into(),
                            to: "alice".into(),
                            amount_raw: 5_000,
                            asset: L1Asset::Hive,
                            memo: "hivedex:fill_intent:1".into(),
                        }),
                    ],
                },
            ],
        ))
        .unwrap();

        // On 10,000 TEST buy + 10,000 TEST sell:
        // - Base protocol fee (0.25% = 25 each) -> 50 TEST to @hive-swap-fees
        // - Partner fee (0.75% = 75 each) -> 150 TEST to @peakd
        // - Bob gets 9,900 TEST (99.00%) & mmbot gets 9,900 TEST (99.00%)
        assert_eq!(e.get_balance(CLAIM_FEE_ACCOUNT, "TEST").unwrap(), 50);
        assert_eq!(e.get_balance("peakd", "TEST").unwrap(), 150);
        assert_eq!(e.get_balance("bob", "TEST").unwrap(), 9_900);
        assert_eq!(e.get_balance("mmbot", "TEST").unwrap(), 9_900);
        // The 76-bps intent was rejected so only intent #1 was created
        assert_eq!(e.list_intents(None, None, None, None, 10).unwrap().len(), 1);
    }

    #[test]
    fn open_orders_ranked_by_price_with_limit_and_token_filter() {
        let d = tempdir().unwrap();
        let e = Engine::open(d.path().join("rank.redb"), 100).unwrap();
        let mut ops = Vec::new();
        for sym in ["TOKA", "TOKB"] {
            ops.push(l1_hive("alice", TOKEN_CREATE_FEE_ACCOUNT, SYMBOL_RESERVE_HIVE_RAW, &format!("hivedex:reserve:{sym}")));
            ops.push(cj("alice", serde_json::json!({
                "op": "token.create", "symbol": sym, "precision": 3,
                "max_supply": "100000000", "initial_supply": "100000000", "mintable": false
            })));
        }
        // TOKA asks at 3, 1, 2 HIVE/token (created in that order, mixed expiries); one cheap TOKB ask.
        for (want, expiry) in [("3000", 300), ("1000", 500), ("2000", 400)] {
            ops.push(cj("alice", serde_json::json!({
                "op": "order.create", "token": "TOKA",
                "sell_amount": "1000", "want_hive": want, "expiry_block": expiry
            })));
        }
        ops.push(cj("alice", serde_json::json!({
            "op": "order.create", "token": "TOKB",
            "sell_amount": "10000", "want_hive": "1000", "expiry_block": 600
        })));
        e.apply_block(&mk_block(100, vec![HiveTransaction { tx_id: "t".into(), operations: ops }]))
            .unwrap();

        let all = e.list_orders(Some("TOKA"), Some(OrderStatus::Open), 100).unwrap();
        let wants: Vec<u128> = all.iter().map(|o| o.want_hive).collect();
        assert_eq!(wants, vec![1000, 2000, 3000]);
        let top2 = e.list_orders(Some("TOKA"), Some(OrderStatus::Open), 2).unwrap();
        assert_eq!(top2.iter().map(|o| o.want_hive).collect::<Vec<_>>(), vec![1000, 2000]);
        let any = e.list_orders(None, Some(OrderStatus::Open), 1).unwrap();
        assert_eq!(any[0].token, "TOKB");
    }

    #[test]
    fn pending_unstakes_listed_per_account_only() {
        let d = tempdir().unwrap();
        let e = Engine::open(d.path().join("unstake.redb"), 100).unwrap();
        let mut ops = vec![
            l1_hive("alice", TOKEN_CREATE_FEE_ACCOUNT, SYMBOL_RESERVE_HIVE_RAW, "hivedex:reserve:STK"),
            cj("alice", serde_json::json!({
                "op": "token.create", "symbol": "STK", "precision": 3,
                "max_supply": "1000000", "initial_supply": "1000000", "mintable": false,
                "unstake_cooldown_blocks": 1200
            })),
            cj("alice", serde_json::json!({ "op": "token.transfer", "symbol": "STK", "to": "bob", "amount": "1000" })),
        ];
        for who in ["alice", "bob"] {
            ops.push(cj(who, serde_json::json!({ "op": "token.stake", "symbol": "STK", "amount": "300" })));
        }
        e.apply_block(&mk_block(100, vec![HiveTransaction { tx_id: "a".into(), operations: ops }]))
            .unwrap();
        e.apply_block(&mk_block(
            101,
            vec![HiveTransaction {
                tx_id: "b".into(),
                operations: vec![
                    cj("alice", serde_json::json!({ "op": "token.unstake", "symbol": "STK", "amount": "100" })),
                    cj("bob", serde_json::json!({ "op": "token.unstake", "symbol": "STK", "amount": "50" })),
                    cj("alice", serde_json::json!({ "op": "token.unstake", "symbol": "STK", "amount": "20" })),
                ],
            }],
        ))
        .unwrap();

        let alice = e.list_account_pending_unstakes("alice", 50).unwrap();
        assert_eq!(alice.iter().map(|u| u.amount).collect::<Vec<_>>(), vec![100, 20]);
        assert!(alice.iter().all(|u| u.account == "alice"));
        assert_eq!(e.list_account_pending_unstakes("alice", 1).unwrap().len(), 1);
        assert_eq!(e.list_account_pending_unstakes("bob", 50).unwrap()[0].amount, 50);
        assert!(e.list_account_pending_unstakes("carol", 50).unwrap().is_empty());
        // `alic` must not match `alice:` via the prefix range.
        assert!(e.list_account_pending_unstakes("alic", 50).unwrap().is_empty());
    }

    #[test]
    fn unified_min_trade_activation_gating_and_small_candles() {
        let d = tempdir().unwrap();
        let b_pre = UNIFIED_MIN_TRADE_ACTIVATION_BLOCK - 2;
        let e = Engine::open(d.path().join("unified_min.redb"), b_pre).unwrap();

        // Setup token + a 1.000 HIVE order before activation.
        e.apply_block(&mk_block(
            b_pre,
            vec![HiveTransaction {
                tx_id: "setup".into(),
                operations: vec![
                    l1_hive("alice", TOKEN_CREATE_FEE_ACCOUNT, SYMBOL_RESERVE_HIVE_RAW, "hivedex:reserve:MICRO"),
                    cj("alice", serde_json::json!({
                        "op": "token.create", "symbol": "MICRO", "precision": 3,
                        "max_supply": "100000000", "initial_supply": "100000000", "mintable": false
                    })),
                    // Before activation: 0.100 HIVE order MUST be rejected.
                    cj("alice", serde_json::json!({
                        "op": "order.create", "token": "MICRO",
                        "sell_amount": "500000", "want_hive": "100", "expiry_block": b_pre + 500
                    })),
                    // Valid 1.000 HIVE order before activation (order #1).
                    cj("alice", serde_json::json!({
                        "op": "order.create", "token": "MICRO",
                        "sell_amount": "5000000", "want_hive": "1000", "expiry_block": b_pre + 500
                    })),
                ],
            }],
        ))
        .unwrap();
        assert_eq!(e.list_orders(Some("MICRO"), Some(OrderStatus::Open), 10).unwrap().len(), 1);

        // Block UNIFIED_MIN_TRADE_ACTIVATION_BLOCK - 1: 0.001 HIVE claim burn on 1.000 HIVE MUST be rejected.
        e.apply_block(&mk_block(
            UNIFIED_MIN_TRADE_ACTIVATION_BLOCK - 1,
            vec![HiveTransaction {
                tx_id: "pre-claim".into(),
                operations: vec![l1_hive("bob", CLAIM_FEE_ACCOUNT, 1, "hivedex:claim:1:1000")],
            }],
        ))
        .unwrap();
        assert!(e.list_active_claims(Some("MICRO"), 10).unwrap().is_empty());

        // Block UNIFIED_MIN_TRADE_ACTIVATION_BLOCK: 0.100 HIVE order + 0.001 HIVE claim lock fee SUCCEED.
        e.apply_block(&mk_block(
            UNIFIED_MIN_TRADE_ACTIVATION_BLOCK,
            vec![HiveTransaction {
                tx_id: "post-order-and-claim".into(),
                operations: vec![
                    cj("alice", serde_json::json!({
                        "op": "order.create", "token": "MICRO",
                        "sell_amount": "500000", "want_hive": "144", "expiry_block": UNIFIED_MIN_TRADE_ACTIVATION_BLOCK + 500
                    })),
                    l1_hive("bob", CLAIM_FEE_ACCOUNT, 1, "hivedex:claim:2:144"),
                ],
            }],
        ))
        .unwrap();
        let orders = e.list_orders(Some("MICRO"), Some(OrderStatus::Open), 10).unwrap();
        assert_eq!(orders.len(), 2);
        let ord2 = orders.iter().find(|o| o.order_id == 2).unwrap();
        assert_eq!(ord2.want_hive, 144);
        assert_eq!(ord2.min_fill_hive, 100);
        let claims = e.list_active_claims(Some("MICRO"), 10).unwrap();
        assert_eq!(claims.len(), 1);
        assert_eq!(claims[0].claim_id, 1);

        // Fill claim #1 (0.144 HIVE) -> records a candle & 24h volume immediately!
        e.apply_block(&mk_block(
            UNIFIED_MIN_TRADE_ACTIVATION_BLOCK + 1,
            vec![HiveTransaction {
                tx_id: "post-fill".into(),
                operations: vec![l1_hive("bob", "alice", 144, "hivedex:fill:1")],
            }],
        ))
        .unwrap();
        let candles = e.list_market_candles("MICRO", CandleInterval::H1, 10).unwrap();
        assert_eq!(candles.len(), 1);
        assert_eq!(candles[0].volume_hive, 144);
        assert_eq!(candles[0].trades, 1);
        let mkt = e.list_markets().unwrap().into_iter().find(|m| m.symbol == "MICRO").unwrap();
        assert_eq!(mkt.volume_24h_hive, 144);
    }

    #[test]
    fn full_node_directory_replaces_only_an_entry_without_updates_for_a_day() {
        let dir = tempdir().unwrap();
        let b0 = 1_000u64;
        let e = Engine::open(dir.path().join("state.redb"), b0).unwrap();
        let announce = |acct: &str| {
            cj_posting(acct, serde_json::json!({ "op": "node.announce", "url": format!("https://{acct}.example.com") }))
        };
        let block_of = |b: u64, ops: Vec<HiveOperation>| {
            mk_block(b, vec![HiveTransaction { tx_id: format!("tx{b}"), operations: ops }])
        };
        let listed = |e: &Engine, acct: &str| e.list_nodes().unwrap().iter().any(|n| n.account == acct);
        let names: Vec<String> = (0..500).map(|i| format!("node{i:03}")).collect();

        e.apply_block(&block_of(b0, names.iter().map(|n| announce(n)).collect())).unwrap();
        assert_eq!(e.list_nodes().unwrap().len(), 500);
        let root_full = e.status().unwrap().state_root;

        // Full, and every entry is fresh: a newcomer is refused.
        e.apply_block(&block_of(b0 + 1, vec![announce("newcomer")])).unwrap();
        assert!(!listed(&e, "newcomer"));

        // Everyone but node123 updates their entry later on.
        for b in b0 + 2..b0 + 100 {
            e.apply_block(&mk_block(b, vec![])).unwrap();
        }
        let refresh = names.iter().filter(|n| *n != "node123").map(|n| announce(n)).collect();
        e.apply_block(&block_of(b0 + 100, refresh)).unwrap();

        // One block short of a day since node123's last update: still refused.
        for b in b0 + 101..b0 + 28_799 {
            e.apply_block(&mk_block(b, vec![])).unwrap();
        }
        e.apply_block(&block_of(b0 + 28_799, vec![announce("newcomer")])).unwrap();
        assert!(!listed(&e, "newcomer"));
        assert!(listed(&e, "node123"));

        // A day after it: the newcomer takes the place of node123, and only of node123.
        e.apply_block(&block_of(b0 + 28_800, vec![announce("newcomer")])).unwrap();
        assert!(listed(&e, "newcomer"));
        assert!(!listed(&e, "node123"));
        assert_eq!(e.list_nodes().unwrap().len(), 500);

        // The remaining entries were updated at b0 + 100, less than a day ago: refused again.
        e.apply_block(&block_of(b0 + 28_801, vec![announce("second")])).unwrap();
        assert!(!listed(&e, "second"));
        assert_eq!(e.list_nodes().unwrap().len(), 500);

        // The directory is outside consensus state: only block linkage moved the state root.
        assert_ne!(e.status().unwrap().state_root, root_full);
        let dir2 = tempdir().unwrap();
        let e2 = Engine::open(dir2.path().join("state.redb"), b0).unwrap();
        for b in b0..=b0 + 28_801 {
            e2.apply_block(&mk_block(b, vec![])).unwrap();
        }
        assert_eq!(e2.status().unwrap().state_root, e.status().unwrap().state_root);
    }

    #[test]
    fn usage_leaderboard_scores_real_trades_and_excludes_self_and_system() {
        let dir = tempdir().unwrap();
        let e = Engine::open(dir.path().join("state.redb"), UNIFIED_MIN_TRADE_ACTIVATION_BLOCK).unwrap();
        let b0 = UNIFIED_MIN_TRADE_ACTIVATION_BLOCK;
        e.apply_block(&mk_block(
            b0,
            vec![HiveTransaction {
                tx_id: "setup".into(),
                operations: vec![
                    l1_hive("alice", TOKEN_CREATE_FEE_ACCOUNT, 50_000, "hivedex:reserve:SWAP"),
                    cj("alice", serde_json::json!({
                        "op": "token.create", "symbol": "SWAP", "precision": 3,
                        "max_supply": "100000000", "initial_supply": "100000000", "mintable": false
                    })),
                    cj("alice", serde_json::json!({
                        "op": "order.create", "token": "SWAP",
                        "sell_amount": "50000", "want_hive": "50000", "expiry_block": b0 + 500
                    })),
                    // Self-trade order by alice, and real trades by bob & carol
                    l1_hive("bob", CLAIM_FEE_ACCOUNT, 10, "hivedex:claim:1:10000"),
                    l1_hive("carol", CLAIM_FEE_ACCOUNT, 20, "hivedex:claim:1:20000"),
                    l1_hive("alice", CLAIM_FEE_ACCOUNT, 10, "hivedex:claim:1:10000"),
                ],
            }],
        ))
        .unwrap();
        let root_before = e.status().unwrap().state_root;
        e.apply_block(&mk_block(
            b0 + 1,
            vec![HiveTransaction {
                tx_id: "fills".into(),
                operations: vec![
                    l1_hive("bob", "alice", 10_000, "hivedex:fill:1"),
                    l1_hive("carol", "alice", 20_000, "hivedex:fill:2"),
                    l1_hive("alice", "alice", 10_000, "hivedex:fill:3"),
                ],
            }],
        ))
        .unwrap();

        let root_after_fill = e.status().unwrap().state_root;
        assert_ne!(root_before, root_after_fill);
        let (_from, to, rows, _) = e.usage_leaderboard(1_000, 10).unwrap();
        assert_eq!(to, b0 + 1);
        // Self-trade by alice is excluded; carol (20 HIVE) ranks above bob (10 HIVE).
        assert_eq!(
            rows,
            vec![
                UsageLeaderboardRow { account: "carol".into(), hive_volume_raw: 20_000, swaps: 1 },
                UsageLeaderboardRow { account: "bob".into(), hive_volume_raw: 10_000, swaps: 1 },
            ]
        );
        // Reading leaderboard never alters consensus state_root.
        assert_eq!(e.status().unwrap().state_root, root_after_fill);

        // Fee-paying HBD -> HIVE L1 swaps are also credited in HIVE-equivalent volume (bounded by fee).
        e.apply_block(&mk_block(
            b0 + 2,
            vec![HiveTransaction {
                tx_id: "hbd_l1_swap".into(),
                operations: vec![
                    HiveOperation::Transfer(L1TransferOp {
                        from: "dave".into(),
                        to: CLAIM_FEE_ACCOUNT.into(),
                        asset: L1Asset::Hbd,
                        amount_raw: 10, // 0.010 HBD fee (0.10% of 10.000 HBD)
                        memo: "hiveswap:l1_fee".into(),
                    }),
                    HiveOperation::LimitOrderCreate(L1LimitOrderCreateOp {
                        owner: "dave".into(),
                        orderid: 0x4853_0001,
                        amount_to_sell_raw: 10_000, // 10.000 HBD
                        sell_asset: L1Asset::Hbd,
                        min_to_receive_raw: 300_000, // 300.000 HIVE
                        receive_asset: L1Asset::Hive,
                        fill_or_kill: true,
                    }),
                ],
            }],
        ))
        .unwrap();
        let (_from2, _to2, rows2, _) = e.usage_leaderboard(1_000, 10).unwrap();
        assert_eq!(
            rows2[0],
            UsageLeaderboardRow { account: "dave".into(), hive_volume_raw: 300_000, swaps: 1 }
        );
        // Dust-fee HBD -> HIVE swap is proportionally capped (1/10th fee => 1/10th credited volume).
        e.apply_block(&mk_block(
            b0 + 3,
            vec![HiveTransaction {
                tx_id: "hbd_l1_swap_dust".into(),
                operations: vec![
                    HiveOperation::Transfer(L1TransferOp {
                        from: "erin".into(),
                        to: CLAIM_FEE_ACCOUNT.into(),
                        asset: L1Asset::Hbd,
                        amount_raw: 1, // 0.001 HBD fee on 10.000 HBD
                        memo: "hiveswap:l1_fee".into(),
                    }),
                    HiveOperation::LimitOrderCreate(L1LimitOrderCreateOp {
                        owner: "erin".into(),
                        orderid: 0x4853_0002,
                        amount_to_sell_raw: 10_000,
                        sell_asset: L1Asset::Hbd,
                        min_to_receive_raw: 300_000,
                        receive_asset: L1Asset::Hive,
                        fill_or_kill: true,
                    }),
                ],
            }],
        ))
        .unwrap();
        let root_after_l1 = e.status().unwrap().state_root;
        let (_from3, _to3, rows3, truncated3) = e.usage_leaderboard(1_000, 10).unwrap();
        assert!(!truncated3);
        let erin = rows3.iter().find(|r| r.account == "erin").unwrap();
        assert_eq!(erin.hive_volume_raw, 30_000);
        assert_eq!(e.status().unwrap().state_root, root_after_l1);

        // When the window holds more scored events than the scan limit, the newest ones are
        // counted whatever their kind, and the result says it is incomplete: the two newest are
        // the L1 swaps of erin and dave, not the older order fills.
        let (_, _, newest, truncated) = e.usage_leaderboard_scan(1_000, 10, 2).unwrap();
        assert!(truncated);
        let accounts: Vec<&str> = newest.iter().map(|r| r.account.as_str()).collect();
        assert_eq!(accounts, ["dave", "erin"]);
        // A limit that covers the window changes nothing and reports a complete result.
        let (_, _, all, truncated) = e.usage_leaderboard_scan(1_000, 10, 5).unwrap();
        assert!(!truncated);
        assert_eq!(all, rows3);
    }

    #[test]
    fn batch_token_ops_activation_duplication_and_atomicity() {
        let d = tempdir().unwrap();
        let b_pre = BATCH_TOKEN_OPS_ACTIVATION_BLOCK - 2;
        let e = Engine::open(d.path().join("batch_ops.redb"), b_pre).unwrap();

        // Setup mintable token before activation.
        e.apply_block(&mk_block(
            b_pre,
            vec![HiveTransaction {
                tx_id: "setup".into(),
                operations: vec![
                    l1_hive("alice", TOKEN_CREATE_FEE_ACCOUNT, SYMBOL_RESERVE_HIVE_RAW, "hivedex:reserve:DROP"),
                    cj("alice", serde_json::json!({
                        "op": "token.create", "symbol": "DROP", "precision": 3,
                        "max_supply": "1000000", "initial_supply": "10000", "mintable": true,
                        "unstake_cooldown_blocks": 1200
                    })),
                ],
            }],
        ))
        .unwrap();

        // Pre-activation block (BATCH_TOKEN_OPS_ACTIVATION_BLOCK - 1): both batch ops are ignored
        // identically to prior releases (no state mutation, no tx_results, same state_root as empty).
        let d_empty = tempdir().unwrap();
        let e_empty = Engine::open(d_empty.path().join("empty.redb"), b_pre).unwrap();
        e_empty
            .apply_block(&mk_block(
                b_pre,
                vec![HiveTransaction {
                    tx_id: "setup".into(),
                    operations: vec![
                        l1_hive("alice", TOKEN_CREATE_FEE_ACCOUNT, SYMBOL_RESERVE_HIVE_RAW, "hivedex:reserve:DROP"),
                        cj("alice", serde_json::json!({
                            "op": "token.create", "symbol": "DROP", "precision": 3,
                            "max_supply": "1000000", "initial_supply": "10000", "mintable": true,
                            "unstake_cooldown_blocks": 1200
                        })),
                    ],
                }],
            ))
            .unwrap();
        let pre_summary = e
            .apply_block(&mk_block(
                BATCH_TOKEN_OPS_ACTIVATION_BLOCK - 1,
                vec![HiveTransaction {
                    tx_id: "pre-batch".into(),
                    operations: vec![
                        cj("alice", serde_json::json!({
                            "op": "token.issue_many", "symbol": "DROP",
                            "recipients": [["bob", "500"], ["carol", "300"]]
                        })),
                        cj("alice", serde_json::json!({
                            "op": "token.transfer_many", "symbol": "DROP",
                            "recipients": [["bob", "100"], ["carol", "200"]]
                        })),
                        cj("alice", serde_json::json!({
                            "op": "token.stake_many", "symbol": "DROP",
                            "recipients": [["bob", "100"], ["carol", "200"]]
                        })),
                    ],
                }],
            ))
            .unwrap();
        let empty_summary = e_empty
            .apply_block(&mk_block(BATCH_TOKEN_OPS_ACTIVATION_BLOCK - 1, vec![]))
            .unwrap();
        assert_eq!(pre_summary.ops_applied, 0);
        assert_eq!(pre_summary.state_root, empty_summary.state_root);
        assert!(e.get_tx_results("pre-batch").unwrap().is_none());
        assert_eq!(e.get_balance("alice", "DROP").unwrap(), 10_000);
        assert_eq!(e.get_balance("bob", "DROP").unwrap(), 0);

        // At activation block: issue_many + transfer_many with duplicate recipients (allowed & summed).
        let act_summary = e
            .apply_block(&mk_block(
                BATCH_TOKEN_OPS_ACTIVATION_BLOCK,
                vec![HiveTransaction {
                    tx_id: "act-batch".into(),
                    operations: vec![
                        cj("alice", serde_json::json!({
                            "op": "token.issue_many", "symbol": "DROP",
                            "recipients": [["bob", "500"], ["carol", "300"], ["bob", "200"]],
                            "memo": "airdrop 1"
                        })),
                        cj("alice", serde_json::json!({
                            "op": "token.transfer_many", "symbol": "DROP",
                            "recipients": [["dave", "1000"], ["erin", "2500"], ["dave", "500"]],
                            "memo": "payout 1"
                        })),
                        cj("alice", serde_json::json!({
                            "op": "token.stake_many", "symbol": "DROP",
                            "recipients": [["bob", "300"], ["frank", "400"], ["bob", "200"], ["alice", "100"]],
                            "memo": "mig stake 1"
                        })),
                    ],
                }],
            ))
            .unwrap();
        assert_eq!(act_summary.ops_applied, 3);
        for acct in ["alice", "bob", "carol", "dave", "erin", "frank"] {
            assert!(act_summary.accounts.contains(&acct.to_string()), "missing {acct} in summary.accounts");
        }
        let tok = e.get_token("DROP").unwrap().unwrap();
        assert_eq!(tok.supply, 11_000);
        assert_eq!(tok.stake_rewards.total_owned_stake, 1_000);
        assert_eq!(e.get_balance("alice", "DROP").unwrap(), 5_000);
        assert_eq!(e.get_balance("bob", "DROP").unwrap(), 700);
        assert_eq!(e.get_balance("carol", "DROP").unwrap(), 300);
        assert_eq!(e.get_balance("dave", "DROP").unwrap(), 1_500);
        assert_eq!(e.get_balance("erin", "DROP").unwrap(), 2_500);
        assert_eq!(e.list_account_staked("bob").unwrap().get("DROP").copied().unwrap_or(0), 500);
        assert_eq!(e.list_account_staked("frank").unwrap().get("DROP").copied().unwrap_or(0), 400);
        assert_eq!(e.list_account_staked("alice").unwrap().get("DROP").copied().unwrap_or(0), 100);

        // Compact summary events contain total_amount, count, recipients, memo.
        let evs = e.list_events_filtered(Some("alice"), Some(BATCH_TOKEN_OPS_ACTIVATION_BLOCK), None, None, 20).unwrap();
        let issued_ev = evs.iter().find(|ev| ev.kind == "token.issued_many").unwrap();
        assert_eq!(issued_ev.details["symbol"], "DROP");
        assert_eq!(issued_ev.details["total_amount"], "1000");
        assert_eq!(issued_ev.details["count"], 3);
        assert_eq!(issued_ev.details["memo"], "airdrop 1");
        assert_eq!(issued_ev.details["recipients"].as_array().unwrap().len(), 3);

        let xfer_ev = evs.iter().find(|ev| ev.kind == "token.transferred_many").unwrap();
        assert_eq!(xfer_ev.details["symbol"], "DROP");
        assert_eq!(xfer_ev.details["total_amount"], "4000");
        assert_eq!(xfer_ev.details["count"], 3);
        assert_eq!(xfer_ev.details["memo"], "payout 1");
        assert_eq!(xfer_ev.details["recipients"].as_array().unwrap().len(), 3);

        let stake_ev = evs.iter().find(|ev| ev.kind == "token.staked_many").unwrap();
        assert_eq!(stake_ev.details["symbol"], "DROP");
        assert_eq!(stake_ev.details["total_amount"], "1000");
        assert_eq!(stake_ev.details["count"], 4);
        assert_eq!(stake_ev.details["memo"], "mig stake 1");
        assert_eq!(stake_ev.details["recipients"].as_array().unwrap().len(), 4);

        // Recipient (`?to=`) event filter matches entries inside `*_many` batch events too.
        let dave_in = e
            .list_events_filtered_paged(None, Some("dave"), None, Some("token.transferred"), None, None, 20)
            .unwrap();
        assert_eq!(dave_in.len(), 1);
        assert_eq!(dave_in[0].kind, "token.transferred_many");
        let frank_in = e
            .list_events_filtered_paged(None, Some("frank"), None, Some("token.staked"), None, None, 20)
            .unwrap();
        assert_eq!(frank_in.len(), 1);
        assert_eq!(frank_in[0].kind, "token.staked_many");
        let nobody_in = e
            .list_events_filtered_paged(None, Some("nobody"), None, Some("token.transferred"), None, None, 20)
            .unwrap();
        assert!(nobody_in.is_empty());

        // Atomic failure cases: none of these may partially mutate balances or supply.
        let fail_summary = e
            .apply_block(&mk_block(
                BATCH_TOKEN_OPS_ACTIVATION_BLOCK + 1,
                vec![HiveTransaction {
                    tx_id: "fail-batches".into(),
                    operations: vec![
                        // Non-issuer cannot issue_many.
                        cj("bob", serde_json::json!({
                            "op": "token.issue_many", "symbol": "DROP", "recipients": [["carol", "10"]]
                        })),
                        // Exceeds max_supply (1,000,000 - 11,000 = 989,000 remaining).
                        cj("alice", serde_json::json!({
                            "op": "token.issue_many", "symbol": "DROP",
                            "recipients": [["bob", "989000"], ["carol", "1"]]
                        })),
                        // Issue to @null rejects whole batch.
                        cj("alice", serde_json::json!({
                            "op": "token.issue_many", "symbol": "DROP",
                            "recipients": [["bob", "10"], ["null", "10"]]
                        })),
                        // Zero amount rejects whole batch.
                        cj("alice", serde_json::json!({
                            "op": "token.transfer_many", "symbol": "DROP",
                            "recipients": [["bob", "10"], ["carol", "0"]]
                        })),
                        // Self-transfer rejects whole batch.
                        cj("alice", serde_json::json!({
                            "op": "token.transfer_many", "symbol": "DROP",
                            "recipients": [["bob", "10"], ["alice", "10"]]
                        })),
                        // Transfer to @null rejects whole batch.
                        cj("alice", serde_json::json!({
                            "op": "token.transfer_many", "symbol": "DROP",
                            "recipients": [["bob", "10"], ["null", "10"]]
                        })),
                        // Insufficient balance (alice has 5,000; 4,000 + 1,001 = 5,001).
                        cj("alice", serde_json::json!({
                            "op": "token.transfer_many", "symbol": "DROP",
                            "recipients": [["bob", "4000"], ["carol", "1001"]]
                        })),
                        // Stake to @null rejects whole batch.
                        cj("alice", serde_json::json!({
                            "op": "token.stake_many", "symbol": "DROP",
                            "recipients": [["bob", "10"], ["null", "10"]]
                        })),
                        // Stake insufficient balance (alice has 5,000; 4,000 + 1,001 = 5,001).
                        cj("alice", serde_json::json!({
                            "op": "token.stake_many", "symbol": "DROP",
                            "recipients": [["bob", "4000"], ["carol", "1001"]]
                        })),
                    ],
                }],
            ))
            .unwrap();
        assert_eq!(fail_summary.ops_applied, 0);
        let fail_results = e.get_tx_results("fail-batches").unwrap().unwrap();
        assert_eq!(fail_results.len(), 9);
        assert!(fail_results.iter().all(|r| !r.ok));
        assert_eq!(e.get_token("DROP").unwrap().unwrap().supply, 11_000);
        assert_eq!(e.get_balance("alice", "DROP").unwrap(), 5_000);
        assert_eq!(e.get_balance("bob", "DROP").unwrap(), 700);
        assert_eq!(e.list_account_staked("bob").unwrap().get("DROP").copied().unwrap_or(0), 500);

        // Full 200-recipient batch transfer succeeds in a single custom_json op.
        let batch_200: Vec<serde_json::Value> = (0..MAX_BATCH_RECIPIENTS)
            .map(|i| serde_json::json!([format!("rcpt{i:03}"), "10"]))
            .collect();
        let big_summary = e
            .apply_block(&mk_block(
                BATCH_TOKEN_OPS_ACTIVATION_BLOCK + 2,
                vec![HiveTransaction {
                    tx_id: "batch-200".into(),
                    operations: vec![cj("alice", serde_json::json!({
                        "op": "token.transfer_many", "symbol": "DROP",
                        "recipients": batch_200, "memo": "200-way payout"
                    }))],
                }],
            ))
            .unwrap();
        assert_eq!(big_summary.ops_applied, 1);
        assert_eq!(e.get_balance("alice", "DROP").unwrap(), 3_000);
        assert_eq!(e.get_balance("rcpt000", "DROP").unwrap(), 10);
        assert_eq!(e.get_balance("rcpt199", "DROP").unwrap(), 10);
    }

    #[test]
    fn auto_resync_detects_missed_activations_and_checkpoint_mismatches() {
        use std::collections::BTreeMap;

        // 1. Pure activation-guard logic:
        let rec: BTreeMap<String, u64> = [
            ("SECURITY_V2".to_string(), 100),
            ("BATCH_TOKEN_OPS".to_string(), 500),
        ]
        .into_iter()
        .collect();
        // Identical activations -> clean
        assert!(find_activation_mismatch(&rec, &[("SECURITY_V2", 100), ("BATCH_TOKEN_OPS", 500)], 600).is_none());
        // New future activation (> synced_block) -> clean (no unnecessary resync!)
        assert!(
            find_activation_mismatch(
                &rec,
                &[("SECURITY_V2", 100), ("BATCH_TOKEN_OPS", 500), ("FUTURE_V4", 700)],
                600,
            )
            .is_none()
        );
        // New activation already behind synced_block -> must resync
        assert!(
            find_activation_mismatch(
                &rec,
                &[("SECURITY_V2", 100), ("BATCH_TOKEN_OPS", 500), ("MISSED_V4", 550)],
                600,
            )
            .is_some()
        );
        // Activation moved earlier behind synced_block -> must resync
        assert!(
            find_activation_mismatch(&rec, &[("SECURITY_V2", 100), ("BATCH_TOKEN_OPS", 450)], 460)
                .is_some()
        );
        // Activation moved when synced_block is still before both -> clean
        assert!(
            find_activation_mismatch(&rec, &[("SECURITY_V2", 100), ("BATCH_TOKEN_OPS", 450)], 400)
                .is_none()
        );
        // Downgrade (unknown activation in DB behind synced_block) -> must resync
        assert!(find_activation_mismatch(&rec, &[("SECURITY_V2", 100)], 500).is_some());

        // 2. End-to-end DB checks: healthy DB, missed activation, checkpoint match/mismatch, legacy DB
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("hivedex.redb");
        let e = Engine::open(&db_path, MAINNET_GENESIS_BLOCK).unwrap();
        let sum = e.apply_block(&mk_block(MAINNET_GENESIS_BLOCK, vec![])).unwrap();
        let root_at_genesis = sum.state_root.clone();
        drop(e);

        // Healthy DB matching compiled activations + matching checkpoint -> None
        assert!(
            Engine::check_resync_needed_with(
                &db_path,
                MAINNET_GENESIS_BLOCK,
                CONSENSUS_ACTIVATIONS,
                &[(MAINNET_GENESIS_BLOCK, root_at_genesis.as_str())],
            )
            .unwrap()
            .is_none()
        );

        // Diverged checkpoint root at synced block -> Some(reason)
        let bad_reason = Engine::check_resync_needed_with(
            &db_path,
            MAINNET_GENESIS_BLOCK,
            CONSENSUS_ACTIVATIONS,
            &[(MAINNET_GENESIS_BLOCK, "0000000000000000000000000000000000000000000000000000000000000000")],
        )
        .unwrap();
        assert!(
            bad_reason.as_deref().is_some_and(|s| s.contains("checkpoint")),
            "expected checkpoint mismatch reason, got {bad_reason:?}"
        );

        // Missed new activation behind synced_block -> Some(reason)
        let missed = Engine::check_resync_needed_with(
            &db_path,
            MAINNET_GENESIS_BLOCK,
            &[
                ("SECURITY_V2", SECURITY_V2_ACTIVATION_BLOCK),
                ("UNIFIED_MIN_TRADE", UNIFIED_MIN_TRADE_ACTIVATION_BLOCK),
                ("SECURITY_V3", SECURITY_V3_ACTIVATION_BLOCK),
                ("BATCH_TOKEN_OPS", BATCH_TOKEN_OPS_ACTIVATION_BLOCK),
                ("LATE_RULE", MAINNET_GENESIS_BLOCK),
            ],
            &[],
        )
        .unwrap();
        assert!(
            missed.as_deref().is_some_and(|s| s.contains("LATE_RULE")),
            "expected missed activation reason, got {missed:?}"
        );

        // Legacy pre-v0.5.2 mainnet DB (no `consensus_activations` key in META) synced past
        // BATCH_TOKEN_OPS: verified checkpoint -> None; missing checkpoint -> Some(reason).
        {
            let db = redb::Database::open(&db_path).unwrap();
            let w = db.begin_write().unwrap();
            {
                let mut meta = w.open_table(crate::store::META).unwrap();
                meta.remove("consensus_activations").unwrap();
                meta.insert("synced_block", 112_611_000u64.to_be_bytes().as_slice())
                    .unwrap();
                let mut roots = w.open_table(crate::store::STATE_ROOTS).unwrap();
                let cp_bytes = hex::decode(MAINNET_CHECKPOINTS[0].1).unwrap();
                roots.insert(112_611_000u64, cp_bytes.as_slice()).unwrap();
            }
            w.commit().unwrap();
        }
        // Matching checkpoint on legacy DB -> healthy v0.5.1 node, NO resync needed!
        assert!(
            Engine::check_resync_needed(&db_path, MAINNET_GENESIS_BLOCK)
                .unwrap()
                .is_none()
        );
        // Removing that checkpoint (simulating pruned legacy DB) -> triggers clean one-time resync
        {
            let db = redb::Database::open(&db_path).unwrap();
            let w = db.begin_write().unwrap();
            {
                let mut roots = w.open_table(crate::store::STATE_ROOTS).unwrap();
                roots.remove(112_611_000u64).unwrap();
            }
            w.commit().unwrap();
        }
        let legacy_unverified = Engine::check_resync_needed(&db_path, MAINNET_GENESIS_BLOCK).unwrap();
        assert!(
            legacy_unverified
                .as_deref()
                .is_some_and(|s| s.contains("legacy mainnet database")),
            "expected legacy unverified resync reason, got {legacy_unverified:?}"
        );
    }

    #[test]
    fn event_secondary_indexes_survive_deep_spam_and_backfill_losslessly() {
        let mk_tx = |tx_id: &str, operations: Vec<HiveOperation>| HiveTransaction {
            tx_id: tx_id.into(),
            operations,
        };
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("idx.redb");
        let b0 = BATCH_TOKEN_OPS_ACTIVATION_BLOCK;
        let e = Engine::open(&db_path, b0).unwrap();

        // Create FLUX + SPAM tokens and execute an early FLUX transfer & batch transfer
        e.apply_block(&mk_block(
            b0,
            vec![
                mk_tx("tx-res-flux", vec![l1_hive("alice", TOKEN_CREATE_FEE_ACCOUNT, 50_000, "hivedex:reserve:FLUX")]),
                mk_tx("tx-res-spam", vec![l1_hive("bob", TOKEN_CREATE_FEE_ACCOUNT, 50_000, "hivedex:reserve:SPAM")]),
            ],
        ))
        .unwrap();
        e.apply_block(&mk_block(
            b0 + 1,
            vec![
                mk_tx(
                    "tx-create-flux",
                    vec![cj(
                        "alice",
                        serde_json::json!({
                            "op": "token.create",
                            "symbol": "FLUX",
                            "precision": 3,
                            "max_supply": "1000000000",
                            "initial_supply": "1000000",
                            "mintable": true
                        }),
                    )],
                ),
                mk_tx(
                    "tx-create-spam",
                    vec![cj(
                        "bob",
                        serde_json::json!({
                            "op": "token.create",
                            "symbol": "SPAM",
                            "precision": 3,
                            "max_supply": "100000000000",
                            "initial_supply": "1000",
                            "mintable": true
                        }),
                    )],
                ),
            ],
        ))
        .unwrap();
        e.apply_block(&mk_block(
            b0 + 2,
            vec![
                mk_tx(
                    "tx-flux-t1",
                    vec![cj(
                        "alice",
                        serde_json::json!({
                            "op": "token.transfer",
                            "symbol": "FLUX",
                            "to": "carol",
                            "amount": "1000",
                            "memo": "HiveSwap verified node reward"
                        }),
                    )],
                ),
                mk_tx(
                    "tx-flux-tm",
                    vec![cj(
                        "alice",
                        serde_json::json!({
                            "op": "token.transfer_many",
                            "symbol": "FLUX",
                            "recipients": [["carol", "2000"], ["dave", "3000"]],
                            "memo": "HiveSwap verified node reward"
                        }),
                    )],
                ),
            ],
        ))
        .unwrap();

        // Bury those early FLUX events under 2,500 unrelated SPAM `token.issued` events (> old MAX_EVENT_SCAN=2000).
        for step in 0..25u64 {
            let mut ops = Vec::with_capacity(100);
            for _ in 0..100 {
                ops.push(cj(
                    "bob",
                    serde_json::json!({
                        "op": "token.issue",
                        "symbol": "SPAM",
                        "to": "bob",
                        "amount": "1"
                    }),
                ));
            }
            e.apply_block(&mk_block(
                b0 + 3 + step,
                vec![mk_tx(&format!("tx-spam-{step}"), ops)],
            ))
            .unwrap();
        }

        let root_before = e.status().unwrap().state_root;

        let check_queries = |eng: &Engine| {
            // 1. Token + kind query finds FLUX events buried >2,500 events behind head.
            let flux_tr = eng
                .list_events_query(EventsFilter {
                    token: Some("flux"),
                    kind: Some("token.transferred"),
                    limit: 50,
                    ..Default::default()
                })
                .unwrap();
            assert_eq!(flux_tr.len(), 2);
            assert_eq!(flux_tr[0].kind, "token.transferred_many");
            assert_eq!(flux_tr[1].kind, "token.transferred");
            assert!(flux_tr[0].event_id > flux_tr[1].event_id);

            // 2. Cursor pagination on prefix kind returns strictly older item.
            let page2 = eng
                .list_events_query(EventsFilter {
                    account: Some("alice"),
                    kind: Some("token.transferred"),
                    before_event_id: Some(flux_tr[0].event_id),
                    limit: 50,
                    ..Default::default()
                })
                .unwrap();
            assert_eq!(page2.len(), 1);
            assert_eq!(page2[0].event_id, flux_tr[1].event_id);

            // 3. Recipient (`to`) query finds both single & batch transfers buried deep.
            let to_dave = eng
                .list_events_query(EventsFilter {
                    to: Some("dave"),
                    limit: 50,
                    ..Default::default()
                })
                .unwrap();
            assert_eq!(to_dave.len(), 1);
            assert_eq!(to_dave[0].tx_id, "tx-flux-tm");

            // 4. Exact `tx_id` lookup succeeds past >2,500 events.
            let by_tx = eng
                .list_events_query(EventsFilter {
                    tx_id: Some("tx-flux-t1"),
                    limit: 50,
                    ..Default::default()
                })
                .unwrap();
            assert_eq!(by_tx.len(), 1);
            assert_eq!(by_tx[0].kind, "token.transferred");
        };

        check_queries(&e);
        drop(e);

        // Simulate upgrading an existing pre-index DB: wipe all 7 secondary index tables and
        // remove `event_index_version`, then reopen Engine -> must auto-backfill cleanly with
        // identical `state_root`.
        {
            let db = redb::Database::open(&db_path).unwrap();
            let w = db.begin_write().unwrap();
            w.delete_table(crate::store::EVENTS_BY_TX).unwrap();
            w.delete_table(crate::store::EVENTS_BY_ACTOR).unwrap();
            w.delete_table(crate::store::EVENTS_BY_RECIPIENT).unwrap();
            w.delete_table(crate::store::EVENTS_BY_KIND).unwrap();
            w.delete_table(crate::store::EVENTS_BY_TOKEN).unwrap();
            w.delete_table(crate::store::EVENTS_BY_TOKEN_KIND).unwrap();
            w.delete_table(crate::store::EVENTS_BY_ACTOR_KIND).unwrap();
            {
                let mut meta = w.open_table(crate::store::META).unwrap();
                meta.remove("event_index_version").unwrap();
            }
            w.commit().unwrap();
        }

        let reopened = Engine::open(&db_path, b0).unwrap();
        assert_eq!(reopened.status().unwrap().state_root, root_before);
        check_queries(&reopened);
    }
}
