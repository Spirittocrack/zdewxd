// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
pub mod constants;
pub mod math;
pub mod ops;
pub mod types;

pub use constants::*;
pub use math::*;
pub use ops::*;
pub use types::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_and_symbol_validation() {
        assert!(AccountName::parse("alice").is_ok());
        assert!(AccountName::parse("hive-swap-fees").is_ok());
        assert!(AccountName::parse("hive-swap.com").is_ok());
        assert!(AccountName::parse("a.b").is_err());
        assert!(AccountName::parse("Alice").is_err());
        assert!(AccountName::parse("ab").is_err());
        assert!(AccountName::parse("0alice").is_err());
        assert!(AccountName::parse("bad--acct").is_err());

        assert!(Symbol::parse("JIMMY").is_ok());
        assert!(Symbol::parse("A1").is_ok());
        assert!(Symbol::parse("1A").is_err());
        assert!(Symbol::parse("a").is_err());
        assert!(Symbol::parse("TOOLONGSYMBOL").is_err());
        assert!(Symbol::parse("HIVE").is_err());
        assert!(Symbol::parse("HBD").is_err());
        assert!(Symbol::parse("VESTS").is_err());
        assert!(Symbol::parse("HP").is_err());
    }

    #[test]
    fn metadata_xss_and_canonical_u128_validation() {
        let good = TokenMetadata {
            name: "Pizza Token".into(),
            icon_url: "ipfs://QmExampleHash123".into(),
            website: "https://hive.pizza".into(),
            description: "Community gaming token".into(),
            metadata_uri: "ipfs://QmMetadataJson".into(),
        };
        assert!(good.validate().is_ok());

        let xss_website = TokenMetadata {
            website: "javascript:alert(1)".into(),
            ..good.clone()
        };
        assert!(xss_website.validate().is_err());

        let xss_icon = TokenMetadata {
            icon_url: "data:text/html,<script>alert(1)</script>".into(),
            ..good.clone()
        };
        assert!(xss_icon.validate().is_err());

        let bidi_name = TokenMetadata {
            name: "PIZZA\u{202E}EVIL".into(),
            ..good.clone()
        };
        assert!(bidi_name.validate().is_err());

        let bad_leading_zero = CustomJsonOp {
            id: PROTOCOL_ID.into(),
            required_auths: vec!["alice".into()],
            required_posting_auths: vec![],
            json: r#"{"op":"token.stake","symbol":"PIZZA","amount":"000100"}"#.into(),
        };
        assert!(parse_custom_json(&bad_leading_zero).is_err());
    }

    #[test]
    fn parse_l1_amounts_and_memos() {
        assert_eq!(parse_hive_l1_amount("50.000 HIVE").unwrap(), (50_000, L1Asset::Hive));
        assert_eq!(parse_hive_l1_amount("0.001 HBD").unwrap(), (1, L1Asset::Hbd));
        assert!(parse_hive_l1_amount("50.00 HIVE").is_err());
        assert!(parse_hive_l1_amount("10.000 BTC").is_err());

        assert_eq!(
            parse_l1_memo("hivedex:reserve:PIZZA"),
            Some(L1MemoAction::ReserveSymbol {
                symbol: Symbol::parse("PIZZA").unwrap()
            })
        );
        assert_eq!(
            parse_l1_memo("hivedex:claim:42:5000:hive-swap-fees"),
            Some(L1MemoAction::ClaimOrder {
                order_id: 42,
                hive_amount: 5_000,
                fee_to: None,
                fee_bps: 0,
            })
        );
        assert_eq!(
            parse_l1_memo("hivedex:claim:42:5000:peakd:75"),
            Some(L1MemoAction::ClaimOrder {
                order_id: 42,
                hive_amount: 5_000,
                fee_to: Some(AccountName::parse("peakd").unwrap()),
                fee_bps: 75,
            })
        );
        // Partner fee > 75 bps (0.75%) must be rejected cleanly
        assert_eq!(parse_l1_memo("hivedex:claim:42:5000:peakd:76"), None);
        assert_eq!(
            parse_l1_memo("hivedex:fill:99"),
            Some(L1MemoAction::FillClaim { claim_id: 99 })
        );
        assert_eq!(
            parse_l1_memo("hivedex:fill_intent:7"),
            Some(L1MemoAction::FillIntent { intent_id: 7 })
        );
    }

    #[test]
    fn security_v2_canonical_memo_numbers_and_invisible_names() {
        // Legacy parser accepts `+` and leading zeros; the SECURITY_V2 parser does not.
        for memo in [
            "hivedex:fill:+5",
            "hivedex:fill:05",
            "hivedex:fill_intent:007",
            "hivedex:claim:+1:10000",
            "hivedex:claim:1:010000",
            "hivedex:claim:1:10000:peakd:075",
            "hivedex:claim:1:10000:peakd:+75",
        ] {
            assert!(parse_l1_memo(memo).is_some(), "{memo}");
            assert_eq!(parse_l1_memo_canonical(memo), None, "{memo}");
        }
        for memo in [
            "hivedex:fill:0",
            "hivedex:fill:5",
            "hivedex:fill_intent:7",
            "hivedex:claim:1:10000",
            "hivedex:claim:1:10000:peakd",
            "hivedex:claim:1:10000:peakd:0",
            "hivedex:claim:1:10000:peakd:75",
            "hivedex:reserve:PIZZA",
            " hivedex:fill:5 ",
        ] {
            assert_eq!(parse_l1_memo_canonical(memo), parse_l1_memo(memo), "{memo}");
            assert!(parse_l1_memo_canonical(memo).is_some(), "{memo}");
        }

        let named = |name: &str| TokenMetadata {
            name: name.into(),
            ..TokenMetadata::default()
        };
        for ok in ["", "Pizza Token", "Caf\u{00E9}", "Cafe\u{0301}", "  "] {
            assert!(named(ok).validate_name_v2().is_ok(), "{ok:?}");
        }
        for bad in [
            "ZERO\u{200B}WIDTH",
            "JOIN\u{200D}ER",
            "WORD\u{2060}JOINER",
            "\u{FEFF}BOM",
            "SOFT\u{00AD}HYPHEN",
            "TAG\u{E0041}",
            "\u{3164}",
            "\u{0301}\u{0301}",
            " \u{20DD} ",
        ] {
            // Accepted by the legacy rules, rejected by SECURITY_V2.
            assert!(named(bad).validate().is_ok(), "{bad:?}");
            assert!(named(bad).validate_name_v2().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn custom_json_auth_rules() {
        let intent_json = r#"{"op":"intent.sell","token":"PIZZA","sell_amount":"10000","min_hive":"5000","solver":"bot-mm","expiry_block":120,"fee_to":"hive-swap-fees"}"#;
        let active_cj = CustomJsonOp {
            id: PROTOCOL_ID.into(),
            required_auths: vec!["alice".into()],
            required_posting_auths: vec![],
            json: intent_json.into(),
        };
        assert!(parse_custom_json(&active_cj).unwrap().is_some());

        // Posting auth must be rejected for financial ops
        let posting_cj = CustomJsonOp {
            id: PROTOCOL_ID.into(),
            required_auths: vec![],
            required_posting_auths: vec!["alice".into()],
            json: intent_json.into(),
        };
        assert!(parse_custom_json(&posting_cj).is_err());

        // Posting auth IS allowed for directory ops (`node.announce` & `solver.announce`)
        let solver_cj = CustomJsonOp {
            id: PROTOCOL_ID.into(),
            required_auths: vec![],
            required_posting_auths: vec!["bot-mm".into()],
            json: r#"{"op":"solver.announce","url":"https://mm.example.com/","tokens":["PIZZA"],"label":"Pizza MM","spread_bps":100}"#.into(),
        };
        let parsed = parse_custom_json(&solver_cj).unwrap().unwrap();
        assert_eq!(parsed.sender.as_str(), "bot-mm");
        match parsed.op {
            ProtocolOp::SolverAnnounce { url, tokens, .. } => {
                assert_eq!(url, "https://mm.example.com");
                assert_eq!(tokens.len(), 1);
            }
            _ => panic!("expected SolverAnnounce"),
        }
    }

    #[test]
    fn order_math_and_claim_burn_bounds() {
        assert_eq!(required_claim_burn(1_000).unwrap(), 10); // 1.000 HIVE -> 0.010 min
        assert_eq!(required_claim_burn(50_000).unwrap(), 50); // 50.000 HIVE -> 0.050 (0.10%)
        assert_eq!(compute_order_token_amount(5_000, 100_000, 10_000).unwrap(), 50_000);
    }

    #[test]
    fn order_claim_price_is_the_least_hive_that_buys_the_reserved_tokens() {
        // 10 tokens for 50.000 HIVE: one token costs exactly 5.000 HIVE.
        assert_eq!(compute_order_claim_price(1, 10, 50_000).unwrap(), 5_000);
        assert_eq!(compute_order_claim_price(50_000, 100_000, 10_000).unwrap(), 5_000);
        // A fractional price rounds up to the next raw HIVE unit.
        assert_eq!(compute_order_claim_price(1, 3, 10).unwrap(), 4);
        assert_eq!(compute_order_claim_price(2, 3, 10).unwrap(), 7);
        assert_eq!(compute_order_claim_price(3, 3, 10).unwrap(), 10);
        assert!(compute_order_claim_price(0, 10, 50_000).is_err());
        assert!(compute_order_claim_price(1, 0, 50_000).is_err());
        assert!(compute_order_claim_price(1, 10, 0).is_err());
        assert_eq!(compute_order_claim_price(u128::MAX, 1, 1).unwrap(), u128::MAX);
        assert!(compute_order_claim_price(u128::MAX, 1, 2).is_err());

        // For every HIVE amount a buyer can ask for: the price of the tokens it reserves is at most
        // that amount, at least one raw unit, and itself reserves no fewer tokens.
        for (sell_total, want_hive) in [(10u128, 50_000u128), (100_000, 10_000), (7, 1_000), (1_000_003, 997), (3, 10)] {
            for hive in 1..=want_hive.min(3_000) {
                let tokens = compute_order_token_amount(hive, sell_total, want_hive).unwrap();
                if tokens == 0 {
                    continue;
                }
                let price = compute_order_claim_price(tokens, sell_total, want_hive).unwrap();
                assert!((1..=hive).contains(&price), "{hive} {sell_total} {want_hive}");
                assert!(compute_order_token_amount(price, sell_total, want_hive).unwrap() >= tokens);
                if price > 1 {
                    assert!(compute_order_token_amount(price - 1, sell_total, want_hive).unwrap() < tokens);
                }
            }
        }
    }

    #[test]
    fn hp_launch_emission_curves_and_vests_parsing() {
        assert_eq!(parse_hive_vests_amount("12345.678901 VESTS").unwrap(), 12_345_678_901);
        assert_eq!(parse_hive_vests_amount("0.000000 VESTS").unwrap(), 0);
        assert!(parse_hive_vests_amount("10.000 HIVE").is_err());

        let supply = 21_000_000u128 * 100_000_000u128;
        let dur = 42_048_000u64; // 4 years

        for curve in [EmissionCurve::Flat, EmissionCurve::Decay, EmissionCurve::Halving] {
            let mut sum = 0u128;
            let step = dur / 16;
            let mut prev = 0u64;
            while prev < dur {
                let next = (prev + step).min(dur);
                let delta = compute_hp_launch_emission_delta(supply, dur, curve, prev, next).unwrap();
                sum += delta;
                prev = next;
            }
            assert_eq!(sum, supply, "curve {curve:?} must telescope to exact launch_supply");
        }

        // Decay emits 75% in the first half
        let mid_decay = cumulative_hp_launch_emission(supply, dur, EmissionCurve::Decay, dur / 2).unwrap();
        assert_eq!(mid_decay, (supply * 3) / 4);

        // Halving emits 8/15 in year 1 and 12/15 (80%) by year 2
        let y1_halv = cumulative_hp_launch_emission(supply, dur, EmissionCurve::Halving, dur / 4).unwrap();
        let y2_halv = cumulative_hp_launch_emission(supply, dur, EmissionCurve::Halving, dur / 2).unwrap();
        assert_eq!(y1_halv, (supply * 8) / 15);
        assert_eq!(y2_halv, (supply * 12) / 15);

        // Posting auth allowed on token.claim_launch, token.claim_stake_rewards, and node.heartbeat
        for payload in [
            r#"{"op":"token.claim_launch","symbol":"SWAP"}"#,
            r#"{"op":"token.claim_stake_rewards","symbol":"SWAP"}"#,
            r#"{"op":"node.heartbeat","block_num":1000,"state_root":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
        ] {
            let cj = CustomJsonOp {
                id: PROTOCOL_ID.into(),
                required_auths: vec![],
                required_posting_auths: vec!["alice".into()],
                json: payload.into(),
            };
            assert!(parse_custom_json(&cj).unwrap().is_some());
        }
    }

    #[test]
    fn batch_token_ops_parsing_and_limits() {
        let active = |json: String| CustomJsonOp {
            id: PROTOCOL_ID.into(),
            required_auths: vec!["alice".into()],
            required_posting_auths: vec![],
            json,
        };

        // Valid transfer_many and issue_many with duplicate recipients + memo.
        let parsed = parse_custom_json(&active(
            r#"{"op":"token.transfer_many","symbol":"PIZZA","recipients":[["bob","100"],["carol","250"],["bob","50"]],"memo":"daily rewards"}"#.into(),
        ))
        .unwrap()
        .unwrap();
        assert_eq!(
            parsed.op,
            ProtocolOp::TokenTransferMany {
                symbol: Symbol::parse("PIZZA").unwrap(),
                recipients: vec![
                    BatchRecipient { to: AccountName::parse("bob").unwrap(), amount: 100 },
                    BatchRecipient { to: AccountName::parse("carol").unwrap(), amount: 250 },
                    BatchRecipient { to: AccountName::parse("bob").unwrap(), amount: 50 },
                ],
                memo: Some("daily rewards".into()),
            }
        );

        let issued = parse_custom_json(&active(
            r#"{"op":"token.issue_many","symbol":"PIZZA","recipients":[["bob","500"]]}"#.into(),
        ))
        .unwrap()
        .unwrap();
        assert_eq!(
            issued.op,
            ProtocolOp::TokenIssueMany {
                symbol: Symbol::parse("PIZZA").unwrap(),
                recipients: vec![BatchRecipient { to: AccountName::parse("bob").unwrap(), amount: 500 }],
                memo: None,
            }
        );

        let staked_many = parse_custom_json(&active(
            r#"{"op":"token.stake_many","symbol":"PIZZA","recipients":[["bob","300"],["alice","100"]],"memo":"mig stake"}"#.into(),
        ))
        .unwrap()
        .unwrap();
        assert_eq!(
            staked_many.op,
            ProtocolOp::TokenStakeMany {
                symbol: Symbol::parse("PIZZA").unwrap(),
                recipients: vec![
                    BatchRecipient { to: AccountName::parse("bob").unwrap(), amount: 300 },
                    BatchRecipient { to: AccountName::parse("alice").unwrap(), amount: 100 },
                ],
                memo: Some("mig stake".into()),
            }
        );

        // Posting auth must be rejected for all three batch ops.
        for op in ["token.transfer_many", "token.issue_many", "token.stake_many"] {
            let cj = CustomJsonOp {
                id: PROTOCOL_ID.into(),
                required_auths: vec![],
                required_posting_auths: vec!["alice".into()],
                json: format!(r#"{{"op":"{op}","symbol":"PIZZA","recipients":[["bob","10"]]}}"#),
            };
            assert!(parse_custom_json(&cj).is_err(), "{op} must reject posting auth");
        }

        // Empty list, non-canonical amount, numeric amount, bad account, and oversized memo rejected.
        for bad in [
            r#"{"op":"token.transfer_many","symbol":"PIZZA","recipients":[]}"#.to_string(),
            r#"{"op":"token.issue_many","symbol":"PIZZA","recipients":[]}"#.to_string(),
            r#"{"op":"token.stake_many","symbol":"PIZZA","recipients":[]}"#.to_string(),
            r#"{"op":"token.transfer_many","symbol":"PIZZA","recipients":[["bob","010"]]}"#.to_string(),
            r#"{"op":"token.transfer_many","symbol":"PIZZA","recipients":[["bob","+10"]]}"#.to_string(),
            r#"{"op":"token.transfer_many","symbol":"PIZZA","recipients":[["bob",10]]}"#.to_string(),
            r#"{"op":"token.transfer_many","symbol":"PIZZA","recipients":[["BadAcct","10"]]}"#.to_string(),
            r#"{"op":"token.transfer_many","symbol":"PIZZA","recipients":[["bob","10","extra"]]}"#.to_string(),
            format!(
                r#"{{"op":"token.transfer_many","symbol":"PIZZA","recipients":[["bob","10"]],"memo":"{}"}}"#,
                "x".repeat(MAX_MEMO_BYTES + 1)
            ),
        ] {
            assert!(parse_custom_json(&active(bad.clone())).is_err(), "expected err for {bad}");
        }

        // Exactly MAX_BATCH_RECIPIENTS (200) parses cleanly and stays under 8,192 bytes.
        let mk_list = |n: usize| {
            let entries: Vec<String> = (0..n)
                .map(|i| format!(r#"["user{i:03}","1000"]"#))
                .collect();
            format!(
                r#"{{"op":"token.transfer_many","symbol":"PIZZA","recipients":[{}]}}"#,
                entries.join(",")
            )
        };
        let max_json = mk_list(MAX_BATCH_RECIPIENTS);
        assert!(max_json.len() <= MAX_PAYLOAD_BYTES, "200 recipients should fit in 8192 bytes");
        let ok_200 = parse_custom_json(&active(max_json)).unwrap().unwrap();
        match ok_200.op {
            ProtocolOp::TokenTransferMany { recipients, .. } => {
                assert_eq!(recipients.len(), MAX_BATCH_RECIPIENTS);
            }
            other => panic!("unexpected op: {other:?}"),
        }

        // MAX_BATCH_RECIPIENTS + 1 (201) is rejected even though it fits under 8,192 bytes.
        let over_cap = mk_list(MAX_BATCH_RECIPIENTS + 1);
        assert!(over_cap.len() <= MAX_PAYLOAD_BYTES);
        assert!(parse_custom_json(&active(over_cap)).is_err());
    }

    #[test]
    fn staked_swap_order_limit_tiers() {
        let u = ORDER_LIMIT_STAKE_UNIT;
        assert_eq!(max_open_orders_per_market(0), 25);
        assert_eq!(max_open_orders_per_market(100 * u - 1), 25);
        assert_eq!(max_open_orders_per_market(100 * u), 50);
        assert_eq!(max_open_orders_per_market(1_000 * u - 1), 50);
        assert_eq!(max_open_orders_per_market(1_000 * u), 100);
        assert_eq!(max_open_orders_per_market(10_000 * u - 1), 100);
        assert_eq!(max_open_orders_per_market(10_000 * u), 200);
        assert_eq!(max_open_orders_per_market(50_000 * u - 1), 200);
        assert_eq!(max_open_orders_per_market(50_000 * u), 300);
        assert_eq!(max_open_orders_per_market(u128::MAX), 300);
    }
}
