//! Pays swept fee HIVE to a Lightning address through v4v.app.
//!
//! The address's wallet issues an invoice, and a HIVE transfer to `@v4vapp` with that invoice as its memo
//! makes V4V pay it. The transfer includes the margin V4V asks for; V4V sends back what it does not use.

use anyhow::{bail, Context, Result};
use reqwest::{Client, Url};
use serde::de::DeserializeOwned;
use serde::Deserialize;

use crate::read_bounded_json;

pub const V4V_ACCOUNT: &str = "v4vapp";
const V4V_STATUS_URL: &str = "https://api.v4v.app/v1";
/// Margin V4V's own app adds so a small price move does not leave the transfer short.
const V4V_UPLIFT: f64 = 1.015;
const V4V_BUFFER_SATS: f64 = 100.0;
/// No payout while V4V charges more than this (it charged 3.1% + 50 sats in December 2026).
const MAX_FEE_PCT: f64 = 0.05;
const MAX_FEE_SATS: f64 = 500.0;
const MAX_REPLY_BYTES: usize = 64 * 1024;
/// Hive refuses memos of 2,048 bytes or more.
const MAX_MEMO_BYTES: usize = 2_047;

#[derive(Debug)]
pub struct Payout {
    pub invoice: String,
    pub sats: u64,
    pub transfer_hive_raw: u128,
}

#[derive(Debug, PartialEq)]
struct V4vTerms {
    sats_per_hive: f64,
    fee_pct: f64,
    fee_sats: f64,
    min_sats: u64,
    max_sats: u64,
}

#[derive(Deserialize)]
struct V4vStatus {
    onward_response: V4vServer,
    config: V4vConfig,
}

#[derive(Deserialize)]
struct V4vServer {
    state: String,
}

#[derive(Deserialize)]
struct V4vConfig {
    conv_fee_percent: f64,
    conv_fee_sats: f64,
    /// Set while V4V does not pay Lightning invoices.
    closed_get_lnd: bool,
    min_max: V4vMinMax,
}

#[derive(Deserialize)]
struct V4vMinMax {
    min: V4vMin,
    max: V4vMax,
    stale: bool,
}

#[derive(Deserialize)]
struct V4vMin {
    sats: f64,
    sats_hive: f64,
}

#[derive(Deserialize)]
struct V4vMax {
    sats: f64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LnurlPay {
    tag: String,
    callback: String,
    /// Millisats.
    min_sendable: u64,
    max_sendable: u64,
}

#[derive(Deserialize)]
struct LnurlInvoice {
    pr: String,
}

impl V4vStatus {
    fn terms(self) -> Result<V4vTerms> {
        let c = self.config;
        if self.onward_response.state != "SERVER_ACTIVE" || c.closed_get_lnd {
            bail!("V4V is not paying Lightning invoices right now");
        }
        if c.min_max.stale || c.min_max.min.sats_hive <= 0.0 {
            bail!("V4V has no current HIVE price");
        }
        if !(0.0..=MAX_FEE_PCT).contains(&c.conv_fee_percent)
            || !(0.0..=MAX_FEE_SATS).contains(&c.conv_fee_sats)
        {
            bail!("V4V fee is out of range: {} + {} sats", c.conv_fee_percent, c.conv_fee_sats);
        }
        Ok(V4vTerms {
            sats_per_hive: c.min_max.min.sats_hive,
            fee_pct: c.conv_fee_percent,
            fee_sats: c.conv_fee_sats,
            min_sats: c.min_max.min.sats.ceil() as u64,
            max_sats: c.min_max.max.sats as u64,
        })
    }
}

/// Where the wallet behind `user@domain` describes its payments (LUD-16).
pub fn lnurlp_url(address: &str) -> Result<String> {
    let (user, domain) = address.split_once('@').context("expected user@domain")?;
    let user_ok = !user.is_empty()
        && user.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.+".contains(&b));
    let label_ok = |l: &str| {
        !l.is_empty() && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let tld_ok = domain
        .rsplit_once('.')
        .is_some_and(|(_, tld)| tld.starts_with(|c: char| c.is_ascii_lowercase()));
    if !user_ok || !tld_ok || !domain.split('.').all(label_ok) {
        bail!("not a Lightning address: {address}");
    }
    Ok(format!("https://{domain}/.well-known/lnurlp/{user}"))
}

/// The largest invoice `hive_raw` pays for, and the transfer V4V needs for it.
fn quote_payout(hive_raw: u128, t: &V4vTerms, wallet_max_sats: u64) -> Option<(u64, u128)> {
    let budget_sats = hive_raw as f64 / 1_000.0 * t.sats_per_hive;
    let affordable =
        ((budget_sats - V4V_BUFFER_SATS) / V4V_UPLIFT - t.fee_sats) / (1.0 + t.fee_pct);
    // A negative result becomes 0 in the cast.
    let sats = (affordable as u64).min(t.max_sats).min(wallet_max_sats);
    if sats == 0 || sats < t.min_sats {
        return None;
    }
    let needed_sats =
        (sats as f64 * (1.0 + t.fee_pct) + t.fee_sats) * V4V_UPLIFT + V4V_BUFFER_SATS;
    let transfer = (needed_sats / t.sats_per_hive * 1_000.0).ceil() as u128;
    Some((sats, transfer.min(hive_raw)))
}

/// Accept only a mainnet BOLT11 invoice for exactly `sats` that fits in a Hive memo.
fn check_invoice(invoice: &str, sats: u64) -> Result<()> {
    if invoice.len() > MAX_MEMO_BYTES
        || !invoice.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        bail!("wallet returned a malformed invoice");
    }
    // The last '1' separates the readable part ("lnbc" + amount) from the data.
    let amount = invoice
        .rsplit_once('1')
        .and_then(|(prefix, _)| prefix.strip_prefix("lnbc"))
        .context("wallet did not return a Bitcoin mainnet invoice")?;
    let digits = amount.trim_end_matches(|c: char| c.is_ascii_lowercase());
    // Tenths of a millisat, the smallest amount an invoice can name.
    let unit: u128 = match &amount[digits.len()..] {
        "" => 1_000_000_000_000,
        "m" => 1_000_000_000,
        "u" => 1_000_000,
        "n" => 1_000,
        "p" => 1,
        _ => bail!("unreadable invoice amount"),
    };
    let named = digits.parse::<u64>().context("invoice names no amount")?;
    if u128::from(named) * unit != u128::from(sats) * 10_000 {
        bail!("invoice is not for the {sats} sats asked for");
    }
    Ok(())
}

fn callback_url(callback: &str, sats: u64) -> Result<Url> {
    let mut url = Url::parse(callback).context("invalid wallet callback URL")?;
    if url.scheme() != "https" {
        bail!("wallet callback URL is not HTTPS");
    }
    url.query_pairs_mut().append_pair("amount", &(sats * 1_000).to_string());
    Ok(url)
}

async fn get_json<T: DeserializeOwned>(client: &Client, url: &str) -> Result<T> {
    let resp = client.get(url).send().await?.error_for_status()?;
    read_bounded_json(resp, MAX_REPLY_BYTES).await.with_context(|| format!("unexpected reply from {url}"))
}

/// Get an invoice from `address` for as many sats as `hive_raw` buys at V4V. `None` when that is too little.
pub async fn prepare_payout(client: &Client, address: &str, hive_raw: u128) -> Result<Option<Payout>> {
    let terms = get_json::<V4vStatus>(client, V4V_STATUS_URL).await?.terms()?;
    let wallet: LnurlPay = get_json(client, &lnurlp_url(address)?).await?;
    if wallet.tag != "payRequest" {
        bail!("{address} does not take payments");
    }
    let Some((sats, transfer_hive_raw)) = quote_payout(hive_raw, &terms, wallet.max_sendable / 1_000)
    else {
        return Ok(None);
    };
    if sats * 1_000 < wallet.min_sendable {
        return Ok(None);
    }
    let invoice: LnurlInvoice =
        get_json(client, callback_url(&wallet.callback, sats)?.as_str()).await?;
    let invoice = invoice.pr.to_ascii_lowercase();
    check_invoice(&invoice, sats)?;
    Ok(Some(Payout { invoice, sats, transfer_hive_raw }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn terms() -> V4vTerms {
        V4vTerms {
            sats_per_hive: 59.622645,
            fee_pct: 0.031,
            fee_sats: 50.0,
            min_sats: 50,
            max_sats: 180_000,
        }
    }

    /// Failure: a malformed address, or one that smuggles in a port, path or IP, is requested anyway.
    #[test]
    fn only_a_plain_user_at_domain_becomes_a_url() {
        assert_eq!(
            lnurlp_url("satoshi@wallet.example").unwrap(),
            "https://wallet.example/.well-known/lnurlp/satoshi"
        );
        for bad in [
            "", "satoshi", "@wallet.example", "satoshi@", "satoshi@localhost", "satoshi@127.0.0.1",
            "satoshi@wallet.example:8080", "satoshi@wallet.example/x", "a/../b@wallet.example",
            "satoshi@evil@wallet.example", "sat oshi@wallet.example", "satoshi@wallet..example",
            "Satoshi@wallet.example",
        ] {
            assert!(lnurlp_url(bad).is_err(), "{bad}");
        }
    }

    /// Failure: the transfer is more than the account may spend, or too small for V4V to pay the invoice.
    #[test]
    fn transfer_stays_within_the_balance_and_covers_the_invoice() {
        let t = terms();
        for hive_raw in [4_000, 10_000, 99_999, 100_000, 100_001, 1_234_567, 3_000_000] {
            let (sats, transfer) = quote_payout(hive_raw, &t, u64::MAX).unwrap();
            assert!(transfer <= hive_raw, "{hive_raw}");
            let needed = sats as f64 * (1.0 + t.fee_pct) + t.fee_sats;
            assert!(transfer as f64 / 1000.0 * t.sats_per_hive >= needed, "{hive_raw}");
            // Nothing worth sending is left behind: one more sat costs about 0.017 HIVE.
            assert!(hive_raw - transfer < 20, "{hive_raw} left {}", hive_raw - transfer);
        }
    }

    /// Failure: asking for more than V4V or the wallet takes, or for less than V4V's minimum.
    #[test]
    fn payout_respects_the_limits_of_both_sides() {
        let (sats, transfer) = quote_payout(10_000_000, &terms(), u64::MAX).unwrap();
        assert_eq!(sats, 180_000);
        assert!(transfer < 3_300_000);
        assert_eq!(quote_payout(100_000, &terms(), 2_000).unwrap().0, 2_000);
        assert_eq!(quote_payout(1_000, &terms(), u64::MAX), None);
        assert_eq!(quote_payout(0, &terms(), u64::MAX), None);
        assert_eq!(quote_payout(100_000, &terms(), 10), None);
    }

    fn v4v_reply() -> serde_json::Value {
        serde_json::json!({
            "onward_response": { "state": "SERVER_ACTIVE" },
            "config": {
                "conv_fee_percent": 0.031, "conv_fee_sats": 50.0, "closed_get_lnd": false,
                "min_max": {
                    "min": { "sats": 50, "sats_hive": 59.622645 },
                    "max": { "sats": 180000 },
                    "stale": false
                }
            }
        })
    }

    /// Failure: sending HIVE while V4V is down or paused, on an old price, at a raised fee, or on missing fields.
    #[test]
    fn v4v_terms_are_refused_unless_open_fresh_and_affordable() {
        let parse = |v: serde_json::Value| serde_json::from_value::<V4vStatus>(v).map(V4vStatus::terms);
        assert_eq!(parse(v4v_reply()).unwrap().unwrap(), terms());
        for (path, value) in [
            ("/onward_response/state", serde_json::json!("SERVER_DOWN")),
            ("/config/closed_get_lnd", serde_json::json!(true)),
            ("/config/min_max/stale", serde_json::json!(true)),
            ("/config/conv_fee_percent", serde_json::json!(0.2)),
            ("/config/conv_fee_percent", serde_json::json!(-0.5)),
            ("/config/conv_fee_sats", serde_json::json!(100000)),
            ("/config/min_max/min/sats_hive", serde_json::json!(0)),
        ] {
            let mut reply = v4v_reply();
            *reply.pointer_mut(path).unwrap() = value;
            assert!(parse(reply).unwrap().is_err(), "{path}");
        }
        let mut reply = v4v_reply();
        reply["config"].as_object_mut().unwrap().remove("conv_fee_percent");
        assert!(parse(reply).is_err());
    }

    /// Failure: paying an invoice for another amount or network, one with no amount, or text that is no invoice.
    #[test]
    fn only_a_mainnet_invoice_for_the_exact_amount_is_accepted() {
        let data = "p4jhwtgpp5f047j54xx32yl23cj47dav".repeat(4);
        let inv = |prefix: &str| format!("{prefix}1{data}");
        for good in ["lnbc55u", "lnbc55000n", "lnbc55000000p"] {
            assert!(check_invoice(&inv(good), 5_500).is_ok(), "{good}");
        }
        assert!(check_invoice(&inv("lnbc1m"), 100_000).is_ok());
        for bad in ["lnbc56u", "lnbc55m", "lnbc", "lntb55u", "lnbcrt55u", "lnbc55000001p", "lnbcu", "lnbc+55u"] {
            assert!(check_invoice(&inv(bad), 5_500).is_err(), "{bad}");
        }
        assert!(check_invoice("", 5_500).is_err());
        assert!(check_invoice(&format!("lnbc55u1{data}|x"), 5_500).is_err());
        // Hive rejects a memo of 2,048 bytes or more.
        assert!(check_invoice(&format!("lnbc55u1{}", "q".repeat(2_048)), 5_500).is_err());
    }

    /// Failure: the wallet's callback is not HTTPS, or its own query is lost when the amount is added.
    #[test]
    fn callback_is_https_and_keeps_its_query() {
        assert_eq!(
            callback_url("https://wallet.example/cb?id=7", 5_500).unwrap().as_str(),
            "https://wallet.example/cb?id=7&amount=5500000"
        );
        assert!(callback_url("http://wallet.example/cb", 5_500).is_err());
        assert!(callback_url("nonsense", 5_500).is_err());
    }
}
