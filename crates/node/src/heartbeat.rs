// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
//! Opt-in automatic `node.heartbeat` broadcaster for `hivedexd`.
//!
//! Strictly Posting-key only: at startup, queries Hive L1 `get_accounts` and refuses to run if
//! the configured key has Active or Owner authority, or is not authorized in `posting`.
//! Capable ONLY of signing `custom_json` with `required_auths: []` and `required_posting_auths: [operator]`.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use hivedex_engine::Engine;
use hivedex_protocol::constants::PROTOCOL_ID;
use reqwest::Client;
use ripemd::Ripemd160;
use secp256k1::{
    ecdsa::RecoverableSignature, Message, PublicKey, Secp256k1, SecretKey,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tracing::{info, warn};

const HIVE_MAINNET_CHAIN_ID: [u8; 32] = [
    0xbe, 0xea, 0xb0, 0xde, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

const DEFAULT_BROADCAST_NODES: &[&str] = &[
    "https://api.hive.blog",
    "https://api.deathwing.me",
    "https://api.openhive.network",
];

/// Largest JSON-RPC response the heartbeat reads (account records, chain properties, broadcast results).
const MAX_HEARTBEAT_RPC_BYTES: usize = 1024 * 1024;

pub const DEFAULT_HEARTBEAT_INTERVAL_BLOCKS: u64 = 7_200; // ~6 hours (well inside 28,800-block 24h window)

#[derive(Clone)]
pub struct PostingKey {
    secret: SecretKey,
    pubkey_stm: String,
}

impl PostingKey {
    pub fn from_wif(wif: &str) -> Result<Self> {
        let decoded = bs58::decode(wif.trim())
            .into_vec()
            .context("invalid base58 WIF posting key")?;
        if decoded.len() != 37 && decoded.len() != 38 {
            bail!(
                "invalid WIF key length: expected 37 or 38 bytes, got {}",
                decoded.len()
            );
        }
        let split = decoded.len() - 4;
        let (payload, checksum) = decoded.split_at(split);
        let h1 = Sha256::digest(payload);
        let h2 = Sha256::digest(h1);
        if &h2[..4] != checksum {
            bail!("invalid WIF checksum");
        }
        if payload[0] != 0x80 {
            bail!("unexpected WIF version byte: 0x{:02x}", payload[0]);
        }
        let secret = SecretKey::from_slice(&payload[1..33]).context("invalid secp256k1 key")?;
        let secp = Secp256k1::new();
        let pubkey_stm = pubkey_to_hive_stm(&secret.public_key(&secp));
        Ok(Self { secret, pubkey_stm })
    }

    pub fn pubkey_stm(&self) -> &str {
        &self.pubkey_stm
    }
}

fn pubkey_to_hive_stm(pk: &PublicKey) -> String {
    let bytes = pk.serialize();
    let checksum = Ripemd160::digest(bytes);
    let mut full = Vec::with_capacity(37);
    full.extend_from_slice(&bytes);
    full.extend_from_slice(&checksum[..4]);
    format!("STM{}", bs58::encode(full).into_string())
}

/// Load optional Posting WIF from `HIVEDEX_POSTING_KEY_FILE` (preferred, enforced `0400`/`0600` on Unix)
/// or fall back to `HIVEDEX_POSTING_KEY`. Returns `Ok(None)` when neither is configured.
pub fn load_optional_posting_key(
    key_file: Option<&Path>,
    key_env: &str,
) -> Result<Option<PostingKey>> {
    if let Some(path) = key_file.filter(|p| !p.as_os_str().is_empty()) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(path).with_context(|| {
                format!("cannot stat HIVEDEX_POSTING_KEY_FILE {}", path.display())
            })?;
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                bail!(
                    "HIVEDEX_POSTING_KEY_FILE {} has overly broad permissions ({:04o}); run `chmod 0400` or `0600`",
                    path.display(),
                    mode
                );
            }
        }
        let raw = std::fs::read_to_string(path).with_context(|| {
            format!("cannot read HIVEDEX_POSTING_KEY_FILE {}", path.display())
        })?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!("HIVEDEX_POSTING_KEY_FILE {} is empty", path.display());
        }
        return Ok(Some(PostingKey::from_wif(trimmed).with_context(|| {
            format!("invalid WIF in HIVEDEX_POSTING_KEY_FILE {}", path.display())
        })?));
    }
    if !key_env.trim().is_empty() {
        warn!("loading posting key from HIVEDEX_POSTING_KEY env var; prefer HIVEDEX_POSTING_KEY_FILE (0400 secret file)");
        return Ok(Some(
            PostingKey::from_wif(key_env).context("invalid HIVEDEX_POSTING_KEY")?,
        ));
    }
    Ok(None)
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AccountKeyAuthorities {
    pub owner_keys: Vec<String>,
    pub active_keys: Vec<String>,
    /// `(pubkey_stm, weight)` pairs from `posting.key_auths`.
    pub posting_keys: Vec<(String, u64)>,
    /// Required `posting.weight_threshold` (must be > 0 and <= this key's weight).
    pub posting_weight_threshold: u64,
}

/// Enforce that `pubkey_stm` is strictly a Posting-only key for `account` with sufficient single-key
/// weight to satisfy `posting.weight_threshold`: rejects Active or Owner keys (even if shared with
/// Posting), rejects unauthorized keys, and rejects multisig keys whose weight < threshold.
pub fn validate_posting_only_authority(
    account: &str,
    pubkey_stm: &str,
    auths: &AccountKeyAuthorities,
) -> Result<()> {
    if auths.owner_keys.iter().any(|k| k == pubkey_stm) {
        bail!(
            "REFUSING TO START: configured key has OWNER authority for @{account}; hivedexd only accepts a Posting-only key"
        );
    }
    if auths.active_keys.iter().any(|k| k == pubkey_stm) {
        bail!(
            "REFUSING TO START: configured key has ACTIVE authority for @{account}; hivedexd only accepts a Posting-only key"
        );
    }
    if auths.posting_weight_threshold == 0 {
        bail!(
            "invalid posting.weight_threshold=0 for @{account} on Hive L1"
        );
    }
    let Some((_, weight)) = auths.posting_keys.iter().find(|(k, _)| k == pubkey_stm) else {
        bail!(
            "configured key ({pubkey_stm}) is not authorized in @{account}'s posting authority on Hive L1"
        );
    };
    if *weight < auths.posting_weight_threshold {
        bail!(
            "configured key ({pubkey_stm}) has posting weight {weight} < weight_threshold {} for @{account}",
            auths.posting_weight_threshold
        );
    }
    Ok(())
}

fn extract_key_auths(acct: &Value, field: &str) -> Vec<String> {
    let mut keys: Vec<String> = acct
        .get(field)
        .and_then(|v| v.get("key_auths"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|pair| pair.as_array()?.first()?.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    keys.sort();
    keys.dedup();
    keys
}

fn extract_weighted_key_auths(acct: &Value, field: &str) -> Vec<(String, u64)> {
    let mut keys: Vec<(String, u64)> = acct
        .get(field)
        .and_then(|v| v.get("key_auths"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|pair| {
                    let pair = pair.as_array()?;
                    let key = pair.first()?.as_str()?.to_string();
                    let weight = pair.get(1)?.as_u64()?;
                    Some((key, weight))
                })
                .collect()
        })
        .unwrap_or_default();
    keys.sort();
    keys.dedup();
    keys
}

fn extract_account_key_authorities(acct: &Value) -> AccountKeyAuthorities {
    let posting_weight_threshold = acct
        .get("posting")
        .and_then(|v| v.get("weight_threshold"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    AccountKeyAuthorities {
        owner_keys: extract_key_auths(acct, "owner"),
        active_keys: extract_key_auths(acct, "active"),
        posting_keys: extract_weighted_key_auths(acct, "posting"),
        posting_weight_threshold,
    }
}

fn write_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

fn write_string(out: &mut Vec<u8>, s: &str) {
    write_varint(out, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

fn write_string_vec(out: &mut Vec<u8>, list: &[&str]) {
    write_varint(out, list.len() as u64);
    for s in list {
        write_string(out, s);
    }
}

/// Binary serialization of a single Posting-auth `custom_json` Hive transaction (op id = 18).
fn serialize_posting_custom_json_tx(
    ref_block_num: u16,
    ref_block_prefix: u32,
    expiration_unix: u32,
    account: &str,
    id: &str,
    payload_json: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(192);
    out.extend_from_slice(&ref_block_num.to_le_bytes());
    out.extend_from_slice(&ref_block_prefix.to_le_bytes());
    out.extend_from_slice(&expiration_unix.to_le_bytes());
    write_varint(&mut out, 1); // 1 operation
    write_varint(&mut out, 18); // custom_json op id = 18
    write_string_vec(&mut out, &[]); // required_auths = [] (NEVER active auth)
    write_string_vec(&mut out, &[account]); // required_posting_auths = [account]
    write_string(&mut out, id);
    write_string(&mut out, payload_json);
    write_varint(&mut out, 0); // extensions = []
    out
}

fn is_canonical_hive_signature(sig: &[u8; 65]) -> bool {
    (sig[1] & 0x80) == 0
        && !(sig[1] == 0 && (sig[2] & 0x80) == 0)
        && (sig[33] & 0x80) == 0
        && !(sig[33] == 0 && (sig[34] & 0x80) == 0)
}

fn sign_tx_bytes(tx_bytes: &[u8], key: &PostingKey) -> Result<[u8; 65]> {
    let mut hasher = Sha256::new();
    hasher.update(HIVE_MAINNET_CHAIN_ID);
    hasher.update(tx_bytes);
    let digest: [u8; 32] = hasher.finalize().into();

    let secp = Secp256k1::new();
    let msg = Message::from_digest(digest);

    for counter in 0u32..10_000 {
        let mut nd = Sha256::new();
        nd.update(digest);
        nd.update(counter.to_le_bytes());
        let nonce_data: [u8; 32] = nd.finalize().into();

        let rec_sig: RecoverableSignature =
            secp.sign_ecdsa_recoverable_with_noncedata(&msg, &key.secret, &nonce_data);
        let (rec_id, compact) = rec_sig.serialize_compact();

        let mut sig65 = [0u8; 65];
        sig65[0] = 31u8 + (rec_id.to_i32() as u8);
        sig65[1..65].copy_from_slice(&compact);

        if is_canonical_hive_signature(&sig65) {
            return Ok(sig65);
        }
    }
    bail!("failed to find canonical Hive signature within 10000 attempts")
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + if m <= 2 { 1 } else { 0 };
    (y, m as u32, d as u32)
}

fn parse_hive_utc_time(s: &str) -> Result<u64> {
    let s = s.trim().trim_end_matches('Z');
    let (date_part, time_part) = s
        .split_once('T')
        .ok_or_else(|| anyhow!("invalid Hive UTC timestamp: {s}"))?;
    let mut d = date_part.split('-');
    let year: i64 = d.next().ok_or_else(|| anyhow!("missing year"))?.parse()?;
    let month: u32 = d.next().ok_or_else(|| anyhow!("missing month"))?.parse()?;
    let day: u32 = d.next().ok_or_else(|| anyhow!("missing day"))?.parse()?;

    let mut t = time_part.split(':');
    let hour: u64 = t.next().ok_or_else(|| anyhow!("missing hour"))?.parse()?;
    let min: u64 = t.next().ok_or_else(|| anyhow!("missing minute"))?.parse()?;
    let sec: u64 = t.next().ok_or_else(|| anyhow!("missing second"))?.parse()?;

    let days = days_from_civil(year, month, day);
    if days < 0 {
        bail!("timestamp before 1970: {s}");
    }
    Ok((days as u64) * 86_400 + hour * 3_600 + min * 60 + sec)
}

fn format_hive_utc_time(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}")
}

#[derive(Deserialize)]
struct RpcEnvelope<T> {
    result: Option<T>,
    error: Option<Value>,
}

#[derive(Debug, Clone, Deserialize)]
struct Dgp {
    head_block_number: u64,
    head_block_id: String,
    time: String,
}

const MAX_HEARTBEAT_DGP_SPREAD_BLOCKS: u64 = 20;
const MAX_HEARTBEAT_DGP_SPREAD_SECS: u64 = 60;

fn validate_dgp(dgp: &Dgp) -> Result<u64> {
    let head_id_bytes = hex::decode(dgp.head_block_id.trim())
        .context("invalid head_block_id hex from Hive node")?;
    if head_id_bytes.len() < 8 {
        bail!("head_block_id shorter than 8 bytes");
    }
    let id_block_num = u32::from_be_bytes([
        head_id_bytes[0],
        head_id_bytes[1],
        head_id_bytes[2],
        head_id_bytes[3],
    ]) as u64;
    if id_block_num != (dgp.head_block_number & 0xFFFF_FFFF) {
        bail!(
            "head_block_id prefix ({id_block_num}) does not match head_block_number ({})",
            dgp.head_block_number
        );
    }
    parse_hive_utc_time(&dgp.time)
}

fn dgp_pair_agrees(a: &(Dgp, u64), b: &(Dgp, u64)) -> bool {
    if a.0.head_block_number == b.0.head_block_number {
        a.0.head_block_id
            .trim()
            .eq_ignore_ascii_case(b.0.head_block_id.trim())
            && a.1 == b.1
    } else {
        a.0.head_block_number.abs_diff(b.0.head_block_number) <= MAX_HEARTBEAT_DGP_SPREAD_BLOCKS
            && a.1.abs_diff(b.1) <= MAX_HEARTBEAT_DGP_SPREAD_SECS
    }
}

fn pick_agreed_dgp(samples: &[(Dgp, u64)], required: usize) -> Option<Dgp> {
    for anchor in samples {
        let mut cluster: Vec<&(Dgp, u64)> = samples
            .iter()
            .filter(|cand| dgp_pair_agrees(anchor, cand))
            .collect();
        if cluster.len() >= required {
            // Choose the minimum head_block_number in the agreeing cluster so every agreeing
            // endpoint already knows this TaPoS reference block.
            cluster.sort_by_key(|(d, _)| d.head_block_number);
            return Some(cluster[0].0.clone());
        }
    }
    None
}

#[derive(Serialize)]
struct SignedTx {
    ref_block_num: u16,
    ref_block_prefix: u32,
    expiration: String,
    operations: Vec<Value>,
    extensions: Vec<Value>,
    signatures: Vec<String>,
}

pub struct HeartbeatBroadcaster {
    client: Client,
    nodes: Vec<String>,
    account: String,
    key: PostingKey,
}

impl HeartbeatBroadcaster {
    pub fn new(nodes: Vec<String>, account: String, key: PostingKey) -> Result<Self> {
        let raw_nodes: Vec<String> = if nodes.is_empty() {
            DEFAULT_BROADCAST_NODES
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        } else {
            nodes
        };
        let mut distinct_nodes: Vec<String> = Vec::with_capacity(raw_nodes.len());
        for n in raw_nodes {
            let clean = n.trim().trim_end_matches('/').to_string();
            if !clean.is_empty()
                && !distinct_nodes
                    .iter()
                    .any(|existing| existing.eq_ignore_ascii_case(&clean))
            {
                distinct_nodes.push(clean);
            }
        }
        if distinct_nodes.is_empty() {
            bail!("no valid Hive RPC nodes configured for heartbeat broadcaster");
        }
        let client = Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("hivedexd-heartbeat/1.0")
            .build()?;
        Ok(Self {
            client,
            nodes: distinct_nodes,
            account,
            key,
        })
    }

    fn required_agreement(&self) -> usize {
        if self.nodes.len() >= 2 {
            2
        } else {
            1
        }
    }

    async fn rpc_call_one<T: for<'de> Deserialize<'de>>(
        &self,
        node: &str,
        method: &str,
        params: &Value,
    ) -> Result<T> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let mut resp = self
            .client
            .post(node)
            .json(&body)
            .send()
            .await
            .map_err(|e| anyhow!("{node} transport error: {e}"))?;
        if !resp.status().is_success() {
            bail!("{node} HTTP {}", resp.status());
        }
        let bytes = hivedex_hive_rpc::read_body_capped(&mut resp, MAX_HEARTBEAT_RPC_BYTES)
            .await
            .map_err(|e| anyhow!("{node} body error: {e:?}"))?;
        let env: RpcEnvelope<T> = serde_json::from_slice(&bytes)
            .map_err(|e| anyhow!("{node} decode error: {e}"))?;
        if let Some(res) = env.result {
            Ok(res)
        } else if let Some(err) = env.error {
            bail!("{node} RPC error: {err}")
        } else {
            bail!("{node}: empty result")
        }
    }

    async fn rpc_call<T: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        params: Value,
    ) -> Result<T> {
        let mut last_err = String::from("no Hive RPC nodes available");
        for node in &self.nodes {
            match self.rpc_call_one::<T>(node, method, &params).await {
                Ok(res) => return Ok(res),
                Err(e) => last_err = e.to_string(),
            }
        }
        bail!("Hive RPC `{method}` failed across all nodes: {last_err}")
    }

    /// Startup check: verify the configured key is strictly a Posting-only key for `self.account`
    /// with sufficient `posting.weight_threshold`, requiring 2 agreeing endpoints when `nodes.len() >= 2`.
    pub async fn verify_posting_only_on_chain(&self) -> Result<()> {
        let required = self.required_agreement();
        let params = json!([[&self.account]]);
        let mut seen: Vec<AccountKeyAuthorities> = Vec::new();
        let mut last_err = String::from("no Hive RPC nodes available");

        for node in &self.nodes {
            match self
                .rpc_call_one::<Vec<Value>>(node, "condenser_api.get_accounts", &params)
                .await
            {
                Ok(accounts) => {
                    let Some(acct) = accounts.first() else {
                        last_err = format!("{node}: Hive account @{} not found on L1", self.account);
                        continue;
                    };
                    let auths = extract_account_key_authorities(acct);
                    seen.push(auths.clone());
                    let agreeing = seen.iter().filter(|a| *a == &auths).count();
                    if agreeing >= required {
                        return validate_posting_only_authority(
                            &self.account,
                            self.key.pubkey_stm(),
                            &auths,
                        );
                    }
                }
                Err(e) => last_err = e.to_string(),
            }
        }
        bail!(
            "failed to reach {required}-node RPC agreement verifying posting key authority for @{}: {last_err}",
            self.account
        )
    }

    async fn fetch_agreed_dgp(&self) -> Result<Dgp> {
        let required = self.required_agreement();
        let params = json!([]);
        let mut samples: Vec<(Dgp, u64)> = Vec::new();
        let mut last_err = String::from("no Hive RPC nodes available");

        for node in &self.nodes {
            match self
                .rpc_call_one::<Dgp>(
                    node,
                    "condenser_api.get_dynamic_global_properties",
                    &params,
                )
                .await
            {
                Ok(dgp) => match validate_dgp(&dgp) {
                    Ok(ts) => {
                        samples.push((dgp, ts));
                        if let Some(agreed) = pick_agreed_dgp(&samples, required) {
                            return Ok(agreed);
                        }
                    }
                    Err(e) => last_err = format!("{node}: invalid DGP ({e})"),
                },
                Err(e) => last_err = e.to_string(),
            }
        }
        bail!(
            "failed to reach {required}-node RPC agreement on Hive L1 dynamic global properties: {last_err}"
        )
    }

    pub async fn broadcast_heartbeat(&self, block_num: u64, state_root: &str) -> Result<String> {
        let dgp: Dgp = self.fetch_agreed_dgp().await?;
        let head_id_bytes = hex::decode(dgp.head_block_id.trim())
            .context("invalid head_block_id hex from Hive node")?;
        if head_id_bytes.len() < 8 {
            bail!("head_block_id shorter than 8 bytes");
        }
        let ref_block_num = (dgp.head_block_number & 0xFFFF) as u16;
        let ref_block_prefix = u32::from_le_bytes([
            head_id_bytes[4],
            head_id_bytes[5],
            head_id_bytes[6],
            head_id_bytes[7],
        ]);
        let head_unix = parse_hive_utc_time(&dgp.time)?;
        let expiration_unix = u32::try_from(head_unix + 60).context("expiration overflows u32")?;
        let expiration_str = format_hive_utc_time(expiration_unix as u64);

        let payload_json = json!({
            "op": "node.heartbeat",
            "block_num": block_num,
            "state_root": state_root,
        })
        .to_string();

        let tx_bytes = serialize_posting_custom_json_tx(
            ref_block_num,
            ref_block_prefix,
            expiration_unix,
            &self.account,
            PROTOCOL_ID,
            &payload_json,
        );
        let sig65 = sign_tx_bytes(&tx_bytes, &self.key)?;
        let local_tx_id = hex::encode(&Sha256::digest(&tx_bytes)[..20]);

        let signed = SignedTx {
            ref_block_num,
            ref_block_prefix,
            expiration: expiration_str,
            operations: vec![json!([
                "custom_json",
                {
                    "required_auths": [],
                    "required_posting_auths": [&self.account],
                    "id": PROTOCOL_ID,
                    "json": payload_json,
                }
            ])],
            extensions: vec![],
            signatures: vec![hex::encode(sig65)],
        };

        let resp: Value = self
            .rpc_call(
                "condenser_api.broadcast_transaction_synchronous",
                json!([signed]),
            )
            .await?;
        Ok(resp
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or(&local_tx_id)
            .to_string())
    }
}

pub async fn run_heartbeat_loop(
    broadcaster: HeartbeatBroadcaster,
    engine: Arc<Engine>,
    chain_lib: Arc<AtomicU64>,
    interval_blocks: u64,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let interval_blocks = interval_blocks.clamp(100, 24_000);
    let mut last_attempt_block: u64 = 0;
    let mut warned_unannounced = false;

    info!(
        account = %broadcaster.account,
        pubkey = %broadcaster.key.pubkey_stm(),
        interval_blocks,
        "automatic posting-key node.heartbeat enabled"
    );

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let check_res = tokio::task::spawn_blocking({
            let eng = Arc::clone(&engine);
            let acct = broadcaster.account.clone();
            move || -> Result<(u64, String, Option<Option<u64>>)> {
                let st = eng.status()?;
                let nodes = eng.list_nodes()?;
                let hb = nodes
                    .into_iter()
                    .find(|n| n.account == acct)
                    .map(|n| n.last_heartbeat_block);
                Ok((st.synced_block, st.state_root, hb))
            }
        })
        .await;

        match check_res {
            Ok(Ok((synced_block, state_root, node_entry))) => {
                let lib = chain_lib.load(Ordering::Relaxed);
                let behind = lib.saturating_sub(synced_block);
                match node_entry {
                    None => {
                        if !warned_unannounced && synced_block > 0 && behind <= 10 {
                            warned_unannounced = true;
                            warn!(
                                account = %broadcaster.account,
                                "node.heartbeat skipped: account has not broadcast node.announce on-chain yet"
                            );
                        }
                    }
                    Some(last_hb) => {
                        warned_unannounced = false;
                        let on_chain_due = match last_hb {
                            None => true,
                            Some(hb) => synced_block.saturating_sub(hb) >= interval_blocks,
                        };
                        let local_due = last_attempt_block == 0
                            || synced_block.saturating_sub(last_attempt_block) >= 100;
                        if synced_block > 0
                            && !state_root.is_empty()
                            && behind <= 10
                            && on_chain_due
                            && local_due
                        {
                            last_attempt_block = synced_block;
                            match broadcaster.broadcast_heartbeat(synced_block, &state_root).await {
                                Ok(tx_id) => {
                                    info!(
                                        account = %broadcaster.account,
                                        block = synced_block,
                                        root = &state_root[..16.min(state_root.len())],
                                        tx_id = %tx_id,
                                        "broadcasted automatic node.heartbeat"
                                    );
                                }
                                Err(e) => {
                                    warn!(
                                        account = %broadcaster.account,
                                        block = synced_block,
                                        error = %e,
                                        "automatic node.heartbeat broadcast failed (will retry)"
                                    );
                                }
                            }
                        }
                    }
                }
            }
            Ok(Err(e)) => warn!(error = %e, "heartbeat loop failed reading engine state"),
            Err(e) => warn!(error = %e, "heartbeat loop worker join error"),
        }

        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(60)) => {}
            _ = shutdown_rx.changed() => { break; }
        }
    }
    info!("heartbeat loop exited cleanly");
}

#[cfg(test)]
mod tests {
    use super::*;
    use secp256k1::ecdsa::RecoveryId;

    fn make_test_wif(seed: u8) -> String {
        let mut payload = Vec::with_capacity(33);
        payload.push(0x80);
        payload.extend_from_slice(&[seed; 32]);
        let csum = Sha256::digest(Sha256::digest(&payload));
        payload.extend_from_slice(&csum[..4]);
        bs58::encode(&payload).into_string()
    }

    #[test]
    fn posting_authority_guard_rejects_active_owner_and_unknown_keys() {
        let posting_k = PostingKey::from_wif(&make_test_wif(0x11)).unwrap();
        let active_k = PostingKey::from_wif(&make_test_wif(0x22)).unwrap();
        let owner_k = PostingKey::from_wif(&make_test_wif(0x33)).unwrap();
        let other_k = PostingKey::from_wif(&make_test_wif(0x44)).unwrap();

        let auths = AccountKeyAuthorities {
            owner_keys: vec![owner_k.pubkey_stm().to_string()],
            active_keys: vec![active_k.pubkey_stm().to_string()],
            posting_keys: vec![(posting_k.pubkey_stm().to_string(), 1)],
            posting_weight_threshold: 1,
        };
        assert!(validate_posting_only_authority("alice", posting_k.pubkey_stm(), &auths).is_ok());
        assert!(validate_posting_only_authority("alice", active_k.pubkey_stm(), &auths).is_err());
        assert!(validate_posting_only_authority("alice", owner_k.pubkey_stm(), &auths).is_err());
        assert!(validate_posting_only_authority("alice", other_k.pubkey_stm(), &auths).is_err());

        // Insufficient posting weight (< weight_threshold) or zero threshold MUST be rejected!
        let multisig = AccountKeyAuthorities {
            owner_keys: vec![],
            active_keys: vec![],
            posting_keys: vec![(posting_k.pubkey_stm().to_string(), 1)],
            posting_weight_threshold: 2,
        };
        assert!(validate_posting_only_authority("alice", posting_k.pubkey_stm(), &multisig).is_err());
        let zero_thresh = AccountKeyAuthorities {
            owner_keys: vec![],
            active_keys: vec![],
            posting_keys: vec![(posting_k.pubkey_stm().to_string(), 1)],
            posting_weight_threshold: 0,
        };
        assert!(validate_posting_only_authority("alice", posting_k.pubkey_stm(), &zero_thresh).is_err());

        // Key shared across BOTH active and posting MUST still be rejected!
        let shared = AccountKeyAuthorities {
            owner_keys: vec![],
            active_keys: vec![posting_k.pubkey_stm().to_string()],
            posting_keys: vec![(posting_k.pubkey_stm().to_string(), 1)],
            posting_weight_threshold: 1,
        };
        assert!(validate_posting_only_authority("alice", posting_k.pubkey_stm(), &shared).is_err());
    }

    #[test]
    fn posting_key_file_enforces_unix_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let wif = make_test_wif(0x55);
        let dir = std::env::temp_dir().join(format!("hivedex-posting-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("posting.key");
        std::fs::write(&p, format!("{wif}\n")).unwrap();

        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_optional_posting_key(Some(&p), "").is_err());

        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o400)).unwrap();
        let loaded = load_optional_posting_key(Some(&p), "").unwrap();
        assert!(loaded.is_some());

        // Neither set -> Ok(None) (keyless mode)
        assert!(load_optional_posting_key(None, "").unwrap().is_none());

        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn heartbeat_custom_json_tx_signs_and_recovers_posting_pubkey() {
        let key = PostingKey::from_wif(&make_test_wif(0x77)).unwrap();
        let payload = json!({
            "op": "node.heartbeat",
            "block_num": 112_577_532u64,
            "state_root": "289bc1ba1d24decb35f6b21d97ad81ea2e700065032c73e4c1ef4276682e5b9e"
        })
        .to_string();
        let tx_bytes = serialize_posting_custom_json_tx(
            1234,
            0xdeadbeef,
            1_797_430_000,
            "hive-swap.com",
            PROTOCOL_ID,
            &payload,
        );
        let sig65 = sign_tx_bytes(&tx_bytes, &key).unwrap();
        assert!(is_canonical_hive_signature(&sig65));

        // Recover pubkey from SHA256(chain_id || tx_bytes) and verify exact STM match.
        let mut h = Sha256::new();
        h.update(HIVE_MAINNET_CHAIN_ID);
        h.update(&tx_bytes);
        let digest: [u8; 32] = h.finalize().into();
        let rec_id = RecoveryId::from_i32((sig65[0] - 31) as i32).unwrap();
        let rec_sig = RecoverableSignature::from_compact(&sig65[1..65], rec_id).unwrap();
        let secp = Secp256k1::new();
        let recovered = secp
            .recover_ecdsa(&Message::from_digest(digest), &rec_sig)
            .unwrap();
        assert_eq!(pubkey_to_hive_stm(&recovered), key.pubkey_stm());
    }

    async fn spawn_mock_hive_rpc(account_resp: Value, dgp_resp: Value) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let account_resp = account_resp.clone();
                let dgp_resp = dgp_resp.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body_json = if req.contains("get_accounts") {
                        json!({"jsonrpc": "2.0", "id": 1, "result": account_resp})
                    } else {
                        json!({"jsonrpc": "2.0", "id": 1, "result": dgp_resp})
                    };
                    let body = body_json.to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn heartbeat_requires_two_agreeing_rpc_nodes_for_authority_and_dgp() {
        let posting_k = PostingKey::from_wif(&make_test_wif(0x88)).unwrap();
        let active_k = PostingKey::from_wif(&make_test_wif(0x99)).unwrap();
        let owner_k = PostingKey::from_wif(&make_test_wif(0xaa)).unwrap();

        let mk_acct = |active_pub: &str, threshold: u64| {
            json!([{
                "name": "alice",
                "owner": { "weight_threshold": 1, "key_auths": [[owner_k.pubkey_stm(), 1]] },
                "active": { "weight_threshold": 1, "key_auths": [[active_pub, 1]] },
                "posting": { "weight_threshold": threshold, "key_auths": [[posting_k.pubkey_stm(), 1]] }
            }])
        };
        let mk_dgp = |block_num: u32, tail_byte: u8, time: &str| {
            let block_id = format!("{block_num:08x}{:032x}", tail_byte as u128);
            json!({
                "head_block_number": block_num as u64,
                "head_block_id": block_id,
                "time": time,
            })
        };

        let honest_acct = mk_acct(active_k.pubkey_stm(), 1);
        let liar_acct_hides_active = mk_acct(posting_k.pubkey_stm(), 1);
        let liar_acct_wrong_threshold = mk_acct(active_k.pubkey_stm(), 2);

        let dgp_honest_a = mk_dgp(112_640_000, 0x11, "2026-12-18T12:00:00");
        let dgp_honest_b = mk_dgp(112_640_002, 0x22, "2026-12-18T12:00:06");
        let dgp_liar = mk_dgp(112_000_000, 0x33, "2026-12-10T00:00:00");
        let dgp_same_blk_fork = mk_dgp(112_640_000, 0xff, "2026-12-18T12:00:00");

        let n_honest1 = spawn_mock_hive_rpc(honest_acct.clone(), dgp_honest_a.clone()).await;
        let n_honest2 = spawn_mock_hive_rpc(honest_acct.clone(), dgp_honest_b.clone()).await;
        let n_liar_active = spawn_mock_hive_rpc(liar_acct_hides_active, dgp_liar.clone()).await;
        let n_liar_thresh = spawn_mock_hive_rpc(liar_acct_wrong_threshold, dgp_same_blk_fork).await;

        // 1. Conflicting authority (1 honest vs 1 liar claiming active or wrong threshold) -> FAIL CLOSED.
        let bc_conflict = HeartbeatBroadcaster::new(
            vec![n_honest1.clone(), n_liar_active.clone()],
            "alice".into(),
            posting_k.clone(),
        )
        .unwrap();
        assert!(bc_conflict.verify_posting_only_on_chain().await.is_err());
        assert!(bc_conflict.fetch_agreed_dgp().await.is_err());

        // Threshold disagreement between 2 nodes + same-block forked head_block_id -> FAIL CLOSED.
        let bc_thresh = HeartbeatBroadcaster::new(
            vec![n_honest1.clone(), n_liar_thresh.clone()],
            "alice".into(),
            posting_k.clone(),
        )
        .unwrap();
        assert!(bc_thresh.verify_posting_only_on_chain().await.is_err());
        assert!(bc_thresh.fetch_agreed_dgp().await.is_err());

        // 2. Liar + 2 honest nodes -> 2 honest nodes agree and outvote the liar for both authority and DGP!
        let bc_quorum = HeartbeatBroadcaster::new(
            vec![n_liar_active, n_honest1, n_honest2],
            "alice".into(),
            posting_k,
        )
        .unwrap();
        assert!(bc_quorum.verify_posting_only_on_chain().await.is_ok());
        let agreed_dgp = bc_quorum.fetch_agreed_dgp().await.unwrap();
        assert_eq!(agreed_dgp.head_block_number, 112_640_000);
    }
}
