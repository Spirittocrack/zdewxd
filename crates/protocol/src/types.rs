use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use thiserror::Error;

use crate::constants::{
    MAX_MEMO_BYTES, MAX_META_DESCRIPTION_BYTES, MAX_META_NAME_BYTES, MAX_META_URL_BYTES,
    RESERVED_SYMBOLS,
};

/// Bounded error variants that never echo raw untrusted attacker payloads into persisted storage.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("invalid hive account name")]
    InvalidAccount,
    #[error("invalid token symbol")]
    InvalidSymbol,
    #[error("invalid amount")]
    InvalidAmount,
    #[error("invalid payload: {0}")]
    InvalidPayload(&'static str),
    #[error("math overflow")]
    Overflow,
    #[error("division by zero")]
    DivisionByZero,
    #[error("zero amount")]
    ZeroAmount,
}

pub(crate) fn is_canonical_u128_str(s: &str) -> bool {
    if s.is_empty() || s.len() > 39 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    !(s.len() > 1 && s.as_bytes()[0] == b'0')
}

/// Serde helpers to serialize/deserialize `u128` as exact canonical base-10 strings in JSON.
pub mod u128_str {
    use super::*;

    pub fn serialize<S: Serializer>(val: &u128, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&val.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u128, D::Error> {
        let s = String::deserialize(d)?;
        if !is_canonical_u128_str(&s) {
            return Err(serde::de::Error::custom(
                "expected canonical base-10 unsigned integer string",
            ));
        }
        s.parse::<u128>().map_err(serde::de::Error::custom)
    }
}

pub mod opt_u128_str {
    use super::*;

    pub fn serialize<S: Serializer>(val: &Option<u128>, s: S) -> Result<S::Ok, S::Error> {
        match val {
            Some(v) => s.serialize_some(&v.to_string()),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u128>, D::Error> {
        let opt = Option::<String>::deserialize(d)?;
        match opt {
            None => Ok(None),
            Some(s) => {
                if !is_canonical_u128_str(&s) {
                    return Err(serde::de::Error::custom(
                        "expected canonical base-10 unsigned integer string",
                    ));
                }
                s.parse::<u128>().map(Some).map_err(serde::de::Error::custom)
            }
        }
    }
}

/// Validated Hive L1 account name (3..=16 lowercase chars, Hive segment rules, no `--`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct AccountName(String);

impl AccountName {
    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        if raw.len() < 3 || raw.len() > 16 {
            return Err(ProtocolError::InvalidAccount);
        }
        for seg in raw.split('.') {
            if seg.len() < 3 || seg.contains("--") {
                return Err(ProtocolError::InvalidAccount);
            }
            let bytes = seg.as_bytes();
            if !bytes[0].is_ascii_lowercase() {
                return Err(ProtocolError::InvalidAccount);
            }
            if !(bytes[bytes.len() - 1].is_ascii_lowercase()
                || bytes[bytes.len() - 1].is_ascii_digit())
            {
                return Err(ProtocolError::InvalidAccount);
            }
            if !bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
            {
                return Err(ProtocolError::InvalidAccount);
            }
        }
        Ok(Self(raw.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AccountName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for AccountName {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Validated uppercase token symbol (`^[A-Z][A-Z0-9]{1,9}$`, length 2..=10, excluding reserved L1 symbols).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct Symbol(String);

impl Symbol {
    pub fn parse(raw: &str) -> Result<Self, ProtocolError> {
        let bytes = raw.as_bytes();
        if bytes.len() < 2 || bytes.len() > 10 {
            return Err(ProtocolError::InvalidSymbol);
        }
        if !bytes[0].is_ascii_uppercase() {
            return Err(ProtocolError::InvalidSymbol);
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            return Err(ProtocolError::InvalidSymbol);
        }
        if RESERVED_SYMBOLS.contains(&raw) {
            return Err(ProtocolError::InvalidSymbol);
        }
        Ok(Self(raw.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Symbol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Symbol {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Native Hive L1 asset (`HIVE` or `HBD`). HiveDEX markets settle strictly in `HIVE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum L1Asset {
    Hive,
    Hbd,
}

impl L1Asset {
    pub fn as_str(&self) -> &'static str {
        match self {
            L1Asset::Hive => "HIVE",
            L1Asset::Hbd => "HBD",
        }
    }

    pub fn parse_str(s: &str) -> Result<Self, ProtocolError> {
        match s {
            "HIVE" => Ok(L1Asset::Hive),
            "HBD" => Ok(L1Asset::Hbd),
            _ => Err(ProtocolError::InvalidAmount),
        }
    }
}

impl fmt::Display for L1Asset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Parse a Hive L1 amount string such as `"50.000 HIVE"` into `(raw_u128, L1Asset)`.
pub fn parse_hive_l1_amount(raw: &str) -> Result<(u128, L1Asset), ProtocolError> {
    let mut parts = raw.split_whitespace();
    let num = parts.next().ok_or(ProtocolError::InvalidAmount)?;
    let asset_str = parts.next().ok_or(ProtocolError::InvalidAmount)?;
    if parts.next().is_some() {
        return Err(ProtocolError::InvalidAmount);
    }
    let asset = L1Asset::parse_str(asset_str)?;
    let (whole, frac) = num.split_once('.').ok_or(ProtocolError::InvalidAmount)?;
    if frac.len() != 3
        || whole.is_empty()
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || !frac.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(ProtocolError::InvalidAmount);
    }
    let w: u128 = whole.parse().map_err(|_| ProtocolError::InvalidAmount)?;
    let f: u128 = frac.parse().map_err(|_| ProtocolError::InvalidAmount)?;
    let total = w
        .checked_mul(1_000)
        .and_then(|v| v.checked_add(f))
        .ok_or(ProtocolError::Overflow)?;
    Ok((total, asset))
}

/// Parse a Hive L1 VESTS amount string such as `"12345.678901 VESTS"` into raw `u128` base units (6 decimals).
pub fn parse_hive_vests_amount(raw: &str) -> Result<u128, ProtocolError> {
    let mut parts = raw.split_whitespace();
    let num = parts.next().ok_or(ProtocolError::InvalidAmount)?;
    let asset_str = parts.next().ok_or(ProtocolError::InvalidAmount)?;
    if parts.next().is_some() || asset_str != "VESTS" {
        return Err(ProtocolError::InvalidAmount);
    }
    let (whole, frac) = num.split_once('.').ok_or(ProtocolError::InvalidAmount)?;
    if frac.len() != 6
        || whole.is_empty()
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || !frac.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(ProtocolError::InvalidAmount);
    }
    let w: u128 = whole.parse().map_err(|_| ProtocolError::InvalidAmount)?;
    let f: u128 = frac.parse().map_err(|_| ProtocolError::InvalidAmount)?;
    w.checked_mul(1_000_000)
        .and_then(|v| v.checked_add(f))
        .ok_or(ProtocolError::Overflow)
}

fn has_unsafe_text_chars(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}'
            )
    })
}

/// Unicode general category `Cf` (format: zero-width, joiners, bidi marks, BOM, tags, ...) plus the
/// Hangul filler letters that also render as nothing.
fn is_invisible_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{115F}'..='\u{1160}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

/// Combining marks and variation selectors from the main combining blocks.
fn is_combining_mark(c: char) -> bool {
    matches!(
        c,
        '\u{0300}'..='\u{036F}'
            | '\u{0483}'..='\u{0489}'
            | '\u{1AB0}'..='\u{1AFF}'
            | '\u{1DC0}'..='\u{1DFF}'
            | '\u{20D0}'..='\u{20FF}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FE20}'..='\u{FE2F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

fn validate_optional_url(url: &str, allow_ipfs: bool) -> Result<(), ProtocolError> {
    if url.is_empty() {
        return Ok(());
    }
    if url.len() > MAX_META_URL_BYTES
        || url.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        || has_unsafe_text_chars(url)
    {
        return Err(ProtocolError::InvalidPayload("invalid metadata URL"));
    }
    let ok_scheme = url.starts_with("https://") || (allow_ipfs && url.starts_with("ipfs://"));
    if !ok_scheme {
        return Err(ProtocolError::InvalidPayload(
            "metadata URL must start with https:// (or ipfs:// for icon/metadata)",
        ));
    }
    Ok(())
}

/// Bounded, XSS-safe display metadata shared by tokens and future NFT collections.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenMetadata {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub icon_url: String,
    #[serde(default)]
    pub website: String,
    #[serde(default)]
    pub description: String,
    /// Optional off-chain JSON metadata URI (`https://` or `ipfs://`) for extended attributes/NFT traits.
    #[serde(default)]
    pub metadata_uri: String,
}

impl TokenMetadata {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.name.len() > MAX_META_NAME_BYTES || has_unsafe_text_chars(&self.name) {
            return Err(ProtocolError::InvalidPayload(
                "token name exceeds 64 bytes or contains unsafe control characters",
            ));
        }
        if self.description.len() > MAX_META_DESCRIPTION_BYTES
            || has_unsafe_text_chars(&self.description)
        {
            return Err(ProtocolError::InvalidPayload(
                "token description exceeds 280 bytes or contains unsafe control characters",
            ));
        }
        validate_optional_url(&self.icon_url, true)?;
        validate_optional_url(&self.website, false)?;
        validate_optional_url(&self.metadata_uri, true)?;
        Ok(())
    }

    /// Extra `name` rules from `SECURITY_V2_ACTIVATION_BLOCK`: no invisible/format characters and no
    /// name made only of combining marks (and whitespace).
    pub fn validate_name_v2(&self) -> Result<(), ProtocolError> {
        let combining_only = self.name.chars().any(is_combining_mark)
            && self
                .name
                .chars()
                .all(|c| is_combining_mark(c) || c.is_whitespace());
        if combining_only || self.name.chars().any(is_invisible_format_char) {
            return Err(ProtocolError::InvalidPayload(
                "token name contains invisible format characters or only combining marks",
            ));
        }
        Ok(())
    }

    /// Extra metadata rules from `SECURITY_V3_ACTIVATION_BLOCK`: reject invisible Unicode format
    /// (`Cf`, including `U+061C` Arabic Letter Mark) characters in URLs and descriptions too.
    pub fn validate_v3(&self) -> Result<(), ProtocolError> {
        self.validate_name_v2()?;
        if self.description.chars().any(is_invisible_format_char) {
            return Err(ProtocolError::InvalidPayload(
                "token description contains invisible format characters",
            ));
        }
        if self.icon_url.chars().any(is_invisible_format_char)
            || self.website.chars().any(is_invisible_format_char)
            || self.metadata_uri.chars().any(is_invisible_format_char)
        {
            return Err(ProtocolError::InvalidPayload(
                "metadata URL contains invisible format characters",
            ));
        }
        Ok(())
    }
}

pub fn validate_opt_memo(memo: &Option<String>) -> Result<(), ProtocolError> {
    if let Some(m) = memo {
        if m.len() > MAX_MEMO_BYTES || has_unsafe_text_chars(m) {
            return Err(ProtocolError::InvalidPayload(
                "memo exceeds 256 bytes or contains unsafe control characters",
            ));
        }
    }
    Ok(())
}

/// Validate and normalize a public HTTPS URL for `node.announce` / `solver.announce`.
pub fn normalize_and_validate_node_url(raw: &str) -> Result<String, ProtocolError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.len() < 10 || trimmed.len() > 128 {
        return Err(ProtocolError::InvalidPayload(
            "endpoint url must be 10..=128 characters",
        ));
    }
    if !trimmed.starts_with("https://") {
        return Err(ProtocolError::InvalidPayload(
            "endpoint url must start with https://",
        ));
    }
    if trimmed.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(ProtocolError::InvalidPayload(
            "endpoint url must contain printable ASCII with no whitespace",
        ));
    }
    let rest = &trimmed["https://".len()..];
    if rest.contains('@') || rest.contains('?') || rest.contains('#') || rest.contains('\\') {
        return Err(ProtocolError::InvalidPayload(
            "endpoint url cannot contain credentials, query, or fragment",
        ));
    }
    let authority = rest.split('/').next().unwrap_or("");
    let host_only = authority.split(':').next().unwrap_or("").to_ascii_lowercase();
    if host_only.is_empty()
        || !host_only.contains('.')
        || host_only == "localhost"
        || host_only.starts_with("127.")
        || host_only.starts_with("10.")
        || host_only.starts_with("192.168.")
        || host_only.starts_with("169.254.")
        || host_only.starts_with("0.")
        || host_only.ends_with(".local")
        || host_only.ends_with(".internal")
        || host_only.starts_with('[')
    {
        return Err(ProtocolError::InvalidPayload(
            "endpoint url must have a public domain hostname",
        ));
    }
    Ok(trimmed.to_string())
}

pub fn validate_opt_node_field(
    val: &Option<String>,
    max_bytes: usize,
) -> Result<(), ProtocolError> {
    if let Some(s) = val {
        let t = s.trim();
        if t.len() > max_bytes || has_unsafe_text_chars(t) {
            return Err(ProtocolError::InvalidPayload(
                "directory field exceeds limit or has unsafe chars",
            ));
        }
    }
    Ok(())
}

/// Decoded Hive L1 block containing consensus-verified header fields and relevant operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HiveBlock {
    pub block_num: u64,
    pub block_id: String,
    pub previous: String,
    pub timestamp: String,
    pub witness: String,
    pub transactions: Vec<HiveTransaction>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HiveTransaction {
    pub tx_id: String,
    pub operations: Vec<HiveOperation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HiveOperation {
    CustomJson(CustomJsonOp),
    Transfer(L1TransferOp),
    DelegateVestingShares(L1DelegateVestsOp),
    LimitOrderCreate(L1LimitOrderCreateOp),
    LimitOrderCancel(L1LimitOrderCancelOp),
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomJsonOp {
    pub id: String,
    pub required_auths: Vec<String>,
    pub required_posting_auths: Vec<String>,
    pub json: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct L1TransferOp {
    pub from: String,
    pub to: String,
    pub amount_raw: u128,
    pub asset: L1Asset,
    pub memo: String,
}

/// Native Hive L1 `delegate_vesting_shares` op (`vesting_shares_raw` is 6-decimal raw VESTS; 0 = undelegate).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct L1DelegateVestsOp {
    pub delegator: String,
    pub delegatee: String,
    pub vesting_shares_raw: u128,
}

/// Native Hive L1 `limit_order_create` op (indexed non-consensus for HiveSwap Explorer visibility).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct L1LimitOrderCreateOp {
    pub owner: String,
    pub orderid: u32,
    pub amount_to_sell_raw: u128,
    pub sell_asset: L1Asset,
    pub min_to_receive_raw: u128,
    pub receive_asset: L1Asset,
    pub fill_or_kill: bool,
}

/// Native Hive L1 `limit_order_cancel` op (indexed non-consensus for HiveSwap Explorer visibility).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct L1LimitOrderCancelOp {
    pub owner: String,
    pub orderid: u32,
}
