// free signals: https://194-242-56-10.sslip.io/m/gh
import {
  BatchRecipientInput,
  HIVEDEX_CLAIM_BURN_BPS,
  HIVEDEX_CLAIM_FEE_ACCOUNT,
  HIVEDEX_MAX_BATCH_RECIPIENTS,
  HIVEDEX_MAX_MEMO_BYTES,
  HIVEDEX_MAX_META_DESCRIPTION_BYTES,
  HIVEDEX_MAX_META_NAME_BYTES,
  HIVEDEX_MAX_META_URL_BYTES,
  HIVEDEX_MAX_PARTNER_FEE_BPS,
  HIVEDEX_MAX_PAYLOAD_BYTES,
  HIVEDEX_MAX_SUPPLY_CAP_RAW,
  HIVEDEX_MAX_UNSTAKE_COOLDOWN_BLOCKS,
  HIVEDEX_MIN_CLAIM_BURN_RAW,
  HIVEDEX_MIN_ORDER_HIVE_RAW,
  HIVEDEX_MIN_UNSTAKE_COOLDOWN_BLOCKS,
  HIVEDEX_PROTOCOL_ID,
  HIVEDEX_RESERVE_HIVE_RAW,
  HIVEDEX_RESERVED_SYMBOLS,
  HIVEDEX_TOKEN_CREATE_FEE_ACCOUNT,
  HiveCustomJsonTuple,
  HiveOpTuple,
  HiveTransferTuple,
  L1Asset,
  TokenMetadata,
} from './types.js';

const MAX_U128 = BigInt('340282366920938463463374607431768211455');
const SYMBOL_RE = /^[A-Z][A-Z0-9]{1,9}$/;
const HIVE_ACCOUNT_LABEL_RE = /^[a-z][a-z0-9-]*[a-z0-9]$/;
// Character classes of crates/protocol/src/types.rs: `has_unsafe_text_chars`, `is_invisible_format_char`
// and `is_combining_mark`.
const UNSAFE_TEXT_RE = /[\p{Cc}\u200E\u200F\u202A-\u202E\u2066-\u2069]/u;
const INVISIBLE_FORMAT_RE =
  /[\u00AD\u0600-\u0605\u061C\u06DD\u070F\u0890\u0891\u08E2\u115F\u1160\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u206F\u3164\uFEFF\uFFA0\uFFF9-\uFFFB\u{110BD}\u{110CD}\u{13430}-\u{1343F}\u{1BCA0}-\u{1BCA3}\u{1D173}-\u{1D17A}\u{E0001}\u{E0020}-\u{E007F}]/u;
const COMBINING_MARK = String.raw`\u0300-\u036F\u0483-\u0489\u1AB0-\u1AFF\u1DC0-\u1DFF\u20D0-\u20FF\uFE00-\uFE0F\uFE20-\uFE2F\u{E0100}-\u{E01EF}`;
/** At least one combining mark and nothing else but combining marks and whitespace. */
const COMBINING_ONLY_RE = new RegExp(String.raw`^\p{White_Space}*[${COMBINING_MARK}][${COMBINING_MARK}\p{White_Space}]*$`, 'u');
const LONE_SURROGATE_RE = /\p{Cs}/u;

export function assertValidPrecision(precision: number): void {
  if (!Number.isInteger(precision) || precision < 0 || precision > 8) {
    throw new Error(`Precision must be an integer between 0 and 8, got: ${precision}`);
  }
}

export function assertValidSymbol(symbol: string): string {
  const sym = symbol.trim().toUpperCase();
  if (!SYMBOL_RE.test(sym)) {
    throw new Error(`Invalid HiveDEX token symbol: "${symbol}"`);
  }
  if ((HIVEDEX_RESERVED_SYMBOLS as readonly string[]).includes(sym)) {
    throw new Error(`Reserved native Hive symbol cannot be registered: "${sym}"`);
  }
  return sym;
}

export function assertValidHiveAccount(account: string): string {
  const acct = account.trim().toLowerCase();
  if (acct.length < 3 || acct.length > 16) {
    throw new Error(`Invalid Hive account name: "${account}"`);
  }
  for (const label of acct.split('.')) {
    if (label.length < 3 || !HIVE_ACCOUNT_LABEL_RE.test(label) || label.includes('--')) {
      throw new Error(`Invalid Hive account name: "${account}"`);
    }
  }
  return acct;
}

function parseU128(raw: string | bigint, label = 'amount'): bigint {
  let n: bigint;
  if (typeof raw === 'bigint') {
    n = raw;
  } else {
    const s = raw.trim();
    if (!/^\d+$/.test(s)) {
      throw new Error(`Invalid unsigned integer ${label}: "${raw}"`);
    }
    n = BigInt(s);
  }
  if (n < BigInt(0) || n > MAX_U128) {
    throw new Error(`${label} out of u128 range`);
  }
  return n;
}

/** Exact string-based decimal -> raw integer conversion (zero float loss). */
export function parseToRawAmount(decimalStr: string, precision: number): string {
  assertValidPrecision(precision);
  const s = decimalStr.trim();
  if (!/^\d+(\.\d+)?$/.test(s)) {
    throw new Error(`Invalid decimal amount: "${decimalStr}"`);
  }
  const [whole, frac = ''] = s.split('.');
  if (frac.length > precision) {
    throw new Error(`Too many decimal places (max ${precision}): "${decimalStr}"`);
  }
  const padded = frac.padEnd(precision, '0');
  const val = BigInt(whole + padded);
  if (val > MAX_U128) {
    throw new Error('Amount exceeds u128 maximum');
  }
  return val.toString();
}

/** Exact raw integer -> human decimal string conversion. */
export function formatRawAmount(raw: string | bigint, precision: number): string {
  assertValidPrecision(precision);
  const n = parseU128(raw, 'raw amount');
  if (precision === 0) return n.toString();
  const s = n.toString().padStart(precision + 1, '0');
  const whole = s.slice(0, s.length - precision);
  const frac = s.slice(s.length - precision);
  return `${whole}.${frac}`;
}

export function formatHiveL1Amount(raw: string | bigint, asset: L1Asset): string {
  return `${formatRawAmount(raw, 3)} ${asset}`;
}

/** Anti-griefing L1 HIVE claim-lock fee: max(0.010, ceil(l1Amount * 10 / 10000)). */
export function computeRequiredClaimBurn(l1AmountRaw: string | bigint): string {
  const amt = parseU128(l1AmountRaw, 'l1AmountRaw');
  if (amt === BigInt(0)) {
    throw new Error('l1AmountRaw must be > 0');
  }
  const minBurn = BigInt(HIVEDEX_MIN_CLAIM_BURN_RAW);
  const scaled = (amt * BigInt(HIVEDEX_CLAIM_BURN_BPS) + BigInt(9999)) / BigInt(10000);
  return (scaled > minBurn ? scaled : minBurn).toString();
}

/**
 * Mirrors `TokenMetadata::validate` and `validate_v3` (crates/protocol/src/types.rs), which consensus
 * applies to the metadata of `token.create` and `token.set_meta`.
 */
function assertValidTokenMetadata(meta: TokenMetadata): void {
  const fields: [label: string, value: string, maxBytes: number, schemes?: string[]][] = [
    ['name', meta.name, HIVEDEX_MAX_META_NAME_BYTES],
    ['description', meta.description, HIVEDEX_MAX_META_DESCRIPTION_BYTES],
    ['icon_url', meta.icon_url, HIVEDEX_MAX_META_URL_BYTES, ['https://', 'ipfs://']],
    ['website', meta.website, HIVEDEX_MAX_META_URL_BYTES, ['https://']],
    ['metadata_uri', meta.metadata_uri ?? '', HIVEDEX_MAX_META_URL_BYTES, ['https://', 'ipfs://']],
  ];
  for (const [label, value, maxBytes, schemes] of fields) {
    // A lone surrogate cannot be encoded as UTF-8, so the op JSON would not parse.
    if (LONE_SURROGATE_RE.test(value)) {
      throw new Error(`metadata.${label} is not well-formed Unicode`);
    }
    const bytes = new TextEncoder().encode(value).length;
    if (bytes > maxBytes) {
      throw new Error(`metadata.${label} (${bytes} bytes) exceeds ${maxBytes}-byte limit`);
    }
    if (UNSAFE_TEXT_RE.test(value) || INVISIBLE_FORMAT_RE.test(value)) {
      throw new Error(`metadata.${label} contains control or invisible format characters`);
    }
    // URL fields may be empty; otherwise no ASCII whitespace and an allowed scheme.
    if (schemes && value) {
      if (/[\t\n\f\r ]/.test(value)) {
        throw new Error(`metadata.${label} cannot contain whitespace`);
      }
      if (!schemes.some((scheme) => value.startsWith(scheme))) {
        throw new Error(`metadata.${label} must start with ${schemes.join(' or ')}`);
      }
    }
  }
  if (COMBINING_ONLY_RE.test(meta.name)) {
    throw new Error('metadata.name cannot consist only of combining marks');
  }
}

function makeCustomJson(sender: string, payload: Record<string, unknown>): HiveCustomJsonTuple {
  const cleanSender = assertValidHiveAccount(sender);
  return [
    'custom_json',
    {
      id: HIVEDEX_PROTOCOL_ID,
      required_auths: [cleanSender],
      required_posting_auths: [],
      json: JSON.stringify(payload),
    },
  ];
}

/** HiveDEX only acts on native L1 HIVE transfers; HBD transfers with a `hivedex:` memo are ignored. */
function makeHiveTransfer(
  from: string,
  to: string,
  amountRaw: string | bigint,
  memo: string,
): HiveTransferTuple {
  const cleanFrom = assertValidHiveAccount(from);
  const cleanTo = assertValidHiveAccount(to);
  return [
    'transfer',
    {
      from: cleanFrom,
      to: cleanTo,
      amount: formatHiveL1Amount(amountRaw, 'HIVE'),
      memo,
    },
  ];
}

/**
 * `token.create` alone (Active key), for a sender that already holds a live reservation of the symbol.
 * Use `buildTokenReserveAndCreate` to pay the reservation in the same transaction.
 */
export function buildTokenCreate(params: {
  sender: string;
  symbol: string;
  precision: number;
  maxSupplyRaw: string;
  initialSupplyRaw?: string;
  unstakeCooldownBlocks?: number;
  mintable: boolean;
  metadata?: TokenMetadata;
}): HiveCustomJsonTuple {
  const sender = assertValidHiveAccount(params.sender);
  const symbol = assertValidSymbol(params.symbol);
  assertValidPrecision(params.precision);
  const maxSupply = parseU128(params.maxSupplyRaw, 'maxSupplyRaw');
  if (maxSupply === BigInt(0)) {
    throw new Error('maxSupplyRaw must be > 0');
  }
  if (maxSupply > BigInt(HIVEDEX_MAX_SUPPLY_CAP_RAW)) {
    throw new Error('maxSupplyRaw exceeds the 10^27 raw-unit supply cap');
  }
  const initSup = params.initialSupplyRaw ? parseU128(params.initialSupplyRaw, 'initialSupplyRaw') : BigInt(0);
  if (initSup > maxSupply) {
    throw new Error('initialSupplyRaw cannot exceed maxSupplyRaw');
  }
  if (!params.mintable && initSup === BigInt(0)) {
    throw new Error('Non-mintable token requires initialSupplyRaw > 0');
  }
  const cd = params.unstakeCooldownBlocks ?? 0;
  if (cd !== 0 && (!Number.isInteger(cd) || cd < HIVEDEX_MIN_UNSTAKE_COOLDOWN_BLOCKS || cd > HIVEDEX_MAX_UNSTAKE_COOLDOWN_BLOCKS)) {
    throw new Error(`unstakeCooldownBlocks must be 0 or ${HIVEDEX_MIN_UNSTAKE_COOLDOWN_BLOCKS}..=${HIVEDEX_MAX_UNSTAKE_COOLDOWN_BLOCKS}`);
  }

  const payload: Record<string, unknown> = {
    op: 'token.create',
    symbol,
    precision: params.precision,
    max_supply: maxSupply.toString(),
    mintable: params.mintable,
  };
  if (initSup > BigInt(0)) {
    payload.initial_supply = initSup.toString();
  }
  if (cd > 0) {
    payload.unstake_cooldown_blocks = cd;
  }
  if (params.metadata) {
    assertValidTokenMetadata(params.metadata);
    payload.metadata = {
      name: params.metadata.name,
      icon_url: params.metadata.icon_url,
      website: params.metadata.website,
      description: params.metadata.description,
      metadata_uri: params.metadata.metadata_uri ?? '',
    };
  }
  return makeCustomJson(sender, payload);
}

/**
 * Batches the 50.000 HIVE symbol reservation (`hivedex:reserve:<SYMBOL>` -> `@hive-swap.com`)
 * plus `token.create` in one atomic Hive L1 transaction (Active key).
 */
export function buildTokenReserveAndCreate(params: Parameters<typeof buildTokenCreate>[0]): HiveOpTuple[] {
  const createOp = buildTokenCreate(params);
  const reserveOp = makeHiveTransfer(
    params.sender,
    HIVEDEX_TOKEN_CREATE_FEE_ACCOUNT,
    HIVEDEX_RESERVE_HIVE_RAW,
    `hivedex:reserve:${assertValidSymbol(params.symbol)}`,
  );
  return [reserveOp, createOp];
}

export function buildTokenIssue(params: {
  issuer: string;
  symbol: string;
  to: string;
  amountRaw: string;
  memo?: string;
}): HiveCustomJsonTuple {
  const issuer = assertValidHiveAccount(params.issuer);
  const to = assertValidHiveAccount(params.to);
  if (to === 'null') throw new Error('to cannot be @null');
  const amt = parseU128(params.amountRaw, 'amountRaw');
  if (amt === BigInt(0)) throw new Error('amountRaw must be > 0');
  return assertPayloadFits(
    makeCustomJson(issuer, {
      op: 'token.issue',
      symbol: assertValidSymbol(params.symbol),
      to,
      amount: amt.toString(),
      ...(params.memo ? { memo: params.memo } : {}),
    }),
    params.memo,
  );
}

function encodeBatchRecipients(
  recipients: readonly BatchRecipientInput[],
  disallowAccount?: string,
): [string, string][] {
  if (recipients.length === 0 || recipients.length > HIVEDEX_MAX_BATCH_RECIPIENTS) {
    throw new Error(`recipients must contain 1..=${HIVEDEX_MAX_BATCH_RECIPIENTS} entries`);
  }
  return recipients.map((entry, idx) => {
    const to = assertValidHiveAccount(entry.to);
    if (to === 'null') {
      throw new Error(`recipients[${idx}].to cannot be @null`);
    }
    if (disallowAccount !== undefined && to === disallowAccount) {
      throw new Error(`recipients[${idx}].to cannot be sender`);
    }
    const amt = parseU128(entry.amountRaw, `recipients[${idx}].amountRaw`);
    if (amt === BigInt(0)) {
      throw new Error(`recipients[${idx}].amountRaw must be > 0`);
    }
    return [to, amt.toString()];
  });
}

function assertPayloadFits(op: HiveCustomJsonTuple, memo?: string): HiveCustomJsonTuple {
  const enc = new TextEncoder();
  if (memo !== undefined) {
    const memoBytes = enc.encode(memo).length;
    if (memoBytes > HIVEDEX_MAX_MEMO_BYTES) {
      throw new Error(`memo (${memoBytes} bytes) exceeds ${HIVEDEX_MAX_MEMO_BYTES}-byte limit`);
    }
    if (UNSAFE_TEXT_RE.test(memo)) {
      throw new Error('memo contains control or bidirectional formatting characters');
    }
  }
  const bytes = enc.encode(op[1].json).length;
  if (bytes > HIVEDEX_MAX_PAYLOAD_BYTES) {
    throw new Error(`custom_json payload (${bytes} bytes) exceeds ${HIVEDEX_MAX_PAYLOAD_BYTES}-byte limit`);
  }
  return op;
}

/** Batch-mint tokens to 1..=200 recipients in one atomic Active-key custom_json op. */
export function buildTokenIssueMany(params: {
  issuer: string;
  symbol: string;
  recipients: readonly BatchRecipientInput[];
  memo?: string;
}): HiveCustomJsonTuple {
  const issuer = assertValidHiveAccount(params.issuer);
  const encoded = encodeBatchRecipients(params.recipients);
  return assertPayloadFits(
    makeCustomJson(issuer, {
      op: 'token.issue_many',
      symbol: assertValidSymbol(params.symbol),
      recipients: encoded,
      ...(params.memo ? { memo: params.memo } : {}),
    }),
    params.memo,
  );
}

export function buildTokenRenounceMint(params: {
  issuer: string;
  symbol: string;
}): HiveCustomJsonTuple {
  return makeCustomJson(params.issuer, {
    op: 'token.renounce_mint',
    symbol: assertValidSymbol(params.symbol),
  });
}

export function buildTokenTransferIssuer(params: {
  issuer: string;
  symbol: string;
  newIssuer: string;
}): HiveCustomJsonTuple {
  return makeCustomJson(params.issuer, {
    op: 'token.transfer_issuer',
    symbol: assertValidSymbol(params.symbol),
    new_issuer: assertValidHiveAccount(params.newIssuer),
  });
}

export function buildTokenSetMeta(params: {
  issuer: string;
  symbol: string;
  metadata: TokenMetadata;
}): HiveCustomJsonTuple {
  assertValidTokenMetadata(params.metadata);
  return makeCustomJson(params.issuer, {
    op: 'token.set_meta',
    symbol: assertValidSymbol(params.symbol),
    metadata: {
      name: params.metadata.name,
      icon_url: params.metadata.icon_url,
      website: params.metadata.website,
      description: params.metadata.description,
      metadata_uri: params.metadata.metadata_uri ?? '',
    },
  });
}

export function buildTokenStake(params: {
  sender: string;
  symbol: string;
  amountRaw: string;
  to?: string;
}): HiveCustomJsonTuple {
  const amt = parseU128(params.amountRaw, 'amountRaw');
  if (amt === BigInt(0)) throw new Error('amountRaw must be > 0');
  const to = params.to ? assertValidHiveAccount(params.to) : undefined;
  if (to === 'null') throw new Error('to cannot be @null');
  return makeCustomJson(params.sender, {
    op: 'token.stake',
    symbol: assertValidSymbol(params.symbol),
    amount: amt.toString(),
    ...(to ? { to } : {}),
  });
}

/** Batch-stake liquid tokens to 1..=200 recipients (the sender included) in one atomic Active-key custom_json op. */
export function buildTokenStakeMany(params: {
  sender: string;
  symbol: string;
  recipients: readonly BatchRecipientInput[];
  memo?: string;
}): HiveCustomJsonTuple {
  const encoded = encodeBatchRecipients(params.recipients);
  return assertPayloadFits(
    makeCustomJson(params.sender, {
      op: 'token.stake_many',
      symbol: assertValidSymbol(params.symbol),
      recipients: encoded,
      ...(params.memo ? { memo: params.memo } : {}),
    }),
    params.memo,
  );
}

export function buildTokenUnstake(params: {
  sender: string;
  symbol: string;
  amountRaw: string;
}): HiveCustomJsonTuple {
  const amt = parseU128(params.amountRaw, 'amountRaw');
  if (amt === BigInt(0)) throw new Error('amountRaw must be > 0');
  return makeCustomJson(params.sender, {
    op: 'token.unstake',
    symbol: assertValidSymbol(params.symbol),
    amount: amt.toString(),
  });
}

export function buildTokenCancelUnstake(params: {
  sender: string;
  unstakeId: number;
}): HiveCustomJsonTuple {
  if (!Number.isInteger(params.unstakeId) || params.unstakeId <= 0) {
    throw new Error('unstakeId must be a positive integer');
  }
  return makeCustomJson(params.sender, {
    op: 'token.cancel_unstake',
    unstake_id: params.unstakeId,
  });
}

export function buildTokenDelegate(params: {
  sender: string;
  symbol: string;
  to: string;
  amountRaw: string;
}): HiveCustomJsonTuple {
  const sender = assertValidHiveAccount(params.sender);
  const to = assertValidHiveAccount(params.to);
  if (to === 'null') throw new Error('to cannot be @null');
  if (to === sender) throw new Error('to cannot be sender');
  const amt = parseU128(params.amountRaw, 'amountRaw');
  if (amt === BigInt(0)) throw new Error('amountRaw must be > 0');
  return makeCustomJson(sender, {
    op: 'token.delegate',
    symbol: assertValidSymbol(params.symbol),
    to,
    amount: amt.toString(),
  });
}

export function buildTokenUndelegate(params: {
  sender: string;
  symbol: string;
  from: string;
  amountRaw: string;
}): HiveCustomJsonTuple {
  const amt = parseU128(params.amountRaw, 'amountRaw');
  if (amt === BigInt(0)) throw new Error('amountRaw must be > 0');
  return makeCustomJson(params.sender, {
    op: 'token.undelegate',
    symbol: assertValidSymbol(params.symbol),
    from: assertValidHiveAccount(params.from),
    amount: amt.toString(),
  });
}

export function buildTokenTransfer(params: {
  sender: string;
  symbol: string;
  to: string;
  amountRaw: string;
  memo?: string;
}): HiveCustomJsonTuple {
  const sender = assertValidHiveAccount(params.sender);
  const to = assertValidHiveAccount(params.to);
  if (to === 'null') throw new Error('to cannot be @null');
  if (to === sender) throw new Error('to cannot be sender');
  const amt = parseU128(params.amountRaw, 'amountRaw');
  if (amt === BigInt(0)) throw new Error('amountRaw must be > 0');
  return assertPayloadFits(
    makeCustomJson(sender, {
      op: 'token.transfer',
      symbol: assertValidSymbol(params.symbol),
      to,
      amount: amt.toString(),
      ...(params.memo ? { memo: params.memo } : {}),
    }),
    params.memo,
  );
}

/** Batch-transfer tokens to 1..=200 recipients in one atomic Active-key custom_json op. */
export function buildTokenTransferMany(params: {
  sender: string;
  symbol: string;
  recipients: readonly BatchRecipientInput[];
  memo?: string;
}): HiveCustomJsonTuple {
  const sender = assertValidHiveAccount(params.sender);
  const encoded = encodeBatchRecipients(params.recipients, sender);
  return assertPayloadFits(
    makeCustomJson(sender, {
      op: 'token.transfer_many',
      symbol: assertValidSymbol(params.symbol),
      recipients: encoded,
      ...(params.memo ? { memo: params.memo } : {}),
    }),
    params.memo,
  );
}

export function buildTokenBurn(params: {
  sender: string;
  symbol: string;
  amountRaw: string;
  memo?: string;
}): HiveCustomJsonTuple {
  const amt = parseU128(params.amountRaw, 'amountRaw');
  if (amt === BigInt(0)) throw new Error('amountRaw must be > 0');
  return assertPayloadFits(
    makeCustomJson(params.sender, {
      op: 'token.burn',
      symbol: assertValidSymbol(params.symbol),
      amount: amt.toString(),
      ...(params.memo ? { memo: params.memo } : {}),
    }),
    params.memo,
  );
}

/** Post a Token -> native L1 HIVE sell order (Active key). Amounts are raw integers (HIVE has 3 decimals). */
export function buildOrderCreate(params: {
  seller: string;
  token: string;
  sellAmountRaw: string;
  wantHiveRaw: string;
  minFillHiveRaw?: string;
  expiryBlock: number;
}): HiveCustomJsonTuple {
  const sellAmount = parseU128(params.sellAmountRaw, 'sellAmountRaw');
  if (sellAmount === BigInt(0)) throw new Error('sellAmountRaw must be > 0');
  const minHive = BigInt(HIVEDEX_MIN_ORDER_HIVE_RAW);
  const wantHive = parseU128(params.wantHiveRaw, 'wantHiveRaw');
  if (wantHive < minHive) throw new Error('wantHiveRaw must be at least 0.100 HIVE (100 raw)');
  const minFill = params.minFillHiveRaw ? parseU128(params.minFillHiveRaw, 'minFillHiveRaw') : undefined;
  if (minFill !== undefined && (minFill < minHive || minFill > wantHive)) {
    throw new Error('minFillHiveRaw must be 0.100 HIVE (100 raw)..=wantHiveRaw');
  }
  if (!Number.isInteger(params.expiryBlock) || params.expiryBlock <= 0) {
    throw new Error('expiryBlock must be a positive integer');
  }
  return makeCustomJson(params.seller, {
    op: 'order.create',
    token: assertValidSymbol(params.token),
    sell_amount: sellAmount.toString(),
    want_hive: wantHive.toString(),
    ...(minFill !== undefined ? { min_fill_hive: minFill.toString() } : {}),
    expiry_block: params.expiryBlock,
  });
}

export function buildOrderCancel(params: {
  seller: string;
  orderId: number;
}): HiveCustomJsonTuple {
  if (!Number.isInteger(params.orderId) || params.orderId <= 0) {
    throw new Error('orderId must be a positive integer');
  }
  return makeCustomJson(params.seller, {
    op: 'order.cancel',
    order_id: params.orderId,
  });
}

/**
 * Step 1 of a zero-custody order fill: send the max(0.010, 0.10% of l1AmountRaw) HIVE claim-lock fee to
 * `@hive-swap-fees` to reserve `l1AmountRaw` of the order for 60 blocks.
 *
 * Optional partner fee: `feeTo` receives `feeBps` (0..=75) on top of the 0.25% base protocol fee, which
 * consensus always credits to `@hive-swap-fees`. `feeTo` and `feeBps` must be given together.
 */
export function buildOrderClaim(params: {
  buyer: string;
  orderId: number;
  l1AmountRaw: string;
  feeTo?: string;
  feeBps?: number;
}): HiveTransferTuple {
  if (!Number.isInteger(params.orderId) || params.orderId <= 0) {
    throw new Error('orderId must be a positive integer');
  }
  const l1Amt = parseU128(params.l1AmountRaw, 'l1AmountRaw');
  if (l1Amt === BigInt(0)) {
    throw new Error('l1AmountRaw must be > 0');
  }
  const burnRaw = computeRequiredClaimBurn(l1Amt);
  const feeTo = params.feeTo ? assertValidHiveAccount(params.feeTo) : undefined;
  if ((feeTo === undefined) !== (params.feeBps === undefined)) {
    throw new Error('feeTo and feeBps must be given together');
  }
  const feeBps = params.feeBps ?? 0;
  if (!Number.isInteger(feeBps) || feeBps < 0 || feeBps > HIVEDEX_MAX_PARTNER_FEE_BPS) {
    throw new Error(`feeBps must be an integer in 0..=${HIVEDEX_MAX_PARTNER_FEE_BPS}`);
  }
  const base = `hivedex:claim:${params.orderId}:${l1Amt.toString()}`;
  const memo = feeTo && feeTo !== HIVEDEX_CLAIM_FEE_ACCOUNT && feeBps > 0 ? `${base}:${feeTo}:${feeBps}` : base;
  return makeHiveTransfer(params.buyer, HIVEDEX_CLAIM_FEE_ACCOUNT, burnRaw, memo);
}

/** Step 2 of a zero-custody order fill: send exactly the claimed L1 HIVE amount directly to the seller. */
export function buildOrderFill(params: {
  buyer: string;
  seller: string;
  claimId: number;
  l1AmountRaw: string;
}): HiveTransferTuple {
  if (!Number.isInteger(params.claimId) || params.claimId <= 0) {
    throw new Error('claimId must be a positive integer');
  }
  const buyer = assertValidHiveAccount(params.buyer);
  const seller = assertValidHiveAccount(params.seller);
  if (buyer === seller) {
    throw new Error('buyer cannot be seller');
  }
  const amt = parseU128(params.l1AmountRaw, 'l1AmountRaw');
  if (amt === BigInt(0)) {
    throw new Error('l1AmountRaw must be > 0');
  }
  return makeHiveTransfer(
    buyer,
    seller,
    amt,
    `hivedex:fill:${params.claimId}`,
  );
}
