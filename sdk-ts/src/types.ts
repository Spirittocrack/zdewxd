// free signals: https://194-242-56-10.sslip.io/m/gh
export const HIVEDEX_PROTOCOL_ID = 'hivedex';
/** Destination of the token-creation / symbol-reservation fee (`hivedex:reserve:<SYMBOL>`). */
export const HIVEDEX_TOKEN_CREATE_FEE_ACCOUNT = 'hive-swap.com';
/** Destination of the order claim-lock fee (`hivedex:claim:...`); also receives the 0.25% base trade fee. */
export const HIVEDEX_CLAIM_FEE_ACCOUNT = 'hive-swap-fees';
export const HIVEDEX_RESERVE_HIVE_RAW = '50000'; // 50.000 HIVE token creation fee (minimum)
export const HIVEDEX_MIN_CLAIM_BURN_RAW = '1'; // 0.001 HIVE minimum claim-lock fee (from UNIFIED_MIN_TRADE)
export const HIVEDEX_CLAIM_BURN_BPS = 10; // 0.10% of the claimed HIVE amount
export const HIVEDEX_MIN_ORDER_HIVE_RAW = '100'; // 0.100 HIVE minimum want_hive / min_fill_hive (from UNIFIED_MIN_TRADE)
export const HIVEDEX_PROTOCOL_TRADE_FEE_BPS = 25; // 0.25% base fee, credited by consensus to @hive-swap-fees
export const HIVEDEX_MAX_PARTNER_FEE_BPS = 75; // 0.75% max optional partner fee on top of the base fee
export const HIVEDEX_RESERVED_SYMBOLS = ['HIVE', 'HBD', 'VESTS', 'HP', 'STEEM', 'SBD'] as const;
export const HIVEDEX_MIN_UNSTAKE_COOLDOWN_BLOCKS = 1200; // ~1 hour
export const HIVEDEX_MAX_UNSTAKE_COOLDOWN_BLOCKS = 806400; // ~28 days
export const HIVEDEX_MAX_PAYLOAD_BYTES = 8192; // Hive L1 custom_json byte limit
export const HIVEDEX_MAX_MEMO_BYTES = 256; // Max optional L2 op memo byte length
export const HIVEDEX_MAX_BATCH_RECIPIENTS = 200; // Max entries per token.transfer_many / token.issue_many / token.stake_many
export const HIVEDEX_MAX_META_NAME_BYTES = 64; // Token metadata UTF-8 byte caps
export const HIVEDEX_MAX_META_DESCRIPTION_BYTES = 280;
export const HIVEDEX_MAX_META_URL_BYTES = 256;
export const HIVEDEX_MAX_SUPPLY_CAP_RAW = '1000000000000000000000000000'; // 10^27 raw units: max token.create max_supply
export const HIVEDEX_STAKED_ORDER_LIMITS_BLOCK = 112_810_000;
export const HIVEDEX_ORDER_LIMIT_SWAP_TIERS = [
  { minSwapWhole: 50_000, maxOpenOrders: 300 },
  { minSwapWhole: 10_000, maxOpenOrders: 200 },
  { minSwapWhole: 1_000, maxOpenOrders: 100 },
  { minSwapWhole: 100, maxOpenOrders: 50 },
  { minSwapWhole: 0, maxOpenOrders: 25 },
] as const;

export function computeMaxOpenOrdersPerMarket(effectiveSwapStakeRaw: string | bigint): number {
  let raw = BigInt(0);
  try {
    raw = typeof effectiveSwapStakeRaw === 'bigint' ? effectiveSwapStakeRaw : BigInt(effectiveSwapStakeRaw || '0');
  } catch {
    raw = BigInt(0);
  }
  if (raw < BigInt(0)) raw = BigInt(0);
  const unit = BigInt(100_000_000);
  for (const tier of HIVEDEX_ORDER_LIMIT_SWAP_TIERS) {
    if (raw >= BigInt(tier.minSwapWhole) * unit) return tier.maxOpenOrders;
  }
  return 25;
}

export interface BatchRecipientInput {
  to: string;
  amountRaw: string;
}

export type L1Asset = 'HIVE' | 'HBD';

export interface TokenMetadata {
  name: string;
  icon_url: string;
  website: string;
  description: string;
  metadata_uri?: string;
}

export interface TokenRecord {
  symbol: string;
  issuer: string;
  precision: number;
  max_supply: string;
  supply: string;
  mintable: boolean;
  unstake_cooldown_blocks?: number;
  created_block: number;
  last_meta_block?: number;
  metadata: TokenMetadata;
}

export interface UnstakeRecord {
  unstake_id: number;
  kind: 'unstake' | 'undelegate';
  account: string;
  symbol: string;
  amount: string;
  created_block: number;
  unlock_block: number;
  status: 'pending' | 'completed' | 'cancelled';
}

export interface StakerSummary {
  account: string;
  staked: string;
  delegated_in: string;
  delegated_out: string;
  effective_stake: string;
  pending_unstake: string;
}

export interface OrderRecord {
  order_id: number;
  seller: string;
  token: string;
  sell_total: string;
  sell_available: string;
  sell_claimed: string;
  want_hive: string;
  min_fill_hive: string;
  created_block: number;
  expiry_block: number;
  status: 'open' | 'filled' | 'cancelled' | 'expired';
}

export interface ClaimRecord {
  claim_id: number;
  order_id: number;
  buyer: string;
  seller: string;
  token: string;
  token_amount: string;
  expected_hive: string;
  fee_to: string | null;
  fee_bps: number;
  created_block: number;
  expires_block: number;
  status: 'active' | 'filled' | 'expired';
}

export interface NodeStatus {
  protocol_id: string;
  version: string;
  node_version?: string;
  batch_token_ops_block?: number;
  staked_order_limits_block?: number;
  genesis_block: number;
  synced_block: number;
  chain_lib: number;
  blocks_behind: number;
  state_root: string;
  checkpoint_root: string;
  op_count: number;
  history_days?: number;
  archive_mode?: boolean;
  token_create_fee_hive_raw?: string;
  token_create_fee_account?: string;
  claim_fee_account?: string;
}

export interface AccountBalances {
  account: string;
  balances: Record<string, string>;
  staked?: Record<string, string>;
  delegated_out?: Record<string, string>;
  delegated_in?: Record<string, string>;
  pending_unstake?: Record<string, string>;
  pending_unstakes?: UnstakeRecord[];
}

export type HiveCustomJsonTuple = [
  'custom_json',
  {
    id: string;
    required_auths: string[];
    required_posting_auths: string[];
    json: string;
  },
];

export type HiveTransferTuple = [
  'transfer',
  {
    from: string;
    to: string;
    amount: string;
    memo: string;
  },
];

export type HiveOpTuple = HiveCustomJsonTuple | HiveTransferTuple;
