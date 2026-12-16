// One example of every SDK builder, keyed by case name. The same cases are written to
// crates/protocol/tests/sdk_ts_golden.json (by emit-golden.mjs) and fed through the Rust
// parser in crates/protocol/tests/sdk_ts_golden.rs, so SDK and protocol cannot drift apart.
import {
  buildOrderCancel,
  buildOrderClaim,
  buildOrderCreate,
  buildOrderFill,
  buildTokenBurn,
  buildTokenCancelUnstake,
  buildTokenDelegate,
  buildTokenIssue,
  buildTokenIssueMany,
  buildTokenRenounceMint,
  buildTokenReserveAndCreate,
  buildTokenSetMeta,
  buildTokenStake,
  buildTokenStakeMany,
  buildTokenTransfer,
  buildTokenTransferIssuer,
  buildTokenTransferMany,
  buildTokenUndelegate,
  buildTokenUnstake,
} from '../dist/index.js';

export const GOLDEN_PATH = new URL('../../crates/protocol/tests/sdk_ts_golden.json', import.meta.url);

export function goldenOps() {
  const [tokenReserve, tokenCreate] = buildTokenReserveAndCreate({
    sender: 'alice',
    symbol: 'pizza',
    precision: 3,
    maxSupplyRaw: '1000000000',
    initialSupplyRaw: '100000',
    unstakeCooldownBlocks: 28800,
    mintable: true,
    metadata: {
      name: 'Hive Pizza',
      icon_url: 'ipfs://QmPizzaIconHash',
      website: 'https://hive.pizza',
      description: 'Community gaming token',
      metadata_uri: 'ipfs://QmPizzaMetaJson',
    },
  });
  return {
    token_reserve: tokenReserve,
    token_create: tokenCreate,
    token_issue: buildTokenIssue({ issuer: 'alice', symbol: 'PIZZA', to: 'bob', amountRaw: '1000', memo: 'welcome' }),
    token_issue_many: buildTokenIssueMany({
      issuer: 'alice',
      symbol: 'PIZZA',
      recipients: [
        { to: 'bob', amountRaw: '1000' },
        { to: 'carol', amountRaw: '2500' },
      ],
      memo: 'airdrop',
    }),
    token_renounce_mint: buildTokenRenounceMint({ issuer: 'alice', symbol: 'PIZZA' }),
    token_transfer_issuer: buildTokenTransferIssuer({ issuer: 'alice', symbol: 'PIZZA', newIssuer: 'bob' }),
    token_set_meta: buildTokenSetMeta({
      issuer: 'bob',
      symbol: 'PIZZA',
      metadata: {
        name: 'Hive Pizza v2',
        icon_url: 'https://hive.pizza/icon.png',
        website: 'https://hive.pizza',
        description: 'Updated description',
        metadata_uri: 'ipfs://QmUpdatedMeta',
      },
    }),
    token_stake: buildTokenStake({ sender: 'alice', symbol: 'PIZZA', amountRaw: '5000', to: 'bob' }),
    token_unstake: buildTokenUnstake({ sender: 'bob', symbol: 'PIZZA', amountRaw: '2000' }),
    token_cancel_unstake: buildTokenCancelUnstake({ sender: 'bob', unstakeId: 1 }),
    token_delegate: buildTokenDelegate({ sender: 'bob', symbol: 'PIZZA', to: 'alice', amountRaw: '1000' }),
    token_undelegate: buildTokenUndelegate({ sender: 'bob', symbol: 'PIZZA', from: 'alice', amountRaw: '1000' }),
    token_transfer: buildTokenTransfer({ sender: 'alice', symbol: 'PIZZA', to: 'bob', amountRaw: '500', memo: 'gift' }),
    token_transfer_many: buildTokenTransferMany({
      sender: 'alice',
      symbol: 'PIZZA',
      recipients: [
        { to: 'bob', amountRaw: '500' },
        { to: 'carol', amountRaw: '750' },
      ],
      memo: 'rewards',
    }),
    token_stake_many: buildTokenStakeMany({
      sender: 'alice',
      symbol: 'PIZZA',
      recipients: [
        { to: 'bob', amountRaw: '500' },
        { to: 'carol', amountRaw: '750' },
      ],
      memo: 'migration stake',
    }),
    token_burn: buildTokenBurn({ sender: 'bob', symbol: 'PIZZA', amountRaw: '1000' }),
    order_create: buildOrderCreate({
      seller: 'alice',
      token: 'PIZZA',
      sellAmountRaw: '10000',
      wantHiveRaw: '50000',
      minFillHiveRaw: '1000',
      expiryBlock: 95000500,
    }),
    order_cancel: buildOrderCancel({ seller: 'alice', orderId: 1 }),
    order_claim: buildOrderClaim({ buyer: 'bob', orderId: 1, l1AmountRaw: '25000' }),
    order_claim_partner: buildOrderClaim({ buyer: 'bob', orderId: 1, l1AmountRaw: '25000', feeTo: 'peakd', feeBps: 50 }),
    order_fill: buildOrderFill({ buyer: 'bob', seller: 'alice', claimId: 7, l1AmountRaw: '25000' }),
  };
}
