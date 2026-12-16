import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as sdk from '../dist/index.js';
import {
  HiveDexClient,
  buildOrderClaim,
  buildOrderCreate,
  buildOrderFill,
  buildTokenBurn,
  buildTokenCreate,
  buildTokenDelegate,
  buildTokenIssue,
  buildTokenIssueMany,
  buildTokenReserveAndCreate,
  buildTokenSetMeta,
  buildTokenStake,
  buildTokenStakeMany,
  buildTokenTransfer,
  buildTokenTransferMany,
  computeRequiredClaimBurn,
  formatRawAmount,
  parseToRawAmount,
} from '../dist/index.js';
import { GOLDEN_PATH, goldenOps } from './golden-ops.mjs';

type Op = [string, Record<string, unknown>];

function activeJson(op: Op, sender: string): Record<string, unknown> {
  assert.equal(op[0], 'custom_json');
  assert.equal(op[1].id, 'hivedex');
  assert.deepEqual(op[1].required_auths, [sender]);
  assert.deepEqual(op[1].required_posting_auths, []);
  return JSON.parse(op[1].json as string);
}

test('exact decimal/raw conversion avoids float precision drift and validates bounds', () => {
  assert.equal(parseToRawAmount('50', 3), '50000');
  assert.equal(parseToRawAmount('12.345', 3), '12345');
  assert.equal(parseToRawAmount('0.00000001', 8), '1');
  assert.equal(formatRawAmount('50000', 3), '50.000');
  assert.equal(formatRawAmount('1', 8), '0.00000001');
  assert.throws(() => parseToRawAmount('1.2345', 3));
  assert.throws(() => parseToRawAmount('1', 9));
  assert.throws(() => formatRawAmount('-10', 3));
});

test('protocol constants match crates/protocol/src/constants.rs', () => {
  assert.equal(sdk.HIVEDEX_PROTOCOL_ID, 'hivedex');
  assert.equal(sdk.HIVEDEX_TOKEN_CREATE_FEE_ACCOUNT, 'hive-swap.com');
  assert.equal(sdk.HIVEDEX_CLAIM_FEE_ACCOUNT, 'hive-swap-fees');
  assert.equal(sdk.HIVEDEX_RESERVE_HIVE_RAW, '50000');
  assert.equal(sdk.HIVEDEX_MIN_CLAIM_BURN_RAW, '1');
  assert.equal(sdk.HIVEDEX_CLAIM_BURN_BPS, 10);
  assert.equal(sdk.HIVEDEX_MIN_ORDER_HIVE_RAW, '100');
  assert.equal(sdk.HIVEDEX_PROTOCOL_TRADE_FEE_BPS, 25);
  assert.equal(sdk.HIVEDEX_MAX_PARTNER_FEE_BPS, 75);
  assert.equal(sdk.HIVEDEX_MAX_PAYLOAD_BYTES, 8192);
  assert.equal(sdk.HIVEDEX_MAX_BATCH_RECIPIENTS, 200);
  assert.equal(sdk.HIVEDEX_MAX_MEMO_BYTES, 256);
  assert.equal(sdk.HIVEDEX_MAX_META_NAME_BYTES, 64);
  assert.equal(sdk.HIVEDEX_MAX_META_DESCRIPTION_BYTES, 280);
  assert.equal(sdk.HIVEDEX_MAX_META_URL_BYTES, 256);
  assert.equal(sdk.HIVEDEX_MAX_SUPPLY_CAP_RAW, '1' + '0'.repeat(27));
});

test('builders for features the protocol does not have are gone', () => {
  for (const name of [
    'buildVaultPegIn',
    'buildPoolCreate',
    'buildPoolAddLiquidity',
    'buildPoolRemoveLiquidity',
    'buildPoolSwap',
    'assertValidPoolId',
    'HIVEDEX_ALLOWED_FEE_TIERS',
  ]) {
    assert.equal(name in sdk, false, `${name} should not be exported`);
  }
});

test('every builder emits the exact shape the Rust parser expects', () => {
  const g = goldenOps() as Record<string, Op>;

  // Token creation: 50.000 HIVE to @hive-swap.com, then token.create from the same account.
  assert.deepEqual(g.token_reserve, [
    'transfer',
    { from: 'alice', to: 'hive-swap.com', amount: '50.000 HIVE', memo: 'hivedex:reserve:PIZZA' },
  ]);
  assert.deepEqual(activeJson(g.token_create, 'alice'), {
    op: 'token.create',
    symbol: 'PIZZA',
    precision: 3,
    max_supply: '1000000000',
    mintable: true,
    initial_supply: '100000',
    unstake_cooldown_blocks: 28800,
    metadata: {
      name: 'Hive Pizza',
      icon_url: 'ipfs://QmPizzaIconHash',
      website: 'https://hive.pizza',
      description: 'Community gaming token',
      metadata_uri: 'ipfs://QmPizzaMetaJson',
    },
  });

  assert.deepEqual(activeJson(g.token_issue, 'alice'), {
    op: 'token.issue', symbol: 'PIZZA', to: 'bob', amount: '1000', memo: 'welcome',
  });
  assert.deepEqual(activeJson(g.token_issue_many, 'alice'), {
    op: 'token.issue_many',
    symbol: 'PIZZA',
    recipients: [['bob', '1000'], ['carol', '2500']],
    memo: 'airdrop',
  });
  assert.deepEqual(activeJson(g.token_renounce_mint, 'alice'), { op: 'token.renounce_mint', symbol: 'PIZZA' });
  assert.deepEqual(activeJson(g.token_transfer_issuer, 'alice'), {
    op: 'token.transfer_issuer', symbol: 'PIZZA', new_issuer: 'bob',
  });
  assert.deepEqual(activeJson(g.token_set_meta, 'bob'), {
    op: 'token.set_meta',
    symbol: 'PIZZA',
    metadata: {
      name: 'Hive Pizza v2',
      icon_url: 'https://hive.pizza/icon.png',
      website: 'https://hive.pizza',
      description: 'Updated description',
      metadata_uri: 'ipfs://QmUpdatedMeta',
    },
  });
  assert.deepEqual(activeJson(g.token_stake, 'alice'), { op: 'token.stake', symbol: 'PIZZA', amount: '5000', to: 'bob' });
  assert.deepEqual(activeJson(g.token_unstake, 'bob'), { op: 'token.unstake', symbol: 'PIZZA', amount: '2000' });
  assert.deepEqual(activeJson(g.token_cancel_unstake, 'bob'), { op: 'token.cancel_unstake', unstake_id: 1 });
  assert.deepEqual(activeJson(g.token_delegate, 'bob'), {
    op: 'token.delegate', symbol: 'PIZZA', to: 'alice', amount: '1000',
  });
  assert.deepEqual(activeJson(g.token_undelegate, 'bob'), {
    op: 'token.undelegate', symbol: 'PIZZA', from: 'alice', amount: '1000',
  });
  assert.deepEqual(activeJson(g.token_transfer, 'alice'), {
    op: 'token.transfer', symbol: 'PIZZA', to: 'bob', amount: '500', memo: 'gift',
  });
  assert.deepEqual(activeJson(g.token_transfer_many, 'alice'), {
    op: 'token.transfer_many',
    symbol: 'PIZZA',
    recipients: [['bob', '500'], ['carol', '750']],
    memo: 'rewards',
  });
  assert.deepEqual(activeJson(g.token_stake_many, 'alice'), {
    op: 'token.stake_many',
    symbol: 'PIZZA',
    recipients: [['bob', '500'], ['carol', '750']],
    memo: 'migration stake',
  });
  assert.deepEqual(activeJson(g.token_burn, 'bob'), { op: 'token.burn', symbol: 'PIZZA', amount: '1000' });

  assert.deepEqual(activeJson(g.order_create, 'alice'), {
    op: 'order.create',
    token: 'PIZZA',
    sell_amount: '10000',
    want_hive: '50000',
    min_fill_hive: '1000',
    expiry_block: 95000500,
  });
  assert.deepEqual(activeJson(g.order_cancel, 'alice'), { op: 'order.cancel', order_id: 1 });

  // Claim: max(0.010, 0.10% of 25.000) = 0.025 HIVE lock fee to @hive-swap-fees.
  assert.deepEqual(g.order_claim, [
    'transfer',
    { from: 'bob', to: 'hive-swap-fees', amount: '0.025 HIVE', memo: 'hivedex:claim:1:25000' },
  ]);
  assert.deepEqual(g.order_claim_partner, [
    'transfer',
    { from: 'bob', to: 'hive-swap-fees', amount: '0.025 HIVE', memo: 'hivedex:claim:1:25000:peakd:50' },
  ]);
  // Fill: exact claimed HIVE straight to the seller.
  assert.deepEqual(g.order_fill, [
    'transfer',
    { from: 'bob', to: 'alice', amount: '25.000 HIVE', memo: 'hivedex:fill:7' },
  ]);
});

test('golden file consumed by the Rust parser test is up to date', () => {
  const committed = JSON.parse(readFileSync(GOLDEN_PATH, 'utf8'));
  assert.deepEqual(committed, JSON.parse(JSON.stringify(goldenOps())), 'run `node test/emit-golden.mjs` after `npm run build`');
});

test('builders reject inputs the protocol would reject or ignore', () => {
  const create = { sender: 'alice', symbol: 'PIZZA', precision: 3, maxSupplyRaw: '1000000', mintable: true };
  assert.throws(() => buildTokenReserveAndCreate({ ...create, symbol: 'HIVE' }));
  assert.throws(() => buildTokenReserveAndCreate({ ...create, mintable: false }));
  assert.throws(() => buildTokenReserveAndCreate({ ...create, unstakeCooldownBlocks: 100 }));

  const order = { seller: 'alice', token: 'PIZZA', sellAmountRaw: '1', wantHiveRaw: '100', expiryBlock: 1 };
  assert.throws(() => buildOrderCreate({ ...order, wantHiveRaw: '99' }));
  assert.throws(() => buildOrderCreate({ ...order, minFillHiveRaw: '99' }));
  assert.throws(() => buildOrderCreate({ ...order, minFillHiveRaw: '101' }));
  assert.throws(() => buildOrderCreate({ ...order, sellAmountRaw: '0' }));

  assert.equal(computeRequiredClaimBurn('100'), '1');
  assert.equal(computeRequiredClaimBurn('1000'), '1');
  assert.equal(computeRequiredClaimBurn('25000'), '25');
  assert.equal(computeRequiredClaimBurn('25001'), '26');
  const claim = { buyer: 'bob', orderId: 42, l1AmountRaw: '25000' };
  assert.throws(() => buildOrderClaim({ ...claim, feeTo: 'bad:colon', feeBps: 10 }));
  assert.throws(() => buildOrderClaim({ ...claim, feeTo: 'peakd', feeBps: 76 }));
  assert.throws(() => buildOrderClaim({ ...claim, feeTo: 'peakd' }));
  assert.throws(() => buildOrderClaim({ ...claim, feeBps: 10 }));
  // A 0 bps partner fee or the protocol fee account adds nothing, so the memo stays 3-part.
  assert.equal(buildOrderClaim({ ...claim, feeTo: 'peakd', feeBps: 0 })[1].memo, 'hivedex:claim:42:25000');
  assert.equal(buildOrderClaim({ ...claim, feeTo: 'hive-swap-fees', feeBps: 25 })[1].memo, 'hivedex:claim:42:25000');

  // Batch token op bounds
  assert.throws(() => buildTokenTransferMany({ sender: 'alice', symbol: 'PIZZA', recipients: [] }));
  assert.throws(() => buildTokenIssueMany({ issuer: 'alice', symbol: 'PIZZA', recipients: [] }));
  assert.throws(() => buildTokenTransferMany({ sender: 'alice', symbol: 'PIZZA', recipients: [{ to: 'alice', amountRaw: '10' }] }));
  assert.throws(() => buildTokenTransferMany({ sender: 'alice', symbol: 'PIZZA', recipients: [{ to: 'null', amountRaw: '10' }] }));
  assert.throws(() => buildTokenIssueMany({ issuer: 'alice', symbol: 'PIZZA', recipients: [{ to: 'null', amountRaw: '10' }] }));
  assert.throws(() => buildTokenTransferMany({ sender: 'alice', symbol: 'PIZZA', recipients: [{ to: 'bob', amountRaw: '0' }] }));
  const tooMany = Array.from({ length: 201 }, (_, i) => ({ to: `user${String(i).padStart(3, '0')}`, amountRaw: '10' }));
  assert.throws(() => buildTokenTransferMany({ sender: 'alice', symbol: 'PIZZA', recipients: tooMany }));
  const maxBatch = Array.from({ length: 200 }, (_, i) => ({ to: `user${String(i).padStart(3, '0')}`, amountRaw: '1000' }));
  assert.doesNotThrow(() => buildTokenTransferMany({ sender: 'alice', symbol: 'PIZZA', recipients: maxBatch }));
  const oversized = Array.from({ length: 200 }, (_, i) => ({
    to: `longaccount${String(i).padStart(5, '0')}`,
    amountRaw: '100000000000000000000000000',
  }));
  assert.throws(() => buildTokenTransferMany({ sender: 'alice', symbol: 'PIZZA', recipients: oversized }));
  assert.throws(() =>
    buildTokenTransferMany({
      sender: 'alice',
      symbol: 'PIZZA',
      recipients: [{ to: 'bob', amountRaw: '10' }],
      memo: 'x'.repeat(257),
    }),
  );
  assert.throws(() =>
    buildTokenIssueMany({
      issuer: 'alice',
      symbol: 'PIZZA',
      recipients: [{ to: 'bob', amountRaw: '10' }],
      memo: 'x'.repeat(257),
    }),
  );

  // token.stake_many: same batch bounds, but a recipient may be the sender (stake to self).
  const stake = { sender: 'alice', symbol: 'PIZZA', recipients: [{ to: 'bob', amountRaw: '10' }] };
  assert.deepEqual(activeJson(buildTokenStakeMany(stake) as Op, 'alice'), {
    op: 'token.stake_many', symbol: 'PIZZA', recipients: [['bob', '10']],
  });
  assert.deepEqual(
    activeJson(
      buildTokenStakeMany({
        ...stake,
        recipients: [{ to: 'alice', amountRaw: '10' }, { to: 'bob', amountRaw: '1' }, { to: 'bob', amountRaw: '2' }],
      }) as Op,
      'alice',
    ).recipients,
    [['alice', '10'], ['bob', '1'], ['bob', '2']],
  );
  assert.throws(() => buildTokenStakeMany({ ...stake, recipients: [] }));
  assert.throws(() => buildTokenStakeMany({ ...stake, recipients: tooMany }));
  assert.doesNotThrow(() => buildTokenStakeMany({ ...stake, recipients: maxBatch }));
  assert.throws(() => buildTokenStakeMany({ ...stake, recipients: oversized }));
  assert.throws(() => buildTokenStakeMany({ ...stake, recipients: [{ to: 'null', amountRaw: '10' }] }));
  assert.throws(() => buildTokenStakeMany({ ...stake, recipients: [{ to: 'bob', amountRaw: '0' }] }));
  assert.throws(() => buildTokenStakeMany({ ...stake, recipients: [{ to: 'bob', amountRaw: '-1' }] }));
  assert.throws(() =>
    buildTokenStakeMany({ ...stake, recipients: [{ to: 'bob', amountRaw: '340282366920938463463374607431768211456' }] }),
  );
  assert.throws(() => buildTokenStakeMany({ ...stake, recipients: [{ to: 'x', amountRaw: '10' }] }));
  assert.throws(() => buildTokenStakeMany({ ...stake, sender: 'x' }));
  assert.throws(() => buildTokenStakeMany({ ...stake, symbol: 'HIVE' }));

  // Batch memos: at most 256 UTF-8 bytes, no control or bidirectional-override characters.
  const many = { sender: 'alice', issuer: 'alice', symbol: 'PIZZA', recipients: [{ to: 'bob', amountRaw: '10' }] };
  for (const build of [buildTokenStakeMany, buildTokenTransferMany, buildTokenIssueMany]) {
    assert.doesNotThrow(() => build({ ...many, memo: 'x'.repeat(256) }));
    assert.throws(() => build({ ...many, memo: 'x'.repeat(257) }));
    assert.doesNotThrow(() => build({ ...many, memo: 'é'.repeat(128) }));
    assert.throws(() => build({ ...many, memo: 'é'.repeat(129) }));
    for (const ok of ['a b', 'a\u00a0b', 'a\u200bb', 'a\u2029b', 'a\u202fb', 'a\u2065b', 'a\u206ab']) {
      assert.doesNotThrow(() => build({ ...many, memo: ok }), JSON.stringify(ok));
    }
    for (const bad of [
      'a\u0000b', 'a\nb', 'a\u001fb', 'a\u007fb', 'a\u009fb',
      'a\u200eb', 'a\u200fb', 'a\u202ab', 'a\u202eb', 'a\u2066b', 'a\u2069b',
    ]) {
      assert.throws(() => build({ ...many, memo: bad }), JSON.stringify(bad));
    }
  }
});

test('token.create and token.set_meta builders mirror protocol supply and metadata validation', () => {
  const create = { sender: 'alice', symbol: 'PIZZA', precision: 3, maxSupplyRaw: '1000000', mintable: true };
  const createJson = (p: Parameters<typeof buildTokenCreate>[0]) => activeJson(buildTokenCreate(p) as Op, 'alice');

  // max_supply: 1..=MAX_SUPPLY_CAP (10^27).
  const cap = '1' + '0'.repeat(27);
  const overCap = '1' + '0'.repeat(26) + '1';
  assert.equal(createJson({ ...create, maxSupplyRaw: cap }).max_supply, cap);
  assert.equal(createJson({ ...create, maxSupplyRaw: cap, initialSupplyRaw: cap }).initial_supply, cap);
  assert.throws(() => buildTokenCreate({ ...create, maxSupplyRaw: overCap }));
  assert.throws(() => buildTokenReserveAndCreate({ ...create, maxSupplyRaw: overCap }));
  assert.throws(() => buildTokenReserveAndCreate({ ...create, maxSupplyRaw: '340282366920938463463374607431768211455' }));
  assert.throws(() => buildTokenCreate({ ...create, maxSupplyRaw: '0' }));

  // The create-only builder is exactly the second op of the reserve + create pair.
  const withAll = {
    ...create,
    symbol: ' pizza ',
    sender: ' Alice ',
    mintable: false,
    initialSupplyRaw: '5',
    unstakeCooldownBlocks: 1200,
    metadata: { name: 'Hive Pizza', icon_url: 'ipfs://QmIcon', website: 'https://hive.pizza', description: 'd' },
  };
  for (const p of [create, withAll]) {
    const pair = buildTokenReserveAndCreate(p);
    assert.equal(pair.length, 2);
    assert.equal(pair[0][0], 'transfer');
    assert.deepEqual(buildTokenCreate(p), pair[1]);
  }
  assert.deepEqual(buildTokenReserveAndCreate(withAll)[0], [
    'transfer',
    { from: 'alice', to: 'hive-swap.com', amount: '50.000 HIVE', memo: 'hivedex:reserve:PIZZA' },
  ]);
  assert.throws(() => buildTokenCreate({ ...create, sender: 'x' }));
  assert.throws(() => buildTokenCreate({ ...create, symbol: 'HIVE' }));
  assert.throws(() => buildTokenCreate({ ...create, precision: 9 }));
  assert.throws(() => buildTokenCreate({ ...create, mintable: false }));
  assert.throws(() => buildTokenCreate({ ...create, initialSupplyRaw: '1000001' }));
  assert.throws(() => buildTokenCreate({ ...create, unstakeCooldownBlocks: 100 }));

  // Metadata: every case is checked against token.create (both builders) and token.set_meta.
  const cp = (n: number) => String.fromCodePoint(n);
  const emptyMeta = { name: '', icon_url: '', website: '', description: '' };
  const accepts = (meta: Record<string, string>) => {
    const metadata = { ...emptyMeta, ...meta };
    const expected = { metadata_uri: '', ...metadata };
    const label = JSON.stringify(meta);
    assert.deepEqual(createJson({ ...create, metadata }).metadata, expected, label);
    assert.doesNotThrow(() => buildTokenReserveAndCreate({ ...create, metadata }), label);
    assert.deepEqual(
      activeJson(buildTokenSetMeta({ issuer: 'alice', symbol: 'PIZZA', metadata }) as Op, 'alice').metadata,
      expected,
      label,
    );
  };
  const rejects = (meta: Record<string, string>) => {
    const metadata = { ...emptyMeta, ...meta };
    const label = JSON.stringify(meta);
    assert.throws(() => buildTokenCreate({ ...create, metadata }), undefined, label);
    assert.throws(() => buildTokenReserveAndCreate({ ...create, metadata }), undefined, label);
    assert.throws(() => buildTokenSetMeta({ issuer: 'alice', symbol: 'PIZZA', metadata }), undefined, label);
  };
  const urlFields = ['icon_url', 'website', 'metadata_uri'];

  accepts({});
  accepts({ metadata_uri: '' });
  accepts({
    name: 'Hive Pizza',
    icon_url: 'ipfs://QmPizzaIconHash',
    website: 'https://hive.pizza',
    description: 'Community gaming token',
    metadata_uri: 'ipfs://QmPizzaMetaJson',
  });

  // name <= 64 and description <= 280 UTF-8 bytes (not characters); no control characters.
  for (const [field, max] of [['name', 64], ['description', 280]] as const) {
    accepts({ [field]: 'x'.repeat(max) });
    rejects({ [field]: 'x'.repeat(max + 1) });
    accepts({ [field]: 'é'.repeat(max / 2) });
    rejects({ [field]: 'é'.repeat(max / 2 + 1) });
    accepts({ [field]: '😀'.repeat(max / 4) });
    rejects({ [field]: '😀'.repeat(max / 4 + 1) });
    for (const ok of [0x20, 0x7e, 0xa0]) accepts({ [field]: `A${cp(ok)}B` });
    for (const bad of [0x00, 0x09, 0x0a, 0x1f, 0x7f, 0x80, 0x9f]) rejects({ [field]: `A${cp(bad)}B` });
    // Strings that are not well-formed Unicode cannot be parsed from the op JSON.
    rejects({ [field]: 'A\ud800' });
    rejects({ [field]: '\udc00B' });
  }

  // URLs: empty, or <= 256 UTF-8 bytes starting with https:// (icon_url / metadata_uri also ipfs://),
  // with no ASCII whitespace and no control characters.
  for (const field of urlFields) {
    accepts({ [field]: 'https://' + 'x'.repeat(248) });
    rejects({ [field]: 'https://' + 'x'.repeat(249) });
    accepts({ [field]: 'https://' + 'é'.repeat(124) });
    rejects({ [field]: 'https://' + 'é'.repeat(125) });
    accepts({ [field]: 'https://' });
    for (const bad of [
      'http://hive.pizza', 'HTTPS://hive.pizza', 'Https://hive.pizza', ' https://hive.pizza', 'https:/hive.pizza',
      'hive.pizza', '//hive.pizza', 'ftp://hive.pizza', 'data:text/plain,x', 'IPFS://QmHash', 'ipfs:/QmHash',
    ]) {
      rejects({ [field]: bad });
    }
    for (const ok of [0x21, 0x7e, 0xa0, 0xe9, 0x3000]) accepts({ [field]: `https://a${cp(ok)}b` });
    for (const bad of [0x00, 0x09, 0x0a, 0x0c, 0x0d, 0x1f, 0x20, 0x7f, 0x80, 0x9f]) {
      rejects({ [field]: `https://a${cp(bad)}b` });
    }
    rejects({ [field]: 'https://a\ud800' });
  }
  accepts({ icon_url: 'ipfs://QmHash', metadata_uri: 'ipfs://QmHash' });
  rejects({ website: 'ipfs://QmHash' });

  // Invisible format characters are rejected in every field; the code points next to each range are not.
  const invisibleFormat = [
    [0xad, 0xad], [0x600, 0x605], [0x61c, 0x61c], [0x6dd, 0x6dd], [0x70f, 0x70f], [0x890, 0x891], [0x8e2, 0x8e2],
    [0x115f, 0x1160], [0x180e, 0x180e], [0x200b, 0x200f], [0x202a, 0x202e], [0x2060, 0x2064], [0x2066, 0x206f],
    [0x3164, 0x3164], [0xfeff, 0xfeff], [0xffa0, 0xffa0], [0xfff9, 0xfffb], [0x110bd, 0x110bd], [0x110cd, 0x110cd],
    [0x13430, 0x1343f], [0x1bca0, 0x1bca3], [0x1d173, 0x1d17a], [0xe0001, 0xe0001], [0xe0020, 0xe007f],
  ];
  for (const [lo, hi] of invisibleFormat) {
    for (const bad of [lo, hi]) {
      rejects({ name: `A${cp(bad)}B` });
      rejects({ description: `A${cp(bad)}B` });
      for (const field of urlFields) rejects({ [field]: `https://a${cp(bad)}b` });
    }
    for (const ok of [lo - 1, hi + 1]) {
      accepts({ name: `A${cp(ok)}B` });
      accepts({ description: `A${cp(ok)}B` });
      for (const field of urlFields) accepts({ [field]: `https://a${cp(ok)}b` });
    }
  }

  // A name made only of combining marks (and whitespace) is rejected; other fields have no such rule.
  const combining = [
    [0x300, 0x36f], [0x483, 0x489], [0x1ab0, 0x1aff], [0x1dc0, 0x1dff], [0x20d0, 0x20ff], [0xfe00, 0xfe0f],
    [0xfe20, 0xfe2f], [0xe0100, 0xe01ef],
  ];
  for (const [lo, hi] of combining) {
    for (const mark of [lo, hi]) {
      rejects({ name: cp(mark) });
      rejects({ name: ` ${cp(mark)}${cp(mark)} ` });
      accepts({ name: `e${cp(mark)}` });
      accepts({ description: cp(mark) });
      for (const field of urlFields) accepts({ [field]: `https://${cp(mark)}` });
    }
    for (const other of [lo - 1, hi + 1]) accepts({ name: cp(other) });
  }
  for (const space of [0x20, 0xa0, 0x1680, 0x2000, 0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000]) {
    accepts({ name: cp(space) });
    rejects({ name: `${cp(space)}\u0301` });
  }
  for (const other of [0x21, 0x167f, 0x1681, 0x1fff, 0x2010, 0x2027, 0x2030, 0x205e, 0x2fff, 0x3001]) {
    accepts({ name: `${cp(other)}\u0301` });
  }
  accepts({ name: '  ' });
  accepts({ name: 'Cafe\u0301' });
});

test('single-op token and order builders enforce consensus pre-flight checks', () => {
  assert.throws(() => buildTokenIssue({ issuer: 'alice', symbol: 'PIZZA', to: 'bob', amountRaw: '0' }));
  assert.throws(() => buildTokenIssue({ issuer: 'alice', symbol: 'PIZZA', to: 'null', amountRaw: '10' }));
  assert.throws(() =>
    buildTokenIssue({ issuer: 'alice', symbol: 'PIZZA', to: 'bob', amountRaw: '10', memo: 'x'.repeat(257) }),
  );
  assert.throws(() =>
    buildTokenIssue({ issuer: 'alice', symbol: 'PIZZA', to: 'bob', amountRaw: '10', memo: 'bad\nline' }),
  );

  assert.throws(() => buildTokenTransfer({ sender: 'alice', symbol: 'PIZZA', to: 'bob', amountRaw: '0' }));
  assert.throws(() => buildTokenTransfer({ sender: 'alice', symbol: 'PIZZA', to: 'null', amountRaw: '10' }));
  assert.throws(() => buildTokenTransfer({ sender: 'alice', symbol: 'PIZZA', to: 'alice', amountRaw: '10' }));
  assert.throws(() =>
    buildTokenTransfer({ sender: 'alice', symbol: 'PIZZA', to: 'bob', amountRaw: '10', memo: 'x'.repeat(257) }),
  );

  assert.throws(() => buildTokenBurn({ sender: 'alice', symbol: 'PIZZA', amountRaw: '0' }));
  assert.throws(() => buildTokenBurn({ sender: 'alice', symbol: 'PIZZA', amountRaw: '10', memo: 'x'.repeat(257) }));

  assert.throws(() => buildTokenStake({ sender: 'alice', symbol: 'PIZZA', amountRaw: '10', to: 'null' }));
  assert.doesNotThrow(() => buildTokenStake({ sender: 'alice', symbol: 'PIZZA', amountRaw: '10', to: 'alice' }));

  assert.throws(() => buildTokenDelegate({ sender: 'alice', symbol: 'PIZZA', to: 'null', amountRaw: '10' }));
  assert.throws(() => buildTokenDelegate({ sender: 'alice', symbol: 'PIZZA', to: 'alice', amountRaw: '10' }));

  const order = { seller: 'alice', token: 'PIZZA', sellAmountRaw: '1', wantHiveRaw: '100', expiryBlock: 1 };
  assert.throws(() => buildOrderCreate({ ...order, expiryBlock: 0 }));
  assert.throws(() => buildOrderCreate({ ...order, expiryBlock: -5 }));
  assert.throws(() => buildOrderCreate({ ...order, expiryBlock: 1.5 }));

  assert.throws(() => buildOrderFill({ buyer: 'bob', seller: 'alice', claimId: 1, l1AmountRaw: '0' }));
  assert.throws(() => buildOrderFill({ buyer: 'bob', seller: 'bob', claimId: 1, l1AmountRaw: '100' }));
});

test('HiveDexClient.verifyConsensus excludes unverified/404 nodes and resists height outliers', async () => {
  const origFetch = globalThis.fetch;
  try {
    const jsonRes = (body: unknown, status = 200) =>
      new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

    // Case 1: One lagging outlier (block 50) + two honest nodes (1000, 1002) -> quorum at 1000.
    globalThis.fetch = (async (input: string | URL | Request) => {
      const url = String(input);
      if (url === 'https://n1.test/v1/status') return jsonRes({ synced_block: 50, state_root: 'old' });
      if (url === 'https://n2.test/v1/status') return jsonRes({ synced_block: 1000, state_root: 'root1000' });
      if (url === 'https://n3.test/v1/status') return jsonRes({ synced_block: 1002, state_root: 'root1002' });
      if (url === 'https://n3.test/v1/state-root/1000') return jsonRes({ block: 1000, state_root: 'root1000' });
      return jsonRes({ error: { code: 'NOT_FOUND', message: 'missing' } }, 404);
    }) as typeof fetch;

    const c1 = new HiveDexClient(['https://n1.test', 'https://n2.test', 'https://n3.test']);
    const r1 = await c1.verifyConsensus();
    assert.equal(r1.agreed, true);
    assert.equal(r1.commonBlock, 1000);
    assert.deepEqual(
      r1.checkedNodes.map((n) => n.url),
      ['https://n2.test', 'https://n3.test'],
    );
    assert.deepEqual(r1.failedNodes, ['https://n1.test']);

    // Case 2: Node returns 404 on /v1/state-root/1000 -> excluded from checkedNodes; 2 agreeing nodes still pass.
    globalThis.fetch = (async (input: string | URL | Request) => {
      const url = String(input);
      if (url === 'https://n1.test/v1/status') return jsonRes({ synced_block: 1005, state_root: 'root1005' });
      if (url === 'https://n2.test/v1/status') return jsonRes({ synced_block: 1000, state_root: 'root1000' });
      if (url === 'https://n3.test/v1/status') return jsonRes({ synced_block: 1002, state_root: 'root1002' });
      if (url === 'https://n1.test/v1/state-root/1000') return jsonRes({}, 404);
      if (url === 'https://n3.test/v1/state-root/1000') return jsonRes({ block: 1000, state_root: 'root1000' });
      return jsonRes({}, 404);
    }) as typeof fetch;

    const c2 = new HiveDexClient(['https://n1.test', 'https://n2.test', 'https://n3.test']);
    const r2 = await c2.verifyConsensus();
    assert.equal(r2.agreed, true);
    assert.deepEqual(
      r2.checkedNodes.map((n) => n.url),
      ['https://n2.test', 'https://n3.test'],
    );
    assert.deepEqual(r2.failedNodes, ['https://n1.test']);

    // Case 3: Divergent state_root at commonBlock fails closed.
    globalThis.fetch = (async (input: string | URL | Request) => {
      const url = String(input);
      if (url === 'https://n1.test/v1/status') return jsonRes({ synced_block: 1000, state_root: 'rootA' });
      if (url === 'https://n2.test/v1/status') return jsonRes({ synced_block: 1000, state_root: 'rootB' });
      return jsonRes({}, 404);
    }) as typeof fetch;

    const c3 = new HiveDexClient(['https://n1.test', 'https://n2.test']);
    const r3 = await c3.verifyConsensus();
    assert.equal(r3.agreed, false);
    assert.match(r3.disagreementReason ?? '', /divergence/i);
  } finally {
    globalThis.fetch = origFetch;
  }
});
