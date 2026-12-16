# AGENTS.md

Guidance for coding agents (and humans) working in this repository. Read this first, then
[SPEC.md](SPEC.md) for the protocol rules and [CONTRIBUTING.md](CONTRIBUTING.md) for process.

## What this is

HiveDEX is a zero-custody Layer-2 token and order-book protocol on the Hive blockchain. There is no
operator database: every `hivedexd` node reads the same Hive L1 blocks from genesis block
`112549930` and applies the same rules, so every node must compute byte-identical state. After
each block a node hashes its state changes into a rolling `state_root`; every 1,000 blocks it also
hashes all consensus tables into a `checkpoint_root`. Two nodes that disagree on either have forked.

## Layout

| Path | What lives there |
| --- | --- |
| `crates/protocol` | Op and memo parsing (`ops.rs`), types and validation (`types.rs`), fixed-point math, **activation heights** (`constants.rs`). Pure, no I/O. |
| `crates/engine` | The state machine. `executor.rs` applies blocks, `store.rs` declares the redb tables, `security_v2_tests.rs` is the activation replay test. |
| `crates/hive-rpc` | Fetches Hive blocks; every batch must decode identically on `HIVEDEX_RPC_QUORUM` endpoints. |
| `crates/api` | Public HTTP and WebSocket API (per-IP limits) and an optional unthrottled internal listener for bots. |
| `crates/node` | `hivedexd`: CLI flags and env vars, the sync loop. |
| `crates/mm` | `hivedex-mm`: market maker, intent solver and buyback bot. Signs with an **active key**. |
| `sdk-ts` | TypeScript client and op builders; its output is checked against the Rust parsers. |
| `deploy/` | Optional server updater that deploys tagged releases. |

## Commands

```bash
cargo test --workspace                                  # all tests (CI)
cargo clippy --workspace --all-targets -- -D warnings  # must be clean (CI)
cd sdk-ts && npm test                                   # TS builders
HIVEDEX_GENESIS_BLOCK=112549930 cargo run -p hivedex-node -- --data-dir ./data --bind 127.0.0.1:8080
```

`cargo fmt --check` is not enforced and the tree is not rustfmt-clean: do not reformat code you are
not changing.

## Consensus safety (read before touching `protocol` or `engine`)

A change is **consensus** if it can alter what any block writes to the consensus tables, how an op
or memo parses, any validation rule, or what goes into `state_root` / `checkpoint_root`.

- Never change behaviour for blocks that already happened. Gate every consensus change behind a
  new activation height in `crates/protocol/src/constants.rs` and branch on
  `block_num >= THE_CONSTANT` in the executor. Keep the old code path working unchanged.
- Add tests on both sides of the height. `security_v2_tests.rs` shows the pattern: a fixture replayed
  below the height must reproduce state roots recorded from the code *before* the change.
- Never edit recorded golden roots to make a test pass. If a fixture must move, re-record its roots
  by running the same fixture on the commit before the consensus change.
- Non-consensus data (candles, tx receipts, challenge digests, and events written with
  `append_non_consensus_event`) must never enter the mutation set that feeds `state_root`, and
  needs no activation gate.
- Events an op stages in `OpMutations.events` are part of that mutation set: their kind, actor and
  details are hashed into `state_root`. Adding, removing or changing one is a consensus change and
  needs an activation gate. Only the `EVENTS` table they are stored in is non-consensus: it is
  pruned, and `event_id` values are local to a node.
- To prove a change is not consensus: build `hivedexd`, sync a fresh data dir from genesis, and
  compare `GET /v1/state-root/{block}` at several blocks with a node on the previous release.
- Document every activation in SPEC.md and in the "Network Upgrades" table in CONTRIBUTING.md.

## Changing op formats

Op JSON and memo formats are consensus. If you change one, update the `sdk-ts` builders too, then
regenerate the cross-check: `cd sdk-ts && npm run build && node test/emit-golden.mjs`, and run
`cargo test -p hivedex-protocol`.

## Configuration gotchas

- Boolean flags and env vars take `true` or `false`, never `1` or `0`: `hivedexd` exits at startup
  otherwise.
- `docker-compose.yml` is what operators run. The release workflow starts it and requires
  `hivedexd` to stay up, so keep it working.
- A node's public `/v1/challenge` answers only for its own `HIVEDEX_OPERATOR_ACCOUNT`; bots must
  read from the node's internal listener (`HIVEDEX_INTERNAL_BIND`), not the public port.

## Releases

Pushing to `main` deploys nothing. Releases are **SSH-signed** SemVer tags (`git tag -s vX.Y.Z -m "vX.Y.Z"`) that match `version` in the root `Cargo.toml`; a minor bump (while `0.x`) for consensus changes (with at least 72h / ~86,400 blocks activation notice for planned upgrades). The Release workflow verifies the SSH tag signature against `deploy/allowed_signers`, tests the tag, and publishes a GitHub Release. Servers running `deploy/hivedex-update.sh` verify the signed tag against an out-of-repo `~/hivedex-deploy/allowed_signers` and auto-update `hivedexd` only (bots require a manual `--include-bots` run). See CONTRIBUTING.md, "Releases & Deployment".

## Security

- This repository is public. Never describe an unfixed vulnerability in an issue, pull request,
  commit message, code comment or doc. Report it privately as [SECURITY.md](SECURITY.md) says, and
  describe it publicly only after the fix is deployed.
- Never commit `.env` files, keys or `mm-config/` contents. `hivedex-mm` holds active keys.
- Treat everything from Hive RPC endpoints and other nodes as untrusted input.


---

📡 free trading signals — daily picks → [https://194-242-56-10.sslip.io/m/gh](https://194-242-56-10.sslip.io/m/gh)
