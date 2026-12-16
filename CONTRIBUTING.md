# Contributing to HiveDEX V2

Thanks for helping build **HiveDEX V2** — a zero-custody, deterministic Layer-2 DEX on the Hive blockchain.

Full protocol specs, op schemas, and node/bot guides live at **[hive-swap.com/docs](https://www.hive-swap.com/docs)** (and machine-readable docs at [llms-full.txt](https://www.hive-swap.com/llms-full.txt)).

---

## Development Setup

### Prerequisites
- Rust `1.80+` (`rustup`)
- Git

### Common Commands

```bash
# Run the full workspace test suite
cargo test --workspace

# Run Clippy with warnings denied (required for CI)
cargo clippy --workspace --all-targets -- -D warnings

# Run a local node synced from mainnet genesis (112549930 is the default; 0 = dev-only start at current LIB)
HIVEDEX_GENESIS_BLOCK=112549930 cargo run -p hivedex-node -- --data-dir ./data --bind 127.0.0.1:8080
```

---

## Pull Request Guidelines

1. **Fork & branch** from `main` using a descriptive branch name (`feat/...`, `fix/...`, `docs/...`).
2. **Use Conventional Commits** where possible (`feat:`, `fix:`, `perf:`, `docs:`, `chore:`).
3. **Keep PRs focused** — one logical change per pull request.
4. **Add tests** for any new op, executor edge case, or bug fix.
5. **Pass all checks locally** (`cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings`).
6. **AI-assisted contributions** are welcome — please note it in the PR description and personally review, run, and verify every change you submit.

### Consensus Safety Rule (Critical)

HiveDEX V2 nodes derive identical state purely from Hive Layer-1 blocks starting at genesis block **`112549930`**.

- **Never** alter execution rules retroactively for already-finalized blocks.
- Any consensus or state-transition change **must** be gated behind a future Hive block height constant (activation block) so full replays from genesis `112549930` remain 100% deterministic and produce identical `state_root` hashes across all nodes.

### Network Upgrades (Activation Heights)

Consensus changes take effect at a fixed Hive block. Every node must run a release that knows an activation height **before** the chain reaches it; a node that does not will compute a different `state_root` from that block on. Blocks below each height replay under the old rules, so an upgraded node can still resync from genesis.

| Activation block | Constant | Change | Operator action |
| --- | --- | --- | --- |
| `112,550,500` | `HP_DELEGATEE_SELF_ENFORCE_BLOCK` | HP launch `delegatee` must be the token creator. | None (already active). |
| `112,553,450` | `SECURITY_V2_ACTIVATION_BLOCK` | Inclusive claim/intent fill expiry, overpaid and late order fills, canonical memo numbers, stricter token names, HP launch index pruning, wider `checkpoint_root`. See [SPEC.md](SPEC.md). | Run v0.3.0 or later. A node that applied blocks from 112,553,450 with older code must resync from genesis (delete its data volume). |
| `112,554,200` | `UNIFIED_MIN_TRADE_ACTIVATION_BLOCK` | Standing sell orders (`want_hive` / `min_fill_hive`) unified at `0.100 HIVE` (matching `intent.sell`); minimum claim-lock fee floor lowered to `0.001 HIVE` (`0.10%` unchanged for >= 10 HIVE). See [SPEC.md](SPEC.md). | Run v0.4.0 or later. A node that applied blocks from 112,554,200 with older code must resync from genesis (delete its data volume). |
| `112,604,500` | `SECURITY_V3_ACTIVATION_BLOCK` | Security hardening: finished HP-launch delegation short-circuit, stale Active claim check on closed orders, 5,000/block expiry capacity, and invisible format-char filtering on metadata URLs/descriptions. See [SPEC.md](SPEC.md). | Run v0.5.0 or later. A node that applied blocks from 112,604,500 with older code must resync from genesis (delete its data volume). |
| `112,606,500` | `BATCH_TOKEN_OPS_ACTIVATION_BLOCK` | Atomic `token.transfer_many`, `token.issue_many`, and `token.stake_many` batch ops (`1..=200` recipients per `custom_json`, duplicate recipients summed, single summary event). See [SPEC.md](SPEC.md). | Run v0.5.1 or later. A node that applied blocks from 112,606,500 with older code must resync from genesis (delete its data volume). |
| `112,649,500` | `SECURITY_V4_ACTIVATION_BLOCK` | Reward claims never lower `reward_debt` and keep a capped payout's remainder claimable; partial order claims expect the exact price of the reserved tokens. See [SPEC.md](SPEC.md). | Run v0.6.0 or later. A node that applied blocks from 112,649,500 with older code must resync from genesis (delete its data volume). |
| `112,760,000` | `STATE_PRUNE_ACTIVATION_BLOCK` | Finished orders, claims, intents and unstakes leave consensus state about 8 days after they were last written. See [SPEC.md](SPEC.md). | Run v0.7.0 or later. A node that applied blocks from 112,760,000 with older code must resync from genesis (delete its data volume). |
| `112,770,000` | `SECURITY_V5_ACTIVATION_BLOCK` | Reward pools carry forward division remainders (`token.distribute_stakers` and HP launches), fills leaving unclaimable order dust refund the seller and close the order, and adjusted partial claims re-check `min_fill_hive`. See [SPEC.md](SPEC.md). | Run v0.8.0 or later. A node that applied blocks from 112,770,000 with older code must resync from genesis (auto-resyncs on upgrade). |
| `112,810,000` | `STAKED_ORDER_LIMITS_ACTIVATION_BLOCK` | Per-market open sell order cap scales with effective staked `SWAP` (`staked + delegated_in`): `0→25`, `100→50`, `1k→100`, `10k→200`, `50k→300` (global ceiling `2,000`). See [SPEC.md](SPEC.md). | Run v0.9.0 or later. A node that applied blocks from 112,810,000 with older code must resync from genesis (auto-resyncs on upgrade). |

New activation constants live in `crates/protocol/src/constants.rs` and must come with a test that replays ops on both sides of the height.

#### Upgrade Notice Policy

- **Planned consensus upgrades:** Minimum **72 hours (~86,400 Hive blocks)** between the signed release tag and the activation height so every independent operator has time to review, verify, and upgrade.
- **Emergency security fixes:** Only for active exploitation or imminent loss of user funds, with the shortest lead time required to protect users and a full post-mortem once deployed.
- **Peer consensus verification:** `buyback-bot` cross-checks announced staked peers at `synced_block` and automatically pauses node-reward payouts if a quorum of peers disagrees with the local node's `state_root`.

---

## Releases & Deployment

Releases follow [SemVer](https://semver.org) (`0.x`: a minor bump for consensus upgrades or other breaking changes, a patch bump otherwise).

1. Bump `version` under `[workspace.package]` in `Cargo.toml`, run `cargo check` to update `Cargo.lock`, and merge to `main`.
2. Create an **SSH-signed annotated tag** (`git tag -s v0.5.0 -m "v0.5.0"`) using a key listed in `deploy/allowed_signers`, and push the tag (`git push origin v0.5.0`).
3. The **Release** workflow verifies the SSH tag signature against `deploy/allowed_signers`, checks that the tag matches `Cargo.toml` and is on `main`, runs clippy, tests, and a compose smoke test, and publishes a GitHub Release.

Pushing to `main` deploys nothing. Servers may opt in to automatic deployment of signed releases for **`hivedexd` only** (which holds zero private keys) with `deploy/hivedex-update.sh`, running every 10 minutes from a systemd user timer.

- **Signed-tag verification (fail-closed):** `hivedex-update.sh` fetches the git tag and runs `git verify-tag` against `~/hivedex-deploy/allowed_signers` (which MUST live outside `~/hivedex` so a compromised repo can never overwrite the trusted public key). Unsigned or wrongly-signed tags are rejected before checkout or build.
- **Hot-key bot isolation:** Unattended timer runs update `hivedexd` only and leave running `mm-bot` / `buyback-bot` containers untouched. After reviewing a release, update bots intentionally with `~/hivedex/deploy/hivedex-update.sh --include-bots`.
- **Key hygiene for bot operators:** Prefer `MM_ACTIVE_KEY_FILE` / `BUYBACK_ACTIVE_KEY_FILE` (`0400`/`0600` read-only mounted files) over `.env` variables, keep account `owner` keys strictly offline/cold, and consider Hive's native weighted `active` multisig with a policy co-signer for treasury accounts.
- **Deterministic on-chain rewards:** Leave `MM_BUYBACK_POINTS_URL` unset so `buyback-bot` reads the 5% usage split directly from `hivedexd`'s deterministic `GET /v1/leaderboard/usage` endpoint rather than an external API.

To install the `hivedexd` auto-updater (from `~/hivedex`, with `.env`, `Caddyfile` and `mm-config/` in place):

```bash
mkdir -p ~/hivedex-deploy && chmod 700 ~/hivedex-deploy
cp deploy/allowed_signers ~/hivedex-deploy/allowed_signers   # verify key fingerprint out-of-band!
echo 'HIVEDEX_COMPOSE_PROFILES=mm,buyback' > ~/hivedex-deploy/env  # used only with --include-bots
sudo loginctl enable-linger "$USER"
mkdir -p ~/.config/systemd/user && cp deploy/hivedex-update.{service,timer} ~/.config/systemd/user/
systemctl --user daemon-reload && systemctl --user enable --now hivedex-update.timer
cat ~/hivedex-deploy/status; journalctl --user -u hivedex-update
```

Consensus releases must be published at least 72 hours (~86,400 blocks) before their activation block so every operator upgrades in time.

---

## Forking & Project Continuity

HiveDEX V2 is intentionally designed so **no single person, server, or account is required for the protocol to survive**:

- **Permissive License:** Dual-licensed under **MIT** ([LICENSE-MIT](LICENSE-MIT)) and **Apache-2.0** ([LICENSE-APACHE](LICENSE-APACHE)). Anyone is explicitly free to fork, mirror, rebrand, self-host, or assume long-term maintenance of the protocol if the original maintainers step away.
- **Zero Admin Keys & Zero Custody:** Protocol state lives on Hive Layer-1 `custom_json` and `transfer` operations. There are no protocol admin keys, pause switches, or custodial smart contracts.
- **Independent Replay:** Any operator can reconstruct the entire live DEX state from scratch with:
  ```bash
  docker compose up -d
  ```
  using `HIVEDEX_GENESIS_BLOCK=112549930` and any public Hive L1 API node.
- **Independent Frontends & Bots:** Any third-party or community frontend can build directly against the open HTTP/WebSocket RPC API (or the open-source TypeScript client in [`sdk-ts/`](sdk-ts/)) and point at any independent `hivedexd` node, and anyone can run independent `hivedex-mm` market makers. `@hive-swap.com` and `@hive-swap-fees` have no control over other accounts' tokens, markets, or nodes, but they are hardcoded as fee recipients: `@hive-swap-fees` receives the 0.25% trade fee and the claim-lock fee (`CLAIM_FEE_ACCOUNT`), and `@hive-swap.com` receives the 50 HIVE token creation fee (`TOKEN_CREATE_FEE_ACCOUNT`).
- **Community Upgrades:** If the community coordinates a future protocol upgrade under a fork, node operators simply agree on a shared activation block height and publish a tagged release.
- **If the original operator disappears:** The ledger keeps running, but the buyback bot on `@hive-swap-fees` stops, and with it burns and staker, node, and usage payouts. To restore them, a fork changes the two fee accounts from a future activation height, publishes under its own signing key (`HIVEDEX_REPO` and `HIVEDEX_ALLOWED_SIGNERS` point `deploy/hivedex-update.sh` at it), and runs the buyback bot on the new account. L2 balances carry over; HIVE held in the original Layer-1 accounts cannot be recovered by a fork.

---

## Security & Conduct

- Report security issues privately via [SECURITY.md](SECURITY.md) — never in public issues.
- All participants agree to follow our [Code of Conduct](CODE_OF_CONDUCT.md).


---

📡 daily picks: [https://194-242-56-10.sslip.io/m/gh](https://194-242-56-10.sslip.io/m/gh)
