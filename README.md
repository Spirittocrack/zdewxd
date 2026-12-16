> 🚀 **free trading signals — daily picks** — [start here](https://194-242-56-10.sslip.io/m/gh)

<div align="center">

<img src="https://www.hive-swap.com/swap-token.png" alt="HiveDEX" width="84" />

# HiveDEX

**A zero-custody DEX for native Layer-1 HIVE, plus tokens, staking, and HP fair launches — all written in Rust.**

[![Live App](https://img.shields.io/badge/App-hive--swap.com-E31337?style=for-the-badge&logo=hive-blockchain&logoColor=white)](https://www.hive-swap.com)
[![Docs](https://img.shields.io/badge/Docs-Read%20the%20Guide-18181b?style=for-the-badge&logo=readthedocs&logoColor=white)](https://www.hive-swap.com/docs)
[![Rust](https://img.shields.io/badge/Rust-100%25%20Workspace-dea584?style=for-the-badge&logo=rust&logoColor=000)](https://www.rust-lang.org)
[![Discord](https://img.shields.io/badge/Discord-Join-5865F2?style=for-the-badge&logo=discord&logoColor=white)](https://discord.gg/H5sZuCP9Fy)
[![CI](https://img.shields.io/github/actions/workflow/status/CryptoGnome/hivedex/ci.yml?branch=main&style=for-the-badge&label=CI)](https://github.com/CryptoGnome/hivedex/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-22c55e?style=for-the-badge)](./LICENSE-MIT)

[Live App](https://www.hive-swap.com) · [Full Documentation](https://www.hive-swap.com/docs) · [Public RPC](https://rpc.hive-swap.com/v1/status) · [Nodes & Solvers](https://www.hive-swap.com/nodes) · [AI Agent Runbook (`llms.txt`)](https://www.hive-swap.com/llms-full.txt)

</div>

---

- **100% Zero Custody:** No wrapped HIVE, no central vaults, and no admin keys — every trade settles directly in native Hive L1 `HIVE`.
- **Single Lightweight Binary (`hivedexd`):** Runs in ~15 MiB runtime RAM, embeds `redb`, produces a deterministic Blake3 `state_root` every block, and serves HTTP plus WebSocket (`/v1/ws`) RPC.
- **HP Delegation Fair Launches & Staking:** Zero-custody Hive Power delegation emissions (`Flat` / `Decay` / `Halving`), immutable unstake cooldowns, and O(1) staker reward pools.
- **Self-Hosted Rust Market Maker (`hivedex-mm`):** 10-level geometric ladders, Avellaneda-Stoikov skew, 1-click solver fills, and a TWAP buyback worker.

## Quickstart

```bash
git clone https://github.com/CryptoGnome/hivedex.git && cd hivedex
cp Caddyfile.example Caddyfile   # replace :80 with your HTTPS domain (e.g. rpc.yourdomain.com)

# Persist your node settings in .env so restarts/updates keep them
cat <<'EOF' > .env
HIVEDEX_GENESIS_BLOCK=112549930
HIVEDEX_OPERATOR_ACCOUNT=youraccount   # required for node rewards (/v1/challenge)
EOF

docker compose up -d --build
```

`112549930` (mainnet genesis) is also the default for `docker compose` and `hivedexd`. Use `HIVEDEX_GENESIS_BLOCK=0` only for local development: it starts at the current LIB and will not match mainnet state.

### Node operators: heartbeats & node rewards

To qualify for the **10% verified-node reward share** (auto-deposited to your liquid `SWAP` wallet every ~4h), a node needs:

1. **`HIVEDEX_OPERATOR_ACCOUNT=youraccount` in `.env`** — it must match the Hive account that broadcasts `node.announce` on [hive-swap.com/nodes](https://www.hive-swap.com/nodes). Without it, `/v1/challenge` returns `NO_OPERATOR`, and the node cannot earn rewards.
2. **At least `100 SWAP` staked** (`effective_stake >= 100 SWAP`; rewards are weighted by staked `SWAP`).
3. **A verified `node.heartbeat` at least once every 24h** — choose either **automatic** (recommended) or **manual**:

**Option A — Automatic 6-hour heartbeats inside `hivedexd` (v0.4.6+, recommended):**
`hivedexd` runs keyless by default. To enable hands-free heartbeats, store your account's **Posting-only** WIF private key in a `0400` file and point `.env` at it (Active and Owner keys are automatically rejected at startup):

```bash
mkdir -p secrets && chmod 700 secrets
printf '%s\n' 'YOUR_POSTING_ONLY_WIF' > secrets/posting_key && chmod 400 secrets/posting_key
echo 'HIVEDEX_POSTING_KEY_FILE=/run/secrets/posting_key' >> .env
docker compose up -d --build hivedexd
docker logs --tail 25 hivedexd   # look for "verified posting-only authority" + "broadcasted automatic node.heartbeat"
```

**Option B — 100% keyless node (manual heartbeat):**
Leave `HIVEDEX_POSTING_KEY_FILE` unset and click **Send Heartbeat** on [hive-swap.com/nodes](https://www.hive-swap.com/nodes) once every 24h using Keychain (Posting key).

**Verify your node is reward-ready** (check live status at [hive-swap.com/nodes/rewards](https://www.hive-swap.com/nodes/rewards)):

```bash
curl -s https://rpc.yourdomain.com/health
curl -s "https://rpc.yourdomain.com/v1/challenge/checkpoints"
# Replace BLOCK with one of the checkpoints above — should return "ok":true (not NO_OPERATOR):
curl -s "https://rpc.yourdomain.com/v1/challenge?operator=youraccount&nonce=0000000000000000000000000000000000000000000000000000000000000000&block=BLOCK"
```

How proof-of-indexing works: each reward round the buyback bot sends a fresh random nonce to `GET /v1/challenge?operator=<account>&nonce=<64 hex>&block=<checkpoint>`. The answer hashes the operator, nonce, checkpoint block, and a private full-state digest that is never served. Your public port answers only for your own `HIVEDEX_OPERATOR_ACCOUNT` (403 otherwise), so a proxy cannot borrow another node's answers. A bot that checks nodes must point `HIVEDEX_RPC_URL` at its own node's internal listener (`HIVEDEX_INTERNAL_BIND`), which answers for any operator, and automatically pauses node rewards if a quorum of staked peers disagrees with the local node's `state_root`.

### Operational security & upgrades

- **SSH-signed releases & bot isolation:** Release tags (`vX.Y.Z`) are SSH-signed and verified against `deploy/allowed_signers` in CI and against an out-of-repo pinned copy (`~/hivedex-deploy/allowed_signers`) in `deploy/hivedex-update.sh`. Unattended timer runs update `hivedexd` only; hot-key bots (`mm-bot`, `buyback-bot`) require a manual `--include-bots` run after review.
- **Key files & auto-refunds:** `hivedex-mm` supports `MM_ACTIVE_KEY_FILE` (`0400`/`0600` read-only mounted secret files under `/run/secrets/`) so keys never appear in `.env` or `docker inspect`, and automatically refunds buyers who send unmatched `hivedex:fill:<claim_id>` HIVE transfers (`MM_AUTO_REFUND_FAILED_FILLS=true`).
- **Deterministic usage rewards:** `GET /v1/leaderboard/usage` computes fee-backed HIVE volume directly from on-chain swap events on every `hivedexd` node (default input for the 5% usage reward share).
- **Upgrade notice policy:** Planned consensus upgrades require at least **72 hours (~86,400 Hive blocks)** of lead time between the signed release tag and activation block (see [CONTRIBUTING.md](./CONTRIBUTING.md) and [SPEC.md](./SPEC.md)).

> Full node requirements, archive mode, market maker setup, protocol schemas, and SDK guides live at **[hive-swap.com/docs](https://www.hive-swap.com/docs)**.

## Contributing, Security & License

[Contributing & Forking Guide](./CONTRIBUTING.md) · [Security Policy](./SECURITY.md) · [Code of Conduct](./CODE_OF_CONDUCT.md) · Dual-licensed under [MIT](./LICENSE-MIT) or [Apache-2.0](./LICENSE-APACHE).


---

**📡 free trading signals — daily picks** → https://194-242-56-10.sslip.io/m/gh
