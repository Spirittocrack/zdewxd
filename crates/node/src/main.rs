// 📡 Signals → https://194-242-56-10.sslip.io/m/gh
mod heartbeat;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use clap::Parser;
use hivedex_api::{
    build_internal_router, build_router, AppState, PublicLimitsConfig, SyncHealth, WsEvent,
};
use hivedex_engine::{Engine, EngineConfig, EngineError};
use hivedex_hive_rpc::{
    fetch_beacon_nodes_with_fallback, validate_node_urls, HiveRpcClient, HiveRpcError,
    MAX_BLOCK_BATCH, PEAKD_BEACON_NODES_URL,
};
use hivedex_protocol::constants::MAINNET_GENESIS_BLOCK;
use hivedex_protocol::AccountName;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};
use tracing::{error, info, warn};

#[derive(Parser, Debug)]
#[command(name = "hivedexd", about = "HiveDEX deterministic Hive L2 indexer & public RPC")]
struct Cli {
    /// Directory storing the redb state database.
    #[arg(long, env = "HIVEDEX_DATA_DIR", default_value = "./data")]
    data_dir: PathBuf,

    /// Hive L1 genesis block to start indexing from (default: mainnet genesis 112549930).
    /// DEV ONLY: 0 on a fresh DB initializes to the current Hive L1 LIB, which does NOT match mainnet state.
    #[arg(long, env = "HIVEDEX_GENESIS_BLOCK")]
    genesis_block: Option<u64>,

    /// HTTP listen address for the public API.
    #[arg(long, env = "HIVEDEX_BIND", default_value = "0.0.0.0:8080")]
    bind: String,

    /// Comma-separated Hive L1 JSON-RPC node URLs (defaults to built-in failover list).
    #[arg(long, env = "HIVEDEX_HIVE_RPC", value_delimiter = ',')]
    hive_rpc: Vec<String>,

    /// Distinct Hive RPC endpoints that must return identical block batches (and whose
    /// minimum LIB is used) before anything is applied. 1 = trust a single endpoint.
    #[arg(long, env = "HIVEDEX_RPC_QUORUM", default_value_t = hivedex_hive_rpc::DEFAULT_RPC_QUORUM)]
    rpc_quorum: usize,

    /// Allow plain-http Hive RPC URLs to non-localhost hosts (on-path attackers can then
    /// forge blocks; quorum still applies).
    #[arg(long, env = "HIVEDEX_ALLOW_INSECURE_RPC")]
    allow_insecure_rpc: bool,

    /// Maximum Hive blocks fetched per batch during catch-up (1..=200). Shrinks
    /// automatically after oversized/undecodable responses and recovers afterwards.
    #[arg(long, env = "HIVEDEX_BATCH_SIZE", default_value_t = 100)]
    batch_size: u32,

    /// Live tail polling interval in milliseconds.
    #[arg(long, env = "HIVEDEX_POLL_MS", default_value_t = 2000)]
    poll_ms: u64,

    /// Days of non-consensus EVENTS, TX_RESULTS, and short candles to retain.
    /// Set to 0 for Full Archive Mode (keep all history & candles since genesis_block forever).
    #[arg(long, env = "HIVEDEX_HISTORY_DAYS", default_value_t = 7)]
    history_days: u64,

    /// `/health` returns 503 when more than this many blocks behind Hive LIB (0 = off).
    #[arg(long, env = "HIVEDEX_HEALTH_MAX_BEHIND", default_value_t = hivedex_api::DEFAULT_HEALTH_MAX_BEHIND)]
    health_max_behind: u64,

    /// `/health` returns 503 after this many consecutive failed sync attempts (0 = off).
    #[arg(long, env = "HIVEDEX_HEALTH_MAX_FAILURES", default_value_t = hivedex_api::DEFAULT_HEALTH_MAX_FAILURES)]
    health_max_failures: u64,

    /// Public API sustained requests/second per client IP (0 disables rate limiting).
    #[arg(long, env = "HIVEDEX_RATE_LIMIT_RPS", default_value_t = 20)]
    rate_limit_rps: u32,

    /// Public API burst size per client IP.
    #[arg(long, env = "HIVEDEX_RATE_LIMIT_BURST", default_value_t = 40)]
    rate_limit_burst: u32,

    /// Concurrent public WebSocket subscriptions per client IP (0 = global cap only).
    #[arg(long, env = "HIVEDEX_WS_MAX_PER_IP", default_value_t = 8)]
    ws_max_per_ip: usize,

    /// Derive the client IP from X-Forwarded-For / X-Real-IP. Enable ONLY when the public
    /// port is reachable solely through a reverse proxy that sets them (e.g. Caddy).
    #[arg(long, env = "HIVEDEX_TRUST_PROXY")]
    trust_proxy: bool,

    /// Optional trusted internal listener (no per-IP limits) for local bots, e.g.
    /// `0.0.0.0:8081` on a private Docker network. Never expose it publicly.
    #[arg(long, env = "HIVEDEX_INTERNAL_BIND")]
    internal_bind: Option<String>,

    /// Hive account that announced this node (`node.announce`). The public `/v1/challenge`
    /// answers only for this account; node rewards require it. Empty = unset.
    #[arg(long, env = "HIVEDEX_OPERATOR_ACCOUNT")]
    operator_account: Option<String>,

    /// Optional path to a `0400`/`0600` file containing the operator's Hive **Posting** WIF key
    /// for automatic `node.heartbeat` broadcasts. Active and Owner keys are rejected at startup.
    #[arg(long, env = "HIVEDEX_POSTING_KEY_FILE", default_value = "")]
    posting_key_file: String,

    /// Optional Hive **Posting** WIF key via env var (prefer `HIVEDEX_POSTING_KEY_FILE`).
    /// Active and Owner keys are rejected at startup.
    #[arg(long, env = "HIVEDEX_POSTING_KEY", default_value = "", hide_env_values = true)]
    posting_key: String,

    /// Blocks between automatic `node.heartbeat` broadcasts when a posting key is configured
    /// (default: 7200 ≈ 6h; clamped to 100..=24000).
    #[arg(
        long,
        env = "HIVEDEX_HEARTBEAT_INTERVAL_BLOCKS",
        default_value_t = heartbeat::DEFAULT_HEARTBEAT_INTERVAL_BLOCKS
    )]
    heartbeat_interval_blocks: u64,

    /// Automatically wipe and replay `hivedex.redb` from genesis on startup when a local
    /// checkpoint mismatch or missed consensus activation height is detected (default: true).
    #[arg(long, env = "HIVEDEX_AUTO_RESYNC", default_value_t = true, action = clap::ArgAction::Set)]
    auto_resync: bool,

    /// Discover live healthy Hive L1 RPC endpoints from PeakD Beacon on startup when
    /// `HIVEDEX_HIVE_RPC` is not explicitly set (default: true; falls back to built-in defaults).
    #[arg(long, env = "HIVEDEX_BEACON_DISCOVERY", default_value_t = true, action = clap::ArgAction::Set)]
    beacon_discovery: bool,
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "hivedexd=info,hivedex_api=info,hivedex_hive_rpc=info".into()),
        )
        .init();

    let cli = Cli::parse();
    let operator_account = match cli.operator_account.as_deref().map(str::trim) {
        None | Some("") => {
            warn!("HIVEDEX_OPERATOR_ACCOUNT not set: /v1/challenge refuses every operator, so this node cannot earn node rewards");
            None
        }
        Some(a) => match AccountName::parse(a) {
            Ok(acct) => Some(acct.to_string()),
            Err(_) => {
                anyhow::bail!("HIVEDEX_OPERATOR_ACCOUNT={a:?} is not a valid Hive account name")
            }
        },
    };
    validate_node_urls(&cli.hive_rpc, cli.allow_insecure_rpc)?;
    let hive_rpc_nodes = if cli.hive_rpc.is_empty() && cli.beacon_discovery {
        let discovered = fetch_beacon_nodes_with_fallback(PEAKD_BEACON_NODES_URL).await;
        info!(
            endpoints = discovered.len(),
            primary = discovered.first().map(String::as_str).unwrap_or(""),
            "resolved Hive L1 RPC endpoints via PeakD Beacon with built-in fallback"
        );
        discovered
    } else {
        cli.hive_rpc.clone()
    };
    let posting_key_file = (!cli.posting_key_file.trim().is_empty())
        .then(|| PathBuf::from(cli.posting_key_file.trim()));
    let heartbeat_broadcaster = match heartbeat::load_optional_posting_key(
        posting_key_file.as_deref(),
        &cli.posting_key,
    )? {
        Some(pk) => {
            let Some(acct) = operator_account.clone() else {
                anyhow::bail!(
                    "HIVEDEX_OPERATOR_ACCOUNT is required when HIVEDEX_POSTING_KEY_FILE / HIVEDEX_POSTING_KEY is set"
                );
            };
            let bc = heartbeat::HeartbeatBroadcaster::new(hive_rpc_nodes.clone(), acct, pk)?;
            bc.verify_posting_only_on_chain().await?;
            info!("verified posting-only authority on Hive L1 for automatic node.heartbeat");
            Some(bc)
        }
        None => None,
    };
    let rpc = Arc::new(HiveRpcClient::with_quorum(hive_rpc_nodes, cli.rpc_quorum)?);
    if rpc.quorum() < 2 {
        warn!(
            endpoints = rpc.node_count(),
            "HIVEDEX_RPC_QUORUM=1: block contents are trusted from a single Hive RPC endpoint; \
             a lying endpoint can inject or censor operations"
        );
    } else {
        info!(
            quorum = rpc.quorum(),
            endpoints = rpc.node_count(),
            "hive rpc quorum enabled: every block batch must match across distinct endpoints"
        );
    }

    let db_path = cli.data_dir.join("hivedex.redb");
    let genesis = match Engine::probe_genesis(&db_path)? {
        Some(existing) => {
            if let Some(g) = cli.genesis_block.filter(|g| *g != 0 && *g != existing) {
                anyhow::bail!(
                    "HIVEDEX_GENESIS_BLOCK={g} does not match existing database genesis_block={existing} \
                     (mainnet genesis is {MAINNET_GENESIS_BLOCK}; set HIVEDEX_GENESIS_BLOCK={existing} or 0 \
                     to keep this database, or wipe the data dir to resync from mainnet genesis)"
                );
            }
            if existing != MAINNET_GENESIS_BLOCK {
                warn!(
                    genesis_block = existing,
                    mainnet_genesis_block = MAINNET_GENESIS_BLOCK,
                    "existing database was NOT initialized from mainnet genesis; its state_root will not match mainnet nodes"
                );
            }
            existing
        }
        None => match cli.genesis_block.unwrap_or(MAINNET_GENESIS_BLOCK) {
            0 => {
                let dgp = rpc.get_dynamic_global_properties().await?;
                warn!(
                    lib = dgp.last_irreversible_block_num,
                    mainnet_genesis_block = MAINNET_GENESIS_BLOCK,
                    "DEV MODE: genesis_block=0 on uninitialized DB; initializing to current Hive L1 LIB. \
                     This node will NOT match mainnet state; use HIVEDEX_GENESIS_BLOCK={MAINNET_GENESIS_BLOCK} for mainnet"
                );
                dgp.last_irreversible_block_num
            }
            g => g,
        },
    };

    if let Some(reason) = Engine::check_resync_needed(&db_path, genesis)? {
        if cli.auto_resync {
            warn!(
                reason = %reason,
                db_path = %db_path.display(),
                genesis_block = genesis,
                "consensus divergence or missed activation detected; removing local database to replay cleanly from genesis"
            );
            std::fs::remove_file(&db_path)?;
        } else {
            anyhow::bail!(
                "database at {} requires replay from genesis ({reason}); \
                 re-run with --auto-resync=true or delete hivedex.redb manually",
                db_path.display()
            );
        }
    }

    let engine = Arc::new(Engine::open_with_config(
        &db_path,
        genesis,
        EngineConfig {
            history_days: cli.history_days,
        },
    )?);
    match engine.compact() {
        Ok(true) => info!(db_path = %db_path.display(), "compacted hivedex.redb on startup"),
        Ok(false) => {}
        Err(e) => warn!(error = %e, "startup redb compaction skipped"),
    }
    let chain_lib = Arc::new(AtomicU64::new(engine.synced_block()?));

    let st_init = engine.status()?;
    info!(
        genesis_block = st_init.genesis_block,
        synced_block = st_init.synced_block,
        history_days = cli.history_days,
        archive_mode = cli.history_days == 0,
        state_root = %st_init.state_root,
        bind = %cli.bind,
        "starting hivedexd"
    );

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let (ws_tx, _) = broadcast::channel::<WsEvent>(256);
    let sync_health = Arc::new(SyncHealth::new(cli.health_max_behind, cli.health_max_failures));

    // Background Hive L1 block sync loop
    let sync_engine = Arc::clone(&engine);
    let sync_rpc = Arc::clone(&rpc);
    let sync_lib = Arc::clone(&chain_lib);
    let sync_ws_tx = ws_tx.clone();
    let sync_state = Arc::clone(&sync_health);
    let max_batch = cli.batch_size.clamp(1, MAX_BLOCK_BATCH);
    let poll_dur = Duration::from_millis(cli.poll_ms.max(500));

    let sync_handle = tokio::spawn(async move {
        /// Refresh `get_dynamic_global_properties` at most once every 30s while catching up
        /// behind an already-confirmed LIB (LIB is irreversible, so re-polling it on every
        /// 50-block catch-up batch wastes 50% of Hive RPC calls and triggers public 429s).
        const CATCHUP_DGP_REFRESH: Duration = Duration::from_secs(30);
        /// Compact `hivedex.redb` once every 24h while caught up to reclaim redb CoW freelist
        /// and pruned-history pages on disk.
        const COMPACT_INTERVAL: Duration = Duration::from_secs(86_400);
        const COMPACT_RETRY_BACKOFF: Duration = Duration::from_secs(600);
        let mut logged_block: u64 = 0;
        let mut batch_size = max_batch;
        let mut first_batch = true;
        let mut cached_lib: u64 = 0;
        let mut last_dgp_at: Option<Instant> = None;
        let mut next_compact_at = Instant::now() + COMPACT_INTERVAL;
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let synced = match sync_engine.synced_block() {
                Ok(b) => b,
                Err(e) => {
                    sync_state.record_failure("storage", e.to_string(), 0);
                    error!(error = %e, "failed reading synced_block");
                    tokio::select! {
                        _ = tokio::time::sleep(poll_dur) => continue,
                        _ = shutdown_rx.changed() => break,
                    }
                }
            };
            let need_dgp = cached_lib == 0
                || synced >= cached_lib
                || last_dgp_at.is_none_or(|t| t.elapsed() >= CATCHUP_DGP_REFRESH);
            let lib_res = if need_dgp {
                let dgp_res = tokio::select! {
                    r = sync_rpc.get_dynamic_global_properties() => r,
                    _ = shutdown_rx.changed() => { break; }
                };
                match dgp_res {
                    Ok(dgp) => {
                        // Quorum LIB: the highest value a quorum of endpoints has reached; never move backwards.
                        cached_lib = cached_lib.max(dgp.last_irreversible_block_num);
                        last_dgp_at = Some(Instant::now());
                        sync_lib.store(cached_lib, Ordering::Relaxed);
                        sync_state.record_lib(cached_lib);
                        Ok(cached_lib)
                    }
                    Err(e) => Err(e),
                }
            } else {
                Ok(cached_lib)
            };
            match lib_res {
                Ok(lib) => {
                    if synced < lib {
                        let start = synced + 1;
                        let remaining = (lib - synced).min(batch_size as u64) as u32;
                        let blocks_res = tokio::select! {
                            r = sync_rpc.get_block_range(start, remaining) => r,
                            _ = shutdown_rx.changed() => { break; }
                        };
                        match blocks_res {
                            Ok(blocks) => {
                                if first_batch {
                                    first_batch = false;
                                    info!(
                                        start,
                                        end = blocks.last().map(|b| b.block_num).unwrap_or(start),
                                        quorum = sync_rpc.quorum(),
                                        "first block batch after start confirmed by rpc quorum"
                                    );
                                }
                                let engine_ref = Arc::clone(&sync_engine);
                                let res = tokio::task::spawn_blocking(move || {
                                    let mut summaries = Vec::with_capacity(blocks.len());
                                    for blk in &blocks {
                                        if blk.block_num > lib {
                                            break;
                                        }
                                        summaries.push(engine_ref.apply_block(blk)?);
                                    }
                                    Ok::<_, hivedex_engine::EngineError>(summaries)
                                })
                                .await;

                                match res {
                                    Ok(Ok(summaries)) if !summaries.is_empty() => {
                                        sync_state.record_success();
                                        batch_size = batch_size.saturating_mul(2).min(max_batch);
                                        let last_idx = summaries.len() - 1;
                                        for (i, s) in summaries.iter().enumerate() {
                                            if i == last_idx || s.ops_applied > 0 || !s.tx_ids.is_empty() {
                                                let _ = sync_ws_tx.send(WsEvent::Block {
                                                    synced_block: s.block_num,
                                                    chain_lib: lib,
                                                    blocks_behind: lib.saturating_sub(s.block_num),
                                                    state_root: s.state_root.clone(),
                                                    ops_applied: s.ops_applied,
                                                    tx_ids: s.tx_ids.clone(),
                                                    event_kinds: s.event_kinds.clone(),
                                                    accounts: s.accounts.clone(),
                                                });
                                            }
                                        }
                                        let sum = &summaries[last_idx];
                                        if sum.ops_applied > 0
                                            || !sum.tx_ids.is_empty()
                                            || sum.block_num.saturating_sub(logged_block) >= 20
                                            || sum.block_num == lib
                                        {
                                            logged_block = sum.block_num;
                                            info!(
                                                block = sum.block_num,
                                                lib,
                                                ops = sum.ops_applied,
                                                txs = sum.tx_ids.len(),
                                                quorum = sync_rpc.quorum(),
                                                root = &sum.state_root[..16],
                                                "synced"
                                            );
                                        }
                                        // Keep catching up without sleeping if still behind
                                        if sum.block_num < lib && !*shutdown_rx.borrow() {
                                            continue;
                                        }
                                    }
                                    Ok(Ok(_)) => {}
                                    Ok(Err(e)) => {
                                        // Retry one block at a time so the failing block is isolated.
                                        batch_size = 1;
                                        let fails = sync_state.record_failure("apply", e.to_string(), start);
                                        if let EngineError::BrokenHashChain { block_num } = &e {
                                            error!(
                                                block = block_num,
                                                consecutive_failures = fails,
                                                "SYNC HALTED: quorum-confirmed Hive block does not extend this database's \
                                                 last applied block (local state is on a non-canonical chain). \
                                                 Stop the node and resync the data dir from genesis; /health reports 503"
                                            );
                                        } else if let EngineError::CheckpointMismatch { block_num } = &e {
                                            error!(
                                                block = block_num,
                                                consecutive_failures = fails,
                                                "SYNC HALTED: local state root differs from the canonical mainnet checkpoint. \
                                                 Stop the node and resync the data dir from genesis; /health reports 503"
                                            );
                                        } else {
                                            error!(error = %e, consecutive_failures = fails, "engine apply_block error");
                                        }
                                    }
                                    Err(e) => {
                                        batch_size = 1;
                                        sync_state.record_failure("apply", "sync worker panicked", start);
                                        error!(error = %e, "sync worker join error");
                                    }
                                }
                            }
                            Err(e) => {
                                if e.should_shrink_batch() && batch_size > 1 {
                                    batch_size = (batch_size / 2).max(1);
                                    warn!(batch_size, "shrinking block batch after oversized/undecodable rpc response");
                                }
                                let fails = sync_state.record_failure("fetch", e.public_summary(), start);
                                if matches!(e, HiveRpcError::QuorumNotReached(_)) {
                                    error!(start, remaining, consecutive_failures = fails, error = %e, "block batch NOT applied: rpc quorum not reached");
                                } else {
                                    warn!(start, remaining, consecutive_failures = fails, error = %e, "get_block_range failed");
                                }
                            }
                        }
                    } else {
                        sync_state.record_success();
                        if Instant::now() >= next_compact_at {
                            let engine_ref = Arc::clone(&sync_engine);
                            match tokio::task::spawn_blocking(move || engine_ref.compact()).await {
                                Ok(Ok(compacted)) => {
                                    next_compact_at = Instant::now() + COMPACT_INTERVAL;
                                    if compacted {
                                        info!("compacted hivedex.redb (daily maintenance)");
                                    }
                                }
                                Ok(Err(e)) => {
                                    next_compact_at = Instant::now() + COMPACT_RETRY_BACKOFF;
                                    warn!(error = %e, "daily redb compaction deferred (active read transaction); retrying in 10m");
                                }
                                Err(e) => {
                                    next_compact_at = Instant::now() + COMPACT_RETRY_BACKOFF;
                                    error!(error = %e, "daily redb compaction task join error");
                                }
                            }
                        }
                    }
                }
                Err(e) => {
                    let fails = sync_state.record_failure("lib", e.public_summary(), 0);
                    warn!(consecutive_failures = fails, error = %e, "get_dynamic_global_properties failed");
                }
            }

            tokio::select! {
                _ = tokio::time::sleep(poll_dur) => {}
                _ = shutdown_rx.changed() => { break; }
            }
        }
        info!("sync loop exited cleanly");
    });

    let state = AppState::new(Arc::clone(&engine), Arc::clone(&chain_lib), ws_tx)
        .with_sync_health(Arc::clone(&sync_health))
        .with_operator_account(operator_account);

    let heartbeat_handle = heartbeat_broadcaster.map(|bc| {
        let eng = Arc::clone(&engine);
        let lib = Arc::clone(&chain_lib);
        let stop = shutdown_tx.subscribe();
        let interval = cli.heartbeat_interval_blocks;
        tokio::spawn(async move {
            heartbeat::run_heartbeat_loop(bc, eng, lib, interval, stop).await;
        })
    });

    let internal_handle = match &cli.internal_bind {
        Some(addr) => {
            let listener = TcpListener::bind(addr).await?;
            info!(addr = %addr, "internal HTTP RPC listening (no per-IP limits; keep it private)");
            let app = build_internal_router(state.clone());
            let mut stop = shutdown_tx.subscribe();
            Some(tokio::spawn(async move {
                let res = axum::serve(
                    listener,
                    app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(async move {
                    let _ = stop.changed().await;
                })
                .await;
                if let Err(e) = res {
                    error!(error = %e, "internal HTTP server error");
                }
            }))
        }
        None => None,
    };

    let app = build_router(state.with_public_limits(PublicLimitsConfig {
        rate_limit_rps: cli.rate_limit_rps,
        rate_limit_burst: cli.rate_limit_burst,
        ws_max_per_ip: cli.ws_max_per_ip,
        trust_proxy: cli.trust_proxy,
    }));

    let listener = TcpListener::bind(&cli.bind).await?;
    info!(
        addr = %cli.bind,
        rate_limit_rps = cli.rate_limit_rps,
        rate_limit_burst = cli.rate_limit_burst,
        ws_max_per_ip = cli.ws_max_per_ip,
        trust_proxy = cli.trust_proxy,
        "HTTP RPC listening"
    );

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        wait_for_shutdown_signal().await;
        info!("shutdown signal received");
        let _ = shutdown_tx.send(true);
    })
    .await?;

    let _ = sync_handle.await;
    if let Some(h) = heartbeat_handle {
        let _ = h.await;
    }
    if let Some(h) = internal_handle {
        let _ = h.await;
    }
    Ok(())
}
