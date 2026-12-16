// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Path, Query, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use hivedex_engine::{CandleInterval, Engine, EngineError, IntentStatus, OrderStatus};
use hivedex_protocol::{
    AccountName, BATCH_TOKEN_OPS_ACTIVATION_BLOCK, CHECKPOINT_INTERVAL, CLAIM_FEE_ACCOUNT,
    STAKED_ORDER_LIMITS_ACTIVATION_BLOCK, SYMBOL_RESERVE_HIVE_RAW, TOKEN_CREATE_FEE_ACCOUNT,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{broadcast, Semaphore};
use tower::limit::ConcurrencyLimitLayer;
use tower_http::cors::CorsLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;
use tracing::{debug, error};

/// Maximum simultaneous public WebSocket subscribers per node (DoS guard).
const MAX_WS_CLIENTS: usize = 512;

/// Maximum engine queries running on the blocking pool at once. The permit is held by the
/// blocking closure itself, so a request that hits the 5s timeout keeps its slot until the
/// scan actually finishes: timed-out work can no longer pile up behind new requests.
const MAX_BLOCKING_QUERIES: usize = 32;

/// `/v1/markets` aggregates every open order; serve one computation per synced block,
/// for at most this long.
const MARKETS_CACHE_TTL: Duration = Duration::from_secs(3);

/// Holder lists, staker lists and the usage leaderboard read whole tables. Each listener caches
/// the full sorted scan per base key (`holders:{sym}`, `stakers:{sym}`, `leaderboard:{bucket}`)
/// while the synced block is unchanged, slicing `offset`/`limit` in memory and capping concurrent
/// heavy scans via `scan_permits` without holding a global mutex across `.await`.
const SCAN_CACHE_TTL: Duration = Duration::from_secs(3);
const SCAN_CACHE_MAX_ENTRIES: usize = 64;
const MAX_CONCURRENT_HEAVY_SCANS: usize = 2;
const MAX_SCAN_OFFSET: usize = 10_000;
const LEADERBOARD_WINDOW_QUANTUM_BLOCKS: u64 = 1_200; // 1 hour

/// `/health` returns 503 when the chain's last irreversible block has not advanced for this long.
pub const DEFAULT_HEALTH_MAX_LIB_STALL: Duration = Duration::from_secs(300);

/// Default `/health` thresholds (overridable via [`SyncHealth::new`]).
pub const DEFAULT_HEALTH_MAX_BEHIND: u64 = 100;
pub const DEFAULT_HEALTH_MAX_FAILURES: u64 = 10;

/// Rate-limit buckets are pruned (losslessly: only buckets that have fully refilled) once
/// the map grows past this many tracked clients.
const RATE_PRUNE_THRESHOLD: usize = 4_096;

/// Real-time push event broadcast over `/v1/ws` whenever a Hive block is indexed.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsEvent {
    Hello {
        protocol_id: String,
        version: String,
        synced_block: u64,
        chain_lib: u64,
        blocks_behind: u64,
        state_root: String,
        op_count: u64,
        ws_clients: usize,
    },
    Block {
        synced_block: u64,
        chain_lib: u64,
        blocks_behind: u64,
        state_root: String,
        ops_applied: u64,
        tx_ids: Vec<String>,
        event_kinds: Vec<String>,
        accounts: Vec<String>,
    },
}

#[derive(Clone)]
pub struct AppState {
    pub engine: Arc<Engine>,
    pub chain_lib: Arc<AtomicU64>,
    pub ws_tx: broadcast::Sender<WsEvent>,
    pub ws_clients: Arc<AtomicUsize>,
    /// Sync-loop health shared with `hivedexd` (drives `/health` status and `/v1/status.sync`).
    pub sync: Arc<SyncHealth>,
    /// Per-IP rate limit & WebSocket cap. `None` = unlimited (internal listener, tests).
    pub limits: Option<Arc<PublicLimits>>,
    /// Hive account that announced this node; the only operator `/v1/challenge` answers for
    /// on the public listener.
    operator_account: Option<Arc<str>>,
    /// Set only by [`build_internal_router`]: `/v1/challenge` answers for any operator.
    internal: bool,
    engine_permits: Arc<Semaphore>,
    scan_permits: Arc<Semaphore>,
    markets_cache: Arc<tokio::sync::Mutex<Option<MarketsCache>>>,
    scan_cache: Arc<Mutex<ScanCache>>,
}

struct ScanCache {
    synced_block: u64,
    at: Instant,
    entries: HashMap<String, (Instant, Arc<serde_json::Value>)>,
}

impl ScanCache {
    fn new(synced_block: u64) -> Self {
        Self {
            synced_block,
            at: Instant::now(),
            entries: HashMap::new(),
        }
    }
}

struct MarketsCache {
    synced_block: u64,
    at: Instant,
    body: axum::body::Bytes,
}

impl AppState {
    pub fn new(
        engine: Arc<Engine>,
        chain_lib: Arc<AtomicU64>,
        ws_tx: broadcast::Sender<WsEvent>,
    ) -> Self {
        Self {
            engine,
            chain_lib,
            ws_tx,
            ws_clients: Arc::new(AtomicUsize::new(0)),
            sync: Arc::new(SyncHealth::new(
                DEFAULT_HEALTH_MAX_BEHIND,
                DEFAULT_HEALTH_MAX_FAILURES,
            )),
            limits: None,
            operator_account: None,
            internal: false,
            engine_permits: Arc::new(Semaphore::new(MAX_BLOCKING_QUERIES)),
            scan_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_HEAVY_SCANS)),
            markets_cache: Arc::new(tokio::sync::Mutex::new(None)),
            scan_cache: Arc::new(Mutex::new(ScanCache::new(0))),
        }
    }

    pub fn with_sync_health(mut self, sync: Arc<SyncHealth>) -> Self {
        self.sync = sync;
        self
    }

    /// Operator account (must already be a valid Hive account name) for `/v1/challenge`.
    pub fn with_operator_account(mut self, account: Option<String>) -> Self {
        self.operator_account = account.map(Arc::from);
        self
    }

    pub fn with_public_limits(mut self, cfg: PublicLimitsConfig) -> Self {
        self.limits = Some(Arc::new(PublicLimits::new(cfg)));
        self
    }

    /// Same shared state (engine, WS hub, global caps, query permits) without per-IP limits.
    pub fn without_public_limits(&self) -> Self {
        Self {
            limits: None,
            ..self.clone()
        }
    }
}

/// Last sync-loop failure, safe for public output (no RPC URLs or secrets).
#[derive(Debug, Clone, Serialize)]
pub struct SyncErrorInfo {
    /// `lib` (fetching LIB), `fetch` (fetching/confirming blocks), `apply` (engine rejected a
    /// block) or `storage` (reading local sync state).
    pub kind: &'static str,
    pub message: String,
    /// First block of the attempt that failed (0 when not applicable).
    pub block: u64,
    pub unix_time: u64,
}

/// Health of the background Hive sync loop.
pub struct SyncHealth {
    max_behind: u64,
    max_failures: u64,
    consecutive_failures: AtomicU64,
    last_error: Mutex<Option<SyncErrorInfo>>,
    max_lib_stall: Duration,
    /// Highest LIB reported by the sync loop and when it was first seen.
    lib_seen: Mutex<Option<(u64, Instant)>>,
}

impl SyncHealth {
    /// `/health` returns 503 when `blocks_behind > max_behind` or after `max_failures`
    /// consecutive failed sync attempts (0 disables either check).
    pub fn new(max_behind: u64, max_failures: u64) -> Self {
        Self {
            max_behind,
            max_failures,
            consecutive_failures: AtomicU64::new(0),
            last_error: Mutex::new(None),
            max_lib_stall: DEFAULT_HEALTH_MAX_LIB_STALL,
            lib_seen: Mutex::new(None),
        }
    }

    /// How long LIB may stay unchanged before `/health` returns 503 (zero disables the check).
    pub fn with_max_lib_stall(mut self, max_lib_stall: Duration) -> Self {
        self.max_lib_stall = max_lib_stall;
        self
    }

    /// Called by the sync loop with every quorum-confirmed LIB.
    pub fn record_lib(&self, lib: u64) {
        let mut seen = self.lib_seen.lock().unwrap_or_else(|e| e.into_inner());
        if seen.is_none_or(|(prev, _)| lib > prev) {
            *seen = Some((lib, Instant::now()));
        }
    }

    pub fn record_success(&self) {
        self.consecutive_failures.store(0, Ordering::Relaxed);
    }

    /// Records a failed sync attempt and returns the consecutive failure count.
    pub fn record_failure(&self, kind: &'static str, message: impl Into<String>, block: u64) -> u64 {
        let unix_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(SyncErrorInfo {
            kind,
            message: message.into(),
            block,
            unix_time,
        });
        self.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub fn consecutive_failures(&self) -> u64 {
        self.consecutive_failures.load(Ordering::Relaxed)
    }

    pub fn last_error(&self) -> Option<SyncErrorInfo> {
        self.last_error.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// `None` when healthy, otherwise why not.
    pub fn unhealthy_reason(&self, blocks_behind: u64) -> Option<String> {
        if self.max_behind > 0 && blocks_behind > self.max_behind {
            return Some(format!(
                "blocks_behind {blocks_behind} exceeds {}",
                self.max_behind
            ));
        }
        let fails = self.consecutive_failures();
        if self.max_failures > 0 && fails >= self.max_failures {
            let what = self
                .last_error()
                .map(|e| format!(": {} {}", e.kind, e.message))
                .unwrap_or_default();
            return Some(format!("{fails} consecutive sync failures{what}"));
        }
        let seen = *self.lib_seen.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((lib, at)) = seen {
            let stalled = at.elapsed();
            if !self.max_lib_stall.is_zero() && stalled > self.max_lib_stall {
                return Some(format!(
                    "chain_lib {lib} has not advanced for {}s",
                    stalled.as_secs()
                ));
            }
        }
        None
    }
}

/// Per-IP limits applied to the public listener.
#[derive(Debug, Clone)]
pub struct PublicLimitsConfig {
    /// Sustained requests per second per client (0 disables rate limiting).
    pub rate_limit_rps: u32,
    /// Token-bucket burst size per client.
    pub rate_limit_burst: u32,
    /// Concurrent WebSocket subscriptions per client (0 = only the global cap applies).
    pub ws_max_per_ip: usize,
    /// Take the client IP from `X-Forwarded-For` (right-most entry) / `X-Real-IP`.
    /// Only enable behind a reverse proxy that sets these headers (e.g. Caddy).
    pub trust_proxy: bool,
}

impl Default for PublicLimitsConfig {
    fn default() -> Self {
        Self {
            rate_limit_rps: 20,
            rate_limit_burst: 40,
            ws_max_per_ip: 8,
            trust_proxy: false,
        }
    }
}

struct Bucket {
    tokens: f64,
    last: Instant,
}

struct RateBuckets {
    map: HashMap<IpAddr, Bucket>,
    last_prune: Instant,
}

pub struct PublicLimits {
    cfg: PublicLimitsConfig,
    buckets: Mutex<RateBuckets>,
    ws_by_ip: Mutex<HashMap<IpAddr, usize>>,
}

impl PublicLimits {
    pub fn new(cfg: PublicLimitsConfig) -> Self {
        Self {
            cfg,
            buckets: Mutex::new(RateBuckets {
                map: HashMap::new(),
                last_prune: Instant::now(),
            }),
            ws_by_ip: Mutex::new(HashMap::new()),
        }
    }

    /// Token bucket: `true` if `client` may make a request at `now`.
    pub fn check_rate(&self, client: IpAddr, now: Instant) -> bool {
        let rps = f64::from(self.cfg.rate_limit_rps);
        if rps <= 0.0 {
            return true;
        }
        let burst = f64::from(self.cfg.rate_limit_burst.max(1));
        let mut g = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if g.map.len() > RATE_PRUNE_THRESHOLD
            && now.saturating_duration_since(g.last_prune) >= Duration::from_secs(1)
        {
            // A bucket that has refilled to `burst` is equivalent to an absent one.
            g.map.retain(|_, b| {
                b.tokens + now.saturating_duration_since(b.last).as_secs_f64() * rps < burst
            });
            g.last_prune = now;
        }
        let b = g.map.entry(client).or_insert(Bucket {
            tokens: burst,
            last: now,
        });
        b.tokens = (b.tokens + now.saturating_duration_since(b.last).as_secs_f64() * rps).min(burst);
        b.last = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    fn try_acquire_ws(self: &Arc<Self>, client: IpAddr) -> Result<Option<WsIpGuard>, ()> {
        if self.cfg.ws_max_per_ip == 0 {
            return Ok(None);
        }
        let mut g = self.ws_by_ip.lock().unwrap_or_else(|e| e.into_inner());
        let n = g.entry(client).or_insert(0);
        if *n >= self.cfg.ws_max_per_ip {
            return Err(());
        }
        *n += 1;
        Ok(Some(WsIpGuard {
            limits: Arc::clone(self),
            client,
        }))
    }
}

struct WsIpGuard {
    limits: Arc<PublicLimits>,
    client: IpAddr,
}

impl Drop for WsIpGuard {
    fn drop(&mut self) {
        let mut g = self.limits.ws_by_ip.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = g.get_mut(&self.client) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                g.remove(&self.client);
            }
        }
    }
}

/// Resolved, normalized client identity used as the rate-limit key.
#[derive(Debug, Clone, Copy)]
struct ClientIp(IpAddr);

/// Client IP from the socket, or from proxy headers when `trust_proxy` is set. For
/// `X-Forwarded-For` the right-most entry is used: it is the one appended by our own
/// proxy, whereas left-most entries are client-controlled.
fn resolve_client_ip(headers: &HeaderMap, peer: Option<IpAddr>, trust_proxy: bool) -> IpAddr {
    if trust_proxy {
        let xff = headers
            .get_all("x-forwarded-for")
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
            .and_then(|v| v.trim().parse::<IpAddr>().ok());
        let real = || {
            headers
                .get("x-real-ip")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<IpAddr>().ok())
        };
        if let Some(ip) = xff.or_else(real) {
            return ip;
        }
    }
    peer.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

/// IPv4 as-is; IPv6 grouped by /64 (one subscriber typically controls a whole /64).
fn rate_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
        v4 => v4,
    }
}

async fn public_guard(State(st): State<AppState>, mut req: Request, next: Next) -> Response {
    let Some(limits) = st.limits.as_ref() else {
        return next.run(req).await;
    };
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip());
    let client = rate_key(resolve_client_ip(req.headers(), peer, limits.cfg.trust_proxy));
    if !limits.check_rate(client, Instant::now()) {
        let mut resp = api_err(
            StatusCode::TOO_MANY_REQUESTS,
            "RATE_LIMITED",
            "too many requests; slow down",
        );
        resp.headers_mut()
            .insert(header::RETRY_AFTER, header::HeaderValue::from_static("1"));
        return resp;
    }
    req.extensions_mut().insert(ClientIp(client));
    next.run(req).await
}

pub fn build_router(state: AppState) -> Router {
    let rest = Router::new()
        .route("/", get(health))
        .route("/health", get(health))
        .route("/v1/status", get(status))
        .route("/v1/state-root/{block}", get(get_state_root_at))
        .route("/v1/challenge", get(challenge))
        .route("/v1/challenge/checkpoints", get(challenge_checkpoints))
        .route("/v1/tokens", get(list_tokens))
        .route("/v1/tokens/{symbol}", get(get_token))
        .route("/v1/tokens/{symbol}/holders", get(list_token_holders))
        .route("/v1/hp-launches/{symbol}/delegators", get(list_hp_launch_delegators))
        .route("/v1/hp-launches/{symbol}/account/{account}", get(get_hp_launch_account))
        .route("/v1/stakers/{symbol}", get(list_stakers))
        .route("/v1/balances/{account}", get(get_balances))
        .route("/v1/markets", get(list_markets))
        .route("/v1/markets/{symbol}/candles", get(list_market_candles))
        .route("/v1/orders", get(list_orders))
        .route("/v1/intents", get(list_intents))
        .route("/v1/nodes", get(list_nodes))
        .route("/v1/solvers", get(list_solvers))
        .route("/v1/events", get(list_events))
        .route("/v1/leaderboard/usage", get(usage_leaderboard))
        .route("/v1/txs", get(list_txs))
        .route("/v1/tx/{tx_id}", get(get_tx))
        .layer(ConcurrencyLimitLayer::new(64))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(5),
        ));

    // WebSocket endpoint sits outside the 5s HTTP TimeoutLayer & 64-req ConcurrencyLimitLayer,
    // guarded by its own MAX_WS_CLIENTS atomic cap.
    Router::new()
        .route("/v1/ws", get(ws_upgrade))
        .merge(rest)
        .layer(middleware::from_fn_with_state(state.clone(), public_guard))
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// Router for a trusted internal listener (local bots): same routes and shared state,
/// no per-IP rate limit or per-IP WebSocket cap.
pub fn build_internal_router(state: AppState) -> Router {
    // Its own query permits and scan cache: load on the public listener cannot delay the bots.
    build_router(AppState {
        internal: true,
        engine_permits: Arc::new(Semaphore::new(MAX_BLOCKING_QUERIES)),
        scan_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_HEAVY_SCANS)),
        scan_cache: Arc::new(Mutex::new(ScanCache::new(0))),
        ..state.without_public_limits()
    })
}

async fn ws_upgrade(
    ws: WebSocketUpgrade,
    State(st): State<AppState>,
    client: Option<Extension<ClientIp>>,
) -> Response {
    let ip_guard = match (st.limits.as_ref(), client) {
        (Some(limits), Some(Extension(ClientIp(ip)))) => match limits.try_acquire_ws(ip) {
            Ok(g) => g,
            Err(()) => {
                return api_err(
                    StatusCode::TOO_MANY_REQUESTS,
                    "WS_IP_LIMIT",
                    "too many websocket subscriptions from this client",
                )
            }
        },
        _ => None,
    };
    // Atomically reserve a WebSocket subscriber slot via CAS loop (eliminates load/fetch_add TOCTOU).
    let active_now = loop {
        let cur = st.ws_clients.load(Ordering::Acquire);
        if cur >= MAX_WS_CLIENTS {
            return api_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "WS_CAPACITY",
                "websocket subscriber limit reached",
            );
        }
        if st
            .ws_clients
            .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            break cur + 1;
        }
    };
    let guard = WsClientGuard(Arc::clone(&st.ws_clients));
    // Bound single frames and the read buffer as well as whole messages.
    ws.max_message_size(4096)
        .max_frame_size(4096)
        .read_buffer_size(4096)
        .on_upgrade(move |socket| async move {
        // Per-IP slot lives exactly as long as the socket task.
        let _ip_guard = ip_guard;
        handle_ws(socket, st, guard, active_now).await
    })
}

struct WsClientGuard(Arc<AtomicUsize>);
impl Drop for WsClientGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

async fn ws_send_bounded(socket: &mut WebSocket, msg: Message) -> bool {
    tokio::time::timeout(Duration::from_secs(5), socket.send(msg))
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
}

async fn handle_ws(mut socket: WebSocket, st: AppState, _guard: WsClientGuard, active_now: usize) {
    debug!(ws_clients = active_now, "websocket client connected");

    // Send immediate hello snapshot so the client has synced state on connect
    if let Ok(Ok(s)) =
        tokio::task::spawn_blocking({
            let eng = Arc::clone(&st.engine);
            move || eng.status()
        })
        .await
    {
        let lib = st.chain_lib.load(Ordering::Relaxed);
        let hello = WsEvent::Hello {
            protocol_id: s.protocol_id,
            version: s.version,
            synced_block: s.synced_block,
            chain_lib: lib,
            blocks_behind: lib.saturating_sub(s.synced_block),
            state_root: s.state_root,
            op_count: s.op_count,
            ws_clients: active_now,
        };
        if let Ok(txt) = serde_json::to_string(&hello) {
            if !ws_send_bounded(&mut socket, Message::Text(txt.into())).await {
                return;
            }
        }
    }

    let mut rx = st.ws_tx.subscribe();
    let mut ping_iv = tokio::time::interval(Duration::from_secs(25));
    ping_iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping_iv.tick().await;
    let mut missed_pongs: u8 = 0;

    loop {
        tokio::select! {
            ev = rx.recv() => {
                match ev {
                    Ok(event) => {
                        if let Ok(txt) = serde_json::to_string(&event) {
                            if !ws_send_bounded(&mut socket, Message::Text(txt.into())).await {
                                break;
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        continue;
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            _ = ping_iv.tick() => {
                if missed_pongs >= 2 {
                    break;
                }
                missed_pongs += 1;
                if !ws_send_bounded(&mut socket, Message::Ping(Vec::new().into())).await {
                    break;
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Pong(_))) => {
                        missed_pongs = 0;
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        missed_pongs = 0;
                        if !ws_send_bounded(&mut socket, Message::Pong(payload)).await {
                            break;
                        }
                    }
                    Some(Ok(Message::Text(txt))) if txt.trim().eq_ignore_ascii_case("ping") => {
                        missed_pongs = 0;
                        if !ws_send_bounded(&mut socket, Message::Text("{\"type\":\"pong\"}".into())).await {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }
}

fn api_err(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    (
        status,
        Json(json!({
            "ok": false,
            "error": {
                "code": code,
                "message": message.into(),
            }
        })),
    )
        .into_response()
}

fn internal_err(ctx: &'static str, err: impl std::fmt::Display) -> Response {
    error!(context = ctx, error = %err, "hivedex api internal error");
    api_err(
        StatusCode::INTERNAL_SERVER_ERROR,
        "ENGINE_ERROR",
        "internal engine error",
    )
}

async fn run_engine<T, F>(ctx: &'static str, st: &AppState, f: F) -> Result<T, Response>
where
    T: Send + 'static,
    F: FnOnce(&Engine) -> Result<T, EngineError> + Send + 'static,
{
    let engine = Arc::clone(&st.engine);
    let Ok(permit) = Arc::clone(&st.engine_permits).acquire_owned().await else {
        return Err(internal_err(ctx, "engine query semaphore closed"));
    };
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        f(&engine)
    })
    .await
    {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(internal_err(ctx, e)),
        Err(e) => Err(internal_err(ctx, e)),
    }
}

/// Fetch a whole-table scan value through this listener's scan cache without holding the cache
/// mutex across `.await`. Cache misses acquire a bounded `scan_permits` slot and evict only the
/// oldest entry when at capacity instead of clearing the whole cache.
async fn cached_scan_value<F>(
    ctx: &'static str,
    st: &AppState,
    key: String,
    not_found: &'static str,
    f: F,
) -> Result<Arc<serde_json::Value>, Response>
where
    F: FnOnce(&Engine) -> Result<Option<serde_json::Value>, EngineError> + Send + 'static,
{
    let synced = run_engine(ctx, st, |e| e.synced_block()).await?;
    {
        let mut cache = st.scan_cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.synced_block != synced || cache.at.elapsed() >= SCAN_CACHE_TTL {
            *cache = ScanCache::new(synced);
        } else if let Some((ts, val)) = cache.entries.get_mut(&key) {
            *ts = Instant::now();
            return Ok(Arc::clone(val));
        }
    }

    let _scan_permit = st
        .scan_permits
        .acquire()
        .await
        .map_err(|_| api_err(StatusCode::SERVICE_UNAVAILABLE, "BUSY", "scan queue closed"))?;

    // Re-check after acquiring the scan permit in case a concurrent caller just populated it.
    {
        let mut cache = st.scan_cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.synced_block == synced && cache.at.elapsed() < SCAN_CACHE_TTL {
            if let Some((ts, val)) = cache.entries.get_mut(&key) {
                *ts = Instant::now();
                return Ok(Arc::clone(val));
            }
        }
    }

    match run_engine(ctx, st, f).await? {
        Some(value) => {
            let arc = Arc::new(value);
            let mut cache = st.scan_cache.lock().unwrap_or_else(|e| e.into_inner());
            if cache.synced_block != synced || cache.at.elapsed() >= SCAN_CACHE_TTL {
                *cache = ScanCache::new(synced);
            }
            if cache.entries.len() >= SCAN_CACHE_MAX_ENTRIES && !cache.entries.contains_key(&key) {
                if let Some(oldest_key) = cache
                    .entries
                    .iter()
                    .min_by_key(|(_, (ts, _))| *ts)
                    .map(|(k, _)| k.clone())
                {
                    cache.entries.remove(&oldest_key);
                }
            }
            cache.entries.insert(key, (Instant::now(), Arc::clone(&arc)));
            Ok(arc)
        }
        None => Err(api_err(StatusCode::NOT_FOUND, "NOT_FOUND", not_found)),
    }
}

/// 200 when synced and the sync loop is healthy; 503 (same body, `ok: false`, `reason`)
/// when too far behind LIB or after repeated sync failures, so container/LB health checks
/// stop routing to a halted node.
async fn health(State(st): State<AppState>) -> Response {
    // Not through `run_engine`: the health check must answer while every query permit is taken.
    let engine = Arc::clone(&st.engine);
    let status = match tokio::task::spawn_blocking(move || engine.status()).await {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(e)) => Err(internal_err("health", e)),
        Err(e) => Err(internal_err("health", e)),
    };
    match status {
        Ok(s) => {
            let lib = st.chain_lib.load(Ordering::Relaxed);
            let blocks_behind = lib.saturating_sub(s.synced_block);
            let reason = st.sync.unhealthy_reason(blocks_behind);
            let code = if reason.is_none() {
                StatusCode::OK
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            };
            (
                code,
                Json(json!({
                    "ok": reason.is_none(),
                    "reason": reason,
                    "protocol_id": s.protocol_id,
                    "version": s.version,
                    "node_version": env!("CARGO_PKG_VERSION"),
                    "synced_block": s.synced_block,
                    "chain_lib": lib,
                    "blocks_behind": blocks_behind,
                    "state_root": s.state_root,
                })),
            )
                .into_response()
        }
        Err(resp) => resp,
    }
}

async fn status(State(st): State<AppState>) -> Response {
    match run_engine("status", &st, |e| e.status()).await {
        Ok(s) => {
            let lib = st.chain_lib.load(Ordering::Relaxed);
            Json(json!({
                "ok": true,
                "protocol_id": s.protocol_id,
                "version": s.version,
                "node_version": env!("CARGO_PKG_VERSION"),
                "batch_token_ops_block": BATCH_TOKEN_OPS_ACTIVATION_BLOCK,
                "staked_order_limits_block": STAKED_ORDER_LIMITS_ACTIVATION_BLOCK,
                "genesis_block": s.genesis_block,
                "synced_block": s.synced_block,
                "chain_lib": lib,
                "blocks_behind": lib.saturating_sub(s.synced_block),
                "state_root": s.state_root,
                "checkpoint_root": s.checkpoint_root,
                "op_count": s.op_count,
                "history_days": st.engine.history_days(),
                "archive_mode": st.engine.history_days() == 0,
                "token_create_fee_hive_raw": SYMBOL_RESERVE_HIVE_RAW.to_string(),
                "token_create_fee_account": TOKEN_CREATE_FEE_ACCOUNT,
                "claim_fee_account": CLAIM_FEE_ACCOUNT,
                "ws_supported": true,
                "ws_clients": st.ws_clients.load(Ordering::Relaxed),
                "sync": {
                    "healthy": st.sync.unhealthy_reason(lib.saturating_sub(s.synced_block)).is_none(),
                    "consecutive_failures": st.sync.consecutive_failures(),
                    "last_error": st.sync.last_error(),
                },
            }))
            .into_response()
        }
        Err(resp) => resp,
    }
}

async fn get_state_root_at(State(st): State<AppState>, Path(block): Path<u64>) -> Response {
    match run_engine("state_root", &st, move |e| {
        e.get_state_root_at(block)
    })
    .await
    {
        Ok(Some(root)) => Json(json!({
            "ok": true,
            "block": block,
            "state_root": root,
        }))
        .into_response(),
        Ok(None) => api_err(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("state_root for block {block} not available"),
        ),
        Err(resp) => resp,
    }
}

#[derive(Deserialize)]
struct ChallengeQuery {
    #[serde(default)]
    operator: String,
    #[serde(default)]
    nonce: String,
    #[serde(default)]
    block: Option<u64>,
}

/// Node proof-of-indexing challenge. The response is bound to `operator` and derived from a
/// private full-state digest that only a node which computed the checkpoint holds. The public
/// listener answers only for this node's own `HIVEDEX_OPERATOR_ACCOUNT`, so a fake node cannot
/// relay a challenge to an honest one; the internal listener answers for any operator so a
/// reward bot can compute the expected value from its own node.
async fn challenge(State(st): State<AppState>, Query(q): Query<ChallengeQuery>) -> Response {
    if AccountName::parse(&q.operator).is_err() {
        return api_err(
            StatusCode::BAD_REQUEST,
            "INVALID_OPERATOR",
            "operator must be a Hive account name",
        );
    }
    let mut nonce = [0u8; 32];
    if q.nonce.len() != 64 || hex::decode_to_slice(&q.nonce, &mut nonce).is_err() {
        return api_err(
            StatusCode::BAD_REQUEST,
            "INVALID_NONCE",
            "nonce must be exactly 64 hex characters",
        );
    }
    let Some(block) = q
        .block
        .filter(|b| *b > 0 && b.is_multiple_of(CHECKPOINT_INTERVAL))
    else {
        return api_err(
            StatusCode::BAD_REQUEST,
            "INVALID_BLOCK",
            format!("block must be a checkpoint block (multiple of {CHECKPOINT_INTERVAL})"),
        );
    };
    if !st.internal {
        match st.operator_account.as_deref() {
            Some(own) if own == q.operator => {}
            Some(_) => {
                return api_err(
                    StatusCode::FORBIDDEN,
                    "FOREIGN_OPERATOR",
                    "this node answers challenges only for its own operator account",
                )
            }
            None => {
                return api_err(
                    StatusCode::FORBIDDEN,
                    "NO_OPERATOR",
                    "this node has no operator account configured (HIVEDEX_OPERATOR_ACCOUNT)",
                )
            }
        }
    }
    let operator = q.operator.clone();
    match run_engine("challenge", &st, move |e| {
        e.challenge_response(&operator, &nonce, block)
    })
    .await
    {
        Ok(Some(resp)) => Json(json!({
            "ok": true,
            "operator": q.operator,
            "block": block,
            "response": resp.to_hex().to_string(),
        }))
        .into_response(),
        Ok(None) => api_err(
            StatusCode::NOT_FOUND,
            "CHECKPOINT_NOT_AVAILABLE",
            format!(
                "no challenge digest for checkpoint {block}; see /v1/challenge/checkpoints \
                 (a node keeps the last 3 and has none until it computes its next checkpoint)"
            ),
        ),
        Err(resp) => resp,
    }
}

async fn challenge_checkpoints(State(st): State<AppState>) -> Response {
    match run_engine("challenge_checkpoints", &st, |e| e.challenge_checkpoints()).await {
        Ok(blocks) => Json(json!({ "ok": true, "checkpoints": blocks })).into_response(),
        Err(resp) => resp,
    }
}

#[derive(Deserialize)]
struct PageQuery {
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    offset: Option<usize>,
}

async fn list_tokens(State(st): State<AppState>, Query(q): Query<PageQuery>) -> Response {
    let limit = q.limit.unwrap_or(200).clamp(1, 200);
    let offset = q.offset.unwrap_or(0);
    match run_engine("list_tokens", &st, move |e| {
        e.list_tokens_paginated(limit, offset)
    })
    .await
    {
        Ok(tokens) => Json(json!({ "ok": true, "tokens": tokens })).into_response(),
        Err(resp) => resp,
    }
}

async fn get_token(State(st): State<AppState>, Path(symbol): Path<String>) -> Response {
    let sym = symbol.to_ascii_uppercase();
    match run_engine("get_token", &st, move |e| e.get_token(&sym)).await {
        Ok(Some(token)) => Json(json!({ "ok": true, "token": token })).into_response(),
        Ok(None) => api_err(StatusCode::NOT_FOUND, "NOT_FOUND", "token not found"),
        Err(resp) => resp,
    }
}

async fn list_token_holders(
    State(st): State<AppState>,
    Path(symbol): Path<String>,
    Query(q): Query<PageQuery>,
) -> Response {
    let sym = symbol.to_ascii_uppercase();
    let sym_resp = sym.clone();
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let offset = q.offset.unwrap_or(0).min(MAX_SCAN_OFFSET);
    let key = format!("holders:{sym}");
    let cached = match cached_scan_value(
        "list_token_holders",
        &st,
        key,
        "token not found",
        move |e| {
            if e.get_token(&sym)?.is_none() {
                return Ok(None);
            }
            let (holders, total_holders) =
                e.list_symbol_holders(&sym, MAX_SCAN_OFFSET + 500, 0)?;
            Ok(Some(json!({
                "total_holders": total_holders,
                "holders": holders,
            })))
        },
    )
    .await
    {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let total_holders = cached["total_holders"].as_u64().unwrap_or(0);
    let page: Vec<serde_json::Value> = cached["holders"]
        .as_array()
        .map(|arr| arr.iter().skip(offset).take(limit).cloned().collect())
        .unwrap_or_default();
    Json(json!({
        "ok": true,
        "symbol": sym_resp,
        "total_holders": total_holders,
        "holders": page,
    }))
    .into_response()
}

async fn list_hp_launch_delegators(
    State(st): State<AppState>,
    Path(symbol): Path<String>,
    Query(q): Query<PageQuery>,
) -> Response {
    let sym = symbol.to_ascii_uppercase();
    let sym_resp = sym.clone();
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    match run_engine("list_hp_launch_delegators", &st, move |e| {
        e.list_hp_launch_delegators(&sym, limit)
    })
    .await
    {
        Ok(delegators) => Json(json!({ "ok": true, "symbol": sym_resp, "delegators": delegators })).into_response(),
        Err(resp) => resp,
    }
}

async fn get_hp_launch_account(
    State(st): State<AppState>,
    Path((symbol, account)): Path<(String, String)>,
) -> Response {
    let sym = symbol.to_ascii_uppercase();
    let acct = account.to_ascii_lowercase();
    match run_engine("get_hp_launch_account", &st, move |e| {
        e.get_hp_launch_account(&sym, &acct)
    })
    .await
    {
        Ok(Some(view)) => Json(json!({ "ok": true, "launch_account": view })).into_response(),
        Ok(None) => api_err(StatusCode::NOT_FOUND, "NOT_FOUND", "HP launch not found for token"),
        Err(resp) => resp,
    }
}

async fn list_stakers(
    State(st): State<AppState>,
    Path(symbol): Path<String>,
    Query(q): Query<PageQuery>,
) -> Response {
    let sym = symbol.to_ascii_uppercase();
    let sym_resp = sym.clone();
    let limit = q.limit.unwrap_or(200).clamp(1, 500);
    let offset = q.offset.unwrap_or(0).min(MAX_SCAN_OFFSET);
    let key = format!("stakers:{sym}");
    let cached = match cached_scan_value("list_stakers", &st, key, "token not found", move |e| {
        let stakers = e.list_symbol_stakers(&sym, MAX_SCAN_OFFSET + 500, 0)?;
        Ok(Some(json!({ "stakers": stakers })))
    })
    .await
    {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let page: Vec<serde_json::Value> = cached["stakers"]
        .as_array()
        .map(|arr| arr.iter().skip(offset).take(limit).cloned().collect())
        .unwrap_or_default();
    Json(json!({ "ok": true, "symbol": sym_resp, "stakers": page })).into_response()
}

async fn get_balances(State(st): State<AppState>, Path(account): Path<String>) -> Response {
    let acct = account.to_ascii_lowercase();
    let acct_clone = acct.clone();
    match run_engine("get_balances", &st, move |e| {
        let balances = e.list_account_balances(&acct_clone)?;
        let staked = e.list_account_staked(&acct_clone)?;
        let delegated_out = e.list_account_delegated_out(&acct_clone)?;
        let delegated_in = e.list_account_delegated_in(&acct_clone)?;
        let pending_unstake = e.list_account_pending_unstake_totals(&acct_clone)?;
        let pending_unstakes = e.list_account_pending_unstakes(&acct_clone, 50)?;
        let claimable_stake_rewards = e.list_account_claimable_stake_rewards(&acct_clone)?;
        Ok((
            balances,
            staked,
            delegated_out,
            delegated_in,
            pending_unstake,
            pending_unstakes,
            claimable_stake_rewards,
        ))
    })
    .await
    {
        Ok((balances_raw, staked_raw, del_out_raw, del_in_raw, pu_raw, pending_unstakes, rewards_raw)) => {
            let to_str_map = |m: BTreeMap<String, u128>| {
                m.into_iter()
                    .map(|(k, v)| (k, v.to_string()))
                    .collect::<BTreeMap<_, _>>()
            };
            Json(json!({
                "ok": true,
                "account": acct,
                "balances": to_str_map(balances_raw),
                "staked": to_str_map(staked_raw),
                "delegated_out": to_str_map(del_out_raw),
                "delegated_in": to_str_map(del_in_raw),
                "pending_unstake": to_str_map(pu_raw),
                "pending_unstakes": pending_unstakes,
                "claimable_stake_rewards": to_str_map(rewards_raw),
            }))
            .into_response()
        }
        Err(resp) => resp,
    }
}

async fn list_markets(State(st): State<AppState>) -> Response {
    let json_body = |b: axum::body::Bytes| {
        ([(header::CONTENT_TYPE, "application/json")], b).into_response()
    };
    // Held across the computation so concurrent misses wait for one scan (single-flight).
    let mut cache = st.markets_cache.lock().await;
    let synced = match run_engine("list_markets", &st, |e| e.synced_block()).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    if let Some(c) = cache.as_ref() {
        if c.synced_block == synced && c.at.elapsed() < MARKETS_CACHE_TTL {
            return json_body(c.body.clone());
        }
    }
    match run_engine("list_markets", &st, |e| e.list_markets()).await {
        Ok(markets) => {
            let body = match serde_json::to_vec(&json!({ "ok": true, "markets": markets })) {
                Ok(v) => axum::body::Bytes::from(v),
                Err(e) => return internal_err("list_markets", e),
            };
            *cache = Some(MarketsCache {
                synced_block: synced,
                at: Instant::now(),
                body: body.clone(),
            });
            json_body(body)
        }
        Err(resp) => resp,
    }
}

#[derive(Deserialize)]
struct CandlesQuery {
    #[serde(default)]
    interval: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn list_market_candles(
    State(st): State<AppState>,
    Path(symbol): Path<String>,
    Query(q): Query<CandlesQuery>,
) -> Response {
    let sym = symbol.to_ascii_uppercase();
    let sym_resp = sym.clone();
    let iv_str = q.interval.as_deref().unwrap_or("1h");
    let Some(interval) = CandleInterval::parse_str(iv_str) else {
        return api_err(
            StatusCode::BAD_REQUEST,
            "INVALID_INTERVAL",
            "interval must be one of: 5m, 15m, 1h, 4h, 1d",
        );
    };
    let limit = q.limit.unwrap_or(200).clamp(1, 500);
    match run_engine("list_market_candles", &st, move |e| {
        e.list_market_candles(&sym, interval, limit)
    })
    .await
    {
        Ok(candles) => Json(json!({
            "ok": true,
            "symbol": sym_resp,
            "interval": interval.as_str(),
            "candles": candles,
        }))
        .into_response(),
        Err(resp) => resp,
    }
}

#[derive(Deserialize)]
struct OrdersQuery {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    seller: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    claim_buyer: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn list_orders(State(st): State<AppState>, Query(q): Query<OrdersQuery>) -> Response {
    let tok = q.token.map(|s| s.to_ascii_uppercase());
    let seller = q
        .seller
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let claim_buyer = q
        .claim_buyer
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let status = match q.status.as_deref() {
        None | Some("open") => Some(OrderStatus::Open),
        Some("all") => None,
        Some("filled") => Some(OrderStatus::Filled),
        Some("cancelled") => Some(OrderStatus::Cancelled),
        Some("expired") => Some(OrderStatus::Expired),
        Some(_) => {
            return api_err(
                StatusCode::BAD_REQUEST,
                "INVALID_STATUS",
                "status must be open, filled, cancelled, expired, or all",
            )
        }
    };
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    match run_engine("list_orders", &st, move |e| {
        let orders = e.list_orders_filtered(tok.as_deref(), seller.as_deref(), status, limit)?;
        let active_claims =
            e.list_active_claims_filtered(tok.as_deref(), claim_buyer.as_deref(), limit)?;
        Ok((orders, active_claims))
    })
    .await
    {
        Ok((orders, active_claims)) => Json(json!({
            "ok": true,
            "orders": orders,
            "active_claims": active_claims,
        }))
        .into_response(),
        Err(resp) => resp,
    }
}

#[derive(Deserialize)]
struct IntentsQuery {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    seller: Option<String>,
    #[serde(default)]
    solver: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    after_expiry_block: Option<u64>,
    #[serde(default)]
    after_intent_id: Option<u64>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn list_intents(State(st): State<AppState>, Query(q): Query<IntentsQuery>) -> Response {
    let tok = q.token.map(|s| s.to_ascii_uppercase());
    let seller = q.seller.map(|s| s.to_ascii_lowercase());
    let solver = q.solver.map(|s| s.to_ascii_lowercase());
    let after_cursor = match (q.after_expiry_block, q.after_intent_id) {
        (Some(exp), Some(iid)) => Some((exp, iid)),
        _ => None,
    };
    let status = match q.status.as_deref() {
        None | Some("open") => Some(IntentStatus::Open),
        Some("all") => None,
        Some("filled") => Some(IntentStatus::Filled),
        Some("cancelled") => Some(IntentStatus::Cancelled),
        Some("expired") => Some(IntentStatus::Expired),
        Some(_) => {
            return api_err(
                StatusCode::BAD_REQUEST,
                "INVALID_STATUS",
                "status must be open, filled, cancelled, expired, or all",
            )
        }
    };
    let limit = q.limit.unwrap_or(100).clamp(1, 200);
    match run_engine("list_intents", &st, move |e| {
        e.list_intents_paged(
            tok.as_deref(),
            seller.as_deref(),
            solver.as_deref(),
            status,
            after_cursor,
            limit,
        )
    })
    .await
    {
        Ok(intents) => Json(json!({ "ok": true, "intents": intents })).into_response(),
        Err(resp) => resp,
    }
}

async fn list_nodes(State(st): State<AppState>) -> Response {
    match run_engine("list_nodes", &st, |e| e.list_nodes()).await {
        Ok(nodes) => Json(json!({ "ok": true, "nodes": nodes })).into_response(),
        Err(resp) => resp,
    }
}

#[derive(Deserialize)]
struct SolversQuery {
    #[serde(default)]
    token: Option<String>,
}

async fn list_solvers(State(st): State<AppState>, Query(q): Query<SolversQuery>) -> Response {
    let tok = q.token.map(|s| s.to_ascii_uppercase());
    match run_engine("list_solvers", &st, move |e| {
        e.list_solvers(tok.as_deref())
    })
    .await
    {
        Ok(solvers) => Json(json!({ "ok": true, "solvers": solvers })).into_response(),
        Err(resp) => resp,
    }
}

#[derive(Deserialize)]
struct EventsQuery {
    #[serde(default)]
    account: Option<String>,
    #[serde(default)]
    to: Option<String>,
    #[serde(default)]
    block: Option<u64>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    tx_id: Option<String>,
    #[serde(default)]
    before_event_id: Option<u64>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn list_events(State(st): State<AppState>, Query(q): Query<EventsQuery>) -> Response {
    let acct = q
        .account
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let to = q
        .to
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let kind = q
        .kind
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let token = q
        .token
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty());
    let tx_id = q
        .tx_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let before_event_id = q.before_event_id;
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let block = q.block;
    match run_engine("list_events", &st, move |e| {
        e.list_events_query(hivedex_engine::EventsFilter {
            account: acct.as_deref(),
            to: to.as_deref(),
            block_num: block,
            kind: kind.as_deref(),
            token: token.as_deref(),
            tx_id: tx_id.as_deref(),
            before_event_id,
            limit,
        })
    })
    .await
    {
        Ok(events) => Json(json!({ "ok": true, "events": events })).into_response(),
        Err(resp) => resp,
    }
}

#[derive(Deserialize)]
struct LeaderboardQuery {
    #[serde(default)]
    window_blocks: Option<u64>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn usage_leaderboard(
    State(st): State<AppState>,
    Query(q): Query<LeaderboardQuery>,
) -> Response {
    let requested_window = q
        .window_blocks
        .unwrap_or(hivedex_protocol::HISTORY_RETENTION_BLOCKS)
        .clamp(1, hivedex_protocol::HISTORY_RETENTION_BLOCKS);
    // On the public listener, quantize windows to 1-hour (1,200-block) buckets so arbitrary
    // `window_blocks` values cannot bust the scan cache.
    let window = if !st.internal && requested_window > LEADERBOARD_WINDOW_QUANTUM_BLOCKS {
        ((requested_window + LEADERBOARD_WINDOW_QUANTUM_BLOCKS / 2)
            / LEADERBOARD_WINDOW_QUANTUM_BLOCKS)
            .saturating_mul(LEADERBOARD_WINDOW_QUANTUM_BLOCKS)
            .clamp(
                LEADERBOARD_WINDOW_QUANTUM_BLOCKS,
                hivedex_protocol::HISTORY_RETENTION_BLOCKS,
            )
    } else if !st.internal {
        LEADERBOARD_WINDOW_QUANTUM_BLOCKS
    } else {
        requested_window
    };
    let limit = q.limit.unwrap_or(25).clamp(1, 100);
    let key = format!("leaderboard:{window}");
    let cached = match cached_scan_value("usage_leaderboard", &st, key, "not found", move |e| {
        let (from_block, to_block, rows, truncated) = e.usage_leaderboard(window, 100)?;
        let formatted: Vec<serde_json::Value> = rows
            .into_iter()
            .enumerate()
            .map(|(idx, r)| {
                json!({
                    "rank": idx + 1,
                    "username": r.account,
                    "totalPoints": (r.hive_volume_raw as f64) / 1000.0,
                    "hive_volume_raw": r.hive_volume_raw.to_string(),
                    "swaps": r.swaps,
                })
            })
            .collect();
        Ok(Some(json!({
            "from_block": from_block,
            "to_block": to_block,
            "window_blocks": window,
            "truncated": truncated,
            "rows": formatted,
        })))
    })
    .await
    {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let rows: Vec<serde_json::Value> = cached["rows"]
        .as_array()
        .map(|arr| arr.iter().take(limit).cloned().collect())
        .unwrap_or_default();
    Json(json!({
        "ok": true,
        "from_block": cached["from_block"],
        "to_block": cached["to_block"],
        "window_blocks": cached["window_blocks"],
        "truncated": cached["truncated"],
        "rows": rows,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct TxsQuery {
    #[serde(default)]
    block: Option<u64>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn list_txs(State(st): State<AppState>, Query(q): Query<TxsQuery>) -> Response {
    let limit = q.limit.unwrap_or(30).clamp(1, 100);
    let block = q.block;
    match run_engine("list_txs", &st, move |e| {
        e.list_recent_txs(block, limit)
    })
    .await
    {
        Ok(txs) => Json(json!({ "ok": true, "txs": txs })).into_response(),
        Err(resp) => resp,
    }
}

async fn get_tx(State(st): State<AppState>, Path(tx_id): Path<String>) -> Response {
    let tx_resp = tx_id.clone();
    match run_engine("get_tx", &st, move |e| {
        e.get_tx_results(&tx_id)
    })
    .await
    {
        Ok(Some(results)) => {
            Json(json!({ "ok": true, "tx_id": tx_resp, "results": results })).into_response()
        }
        Ok(None) => api_err(StatusCode::NOT_FOUND, "NOT_FOUND", "tx not indexed"),
        Err(resp) => resp,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use hivedex_protocol::*;
    use http_body_util::BodyExt;
    use tempfile::tempdir;
    use tower::ServiceExt;

    async fn get_json(app: &Router, uri: &str) -> (StatusCode, serde_json::Value) {
        let resp = app
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        (status, v)
    }

    #[tokio::test]
    async fn api_serves_markets_orders_intents_solvers_nodes_and_candles() {
        let dir = tempdir().unwrap();
        let engine = Arc::new(Engine::open(dir.path().join("api.redb"), 100).unwrap());

        engine
            .apply_block(&HiveBlock {
                block_num: 100,
                block_id: format!("{:040x}", 100u64),
                previous: format!("{:040x}", 99u64),
                timestamp: "2026-12-15T06:00:00".into(),
                witness: "w1".into(),
                transactions: vec![HiveTransaction {
                    tx_id: "tx_init".into(),
                    operations: vec![
                        HiveOperation::Transfer(L1TransferOp {
                            from: "alice".into(),
                            to: TOKEN_CREATE_FEE_ACCOUNT.into(),
                            amount_raw: SYMBOL_RESERVE_HIVE_RAW,
                            asset: L1Asset::Hive,
                            memo: "hivedex:reserve:HONEYPOT".into(),
                        }),
                        HiveOperation::CustomJson(CustomJsonOp {
                            id: PROTOCOL_ID.into(),
                            required_auths: vec!["alice".into()],
                            required_posting_auths: vec![],
                            json: r#"{"op":"token.create","symbol":"HONEYPOT","precision":3,"max_supply":"10000000","initial_supply":"5000000","mintable":true,"unstake_cooldown_blocks":1200}"#.into(),
                        }),
                        HiveOperation::CustomJson(CustomJsonOp {
                            id: PROTOCOL_ID.into(),
                            required_auths: vec!["alice".into()],
                            required_posting_auths: vec![],
                            json: r#"{"op":"order.create","token":"HONEYPOT","sell_amount":"1000000","want_hive":"10000","expiry_block":500}"#.into(),
                        }),
                        HiveOperation::CustomJson(CustomJsonOp {
                            id: PROTOCOL_ID.into(),
                            required_auths: vec!["alice".into()],
                            required_posting_auths: vec![],
                            json: r#"{"op":"intent.sell","token":"HONEYPOT","sell_amount":"500000","min_hive":"4500","solver":"mmbot","expiry_block":120,"fee_to":"hive-swap-fees"}"#.into(),
                        }),
                        HiveOperation::CustomJson(CustomJsonOp {
                            id: PROTOCOL_ID.into(),
                            required_auths: vec![],
                            required_posting_auths: vec!["mmbot".into()],
                            json: r#"{"op":"solver.announce","url":"https://mm.example.com","tokens":["HONEYPOT"],"label":"Official MM","spread_bps":100}"#.into(),
                        }),
                    ],
                }],
            })
            .unwrap();

        engine
            .apply_block(&HiveBlock {
                block_num: 101,
                block_id: format!("{:040x}", 101u64),
                previous: format!("{:040x}", 100u64),
                timestamp: "2026-12-15T06:00:03".into(),
                witness: "w1".into(),
                transactions: vec![HiveTransaction {
                    tx_id: "tx_fill".into(),
                    operations: vec![HiveOperation::Transfer(L1TransferOp {
                        from: "mmbot".into(),
                        to: "alice".into(),
                        amount_raw: 4_800,
                        asset: L1Asset::Hive,
                        memo: "hivedex:fill_intent:1".into(),
                    })],
                }],
            })
            .unwrap();

        let (ws_tx, _) = broadcast::channel(32);
        let app = build_router(AppState::new(
            engine,
            Arc::new(AtomicU64::new(101)),
            ws_tx,
        ));

        let (st, v) = get_json(&app, "/v1/markets").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v["markets"][0]["symbol"], "HONEYPOT");
        assert_eq!(v["markets"][0]["total_trades"], 1);
        // Market stats/candles record contractual `min_hive` (4500), never solver overpayment tips (4800).
        assert_eq!(v["markets"][0]["total_volume_hive"], "4500");

        let (st, v) = get_json(&app, "/v1/status").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            v["staked_order_limits_block"].as_u64(),
            Some(STAKED_ORDER_LIMITS_ACTIVATION_BLOCK)
        );

        let (st, v) = get_json(&app, "/v1/orders?token=HONEYPOT&seller=alice&status=open&limit=500").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v["orders"].as_array().unwrap().len(), 1);
        assert_eq!(v["orders"][0]["seller"], "alice");

        let (st, v) = get_json(&app, "/v1/orders?token=HONEYPOT&seller=bob&status=open&limit=500").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v["orders"].as_array().unwrap().len(), 0);

        let (st, v) = get_json(&app, "/v1/markets/HONEYPOT/candles?interval=1h").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v["candles"].as_array().unwrap().len(), 1);

        let (st, v) = get_json(&app, "/v1/solvers?token=HONEYPOT").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v["solvers"][0]["account"], "mmbot");

        let (st, v) = get_json(&app, "/v1/intents?status=all").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v["intents"][0]["status"], "filled");

        let (st, v) = get_json(&app, "/v1/txs?limit=10").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v["txs"].as_array().unwrap().len(), 2);

        // Token holders rich list returns sorted balances and 404 for unknown tokens.
        let (st, v) = get_json(&app, "/v1/tokens/HONEYPOT/holders?limit=10").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v["symbol"], "HONEYPOT");
        let holders = v["holders"].as_array().unwrap();
        assert_eq!(v["total_holders"].as_u64().unwrap() as usize, holders.len());
        assert!(holders.len() >= 2);
        // Verify conservation of supply across all holders (liquid + staked + pending + in_orders).
        let tok_res = get_json(&app, "/v1/tokens/HONEYPOT").await;
        let supply: u128 = tok_res.1["token"]["supply"].as_str().unwrap().parse().unwrap();
        let sum_total: u128 = holders
            .iter()
            .map(|h| h["total"].as_str().unwrap().parse::<u128>().unwrap())
            .sum();
        assert_eq!(sum_total, supply);

        let (st_missing, _) = get_json(&app, "/v1/tokens/DOESNOTEXIST/holders").await;
        assert_eq!(st_missing, StatusCode::NOT_FOUND);
    }

    fn empty_state(chain_lib: u64) -> (tempfile::TempDir, AppState) {
        let dir = tempdir().unwrap();
        let engine = Arc::new(Engine::open(dir.path().join("h.redb"), 100).unwrap());
        let (ws_tx, _) = broadcast::channel(4);
        let st = AppState::new(engine, Arc::new(AtomicU64::new(chain_lib)), ws_tx);
        (dir, st)
    }

    #[tokio::test]
    async fn health_reports_503_when_behind_or_sync_failing() {
        // synced_block of a fresh DB at genesis 100 is 99.
        let (_d, st) = empty_state(150);
        let sync = Arc::new(SyncHealth::new(100, 3));
        let app = build_router(st.clone().with_sync_health(Arc::clone(&sync)));
        let (code, v) = get_json(&app, "/health").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(v["ok"], true);

        // Far behind LIB -> 503.
        st.chain_lib.store(10_000, Ordering::Relaxed);
        let (code, v) = get_json(&app, "/health").await;
        assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(v["ok"], false);
        st.chain_lib.store(150, Ordering::Relaxed);

        // Repeated apply failures -> 503, and the error is visible in /v1/status.
        for _ in 0..3 {
            sync.record_failure("apply", "broken block hash chain at block 151", 151);
        }
        let (code, v) = get_json(&app, "/health").await;
        assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
        assert!(v["reason"].as_str().unwrap().contains("broken block hash chain"));
        let (code, v) = get_json(&app, "/v1/status").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(v["sync"]["healthy"], false);
        assert_eq!(v["sync"]["consecutive_failures"], 3);
        assert_eq!(v["sync"]["last_error"]["kind"], "apply");

        // Recovery clears the failure streak.
        sync.record_success();
        let (code, _) = get_json(&app, "/health").await;
        assert_eq!(code, StatusCode::OK);
    }

    #[test]
    fn token_bucket_limits_per_client_and_refills() {
        let lim = PublicLimits::new(PublicLimitsConfig {
            rate_limit_rps: 10,
            rate_limit_burst: 5,
            ..Default::default()
        });
        let a: IpAddr = "203.0.113.7".parse().unwrap();
        let b: IpAddr = "203.0.113.8".parse().unwrap();
        let t0 = Instant::now();
        for _ in 0..5 {
            assert!(lim.check_rate(a, t0));
        }
        assert!(!lim.check_rate(a, t0), "burst exhausted");
        assert!(lim.check_rate(b, t0), "other clients unaffected");
        // 10 rps -> one token per 100 ms.
        assert!(lim.check_rate(a, t0 + Duration::from_millis(110)));
        assert!(!lim.check_rate(a, t0 + Duration::from_millis(120)));
        // rps 0 disables limiting.
        let off = PublicLimits::new(PublicLimitsConfig {
            rate_limit_rps: 0,
            ..Default::default()
        });
        for _ in 0..1_000 {
            assert!(off.check_rate(a, t0));
        }
    }

    #[test]
    fn ws_per_ip_cap_releases_on_drop() {
        let lim = Arc::new(PublicLimits::new(PublicLimitsConfig {
            ws_max_per_ip: 2,
            ..Default::default()
        }));
        let a: IpAddr = "203.0.113.7".parse().unwrap();
        let g1 = lim.try_acquire_ws(a).unwrap();
        let _g2 = lim.try_acquire_ws(a).unwrap();
        assert!(lim.try_acquire_ws(a).is_err());
        assert!(lim.try_acquire_ws("203.0.113.8".parse().unwrap()).is_ok());
        drop(g1);
        assert!(lim.try_acquire_ws(a).is_ok());
    }

    #[test]
    fn client_ip_resolution_and_ipv6_grouping() {
        let peer: IpAddr = "10.0.0.2".parse().unwrap();
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "1.1.1.1, 198.51.100.9".parse().unwrap());
        h.insert("x-real-ip", "198.51.100.10".parse().unwrap());
        // Headers ignored unless the proxy is trusted.
        assert_eq!(resolve_client_ip(&h, Some(peer), false), peer);
        // Right-most XFF entry (appended by our proxy) wins over spoofable left entries.
        assert_eq!(
            resolve_client_ip(&h, Some(peer), true),
            "198.51.100.9".parse::<IpAddr>().unwrap()
        );
        h.remove("x-forwarded-for");
        assert_eq!(
            resolve_client_ip(&h, Some(peer), true),
            "198.51.100.10".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            rate_key("2001:db8:1:2:aaaa::1".parse().unwrap()),
            rate_key("2001:db8:1:2:bbbb::9".parse().unwrap())
        );
        assert_eq!(
            rate_key("::ffff:203.0.113.7".parse().unwrap()),
            "203.0.113.7".parse::<IpAddr>().unwrap()
        );
    }

    #[tokio::test]
    async fn public_router_rate_limits_but_internal_router_does_not() {
        let (_d, st) = empty_state(99);
        let st = st.with_public_limits(PublicLimitsConfig {
            rate_limit_rps: 1,
            rate_limit_burst: 2,
            ..Default::default()
        });
        let public = build_router(st.clone());
        let internal = build_internal_router(st);
        assert_eq!(get_json(&public, "/health").await.0, StatusCode::OK);
        assert_eq!(get_json(&public, "/health").await.0, StatusCode::OK);
        let (code, v) = get_json(&public, "/health").await;
        assert_eq!(code, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(v["error"]["code"], "RATE_LIMITED");
        for _ in 0..10 {
            assert_eq!(get_json(&internal, "/health").await.0, StatusCode::OK);
        }
    }

    #[tokio::test]
    async fn markets_cached_per_synced_block() {
        let (_d, st) = empty_state(100);
        let app = build_router(st.clone());
        let (code, v) = get_json(&app, "/v1/markets").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(v["markets"].as_array().unwrap().len(), 0);
        assert_eq!(st.markets_cache.lock().await.as_ref().unwrap().synced_block, 99);

        // A new block changes synced_block, so the cached (empty) list is not served.
        st.engine
            .apply_block(&HiveBlock {
                block_num: 100,
                block_id: format!("{:040x}", 100u64),
                previous: format!("{:040x}", 99u64),
                timestamp: "2026-12-15T06:00:00".into(),
                witness: "w1".into(),
                transactions: vec![HiveTransaction {
                    tx_id: "tx_tok".into(),
                    operations: vec![
                        HiveOperation::Transfer(L1TransferOp {
                            from: "alice".into(),
                            to: TOKEN_CREATE_FEE_ACCOUNT.into(),
                            amount_raw: SYMBOL_RESERVE_HIVE_RAW,
                            asset: L1Asset::Hive,
                            memo: "hivedex:reserve:CACHED".into(),
                        }),
                        HiveOperation::CustomJson(CustomJsonOp {
                            id: PROTOCOL_ID.into(),
                            required_auths: vec!["alice".into()],
                            required_posting_auths: vec![],
                            json: r#"{"op":"token.create","symbol":"CACHED","precision":3,"max_supply":"1000","initial_supply":"1000","mintable":false}"#.into(),
                        }),
                    ],
                }],
            })
            .unwrap();
        let (code, v) = get_json(&app, "/v1/markets").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(v["markets"][0]["symbol"], "CACHED");
        assert_eq!(st.markets_cache.lock().await.as_ref().unwrap().synced_block, 100);
    }

    fn token_block(block_num: u64, ops: Vec<HiveOperation>) -> HiveBlock {
        HiveBlock {
            block_num,
            block_id: format!("{block_num:040x}"),
            previous: format!("{:040x}", block_num - 1),
            timestamp: "2026-12-15T06:00:00".into(),
            witness: "w1".into(),
            transactions: vec![HiveTransaction { tx_id: format!("tx{block_num}"), operations: ops }],
        }
    }

    fn custom_json(account: &str, json: &str) -> HiveOperation {
        HiveOperation::CustomJson(CustomJsonOp {
            id: PROTOCOL_ID.into(),
            required_auths: vec![account.into()],
            required_posting_auths: vec![],
            json: json.into(),
        })
    }

    #[tokio::test]
    async fn holder_list_is_computed_once_per_request_and_block() {
        let (_d, st) = empty_state(100);
        let app = build_router(st.clone());
        st.engine
            .apply_block(&token_block(100, vec![
                HiveOperation::Transfer(L1TransferOp {
                    from: "alice".into(),
                    to: TOKEN_CREATE_FEE_ACCOUNT.into(),
                    amount_raw: SYMBOL_RESERVE_HIVE_RAW,
                    asset: L1Asset::Hive,
                    memo: "hivedex:reserve:CACHED".into(),
                }),
                custom_json("alice", r#"{"op":"token.create","symbol":"CACHED","precision":3,"max_supply":"1000","initial_supply":"1000","mintable":false}"#),
            ]))
            .unwrap();

        let (code, first) = get_json(&app, "/v1/tokens/CACHED/holders").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(first["total_holders"], 1);
        {
            let cache = st.scan_cache.lock().unwrap();
            assert_eq!((cache.synced_block, cache.entries.len()), (100, 1));
        }
        // Repeated requests with different page params slice from the SAME cached entry.
        let (_, again) = get_json(&app, "/v1/tokens/cached/holders").await;
        assert_eq!(again, first);
        assert_eq!(st.scan_cache.lock().unwrap().entries.len(), 1);
        get_json(&app, "/v1/tokens/CACHED/holders?limit=5&offset=0").await;
        assert_eq!(st.scan_cache.lock().unwrap().entries.len(), 1);
        // Errors are not stored.
        let (code, _) = get_json(&app, "/v1/tokens/NOSUCH/holders").await;
        assert_eq!(code, StatusCode::NOT_FOUND);
        assert_eq!(st.scan_cache.lock().unwrap().entries.len(), 1);

        // A new block is never answered from the previous block's entries.
        st.engine
            .apply_block(&token_block(101, vec![custom_json(
                "alice",
                r#"{"op":"token.transfer","symbol":"CACHED","to":"bob","amount":"400"}"#,
            )]))
            .unwrap();
        let (_, v) = get_json(&app, "/v1/tokens/CACHED/holders").await;
        assert_eq!(v["total_holders"], 2);
        let cache = st.scan_cache.lock().unwrap();
        assert_eq!((cache.synced_block, cache.entries.len()), (101, 1));
    }

    #[tokio::test]
    async fn health_and_the_internal_listener_do_not_wait_for_public_query_permits() {
        let (_d, st) = empty_state(100);
        let public = build_router(st.clone());
        let internal = build_internal_router(st.clone());
        let _all = Arc::clone(&st.engine_permits)
            .acquire_many_owned(MAX_BLOCKING_QUERIES as u32)
            .await
            .unwrap();
        let within = |app: &Router, path: &'static str| {
            let app = app.clone();
            async move {
                tokio::time::timeout(Duration::from_millis(500), get_json(&app, path))
                    .await
                    .map(|(code, _)| code)
                    .ok()
            }
        };
        // Every public query permit is taken: an ordinary public query waits ...
        assert_eq!(within(&public, "/v1/status").await, None);
        // ... while the health check and the internal listener still answer.
        assert_eq!(within(&public, "/health").await, Some(StatusCode::OK));
        assert_eq!(within(&internal, "/v1/status").await, Some(StatusCode::OK));
        assert_eq!(within(&internal, "/v1/leaderboard/usage").await, Some(StatusCode::OK));
    }

    #[tokio::test]
    async fn health_reports_503_when_lib_stops_advancing() {
        let (_d, st) = empty_state(100);
        let sync = Arc::new(SyncHealth::new(100, 3).with_max_lib_stall(Duration::from_millis(60)));
        let app = build_router(st.clone().with_sync_health(Arc::clone(&sync)));
        // Nothing recorded yet (startup): not a stall.
        assert_eq!(get_json(&app, "/health").await.0, StatusCode::OK);
        sync.record_lib(100);
        assert_eq!(get_json(&app, "/health").await.0, StatusCode::OK);
        tokio::time::sleep(Duration::from_millis(90)).await;
        // The same LIB reported again is not progress.
        sync.record_lib(100);
        let (code, v) = get_json(&app, "/health").await;
        assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
        assert!(v["reason"].as_str().unwrap().contains("has not advanced"), "{v}");
        sync.record_lib(101);
        st.chain_lib.store(101, Ordering::Relaxed);
        assert_eq!(get_json(&app, "/health").await.0, StatusCode::OK);
    }

    #[tokio::test]
    async fn challenge_public_answers_only_own_operator_internal_answers_any() {
        let dir = tempdir().unwrap();
        let engine = Arc::new(Engine::open(dir.path().join("c.redb"), 1).unwrap());
        for b in 1..=1_000u64 {
            engine
                .apply_block(&HiveBlock {
                    block_num: b,
                    block_id: format!("{b:040x}"),
                    previous: format!("{:040x}", b - 1),
                    timestamp: "2026-12-15T06:00:00".into(),
                    witness: "w1".into(),
                    transactions: vec![],
                })
                .unwrap();
        }
        let (ws_tx, _) = broadcast::channel(4);
        let st = AppState::new(engine, Arc::new(AtomicU64::new(1_000)), ws_tx)
            .with_operator_account(Some("alice".into()));
        let public = build_router(st.clone().with_public_limits(PublicLimitsConfig::default()));
        let internal = build_internal_router(st.clone());
        let nonce = "ab".repeat(32);
        let q = |op: &str| format!("/v1/challenge?operator={op}&nonce={nonce}&block=1000");

        let (code, v) = get_json(&public, "/v1/challenge/checkpoints").await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(v["checkpoints"], json!([1000]));

        let (code, own_pub) = get_json(&public, &q("alice")).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(own_pub["operator"], "alice");
        assert_eq!(own_pub["block"], 1000);
        assert_eq!(own_pub["response"].as_str().unwrap().len(), 64);
        let (code, v) = get_json(&public, &q("bob")).await;
        assert_eq!(code, StatusCode::FORBIDDEN);
        assert_eq!(v["error"]["code"], "FOREIGN_OPERATOR");

        let (code, own_int) = get_json(&internal, &q("alice")).await;
        assert_eq!(code, StatusCode::OK);
        assert_eq!(
            own_int, own_pub,
            "both listeners give the same answer for the own operator"
        );
        let (code, bob) = get_json(&internal, &q("bob")).await;
        assert_eq!(code, StatusCode::OK);
        assert_ne!(bob["response"], own_pub["response"]);

        // No operator configured: public refuses everyone.
        let unset = build_router(st.clone().with_operator_account(None));
        let (code, v) = get_json(&unset, &q("alice")).await;
        assert_eq!(code, StatusCode::FORBIDDEN);
        assert_eq!(v["error"]["code"], "NO_OPERATOR");

        // Input validation and unknown checkpoints.
        for (uri, code) in [
            (
                format!(
                    "/v1/challenge?operator=alice&nonce={}&block=1000",
                    "ab".repeat(31)
                ),
                "INVALID_NONCE",
            ),
            (
                format!(
                    "/v1/challenge?operator=alice&nonce={}&block=1000",
                    "zz".repeat(32)
                ),
                "INVALID_NONCE",
            ),
            (
                format!("/v1/challenge?operator=A&nonce={nonce}&block=1000"),
                "INVALID_OPERATOR",
            ),
            (
                format!("/v1/challenge?operator=alice&nonce={nonce}&block=1001"),
                "INVALID_BLOCK",
            ),
            (
                format!("/v1/challenge?operator=alice&nonce={nonce}"),
                "INVALID_BLOCK",
            ),
        ] {
            let (st_code, v) = get_json(&internal, &uri).await;
            assert_eq!(st_code, StatusCode::BAD_REQUEST, "{uri}");
            assert_eq!(v["error"]["code"], code, "{uri}");
        }
        let (code, v) = get_json(
            &public,
            &format!("/v1/challenge?operator=alice&nonce={nonce}&block=2000"),
        )
        .await;
        assert_eq!(code, StatusCode::NOT_FOUND);
        assert_eq!(v["error"]["code"], "CHECKPOINT_NOT_AVAILABLE");
    }

    /// Opens `/v1/ws` over real TCP, sends `frame_header` (no payload) and reports whether the
    /// server hangs up within two seconds.
    async fn ws_server_hangs_up_after(frame_header: &[u8]) -> bool {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (_d, st) = empty_state(100);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, build_internal_router(st)).await.unwrap();
        });

        let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        sock.write_all(
            b"GET /v1/ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
              Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        )
        .await
        .unwrap();
        let mut buf = [0u8; 4096];
        let n = sock.read(&mut buf).await.unwrap();
        assert!(buf[..n].starts_with(b"HTTP/1.1 101"), "upgrade refused");

        sock.write_all(frame_header).await.unwrap();
        let hung_up = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        })
        .await
        .is_ok();
        server.abort();
        hung_up
    }

    #[tokio::test]
    async fn ws_refuses_a_frame_that_declares_more_than_the_message_limit() {
        // Masked binary frame headers: FIN+binary, then a 16-bit or 64-bit length, then the mask key.
        let header_16 = |len: u16| [&[0x82u8, 0x80 | 126][..], &len.to_be_bytes()[..], &[0u8; 4][..]].concat();
        let header_64 = |len: u64| [&[0x82u8, 0x80 | 127][..], &len.to_be_bytes()[..], &[0u8; 4][..]].concat();

        // Declared but unsent payloads over the limit end the connection at once.
        assert!(ws_server_hangs_up_after(&header_16(4_097)).await);
        assert!(ws_server_hangs_up_after(&header_64(1 << 20)).await);
        assert!(ws_server_hangs_up_after(&header_64(15 << 20)).await);
        // A frame within the limit is still awaited.
        assert!(!ws_server_hangs_up_after(&header_16(4_096)).await);
    }
}
