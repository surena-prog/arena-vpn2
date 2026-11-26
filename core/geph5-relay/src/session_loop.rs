use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use bytes::Bytes;
use ed25519_dalek::VerifyingKey;
use futures_concurrency::future::Race;
use geph5_broker_protocol::AccountLevel;
use geph5_misc_rpc::exit::{
    ClientCryptHello, ClientExitCryptPipe, ClientHello, ExitHello, ExitHelloInner,
};
use geph5_misc_rpc::tunnel_command::{RichTunnelCommand, RichTunnelResponse, TunnelCommand};
use geph5_misc_rpc::{read_prepend_length, write_prepend_length};
use geph5_rt::TimeoutExt;
use parking_lot::Mutex;
use picomux::{LivenessConfig, PicoMux};
use pin_project::pin_project;
use rand::Rng;
use sillad::{EitherPipe, Pipe, dialer::Dialer as _};
use stdcode::StdcodeSerializeExt;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, Semaphore, oneshot};

use crate::auth_tokens::AuthManager;
use crate::events::{RelayEvent, emit_event, emit_stage, emit_warn, log_info, log_warn};
use crate::route_dialer::RouteResolver;

const TARGET_SESSION_COUNT: usize = 2;
const HALF_OPEN_MAX_CONCURRENT_DEFAULT: usize = 64;
const HALF_OPEN_MAX_CONCURRENT_MODEM_GUARD: usize = 24;
const HALF_OPEN_PACE_MS: u64 = 18; // ~55.5 dials/sec steady-state (`LN-27` / `FG-08`)
const HALF_OPEN_BURST_TOKENS: u64 = 24;
const HALF_OPEN_BURST_WINDOW_MS: u64 = HALF_OPEN_PACE_MS * (HALF_OPEN_BURST_TOKENS - 1);
const HALF_OPEN_MAX_QUEUE_MS: u64 = 4_500;

/// LN-27 / FG-07: > 24 MiB/s rolling throughput threshold for automatic multi-IP load spreading.
const LOAD_SPREAD_HIGH_WATER_BPS: u64 = 24 * 1024 * 1024;
const LOAD_SPREAD_LOW_WATER_BPS: u64 = 16 * 1024 * 1024;
const LOAD_SPREAD_HOLD_SECS: u32 = 20;

struct HalfOpenGate {
    inflight: Semaphore,
    max_inflight: AtomicUsize,
    next_slot: Mutex<tokio::time::Instant>,
}

impl HalfOpenGate {
    fn new(max_concurrent: usize) -> Self {
        let cap = max_concurrent.max(1);
        Self {
            inflight: Semaphore::new(cap),
            max_inflight: AtomicUsize::new(cap),
            next_slot: Mutex::new(tokio::time::Instant::now()),
        }
    }

    fn set_modem_guard_cap(&self, wifi_modem_guard: bool) {
        let target = if wifi_modem_guard {
            HALF_OPEN_MAX_CONCURRENT_MODEM_GUARD
        } else {
            HALF_OPEN_MAX_CONCURRENT_DEFAULT
        };
        self.max_inflight.store(target, Ordering::Release);
    }

    async fn acquire(&self) -> anyhow::Result<tokio::sync::SemaphorePermit<'_>> {
        let permit = tokio::time::timeout(
            Duration::from_millis(HALF_OPEN_MAX_QUEUE_MS),
            self.inflight.acquire(),
        )
        .await
        .map_err(|_| anyhow::anyhow!("half-open dial storm circuit breaker tripped"))?
        .map_err(|_| anyhow::anyhow!("half-open dial gate closed"))?;

        // Enforce dynamic --wifi-modem-guard cap even on a pre-initialized semaphore.
        let in_use = HALF_OPEN_MAX_CONCURRENT_DEFAULT.saturating_sub(self.inflight.available_permits());
        if in_use > self.max_inflight.load(Ordering::Acquire) {
            return Err(anyhow::anyhow!(
                "half-open concurrent dial cap reached under Wi-Fi modem guard"
            ));
        }

        let sleep_dur = {
            let mut next = self.next_slot.lock();
            let now = tokio::time::Instant::now();
            let floor = now
                .checked_sub(Duration::from_millis(HALF_OPEN_BURST_WINDOW_MS))
                .unwrap_or(now);
            if *next < floor {
                *next = floor;
            }
            let scheduled = *next;
            let wait = scheduled.saturating_duration_since(now);
            if wait > Duration::from_millis(HALF_OPEN_MAX_QUEUE_MS) {
                return Err(anyhow::anyhow!(
                    "half-open dial rate queue exceeded 1200ms storm cap"
                ));
            }
            *next = scheduled + Duration::from_millis(HALF_OPEN_PACE_MS);
            wait
        };

        if !sleep_dur.is_zero() {
            tokio::time::sleep(sleep_dur).await;
        }
        Ok(permit)
    }
}

#[pin_project]
pub struct CountedStream {
    #[pin]
    inner: picomux::Stream,
    tx_counter: Arc<AtomicU64>,
    rx_counter: Arc<AtomicU64>,
}

impl AsyncRead for CountedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.project();
        let before = buf.filled().len();
        let poll = this.inner.poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let delta = buf.filled().len().saturating_sub(before);
            if delta > 0 {
                this.rx_counter.fetch_add(delta as u64, Ordering::Relaxed);
            }
        }
        poll
    }
}

impl AsyncWrite for CountedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.project();
        let poll = this.inner.poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &poll {
            if *n > 0 {
                this.tx_counter.fetch_add(*n as u64, Ordering::Relaxed);
            }
        }
        poll
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.project().inner.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.project().inner.poll_shutdown(cx)
    }
}

struct OpenReq {
    protocol: String,
    dest: String,
    reply: oneshot::Sender<anyhow::Result<picomux::Stream>>,
}

#[derive(Clone)]
pub struct SessionPool {
    send_req: async_channel::Sender<OpenReq>,
    recv_req: async_channel::Receiver<OpenReq>,
    tx_bytes: Arc<AtomicU64>,
    rx_bytes: Arc<AtomicU64>,
    active_sessions: Arc<AtomicUsize>,
    connected_once: Arc<AtomicBool>,
    ready_notify: Arc<Notify>,
    load_spread_active: Arc<AtomicBool>,
    load_spread_notify: Arc<Notify>,
    half_open_gate: Arc<HalfOpenGate>,
    last_ping_ms: Arc<AtomicU64>,
    tier_label: Arc<Mutex<String>>,
}

impl SessionPool {
    pub fn new() -> Self {
        let (send_req, recv_req) = async_channel::bounded(256);
        Self {
            send_req,
            recv_req,
            tx_bytes: Arc::new(AtomicU64::new(0)),
            rx_bytes: Arc::new(AtomicU64::new(0)),
            active_sessions: Arc::new(AtomicUsize::new(0)),
            connected_once: Arc::new(AtomicBool::new(false)),
            ready_notify: Arc::new(Notify::new()),
            load_spread_active: Arc::new(AtomicBool::new(false)),
            load_spread_notify: Arc::new(Notify::new()),
            half_open_gate: Arc::new(HalfOpenGate::new(HALF_OPEN_MAX_CONCURRENT_DEFAULT)),
            last_ping_ms: Arc::new(AtomicU64::new(0)),
            tier_label: Arc::new(Mutex::new("connecting".to_string())),
        }
    }

    pub async fn wait_until_first_session(&self) {
        loop {
            // Register first, then read the flag. `notify_waiters()` wakes only the waiters that
            // are registered at that instant and stores no permit, so the old
            // "check the flag, then start listening" order could miss the only notification this
            // method ever receives: worker #0 connects in the window between the load and the
            // registration, `notify_waiters()` finds nobody, and the secondary workers sleep for
            // the lifetime of the process (`BUG-2026-051`).
            let mut notified = Box::pin(self.ready_notify.notified());
            let _ = notified.as_mut().enable();
            if self.connected_once.load(Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }

    async fn wait_until_load_spread_active(&self) {
        loop {
            let mut notified = Box::pin(self.load_spread_notify.notified());
            let _ = notified.as_mut().enable();
            if self.load_spread_active.load(Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }

    fn update_load_spread_sample(&self, delta_bytes_per_sec: u64, below_low_streak: &mut u32) {
        if delta_bytes_per_sec >= LOAD_SPREAD_HIGH_WATER_BPS {
            *below_low_streak = 0;
            if !self.load_spread_active.swap(true, Ordering::AcqRel) {
                log_info(format!(
                    "[ln27] throughput {:.1} MiB/s exceeded 24 MiB/s threshold; activating multi-IP load spreading",
                    (delta_bytes_per_sec as f64) / (1024.0 * 1024.0)
                ));
                self.load_spread_notify.notify_waiters();
            }
        } else if self.load_spread_active.load(Ordering::Acquire) {
            if delta_bytes_per_sec < LOAD_SPREAD_LOW_WATER_BPS {
                *below_low_streak = below_low_streak.saturating_add(1);
                if *below_low_streak >= LOAD_SPREAD_HOLD_SECS {
                    *below_low_streak = 0;
                    self.load_spread_active.store(false, Ordering::Release);
                }
            } else {
                *below_low_streak = 0;
            }
        }
    }

    pub fn active_sessions_handle(&self) -> Arc<AtomicUsize> {
        self.active_sessions.clone()
    }

    pub async fn open_conn(&self, protocol: &str, dest: &str) -> anyhow::Result<CountedStream> {
        let (tx, rx) = oneshot::channel();
        self.send_req
            .send(OpenReq {
                protocol: protocol.to_string(),
                dest: dest.to_string(),
                reply: tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("session pool closed"))?;

        let stream = rx
            .timeout(Duration::from_secs(20))
            .await
            .context("timed out waiting for active Geph5 session")?
            .context("session open reply dropped")??;

        Ok(CountedStream {
            inner: stream,
            tx_counter: self.tx_bytes.clone(),
            rx_counter: self.rx_bytes.clone(),
        })
    }

    pub async fn run_supervisor(
        &self,
        resolver: RouteResolver,
        socks5_bound: SocketAddr,
        http_bound: Option<SocketAddr>,
    ) -> std::convert::Infallible {
        let modem_guard_direct = resolver.wifi_modem_guard && resolver.upstream_socks5.is_none();
        self.half_open_gate.set_modem_guard_cap(modem_guard_direct);

        // Spawn 1s rolling throughput monitor (`LN-27` / `FG-07`) + 2s JSON stats reporter
        let stats_pool = self.clone();
        geph5_rt::spawn(async move {
            let mut prev_total = stats_pool.tx_bytes.load(Ordering::Relaxed)
                + stats_pool.rx_bytes.load(Ordering::Relaxed);
            let mut below_low_streak = 0u32;
            let mut tick = 0u64;
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                tick = tick.wrapping_add(1);
                let tx = stats_pool.tx_bytes.load(Ordering::Relaxed);
                let rx = stats_pool.rx_bytes.load(Ordering::Relaxed);
                let total = tx.saturating_add(rx);
                let delta = total.saturating_sub(prev_total);
                prev_total = total;
                stats_pool.update_load_spread_sample(delta, &mut below_low_streak);

                if tick % 2 == 0 && stats_pool.connected_once.load(Ordering::Relaxed) {
                    let ping = stats_pool.last_ping_ms.load(Ordering::Relaxed);
                    let tier = stats_pool.tier_label.lock().clone();
                    emit_event(&RelayEvent::Stats {
                        tx_bytes: tx,
                        rx_bytes: rx,
                        ping_ms: if ping > 0 { Some(ping) } else { None },
                        active_sessions: stats_pool.active_sessions.load(Ordering::Relaxed),
                        tier: &tier,
                    });
                }
            }
        })
        .detach();

        // Spawn resilient PicoMux workers: under home Wi-Fi Modem Guard, worker #1 stays
        // dormant (0 extra CPE NAT entries) unless > 24 MiB/s fiber load-spreading activates.
        let mut workers = Vec::with_capacity(TARGET_SESSION_COUNT);
        for slot in 0..TARGET_SESSION_COUNT {
            let pool = self.clone();
            let resolver = resolver.clone();
            workers.push(geph5_rt::spawn(async move {
                if slot > 0 {
                    // Hold secondary worker until primary session #0 has completed
                    // MelPoW / blind-token auth / route fetch and established the tunnel
                    // (`BUG-2026-022`), giving worker #0 100% uncontended CPU & network.
                    pool.wait_until_first_session().await;
                    if modem_guard_direct {
                        pool.wait_until_load_spread_active().await;
                    } else {
                        tokio::time::sleep(Duration::from_millis(1500 * (slot as u64))).await;
                    }
                }
                let mut consecutive_failures = 0u32;
                loop {
                    if slot > 0 && modem_guard_direct && !pool.load_spread_active.load(Ordering::Acquire) {
                        pool.wait_until_load_spread_active().await;
                    }
                    match pool
                        .run_single_session(&resolver, socks5_bound, http_bound, slot)
                        .await
                    {
                        Ok(()) => {
                            consecutive_failures = 0;
                        }
                        Err(err) => {
                            consecutive_failures = consecutive_failures.saturating_add(1);
                            log_warn(format!(
                                "session worker #{slot} ended (attempt #{consecutive_failures}): {err:#}"
                            ));
                            if consecutive_failures == 3 {
                                emit_warn("session_retry", &format!("Retrying Geph5 session: {err}"));
                            }
                            let backoff_ms = (400u64 * (1u64 << consecutive_failures.min(4)))
                                .min(6_000)
                                + rand::rng().random_range(0..350);
                            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                        }
                    }
                }
            }));
        }

        futures_util::future::pending().await
    }

    async fn run_single_session(
        &self,
        resolver: &RouteResolver,
        socks5_bound: SocketAddr,
        http_bound: Option<SocketAddr>,
        slot: usize,
    ) -> anyhow::Result<()> {
        let (resolved, authed_pipe, bridge_proto, bridge_addr, initial_rtt_ms) = loop {
            let resolved = resolver.resolve_for_slot(slot).await?;
            if slot == 0 && !self.connected_once.load(Ordering::Relaxed) {
                emit_stage("dialing_bridge", "Establishing Sosistab3 / Meeklike session");
            }

            let dial_started = Instant::now();
            let dial_outcome: anyhow::Result<_> = async {
                let wan_dial_permit = if resolver.upstream_socks5.is_some() {
                    None
                } else {
                    Some(self.half_open_gate.acquire().await?)
                };
                let raw_pipe_res = resolved
                    .dialer
                    .dial()
                    .timeout(Duration::from_secs(20))
                    .await;
                drop(wan_dial_permit);
                let raw_pipe = raw_pipe_res
                    .context("bridge/exit dial timed out after 20s")?
                    .context("bridge/exit dial failed")?;

                let bridge_proto = raw_pipe.protocol().to_string();
                let bridge_addr = raw_pipe.remote_addr().unwrap_or("unknown").to_string();
                let initial_rtt_ms = dial_started.elapsed().as_millis() as u64;

                let authed_pipe = authenticate_exit_pipe(
                    resolver.auth.as_ref(),
                    raw_pipe,
                    resolved.exit_pubkey,
                )
                .timeout(Duration::from_secs(15))
                .await
                .context("exit ClientHello authentication timed out")??;

                Ok((authed_pipe, bridge_proto, bridge_addr, initial_rtt_ms))
            }
            .await;

            match dial_outcome {
                Ok((authed_pipe, bridge_proto, bridge_addr, initial_rtt_ms)) => {
                    break (resolved, authed_pipe, bridge_proto, bridge_addr, initial_rtt_ms);
                }
                Err(err) if resolved.used_zero_rtt_cache => {
                    log_warn(format!(
                        "0-RTT cached route failed ({err:#}); invalidating cache and fetching fresh route immediately"
                    ));
                    resolver.invalidate_zero_rtt_cache(resolved.cache_key.as_deref());
                    continue;
                }
                Err(err) => return Err(err),
            }
        };

        let tier_str = match resolved.account_level {
            Some(AccountLevel::Plus) => "plus",
            Some(AccountLevel::Free) => "free",
            None => "direct",
        };
        *self.tier_label.lock() = tier_str.to_string();
        if initial_rtt_ms > 0 {
            self.last_ping_ms.store(initial_rtt_ms, Ordering::Relaxed);
        }

        log_info(format!(
            "worker #{slot} authenticated to exit {}/{} via {bridge_proto} ({bridge_addr}) in {initial_rtt_ms}ms [tier={tier_str}]",
            resolved.exit.country.alpha2(),
            resolved.exit.city
        ));

        self.proxy_picomux_session(
            slot,
            resolver.auth.as_ref(),
            resolved.account_level == Some(AccountLevel::Plus),
            authed_pipe,
            socks5_bound,
            http_bound,
            resolved.exit.country.alpha2(),
            &resolved.exit.city,
            tier_str,
            &bridge_proto,
            &bridge_addr,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn proxy_picomux_session(
        &self,
        _slot: usize,
        auth: Option<&AuthManager>,
        is_plus: bool,
        pipe: impl Pipe,
        socks5_bound: SocketAddr,
        http_bound: Option<SocketAddr>,
        exit_country: &str,
        exit_city: &str,
        tier_str: &str,
        bridge_proto: &str,
        bridge_addr: &str,
    ) -> anyhow::Result<()> {
        let (read, write) = tokio::io::split(pipe);
        let mut mux = PicoMux::new(read, write);
        mux.set_liveness(LivenessConfig {
            ping_interval: Duration::from_secs(180),
            timeout: Duration::from_secs(60),
        });
        mux.set_debloat(true);

        // Mandatory stream #0 on Geph5 exits: session metadata JSON object ("{}")
        // Matches upstream `geph5-client/src/session.rs`: open stream #0 and drop our handle
        // immediately so stream #0 closes cleanly after registering session metadata on the exit.
        let metadata_stream = mux
            .open(b"{}")
            .timeout(Duration::from_secs(10))
            .await
            .context("timed out opening Geph5 session metadata stream")?
            .context("failed opening Geph5 session metadata stream")?;
        drop(metadata_stream);

        self.active_sessions.fetch_add(1, Ordering::AcqRel);
        let active_ref = self.active_sessions.clone();
        scopeguard::defer!({
            active_ref.fetch_sub(1, Ordering::AcqRel);
        });

        if !self.connected_once.swap(true, Ordering::AcqRel) {
            emit_stage("ready", "Geph5 tunnel established");
            emit_event(&RelayEvent::Connected {
                socks5: socks5_bound,
                http: http_bound,
                exit_country,
                exit_city,
                tier: tier_str,
                bridge_proto,
                bridge_addr,
            });
            self.ready_notify.notify_waiters();
        }

        let mux = Arc::new(mux);

        let bw_loop = async {
            if is_plus {
                if let Some(auth_mgr) = auth {
                    auth_mgr.ensure_bw_refiller_started();
                    return auth_mgr.run_session_bw_accounting(&mux).await;
                }
            }
            futures_util::future::pending::<anyhow::Result<()>>().await
        };

        let serve_requests = async {
            loop {
                let wait_dead = mux.wait_until_dead();
                let next_req = async {
                    let req = self
                        .recv_req
                        .recv()
                        .await
                        .context("session request channel closed")?;
                    if let Some(lat) = mux.last_latency() {
                        let ms = lat.as_millis() as u64;
                        if ms > 0 {
                            self.last_ping_ms.store(ms, Ordering::Relaxed);
                        }
                    }
                    let mux = mux.clone();
                    geph5_rt::spawn(async move {
                        let res = open_rich_tunnel_stream(&mux, &req.protocol, &req.dest).await;
                        let _ = req.reply.send(res);
                    })
                    .detach();
                    anyhow::Ok(())
                };
                (wait_dead, next_req).race().await?;
                // Balance active sessions by lightly yielding when latency is known
                if let Some(lat) = mux.last_latency() {
                    let pause = lat.mul_f64(rand::rng().random_range(0.0..0.15));
                    if pause > Duration::from_millis(1) {
                        tokio::time::sleep(pause.min(Duration::from_millis(40))).await;
                    }
                }
            }
            #[allow(unreachable_code)]
            anyhow::Ok(())
        };

        (bw_loop, serve_requests).race().await
    }
}

async fn open_rich_tunnel_stream(
    mux: &PicoMux,
    protocol: &str,
    dest: &str,
) -> anyhow::Result<picomux::Stream> {
    let cmd = TunnelCommand::Rich(RichTunnelCommand {
        protocol: protocol.to_string(),
        host: dest.to_string(),
    });
    let mut stream = mux
        .open(cmd.to_string().as_bytes())
        .timeout(Duration::from_secs(15))
        .await
        .context("timed out opening PicoMux stream")??;

    let raw_resp = read_prepend_length(&mut stream)
        .timeout(Duration::from_secs(15))
        .await
        .context("timed out waiting for RichTunnelResponse")??;
    let parsed: RichTunnelResponse =
        serde_json::from_slice(&raw_resp).context("malformed RichTunnelResponse from exit")?;
    match parsed {
        RichTunnelResponse::Success { .. } => Ok(stream),
        RichTunnelResponse::Fail(reason) => {
            anyhow::bail!("exit failed connecting to {protocol}://{dest}: {reason}")
        }
    }
}

async fn authenticate_exit_pipe<P: Pipe>(
    auth: Option<&AuthManager>,
    mut pipe: P,
    pubkey: VerifyingKey,
) -> anyhow::Result<EitherPipe<P, ClientExitCryptPipe>> {
    let credentials: Bytes = match auth {
        Some(auth_mgr) => {
            let (level, token, sig) = auth_mgr.get_connect_token().await?;
            (level, token, sig).stdcode().into()
        }
        None => Bytes::new(),
    };

    match pipe.shared_secret().map(|s| s.to_owned()) {
        Some(ss) => {
            let challenge: [u8; 32] = rand::random();
            let client_hello = ClientHello {
                credentials,
                crypt_hello: ClientCryptHello::SharedSecretChallenge(challenge),
            };
            write_prepend_length(&client_hello.stdcode(), &mut pipe).await?;

            let exit_resp: ExitHello =
                stdcode::deserialize(&read_prepend_length(&mut pipe).await?)
                    .context("cannot deserialize ExitHello")?;
            pubkey
                .verify_strict(
                    &(client_hello, &exit_resp.inner).stdcode(),
                    &exit_resp.signature,
                )
                .context("ExitHello Ed25519 signature verification failed")?;

            match exit_resp.inner {
                ExitHelloInner::SharedSecretResponse(resp_mac) => {
                    let expected = blake3::keyed_hash(&challenge, &ss);
                    if resp_mac != expected {
                        anyhow::bail!("ExitHello shared-secret MAC mismatch");
                    }
                    Ok(EitherPipe::Left(pipe))
                }
                ExitHelloInner::Reject(reason) => {
                    anyhow::bail!("exit rejected session: {reason}")
                }
                _ => anyhow::bail!("unexpected ExitHello response variant for Sosistab3 pipe"),
            }
        }
        None => {
            let my_esk = x25519_dalek::EphemeralSecret::random_from_rng(rand_core::OsRng);
            let client_hello = ClientHello {
                credentials,
                crypt_hello: ClientCryptHello::X25519((&my_esk).into()),
            };
            write_prepend_length(&client_hello.stdcode(), &mut pipe).await?;

            let exit_resp: ExitHello =
                stdcode::deserialize(&read_prepend_length(&mut pipe).await?)
                    .context("cannot deserialize ExitHello")?;
            pubkey
                .verify_strict(
                    &(client_hello, &exit_resp.inner).stdcode(),
                    &exit_resp.signature,
                )
                .context("ExitHello Ed25519 signature verification failed")?;

            match exit_resp.inner {
                ExitHelloInner::X25519(their_epk) => {
                    let shared = my_esk.diffie_hellman(&their_epk);
                    let read_key = blake3::derive_key("e2c", shared.as_bytes());
                    let write_key = blake3::derive_key("c2e", shared.as_bytes());
                    Ok(EitherPipe::Right(ClientExitCryptPipe::new(
                        pipe, read_key, write_key,
                    )))
                }
                ExitHelloInner::Reject(reason) => {
                    anyhow::bail!("exit rejected direct session: {reason}")
                }
                _ => anyhow::bail!("unexpected ExitHello response variant for direct pipe"),
            }
        }
    }
}

#[cfg(test)]
mod ready_wakeup_tests {
    use super::*;
    use tokio::runtime::Builder;
    use tokio::time::timeout;

    fn pool_runtime() -> tokio::runtime::Runtime {
        Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("test runtime")
    }

    /// A pool that is already connected must answer without waiting at all.
    #[test]
    fn returns_immediately_when_already_connected() {
        let rt = pool_runtime();
        let pool = SessionPool::new();
        pool.connected_once.store(true, Ordering::Release);
        rt.block_on(async {
            timeout(Duration::from_secs(2), pool.wait_until_first_session())
                .await
                .expect("must not wait when the pool is already connected");
        });
    }

    /// A waiter that starts first is woken by the notification that follows.
    #[test]
    fn wakes_up_when_the_first_session_arrives_later() {
        let rt = pool_runtime();
        let pool = Arc::new(SessionPool::new());
        let waiter = {
            let pool = pool.clone();
            rt.spawn(async move { pool.wait_until_first_session().await })
        };
        rt.block_on(async { tokio::task::yield_now().await });
        pool.connected_once.store(true, Ordering::Release);
        pool.ready_notify.notify_waiters();
        let joined = rt.block_on(async { timeout(Duration::from_secs(2), waiter).await });
        assert!(
            matches!(joined, Ok(Ok(()))),
            "waiter was not woken by notify_waiters()"
        );
    }

    /// The regression itself: the notifier runs while the waiter is between "flag was false" and
    /// "registered again". With the old check-then-register order this loop hangs; with the
    /// registered-before-check order it cannot, because `enable()` happens before the load.
    #[test]
    fn a_notification_racing_the_waiter_is_never_lost() {
        let rt = pool_runtime();
        for iteration in 0..200 {
            let pool = Arc::new(SessionPool::new());
            let waiter = {
                let pool = pool.clone();
                rt.spawn(async move { pool.wait_until_first_session().await })
            };
            rt.block_on(async { tokio::task::yield_now().await });
            pool.connected_once.store(true, Ordering::Release);
            pool.ready_notify.notify_waiters();
            let joined = rt.block_on(async { timeout(Duration::from_secs(2), waiter).await });
            assert!(
                matches!(joined, Ok(Ok(()))),
                "iteration {iteration}: the readiness notification was lost and the worker slept on"
            );
        }
    }

    #[test]
    fn ln27_load_spread_activates_above_24mib_and_holds_hysteresis() {
        let rt = pool_runtime();
        let pool = Arc::new(SessionPool::new());
        let waiter = {
            let pool = pool.clone();
            rt.spawn(async move { pool.wait_until_load_spread_active().await })
        };
        rt.block_on(async { tokio::task::yield_now().await });

        let mut streak = 0u32;
        pool.update_load_spread_sample(12 * 1024 * 1024, &mut streak);
        assert!(!pool.load_spread_active.load(Ordering::Acquire));

        pool.update_load_spread_sample(25 * 1024 * 1024, &mut streak);
        assert!(pool.load_spread_active.load(Ordering::Acquire));
        let joined = rt.block_on(async { timeout(Duration::from_secs(1), waiter).await });
        assert!(matches!(joined, Ok(Ok(()))));

        for _ in 0..(LOAD_SPREAD_HOLD_SECS - 1) {
            pool.update_load_spread_sample(8 * 1024 * 1024, &mut streak);
            assert!(pool.load_spread_active.load(Ordering::Acquire));
        }
        pool.update_load_spread_sample(8 * 1024 * 1024, &mut streak);
        assert!(!pool.load_spread_active.load(Ordering::Acquire));
    }

    #[test]
    fn ln27_half_open_gate_allows_burst_and_paces_excess() {
        let rt = pool_runtime();
        rt.block_on(async {
            let gate = HalfOpenGate::new(HALF_OPEN_MAX_CONCURRENT_DEFAULT);
            tokio::time::sleep(Duration::from_millis(HALF_OPEN_BURST_WINDOW_MS + 10)).await;
            let t0 = tokio::time::Instant::now();
            for _ in 0..HALF_OPEN_BURST_TOKENS {
                let p = gate.acquire().await.unwrap();
                drop(p);
            }
            assert!(t0.elapsed() < Duration::from_millis(35));

            let t1 = tokio::time::Instant::now();
            let p = gate.acquire().await.unwrap();
            drop(p);
            assert!(t1.elapsed() >= Duration::from_millis(HALF_OPEN_PACE_MS / 2));
        });
    }
}
