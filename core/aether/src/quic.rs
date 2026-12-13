use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use quiche::h3;
use quiche::h3::NameValue;
use rand::{Rng, RngExt};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};

use crate::masque::{self, CapsuleParser};
use crate::noize::{self, NoizeConfig};
use crate::opener::{KeptOpen, Opener};
use crate::tls::{self, TlsParams};
use crate::{consts, error::AetherError, error::Result};

#[derive(Debug, thiserror::Error)]
pub enum QuicError {
    #[error("no spare dcids for migration")]
    NoSpareConnectionIds,
    #[error("verify timeout")]
    VerifyTimeout,
    #[error("status {0}")]
    Status(String),
    #[error("closed before data-plane confirmation")]
    ClosedBeforeConfirmation,
}

pub const MAX_DATAGRAM_SIZE: usize = 1350;
pub const MIN_DATAGRAM_SIZE: usize = 1200;

fn net_queue() -> usize {
    crate::sysprofile::channel_capacity()
}

pub(crate) async fn bind_udp_fast(bind_addr: SocketAddr) -> Result<UdpSocket> {
    use socket2::{Domain, Socket, Type};
    let domain = if bind_addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::DGRAM, None).map_err(AetherError::Io)?;
    sock.set_nonblocking(true).map_err(AetherError::Io)?;

    let buf_size = crate::sysprofile::udp_socket_buf_bytes();
    let _ = sock.set_recv_buffer_size(buf_size);
    let _ = sock.set_send_buffer_size(buf_size);
    crate::egress::apply(socket2::SockRef::from(&sock)).map_err(AetherError::Io)?;

    sock.bind(&bind_addr.into()).map_err(AetherError::Io)?;
    UdpSocket::from_std(sock.into()).map_err(AetherError::Io)
}

#[derive(Debug, Clone)]
pub enum Control {
    Migrate,
    Close,
}

#[derive(Debug, Clone)]
pub struct AssignedAddr {
    pub ip: IpAddr,
    pub prefix: u8,
}

#[derive(Debug, Clone)]
pub struct TunnelConfig {
    pub peer: SocketAddr,
    pub sni: String,
    pub authority: String,
    pub path: String,
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub ech_config_list: Option<Vec<u8>>,
    pub noize: NoizeConfig,
    pub local_ipv4: Ipv4Addr,
    pub quiet: bool,
    pub max_datagram: usize,
    pub opener: Opener,
}

impl TunnelConfig {
    pub fn datagram_budget(&self) -> usize {
        self.max_datagram
            .clamp(MIN_DATAGRAM_SIZE, MAX_DATAGRAM_SIZE)
    }
}

pub struct Channels {
    pub outbound_tx: mpsc::Sender<Vec<u8>>,
    pub inbound_rx: mpsc::Receiver<Vec<u8>>,
    pub ctrl_tx: mpsc::Sender<Control>,
}

pub fn channels() -> (Channels, Internals) {
    let (outbound_tx, outbound_rx) = mpsc::channel(net_queue());
    let (inbound_tx, inbound_rx) = mpsc::channel(net_queue());
    let (ctrl_tx, ctrl_rx) = mpsc::channel(16);

    (
        Channels {
            outbound_tx,
            inbound_rx,
            ctrl_tx,
        },
        Internals {
            outbound_rx,
            inbound_tx,
            ctrl_rx,
        },
    )
}

pub struct Internals {
    outbound_rx: mpsc::Receiver<Vec<u8>>,
    inbound_tx: mpsc::Sender<Vec<u8>>,
    ctrl_rx: mpsc::Receiver<Control>,
}

impl Internals {
    pub fn into_parts(
        self,
    ) -> (
        mpsc::Receiver<Vec<u8>>,
        mpsc::Sender<Vec<u8>>,
        mpsc::Receiver<Control>,
    ) {
        (self.outbound_rx, self.inbound_tx, self.ctrl_rx)
    }
}

type NetPacket = (SocketAddr, SocketAddr, Vec<u8>);

pub(crate) fn bind_addr_for(peer: &SocketAddr) -> SocketAddr {
    if peer.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    }
}

fn random_scid() -> [u8; 16] {
    let mut scid = [0u8; 16];
    rand::rng().fill_bytes(&mut scid);
    scid
}

/// A QUIC connection to `peer`, named `sni` in its ClientHello, ready for its first packet: on it
/// what the fingerprint sets on each connection (see `tls::prepare_quic`), and the ECH key `ech`
/// when there is one. A key that cannot be set fails the connection.
fn connect(
    sni: &str,
    local: SocketAddr,
    peer: SocketAddr,
    config: &mut quiche::Config,
    ech: Option<&[u8]>,
) -> Result<quiche::Connection> {
    let scid_bytes = random_scid();
    let scid = quiche::ConnectionId::from_ref(&scid_bytes);
    let mut conn = quiche::connect(Some(sni), &scid, local, peer, config)?;
    tls::prepare_quic(&mut conn)?;
    if let Some(ech) = ech {
        tls::inject_ech(&mut conn, ech)?;
    }
    Ok(conn)
}

const QUIC_V2_VERSION: u32 = 0x6b33_43cf;
const QUIC_V1_VERSION: u32 = 0x0000_0001;
pub(crate) const QUIC_V2_BAIT_WAIT: Duration = Duration::from_millis(600);
const QUIC_V2_BAIT_LEN: usize = 1200;
const QUIC_FAKE_INITIAL_LEN: usize = 1200;
const QUIC_FAKE_INITIAL_TTL: u32 = 3;
const QUIC_INITIAL_REORDER_PACE: Duration = Duration::from_millis(1);
const RETIRED_SOCKET_GC_DELAY: Duration = Duration::from_secs(5);
const MIN_PROACTIVE_MIGRATE_DCIDS: usize = 2;

pub(crate) fn quic_v2_bait_enabled() -> bool {
    !matches!(
        crate::settings::var("AETHER_QUIC_V2").as_deref(),
        Ok("0") | Ok("off") | Ok("false") | Ok("no")
    )
}

pub(crate) fn quic_fake_initial_enabled() -> bool {
    matches!(
        std::env::var("AETHER_QUIC_FAKE_INITIAL").as_deref(),
        Ok("1") | Ok("on") | Ok("true") | Ok("yes")
    )
}

pub(crate) fn quic_initial_reorder_enabled() -> bool {
    matches!(
        std::env::var("AETHER_QUIC_REORDER").as_deref(),
        Ok("1") | Ok("on") | Ok("true") | Ok("yes")
    )
}

fn proactive_migrate_interval() -> Option<Duration> {
    match std::env::var("AETHER_QUIC_MIGRATE_SECS").as_deref() {
        Ok("0") | Ok("off") | Ok("false") | Ok("no") | Ok("") | Err(_) => None,
        Ok(raw) => {
            let base = raw
                .trim()
                .parse::<u64>()
                .ok()
                .filter(|&s| s > 0)
                .map(|s| s.clamp(15, 3600))?;
            let jitter = rand::rng().random_range(0..=15);
            Some(Duration::from_secs(base + jitter))
        }
    }
}

fn peer_is_public_unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_loopback()
                && !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_unspecified()
                && !v4.is_multicast()
                && !v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return peer_is_public_unicast(IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && (seg0 & 0xfe00) != 0xfc00
                && (seg0 & 0xffc0) != 0xfe80
        }
    }
}

fn build_fake_quic_initial() -> Vec<u8> {
    let mut rng = rand::rng();
    let mut dcid = [0u8; 8];
    let mut scid = [0u8; 8];
    rng.fill_bytes(&mut dcid);
    rng.fill_bytes(&mut scid);

    let mut pkt = Vec::with_capacity(QUIC_FAKE_INITIAL_LEN);
    pkt.push(0xc3);
    pkt.extend_from_slice(&QUIC_V1_VERSION.to_be_bytes());
    pkt.push(dcid.len() as u8);
    pkt.extend_from_slice(&dcid);
    pkt.push(scid.len() as u8);
    pkt.extend_from_slice(&scid);
    pkt.push(0x00);

    let remaining = QUIC_FAKE_INITIAL_LEN - pkt.len() - 2;
    pkt.extend_from_slice(&quic_varint2(remaining as u64));
    let tail_start = pkt.len();
    pkt.resize(QUIC_FAKE_INITIAL_LEN, 0);
    rng.fill_bytes(&mut pkt[tail_start..]);
    noize::shape_qdpi_prefix_from(&mut pkt, tail_start);
    pkt
}

fn set_udp_hop_limit(sock: &UdpSocket, is_ipv4: bool, ttl: u32) -> std::io::Result<u32> {
    if is_ipv4 {
        let saved = sock.ttl().unwrap_or(64).clamp(32, 255);
        sock.set_ttl(ttl)?;
        return Ok(saved);
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let fd = sock.as_raw_fd();
        let mut cur: libc::c_int = 64;
        let mut cur_len: libc::socklen_t = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let _ = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_UNICAST_HOPS,
                (&mut cur as *mut libc::c_int).cast(),
                &mut cur_len,
            )
        };
        let saved = if (1..=255).contains(&cur) {
            (cur as u32).max(32)
        } else {
            64
        };
        let low: libc::c_int = ttl as libc::c_int;
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_UNICAST_HOPS,
                (&low as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(saved)
    }
    #[cfg(not(unix))]
    {
        let _ = (sock, ttl);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "ipv6 hop limit control unsupported on platform",
        ))
    }
}

fn restore_udp_hop_limit(sock: &UdpSocket, is_ipv4: bool, saved: u32) {
    if is_ipv4 {
        let _ = sock.set_ttl(saved);
        return;
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let val: libc::c_int = saved as libc::c_int;
        let _ = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_UNICAST_HOPS,
                (&val as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
    }
}

async fn send_fake_quic_initials(_sock: &UdpSocket, local: SocketAddr, peer: SocketAddr) {
    if !quic_fake_initial_enabled() {
        return;
    }
    // Never inject low-TTL UDP decoys into a local relay or private/loopback peer
    // where hop limit `3` would reach the listener instead of expiring on WAN.
    if crate::upstream::relay_target(local, peer) != peer || !peer_is_public_unicast(peer.ip()) {
        return;
    }
    // Emit from a throwaway ephemeral UDP socket so `ICMP Time Exceeded` at hop 3
    // never sets `EHOSTUNREACH` on the real QUIC socket or poisons its CGNAT 5-tuple!
    let decoy_sock = match bind_udp_fast(bind_addr_for(&peer)).await {
        Ok(s) => s,
        Err(_) => return,
    };
    let is_ipv4 = peer.is_ipv4();
    let saved = match set_udp_hop_limit(&decoy_sock, is_ipv4, QUIC_FAKE_INITIAL_TTL) {
        Ok(s) => s,
        Err(_) => return,
    };
    for _ in 0..2 {
        let decoy = build_fake_quic_initial();
        let _ = decoy_sock.send_to(&decoy, peer).await;
    }
    restore_udp_hop_limit(&decoy_sock, is_ipv4, saved);
}

fn reorder_initial_indices(count: usize) -> Vec<usize> {
    if count >= 2 {
        let mut order = Vec::with_capacity(count);
        order.push(1);
        order.push(0);
        for idx in 2..count {
            order.push(idx);
        }
        order
    } else {
        (0..count).collect()
    }
}

fn quic_varint2(value: u64) -> [u8; 2] {
    (((value & 0x3fff) as u16) | 0x4000).to_be_bytes()
}

fn build_version_bait() -> Vec<u8> {
    let mut rng = rand::rng();
    let mut dcid = [0u8; 8];
    let mut scid = [0u8; 8];
    rng.fill_bytes(&mut dcid);
    rng.fill_bytes(&mut scid);

    let mut pkt = Vec::with_capacity(QUIC_V2_BAIT_LEN);
    pkt.push(0xc3);
    pkt.extend_from_slice(&QUIC_V2_VERSION.to_be_bytes());
    pkt.push(dcid.len() as u8);
    pkt.extend_from_slice(&dcid);
    pkt.push(scid.len() as u8);
    pkt.extend_from_slice(&scid);
    pkt.push(0x00);

    let remaining = QUIC_V2_BAIT_LEN - pkt.len() - 2;
    pkt.extend_from_slice(&quic_varint2(remaining as u64));
    let mut pn = [0u8; 4];
    rng.fill_bytes(&mut pn);
    pkt.extend_from_slice(&pn);
    pkt.resize(QUIC_V2_BAIT_LEN, 0);
    pkt
}

pub(crate) async fn send_version_bait(
    sock: &UdpSocket,
    target: SocketAddr,
    wait: Duration,
    tries: usize,
) {
    let bait = build_version_bait();
    let connected = sock.peer_addr().is_ok();
    let mut buf = [0u8; 2048];

    for attempt in 0..tries.max(1) {
        let sent = if connected {
            sock.send(&bait).await
        } else {
            sock.send_to(&bait, target).await
        };
        if sent.is_err() {
            return;
        }

        let answered = tokio::time::timeout(wait, async {
            if connected {
                sock.recv(&mut buf).await
            } else {
                sock.recv_from(&mut buf).await.map(|(n, _)| n)
            }
        })
        .await;

        match answered {
            Ok(Ok(n)) => {
                log::debug!(
                    "[quic] version-negotiation bait answered with {n} bytes; the path is open for v1"
                );
                return;
            }
            Ok(Err(_)) => return,
            Err(_) => log::trace!(
                "[quic] version-negotiation bait attempt {} went unanswered",
                attempt + 1
            ),
        }
    }
}

struct PathEntry {
    local: SocketAddr,
    handle: tokio::task::JoinHandle<()>,
    _detour: crate::upstream::DetourGuard,
    retired_at: Option<Instant>,
}

#[derive(Default)]
struct ReaderGuard {
    entries: Vec<PathEntry>,
}

impl ReaderGuard {
    fn insert(
        &mut self,
        local: SocketAddr,
        handle: tokio::task::JoinHandle<()>,
        detour: crate::upstream::DetourGuard,
    ) {
        self.entries.push(PathEntry {
            local,
            handle,
            _detour: detour,
            retired_at: None,
        });
    }

    fn retire_except(&mut self, active_local: SocketAddr, now: Instant) {
        for entry in &mut self.entries {
            if entry.local != active_local && entry.retired_at.is_none() {
                entry.retired_at = Some(now);
            }
        }
    }

    fn has_retired(&self) -> bool {
        self.entries.iter().any(|e| e.retired_at.is_some())
    }

    fn reap_expired(
        &mut self,
        sockets: &mut HashMap<SocketAddr, Arc<UdpSocket>>,
        now: Instant,
        delay: Duration,
    ) -> usize {
        let mut reaped = 0;
        let mut i = 0;
        while i < self.entries.len() {
            let expired = self.entries[i]
                .retired_at
                .map_or(false, |t| now.saturating_duration_since(t) >= delay);
            if expired {
                let entry = self.entries.swap_remove(i);
                sockets.remove(&entry.local);
                entry.handle.abort();
                reaped += 1;
            } else {
                i += 1;
            }
        }
        reaped
    }
}

impl Drop for ReaderGuard {
    fn drop(&mut self) {
        for entry in self.entries.drain(..) {
            entry.handle.abort();
        }
    }
}

fn spawn_reader(
    sock: Arc<UdpSocket>,
    local: SocketAddr,
    tx: mpsc::Sender<NetPacket>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        let mut transient_errors = 0u32;
        loop {
            match sock.recv_from(&mut buf).await {
                Ok((n, observed)) => {
                    transient_errors = 0;
                    let from = crate::upstream::real_source(local, observed);
                    log::trace!("recv {n} bytes from {from}");
                    if tx.send((local, from, buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
                Err(e)
                    if crate::egress::is_transient_socket_error(&e)
                        && transient_errors < crate::egress::MAX_TRANSIENT_RECV_ERRORS =>
                {
                    transient_errors += 1;
                    log::debug!("transient recv error: {e}; retrying");
                    tokio::time::sleep(crate::egress::TRANSIENT_RECV_BACKOFF).await;
                }
                Err(e) => {
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::Interrupted
                            | std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::HostUnreachable
                            | std::io::ErrorKind::NetworkUnreachable
                            | std::io::ErrorKind::ConnectionRefused
                            | std::io::ErrorKind::TimedOut
                    ) {
                        log::trace!("transient udp recv error ignored: {e}");
                        continue;
                    }
                    log::debug!("recv error: {e}");
                    break;
                }
            }
        }
    })
}

pub async fn run(
    cfg: TunnelConfig,
    mut internals: Internals,
    addr_tx: Option<mpsc::Sender<AssignedAddr>>,
    ready_tx: Option<oneshot::Sender<()>>,
) -> Result<()> {
    let peer = cfg.peer;
    let quiet = cfg.quiet;
    let data_check = masque::data_check_enabled();
    let mut ready_tx = ready_tx;
    let mut ready_fired = false;
    let mut validate_deadline: Option<Instant> = None;
    let mut validate_successes: u32 = 0;

    let init_sock = bind_udp_fast(bind_addr_for(&peer)).await?;
    let init_detour = crate::upstream::attach_detour(&init_sock, peer).await?;
    let local = init_sock.local_addr()?;
    let mut active_local = local;
    let init_sock = Arc::new(init_sock);

    let target = crate::upstream::relay_target(local, peer);
    cfg.opener
        .send(&init_sock, target, QUIC_V2_BAIT_WAIT, 2)
        .await;
    let mut kept = KeptOpen::new(cfg.opener);

    let (net_tx, mut net_rx) = mpsc::channel::<NetPacket>(net_queue());

    let mut sockets: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
    sockets.insert(local, init_sock.clone());
    let mut readers = ReaderGuard::default();
    readers.insert(
        local,
        spawn_reader(init_sock, local, net_tx.clone()),
        init_detour,
    );

    let mut config = tls::build_config(&TlsParams {
        cert_pem: &cfg.cert_pem,
        key_pem: &cfg.key_pem,
        pin_endpoint: true,
        expected_pins: consts::MASQUE_PINS,
    })?;

    let datagram = cfg.datagram_budget();
    config.set_max_send_udp_payload_size(datagram);
    config.set_max_recv_udp_payload_size(datagram);

    let mut current_ech = cfg.ech_config_list.clone();

    let mut conn = connect(&cfg.sni, local, peer, &mut config, current_ech.as_deref())?;
    if let Some(ref ech) = current_ech {
        log::info!("ech config injected ({} bytes)", ech.len());
    }

    let h3_config = h3::Config::new()?;
    let mut h3_conn: Option<h3::Connection> = None;
    let mut req_stream: Option<u64> = None;
    let mut capsules = CapsuleParser::new();
    let mut established_ever = false;
    let mut ech_retried = false;

    if let Some(sock) = sockets.get(&active_local) {
        noize::pre_handshake(sock.as_ref(), peer, &cfg.noize).await;
        send_fake_quic_initials(sock.as_ref(), active_local, peer).await;
    }

    flush_initial(&mut conn, &sockets, datagram).await?;

    let mut out_buf = vec![0u8; 65535];
    let mut keepalive_interval = tokio::time::interval(Duration::from_secs(20));
    keepalive_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut probe_interval = tokio::time::interval(Duration::from_millis(700));
    probe_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut gc_interval = tokio::time::interval(Duration::from_secs(1));
    gc_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut next_proactive_migrate: Option<Instant> =
        proactive_migrate_interval().map(|d| Instant::now() + d);

    let mut ctrl_open = true;
    let mut outbound_open = true;

    loop {
        if data_check && !ready_fired {
            if let Some(dl) = validate_deadline {
                if Instant::now() >= dl {
                    log::warn!(
                        "[-] masque data-plane validation timed out; edge {peer} accepts control but drops traffic"
                    );
                    let _ = conn.close(true, 0x00, b"validation-timeout");
                    return Err(AetherError::Masque(
                        "data-plane validation timeout (handshake ok, no traffic)".into(),
                    ));
                }
            }
        }

        let timeout = conn.timeout();

        tokio::select! {
            biased;

            _ = keepalive_interval.tick() => {
                if conn.is_established() {
                    if let Err(e) = conn.send_ack_eliciting() {
                        log::debug!("keepalive ping failed: {e}");
                    }
                }
            }

            _ = gc_interval.tick() => {
                let now = Instant::now();
                if readers.has_retired() {
                    let reaped = readers.reap_expired(&mut sockets, now, RETIRED_SOCKET_GC_DELAY);
                    if reaped > 0 {
                        log::debug!("[quic] reaped {reaped} retired migration socket(s)");
                    }
                }
                if let Some(deadline) = next_proactive_migrate {
                    if now >= deadline {
                        next_proactive_migrate =
                            proactive_migrate_interval().map(|d| now + d);
                        if conn.is_established()
                            && ready_fired
                            && conn.available_dcids() >= MIN_PROACTIVE_MIGRATE_DCIDS
                        {
                            match do_migrate(
                                &mut conn,
                                peer,
                                &mut sockets,
                                &net_tx,
                                &mut readers,
                                cfg.opener,
                                MIN_PROACTIVE_MIGRATE_DCIDS,
                            )
                            .await
                            {
                                Ok(new_local) => active_local = new_local,
                                Err(e) => log::debug!("proactive migration skipped: {e}"),
                            }
                        }
                    }
                }
            }

            _ = probe_interval.tick(), if data_check && !ready_fired => {
                if let Some(sid) = req_stream {
                    let probe = masque::build_dns_probe_packet(cfg.local_ipv4);
                    match masque::encode_ip_datagram(sid, &probe) {
                        Ok(framed) => {
                            if let Err(e) = conn.dgram_send(&framed) {
                                log::trace!("data-plane probe send: {e}");
                            }
                        }
                        Err(e) => log::trace!("data-plane probe encode: {e}"),
                    }
                }
            }

            Some((to_local, from, mut data)) = net_rx.recv() => {
                let mut hdr_buf = data.clone();
                if let Ok(hdr) = quiche::Header::from_slice(&mut hdr_buf, quiche::MAX_CONN_ID_LEN) {
                    log::trace!("recv {} bytes type={:?} version=0x{:x} from {}", data.len(), hdr.ty, hdr.version, from);
                }
                let info = quiche::RecvInfo { from, to: to_local };
                if let Err(e) = conn.recv(&mut data, info) {
                    log::trace!("recv error: {e}");
                }
            }

            ctrl = internals.ctrl_rx.recv(), if ctrl_open => {
                match ctrl {
                    Some(Control::Migrate) => {
match do_migrate(&mut conn, peer, &mut sockets, &net_tx, &mut readers, cfg.opener, 1).await {
                            Ok(new_local) => active_local = new_local,
                            Err(e) => log::warn!("migration failed: {e}"),
                        }
                    }
                    Some(Control::Close) => {
                        ctrl_open = false;
                        let _ = conn.close(true, 0x00, b"bye");
                    }
                    None => {
                        ctrl_open = false;
                        let _ = conn.close(true, 0x00, b"bye");
                    }
                }
            }

            pkt = internals.outbound_rx.recv(), if outbound_open => {
                match pkt {
                    Some(ip_packet) => {
                        if let Some(sid) = req_stream {
                            match masque::encode_ip_datagram(sid, &ip_packet) {
                                Ok(framed) => {
                                    if let Err(e) = conn.dgram_send(&framed) {
                                        log::trace!("dgram_send: {e}");
                                    }
                                }
                                Err(e) => log::trace!("encap: {e}"),
                            }
                        }
                    }
                    None => {
                        outbound_open = false;
                        let _ = conn.close(true, 0x00, b"eof");
                    }
                }
            }

            _ = sleep_opt(timeout) => {
                conn.on_timeout();
            }
        }

        if conn.is_established() && h3_conn.is_none() {
            // Nothing goes over a handshake that went without the key it was given.
            if current_ech.is_some() && !tls::ech_accepted(&mut conn) {
                return Err(AetherError::Ech("the handshake went without ECH".into()));
            }
            established_ever = true;
            log_or_debug(
                quiet,
                format!(
                    "quic handshake established; alpn={}",
                    String::from_utf8_lossy(conn.application_proto())
                ),
            );
            let mut h3c = h3::Connection::with_transport(&mut conn, &h3_config)?;
            let headers = masque::connect_ip_request(&cfg.authority, &cfg.path);
            let sid = h3c.send_request(&mut conn, &headers, false)?;
            log_or_debug(quiet, format!("connect-ip request sent on stream {sid}"));
            req_stream = Some(sid);
            h3_conn = Some(h3c);

            if data_check {
                validate_deadline = Some(Instant::now() + masque::validation_timeout());
                log_or_debug(
                    quiet,
                    "[*] validating masque data-plane before exposing socks5".to_string(),
                );
            } else if !ready_fired {
                ready_fired = true;
                if let Some(tx) = ready_tx.take() {
                    let _ = tx.send(());
                }
            }
        }

        if let (Some(h3c), Some(sid)) = (h3_conn.as_mut(), req_stream) {
            if poll_h3(&mut conn, h3c, sid, &mut capsules, &addr_tx, quiet)? {
                probe_interval.reset_immediately();
            }
        }

        let got_data = drain_datagrams(&mut conn, req_stream, &internals.inbound_tx, &mut out_buf);

        if got_data && !ready_fired {
            validate_successes += 1;
            log::debug!(
                "[*] masque data-plane round-trip {}/{} confirmed",
                validate_successes,
                masque::DATA_PROBE_REQUIRED_SUCCESSES
            );
            if validate_successes >= masque::DATA_PROBE_REQUIRED_SUCCESSES {
                ready_fired = true;
                validate_deadline = None;
                if let Some(tx) = ready_tx.take() {
                    let _ = tx.send(());
                }
                log_or_debug(
                    quiet,
                    "[+] masque tunnel validated (end-to-end data confirmed); exposing socks5"
                        .to_string(),
                );
            } else {
                probe_interval.reset_immediately();
            }
        }

        flush(&mut conn, &sockets, datagram, &mut kept).await?;

        // A handshake turned down for its ECH key is made again at once: the alert that
        // says so is final as soon as it is sent, and the connection need not drain first.
        if (conn.is_draining() || conn.is_closed())
            && !established_ever
            && !ech_retried
            && current_ech.is_some()
            && tls::ech_rejected(&conn)
        {
            if let Some(retry) = tls::extract_ech_retry_configs(&mut conn) {
                log::warn!(
                    "ech_required: retrying handshake with server retry_configs ({} bytes)",
                    retry.len()
                );
                // Later handshakes of the session offer it as well, on either carrier.
                tls::adopt_ech_retry(&retry);
                ech_retried = true;
                current_ech = Some(retry);

                conn = connect(
                    &cfg.sni,
                    active_local,
                    peer,
                    &mut config,
                    current_ech.as_deref(),
                )?;

                h3_conn = None;
                req_stream = None;
                capsules = CapsuleParser::new();
                flush_initial(&mut conn, &sockets, datagram).await?;
                continue;
            }
        }

        if conn.is_closed() {
            log_or_debug(quiet, format!("connection closed: {:?}", conn.stats()));
            if let Some(e) = conn.peer_error() {
                log_or_debug(
                    quiet,
                    format!(
                        "peer closed: code=0x{:x} app={} reason={}",
                        e.error_code,
                        e.is_app,
                        String::from_utf8_lossy(&e.reason)
                    ),
                );
            }
            if let Some(e) = conn.local_error() {
                log_or_debug(
                    quiet,
                    format!(
                        "local closed: code=0x{:x} app={} reason={}",
                        e.error_code,
                        e.is_app,
                        String::from_utf8_lossy(&e.reason)
                    ),
                );
            }
            return Ok(());
        }
    }
}

pub(crate) async fn sleep_opt(timeout: Option<Duration>) {
    match timeout {
        Some(d) => tokio::time::sleep(d).await,
        None => std::future::pending::<()>().await,
    }
}

pub(crate) fn log_or_debug(quiet: bool, msg: String) {
    if quiet {
        log::debug!("{msg}");
    } else {
        log::info!("{msg}");
    }
}

fn poll_h3(
    conn: &mut quiche::Connection,
    h3c: &mut h3::Connection,
    req_stream: u64,
    capsules: &mut CapsuleParser,
    addr_tx: &Option<mpsc::Sender<AssignedAddr>>,
    quiet: bool,
) -> Result<bool> {
    let mut body = vec![0u8; 65535];
    let mut accepted = false;

    loop {
        match h3c.poll(conn) {
            Ok((stream_id, h3::Event::Headers { list, .. })) => {
                for h in &list {
                    if h.name() == b":status" {
                        let status = String::from_utf8_lossy(h.value()).to_string();
                        log_or_debug(quiet, format!("connect-ip status: {status}"));
                        if stream_id == req_stream && !status.starts_with('2') {
                            return Err(AetherError::Masque(format!(
                                "the edge refused connect-ip with status {status}"
                            )));
                        }
                        accepted |= stream_id == req_stream;
                    }
                }
            }

            Ok((stream_id, h3::Event::Data)) => {
                if stream_id != req_stream {
                    continue;
                }
                while let Ok(n) = h3c.recv_body(conn, stream_id, &mut body) {
                    if n == 0 {
                        break;
                    }
                    capsules.push(&body[..n]);
                }
                drain_capsules(capsules, addr_tx);
            }

            Ok((stream_id, h3::Event::Finished)) if stream_id == req_stream => {
                return Err(AetherError::Masque(
                    "the edge closed the connect-ip stream".into(),
                ));
            }
            Ok((stream_id, h3::Event::Reset(code))) if stream_id == req_stream => {
                return Err(AetherError::Masque(format!(
                    "the edge reset the connect-ip stream (code 0x{code:x})"
                )));
            }
            Ok(_) => {}

            Err(h3::Error::Done) => break,
            Err(e) => return Err(AetherError::H3(e)),
        }
    }

    Ok(accepted)
}

pub(crate) fn drain_capsules(
    capsules: &mut CapsuleParser,
    addr_tx: &Option<mpsc::Sender<AssignedAddr>>,
) {
    loop {
        match capsules.next_capsule() {
            Ok(Some(masque::Capsule::AddressAssign(addrs))) => {
                for a in addrs {
                    if let Some(ip) = bytes_to_ip(a.ip_version, &a.address) {
                        log::info!("edge assigned {}/{}", ip, a.prefix_len);
                        if let Some(tx) = addr_tx {
                            let _ = tx.try_send(AssignedAddr {
                                ip,
                                prefix: a.prefix_len,
                            });
                        }
                    }
                }
            }
            Ok(Some(masque::Capsule::RouteAdvertisement(routes))) => {
                log::info!("received {} route advertisements", routes.len());
            }
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(e) => {
                log::trace!("capsule parse: {e}");
                break;
            }
        }
    }
}

fn bytes_to_ip(version: u8, bytes: &[u8]) -> Option<IpAddr> {
    match version {
        4 if bytes.len() == 4 => Some(IpAddr::V4([bytes[0], bytes[1], bytes[2], bytes[3]].into())),
        6 if bytes.len() == 16 => {
            let mut b = [0u8; 16];
            b.copy_from_slice(bytes);
            Some(IpAddr::V6(b.into()))
        }
        _ => None,
    }
}

fn drain_datagrams(
    conn: &mut quiche::Connection,
    req_stream: Option<u64>,
    inbound_tx: &mpsc::Sender<Vec<u8>>,
    buf: &mut [u8],
) -> bool {
    let sid = match req_stream {
        Some(s) => s,
        None => return false,
    };

    let mut delivered = false;
    loop {
        match conn.dgram_recv(buf) {
            Ok(n) => match masque::decode_ip_datagram(&buf[..n], sid) {
                Ok(Some(ip_packet)) => {
                    delivered = true;
                    match inbound_tx.try_send(ip_packet) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            log::trace!("inbound queue full, dropping datagram");
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => return delivered,
                    }
                }
                Ok(None) => {}
                Err(e) => log::trace!("decap: {e}"),
            },
            Err(quiche::Error::Done) => break,
            Err(e) => {
                log::trace!("dgram_recv: {e}");
                break;
            }
        }
    }
    delivered
}

async fn flush_initial(
    conn: &mut quiche::Connection,
    sockets: &HashMap<SocketAddr, Arc<UdpSocket>>,
    datagram: usize,
) -> Result<()> {
    let mut out = vec![0u8; datagram];
    let mut batch: Vec<(Vec<u8>, quiche::SendInfo)> = Vec::with_capacity(4);

    loop {
        match conn.send(&mut out) {
            Ok((write, send_info)) => batch.push((out[..write].to_vec(), send_info)),
            Err(quiche::Error::Done) => break,
            Err(e) => return Err(AetherError::Quic(e)),
        }
    }

    let order = if quic_initial_reorder_enabled() {
        reorder_initial_indices(batch.len())
    } else {
        (0..batch.len()).collect()
    };
    let reordered = batch.len() >= 2 && order.first() == Some(&1);
    for (step, idx) in order.into_iter().enumerate() {
        let (ref payload, ref send_info) = batch[idx];
        if let Some(sock) = sockets.get(&send_info.from) {
            let to = crate::upstream::relay_target(send_info.from, send_info.to);
            sock.send_to(payload, to).await?;
        } else if let Some((local, sock)) = sockets.iter().next() {
            let to = crate::upstream::relay_target(*local, send_info.to);
            sock.send_to(payload, to).await?;
        }
        if reordered && step == 0 {
            tokio::time::sleep(QUIC_INITIAL_REORDER_PACE).await;
        }
    }

    Ok(())
}

async fn flush(
    conn: &mut quiche::Connection,
    sockets: &HashMap<SocketAddr, Arc<UdpSocket>>,
    datagram: usize,
    kept: &mut KeptOpen,
) -> Result<()> {
    let mut out = vec![0u8; datagram];

    loop {
        match conn.send(&mut out) {
            Ok((write, send_info)) => {
                if let Some(sock) = sockets.get(&send_info.from) {
                    let to = crate::upstream::relay_target(send_info.from, send_info.to);
                    kept.before_packet(sock, to).await;
                    sock.send_to(&out[..write], to).await?;
                } else if let Some((local, sock)) = sockets.iter().next() {
                    let to = crate::upstream::relay_target(*local, send_info.to);
                    kept.before_packet(sock, to).await;
                    sock.send_to(&out[..write], to).await?;
                }
            }
            Err(quiche::Error::Done) => break,
            Err(e) => return Err(AetherError::Quic(e)),
        }
    }

    Ok(())
}

async fn do_migrate(
    conn: &mut quiche::Connection,
    peer: SocketAddr,
    sockets: &mut HashMap<SocketAddr, Arc<UdpSocket>>,
    net_tx: &mpsc::Sender<NetPacket>,
    readers: &mut ReaderGuard,
    opener: Opener,
    min_spare_dcids: usize,
) -> Result<SocketAddr> {
    if conn.available_dcids() < min_spare_dcids.max(1) {
        return Err(AetherError::from(QuicError::NoSpareConnectionIds));
    }

    let new_sock = bind_udp_fast(bind_addr_for(&peer)).await?;
    let new_detour = crate::upstream::attach_detour(&new_sock, peer).await?;
    let new_local = new_sock.local_addr()?;
    let target = crate::upstream::relay_target(new_local, peer);
    opener.send(&new_sock, target, QUIC_V2_BAIT_WAIT, 1).await;
    let new_sock = Arc::new(new_sock);

    sockets.insert(new_local, new_sock.clone());
    readers.insert(
        new_local,
        spawn_reader(new_sock, new_local, net_tx.clone()),
        new_detour,
    );

    if let Err(e) = conn
        .probe_path(new_local, peer)
        .and_then(|_| conn.migrate_source(new_local))
    {
        sockets.remove(&new_local);
        readers.retire_except(new_local, Instant::now());
        // Roll back the failed new_local entry immediately rather than retiring active sockets
        if let Some(pos) = readers.entries.iter().position(|it| it.local == new_local) {
            let aborted = readers.entries.swap_remove(pos);
            aborted.handle.abort();
        }
        for entry in &mut readers.entries {
            entry.retired_at = None;
        }
        return Err(AetherError::Quic(e));
    }

    readers.retire_except(new_local, Instant::now());
    log::info!("migrated to local {new_local}");

    Ok(new_local)
}

pub fn default_authority() -> &'static str {
    "cloudflareaccess.com"
}

pub fn default_path() -> &'static str {
    "/"
}

/// The server name the MASQUE handshakes send without --masque-sni.
pub fn default_sni() -> &'static str {
    consts::DEFAULT_MASQUE_SNI
}

pub fn masque_sni() -> Result<String> {
    crate::sni::current()
}

/// The server name `value`, given to --masque-sni, makes the MASQUE handshakes send: none
/// given, `default_sni`; else that domain name, without a trailing dot, as SNI has it
/// (RFC 6066). An address or anything else that is no domain name is refused, rather than
/// have the handshakes send the default name in its place.
pub fn masque_sni_of(value: &str) -> Result<String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(default_sni().to_string());
    }
    let name = value.strip_suffix('.').unwrap_or(value);
    if name.ends_with('.') || name.parse::<IpAddr>().is_ok() || !crate::dns::valid_domain(name) {
        return Err(AetherError::Tls(format!(
            "--masque-sni: {value} is no domain name"
        )));
    }
    Ok(name.to_string())
}

#[derive(Clone)]
pub struct VerifyParams {
    pub peer: SocketAddr,
    pub sni: String,
    pub authority: String,
    pub path: String,
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub ech_config_list: Option<Vec<u8>>,
    pub noize: NoizeConfig,
    pub timeout: Duration,
    pub local_ipv4: Ipv4Addr,
    pub opener: Opener,
}

pub async fn verify_masque(p: &VerifyParams) -> Result<Duration> {
    let bind: SocketAddr = if p.peer.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let sock = bind_udp_fast(bind).await?;
    let _detour = crate::upstream::attach_detour(&sock, p.peer).await?;
    let local = sock.local_addr()?;
    sock.connect(crate::upstream::relay_target(local, p.peer))
        .await?;

    let mut config = tls::build_config(&TlsParams {
        cert_pem: &p.cert_pem,
        key_pem: &p.key_pem,
        pin_endpoint: true,
        expected_pins: consts::MASQUE_PINS,
    })?;

    // A key that cannot be set fails the check: left aside, the name would go in the clear.
    let mut conn = connect(
        &p.sni,
        local,
        p.peer,
        &mut config,
        p.ech_config_list.as_deref(),
    )?;
    let mut ech_retried = false;

    let h3_config = h3::Config::new()?;
    let mut h3_conn: Option<h3::Connection> = None;
    let mut req_stream: Option<u64> = None;

    let data_check = masque::data_check_enabled();
    let probe =
        |sid| masque::encode_ip_datagram(sid, &masque::build_dns_probe_packet(p.local_ipv4));
    let mut connect_ip_ok = false;
    let mut last_probe = Instant::now();
    let mut dgram_buf = vec![0u8; 65535];
    let mut probe_successes: u32 = 0;

    let start = Instant::now();
    let deadline = start + p.timeout;

    p.opener
        .send(&sock, p.peer, Duration::from_millis(500), 1)
        .await;

    noize::pre_handshake(&sock, p.peer, &p.noize).await;
    send_fake_quic_initials(&sock, local, p.peer).await;

    flush_initial_connected(&mut conn, &sock).await?;

    let mut buf = vec![0u8; 65535];

    loop {
        if Instant::now() >= deadline {
            return Err(AetherError::from(QuicError::VerifyTimeout));
        }

        let wait = match conn.timeout() {
            Some(t) => t.min(remaining(deadline)),
            None => remaining(deadline),
        };
        let wait = if connect_ip_ok {
            wait.min(Duration::from_millis(250))
        } else {
            wait
        };

        tokio::select! {
            r = sock.recv(&mut buf) => {
                match r {
                    Ok(n) => {
                        let mut hdr_buf = buf[..n].to_vec();
                        if let Ok(hdr) = quiche::Header::from_slice(&mut hdr_buf, quiche::MAX_CONN_ID_LEN) {
                            log::trace!("verify recv {} bytes type={:?} version=0x{:x} from {}", n, hdr.ty, hdr.version, p.peer);
                        }
                        let info = quiche::RecvInfo { from: p.peer, to: local };
                        if let Err(e) = conn.recv(&mut buf[..n], info) {
                            log::trace!("verify recv error from {}: {e}", p.peer);
                        }
                    }
                    Err(e) if matches!(
                        e.kind(),
                        std::io::ErrorKind::Interrupted
                            | std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::HostUnreachable
                            | std::io::ErrorKind::NetworkUnreachable
                            | std::io::ErrorKind::ConnectionRefused
                            | std::io::ErrorKind::TimedOut
                    ) => {
                        log::trace!("verify transient udp error from {} ignored: {e}", p.peer);
                        continue;
                    }
                    Err(e) => return Err(AetherError::Io(e)),
                }
            }
            _ = tokio::time::sleep(wait) => {
                conn.on_timeout();
            }
        }

        if conn.is_established() && h3_conn.is_none() {
            // As in the tunnel: nothing goes over a handshake that went without its key.
            if p.ech_config_list.is_some() && !tls::ech_accepted(&mut conn) {
                return Err(AetherError::Ech("the handshake went without ECH".into()));
            }
            let mut h3c = h3::Connection::with_transport(&mut conn, &h3_config)?;
            let headers = masque::connect_ip_request(&p.authority, &p.path);
            let sid = h3c.send_request(&mut conn, &headers, false)?;
            req_stream = Some(sid);
            h3_conn = Some(h3c);
        }

        if let (Some(h3c), Some(sid)) = (h3_conn.as_mut(), req_stream) {
            loop {
                match h3c.poll(&mut conn) {
                    Ok((stream_id, h3::Event::Headers { list, .. })) if stream_id == sid => {
                        for h in &list {
                            if h.name() == b":status" {
                                if h.value() == b"200" {
                                    if !data_check {
                                        return Ok(start.elapsed());
                                    }
                                    connect_ip_ok = true;
                                    if let Some(sid) = req_stream {
                                        if let Ok(framed) = probe(sid) {
                                            let _ = conn.dgram_send(&framed);
                                        }
                                    }
                                    last_probe = Instant::now();
                                } else {
                                    return Err(AetherError::from(QuicError::Status(
                                        String::from_utf8_lossy(h.value()).to_string(),
                                    )));
                                }
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(h3::Error::Done) => break,
                    Err(e) => return Err(AetherError::H3(e)),
                }
            }
        }

        if connect_ip_ok {
            if last_probe.elapsed() >= Duration::from_millis(700) {
                if let Some(sid) = req_stream {
                    if let Ok(framed) = probe(sid) {
                        let _ = conn.dgram_send(&framed);
                    }
                }
                last_probe = Instant::now();
            }

            if let Some(sid) = req_stream {
                loop {
                    match conn.dgram_recv(&mut dgram_buf) {
                        Ok(n) => {
                            if let Ok(Some(_)) = masque::decode_ip_datagram(&dgram_buf[..n], sid) {
                                probe_successes += 1;
                                if probe_successes >= masque::DATA_PROBE_REQUIRED_SUCCESSES {
                                    return Ok(start.elapsed());
                                }
                                if let Ok(framed) = probe(sid) {
                                    let _ = conn.dgram_send(&framed);
                                }
                                last_probe = Instant::now();
                            }
                        }
                        Err(quiche::Error::Done) => break,
                        Err(_) => break,
                    }
                }
            }
        }

        flush_connected(&mut conn, &sock).await?;

        // As the tunnel does: once more, at once, with the ECHConfigList the server handed
        // back as it turned the session's down, which later handshakes offer as well.
        if (conn.is_draining() || conn.is_closed()) && !ech_retried && tls::ech_rejected(&conn) {
            if let Some(retry) = tls::extract_ech_retry_configs(&mut conn) {
                log::debug!(
                    "ech_required: verifying {} again with the server's retry_configs ({} bytes)",
                    p.peer,
                    retry.len()
                );
                tls::adopt_ech_retry(&retry);
                ech_retried = true;
                conn = connect(&p.sni, local, p.peer, &mut config, Some(retry.as_slice()))?;
                h3_conn = None;
                req_stream = None;
                flush_initial_connected(&mut conn, &sock).await?;
                continue;
            }
        }

        if conn.is_closed() {
            return Err(AetherError::from(QuicError::ClosedBeforeConfirmation));
        }
    }
}

fn remaining(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

async fn flush_initial_connected(conn: &mut quiche::Connection, sock: &UdpSocket) -> Result<()> {
    let mut out = vec![0u8; MAX_DATAGRAM_SIZE];
    let mut batch: Vec<Vec<u8>> = Vec::with_capacity(4);
    loop {
        match conn.send(&mut out) {
            Ok((write, _info)) => batch.push(out[..write].to_vec()),
            Err(quiche::Error::Done) => break,
            Err(e) => return Err(AetherError::Quic(e)),
        }
    }
    let order = if quic_initial_reorder_enabled() {
        reorder_initial_indices(batch.len())
    } else {
        (0..batch.len()).collect()
    };
    let reordered = batch.len() >= 2 && order.first() == Some(&1);
    for (step, idx) in order.into_iter().enumerate() {
        sock.send(&batch[idx]).await?;
        if reordered && step == 0 {
            tokio::time::sleep(QUIC_INITIAL_REORDER_PACE).await;
        }
    }
    Ok(())
}

async fn flush_connected(conn: &mut quiche::Connection, sock: &UdpSocket) -> Result<()> {
    let mut out = vec![0u8; MAX_DATAGRAM_SIZE];
    loop {
        match conn.send(&mut out) {
            Ok((write, _info)) => {
                sock.send(&out[..write]).await?;
            }
            Err(quiche::Error::Done) => break,
            Err(e) => return Err(AetherError::Quic(e)),
        }
    }
    Ok(())
}

/// Whether a QUIC v1 Initial, the packet that carries a ClientHello, reaches `peer` within
/// `wait`. The version bait (QUIC v2) and the junk of the obfuscation are no Initial.
#[cfg(test)]
pub(crate) async fn hears_a_client_hello(peer: &UdpSocket, wait: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + wait;
    let mut packet = [0u8; 2048];
    while let Ok(Ok((read, _))) =
        tokio::time::timeout_at(deadline, peer.recv_from(&mut packet)).await
    {
        // A long header of the Initial type, and version 1.
        if read > 5 && packet[0] & 0xf0 == 0xc0 && packet[1..5] == [0, 0, 0, 1] {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod v2_bait_tests {
    use super::*;

    #[test]
    fn the_bait_is_a_v2_versioned_long_header_of_the_minimum_size() {
        let pkt = build_version_bait();
        assert_eq!(pkt.len(), QUIC_V2_BAIT_LEN);
        assert_eq!(pkt[0] & 0x80, 0x80, "long header form bit must be set");
        assert_eq!(pkt[0] & 0x40, 0x40, "fixed bit must be set");
        assert_eq!(
            u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]),
            QUIC_V2_VERSION,
            "the version field must be QUIC v2 so the filter treats the flow as v2"
        );
        assert_eq!(pkt[5], 8, "destination connection id length");
        assert_eq!(pkt[14], 8, "source connection id length");
    }

    #[test]
    fn two_baits_do_not_share_connection_ids() {
        let a = build_version_bait();
        let b = build_version_bait();
        assert_ne!(a[6..14], b[6..14], "each bait must use a fresh dcid");
    }

    #[test]
    fn the_bait_is_on_unless_it_is_turned_off() {
        crate::settings::remove("AETHER_QUIC_V2");
        assert!(quic_v2_bait_enabled());
        crate::settings::set("AETHER_QUIC_V2", "0");
        assert!(!quic_v2_bait_enabled());
        crate::settings::set("AETHER_QUIC_V2", "off");
        assert!(!quic_v2_bait_enabled());
        crate::settings::set("AETHER_QUIC_V2", "1");
        assert!(quic_v2_bait_enabled());
        crate::settings::remove("AETHER_QUIC_V2");
    }

    #[tokio::test]
    async fn the_bait_triggers_a_version_negotiation_from_a_v1_only_server() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();

        let responder = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (n, from) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, QUIC_V2_BAIT_LEN);
            let dcid = buf[6..14].to_vec();
            let scid = buf[15..23].to_vec();
            let mut vn = vec![0xc0, 0x00, 0x00, 0x00, 0x00];
            vn.push(scid.len() as u8);
            vn.extend_from_slice(&scid);
            vn.push(dcid.len() as u8);
            vn.extend_from_slice(&dcid);
            vn.extend_from_slice(&1u32.to_be_bytes());
            server.send_to(&vn, from).await.unwrap();
        });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(server_addr).await.unwrap();
        send_version_bait(&client, server_addr, Duration::from_secs(2), 1).await;
        responder.await.unwrap();
    }
}

#[cfg(test)]
mod masque_sni_tests {
    use super::*;

    #[test]
    fn the_masque_sni_is_a_domain_name_or_the_default() {
        for (given, sent) in [
            // None given: www.cloudflare.com.
            ("", "www.cloudflare.com"),
            ("  ", "www.cloudflare.com"),
            // The name the WARP client sends.
            (consts::CONNECT_SNI, consts::CONNECT_SNI),
            (" front.example.test ", "front.example.test"),
            // SNI has no trailing dot (RFC 6066).
            ("front.example.test.", "front.example.test"),
            ("localhost", "localhost"),
        ] {
            assert_eq!(
                masque_sni_of(given).ok().as_deref(),
                Some(sent),
                "{given:?}"
            );
        }
        for refused in [
            "1.1.1.1",
            "1.1.1.1.",
            "2606:4700:4700::1111",
            "[2606:4700:4700::1111]",
            "www..cloudflare.com",
            "www.cloudflare.com..",
            ".",
            "www cloudflare com",
            "www.cloudflare.com:443",
            "https://www.cloudflare.com",
        ] {
            let error = masque_sni_of(refused).expect_err(refused);
            assert_eq!(
                error.to_string(),
                format!("tls: --masque-sni: {refused} is no domain name")
            );
        }
    }

    #[tokio::test]
    async fn the_masque_sni_is_that_of_its_variable() {
        let _options = tls::hold_options().await;
        assert_eq!(masque_sni().ok().as_deref(), Some("www.cloudflare.com"));
        crate::settings::set("AETHER_MASQUE_SNI", consts::CONNECT_SNI);
        assert_eq!(masque_sni().ok().as_deref(), Some(consts::CONNECT_SNI));
        crate::settings::set("AETHER_MASQUE_SNI", "1.1.1.1");
        assert!(masque_sni().is_err());
    }

    #[test]
    fn ln25_fake_quic_initial_is_valid_1200b_v1_and_qdpi_shaped() {
        let a = build_fake_quic_initial();
        let b = build_fake_quic_initial();
        assert_eq!(a.len(), QUIC_FAKE_INITIAL_LEN);
        assert_eq!(a[0] & 0xf0, 0xc0);
        assert_eq!(u32::from_be_bytes([a[1], a[2], a[3], a[4]]), QUIC_V1_VERSION);
        assert_ne!(a[6..14], b[6..14], "each fake initial must use a fresh DCID");
        let msb = a[..256].iter().filter(|&&byte| (byte & 0x80) != 0).count();
        let ratio = (msb as f64) / 256.0;
        assert!(
            (0.12..=0.28).contains(&ratio),
            "fake QUIC Initial MSB ratio {ratio:.3} outside [0.12, 0.28]"
        );
    }

    #[test]
    fn ln25_reorder_initial_indices_swaps_first_two_datagrams_only() {
        std::env::remove_var("AETHER_QUIC_REORDER");
        assert_eq!(reorder_initial_indices(0), Vec::<usize>::new());
        assert_eq!(reorder_initial_indices(1), vec![0]);
        assert_eq!(reorder_initial_indices(2), vec![1, 0]);
        assert_eq!(reorder_initial_indices(3), vec![1, 0, 2]);
        assert!(!peer_is_public_unicast("127.0.0.1".parse().unwrap()));
        assert!(!peer_is_public_unicast("192.168.1.1".parse().unwrap()));
        assert!(!peer_is_public_unicast("::1".parse().unwrap()));
        assert!(peer_is_public_unicast("162.159.198.1".parse().unwrap()));
    }

    #[tokio::test]
    async fn ln26_reader_guard_retires_and_reaps_old_sockets_after_5s_grace() {
        let sock_old = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let sock_new = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_old = sock_old.local_addr().unwrap();
        let addr_new = sock_new.local_addr().unwrap();
        let peer: SocketAddr = "127.0.0.1:443".parse().unwrap();

        let detour_old = crate::upstream::attach_detour(&sock_old, peer).await.unwrap();
        let detour_new = crate::upstream::attach_detour(&sock_new, peer).await.unwrap();

        let (tx, _rx) = mpsc::channel(8);
        let mut sockets: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
        sockets.insert(addr_old, sock_old.clone());
        sockets.insert(addr_new, sock_new.clone());

        let mut readers = ReaderGuard::default();
        readers.insert(addr_old, spawn_reader(sock_old, addr_old, tx.clone()), detour_old);
        readers.insert(addr_new, spawn_reader(sock_new, addr_new, tx), detour_new);
        assert!(!readers.has_retired());

        let t0 = Instant::now();
        readers.retire_except(addr_new, t0);
        assert!(readers.has_retired());

        // Within 5s grace window (4s), late in-flight packets on old path are still served.
        assert_eq!(
            readers.reap_expired(&mut sockets, t0 + Duration::from_secs(4), RETIRED_SOCKET_GC_DELAY),
            0
        );
        assert_eq!(sockets.len(), 2);
        assert!(readers.has_retired());

        // At 5s grace deadline, old socket and reader task are deterministically reaped.
        assert_eq!(
            readers.reap_expired(&mut sockets, t0 + RETIRED_SOCKET_GC_DELAY, RETIRED_SOCKET_GC_DELAY),
            1
        );
        assert_eq!(sockets.len(), 1);
        assert!(sockets.contains_key(&addr_new));
        assert!(!readers.has_retired());
    }

    #[tokio::test]
    async fn ln25_loopback_skips_fake_quic_initial_and_hop_limit_restores() {
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local = sender.local_addr().unwrap();
        let loopback_peer = listener.local_addr().unwrap();

        // Loopback peer must never receive TTL=3 Fake QUIC Initial decoys.
        send_fake_quic_initials(&sender, local, loopback_peer).await;
        let mut buf = [0u8; 64];
        let recv_res = tokio::time::timeout(
            Duration::from_millis(25),
            listener.recv_from(&mut buf),
        )
        .await;
        assert!(recv_res.is_err(), "loopback peer must not receive Fake QUIC Initials");

        // IPv4 hop-limit helper sets TTL=3 and restores saved TTL >= 32 cleanly.
        let saved = set_udp_hop_limit(&sender, true, QUIC_FAKE_INITIAL_TTL).unwrap();
        assert_eq!(sender.ttl().unwrap(), QUIC_FAKE_INITIAL_TTL);
        restore_udp_hop_limit(&sender, true, saved);
        assert!(sender.ttl().unwrap() >= 32);
    }
}
