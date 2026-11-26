use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use anyhow::Context;
use async_trait::async_trait;
use aws_credential_types::Credentials as AwsCredentials;
use aws_sigv4::http_request::{SignableBody, SignableRequest, SigningSettings, sign};
use aws_sigv4::sign::v4;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use ed25519_dalek::VerifyingKey;
use futures_concurrency::future::RaceOk;
use geph5_broker_protocol::{
    AccountSecretError, AccountSecretStatus, BrokerClient, Credential,
};
use nanorpc::{DynRpcTransport, JrpcRequest, JrpcResponse, RpcTransport};
use parking_lot::RwLock;
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use rand::Rng;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use serde::{Deserialize, Serialize};

use crate::events::{log_info, log_warn};
use crate::state_store::StateStore;

const LAMBDA_PATH_SEGMENT_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrokerKeys {
    pub master: String,
    pub mizaru_free: String,
    pub mizaru_plus: String,
    pub mizaru_bw: String,
}

impl Default for BrokerKeys {
    fn default() -> Self {
        Self {
            master: "88c1d2d4197bed815b01a22cadfc6c35aa246dddb553682037a118aebfaa3954".into(),
            mizaru_free: "0558216cbab7a9c46f298f4c26e171add9af87d0694988b8a8fe52ee932aa754"
                .into(),
            mizaru_plus: "cf6f58868c6d9459b3a63bc2bd86165631b3e916bad7f62b578cd9614e0bcb3b"
                .into(),
            mizaru_bw: concat!(
                "3082010a0282010100d0ae53a794ea37bf2e100cb3a872177ec6c11e8375fdcbf92960ce0293465674",
                "eb1426a1841b7622a58979a5ff3f8aa2301a621545e9b90bb39d1a6bfda19d6ca1aae74a3192ddfd2b",
                "9558eb652c3c2c22f42bdde272852fb67d93cae5846213512c474bf799844aee019bf718f6fa64223b",
                "e06364459fc8dec66796b141d450d730c4fffe1cac7df8f05591560afa44bcf274f6c0e2303b39c21a",
                "b09d19b459ee594512b8341f3d407c026e2509f42c6d89f82f6a3a36fd5c05ad423cd99ad39089403e",
                "b9122ea60ef6648afff65438e8e26ce41fa55b9b18741965c77a627bae947bd38fc345e9adab42d6c4",
                "58f6e194e4232cfd3f04924d5a5e932fe769610203010001"
            )
            .into(),
        }
    }
}

impl BrokerKeys {
    pub fn master_verifying_key(&self) -> anyhow::Result<VerifyingKey> {
        let bytes: [u8; 32] = hex::decode(self.master.trim())
            .context("invalid hex in broker_keys.master")?
            .try_into()
            .map_err(|_| anyhow::anyhow!("broker_keys.master must be 32 bytes"))?;
        Ok(VerifyingKey::from_bytes(&bytes)?)
    }

    pub fn mizaru_free_key(&self) -> anyhow::Result<mizaru2::PublicKey> {
        let bytes: [u8; 32] = hex::decode(self.mizaru_free.trim())
            .context("invalid hex in broker_keys.mizaru_free")?
            .try_into()
            .map_err(|_| anyhow::anyhow!("broker_keys.mizaru_free must be 32 bytes"))?;
        Ok(mizaru2::PublicKey::from_bytes(bytes))
    }

    pub fn mizaru_plus_key(&self) -> anyhow::Result<mizaru2::PublicKey> {
        let bytes: [u8; 32] = hex::decode(self.mizaru_plus.trim())
            .context("invalid hex in broker_keys.mizaru_plus")?
            .try_into()
            .map_err(|_| anyhow::anyhow!("broker_keys.mizaru_plus must be 32 bytes"))?;
        Ok(mizaru2::PublicKey::from_bytes(bytes))
    }

    pub fn mizaru_bw_key(&self) -> anyhow::Result<mizaru2::SinglePublicKey> {
        let der = hex::decode(self.mizaru_bw.trim()).context("invalid hex in mizaru_bw")?;
        let key = mizaru2::SinglePublicKey::from_der(&der);
        // Validate inner DER immediately
        let _ = key.inner().context("invalid RSA DER in mizaru_bw")?;
        Ok(key)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrokerSourceConfig {
    Direct(String),
    Fronted {
        front: String,
        host: String,
        #[serde(default)]
        override_dns: Option<Vec<SocketAddr>>,
    },
    AwsLambda {
        function_name: String,
        region: String,
        obfs_key: String,
    },
    PriorityRace(BTreeMap<u64, BrokerSourceConfig>),
}

impl Default for BrokerSourceConfig {
    fn default() -> Self {
        let mut race = BTreeMap::new();
        race.insert(
            0,
            BrokerSourceConfig::Fronted {
                front: "https://fonts.bunny.net/".into(),
                host: "geph-broker-d5ff98b7.b-cdn.net".into(),
                override_dns: None,
            },
        );
        race.insert(
            500,
            BrokerSourceConfig::Fronted {
                front: "https://www.cdn77.com/".into(),
                host: "1826209743.rsc.cdn77.org".into(),
                override_dns: None,
            },
        );
        race.insert(
            1000,
            BrokerSourceConfig::Fronted {
                front: "https://gcore.com/".into(),
                host: "broker-gcore.geph.io".into(),
                override_dns: None,
            },
        );
        race.insert(
            1500,
            BrokerSourceConfig::AwsLambda {
                function_name: "geph-lambda-bouncer".into(),
                region: "us-east-1".into(),
                obfs_key: "855MJGAMB58MCPJBB97NADJ36D64WM2T:C4TN2M1H68VNMRVCCH57GDV2C5VN6V3RB8QMWP235D0P4RT2ACV7GVTRCHX3EC37".into(),
            },
        );
        BrokerSourceConfig::PriorityRace(race)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FrontingBundle {
    #[serde(default)]
    pub broker: BrokerSourceConfig,
    #[serde(default)]
    pub tunneled_broker: Option<BrokerSourceConfig>,
    #[serde(default)]
    pub broker_keys: BrokerKeys,
}

impl FrontingBundle {
    pub fn load_or_default(path: Option<&Path>) -> anyhow::Result<Self> {
        match path {
            None => Ok(Self::default()),
            Some(p) => {
                let raw = fs::read_to_string(p).with_context(|| {
                    format!("failed reading fronting config file {}", p.display())
                })?;
                let parsed: FrontingBundle = serde_json::from_str(&raw).with_context(|| {
                    format!("invalid JSON in fronting config file {}", p.display())
                })?;
                // Validate keys immediately
                let _ = parsed.broker_keys.master_verifying_key()?;
                let _ = parsed.broker_keys.mizaru_free_key()?;
                let _ = parsed.broker_keys.mizaru_plus_key()?;
                let _ = parsed.broker_keys.mizaru_bw_key()?;
                Ok(parsed)
            }
        }
    }
}

/// Returns `true` when `ip` is a bogon, private/loopback address, or known Iranian ISP DNS
/// censorship sinkhole (`10.10.34.0/24` IPv4 or `2001:4188:2:600::/64` TIC IPv6 — `LN-11` / `LN-15`).
pub fn is_poisoned_or_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || (oct[0] == 10 && oct[1] == 10 && oct[2] == 34)
                || (oct[0] == 100 && (oct[1] & 0xC0) == 64)
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            let is_iran_tic_sinkhole =
                seg[0] == 0x2001 && seg[1] == 0x4188 && seg[2] == 0x0002 && seg[3] == 0x0600;
            v6.is_unspecified()
                || v6.is_loopback()
                || is_iran_tic_sinkhole
                || (seg[0] & 0xFE00) == 0xFC00 // ULA fc00::/7
                || (seg[0] & 0xFFC0) == 0xFE80 // link-local fe80::/10
                || (seg[0] == 0x2001 && seg[1] == 0x0DB8) // documentation
        }
    }
}

/// Verified Anycast CDN fallback edges for Geph5's official Domain Fronting hosts used ONLY when
/// direct OS DNS returns poisoned/empty answers and no `--override-dns` entry was supplied.
/// `rustls-tls-webpki-roots` still strictly verifies the genuine CA certificate for every host.
fn builtin_anycast_cdn_fallback(host_lower: &str) -> Vec<SocketAddr> {
    match host_lower {
        "fonts.bunny.net" => vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(89, 187, 162, 242)), 0),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(185, 152, 67, 159)), 0),
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2400, 0x52e0, 0x1a01, 0, 0, 0, 0, 1)),
                0,
            ),
        ],
        "www.cdn77.com" => vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(185, 93, 2, 243)), 0),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(185, 59, 221, 51)), 0),
        ],
        "gcore.com" => vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(92, 223, 84, 84)), 0),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(92, 223, 112, 2)), 0),
        ],
        _ => Vec::new(),
    }
}

/// Anti-poisoning DNS resolver for direct (`GEPH_ONLY`) broker HTTP clients (`LN-11`):
/// 1. Serves clean DoH-verified `--override-dns` mappings immediately in `0 ms`;
/// 2. Scrubs `10.10.34.0/24`, `2001:4188:2:600::/64`, and non-public bogons from OS `getaddrinfo`;
/// 3. Falls back to verified Anycast CDN edges if ISP DNS poisoned all records.
pub struct AntiPoisonDnsResolver {
    overrides: BTreeMap<String, Vec<SocketAddr>>,
}

impl AntiPoisonDnsResolver {
    pub fn new(raw_overrides: &[(String, Vec<SocketAddr>)]) -> Self {
        let mut overrides: BTreeMap<String, Vec<SocketAddr>> = BTreeMap::new();
        for (domain, addrs) in raw_overrides {
            let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
            let clean: Vec<SocketAddr> = addrs
                .iter()
                .copied()
                .filter(|sa| !is_poisoned_or_non_public_ip(sa.ip()))
                // Port 0 instructs reqwest to substitute scheme default (443 for https, 80 for http)
                .map(|sa| SocketAddr::new(sa.ip(), if sa.port() == 443 { 0 } else { sa.port() }))
                .collect();
            if !key.is_empty() && !clean.is_empty() {
                overrides.entry(key).or_default().extend(clean);
            }
        }
        Self { overrides }
    }
}

impl Resolve for AntiPoisonDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().trim_end_matches('.').to_ascii_lowercase();
        if let Some(pinned) = self.overrides.get(&host).cloned() {
            return Box::pin(async move {
                let iter: Addrs = Box::new(pinned.into_iter());
                Ok(iter)
            });
        }
        Box::pin(async move {
            let mut clean_addrs = Vec::new();
            if let Ok(resolved) = tokio::net::lookup_host((host.as_str(), 0u16)).await {
                for sa in resolved {
                    if !is_poisoned_or_non_public_ip(sa.ip()) && !clean_addrs.contains(&sa) {
                        clean_addrs.push(sa);
                    }
                }
            }
            if clean_addrs.is_empty() {
                let fallback = builtin_anycast_cdn_fallback(&host);
                if !fallback.is_empty() {
                    log_warn(format!(
                        "OS DNS poisoned/unreachable for '{host}'; using verified Anycast CDN fallback"
                    ));
                    clean_addrs = fallback;
                }
            }
            if clean_addrs.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    format!("no unpoisoned DNS records for '{host}'"),
                )) as Box<dyn std::error::Error + Send + Sync>);
            }
            let iter: Addrs = Box::new(clean_addrs.into_iter());
            Ok(iter)
        })
    }
}

pub fn build_http_client(upstream_socks5: Option<SocketAddr>) -> anyhow::Result<reqwest::Client> {
    build_http_client_with_dns(upstream_socks5, &[])
}

pub fn build_http_client_with_dns(
    upstream_socks5: Option<SocketAddr>,
    override_dns: &[(String, Vec<SocketAddr>)],
) -> anyhow::Result<reqwest::Client> {
    // Disable idle connection pooling (`pool_max_idle_per_host(0)`) and force fresh HTTP/1.1
    // `TCP_NODELAY` sockets so that after a 25–35s CPU-bound MelPoW solve, `register_user_secret`
    // never writes into a stale NAT/DPI-blackholed keep-alive socket on TCI/Mokhaberat CPE links.
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .pool_max_idle_per_host(0)
        .pool_idle_timeout(Duration::from_secs(2))
        .tcp_nodelay(true)
        .http1_only()
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(14));
    builder = match upstream_socks5 {
        Some(proxy_addr) => builder.proxy(
            reqwest::Proxy::all(format!("socks5h://{proxy_addr}"))
                .context("failed configuring upstream socks5h proxy for reqwest")?,
        ),
        None => builder
            .no_proxy()
            .dns_resolver(Arc::new(AntiPoisonDnsResolver::new(override_dns))),
    };
    Ok(builder.build()?)
}

fn decode_lambda_obfs_key(obfs_key: &str) -> anyhow::Result<(String, String)> {
    let (id_b32, secret_b32) = obfs_key
        .split_once(':')
        .context("AWS Lambda obfs_key missing ':' delimiter")?;
    let decode_part = |raw: &str, label: &'static str| -> anyhow::Result<String> {
        let bytes = base32::decode(base32::Alphabet::Crockford, raw.trim()).context(label)?;
        String::from_utf8(bytes).context("AWS Lambda credential part is not UTF-8")
    };
    Ok((
        decode_part(id_b32, "cannot decode Crockford Base32 AWS access key")?,
        decode_part(
            secret_b32,
            "cannot decode Crockford Base32 AWS secret access key",
        )?,
    ))
}

fn decode_lambda_bouncer_response(
    status: reqwest::StatusCode,
    function_error: Option<&str>,
    body: &[u8],
) -> anyhow::Result<JrpcResponse> {
    if status != reqwest::StatusCode::OK {
        anyhow::bail!(
            "AWS Lambda invoke failed HTTP {status}: {}",
            String::from_utf8_lossy(body)
        );
    }
    if let Some(fn_err) = function_error {
        anyhow::bail!(
            "AWS Lambda function error ({fn_err}): {}",
            String::from_utf8_lossy(body)
        );
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct LambdaBouncerEnvelope {
        status_code: usize,
        body: String,
    }
    let env: LambdaBouncerEnvelope =
        serde_json::from_slice(body).context("invalid AWS Lambda bouncer response envelope")?;
    if env.status_code != 200 {
        anyhow::bail!(
            "AWS Lambda bouncer inner status {}: {}",
            env.status_code,
            env.body
        );
    }
    serde_json::from_str(&env.body).context("invalid JSON-RPC body inside AWS Lambda response")
}

/// Shared runtime gate (`LN-11`) that automatically upgrades all broker RPCs to travel INSIDE
/// the active encrypted `PicoMux` session (`https://broker.geph.io/` via `socks5h://<local_socks>`)
/// whenever `active_sessions > 0`, falling back seamlessly to outer Domain Fronting during initial
/// bootstrap or transient session reconnects.
#[derive(Clone, Default)]
pub struct TunneledBrokerGate {
    inner: Arc<RwLock<Option<(Arc<AtomicUsize>, Arc<DynRpcTransport>)>>>,
}

impl TunneledBrokerGate {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn attach_in_tunnel_socks5(
        &self,
        active_sessions: Arc<AtomicUsize>,
        local_socks5_addr: SocketAddr,
        tunneled_broker_cfg: &BrokerSourceConfig,
    ) -> anyhow::Result<()> {
        let tunneled_http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(6))
            .timeout(Duration::from_secs(10))
            .proxy(
                reqwest::Proxy::all(format!("socks5h://{local_socks5_addr}"))
                    .context("failed configuring in-tunnel socks5h proxy for broker")?,
            )
            .build()?;
        let tunneled_transport = build_transport(tunneled_broker_cfg, tunneled_http, true)?;
        *self.inner.write() = Some((active_sessions, Arc::new(tunneled_transport)));
        Ok(())
    }

    fn active_tunneled_transport(&self) -> Option<Arc<DynRpcTransport>> {
        let guard = self.inner.read();
        let (active_sessions, transport) = guard.as_ref()?;
        if active_sessions.load(Ordering::Acquire) > 0 {
            Some(Arc::clone(transport))
        } else {
            None
        }
    }
}

struct TunneledAwareTransport {
    outer_fronted: DynRpcTransport,
    gate: TunneledBrokerGate,
}

#[async_trait]
impl RpcTransport for TunneledAwareTransport {
    type Error = anyhow::Error;

    async fn call_raw(&self, req: JrpcRequest) -> Result<JrpcResponse, Self::Error> {
        if let Some(tunneled) = self.gate.active_tunneled_transport() {
            match tunneled.call_raw(req.clone()).await {
                Ok(resp) => return Ok(resp),
                Err(err) => {
                    log_warn(format!(
                        "in-tunnel broker RPC '{}' failed ({err}); falling back to outer fronting",
                        req.method
                    ));
                }
            }
        }
        self.outer_fronted.call_raw(req).await
    }
}

pub fn build_broker_client(
    cfg: &BrokerSourceConfig,
    http_client: reqwest::Client,
) -> anyhow::Result<Arc<BrokerClient>> {
    let transport = build_transport(cfg, http_client, false)?;
    Ok(Arc::new(BrokerClient::from(transport)))
}

pub fn build_broker_transport_with_gate(
    cfg: &BrokerSourceConfig,
    http_client: reqwest::Client,
    has_upstream_proxy: bool,
    gate: Option<TunneledBrokerGate>,
) -> anyhow::Result<DynRpcTransport> {
    let outer = build_transport(cfg, http_client, has_upstream_proxy)?;
    match gate {
        Some(g) => Ok(DynRpcTransport::new(TunneledAwareTransport {
            outer_fronted: outer,
            gate: g,
        })),
        None => Ok(outer),
    }
}

fn build_transport(
    cfg: &BrokerSourceConfig,
    client: reqwest::Client,
    has_upstream_proxy: bool,
) -> anyhow::Result<DynRpcTransport> {
    match cfg {
        BrokerSourceConfig::Direct(url) => Ok(DynRpcTransport::new(FrontedHttpTransport {
            url: url.clone(),
            host: None,
            client,
        })),
        BrokerSourceConfig::Fronted {
            front,
            host,
            override_dns,
        } => {
            let effective_client = match (has_upstream_proxy, override_dns.as_ref()) {
                (false, Some(addrs)) if !addrs.is_empty() => {
                    let parsed_host = reqwest::Url::parse(front)
                        .ok()
                        .and_then(|u| u.host_str().map(|s| s.to_ascii_lowercase()))
                        .unwrap_or_default();
                    if !parsed_host.is_empty() {
                        build_http_client_with_dns(None, &[(parsed_host, addrs.clone())])?
                    } else {
                        client
                    }
                }
                _ => client,
            };
            Ok(DynRpcTransport::new(FrontedHttpTransport {
                url: front.clone(),
                host: Some(host.clone()),
                client: effective_client,
            }))
        }
        BrokerSourceConfig::AwsLambda {
            function_name,
            region,
            obfs_key,
        } => {
            let (access_key_id, secret_access_key) = decode_lambda_obfs_key(obfs_key)?;
            Ok(DynRpcTransport::new(AwsLambdaTransport {
                function_name: function_name.clone(),
                region: region.clone(),
                access_key_id,
                secret_access_key,
                client,
            }))
        }
        BrokerSourceConfig::PriorityRace(map) => {
            let mut entries = Vec::with_capacity(map.len());
            for (delay_ms, sub_cfg) in map {
                entries.push((
                    Duration::from_millis(*delay_ms),
                    build_transport(sub_cfg, client.clone(), has_upstream_proxy)?,
                ));
            }
            if entries.is_empty() {
                anyhow::bail!("PriorityRace broker config cannot be empty");
            }
            Ok(DynRpcTransport::new(PriorityRaceTransport(entries)))
        }
    }
}

struct FrontedHttpTransport {
    url: String,
    host: Option<String>,
    client: reqwest::Client,
}

#[async_trait]
impl RpcTransport for FrontedHttpTransport {
    type Error = anyhow::Error;

    async fn call_raw(&self, req: JrpcRequest) -> Result<JrpcResponse, Self::Error> {
        let body_bytes = serde_json::to_vec(&req)?;
        let mut request = self
            .client
            .post(&self.url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(reqwest::header::CONNECTION, "close");
        if let Some(host) = &self.host {
            request = request.header(reqwest::header::HOST, host);
        }
        // Keep total HTTP POST + TLS record well below 1200-byte PPPoE/DSL MSS on Iranian CPE
        // routers when sending larger JSON-RPC payloads such as `register_user_secret`.
        let max_pad = if body_bytes.len() > 200 { 36usize } else { 180usize };
        let pad_len = rand::rng().random_range(7usize..=max_pad);
        let mut pad_buf = vec![0u8; pad_len];
        rand::rng().fill(&mut pad_buf[..]);
        request = request.header("X-Padding", STANDARD_NO_PAD.encode(&pad_buf));

        let resp = request.body(body_bytes).send().await?;
        let status = resp.status();
        if !status.is_success() {
            anyhow::bail!("fronted broker returned HTTP {status}");
        }
        let body = resp.bytes().await?;
        Ok(serde_json::from_slice(&body)?)
    }
}

struct AwsLambdaTransport {
    function_name: String,
    region: String,
    access_key_id: String,
    secret_access_key: String,
    client: reqwest::Client,
}

impl AwsLambdaTransport {
    fn sign_invoke_request(
        &self,
        payload: &[u8],
        now: SystemTime,
    ) -> anyhow::Result<(String, Vec<(String, String)>)> {
        let encoded_fn =
            utf8_percent_encode(&self.function_name, LAMBDA_PATH_SEGMENT_ENCODE_SET).to_string();
        let url = format!(
            "https://lambda.{}.amazonaws.com/2015-03-31/functions/{encoded_fn}/invocations",
            self.region
        );
        let base_headers = [
            ("content-type", "application/json"),
            ("x-amz-invocation-type", "RequestResponse"),
        ];
        let credentials = AwsCredentials::new(
            self.access_key_id.clone(),
            self.secret_access_key.clone(),
            None,
            None,
            "geph-lambda",
        )
        .into();
        let signing_params = v4::SigningParams::builder()
            .identity(&credentials)
            .region(&self.region)
            .name("lambda")
            .time(now)
            .settings(SigningSettings::default())
            .build()
            .map_err(|e| anyhow::anyhow!("AWS SigV4 params error: {e}"))?
            .into();
        let signable = SignableRequest::new(
            "POST",
            &url,
            base_headers.into_iter(),
            SignableBody::Bytes(payload),
        )
        .map_err(|e| anyhow::anyhow!("AWS SigV4 signable request error: {e}"))?;
        let (instructions, _) = sign(signable, &signing_params)
            .map_err(|e| anyhow::anyhow!("AWS SigV4 sign error: {e}"))?
            .into_parts();

        let mut http_req = http::Request::builder()
            .method("POST")
            .uri(&url)
            .header("content-type", "application/json")
            .header("x-amz-invocation-type", "RequestResponse")
            .body(())?;
        instructions.apply_to_request_http1x(&mut http_req);
        let headers = http_req
            .headers()
            .iter()
            .map(|(k, v)| {
                Ok((
                    k.as_str().to_string(),
                    v.to_str()
                        .context("non-ASCII AWS SigV4 header value")?
                        .to_string(),
                ))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        Ok((url, headers))
    }
}

#[async_trait]
impl RpcTransport for AwsLambdaTransport {
    type Error = anyhow::Error;

    async fn call_raw(&self, req: JrpcRequest) -> Result<JrpcResponse, Self::Error> {
        let payload = serde_json::to_vec(&req)?;
        let (url, headers) = self.sign_invoke_request(&payload, SystemTime::now())?;
        let mut http_req = self.client.post(&url).body(payload);
        for (name, val) in headers {
            http_req = http_req.header(&name, &val);
        }
        let resp = http_req.send().await?;
        let status = resp.status();
        let function_error = resp
            .headers()
            .get("x-amz-function-error")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let body = resp.bytes().await?;
        decode_lambda_bouncer_response(status, function_error.as_deref(), &body)
    }
}

struct PriorityRaceTransport(Vec<(Duration, DynRpcTransport)>);

#[async_trait]
impl RpcTransport for PriorityRaceTransport {
    type Error = anyhow::Error;

    async fn call_raw(&self, req: JrpcRequest) -> Result<JrpcResponse, Self::Error> {
        // Registration consumes a single-use puzzle. Racing the same request can let one
        // leg consume it while another returns "already used" before the success arrives.
        // Serial fallback avoids concurrent duplicates; a lost response can still make a
        // subsequent retry ambiguous, so this cannot guarantee exactly-once registration.
        if req.method == "register_user_secret" {
            let mut errors = Vec::new();
            for (_, inner) in &self.0 {
                match inner.call_raw(req.clone()).await {
                    Ok(response) => return Ok(response),
                    Err(err) => {
                        log_warn(format!("broker registration front failed: {err}"));
                        errors.push(err.to_string());
                    }
                }
            }
            anyhow::bail!("all broker registration transports failed: {errors:?}");
        }
        let futures = self
            .0
            .iter()
            .map(|(delay, inner)| {
                let req = req.clone();
                let delay = *delay;
                async move {
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    inner.call_raw(req).await.inspect_err(|err| {
                        log_warn(format!(
                            "broker fronting leg (+{}ms) failed: {err}",
                            delay.as_millis()
                        ));
                    })
                }
            })
            .collect::<Vec<_>>();
        let resp = futures
            .race_ok()
            .await
            .map_err(|errs| anyhow::anyhow!("all broker fronting transports failed: {errs:?}"))?;
        Ok(resp)
    }
}

/// Structured result emitted on stdout by `--rotate-account` (`LN-11`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountRotationOutcome {
    pub rotated: bool,
    pub active_secret: String,
    pub previous_secret: Option<String>,
    pub user_id: Option<u64>,
    pub plus_expires_unix: Option<u64>,
    pub status_summary: String,
}

/// Inspects `secret` (or cached `free_secret`), rotates legacy `9`-prefixed / eligible secrets
/// via `rotate_account_secret` (which grants Geph's official 7-day `Geph Plus` reward on eligible
/// accounts), persists the new secret with atomic backup in `store`, and queries `plus_expires_unix`.
pub async fn inspect_and_rotate_account_secret(
    broker: &BrokerClient,
    store: &StateStore,
    explicit_secret: Option<&str>,
) -> anyhow::Result<AccountRotationOutcome> {
    let (candidate_secret, is_free_store_secret) = match explicit_secret
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(s) => (s.to_string(), false),
        None => {
            let cached = store
                .free_secret()
                .filter(|s| !s.trim().is_empty())
                .context("no Geph5 24-digit account code found yet; connect or pre-mint once first")?;
            (cached, true)
        }
    };

    let mut user_id: Option<u64> = None;
    let status_res = broker
        .get_account_secret_status(candidate_secret.clone())
        .await;
    if let Ok(Ok(status)) = &status_res {
        match status {
            AccountSecretStatus::Current { user_id: uid, .. } => {
                user_id = Some(*uid);
            }
            AccountSecretStatus::Retired => {
                anyhow::bail!("this 24-digit account code was already rotated to a newer 8-prefixed code");
            }
            AccountSecretStatus::Invalid => {
                anyhow::bail!("invalid Geph5 24-digit account code");
            }
        }
    }

    let mut active_secret = candidate_secret.clone();
    let mut rotated = false;
    let mut previous_secret = None;
    let mut status_summary = "already_modern".to_string();

    // Legacy 9-prefixed secrets (and any broker-eligible code) can rotate to an 8-prefixed code.
    let should_attempt_rotation = !candidate_secret.starts_with('8');
    if should_attempt_rotation {
        match broker.rotate_account_secret(candidate_secret.clone()).await {
            Ok(Ok(new_secret)) if !new_secret.trim().is_empty() && new_secret.trim() != candidate_secret => {
                let clean_new = new_secret.trim().to_string();
                store.record_rotated_secret(&candidate_secret, &clean_new, is_free_store_secret)?;
                log_info("rotated Geph5 account secret to 8-prefixed code");
                previous_secret = Some(candidate_secret.clone());
                active_secret = clean_new;
                rotated = true;
                status_summary = "rotated".to_string();
            }
            Ok(Ok(_)) => {
                status_summary = "unchanged".to_string();
            }
            Ok(Err(AccountSecretError::Forbidden)) => {
                status_summary = "already_modern_or_ineligible".to_string();
            }
            Ok(Err(other_err)) => {
                anyhow::bail!("account rotation rejected: {other_err}");
            }
            Err(rpc_err) => {
                // Older broker mirror without rotation method -> still check Plus status cleanly
                log_warn(format!("rotate_account_secret RPC unavailable ({rpc_err}); checking user info"));
                status_summary = "status_checked".to_string();
            }
        }
    }

    let mut plus_expires_unix: Option<u64> = None;
    if let Ok(Ok(Some(info))) = broker
        .get_user_info_by_cred(Credential::Secret(active_secret.clone()))
        .await
    {
        if user_id.is_none() {
            user_id = Some(info.user_id);
        }
        plus_expires_unix = info.plus_expires_unix;
        if let Ok(Ok(fresh_tok)) = broker
            .get_auth_token(Credential::Secret(active_secret.clone()))
            .await
        {
            let _ = store.set_auth_token(&active_secret, fresh_tok);
        }
    }

    Ok(AccountRotationOutcome {
        rotated,
        active_secret,
        previous_secret,
        user_id,
        plus_expires_unix,
        status_summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn default_broker_keys_and_fronting_bundle_validate_cleanly() {
        let bundle = FrontingBundle::default();
        assert!(bundle.broker_keys.master_verifying_key().is_ok());
        assert!(bundle.broker_keys.mizaru_free_key().is_ok());
        assert!(bundle.broker_keys.mizaru_plus_key().is_ok());
        assert!(bundle.broker_keys.mizaru_bw_key().is_ok());

        let client = build_http_client(None).unwrap();
        assert!(build_broker_client(&bundle.broker, client).is_ok());
    }

    #[test]
    fn aws_lambda_sigv4_signs_request_cleanly() {
        let client = build_http_client(None).unwrap();
        let transport = AwsLambdaTransport {
            function_name: "geph-lambda-bouncer".into(),
            region: "us-east-1".into(),
            access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            client,
        };
        let (url, headers) = transport
            .sign_invoke_request(b"{\"jsonrpc\":\"2.0\"}", SystemTime::UNIX_EPOCH)
            .unwrap();
        assert_eq!(
            url,
            "https://lambda.us-east-1.amazonaws.com/2015-03-31/functions/geph-lambda-bouncer/invocations"
        );
        assert!(headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("authorization")));
        assert!(headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("x-amz-date")));

        let sample_env =
            br#"{"statusCode":200,"body":"{\"jsonrpc\":\"2.0\",\"result\":\"ok\",\"id\":1}"}"#;
        let jrpc = decode_lambda_bouncer_response(reqwest::StatusCode::OK, None, sample_env)
            .expect("valid Lambda bouncer envelope");
        assert_eq!(jrpc.result, Some(serde_json::json!("ok")));
    }

    #[test]
    fn anti_poison_dns_rejects_iran_sinkholes_and_preserves_clean_edges() {
        assert!(is_poisoned_or_non_public_ip("10.10.34.35".parse().unwrap()));
        assert!(is_poisoned_or_non_public_ip("10.10.34.36".parse().unwrap()));
        assert!(is_poisoned_or_non_public_ip("2001:4188:2:600::1".parse().unwrap()));
        assert!(is_poisoned_or_non_public_ip("127.0.0.1".parse().unwrap()));
        assert!(is_poisoned_or_non_public_ip("0.0.0.0".parse().unwrap()));
        assert!(!is_poisoned_or_non_public_ip("89.187.162.242".parse().unwrap()));
        assert!(!is_poisoned_or_non_public_ip("92.223.84.84".parse().unwrap()));

        let resolver = AntiPoisonDnsResolver::new(&[(
            "fonts.bunny.net".to_string(),
            vec![
                "10.10.34.35:443".parse().unwrap(),
                "[2001:4188:2:600::10]:443".parse().unwrap(),
                "89.187.162.242:443".parse().unwrap(),
            ],
        )]);
        let pinned = resolver.overrides.get("fonts.bunny.net").unwrap();
        assert_eq!(pinned, &vec!["89.187.162.242:0".parse().unwrap()]);
    }

    struct MockRpc {
        tag: &'static str,
        fail: bool,
    }

    #[async_trait]
    impl RpcTransport for MockRpc {
        type Error = anyhow::Error;

        async fn call_raw(&self, req: JrpcRequest) -> Result<JrpcResponse, Self::Error> {
            use geph5_broker_protocol::UserInfo;
            if self.fail {
                anyhow::bail!("simulated {} failure", self.tag);
            }
            let result = match req.method.as_str() {
                "get_account_secret_status" => serde_json::to_value(AccountSecretStatus::Current {
                    user_id: 4242,
                    invite_code: None,
                })
                .unwrap(),
                "rotate_account_secret" => serde_json::json!("812345678901234567890123"),
                "get_user_info_by_cred" => serde_json::to_value(Some(UserInfo {
                    user_id: 4242,
                    plus_expires_unix: Some(1_800_604_800),
                    recurring: false,
                    bw_consumption: None,
                }))
                .unwrap(),
                "get_auth_token" => serde_json::json!("fresh-auth-token-8"),
                _ => serde_json::json!(self.tag),
            };
            Ok(JrpcResponse {
                jsonrpc: "2.0".into(),
                result: Some(result),
                error: None,
                id: req.id,
            })
        }
    }

    struct CountingRegistrationRpc {
        calls: Arc<AtomicUsize>,
        fail: bool,
    }

    #[async_trait]
    impl RpcTransport for CountingRegistrationRpc {
        type Error = anyhow::Error;

        async fn call_raw(&self, req: JrpcRequest) -> Result<JrpcResponse, Self::Error> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(20)).await;
            if self.fail { anyhow::bail!("transport failure"); }
            Ok(JrpcResponse { jsonrpc: "2.0".into(), result: Some(serde_json::json!("ok")), error: None, id: req.id })
        }
    }

    #[test]
    fn registration_fronts_are_serial_and_fallback_on_transport_error() {
        geph5_rt::block_on(async {
            let first = Arc::new(AtomicUsize::new(0));
            let second = Arc::new(AtomicUsize::new(0));
            let request = JrpcRequest { jsonrpc: "2.0".into(), method: "register_user_secret".into(), params: vec![], id: nanorpc::JrpcId::Number(1) };
            for fail in [false, true] {
                first.store(0, Ordering::SeqCst);
                second.store(0, Ordering::SeqCst);
                let transport = PriorityRaceTransport(vec![
                    (Duration::ZERO, DynRpcTransport::new(CountingRegistrationRpc { calls: first.clone(), fail })),
                    (Duration::ZERO, DynRpcTransport::new(CountingRegistrationRpc { calls: second.clone(), fail: false })),
                ]);
                transport.call_raw(request.clone()).await.unwrap();
                assert_eq!(first.load(Ordering::SeqCst), 1);
                assert_eq!(second.load(Ordering::SeqCst), if fail { 1 } else { 0 });
            }
        });
    }

    #[test]
    fn tunneled_aware_transport_switches_to_tunnel_and_falls_back_cleanly() {
        geph5_rt::block_on(async {
            let active = Arc::new(AtomicUsize::new(0));
            let gate = TunneledBrokerGate::new();
            *gate.inner.write() = Some((
                active.clone(),
                Arc::new(DynRpcTransport::new(MockRpc {
                    tag: "tunneled",
                    fail: false,
                })),
            ));
            let transport = TunneledAwareTransport {
                outer_fronted: DynRpcTransport::new(MockRpc {
                    tag: "outer",
                    fail: false,
                }),
                gate: gate.clone(),
            };
            let sample_req = JrpcRequest {
                jsonrpc: "2.0".into(),
                method: "ping".into(),
                params: vec![],
                id: nanorpc::JrpcId::Number(1),
            };
            // 0 active sessions -> outer fronting
            let r0 = transport.call_raw(sample_req.clone()).await.unwrap();
            assert_eq!(r0.result, Some(serde_json::json!("outer")));

            // 1 active session -> in-tunnel broker
            active.store(1, Ordering::Release);
            let r1 = transport.call_raw(sample_req.clone()).await.unwrap();
            assert_eq!(r1.result, Some(serde_json::json!("tunneled")));

            // Simulated in-tunnel failure -> automatic fallback to outer fronting
            *gate.inner.write() = Some((
                active,
                Arc::new(DynRpcTransport::new(MockRpc {
                    tag: "tunneled",
                    fail: true,
                })),
            ));
            let r2 = transport.call_raw(sample_req).await.unwrap();
            assert_eq!(r2.result, Some(serde_json::json!("outer")));
        });
    }

    #[test]
    fn inspect_and_rotate_rotates_legacy_9_secret_and_keeps_atomic_backup() {
        geph5_rt::block_on(async {
            let tmp = std::env::temp_dir().join(format!(
                "arena-ln11-rot-{}",
                rand::rng().random::<u64>()
            ));
            let store = StateStore::open(&tmp).unwrap();
            store
                .set_free_secret("998877665544332211009988".to_string())
                .unwrap();
            let broker = BrokerClient::from(DynRpcTransport::new(MockRpc {
                tag: "broker",
                fail: false,
            }));
            let out = inspect_and_rotate_account_secret(&broker, &store, None)
                .await
                .unwrap();
            assert!(out.rotated);
            assert_eq!(out.active_secret, "812345678901234567890123");
            assert_eq!(
                out.previous_secret.as_deref(),
                Some("998877665544332211009988")
            );
            assert_eq!(out.plus_expires_unix, Some(1_800_604_800));
            assert_eq!(
                store.free_secret().as_deref(),
                Some("812345678901234567890123")
            );
            assert_eq!(
                store.previous_rotated_secret().as_deref(),
                Some("998877665544332211009988")
            );
            let _ = std::fs::remove_dir_all(&tmp);
        });
    }
}
