use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use ed25519_dalek::VerifyingKey;
use futures_concurrency::future::Race;
use geph5_broker_protocol::{
    AccountLevel, BrokerClient, DOMAIN_EXIT_ROUTE, ExitConstraint, ExitDescriptor,
    ExitRouteDescriptor, GetExitRouteArgs, JsonSigned, RouteDescriptor,
};
use isocountry::CountryCode;
use sillad::dialer::{DialerExt, DynDialer, FailingDialer};
use sillad_conntest::ConnTestDialer;
use sillad_hex::HexDialer;
use sillad_meeklike::MeeklikeDialer;
use sillad_sosistab3::{Cookie, dialer::SosistabDialer};

use crate::auth_tokens::AuthManager;
use crate::broker_front::BrokerKeys;
use crate::cli::{constraint_cache_key, validate_direct_exit_spec};
use crate::events::{emit_stage, log_info, log_warn};
use crate::sillad_rustls::RustlsPlainTlsDialer;
use crate::socks5_dialer::DirectOrSocks5Dialer;
use crate::state_store::StateStore;

const CLIENT_SEMVER: &str = "0.5.0";
/// Representative Iranian /24 (MCI AS197207) used ONLY when `--country-hint IR` is active
/// and `checkip.amazonaws.com` is unreachable/blocked on the direct ISP, ensuring the
/// Geph5 broker still selects `IR` bridges and excludes `NOIR` bridges.
const IRAN_FALLBACK_SUBNET_V4: &str = "5.200.0.0";

#[derive(Clone)]
pub struct RouteResolver {
    pub broker: Option<Arc<BrokerClient>>,
    pub auth: Option<AuthManager>,
    pub keys: BrokerKeys,
    pub store: StateStore,
    pub http_client: reqwest::Client,
    pub exit_constraint: ExitConstraint,
    pub upstream_socks5: Option<SocketAddr>,
    pub country_hint: Option<String>,
    pub force_tcp_bridges: bool,
    pub allow_direct_race: bool,
    pub wifi_modem_guard: bool,
    pub session_ip_cache: Arc<parking_lot::Mutex<Option<String>>>,
    /// LN-11: set when a `0-RTT` cached signed route failed to dial/authenticate so the
    /// immediate retry bypasses the cache and fetches fresh bridges from the broker.
    pub skip_zero_rtt_once: Arc<AtomicBool>,
}

#[derive(Clone)]
pub struct ResolvedExitDialer {
    pub exit_pubkey: VerifyingKey,
    pub exit: ExitDescriptor,
    pub account_level: Option<AccountLevel>,
    pub dialer: DynDialer,
    pub used_zero_rtt_cache: bool,
    pub cache_key: Option<String>,
}

impl RouteResolver {
    pub fn invalidate_zero_rtt_cache(&self, cache_key: Option<&str>) {
        self.skip_zero_rtt_once.store(true, Ordering::Release);
        if let Some(k) = cache_key {
            let _ = self.store.remove_cached_route(k);
        }
    }

    #[allow(dead_code)]
    pub async fn resolve(&self) -> anyhow::Result<ResolvedExitDialer> {
        self.resolve_for_slot(0).await
    }

    pub async fn resolve_for_slot(&self, slot: usize) -> anyhow::Result<ResolvedExitDialer> {
        if let ExitConstraint::Direct(spec) = &self.exit_constraint {
            let (addr, pubkey) = validate_direct_exit_spec(spec)?;
            emit_stage("dialing_bridge", "Prepared direct Geph5 exit dialer");
            let dialer = DirectOrSocks5Dialer {
                dest_addr: addr,
                upstream_socks5: self.upstream_socks5,
            }
            .dynamic();
            return Ok(ResolvedExitDialer {
                exit_pubkey: pubkey,
                exit: ExitDescriptor {
                    c2e_listen: addr,
                    b2e_listen: "0.0.0.0:0".parse().unwrap(),
                    country: CountryCode::ABW,
                    city: "Direct".to_string(),
                    load: 0.0,
                    expiry: u64::MAX,
                },
                account_level: None,
                dialer,
                used_zero_rtt_cache: false,
                cache_key: None,
            });
        }

        let broker = self
            .broker
            .as_ref()
            .context("broker client missing for non-direct constraint")?;
        let auth = self
            .auth
            .as_ref()
            .context("auth manager missing for non-direct constraint")?;

        let (level, conn_token, conn_sig) = auth.get_connect_token().await?;
        let cache_key = format!(
            "{}:{:?}:{}",
            constraint_cache_key(&self.exit_constraint),
            level,
            if self.upstream_socks5.is_some() {
                "chained"
            } else {
                "direct"
            }
        );

        // LN-11 (`0-RTT` cached signed route): if we already hold a cryptographically verified
        // `ExitRouteDescriptor` with >120s remaining before expiry (and it hasn't just failed),
        // dial it immediately in 0ms without blocking on Domain Fronting, while refreshing
        // `state.json` asynchronously in the background (over `tunneled_broker` once PicoMux opens!).
        let bypass_zero_rtt = self.skip_zero_rtt_once.swap(false, Ordering::AcqRel);
        if !bypass_zero_rtt {
            if let Some(cached) = self.store.cached_route(&cache_key) {
                if exit_route_is_fresh_for_zero_rtt(&cached) {
                    log_info(format!(
                        "0-RTT cached signed route hit for {}/{} (refreshing asynchronously)",
                        cached.exit.country.alpha2(),
                        cached.exit.city
                    ));
                    let bg_self = self.clone();
                    let bg_broker = broker.clone();
                    let bg_cache_key = cache_key.clone();
                    let bg_token = conn_token.clone();
                    let bg_sig = conn_sig.clone();
                    geph5_rt::spawn(async move {
                        // Brief stagger lets worker #0 establish PicoMux first so this background
                        // refresh automatically rides inside `tunneled_broker` (`LN-11`).
                        tokio::time::sleep(Duration::from_millis(1200)).await;
                        let metadata = bg_self.build_client_metadata().await;
                        if let Ok(Ok(signed)) = bg_broker
                            .get_exit_route(GetExitRouteArgs {
                                token: bg_token,
                                sig: bg_sig,
                                exit_constraint: bg_self.exit_constraint.clone(),
                                client_metadata: metadata,
                            })
                            .await
                        {
                            if let Ok(verified) = verify_exit_route(&bg_self.keys, signed) {
                                let _ = bg_self.store.set_cached_route(bg_cache_key, verified);
                            }
                        }
                    })
                    .detach();

                    let combined_route = combine_exit_route(
                        &cached.exit,
                        cached.route,
                        self.allow_direct_race,
                    );
                    let dialer = route_descriptor_to_dialer_for_slot(
                        combined_route,
                        self.upstream_socks5,
                        self.wifi_modem_guard && self.upstream_socks5.is_none(),
                        slot,
                    );
                    return Ok(ResolvedExitDialer {
                        exit_pubkey: cached.exit_pubkey,
                        exit: cached.exit,
                        account_level: Some(level),
                        dialer,
                        used_zero_rtt_cache: true,
                        cache_key: Some(cache_key),
                    });
                }
            }
        }

        emit_stage("fetching_route", "Fetching signed exit & bridge routes");

        let client_metadata = self.build_client_metadata().await;
        let fresh_fetch = async {
            let signed = broker
                .get_exit_route(GetExitRouteArgs {
                    token: conn_token,
                    sig: conn_sig,
                    exit_constraint: self.exit_constraint.clone(),
                    client_metadata,
                })
                .await
                .context("broker transport failed during get_exit_route")?
                .map_err(|e| anyhow::anyhow!("broker get_exit_route error: {e}"))?;
            let verified = verify_exit_route(&self.keys, signed)?;
            let _ = self.store.set_cached_route(cache_key.clone(), verified.clone());
            anyhow::Ok(verified)
        };

        let cached_fallback = async {
            if let Some(cached) = self.store.cached_route(&cache_key) {
                if exit_route_is_unexpired(&cached) {
                    tokio::time::sleep(Duration::from_secs(7)).await;
                    log_warn("broker slow; using unexpired cached signed exit route");
                    return anyhow::Ok(cached);
                }
            }
            futures_util::future::pending::<anyhow::Result<ExitRouteDescriptor>>().await
        };

        let exit_route = match (fresh_fetch, cached_fallback).race().await {
            Ok(route) => route,
            Err(fresh_err) => {
                if let Some(cached) = self.store.cached_route(&cache_key) {
                    if exit_route_is_unexpired(&cached) {
                        log_warn(format!(
                            "fresh get_exit_route failed ({fresh_err}); falling back to cached route"
                        ));
                        cached
                    } else {
                        return Err(fresh_err);
                    }
                } else {
                    return Err(fresh_err);
                }
            }
        };

        log_info(format!(
            "selected Geph5 exit {}/{} (load={:.2})",
            exit_route.exit.country.alpha2(),
            exit_route.exit.city,
            exit_route.exit.load
        ));

        let combined_route = combine_exit_route(
            &exit_route.exit,
            exit_route.route,
            self.allow_direct_race,
        );
        let dialer = route_descriptor_to_dialer_for_slot(
            combined_route,
            self.upstream_socks5,
            self.wifi_modem_guard && self.upstream_socks5.is_none(),
            slot,
        );

        Ok(ResolvedExitDialer {
            exit_pubkey: exit_route.exit_pubkey,
            exit: exit_route.exit,
            account_level: Some(level),
            dialer,
            used_zero_rtt_cache: false,
            cache_key: Some(cache_key),
        })
    }

    async fn build_client_metadata(&self) -> serde_json::Value {
        let mut obj = serde_json::Map::new();
        obj.insert(
            "version".to_string(),
            serde_json::Value::String(CLIENT_SEMVER.to_string()),
        );
        if self.force_tcp_bridges {
            obj.insert("prefer_tcp".to_string(), serde_json::Value::Bool(true));
        }

        if let Some(ip_subnet) = self.resolve_redacted_client_ipv4().await {
            obj.insert("ip_addr".to_string(), serde_json::Value::String(ip_subnet));
        }
        serde_json::Value::Object(obj)
    }

    async fn resolve_redacted_client_ipv4(&self) -> Option<String> {
        if let Some(mem_cached) = self.session_ip_cache.lock().clone() {
            return Some(mem_cached);
        }

        let day_key = format!(
            "{}:{}",
            chrono::Utc::now().format("%Y-%m-%d"),
            if self.upstream_socks5.is_some() {
                "up"
            } else {
                "dir"
            }
        );
        if let Some(cached) = self.store.redacted_ip_for_day(&day_key) {
            *self.session_ip_cache.lock() = Some(cached.clone());
            return Some(cached);
        }

        let probe_res = tokio::time::timeout(
            Duration::from_millis(1800),
            self.http_client
                .get("https://checkip.amazonaws.com")
                .send(),
        )
        .await;

        if let Ok(Ok(resp)) = probe_res {
            if let Ok(text) = resp.text().await {
                if let Ok(IpAddr::V4(v4)) = text.trim().parse::<IpAddr>() {
                    let [a, b, c, _] = v4.octets();
                    let subnet = Ipv4Addr::new(a, b, c, 0).to_string();
                    let _ = self.store.set_redacted_ip_for_day(day_key, subnet.clone());
                    *self.session_ip_cache.lock() = Some(subnet.clone());
                    return Some(subnet);
                }
            }
        }

        if self
            .country_hint
            .as_deref()
            .is_some_and(|cc| cc.eq_ignore_ascii_case("IR"))
        {
            log_info(
                "checkip.amazonaws.com unreachable; applying IR /24 hint so broker selects IR bridges",
            );
            let fallback = IRAN_FALLBACK_SUBNET_V4.to_string();
            *self.session_ip_cache.lock() = Some(fallback.clone());
            return Some(fallback);
        }

        None
    }
}

pub fn verify_exit_route(
    keys: &BrokerKeys,
    signed: JsonSigned<ExitRouteDescriptor>,
) -> anyhow::Result<ExitRouteDescriptor> {
    let master_pk = keys.master_verifying_key()?;
    signed
        .verify(DOMAIN_EXIT_ROUTE, |signer_pk| *signer_pk == master_pk)
        .context("failed verifying broker Ed25519 signature on ExitRouteDescriptor")
}

pub fn exit_route_is_unexpired(route: &ExitRouteDescriptor) -> bool {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    route.exit.expiry > now
}

pub fn exit_route_is_fresh_for_zero_rtt(route: &ExitRouteDescriptor) -> bool {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    route.exit.expiry > now.saturating_add(120)
}

pub fn combine_exit_route(
    exit: &ExitDescriptor,
    bridge_route: RouteDescriptor,
    allow_direct_race: bool,
) -> RouteDescriptor {
    if allow_direct_race {
        RouteDescriptor::Race(vec![
            RouteDescriptor::ConnTest {
                ping_count: 1,
                lower: RouteDescriptor::Tcp(exit.c2e_listen).into(),
            },
            RouteDescriptor::Delay {
                milliseconds: 500,
                lower: bridge_route.into(),
            },
        ])
    } else {
        bridge_route
    }
}

#[cfg(test)]
pub fn route_descriptor_to_dialer(
    route: RouteDescriptor,
    upstream_socks5: Option<SocketAddr>,
    wifi_modem_guard: bool,
) -> DynDialer {
    route_descriptor_to_dialer_for_slot(route, upstream_socks5, wifi_modem_guard, 0)
}

pub fn route_descriptor_to_dialer_for_slot(
    route: RouteDescriptor,
    upstream_socks5: Option<SocketAddr>,
    wifi_modem_guard: bool,
    slot: usize,
) -> DynDialer {
    match route {
        RouteDescriptor::Tcp(dest_addr) => DirectOrSocks5Dialer {
            dest_addr,
            upstream_socks5,
        }
        .dynamic(),
        RouteDescriptor::PlainTls { sni_domain, lower } => {
            let lower =
                route_descriptor_to_dialer_for_slot(*lower, upstream_socks5, wifi_modem_guard, slot);
            RustlsPlainTlsDialer::new(lower, sni_domain).dynamic()
        }
        RouteDescriptor::Sosistab3 { cookie, lower } => {
            let inner =
                route_descriptor_to_dialer_for_slot(*lower, upstream_socks5, wifi_modem_guard, slot);
            SosistabDialer {
                inner,
                cookie: Cookie::new(&cookie),
            }
            .dynamic()
        }
        RouteDescriptor::Meeklike { key, cfg, lower } => {
            let inner =
                route_descriptor_to_dialer_for_slot(*lower, upstream_socks5, wifi_modem_guard, slot);
            MeeklikeDialer {
                inner: Arc::new(inner),
                key: *blake3::hash(key.as_bytes()).as_bytes(),
                cfg,
            }
            .dynamic()
        }
        RouteDescriptor::ConnTest { ping_count, lower } => {
            let inner =
                route_descriptor_to_dialer_for_slot(*lower, upstream_socks5, wifi_modem_guard, slot);
            ConnTestDialer {
                inner,
                ping_count: ping_count as usize,
            }
            .dynamic()
        }
        RouteDescriptor::Hex { lower } => {
            let inner =
                route_descriptor_to_dialer_for_slot(*lower, upstream_socks5, wifi_modem_guard, slot);
            HexDialer { inner }.dynamic()
        }
        RouteDescriptor::Race(mut inside) => {
            // LN-27 / FG-07: Rotate bridge race legs on secondary workers (`slot > 0`) so
            // > 24 MiB/s load-spreading stripes across a distinct bridge IP (`bridge_B`)
            // while automatically falling back to `bridge_A` after 90ms if needed.
            let is_direct_conntest_race = inside
                .iter()
                .any(|r| matches!(r, RouteDescriptor::ConnTest { .. }));
            if slot > 0 && inside.len() > 1 && !is_direct_conntest_race {
                let shift = slot % inside.len();
                inside.rotate_left(shift);
            }
            inside
                .into_iter()
                .enumerate()
                .map(|(idx, r)| {
                    let d =
                        route_descriptor_to_dialer_for_slot(r, upstream_socks5, wifi_modem_guard, slot);
                    // Smart Wi-Fi Modem Guard (`BUG-2026-030`) + LN-27 secondary IP preference:
                    if idx > 0 && (wifi_modem_guard || (slot > 0 && !is_direct_conntest_race)) {
                        let base_ms = if wifi_modem_guard { 120u64 } else { 90u64 };
                        let stagger_ms = ((idx as u64) * base_ms).min(600);
                        d.delay(Duration::from_millis(stagger_ms)).dynamic()
                    } else {
                        d
                    }
                })
                .reduce(|a, b| a.race(b).dynamic())
                .unwrap_or_else(|| FailingDialer.dynamic())
        }
        RouteDescriptor::Fallback(inside) => inside
            .into_iter()
            .map(|r| route_descriptor_to_dialer_for_slot(r, upstream_socks5, wifi_modem_guard, slot))
            .reduce(|a, b| a.fallback(b).dynamic())
            .unwrap_or_else(|| FailingDialer.dynamic()),
        RouteDescriptor::Timeout {
            milliseconds,
            lower,
        } => route_descriptor_to_dialer_for_slot(*lower, upstream_socks5, wifi_modem_guard, slot)
            .timeout(Duration::from_millis(milliseconds.into()))
            .dynamic(),
        RouteDescriptor::Delay {
            milliseconds,
            lower,
        } => route_descriptor_to_dialer_for_slot(*lower, upstream_socks5, wifi_modem_guard, slot)
            .delay(Duration::from_millis(milliseconds.into()))
            .dynamic(),
        RouteDescriptor::Other(_) => FailingDialer.dynamic(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use sillad::dialer::Dialer;

    #[test]
    fn verifies_valid_exit_route_and_rejects_untrusted_signer() {
        let trusted = SigningKey::from_bytes(&[11u8; 32]);
        let rogue = SigningKey::from_bytes(&[22u8; 32]);
        let mut keys = BrokerKeys::default();
        keys.master = hex::encode(trusted.verifying_key().as_bytes());

        let desc = ExitRouteDescriptor {
            exit_pubkey: trusted.verifying_key(),
            exit: ExitDescriptor {
                c2e_listen: "127.0.0.1:9000".parse().unwrap(),
                b2e_listen: "127.0.0.1:9001".parse().unwrap(),
                country: CountryCode::NLD,
                city: "Amsterdam".into(),
                load: 0.12,
                expiry: u64::MAX,
            },
            route: RouteDescriptor::Tcp("127.0.0.1:9002".parse().unwrap()),
        };

        let ok_signed = JsonSigned::new(desc.clone(), DOMAIN_EXIT_ROUTE, &trusted);
        assert!(verify_exit_route(&keys, ok_signed).is_ok());

        let bad_signed = JsonSigned::new(desc, DOMAIN_EXIT_ROUTE, &rogue);
        assert!(verify_exit_route(&keys, bad_signed).is_err());
    }

    #[test]
    fn compiles_nested_route_descriptor_and_handles_unknown_other_variant() {
        geph5_rt::block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let accept_task = geph5_rt::spawn(async move {
                let _ = listener.accept().await.unwrap();
            });

            let route = RouteDescriptor::Fallback(vec![
                RouteDescriptor::Other(serde_json::json!({"future_proto": true})),
                RouteDescriptor::Timeout {
                    milliseconds: 2000,
                    lower: Box::new(RouteDescriptor::Tcp(addr)),
                },
            ]);
            let dialer = route_descriptor_to_dialer(route, None, false);
            let pipe = dialer.dial().await.unwrap();
            assert_eq!(pipe.remote_addr(), Some(addr.to_string().as_str()));
            accept_task.await;
        });
    }

    #[test]
    fn wifi_modem_guard_staggers_secondary_race_legs_without_slowing_primary() {
        geph5_rt::block_on(async {
            let primary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let primary_addr = primary.local_addr().unwrap();
            let secondary = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let secondary_addr = secondary.local_addr().unwrap();
            let secondary_hits = Arc::new( std::sync::atomic::AtomicUsize::new(0));
            let hits_clone = secondary_hits.clone();

            let primary_task = geph5_rt::spawn(async move {
                let _ = primary.accept().await.unwrap();
            });
            let _secondary_task = geph5_rt::spawn(async move {
                if secondary.accept().await.is_ok() {
                    hits_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            });

            let route = RouteDescriptor::Race(vec![
                RouteDescriptor::Tcp(primary_addr),
                RouteDescriptor::Tcp(secondary_addr),
            ]);
            let dialer = route_descriptor_to_dialer(route, None, true);
            let pipe = dialer.dial().await.unwrap();
            assert_eq!(pipe.remote_addr(), Some(primary_addr.to_string().as_str()));
            primary_task.await;
            assert_eq!(
                secondary_hits.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "staggered secondary leg must not fire when leg #0 succeeds immediately"
            );
        });
    }

    #[test]
    fn zero_rtt_freshness_requires_120s_safety_margin() {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let make_route = |expiry: u64| ExitRouteDescriptor {
            exit_pubkey: sk.verifying_key(),
            exit: ExitDescriptor {
                c2e_listen: "203.0.113.1:4443".parse().unwrap(),
                b2e_listen: "203.0.113.1:4444".parse().unwrap(),
                country: CountryCode::DEU,
                city: "Frankfurt".into(),
                load: 0.25,
                expiry,
            },
            route: RouteDescriptor::Tcp("203.0.113.2:443".parse().unwrap()),
        };

        assert!(!exit_route_is_fresh_for_zero_rtt(&make_route(now + 60)));
        assert!(exit_route_is_unexpired(&make_route(now + 60)));
        assert!(exit_route_is_fresh_for_zero_rtt(&make_route(now + 600)));
    }
}
