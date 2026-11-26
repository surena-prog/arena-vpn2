use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, bail};
use geph5_broker_protocol::ExitConstraint;
use isocountry::CountryCode;

#[derive(Clone, Debug)]
pub struct RelayCli {
    pub socks5_listen: SocketAddr,
    pub http_listen: Option<SocketAddr>,
    pub state_dir: PathBuf,
    pub exit_constraint: ExitConstraint,
    pub secret: Option<String>,
    pub upstream_socks5: Option<SocketAddr>,
    pub fronting_config: Option<PathBuf>,
    pub country_hint: Option<String>,
    /// LN-11 (`override_dns`): clean DoH-verified `(domain_lowercase, [SocketAddr])` mappings
    /// so `GEPH_ONLY` broker fronting never trusts poisoned ISP DNS (`10.10.34.*` / `2001:4188:2:600::/64`).
    pub override_dns: Vec<(String, Vec<SocketAddr>)>,
    /// LN-11 (`tunneled_broker`): in-tunnel direct broker URL (`https://broker.geph.io/`) used for
    /// all post-handshake Mizaru2 / `bw_token` / route refreshes once `PicoMux` is active.
    pub tunneled_broker_url: Option<String>,
    pub force_tcp_bridges: bool,
    pub allow_direct_race: bool,
    pub wifi_modem_guard: bool,
    pub watch_stdin: bool,
    pub prewarm_account: bool,
    /// LN-11: inspect & rotate 24-digit account code (`9...` -> `8...`) to claim 7-day `Geph Plus` reward.
    pub rotate_account: bool,
    pub self_test: bool,
    pub show_help: bool,
    pub show_version: bool,
}

impl Default for RelayCli {
    fn default() -> Self {
        Self {
            socks5_listen: SocketAddr::from(([127, 0, 0, 1], 1824)),
            http_listen: None,
            state_dir: PathBuf::from("./geph5-state"),
            exit_constraint: ExitConstraint::Auto,
            secret: std::env::var("ARENA_GEPH5_SECRET")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            upstream_socks5: None,
            fronting_config: None,
            country_hint: None,
            override_dns: Vec::new(),
            tunneled_broker_url: Some("https://broker.geph.io/".to_string()),
            force_tcp_bridges: false,
            allow_direct_race: false,
            wifi_modem_guard: false,
            watch_stdin: true,
            prewarm_account: false,
            rotate_account: false,
            self_test: false,
            show_help: false,
            show_version: false,
        }
    }
}

impl RelayCli {
    pub fn parse_from_iter<I, S>(args: I) -> anyhow::Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut cli = Self::default();
        let mut iter = args.into_iter();
        // Skip argv[0]
        let _ = iter.next();

        let mut direct_exit_override: Option<String> = None;
        let mut region_arg: Option<String> = None;

        while let Some(raw) = iter.next() {
            let flag = raw.as_ref();
            match flag {
                "-h" | "--help" => {
                    cli.show_help = true;
                    return Ok(cli);
                }
                "-V" | "--version" => {
                    cli.show_version = true;
                    return Ok(cli);
                }
                "--self-test" => {
                    cli.self_test = true;
                }
                "--prewarm-account" => {
                    cli.prewarm_account = true;
                }
                "--rotate-account" => {
                    cli.rotate_account = true;
                }
                "--no-tunneled-broker" => {
                    cli.tunneled_broker_url = None;
                }
                "--tunneled-broker" => {
                    let val = next_val(&mut iter, flag)?;
                    let trimmed = val.trim();
                    cli.tunneled_broker_url = if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("off") {
                        None
                    } else {
                        Some(trimmed.to_string())
                    };
                }
                "--override-dns" => {
                    let val = next_val(&mut iter, flag)?;
                    let (domain, addrs) = parse_override_dns_entry(&val)?;
                    cli.override_dns.push((domain, addrs));
                }
                "--watch-stdin" => {
                    cli.watch_stdin = true;
                }
                "--no-watch-stdin" => {
                    cli.watch_stdin = false;
                }
                "--force-tcp-bridges" => {
                    cli.force_tcp_bridges = true;
                }
                "--allow-direct-race" => {
                    cli.allow_direct_race = true;
                }
                "--wifi-modem-guard" => {
                    cli.wifi_modem_guard = true;
                }
                "--socks5-listen" => {
                    let val = next_val(&mut iter, flag)?;
                    cli.socks5_listen = val
                        .parse()
                        .with_context(|| format!("invalid --socks5-listen address '{val}'"))?;
                }
                "--http-listen" => {
                    let val = next_val(&mut iter, flag)?;
                    cli.http_listen = Some(
                        val.parse()
                            .with_context(|| format!("invalid --http-listen address '{val}'"))?,
                    );
                }
                "--state-dir" => {
                    let val = next_val(&mut iter, flag)?;
                    cli.state_dir = PathBuf::from(val);
                }
                "--region" | "--exit-country" => {
                    region_arg = Some(next_val(&mut iter, flag)?);
                }
                "--secret" => {
                    let val = next_val(&mut iter, flag)?;
                    let trimmed = val.trim().to_string();
                    cli.secret = if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed)
                    };
                }
                "--direct-exit" => {
                    let val = next_val(&mut iter, flag)?;
                    let trimmed = val.trim().to_string();
                    if !trimmed.is_empty() {
                        direct_exit_override = Some(trimmed);
                    }
                }
                "--upstream-socks5" => {
                    let val = next_val(&mut iter, flag)?;
                    let trimmed = val.trim();
                    if !trimmed.is_empty() {
                        cli.upstream_socks5 = Some(
                            trimmed.parse().with_context(|| {
                                format!("invalid --upstream-socks5 address '{trimmed}'")
                            })?,
                        );
                    }
                }
                "--fronting-config" => {
                    let val = next_val(&mut iter, flag)?;
                    if !val.trim().is_empty() {
                        cli.fronting_config = Some(PathBuf::from(val));
                    }
                }
                "--country-hint" => {
                    let val = next_val(&mut iter, flag)?;
                    let trimmed = val.trim().to_uppercase();
                    cli.country_hint = if trimmed.is_empty() || trimmed == "AUTO" {
                        None
                    } else {
                        Some(trimmed)
                    };
                }
                other => bail!("unknown flag '{other}' (pass --help for usage)"),
            }
        }

        // Default country hint to IR when dialing directly without an upstream foreign proxy so
        // the Geph5 broker still selects IR-dedicated bridges if checkip.amazonaws.com is blocked.
        if cli.country_hint.is_none() && cli.upstream_socks5.is_none() {
            cli.country_hint = Some("IR".to_string());
        }

        if let Some(direct) = direct_exit_override {
            validate_direct_exit_spec(&direct)?;
            cli.exit_constraint = ExitConstraint::Direct(direct);
        } else if let Some(region) = region_arg {
            cli.exit_constraint = parse_region_constraint(&region)?;
        }

        Ok(cli)
    }

    pub fn usage() -> &'static str {
        concat!(
            "Arena geph5-relay v0.5.0 (pure-Rust rustls, zero-OpenSSL, zero-SQLite)\n",
            "Usage: libgeph5.so [OPTIONS]\n\n",
            "Options:\n",
            "  --socks5-listen <IP:PORT>      Local SOCKS5 listen address (default: 127.0.0.1:1824)\n",
            "  --http-listen <IP:PORT>        Optional local HTTP CONNECT / HTTP/1.1 proxy address\n",
            "  --state-dir <DIR>              Directory for state.json (tokens, MelPoW secret, route cache)\n",
            "  --region <SPEC>                Exit constraint: auto | <ISO2> (e.g. NL, DE, FR, PL, CA) | <ISO2>/<city> | hostname:<host>\n",
            "  --secret <SECRET>              Optional Plus/Free account secret (or env ARENA_GEPH5_SECRET)\n",
            "  --direct-exit <IP:PORT/PUBKEY> Brokerless direct exit <host:port>/<64-char hex Ed25519 pubkey>\n",
            "  --upstream-socks5 <IP:PORT>    Chain all broker & bridge connections via upstream SOCKS5 proxy\n",
            "  --fronting-config <FILE>       Optional JSON override for broker fronting endpoints & keys\n",
            "  --override-dns <HOST=IP[,IP]>  Clean DNS override for broker fronting host (repeatable, LN-11)\n",
            "  --tunneled-broker <URL|off>    In-tunnel direct broker URL once PicoMux connects (default: https://broker.geph.io/)\n",
            "  --no-tunneled-broker           Disable post-handshake in-tunnel broker channel\n",
            "  --country-hint <ISO2|auto>     Fallback client country hint when IP lookup is blocked (default: IR when direct)\n",
            "  --force-tcp-bridges            Prefer TCP/TLS/Meeklike bridge descriptors\n",
            "  --allow-direct-race            Race direct exit socket alongside bridge route\n",
            "  --wifi-modem-guard             Home Wi-Fi CPE NAT protection (1 mux session + staggered race)\n",
            "  --no-watch-stdin               Do not exit on stdin EOF\n",
            "  --prewarm-account              Pre-mint/cache anonymous MelPoW account & daily blind token, then exit 0\n",
            "  --rotate-account               Inspect & rotate 9-prefixed account secret for 7-day Plus reward, then exit 0\n",
            "  --self-test                    Verify embedded broker keys, rustls provider & MelPoW, then exit 0\n",
            "  -h, --help                     Print help\n",
            "  -V, --version                  Print version\n"
        )
    }
}

fn next_val<I, S>(iter: &mut I, flag: &str) -> anyhow::Result<String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    iter.next()
        .map(|v| v.as_ref().to_string())
        .with_context(|| format!("missing value for {flag}"))
}

pub fn parse_override_dns_entry(raw: &str) -> anyhow::Result<(String, Vec<SocketAddr>)> {
    let (host_raw, addrs_raw) = raw
        .split_once('=')
        .with_context(|| format!("--override-dns must match '<host>=<ip[:port][,ip[:port]]>', got '{raw}'"))?;
    let host = host_raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        bail!("--override-dns host cannot be empty");
    }
    let mut addrs = Vec::new();
    for part in addrs_raw.split(',') {
        let token = part.trim();
        if token.is_empty() {
            continue;
        }
        let sock_addr: SocketAddr = if let Ok(sa) = token.parse::<SocketAddr>() {
            sa
        } else if let Ok(ip) = token.parse::< std::net::IpAddr >() {
            SocketAddr::new(ip, 443)
        } else {
            bail!("invalid --override-dns address '{token}' for host '{host}'");
        };
        if !addrs.contains(&sock_addr) {
            addrs.push(sock_addr);
        }
    }
    if addrs.is_empty() {
        bail!("--override-dns for '{host}' requires at least one IP address");
    }
    Ok((host, addrs))
}

pub fn validate_direct_exit_spec(spec: &str) -> anyhow::Result<(SocketAddr, ed25519_dalek::VerifyingKey)> {
    let (addr_str, pk_hex) = spec
        .split_once('/')
        .context("direct exit must match '<ip:port>/<64-char-hex-ed25519-pubkey>'")?;
    let addr: SocketAddr = addr_str
        .parse()
        .with_context(|| format!("invalid direct exit socket address '{addr_str}'"))?;
    let pk_bytes: [u8; 32] = hex::decode(pk_hex.trim())
        .context("direct exit pubkey is not valid hex")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("direct exit pubkey must be 32 bytes (64 hex chars)"))?;
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk_bytes)
        .context("invalid Ed25519 verifying key in direct exit")?;
    Ok((addr, vk))
}

pub fn parse_region_constraint(raw: &str) -> anyhow::Result<ExitConstraint> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
        return Ok(ExitConstraint::Auto);
    }
    if let Some(direct) = trimmed.strip_prefix("direct:") {
        validate_direct_exit_spec(direct)?;
        return Ok(ExitConstraint::Direct(direct.to_string()));
    }
    if let Some(host) = trimmed.strip_prefix("hostname:") {
        if host.trim().is_empty() {
            bail!("hostname constraint cannot be empty");
        }
        return Ok(ExitConstraint::Hostname(host.trim().to_string()));
    }
    if let Some((cc_str, city)) = trimmed.split_once('/').or_else(|| trimmed.split_once(':')) {
        let cc = parse_iso_country(cc_str)?;
        let city_trimmed = city.trim();
        if city_trimmed.is_empty() {
            return Ok(ExitConstraint::Country(cc));
        }
        return Ok(ExitConstraint::CountryCity(cc, city_trimmed.to_string()));
    }
    let cc = parse_iso_country(trimmed)?;
    Ok(ExitConstraint::Country(cc))
}

fn parse_iso_country(code: &str) -> anyhow::Result<CountryCode> {
    let c = code.trim();
    if c.len() == 2 {
        CountryCode::for_alpha2_caseless(c)
            .map_err(|_| anyhow::anyhow!("invalid 2-letter ISO country code '{c}'"))
    } else if c.len() == 3 {
        CountryCode::for_alpha3_caseless(c)
            .map_err(|_| anyhow::anyhow!("invalid 3-letter ISO country code '{c}'"))
    } else {
        bail!("expected 2-letter or 3-letter ISO country code, got '{c}'");
    }
}

pub fn constraint_cache_key(c: &ExitConstraint) -> String {
    match c {
        ExitConstraint::Auto => "auto".to_string(),
        ExitConstraint::Direct(d) => format!("direct:{d}"),
        ExitConstraint::Hostname(h) => format!("host:{h}"),
        ExitConstraint::Country(cc) => format!("cc:{}", cc.alpha2()),
        ExitConstraint::CountryCity(cc, city) => format!("cc:{}:{city}", cc.alpha2()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cli_flags_and_constraints() {
        let cli = RelayCli::parse_from_iter([
            "libgeph5.so",
            "--socks5-listen",
            "127.0.0.1:21824",
            "--region",
            "de",
            "--upstream-socks5",
            "127.0.0.1:10808",
            "--wifi-modem-guard",
            "--prewarm-account",
            "--no-watch-stdin",
        ])
        .unwrap();
        assert_eq!(cli.socks5_listen, "127.0.0.1:21824".parse().unwrap());
        assert_eq!(cli.exit_constraint, ExitConstraint::Country(CountryCode::DEU));
        assert_eq!(cli.upstream_socks5, Some("127.0.0.1:10808".parse().unwrap()));
        // Upstream proxy set => country_hint defaults to None unless explicitly passed
        assert_eq!(cli.country_hint, None);
        assert!(cli.wifi_modem_guard);
        assert!(cli.prewarm_account);
        assert!(!cli.watch_stdin);
    }

    #[test]
    fn direct_mode_defaults_country_hint_to_ir_and_validates_direct_exit() {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let pk_hex = hex::encode(sk.verifying_key().as_bytes());
        let spec = format!("203.0.113.10:4443/{pk_hex}");

        let cli = RelayCli::parse_from_iter(["libgeph5.so", "--direct-exit", &spec]).unwrap();
        assert_eq!(cli.country_hint.as_deref(), Some("IR"));
        assert_eq!(cli.exit_constraint, ExitConstraint::Direct(spec));
    }

    #[test]
    fn parses_alpha3_and_country_city_constraints() {
        assert_eq!(
            parse_region_constraint("NLD").unwrap(),
            ExitConstraint::Country(CountryCode::NLD)
        );
        assert_eq!(
            parse_region_constraint("FR/Paris").unwrap(),
            ExitConstraint::CountryCity(CountryCode::FRA, "Paris".to_string())
        );
    }

    #[test]
    fn parses_ln11_override_dns_tunneled_broker_and_rotate_flags() {
        let cli = RelayCli::parse_from_iter([
            "libgeph5.so",
            "--override-dns",
            "fonts.bunny.net=89.187.162.242,185.152.67.159:443",
            "--override-dns",
            "gcore.com=92.223.84.84",
            "--no-tunneled-broker",
            "--rotate-account",
        ])
        .unwrap();
        assert_eq!(cli.override_dns.len(), 2);
        assert_eq!(cli.override_dns[0].0, "fonts.bunny.net");
        assert_eq!(
            cli.override_dns[0].1,
            vec![
                "89.187.162.242:443".parse().unwrap(),
                "185.152.67.159:443".parse().unwrap()
            ]
        );
        assert_eq!(cli.tunneled_broker_url, None);
        assert!(cli.rotate_account);
    }
}
