mod auth_tokens;
mod broker_front;
mod cli;
mod events;
mod local_proxy;
mod route_dialer;
mod session_loop;
mod sillad_rustls;
mod socks5_dialer;
mod state_store;

use std::io::Read as _;
use std::process::ExitCode;

use geph5_broker_protocol::ExitConstraint;
use geph5_broker_protocol::puzzle::{solve_puzzle, verify_puzzle_solution};

use crate::auth_tokens::AuthManager;
use crate::broker_front::{
    BrokerSourceConfig, FrontingBundle, TunneledBrokerGate, build_broker_client,
    build_broker_transport_with_gate, build_http_client, build_http_client_with_dns,
    inspect_and_rotate_account_secret,
};
use crate::cli::RelayCli;
use crate::events::{emit_error, emit_stage, log_info};
use crate::local_proxy::start_local_proxies;
use crate::route_dialer::RouteResolver;
use crate::session_loop::SessionPool;
use crate::state_store::StateStore;

fn main() -> ExitCode {
    // BUG-2026-139: with `panic = "unwind"` a panicking task no longer takes the
    // process down, so the reason has to reach the app or it is invisible.
    // Deliberately `eprintln!` and not `emit_error`: the structured emitter
    // takes STDOUT_LOCK, and a panic that happens while that lock is held would
    // deadlock the hook. `GephRelaySession.readStderrDiagnostics` already drains
    // stderr into the app log.
    std::panic::set_hook(Box::new(|info| {
        eprintln!("[geph5-relay][panic] {info}");
    }));
    // Install pure-Rust ring provider as the process-wide default for rustls 0.23+
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cli = match RelayCli::parse_from_iter(std::env::args()) {
        Ok(c) => c,
        Err(err) => {
            emit_error("cli_parse", &err.to_string());
            eprintln!("error: {err}\n\n{}", RelayCli::usage());
            return ExitCode::from(2);
        }
    };

    if cli.show_help {
        print!("{}", RelayCli::usage());
        return ExitCode::SUCCESS;
    }
    if cli.show_version {
        println!("geph5-relay 0.5.0 (Arena GP-02, pure-Rust rustls)");
        return ExitCode::SUCCESS;
    }
    if cli.self_test {
        return match run_self_test() {
            Ok(()) => {
                emit_stage("self_test_ok", "Arena geph5-relay v0.5.0 verified");
                ExitCode::SUCCESS
            }
            Err(err) => {
                emit_error("self_test_failed", &err.to_string());
                ExitCode::from(1)
            }
        };
    }
    if cli.prewarm_account {
        return match geph5_rt::block_on(run_prewarm_account(cli)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                emit_error("prewarm_failed", &format!("{err:#}"));
                eprintln!("[geph5-relay][prewarm_failed] {err:#}");
                ExitCode::from(1)
            }
        };
    }
    if cli.rotate_account {
        return match geph5_rt::block_on(run_rotate_account(cli)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                emit_error("rotate_failed", &format!("{err:#}"));
                eprintln!("[geph5-relay][rotate_failed] {err:#}");
                ExitCode::from(1)
            }
        };
    }

    match geph5_rt::block_on(run_daemon(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            emit_error("fatal", &format!("{err:#}"));
            eprintln!("[geph5-relay][fatal] {err:#}");
            ExitCode::from(1)
        }
    }
}

fn run_self_test() -> anyhow::Result<()> {
    let bundle = FrontingBundle::default();
    let _ = bundle.broker_keys.master_verifying_key()?;
    let _ = bundle.broker_keys.mizaru_free_key()?;
    let _ = bundle.broker_keys.mizaru_plus_key()?;
    let _ = bundle.broker_keys.mizaru_bw_key()?;
    let http = build_http_client(None)?;
    let _ = build_broker_client(&bundle.broker, http)?;

    let seed = "arena-geph5-selftest";
    let sol = solve_puzzle(seed, 8, |_| {});
    verify_puzzle_solution(seed, 8, &sol)?;
    Ok(())
}

async fn run_prewarm_account(cli: RelayCli) -> anyhow::Result<()> {
    emit_stage("prewarm", "Pre-warming anonymous Geph5 account & blind connect token");

    if cli.watch_stdin {
        std::thread::Builder::new()
            .name("geph5-prewarm-stdin".into())
            .spawn(move || {
                let mut stdin = std::io::stdin();
                let mut buf = [0u8; 16];
                loop {
                    match stdin.read(&mut buf) {
                        Ok(0) | Err(_) => std::process::exit(0),
                        Ok(_) => {}
                    }
                }
            })?;
    }

    let store = StateStore::open(&cli.state_dir)?;
    let fronting = FrontingBundle::load_or_default(cli.fronting_config.as_deref())?;
    let http_client = build_http_client_with_dns(cli.upstream_socks5, &cli.override_dns)?;
    let broker = build_broker_client(&fronting.broker, http_client)?;
    let auth = AuthManager::new(broker, fronting.broker_keys, store, cli.secret);
    let level = auth.prewarm_account().await?;
    let tier = match level {
        geph5_broker_protocol::AccountLevel::Plus => "plus",
        geph5_broker_protocol::AccountLevel::Free => "free",
    };
    emit_stage(
        "account_ready",
        &format!("Geph5 {tier} account & daily Mizaru2 connect token cached"),
    );
    Ok(())
}

async fn run_rotate_account(cli: RelayCli) -> anyhow::Result<()> {
    emit_stage(
        "rotate_account",
        "Inspecting Geph5 account code & checking 7-day Plus rotation eligibility",
    );
    if cli.watch_stdin {
        std::thread::Builder::new()
            .name("geph5-rotate-stdin".into())
            .spawn(move || {
                let mut stdin = std::io::stdin();
                let mut buf = [0u8; 16];
                loop {
                    match stdin.read(&mut buf) {
                        Ok(0) | Err(_) => std::process::exit(0),
                        Ok(_) => {}
                    }
                }
            })?;
    }

    let store = StateStore::open(&cli.state_dir)?;
    let fronting = FrontingBundle::load_or_default(cli.fronting_config.as_deref())?;
    let http_client = build_http_client_with_dns(cli.upstream_socks5, &cli.override_dns)?;
    let broker = build_broker_client(&fronting.broker, http_client)?;
    let outcome = inspect_and_rotate_account_secret(&broker, &store, cli.secret.as_deref()).await?;
    println!("ARENA_GEPH5_ROTATION_JSON:{}", serde_json::to_string(&outcome)?);
    Ok(())
}

async fn run_daemon(cli: RelayCli) -> anyhow::Result<()> {
    emit_stage("starting", "Initializing Arena Geph5 relay");

    let (shutdown_tx, mut shutdown_rx) = tokio::sync::mpsc::unbounded_channel::<&'static str>();

    if cli.watch_stdin {
        let stdin_tx = shutdown_tx.clone();
        std::thread::Builder::new()
            .name("geph5-stdin-watchdog".into())
            .spawn(move || {
                let mut stdin = std::io::stdin();
                let mut buf = [0u8; 16];
                loop {
                    match stdin.read(&mut buf) {
                        Ok(0) | Err(_) => {
                            let _ = stdin_tx.send("stdin_eof");
                            break;
                        }
                        Ok(_) => {}
                    }
                }
            })?;
    }

    let sig_tx = shutdown_tx.clone();
    geph5_rt::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut sigterm = signal(SignalKind::terminate()).ok();
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    let _ = sig_tx.send("sigint");
                }
                _ = async {
                    match &mut sigterm {
                        Some(s) => { let _ = s.recv().await; }
                        None => futures_util::future::pending::<()>().await,
                    }
                } => {
                    let _ = sig_tx.send("sigterm");
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
            let _ = sig_tx.send("sigint");
        }
    })
    .detach();

    let store = StateStore::open(&cli.state_dir)?;
    let fronting = FrontingBundle::load_or_default(cli.fronting_config.as_deref())?;
    let http_client = build_http_client_with_dns(cli.upstream_socks5, &cli.override_dns)?;
    let tunnel_gate = TunneledBrokerGate::new();

    let (broker, auth) = match &cli.exit_constraint {
        ExitConstraint::Direct(_) => (None, None),
        _ => {
            let transport = build_broker_transport_with_gate(
                &fronting.broker,
                http_client.clone(),
                cli.upstream_socks5.is_some(),
                Some(tunnel_gate.clone()),
            )?;
            let b = std::sync::Arc::new(geph5_broker_protocol::BrokerClient::from(transport));
            let a = AuthManager::new(
                b.clone(),
                fronting.broker_keys.clone(),
                store.clone(),
                cli.secret.clone(),
            );
            (Some(b), Some(a))
        }
    };

    let pool = SessionPool::new();
    let proxies = start_local_proxies(cli.socks5_listen, cli.http_listen, pool.clone()).await?;
    log_info(format!(
        "listening SOCKS5 on {}{}",
        proxies.socks5_addr,
        proxies
            .http_addr
            .map(|h| format!(", HTTP on {h}"))
            .unwrap_or_default()
    ));

    if broker.is_some() {
        let effective_tunneled_cfg = fronting.tunneled_broker.or_else(|| {
            cli.tunneled_broker_url
                .as_ref()
                .map(|url| BrokerSourceConfig::Direct(url.clone()))
        });
        if let Some(tunneled_cfg) = effective_tunneled_cfg {
            if let Err(err) = tunnel_gate.attach_in_tunnel_socks5(
                pool.active_sessions_handle(),
                proxies.socks5_addr,
                &tunneled_cfg,
            ) {
                crate::events::log_warn(format!(
                    "could not initialize in-tunnel broker gate ({err}); staying on outer fronting"
                ));
            }
        }
    }

    let resolver = RouteResolver {
        broker,
        auth,
        keys: fronting.broker_keys,
        store,
        http_client,
        exit_constraint: cli.exit_constraint,
        upstream_socks5: cli.upstream_socks5,
        country_hint: cli.country_hint,
        force_tcp_bridges: cli.force_tcp_bridges,
        allow_direct_race: cli.allow_direct_race,
        wifi_modem_guard: cli.wifi_modem_guard,
        session_ip_cache: std::sync::Arc::new(parking_lot::Mutex::new(None)),
        skip_zero_rtt_once: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
    };

    let supervisor_pool = pool.clone();
    let socks_bound = proxies.socks5_addr;
    let http_bound = proxies.http_addr;
    let supervisor_task = geph5_rt::spawn(async move {
        supervisor_pool
            .run_supervisor(resolver, socks_bound, http_bound)
            .await
    });

    if let Some(reason) = shutdown_rx.recv().await {
        log_info(format!("shutting down cleanly ({reason})"));
    }

    // Explicitly drop listeners & session tasks and yield briefly inside geph5_rt so Tokio
    // flushes clean TCP FINs (`close_notify`) instead of kernel process-exit RST bursts (`BUG-2026-030`).
    drop(proxies);
    drop(supervisor_task);
    drop(pool);
    tokio::time::sleep(std::time::Duration::from_millis(35)).await;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local_proxy::{encode_socks5_udp_packet, parse_socks5_udp_packet};
    use ed25519_dalek::{Signer, SigningKey};
    use geph5_misc_rpc::exit::{
        ClientCryptHello, ClientExitCryptPipe, ClientHello, ExitHello, ExitHelloInner,
    };
    use geph5_misc_rpc::tunnel_command::{RichTunnelResponse, TunnelCommand};
    use geph5_misc_rpc::{read_prepend_length, write_prepend_length};
    use picomux::PicoMux;
    use sillad::listener::Listener as _;
    use sillad::tcp::TcpListener as SilladTcpListener;
    use socksv5::v5::SocksV5Host;
    use std::net::SocketAddr;
    use std::str::FromStr;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use stdcode::StdcodeSerializeExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};

    #[test]
    fn self_test_passes() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        run_self_test().unwrap();
    }

    #[test]
    fn e2e_direct_exit_picomux_socks5_tcp_and_udp_roundtrip() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        geph5_rt::block_on(async {
            // 1. Target TCP echo server + Target UDP echo server
            let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let tcp_echo_addr = tcp_echo.local_addr().unwrap();
            let _tcp_echo_task = geph5_rt::spawn(async move {
                loop {
                    let Ok((mut s, _)) = tcp_echo.accept().await else {
                        break;
                    };
                    geph5_rt::spawn(async move {
                        let mut buf = [0u8; 1024];
                        while let Ok(n) = s.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            let _ = s.write_all(&buf[..n]).await;
                        }
                    })
                    .detach();
                }
            });

            let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let udp_echo_addr = udp_echo.local_addr().unwrap();
            let _udp_echo_task = geph5_rt::spawn(async move {
                let mut buf = [0u8; 2048];
                while let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
                    let _ = udp_echo.send_to(&buf[..n], peer).await;
                }
            });

            // 2. Mock Geph5 Direct Exit (X25519 + Ed25519 ExitHello + ClientExitCryptPipe + PicoMux)
            let exit_sk = SigningKey::from_bytes(&[42u8; 32]);
            let exit_pk_hex = hex::encode(exit_sk.verifying_key().as_bytes());
            let mut exit_listener =
                SilladTcpListener::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
            let exit_addr = exit_listener.local_addr().await;

            let _exit_server_task = geph5_rt::spawn(async move {
                loop {
                    let Ok(mut raw_pipe) = exit_listener.accept().await else {
                        break;
                    };
                    let sk = exit_sk.clone();
                    geph5_rt::spawn(async move {
                        let hello_bytes = read_prepend_length(&mut raw_pipe).await.unwrap();
                        let client_hello: ClientHello =
                            stdcode::deserialize(&hello_bytes).unwrap();
                        let ClientCryptHello::X25519(client_epk) = client_hello.crypt_hello else {
                            panic!("expected X25519 ClientCryptHello");
                        };
                        let server_esk =
                            x25519_dalek::EphemeralSecret::random_from_rng(rand_core::OsRng);
                        let server_epk: x25519_dalek::PublicKey = (&server_esk).into();
                        let inner = ExitHelloInner::X25519(server_epk);
                        let sig = sk.sign(&(&client_hello, &inner).stdcode());
                        let exit_hello = ExitHello {
                            inner,
                            signature: sig,
                        };
                        write_prepend_length(&exit_hello.stdcode(), &mut raw_pipe)
                            .await
                            .unwrap();

                        let shared = server_esk.diffie_hellman(&client_epk);
                        // Server reads "c2e" and writes "e2c"
                        let read_key = blake3::derive_key("c2e", shared.as_bytes());
                        let write_key = blake3::derive_key("e2c", shared.as_bytes());
                        let crypt_pipe = ClientExitCryptPipe::new(raw_pipe, read_key, write_key);
                        let (r, w) = tokio::io::split(crypt_pipe);
                        let mux = PicoMux::new(r, w);

                        // First stream is "{}" session metadata
                        let _meta = mux.accept().await.unwrap();

                        while let Ok(mut stream) = mux.accept().await {
                            let meta_str =
                                String::from_utf8(stream.metadata().to_vec()).unwrap();
                            let cmd = TunnelCommand::from_str(&meta_str).unwrap();
                            let target_addr: SocketAddr = cmd.host().parse().unwrap();
                            let ok_resp = serde_json::to_vec(&RichTunnelResponse::Success {
                                resolved_addr: target_addr,
                                open_ms: Some(1),
                            })
                            .unwrap();
                            write_prepend_length(&ok_resp, &mut stream).await.unwrap();

                            if cmd.protocol() == "tcp" {
                                geph5_rt::spawn(async move {
                                    let mut dst = TcpStream::connect(target_addr).await.unwrap();
                                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut dst)
                                        .await;
                                })
                                .detach();
                            } else if cmd.protocol() == "udp" {
                                geph5_rt::spawn(async move {
                                    let usock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                                    usock.connect(target_addr).await.unwrap();
                                    let mut len_b = [0u8; 2];
                                    let mut rbuf = [0u8; 2048];
                                    while stream.read_exact(&mut len_b).await.is_ok() {
                                        let plen = u16::from_le_bytes(len_b) as usize;
                                        let mut pkt = vec![0u8; plen];
                                        stream.read_exact(&mut pkt).await.unwrap();
                                        usock.send(&pkt).await.unwrap();
                                        let n = usock.recv(&mut rbuf).await.unwrap();
                                        stream
                                            .write_all(&(n as u16).to_le_bytes())
                                            .await
                                            .unwrap();
                                        stream.write_all(&rbuf[..n]).await.unwrap();
                                        stream.flush().await.unwrap();
                                    }
                                })
                                .detach();
                            }
                        }
                    })
                    .detach();
                }
            });

            // 3. Spin up SessionPool + Local SOCKS5 Proxy against the mock direct exit
            let uniq = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let tmp_dir = std::env::temp_dir().join(format!("arena-geph5-e2e-{uniq}"));
            let store = StateStore::open(&tmp_dir).unwrap();
            let pool = SessionPool::new();
            let proxies =
                start_local_proxies("127.0.0.1:0".parse().unwrap(), None, pool.clone())
                    .await
                    .unwrap();

            let resolver = RouteResolver {
                broker: None,
                auth: None,
                keys: FrontingBundle::default().broker_keys,
                store,
                http_client: build_http_client(None).unwrap(),
                exit_constraint: ExitConstraint::Direct(format!("{exit_addr}/{exit_pk_hex}")),
                upstream_socks5: None,
                country_hint: None,
                force_tcp_bridges: false,
                allow_direct_race: false,
                wifi_modem_guard: false,
                session_ip_cache: std::sync::Arc::new(parking_lot::Mutex::new(None)),
                skip_zero_rtt_once: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            };

            let sup_pool = pool.clone();
            let socks_addr = proxies.socks5_addr;
            let _sup = geph5_rt::spawn(async move {
                sup_pool.run_supervisor(resolver, socks_addr, None).await
            });

            tokio::time::timeout(Duration::from_secs(5), pool.wait_until_first_session())
                .await
                .expect("session pool connected");

            // 4. Test SOCKS5 TCP CONNECT roundtrip
            let mut s5_tcp = TcpStream::connect(socks_addr).await.unwrap();
            s5_tcp.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut mrep = [0u8; 2];
            s5_tcp.read_exact(&mut mrep).await.unwrap();
            assert_eq!(mrep, [0x05, 0x00]);

            let mut conn_req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
            conn_req.extend_from_slice(&tcp_echo_addr.port().to_be_bytes());
            s5_tcp.write_all(&conn_req).await.unwrap();
            let mut crep = [0u8; 10];
            s5_tcp.read_exact(&mut crep).await.unwrap();
            assert_eq!(crep[1], 0x00);

            s5_tcp.write_all(b"arena-geph5-tcp-ok").await.unwrap();
            let mut echoed = [0u8; 18];
            s5_tcp.read_exact(&mut echoed).await.unwrap();
            assert_eq!(&echoed, b"arena-geph5-tcp-ok");

            // 5. Test SOCKS5 UDP ASSOCIATE roundtrip
            let mut s5_udp_ctrl = TcpStream::connect(socks_addr).await.unwrap();
            s5_udp_ctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            s5_udp_ctrl.read_exact(&mut mrep).await.unwrap();
            s5_udp_ctrl
                .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let mut urep = [0u8; 10];
            s5_udp_ctrl.read_exact(&mut urep).await.unwrap();
            assert_eq!(urep[1], 0x00);
            let relay_udp_port = u16::from_be_bytes([urep[8], urep[9]]);
            let relay_udp_addr = SocketAddr::from(([127, 0, 0, 1], relay_udp_port));

            let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let wrapped = encode_socks5_udp_packet(
                &SocksV5Host::Ipv4([127, 0, 0, 1]),
                udp_echo_addr.port(),
                b"arena-geph5-udp-ok",
            );
            client_udp.send_to(&wrapped, relay_udp_addr).await.unwrap();

            let mut ubuf = [0u8; 256];
            let (un, _) = tokio::time::timeout(Duration::from_secs(5), client_udp.recv_from(&mut ubuf))
                .await
                .unwrap()
                .unwrap();
            let (_, _, _, upayload) = parse_socks5_udp_packet(&ubuf[..un]).unwrap();
            assert_eq!(upayload, b"arena-geph5-udp-ok");

            let _ = std::fs::remove_dir_all(&tmp_dir);
        });
    }
}
