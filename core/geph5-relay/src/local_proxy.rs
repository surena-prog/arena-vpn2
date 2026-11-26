use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use bytes::Bytes;
use futures_concurrency::future::Race;
use socksv5::v5::{
    SocksV5AuthMethod, SocksV5Command, SocksV5Host, SocksV5RequestStatus, read_handshake,
    read_request, write_auth_method, write_request_status,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;

use crate::events::log_warn;
use crate::session_loop::SessionPool;

pub struct BoundLocalProxies {
    pub socks5_addr: SocketAddr,
    pub http_addr: Option<SocketAddr>,
    _tasks: Vec<geph5_rt::Task<()>>,
}

pub async fn start_local_proxies(
    socks5_listen: SocketAddr,
    http_listen: Option<SocketAddr>,
    pool: SessionPool,
) -> anyhow::Result<BoundLocalProxies> {
    let socks_listener = TcpListener::bind(socks5_listen)
        .await
        .with_context(|| format!("failed binding SOCKS5 listener on {socks5_listen}"))?;
    let socks5_addr = socks_listener.local_addr()?;

    let mut tasks = Vec::with_capacity(2);
    let socks_pool = pool.clone();
    tasks.push(geph5_rt::spawn(async move {
        loop {
            match socks_listener.accept().await {
                Ok((client, _)) => {
                    let _ = client.set_nodelay(true);
                    let pool = socks_pool.clone();
                    geph5_rt::spawn(async move {
                        let _ = handle_socks5_client(client, pool).await;
                    })
                    .detach();
                }
                Err(err) => {
                    log_warn(format!("SOCKS5 accept error: {err}"));
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }));

    let mut http_addr = None;
    if let Some(listen_http) = http_listen {
        let http_listener = TcpListener::bind(listen_http)
            .await
            .with_context(|| format!("failed binding HTTP proxy listener on {listen_http}"))?;
        let bound_http = http_listener.local_addr()?;
        http_addr = Some(bound_http);
        let http_pool = pool;
        tasks.push(geph5_rt::spawn(async move {
            loop {
                match http_listener.accept().await {
                    Ok((client, _)) => {
                        let _ = client.set_nodelay(true);
                        let pool = http_pool.clone();
                        geph5_rt::spawn(async move {
                            let _ = handle_http_proxy_client(client, pool).await;
                        })
                        .detach();
                    }
                    Err(err) => {
                        log_warn(format!("HTTP proxy accept error: {err}"));
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }));
    }

    Ok(BoundLocalProxies {
        socks5_addr,
        http_addr,
        _tasks: tasks,
    })
}

async fn handle_socks5_client(mut client: TcpStream, pool: SessionPool) -> anyhow::Result<()> {
    let handshake = read_handshake(&mut client).await?;
    if !handshake.methods.contains(&SocksV5AuthMethod::Noauth) {
        write_auth_method(&mut client, SocksV5AuthMethod::NoAcceptableMethod).await?;
        anyhow::bail!("SOCKS5 client did not offer NOAUTH");
    }
    write_auth_method(&mut client, SocksV5AuthMethod::Noauth).await?;

    let request = read_request(&mut client).await?;
    match request.command {
        SocksV5Command::Connect => {
            let dest = socks_host_to_dest(&request.host, request.port)?;
            match pool.open_conn("tcp", &dest).await {
                Ok(mut remote) => {
                    write_request_status(
                        &mut client,
                        SocksV5RequestStatus::Success,
                        SocksV5Host::Ipv4([0, 0, 0, 0]),
                        0,
                    )
                    .await?;
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
                    Ok(())
                }
                Err(err) => {
                    let _ = write_request_status(
                        &mut client,
                        SocksV5RequestStatus::HostUnreachable,
                        SocksV5Host::Ipv4([0, 0, 0, 0]),
                        0,
                    )
                    .await;
                    Err(err)
                }
            }
        }
        SocksV5Command::UdpAssociate => handle_udp_associate(client, pool).await,
        _ => {
            write_request_status(
                &mut client,
                SocksV5RequestStatus::CommandNotSupported,
                SocksV5Host::Ipv4([0, 0, 0, 0]),
                0,
            )
            .await?;
            anyhow::bail!("unsupported SOCKS5 command")
        }
    }
}

async fn handle_udp_associate(mut tcp_ctrl: TcpStream, pool: SessionPool) -> anyhow::Result<()> {
    let local_ip = tcp_ctrl
        .local_addr()
        .map(|a| a.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let bind_ip = match local_ip {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
    };
    let udp_sock = Arc::new(UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?);
    let udp_bound = udp_sock.local_addr()?;

    let reply_host = match udp_bound.ip() {
        IpAddr::V4(v4) => SocksV5Host::Ipv4(v4.octets()),
        IpAddr::V6(v6) => SocksV5Host::Ipv6(v6.octets()),
    };
    write_request_status(
        &mut tcp_ctrl,
        SocksV5RequestStatus::Success,
        reply_host,
        udp_bound.port(),
    )
    .await?;

    // Per-RFC 1928: UDP association lives until the TCP control connection closes.
    let wait_tcp_eof = async move {
        let mut sink = [0u8; 64];
        loop {
            match tcp_ctrl.read(&mut sink).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        anyhow::Ok(())
    };

    let relay_udp = async move {
        let mut flows: HashMap<String, mpsc::Sender<Bytes>> = HashMap::new();
        let mut client_udp_addr: Option<SocketAddr> = None;
        let mut buf = vec![0u8; 65535];

        loop {
            let (n, src_addr) = udp_sock.recv_from(&mut buf).await?;
            match client_udp_addr {
                None => client_udp_addr = Some(src_addr),
                Some(expected) if expected != src_addr => continue,
                _ => {}
            }

            let Some((frag, host, port, payload)) = parse_socks5_udp_packet(&buf[..n]) else {
                continue;
            };
            // Geph5 exits reject UDP:443 (QUIC) across all tiers (`geph5-exit/src/proxy.rs`);
            // fast-dropping locally avoids opening short-lived failing PicoMux streams, and
            // closing dedicated QUIC associations immediately frees `hev-socks5-tunnel` PCBs.
            if frag != 0 || port == 443 || port == 80 {
                if flows.is_empty() {
                    break;
                }
                continue;
            }
            let Ok(dest_str) = socks_host_to_dest(&host, port) else {
                continue;
            };

            // Prune dead flow channels before checking capacity
            flows.retain(|_, tx| !tx.is_closed());
            if !flows.contains_key(&dest_str) && flows.len() >= 32 {
                continue;
            }

            let tx = flows
                .entry(dest_str.clone())
                .or_insert_with(|| spawn_udp_flow_worker(
                    dest_str,
                    host,
                    port,
                    src_addr,
                    udp_sock.clone(),
                    pool.clone(),
                ))
                .clone();

            let _ = tx.try_send(Bytes::copy_from_slice(payload));
        }
        anyhow::Ok(())
    };

    let _ = (wait_tcp_eof, relay_udp).race().await;
    Ok(())
}

fn spawn_udp_flow_worker(
    dest_str: String,
    reply_host: SocksV5Host,
    reply_port: u16,
    client_udp_addr: SocketAddr,
    udp_sock: Arc<UdpSocket>,
    pool: SessionPool,
) -> mpsc::Sender<Bytes> {
    let (tx, mut rx) = mpsc::channel::<Bytes>(64);
    geph5_rt::spawn(async move {
        let Ok(stream) = pool.open_conn("udp", &dest_str).await else {
            return;
        };
        let (mut remote_read, mut remote_write) = tokio::io::split(stream);

        let up_loop = async {
            while let Some(pkt) = tokio::time::timeout(Duration::from_secs(45), rx.recv())
                .await
                .ok()
                .flatten()
            {
                if pkt.len() > u16::MAX as usize {
                    continue;
                }
                let len_le = (pkt.len() as u16).to_le_bytes();
                remote_write.write_all(&len_le).await?;
                remote_write.write_all(&pkt).await?;
                remote_write.flush().await?;
            }
            io::Result::Ok(())
        };

        let down_loop = async {
            let mut len_buf = [0u8; 2];
            loop {
                tokio::time::timeout(Duration::from_secs(45), remote_read.read_exact(&mut len_buf))
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "udp idle"))??;
                let pkt_len = u16::from_le_bytes(len_buf) as usize;
                let mut payload = vec![0u8; pkt_len];
                remote_read.read_exact(&mut payload).await?;
                let wrapped = encode_socks5_udp_packet(&reply_host, reply_port, &payload);
                let _ = udp_sock.send_to(&wrapped, client_udp_addr).await;
            }
            #[allow(unreachable_code)]
            io::Result::Ok(())
        };

        let _ = (up_loop, down_loop).race().await;
    })
    .detach();
    tx
}

async fn handle_http_proxy_client(client: TcpStream, pool: SessionPool) -> anyhow::Result<()> {
    let mut reader = BufReader::new(client);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).await? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = req_line.trim_end().split_whitespace().collect();
    if parts.len() < 3 {
        return Ok(());
    }
    let method = parts[0];
    let target = parts[1];
    let version = parts[2];

    let mut headers = Vec::new();
    let mut host_header: Option<String> = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                host_header = Some(v.trim().to_string());
            }
            if !k.trim().to_ascii_lowercase().starts_with("proxy-") {
                headers.push(line);
            }
        }
        if headers.len() > 96 {
            anyhow::bail!("too many HTTP proxy headers");
        }
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let dest = if target.contains(':') {
            target.to_string()
        } else {
            format!("{target}:443")
        };
        let mut client_stream = reader.into_inner();
        match pool.open_conn("tcp", &dest).await {
            Ok(mut remote) => {
                client_stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                let _ = tokio::io::copy_bidirectional(&mut client_stream, &mut remote).await;
                Ok(())
            }
            Err(err) => {
                let _ = client_stream
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                    .await;
                Err(err)
            }
        }
    } else {
        let (dest, rel_path) = resolve_http_plain_target(target, host_header.as_deref())?;
        let mut remote = pool.open_conn("tcp", &dest).await?;
        let mut rewritten = format!("{method} {rel_path} {version}\r\n");
        for h in headers {
            rewritten.push_str(&h);
        }
        rewritten.push_str("Connection: close\r\n\r\n");
        remote.write_all(rewritten.as_bytes()).await?;
        if !reader.buffer().is_empty() {
            remote.write_all(reader.buffer()).await?;
        }
        let mut client_stream = reader.into_inner();
        let _ = tokio::io::copy_bidirectional(&mut client_stream, &mut remote).await;
        Ok(())
    }
}

fn resolve_http_plain_target(
    uri: &str,
    host_hdr: Option<&str>,
) -> anyhow::Result<(String, String)> {
    if let Some(rest) = uri.strip_prefix("http://") {
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let dest = if authority.contains(':') {
            authority.to_string()
        } else {
            format!("{authority}:80")
        };
        return Ok((dest, path.to_string()));
    }
    let host = host_hdr.context("missing Host header in plain HTTP proxy request")?;
    let dest = if host.contains(':') {
        host.to_string()
    } else {
        format!("{host}:80")
    };
    Ok((dest, uri.to_string()))
}

fn socks_host_to_dest(host: &SocksV5Host, port: u16) -> anyhow::Result<String> {
    match host {
        SocksV5Host::Domain(domain) => {
            let s = String::from_utf8(domain.clone()).context("non-UTF8 SOCKS5 domain")?;
            Ok(format!("{s}:{port}"))
        }
        SocksV5Host::Ipv4(v4) => Ok(format!("{}:{port}", Ipv4Addr::from(*v4))),
        SocksV5Host::Ipv6(v6) => Ok(format!("[{}]:{port}", Ipv6Addr::from(*v6))),
    }
}

pub fn parse_socks5_udp_packet(pkt: &[u8]) -> Option<(u8, SocksV5Host, u16, &[u8])> {
    if pkt.len() < 10 {
        return None;
    }
    let frag = pkt[2];
    let atyp = pkt[3];
    let mut idx = 4usize;
    let host = match atyp {
        0x01 => {
            if pkt.len() < idx + 4 + 2 {
                return None;
            }
            let mut v4 = [0u8; 4];
            v4.copy_from_slice(&pkt[idx..idx + 4]);
            idx += 4;
            SocksV5Host::Ipv4(v4)
        }
        0x03 => {
            if pkt.len() < idx + 1 {
                return None;
            }
            let dlen = pkt[idx] as usize;
            idx += 1;
            if pkt.len() < idx + dlen + 2 {
                return None;
            }
            let domain = pkt[idx..idx + dlen].to_vec();
            idx += dlen;
            SocksV5Host::Domain(domain)
        }
        0x04 => {
            if pkt.len() < idx + 16 + 2 {
                return None;
            }
            let mut v6 = [0u8; 16];
            v6.copy_from_slice(&pkt[idx..idx + 16]);
            idx += 16;
            SocksV5Host::Ipv6(v6)
        }
        _ => return None,
    };
    let port = u16::from_be_bytes([pkt[idx], pkt[idx + 1]]);
    idx += 2;
    Some((frag, host, port, &pkt[idx..]))
}

pub fn encode_socks5_udp_packet(host: &SocksV5Host, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    match host {
        SocksV5Host::Ipv4(v4) => {
            out.push(0x01);
            out.extend_from_slice(v4);
        }
        SocksV5Host::Domain(d) => {
            out.push(0x03);
            out.push(d.len() as u8);
            out.extend_from_slice(d);
        }
        SocksV5Host::Ipv6(v6) => {
            out.push(0x04);
            out.extend_from_slice(v6);
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_socks5_udp_headers_for_ipv4_domain_and_ipv6() {
        let cases = vec![
            (SocksV5Host::Ipv4([1, 1, 1, 1]), 53u16, b"dns-query".as_slice()),
            (
                SocksV5Host::Domain(b"quic.example.org".to_vec()),
                443u16,
                b"chlo".as_slice(),
            ),
            (
                SocksV5Host::Ipv6([0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11]),
                443u16,
                b"v6pkt".as_slice(),
            ),
        ];

        for (host, port, data) in cases {
            let wire = encode_socks5_udp_packet(&host, port, data);
            let (frag, parsed_host, parsed_port, parsed_payload) =
                parse_socks5_udp_packet(&wire).unwrap();
            assert_eq!(frag, 0);
            assert_eq!(parsed_port, port);
            assert_eq!(parsed_payload, data);
            assert_eq!(
                socks_host_to_dest(&parsed_host, parsed_port).unwrap(),
                socks_host_to_dest(&host, port).unwrap()
            );
        }
    }
}
