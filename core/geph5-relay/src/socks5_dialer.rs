use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use pin_project::pin_project;
use sillad::{Pipe, dialer::Dialer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

#[pin_project]
pub struct SilladTcpPipe {
    #[pin]
    stream: TcpStream,
    remote_addr: String,
    protocol_label: &'static str,
}

impl AsyncRead for SilladTcpPipe {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.project().stream.poll_read(cx, buf)
    }
}

impl AsyncWrite for SilladTcpPipe {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.project().stream.poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.project().stream.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.project().stream.poll_shutdown(cx)
    }
}

impl Pipe for SilladTcpPipe {
    fn protocol(&self) -> &str {
        self.protocol_label
    }

    fn remote_addr(&self) -> Option<&str> {
        Some(&self.remote_addr)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct DirectOrSocks5Dialer {
    pub dest_addr: SocketAddr,
    pub upstream_socks5: Option<SocketAddr>,
}

#[async_trait]
impl Dialer for DirectOrSocks5Dialer {
    type P = SilladTcpPipe;

    async fn dial(&self) -> io::Result<Self::P> {
        match self.upstream_socks5 {
            None => {
                let stream = TcpStream::connect(self.dest_addr).await?;
                let _ = stream.set_nodelay(true);
                Ok(SilladTcpPipe {
                    stream,
                    remote_addr: self.dest_addr.to_string(),
                    protocol_label: "tcp",
                })
            }
            Some(proxy_addr) => {
                let mut stream = TcpStream::connect(proxy_addr).await?;
                let _ = stream.set_nodelay(true);
                tokio::time::timeout(
                    Duration::from_secs(12),
                    socks5_connect_handshake(&mut stream, self.dest_addr),
                )
                .await
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        "upstream SOCKS5 CONNECT handshake timed out",
                    )
                })??;
                Ok(SilladTcpPipe {
                    stream,
                    remote_addr: self.dest_addr.to_string(),
                    protocol_label: "socks5-tcp",
                })
            }
        }
    }
}

async fn socks5_connect_handshake(
    stream: &mut TcpStream,
    dest: SocketAddr,
) -> io::Result<()> {
    // 1. Greeting: VER=0x05, NMETHODS=1, METHOD=0x00 (No Auth)
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    stream.flush().await?;

    let mut method_resp = [0u8; 2];
    stream.read_exact(&mut method_resp).await?;
    if method_resp != [0x05, 0x00] {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("upstream SOCKS5 rejected auth method: {method_resp:?}"),
        ));
    }

    // 2. Request: VER=0x05, CMD=0x01 (CONNECT), RSV=0x00, ATYP, DST.ADDR, DST.PORT
    let mut req = Vec::with_capacity(22);
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    match dest.ip() {
        IpAddr::V4(v4) => {
            req.push(0x01);
            req.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            req.push(0x04);
            req.extend_from_slice(&v6.octets());
        }
    }
    req.extend_from_slice(&dest.port().to_be_bytes());
    stream.write_all(&req).await?;
    stream.flush().await?;

    // 3. Reply header: VER, REP, RSV, ATYP
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid SOCKS5 reply version: {}", hdr[0]),
        ));
    }
    if hdr[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("upstream SOCKS5 CONNECT failed with REP=0x{:02x}", hdr[1]),
        ));
    }

    // Drain BND.ADDR + BND.PORT
    match hdr[3] {
        0x01 => {
            let mut tail = [0u8; 4 + 2];
            stream.read_exact(&mut tail).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut tail = vec![0u8; (len[0] as usize) + 2];
            stream.read_exact(&mut tail).await?;
        }
        0x04 => {
            let mut tail = [0u8; 16 + 2];
            stream.read_exact(&mut tail).await?;
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown SOCKS5 ATYP 0x{other:02x}"),
            ));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn dials_through_upstream_socks5_and_preserves_remote_addr() {
        geph5_rt::block_on(async {
            // Mock target echo server
            let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target_addr = target_listener.local_addr().unwrap();
            let target_task = geph5_rt::spawn(async move {
                let (mut conn, _) = target_listener.accept().await.unwrap();
                let mut buf = [0u8; 4];
                conn.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"ping");
                conn.write_all(b"pong").await.unwrap();
            });

            // Mock upstream SOCKS5 proxy
            let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy_addr = proxy_listener.local_addr().unwrap();
            let proxy_task = geph5_rt::spawn(async move {
                let (mut client, _) = proxy_listener.accept().await.unwrap();
                let mut greet = [0u8; 3];
                client.read_exact(&mut greet).await.unwrap();
                assert_eq!(greet, [0x05, 0x01, 0x00]);
                client.write_all(&[0x05, 0x00]).await.unwrap();

                let mut req = [0u8; 10];
                client.read_exact(&mut req).await.unwrap();
                assert_eq!(&req[..4], &[0x05, 0x01, 0x00, 0x01]);
                let dst_ip = std::net::Ipv4Addr::new(req[4], req[5], req[6], req[7]);
                let dst_port = u16::from_be_bytes([req[8], req[9]]);
                let mut upstream = TcpStream::connect((dst_ip, dst_port)).await.unwrap();
                client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });

            let dialer = DirectOrSocks5Dialer {
                dest_addr: target_addr,
                upstream_socks5: Some(proxy_addr),
            };
            let mut pipe = dialer.dial().await.unwrap();
            assert_eq!(pipe.remote_addr(), Some(target_addr.to_string().as_str()));
            pipe.write_all(b"ping").await.unwrap();
            let mut reply = [0u8; 4];
            pipe.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"pong");

            let _ = target_task.await;
            drop(pipe);
            let _ = proxy_task.await;
        });
    }
}
