use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use chrono::Utc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::store::ApexTraffic;

pub const SOCKS5_VERSION: u8 = 0x05;
pub const SOCKS5_AUTH_NONE: u8 = 0x00;
pub const SOCKS5_AUTH_USERPASS: u8 = 0x02;
pub const SOCKS5_AUTH_NO_ACCEPTABLE: u8 = 0xff;
pub const SOCKS5_CMD_CONNECT: u8 = 0x01;
pub const SOCKS5_CMD_UDP_ASSOCIATE: u8 = 0x03;
pub const SOCKS5_ATYP_IPV4: u8 = 0x01;
pub const SOCKS5_ATYP_DOMAIN: u8 = 0x03;
pub const SOCKS5_ATYP_IPV6: u8 = 0x04;

#[derive(Debug, Clone, Default)]
pub struct Socks5Config {
    pub listen_addr: String,
    pub username: String,
    pub password: String,
    pub allow_udp: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Socks5Addr {
    Ip(IpAddr),
    Domain(String),
}

impl std::fmt::Display for Socks5Addr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Socks5Addr::Ip(ip) => write!(f, "{ip}"),
            Socks5Addr::Domain(d) => write!(f, "{d}"),
        }
    }
}

pub async fn serve_socks5(
    traffic: Arc<ApexTraffic>,
    cfg: Socks5Config,
) -> anyhow::Result<SocketAddr> {
    let listener = TcpListener::bind(&cfg.listen_addr).await?;
    let local = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((stream, _peer)) = listener.accept().await {
            let t = traffic.clone();
            let c = cfg.clone();
            tokio::spawn(async move {
                let _ = handle_socks5_conn(t, c, stream).await;
            });
        }
    });
    Ok(local)
}

pub async fn handle_socks5_conn(
    traffic: Arc<ApexTraffic>,
    cfg: Socks5Config,
    mut client: TcpStream,
) -> anyhow::Result<()> {
    let mut ver_n = [0u8; 2];
    client.read_exact(&mut ver_n).await?;
    if ver_n[0] != SOCKS5_VERSION {
        anyhow::bail!("unsupported SOCKS version {}", ver_n[0]);
    }
    let mut methods = vec![0u8; ver_n[1] as usize];
    client.read_exact(&mut methods).await?;

    let need_auth = !cfg.username.is_empty() || !cfg.password.is_empty();
    let chosen = if need_auth {
        if methods.contains(&SOCKS5_AUTH_USERPASS) {
            SOCKS5_AUTH_USERPASS
        } else {
            SOCKS5_AUTH_NO_ACCEPTABLE
        }
    } else if methods.contains(&SOCKS5_AUTH_NONE) {
        SOCKS5_AUTH_NONE
    } else {
        SOCKS5_AUTH_NO_ACCEPTABLE
    };
    client.write_all(&[SOCKS5_VERSION, chosen]).await?;
    if chosen == SOCKS5_AUTH_NO_ACCEPTABLE {
        anyhow::bail!("no acceptable SOCKS5 auth method");
    }

    if chosen == SOCKS5_AUTH_USERPASS {
        let mut hdr = [0u8; 2];
        client.read_exact(&mut hdr).await?;
        let mut ubuf = vec![0u8; hdr[1] as usize];
        client.read_exact(&mut ubuf).await?;
        let mut plen = [0u8; 1];
        client.read_exact(&mut plen).await?;
        let mut pbuf = vec![0u8; plen[0] as usize];
        client.read_exact(&mut pbuf).await?;
        let ok = ubuf == cfg.username.as_bytes() && pbuf == cfg.password.as_bytes();
        client.write_all(&[0x01, if ok { 0x00 } else { 0x01 }]).await?;
        if !ok {
            anyhow::bail!("SOCKS5 auth failed");
        }
    }

    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != SOCKS5_VERSION {
        anyhow::bail!("invalid SOCKS5 request version");
    }
    let cmd = req[1];
    let atyp = req[3];
    let (target_host, target_port) = read_socks5_addr(&mut client, atyp).await?;

    match cmd {
        SOCKS5_CMD_CONNECT => {
            let addr_str = format!("{target_host}:{target_port}");
            match TcpStream::connect(&addr_str).await {
                Ok(mut upstream) => {
                    let reply = [SOCKS5_VERSION, 0x00, 0x00, SOCKS5_ATYP_IPV4, 0, 0, 0, 0, 0, 0];
                    client.write_all(&reply).await?;
                    let started = Utc::now().timestamp_millis();
                    let (mut cr, mut cw) = client.into_split();
                    let (mut ur, mut uw) = upstream.split();
                    let c2s_fut = async {
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 8192];
                        loop {
                            let n = cr.read(&mut chunk).await?;
                            if n == 0 {
                                break;
                            }
                            uw.write_all(&chunk[..n]).await?;
                            if buf.len() < 1024 * 1024 {
                                buf.extend_from_slice(&chunk[..n]);
                            }
                        }
                        let _ = uw.shutdown().await;
                        Ok::<_, anyhow::Error>(buf)
                    };
                    let s2c_fut = async {
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 8192];
                        loop {
                            let n = ur.read(&mut chunk).await?;
                            if n == 0 {
                                break;
                            }
                            cw.write_all(&chunk[..n]).await?;
                            if buf.len() < 1024 * 1024 {
                                buf.extend_from_slice(&chunk[..n]);
                            }
                        }
                        let _ = cw.shutdown().await;
                        Ok::<_, anyhow::Error>(buf)
                    };
                    let (c2s, s2c) = tokio::join!(c2s_fut, s2c_fut);
                    let ended = Utc::now().timestamp_millis();
                    let _ = traffic.record_raw_tcp(
                        &target_host.to_string(),
                        target_port,
                        started,
                        ended,
                        &c2s.unwrap_or_default(),
                        &s2c.unwrap_or_default(),
                        false,
                    );
                }
                Err(_) => {
                    let reply = [SOCKS5_VERSION, 0x05, 0x00, SOCKS5_ATYP_IPV4, 0, 0, 0, 0, 0, 0];
                    let _ = client.write_all(&reply).await;
                }
            }
        }
        SOCKS5_CMD_UDP_ASSOCIATE if cfg.allow_udp => {
            let udp_addr = crate::socks5_udp::spawn_udp_associate(traffic).await?;
            let reply = encode_socks5_reply(0x00, udp_addr);
            client.write_all(&reply).await?;
            let mut drain = [0u8; 16];
            while client.read(&mut drain).await.unwrap_or(0) > 0 {}
        }
        _ => {
            let reply = [SOCKS5_VERSION, 0x07, 0x00, SOCKS5_ATYP_IPV4, 0, 0, 0, 0, 0, 0];
            let _ = client.write_all(&reply).await;
        }
    }
    Ok(())
}

async fn read_socks5_addr(s: &mut TcpStream, atyp: u8) -> anyhow::Result<(Socks5Addr, u16)> {
    let addr = match atyp {
        SOCKS5_ATYP_IPV4 => {
            let mut ip = [0u8; 4];
            s.read_exact(&mut ip).await?;
            Socks5Addr::Ip(IpAddr::V4(Ipv4Addr::from(ip)))
        }
        SOCKS5_ATYP_IPV6 => {
            let mut ip = [0u8; 16];
            s.read_exact(&mut ip).await?;
            Socks5Addr::Ip(IpAddr::V6(Ipv6Addr::from(ip)))
        }
        SOCKS5_ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            s.read_exact(&mut len).await?;
            let mut dom = vec![0u8; len[0] as usize];
            s.read_exact(&mut dom).await?;
            Socks5Addr::Domain(String::from_utf8_lossy(&dom).to_string())
        }
        _ => anyhow::bail!("unsupported SOCKS5 ATYP {atyp}"),
    };
    let mut port = [0u8; 2];
    s.read_exact(&mut port).await?;
    Ok((addr, u16::from_be_bytes(port)))
}

fn encode_socks5_reply(rep: u8, addr: SocketAddr) -> Vec<u8> {
    let mut out = vec![SOCKS5_VERSION, rep, 0x00];
    match addr.ip() {
        IpAddr::V4(v4) => {
            out.push(SOCKS5_ATYP_IPV4);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(SOCKS5_ATYP_IPV6);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
    out
}
