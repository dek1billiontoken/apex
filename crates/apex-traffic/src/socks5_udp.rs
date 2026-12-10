use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use tokio::net::UdpSocket;

use crate::socks5::{SOCKS5_ATYP_DOMAIN, SOCKS5_ATYP_IPV4, SOCKS5_ATYP_IPV6};
use crate::store::ApexTraffic;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5UdpPacket<'a> {
    pub frag: u8,
    pub host: String,
    pub port: u16,
    pub payload: &'a [u8],
}

pub fn parse_socks5_udp_packet(pkt: &[u8]) -> Option<Socks5UdpPacket<'_>> {
    if pkt.len() < 4 || pkt[0] != 0 || pkt[1] != 0 {
        return None;
    }
    let frag = pkt[2];
    let atyp = pkt[3];
    let mut off = 4usize;
    let host = match atyp {
        SOCKS5_ATYP_IPV4 => {
            if pkt.len() < off + 4 + 2 {
                return None;
            }
            let ip = Ipv4Addr::new(pkt[off], pkt[off + 1], pkt[off + 2], pkt[off + 3]);
            off += 4;
            ip.to_string()
        }
        SOCKS5_ATYP_IPV6 => {
            if pkt.len() < off + 16 + 2 {
                return None;
            }
            let bytes: [u8; 16] = pkt[off..off + 16].try_into().ok()?;
            off += 16;
            Ipv6Addr::from(bytes).to_string()
        }
        SOCKS5_ATYP_DOMAIN => {
            if pkt.len() < off + 1 {
                return None;
            }
            let dlen = pkt[off] as usize;
            off += 1;
            if pkt.len() < off + dlen + 2 {
                return None;
            }
            let d = String::from_utf8_lossy(&pkt[off..off + dlen]).to_string();
            off += dlen;
            d
        }
        _ => return None,
    };
    let port = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
    off += 2;
    Some(Socks5UdpPacket {
        frag,
        host,
        port,
        payload: &pkt[off..],
    })
}

pub fn encode_socks5_udp_packet(addr: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x00, 0x00, 0x00];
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
    out.extend_from_slice(payload);
    out
}

pub async fn spawn_udp_associate(traffic: Arc<ApexTraffic>) -> anyhow::Result<SocketAddr> {
    let sock = UdpSocket::bind("127.0.0.1:0").await?;
    let local = sock.local_addr()?;
    let assoc_id = uuid::Uuid::new_v4().to_string();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        let mut last_client: Option<SocketAddr> = None;
        while let Ok((n, src)) = sock.recv_from(&mut buf).await {
            if let Some(parsed) = parse_socks5_udp_packet(&buf[..n]) {
                last_client = Some(src);
                if parsed.frag != 0 {
                    continue;
                }
                let _ = traffic.record_raw_udp(
                    &assoc_id,
                    &parsed.host,
                    parsed.port,
                    "c2s",
                    parsed.payload,
                );
                let target = format!("{}:{}", parsed.host, parsed.port);
                let _ = sock.send_to(parsed.payload, &target).await;
            } else if let Some(client) = last_client {
                let _ = traffic.record_raw_udp(
                    &assoc_id,
                    &src.ip().to_string(),
                    src.port(),
                    "s2c",
                    &buf[..n],
                );
                let wrapped = encode_socks5_udp_packet(src, &buf[..n]);
                let _ = sock.send_to(&wrapped, client).await;
            }
        }
    });
    Ok(local)
}
