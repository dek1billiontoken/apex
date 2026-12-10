use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::{TcpListener, TcpStream};

use crate::store::ApexTraffic;

#[cfg(target_os = "linux")]
pub fn original_dst_so_original_dst(stream: &TcpStream) -> std::io::Result<SocketAddr> {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len: libc::socklen_t = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_IP,
            libc::SO_ORIGINAL_DST,
            &mut addr as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let ip = std::net::Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
    let port = u16::from_be(addr.sin_port);
    Ok(SocketAddr::new(ip.into(), port))
}

#[cfg(not(target_os = "linux"))]
pub fn original_dst_so_original_dst(_stream: &TcpStream) -> std::io::Result<SocketAddr> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "SO_ORIGINAL_DST is only supported on Linux",
    ))
}

pub async fn serve_transparent_tcp(
    traffic: Arc<ApexTraffic>,
    listen_addr: &str,
) -> anyhow::Result<SocketAddr> {
    let listener = TcpListener::bind(listen_addr).await?;
    let local = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((client, _peer)) = listener.accept().await {
            let t = traffic.clone();
            tokio::spawn(async move {
                let Ok(dst) = original_dst_so_original_dst(&client) else {
                    return;
                };
                if let Ok(upstream) = TcpStream::connect(dst).await {
                    let started = chrono::Utc::now().timestamp_millis();
                    let (mut c, mut u) = (client, upstream);
                    let _ = tokio::io::copy_bidirectional(&mut c, &mut u).await;
                    let ended = chrono::Utc::now().timestamp_millis();
                    let _ = t.record_raw_tcp(
                        &dst.ip().to_string(),
                        dst.port(),
                        started,
                        ended,
                        &[],
                        &[],
                        false,
                    );
                }
            });
        }
    });
    Ok(local)
}
