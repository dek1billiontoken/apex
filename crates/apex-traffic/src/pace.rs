use std::collections::HashSet;
use std::time::Duration;

use parking_lot::Mutex;

pub const PACE_WAIT_MAX: Duration = Duration::from_secs(30);

#[derive(Default)]
pub struct PaceState {
    paced_conns: Mutex<HashSet<u64>>,
}

impl PaceState {
    pub fn mark_conn(&self, conn_id: u64) {
        self.paced_conns.lock().insert(conn_id);
    }

    pub fn is_marked(&self, conn_id: u64) -> bool {
        self.paced_conns.lock().contains(&conn_id)
    }

    pub fn forget_conn(&self, conn_id: u64) {
        self.paced_conns.lock().remove(&conn_id);
    }
}

pub fn should_use_separate_client(
    is_tls: bool,
    scheme: &str,
    req_host: &str,
    req_port: Option<u16>,
    server_addr: &str,
) -> bool {
    if is_tls || !scheme.eq_ignore_ascii_case("http") || server_addr.is_empty() {
        return false;
    }
    let port = req_port.unwrap_or(80);
    let target = format!("{req_host}:{port}");
    !target.eq_ignore_ascii_case(server_addr)
}
