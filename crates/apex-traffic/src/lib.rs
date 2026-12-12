//! apex-traffic: HTTP/HTTPS/WS traffic capture, HAR export, rewrite engine,
//! hook VM, SOCKS5/UDP proxy, transparent proxy, TLS/CA handling, and SQLite FTS5 store.

pub mod archive;
pub mod ca;
pub mod crypto_util;
pub mod encoding;
pub mod evidence;
pub mod external;
pub mod fts_queue;
pub mod har;
pub mod hookvm;
pub mod mitm_proxy;
pub mod pace;
pub mod raw_tcp;
pub mod raw_udp;
pub mod replay;
pub mod rewrite;
pub mod rewrite_flow;
pub mod rewrite_hooks;
pub mod socks5;
pub mod socks5_udp;
pub mod store;
pub mod stream;
pub mod transparent;

pub use fts_queue::{FtsJob, FtsQueue, FTS_PENDING_SCHEMA, FTS_WAIT_LIMIT};
pub use mitm_proxy::{
    normalize_proxy_addr, start_proxy, start_proxy_with_config, ProxyConfig, ProxyHandle,
};
pub use store::{
    ApexTraffic, ExchangeDetail, ExchangeSummary, FilterOptions, StoredBody,
    TRAFFIC_GET_DESCRIPTION, TRAFFIC_SEARCH_DESCRIPTION,
};
