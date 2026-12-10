use crate::context::{InterceptContext, TargetScope};
use crate::intercept::Interceptor;
use crate::sandbox_identity::{canonical_host_port, sandbox_identity_from_context, sandbox_required};
use crate::target::normalize_target;
use crate::target_gate::PreresolvedTarget;
use crate::target_request::TARGET_GATE_UNAVAILABLE;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpStream;

pub type BaseDialFn =
    Arc<dyn Fn(SocketAddr) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<TcpStream>> + Send>> + Send + Sync>;

pub fn default_base_dial() -> BaseDialFn {
    Arc::new(|addr: SocketAddr| Box::pin(async move { TcpStream::connect(addr).await }))
}

impl Interceptor {
    pub fn set_base_dialer(&self, dial: BaseDialFn) {
        let mut g = self.inner.write().unwrap();
        g.dial = Some(dial);
    }

    pub async fn dial_target(
        &self,
        ctx: &InterceptContext,
        tool_name: &str,
        addr: &str,
    ) -> Result<TcpStream, String> {
        let Some(scope) = &ctx.target_scope else {
            return self.dial_raw(addr).await;
        };
        let Some(enabled) = &scope.enabled else {
            return self.dial_raw(addr).await;
        };
        if !enabled() {
            return self.dial_raw(addr).await;
        }
        let Some(t) = normalize_target(addr) else {
            return Err(format!("invalid dial target {:?}", addr));
        };
        if t.port <= 0 {
            return Err(format!("dial target {:?} missing port", addr));
        }

        let preresolved = self.preresolve_from_sandbox(ctx, &t.host, t.port)?;
        let (reqs, res) = self
            .run_target_check(
                ctx,
                scope,
                tool_name,
                addr.as_bytes(),
                Vec::new(),
                vec![t.clone()],
                true,
                true,
                "",
                preresolved,
            )
            .await;
        if !res.code.is_empty() {
            return Err(format!("{}: {}", res.code, res.reason));
        }
        if !reqs.is_empty() {
            let wait_res = self
                .request_targets(ctx, scope, tool_name, addr.as_bytes(), &reqs)
                .await;
            if !wait_res.code.is_empty() {
                return Err(format!("{}: {}", wait_res.code, wait_res.reason));
            }
            let (reqs2, res2) = self
                .run_target_check(
                    ctx,
                    scope,
                    tool_name,
                    addr.as_bytes(),
                    Vec::new(),
                    vec![t.clone()],
                    true,
                    true,
                    "",
                    None,
                )
                .await;
            if !res2.code.is_empty() {
                return Err(format!("{}: {}", res2.code, res2.reason));
            }
            if !reqs2.is_empty() {
                return Err(format!("{}: target remains unpinned", TARGET_GATE_UNAVAILABLE));
            }
            return self.dial_checked_ips(&res2.checked_ips, t.port, addr).await;
        }

        self.dial_checked_ips(&res.checked_ips, t.port, addr).await
    }

    fn preresolve_from_sandbox(
        &self,
        ctx: &InterceptContext,
        host: &str,
        port: i32,
    ) -> Result<Option<PreresolvedTarget>, String> {
        if !sandbox_required() {
            return Ok(None);
        }
        let Some(id) = sandbox_identity_from_context(ctx) else {
            return Ok(None);
        };
        let Some(resolve) = &id.resolve else {
            return Ok(None);
        };
        let (chost, cport) = canonical_host_port(host, port);
        let addrs = resolve(&chost)?;
        let ips: Vec<String> = addrs.into_iter().map(|ip| ip.to_string()).collect();
        Ok(Some(PreresolvedTarget {
            host: chost,
            port: cport,
            ips,
        }))
    }

    async fn dial_checked_ips(
        &self,
        ips: &[String],
        port: i32,
        fallback_addr: &str,
    ) -> Result<TcpStream, String> {
        if ips.is_empty() {
            return self.dial_raw(fallback_addr).await;
        }
        let dial_fn = {
            let g = self.inner.read().unwrap();
            g.dial.clone().unwrap_or_else(default_base_dial)
        };
        let mut last_err = String::new();
        for ip_str in ips {
            if let Ok(ip) = ip_str.parse::<std::net::IpAddr>() {
                let sa = SocketAddr::new(ip, port as u16);
                match dial_fn(sa).await {
                    Ok(stream) => return Ok(stream),
                    Err(e) => last_err = e.to_string(),
                }
            }
        }
        Err(if last_err.is_empty() {
            format!("no dialable IP for {}", fallback_addr)
        } else {
            last_err
        })
    }

    async fn dial_raw(&self, addr: &str) -> Result<TcpStream, String> {
        TcpStream::connect(addr).await.map_err(|e| e.to_string())
    }
}

pub fn scope_from_ctx(ctx: &InterceptContext) -> Option<&TargetScope> {
    ctx.target_scope.as_ref()
}
