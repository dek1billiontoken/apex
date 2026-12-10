use serde::Deserialize;
use serde_json::json;

use crate::channel::{cfg_string, CallContext, Channel, ConfigMap, NotifyError};
use crate::event::Message;
use crate::http::{do_json, snippet, validate_http_url};
use crate::markdown::markdown_body;
use crate::KIND_WECOM;

pub const WECOM_MARKDOWN_LIMIT: isize = 4096;

#[derive(Debug, Clone, Copy, Default)]
pub struct WeComChannel;

impl Channel for WeComChannel {
    fn kind(&self) -> &'static str {
        KIND_WECOM
    }

    fn default_rate_per_min(&self) -> i32 {
        20
    }

    fn secret_keys(&self) -> Vec<&'static str> {
        vec!["webhook"]
    }

    fn destination_keys(&self) -> Vec<&'static str> {
        vec!["webhook"]
    }

    fn validate(&self, cfg: &ConfigMap) -> Result<(), String> {
        let hook = cfg_string(cfg, "webhook");
        if hook.is_empty() {
            return Err("missing Webhook address".to_string());
        }
        validate_http_url(&hook).map_err(|e| format!("invalid Webhook address: {}", e))?;
        Ok(())
    }

    fn send(&self, ctx: &CallContext, cfg: &ConfigMap, m: &Message) -> Result<usize, NotifyError> {
        if let Err(e) = self.validate(cfg) {
            return Err(NotifyError::permanent(e));
        }
        let (content, kept) = markdown_body(m, WECOM_MARKDOWN_LIMIT);
        let payload = json!({
            "msgtype": "markdown",
            "markdown": { "content": content },
        });
        let raw = do_json(ctx, "POST", &cfg_string(cfg, "webhook"), None, Some(&payload))?;
        #[derive(Deserialize)]
        struct Res {
            #[serde(default)]
            errcode: i32,
            #[serde(default)]
            errmsg: String,
        }
        let res: Res = serde_json::from_slice(&raw).map_err(|e| {
            NotifyError::retryable(format!(
                "failed to parse WeCom response: {} ({})",
                e,
                snippet(&raw)
            ))
        })?;
        if res.errcode != 0 {
            if res.errcode == 45009 {
                return Err(NotifyError::retryable(format!(
                    "WeCom rate limited {}: {}",
                    res.errcode, res.errmsg
                )));
            }
            return Err(NotifyError::permanent(format!(
                "WeCom returned error {}: {}",
                res.errcode, res.errmsg
            )));
        }
        Ok(kept)
    }
}
