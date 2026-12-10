use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use rand::RngCore;

use crate::channel::{
    cfg_bool, cfg_int, cfg_string, cfg_strings, CallContext, Channel, ConfigMap, NotifyError,
};
use crate::event::Message;
use crate::html::{html_body, html_title};
use crate::http::block_internal_dial;
use crate::KIND_EMAIL;

pub const EMAIL_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
pub const EMAIL_SESSION_TIMEOUT: Duration = Duration::from_secs(45);

static MSG_ID_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, Default)]
pub struct EmailChannel;

impl Channel for EmailChannel {
    fn kind(&self) -> &'static str {
        KIND_EMAIL
    }

    fn default_rate_per_min(&self) -> i32 {
        60
    }

    fn secret_keys(&self) -> Vec<&'static str> {
        vec!["password"]
    }

    fn destination_keys(&self) -> Vec<&'static str> {
        vec!["host", "port", "tls"]
    }

    fn validate(&self, cfg: &ConfigMap) -> Result<(), String> {
        if cfg_string(cfg, "host").is_empty() {
            return Err("missing SMTP server address".to_string());
        }
        let port = cfg_int(cfg, "port");
        if port <= 0 || port > 65535 {
            return Err("invalid SMTP port (should be 1-65535)".to_string());
        }
        let from = cfg_string(cfg, "from");
        if from.is_empty() {
            return Err("missing sender address".to_string());
        }
        let to = cfg_strings(cfg, "to");
        if to.is_empty() {
            return Err("at least one recipient address is required".to_string());
        }
        if to.iter().any(|r| has_line_break(r)) {
            return Err("recipient address must not contain line breaks".to_string());
        }
        sender_address(&from)?;
        Ok(())
    }

    fn send(&self, ctx: &CallContext, cfg: &ConfigMap, m: &Message) -> Result<usize, NotifyError> {
        if let Err(e) = self.validate(cfg) {
            return Err(NotifyError::permanent(e));
        }
        if ctx.is_cancelled() {
            return Err(NotifyError::retryable("context canceled"));
        }
        let host = cfg_string(cfg, "host");
        let port = cfg_int(cfg, "port") as u16;
        let from = cfg_string(cfg, "from");
        let to = cfg_strings(cfg, "to");
        let username = cfg_string(cfg, "username");
        let password = cfg_string(cfg, "password");
        let implicit_tls = cfg_bool(cfg, "tls");

        let sender = sender_address(&from).map_err(NotifyError::permanent)?;
        let msg = build_email_message(&from, &to, m).map_err(NotifyError::permanent)?;

        let mut client = email_dial(&host, port, implicit_tls)?;
        client.ehlo()?;

        if !username.is_empty() {
            let is_local = host == "127.0.0.1" || host == "::1" || host.eq_ignore_ascii_case("localhost");
            if !implicit_tls && !is_local {
                return Err(NotifyError::permanent(
                    "refusing to send credentials: the connection is not encrypted. Enable TLS, or use port 465 (implicit TLS), or tick the \"Enable TLS\" checkbox (unencrypted connection)",
                ));
            }
            client.auth_plain(&username, &password)?;
        }

        if let Err(e) = client.mail(&sender) {
            return Err(smtp_stage_error(&format!("sender {} rejected", sender), &e));
        }
        for rcpt in &to {
            if let Err(e) = client.rcpt(rcpt) {
                return Err(smtp_stage_error(&format!("recipient {} rejected", rcpt), &e));
            }
        }
        client.data(&msg)?;
        let _ = client.quit();
        Ok(m.items.len())
    }
}

struct SmtpClient {
    reader: BufReader<TcpStream>,
}

impl SmtpClient {
    fn read_reply(&mut self) -> Result<(i32, String), String> {
        let mut full = String::new();
        let mut code = 0i32;
        loop {
            let mut line = String::new();
            let n = self
                .reader
                .read_line(&mut line)
                .map_err(|e| format!("SMTP read failed: {}", e))?;
            if n == 0 {
                return Err("unexpected EOF".to_string());
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.len() >= 3 {
                if let Ok(c) = trimmed[..3].parse::<i32>() {
                    code = c;
                }
            }
            if !full.is_empty() {
                full.push('\n');
            }
            full.push_str(trimmed);
            if trimmed.len() < 4 || trimmed.as_bytes()[3] != b'-' {
                break;
            }
        }
        Ok((code, full))
    }

    fn cmd(&mut self, line: &str) -> Result<(i32, String), String> {
        self.reader
            .get_mut()
            .write_all(format!("{}\r\n", line).as_bytes())
            .map_err(|e| format!("SMTP write failed: {}", e))?;
        let _ = self.reader.get_mut().flush();
        self.read_reply()
    }

    fn ehlo(&mut self) -> Result<(), NotifyError> {
        let (code, msg) = self
            .cmd("EHLO localhost")
            .map_err(|e| NotifyError::retryable(format!("SMTP handshake failed: {}", e)))?;
        if code >= 400 {
            return Err(NotifyError::retryable(format!("SMTP EHLO failed: {}", msg)));
        }
        Ok(())
    }

    fn auth_plain(&mut self, username: &str, password: &str) -> Result<(), NotifyError> {
        let raw = format!("\0{}\0{}", username, password);
        let encoded = STANDARD.encode(raw.as_bytes());
        let (code, msg) = self
            .cmd(&format!("AUTH PLAIN {}", encoded))
            .map_err(|e| NotifyError::permanent(format!("SMTP authentication failed: {}", e)))?;
        if code >= 400 {
            return Err(NotifyError::permanent(format!(
                "SMTP authentication failed: {}",
                msg
            )));
        }
        Ok(())
    }

    fn mail(&mut self, from: &str) -> Result<(), String> {
        let (code, msg) = self.cmd(&format!("MAIL FROM:<{}>", from))?;
        if code >= 400 {
            return Err(msg);
        }
        Ok(())
    }

    fn rcpt(&mut self, to: &str) -> Result<(), String> {
        let (code, msg) = self.cmd(&format!("RCPT TO:<{}>", to))?;
        if code >= 400 {
            return Err(msg);
        }
        Ok(())
    }

    fn data(&mut self, msg_body: &str) -> Result<(), NotifyError> {
        let (code, msg) = self
            .cmd("DATA")
            .map_err(|e| NotifyError::retryable(format!("SMTP DATA failed: {}", e)))?;
        if code >= 400 {
            return Err(NotifyError::retryable(format!("SMTP DATA failed: {}", msg)));
        }
        let stream = self.reader.get_mut();
        stream
            .write_all(msg_body.as_bytes())
            .map_err(|e| NotifyError::retryable(format!("failed to write the email body: {}", e)))?;
        stream
            .write_all(b"\r\n.\r\n")
            .map_err(|e| NotifyError::retryable(format!("failed to write the email body: {}", e)))?;
        let _ = stream.flush();
        let (end_code, end_msg) = self
            .read_reply()
            .map_err(|e| NotifyError::retryable(format!("failed to submit the email: {}", e)))?;
        if end_code >= 400 {
            return Err(NotifyError::retryable(format!(
                "failed to submit the email: {}",
                end_msg
            )));
        }
        Ok(())
    }

    fn quit(&mut self) -> Result<(), String> {
        let _ = self.cmd("QUIT")?;
        Ok(())
    }
}

fn email_dial(host: &str, port: u16, implicit_tls: bool) -> Result<SmtpClient, NotifyError> {
    if implicit_tls {
        return Err(NotifyError::retryable(
            "failed to connect to the SMTP server: implicit TLS unavailable in offline leaf runtime",
        ));
    }
    let addr_str = format!("{}:{}", host, port);
    let addrs: Vec<SocketAddr> = addr_str.to_socket_addrs().map_err(|e| {
        NotifyError::retryable(format!("failed to connect to the SMTP server: {}", e))
    })?.collect();
    if addrs.is_empty() {
        return Err(NotifyError::retryable(
            "failed to connect to the SMTP server: no addresses resolved",
        ));
    }
    let target = addrs[0];
    block_internal_dial(target).map_err(|e| {
        NotifyError::retryable(format!("failed to connect to the SMTP server: {}", e))
    })?;
    let stream = TcpStream::connect_timeout(&target, EMAIL_DIAL_TIMEOUT).map_err(|e| {
        NotifyError::retryable(format!("failed to connect to the SMTP server: {}", e))
    })?;
    let _ = stream.set_read_timeout(Some(EMAIL_SESSION_TIMEOUT));
    let _ = stream.set_write_timeout(Some(EMAIL_SESSION_TIMEOUT));
    let mut client = SmtpClient {
        reader: BufReader::new(stream),
    };
    let (code, msg) = client
        .read_reply()
        .map_err(|e| NotifyError::retryable(format!("SMTP handshake failed: {}", e)))?;
    if code >= 400 {
        return Err(NotifyError::retryable(format!(
            "SMTP handshake failed: {}",
            msg
        )));
    }
    Ok(client)
}

pub fn smtp_stage_error(what: &str, err_text: &str) -> NotifyError {
    let code = smtp_reply_code(err_text);
    let msg = format!("{}: {}", what, err_text);
    if (500..600).contains(&code) {
        NotifyError::permanent(msg)
    } else {
        NotifyError::retryable(msg)
    }
}

pub fn smtp_reply_code(text: &str) -> i32 {
    if text.len() < 3 {
        return 0;
    }
    text[..3].parse::<i32>().unwrap_or(0)
}

pub fn build_email_message(from: &str, to: &[String], m: &Message) -> Result<String, String> {
    if has_line_break(from) {
        return Err("sender address must not contain line breaks".to_string());
    }
    if to.iter().any(|r| has_line_break(r)) {
        return Err("recipient address must not contain line breaks".to_string());
    }
    let mut rnd = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut rnd);
    let seq = MSG_ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut rand_hex = String::with_capacity(32);
    for b in rnd {
        rand_hex.push_str(&format!("{:02x}", b));
    }

    let date_hdr = chrono::Utc::now().to_rfc2822();
    let subject_enc = q_encode_utf8(&html_title(m));

    let mut b = String::new();
    b.push_str(&format!("From: {}\r\n", from));
    b.push_str(&format!("To: {}\r\n", to.join(", ")));
    b.push_str(&format!("Date: {}\r\n", date_hdr));
    b.push_str(&format!(
        "Message-ID: <{}-{}@{}>\r\n",
        rand_hex,
        seq,
        message_id_domain(from)
    ));
    b.push_str(&format!("Subject: {}\r\n", subject_enc));
    b.push_str("MIME-Version: 1.0\r\n");
    b.push_str("Content-Type: text/html; charset=\"UTF-8\"\r\n");
    b.push_str("Content-Transfer-Encoding: base64\r\n");
    b.push_str("\r\n");
    let encoded = STANDARD.encode(html_body(m, 0).as_bytes());
    let mut rest = encoded.as_str();
    while rest.len() > 76 {
        b.push_str(&rest[..76]);
        b.push_str("\r\n");
        rest = &rest[76..];
    }
    b.push_str(rest);
    b.push_str("\r\n");
    Ok(b)
}

fn q_encode_utf8(s: &str) -> String {
    let mut out = String::from("=?utf-8?q?");
    for &b in s.as_bytes() {
        if b == b' ' {
            out.push('_');
        } else if b.is_ascii_alphanumeric() || matches!(b, b'!' | b'*' | b'+' | b'-' | b'/' | b'.') {
            out.push(b as char);
        } else {
            out.push_str(&format!("={:02X}", b));
        }
    }
    out.push_str("?=");
    out
}

pub fn sender_address(from: &str) -> Result<String, String> {
    if has_line_break(from) {
        return Err("sender address must not contain line breaks".to_string());
    }
    let trimmed = from.trim();
    if let (Some(lt), Some(gt)) = (trimmed.find('<'), trimmed.find('>')) {
        if lt < gt {
            let addr = trimmed[lt + 1..gt].trim();
            if is_valid_basic_email(addr) {
                return Ok(addr.to_string());
            }
            return Err("invalid sender address: malformed angle-addr".to_string());
        }
    }
    if is_valid_basic_email(trimmed) {
        return Ok(trimmed.to_string());
    }
    Err(format!("invalid sender address: {:?}", from))
}

fn is_valid_basic_email(s: &str) -> bool {
    if s.contains(char::is_whitespace) {
        return false;
    }
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty() && !domain.is_empty()
}

pub fn has_line_break(s: &str) -> bool {
    s.contains('\r') || s.contains('\n')
}

pub fn message_id_domain(from: &str) -> String {
    let Ok(addr) = sender_address(from) else {
        return "localhost".to_string();
    };
    if let Some(pos) = addr.rfind('@') {
        if pos + 1 < addr.len() {
            return addr[pos + 1..].to_string();
        }
    }
    "localhost".to_string()
}
