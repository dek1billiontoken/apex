use std::io::Read;

use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};

use crate::rewrite::{header_get, HeaderMap};
use crate::store::{is_binary_body, MAX_INDEX_BODY};

/// Undoes a single Content-Encoding layer (gzip or deflate) and returns at most `limit` decoded bytes.
pub fn decode_body(header: &HeaderMap, body: &[u8], limit: usize) -> Option<Vec<u8>> {
    let enc = header_get(header, "Content-Encoding")
        .trim()
        .to_ascii_lowercase();
    if enc.is_empty() || enc == "identity" || body.is_empty() || enc.contains(',') {
        return None;
    }
    let mut out = Vec::new();
    let res = match enc.as_str() {
        "gzip" | "x-gzip" => {
            let dec = GzDecoder::new(body);
            dec.take(limit as u64).read_to_end(&mut out)
        }
        "deflate" => {
            let dec = ZlibDecoder::new(body);
            match dec.take(limit as u64).read_to_end(&mut out) {
                Ok(n) if n > 0 => Ok(n),
                _ => {
                    out.clear();
                    let raw = DeflateDecoder::new(body);
                    raw.take(limit as u64).read_to_end(&mut out)
                }
            }
        }
        _ => return None,
    };
    if res.is_err() && out.is_empty() {
        return None;
    }
    Some(out)
}

/// Returns the full-text index text of a compressed body.
pub fn index_body(header: &HeaderMap, body: &[u8]) -> Option<String> {
    let ct = header_get(header, "Content-Type");
    if is_binary_body(&ct, &[]) {
        return None;
    }
    let dec = decode_body(header, body, MAX_INDEX_BODY)?;
    if is_binary_body(&ct, &dec) {
        return Some(String::new());
    }
    Some(String::from_utf8_lossy(&dec).to_string())
}
