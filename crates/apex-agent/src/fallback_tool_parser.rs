//! Resilient fallback tool-call parser for open-weight / local LLMs (e.g. Ollama)
//! that emit JSON tool invocations inside markdown code fences or XML tags instead
//! of native structured `tool_calls`.
//!
//! Security & correctness invariants:
//! - Uses a brace-balanced JSON scanner (fixes non-greedy regex truncation on nested objects).
//! - Enforces a strict tool-name allowlist against the current turn's declared tool schemas.
//! - Rejects non-object arguments and caps the maximum extracted calls per turn.
//! - Skips content wrapped in `<untrusted>` / `</untrusted>` data envelopes to reduce
//!   prompt-injection risk from echoed tool outputs.

use serde_json::Value;
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackSource {
    MarkdownFence,
    XmlTag,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedFallbackCall {
    pub id: String,
    pub name: String,
    pub input: Value,
    pub raw_json: String,
    pub source_format: FallbackSource,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseRejectReason {
    InvalidJson(String),
    NonObjectArguments,
    MissingToolName,
    UnknownTool(String),
    ExceedsMaxCalls { max: usize },
}

#[derive(Debug, Clone, Default)]
pub struct FallbackParseResult {
    pub cleaned_text: String,
    pub calls: Vec<ParsedFallbackCall>,
    pub rejected: Vec<(String, ParseRejectReason)>,
}

#[derive(Debug, Clone)]
struct CandidateSpan {
    outer_start: usize,
    outer_end: usize,
    json_slice: String,
    source: FallbackSource,
}

/// Parses fallback tool calls from assistant prose when native `tool_uses` is empty.
pub fn parse_fallback_tool_calls(
    assistant_text: &str,
    allowed_tools: &HashSet<&str>,
    max_calls: usize,
) -> FallbackParseResult {
    if !assistant_text.contains("```")
        && !assistant_text.contains("<tool_call>")
        && !assistant_text.contains("<tool>")
    {
        return FallbackParseResult {
            cleaned_text: assistant_text.trim().to_string(),
            calls: Vec::new(),
            rejected: Vec::new(),
        };
    }

    let untrusted_ranges = find_untrusted_ranges(assistant_text);
    let mut spans = Vec::new();
    collect_fence_spans(assistant_text, &untrusted_ranges, &mut spans);
    collect_xml_spans(assistant_text, &untrusted_ranges, &mut spans);

    // Sort by start offset and deduplicate overlapping spans.
    spans.sort_by_key(|s| (s.outer_start, s.outer_end));
    let mut deduped: Vec<CandidateSpan> = Vec::with_capacity(spans.len());
    for span in spans {
        if let Some(prev) = deduped.last() {
            if span.outer_start < prev.outer_end {
                continue;
            }
        }
        deduped.push(span);
    }

    let mut result = FallbackParseResult::default();
    let mut remove_ranges: Vec<(usize, usize)> = Vec::new();

    for span in deduped {
        let parsed: Value = match serde_json::from_str(&span.json_slice) {
            Ok(v) => v,
            Err(e) => {
                result
                    .rejected
                    .push((span.json_slice, ParseRejectReason::InvalidJson(e.to_string())));
                continue;
            }
        };

        let Some(obj) = parsed.as_object() else {
            continue;
        };

        let tool_name = ["tool", "name", "function"]
            .iter()
            .find_map(|k| obj.get(*k).and_then(Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let Some(name) = tool_name else {
            // Only record rejection if it looked like an explicit tool block.
            if span.source == FallbackSource::XmlTag {
                result
                    .rejected
                    .push((span.json_slice, ParseRejectReason::MissingToolName));
            }
            continue;
        };

        if !allowed_tools.contains(name) {
            result.rejected.push((
                span.json_slice,
                ParseRejectReason::UnknownTool(name.to_string()),
            ));
            continue;
        }

        let args_val = ["args", "arguments", "parameters"]
            .iter()
            .find_map(|k| obj.get(*k));

        let input = match args_val {
            None => Value::Object(serde_json::Map::new()),
            Some(Value::Object(map)) => Value::Object(map.clone()),
            Some(Value::String(s)) => match serde_json::from_str::<Value>(s) {
                Ok(Value::Object(map)) => Value::Object(map),
                _ => {
                    result
                        .rejected
                        .push((span.json_slice, ParseRejectReason::NonObjectArguments));
                    continue;
                }
            },
            Some(_) => {
                result
                    .rejected
                    .push((span.json_slice, ParseRejectReason::NonObjectArguments));
                continue;
            }
        };

        if max_calls > 0 && result.calls.len() >= max_calls {
            result.rejected.push((
                span.json_slice,
                ParseRejectReason::ExceedsMaxCalls { max: max_calls },
            ));
            continue;
        }

        let idx = result.calls.len();
        result.calls.push(ParsedFallbackCall {
            id: format!("call_fb_{idx}"),
            name: name.to_string(),
            input,
            raw_json: span.json_slice,
            source_format: span.source,
        });
        remove_ranges.push((span.outer_start, span.outer_end));
    }

    let mut cleaned = String::with_capacity(assistant_text.len());
    let mut cursor = 0usize;
    for (start, end) in remove_ranges {
        if start > cursor {
            cleaned.push_str(&assistant_text[cursor..start]);
        }
        cursor = end;
    }
    if cursor < assistant_text.len() {
        cleaned.push_str(&assistant_text[cursor..]);
    }
    result.cleaned_text = cleaned.trim().to_string();
    result
}

fn find_untrusted_ranges(s: &str) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut pos = 0;
    while let Some(open_rel) = s[pos..].find("<untrusted") {
        let open = pos + open_rel;
        if let Some(close_rel) = s[open..].find("</untrusted>") {
            let close = open + close_rel + "</untrusted>".len();
            ranges.push((open, close));
            pos = close;
        } else {
            ranges.push((open, s.len()));
            break;
        }
    }
    ranges
}

fn overlaps_untrusted(start: usize, end: usize, untrusted: &[(usize, usize)]) -> bool {
    untrusted.iter().any(|&(u_start, u_end)| start < u_end && end > u_start)
}

/// Brace-depth-aware JSON object scanner that respects strings and backslash escapes.
fn extract_balanced_json_object(s: &str) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    let start = s.find('{')?;
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escape = false;

    for (rel_idx, &b) in bytes[start..].iter().enumerate() {
        if in_string {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some((start, start + rel_idx + 1));
                }
            }
            _ => {}
        }
    }
    None
}

fn collect_fence_spans(s: &str, untrusted: &[(usize, usize)], out: &mut Vec<CandidateSpan>) {
    let mut pos = 0;
    while let Some(open_rel) = s[pos..].find("```") {
        let open = pos + open_rel;
        let after_ticks = open + 3;
        let Some(nl_rel) = s[after_ticks..].find('\n') else {
            break;
        };
        let lang = s[after_ticks..after_ticks + nl_rel].trim().to_ascii_lowercase();
        let body_start = after_ticks + nl_rel + 1;
        let Some(close_rel) = s[body_start..].find("```") else {
            break;
        };
        let body_end = body_start + close_rel;
        let outer_end = body_end + 3;
        pos = outer_end;

        if !matches!(lang.as_str(), "" | "json" | "tool" | "tool_call") {
            continue;
        }
        if overlaps_untrusted(open, outer_end, untrusted) {
            continue;
        }
        let body = &s[body_start..body_end];
        if let Some((j_start, j_end)) = extract_balanced_json_object(body) {
            out.push(CandidateSpan {
                outer_start: open,
                outer_end,
                json_slice: body[j_start..j_end].to_string(),
                source: FallbackSource::MarkdownFence,
            });
        }
    }
}

fn collect_xml_spans(s: &str, untrusted: &[(usize, usize)], out: &mut Vec<CandidateSpan>) {
    for (open_tag, close_tag) in [("<tool_call>", "</tool_call>"), ("<tool>", "</tool>")] {
        let mut pos = 0;
        while let Some(open_rel) = s[pos..].find(open_tag) {
            let open = pos + open_rel;
            let body_start = open + open_tag.len();
            let Some(close_rel) = s[body_start..].find(close_tag) else {
                break;
            };
            let body_end = body_start + close_rel;
            let outer_end = body_end + close_tag.len();
            pos = outer_end;

            if overlaps_untrusted(open, outer_end, untrusted) {
                continue;
            }
            let body = &s[body_start..body_end];
            if let Some((j_start, j_end)) = extract_balanced_json_object(body) {
                out.push(CandidateSpan {
                    outer_start: open,
                    outer_end,
                    json_slice: body[j_start..j_end].to_string(),
                    source: FallbackSource::XmlTag,
                });
            }
        }
    }
}

impl FallbackParseResult {
    /// Number of malformed or allowlist-rejected tool call attempts in this turn
    /// (suitable for feeding into `apex_llmpool::RoleRouteContext::parse_error_count`).
    pub fn parse_error_count(&self) -> u32 {
        self.rejected.len().min(u32::MAX as usize) as u32
    }

    /// Returns `true` when rejected tool-call attempts meet or exceed a non-zero escalation threshold.
    pub fn should_escalate(&self, threshold: u32) -> bool {
        threshold > 0 && self.parse_error_count() >= threshold
    }

    /// Number of valid, allowlist-approved tool calls extracted in this turn.
    pub fn accepted_count(&self) -> usize {
        self.calls.len()
    }
}
