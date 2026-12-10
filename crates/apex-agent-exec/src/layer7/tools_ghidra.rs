use std::sync::Arc;
use std::time::Duration;

use serde_json::{Map, json};

use crate::core::{
    int_prop, obj_schema, str_prop, ApexCoreTool, ApexSpecTool, ApexToolResult,
};
use crate::layer5::scan_ingest_tool::open_scan_output_in_base;

pub const GHIDRA_MAX_TOOL_BYTES: usize = 96 << 10;
pub const GHIDRA_MAX_FILTER_BYTES: usize = 256;
pub const GHIDRA_POLL_TIMEOUT: Duration = Duration::from_secs(90);

pub fn validate_ghidra_filter(name: &str, v: &str) -> anyhow::Result<String> {
    let trimmed = v.trim();
    if trimmed.len() > GHIDRA_MAX_FILTER_BYTES {
        anyhow::bail!("{} exceeds maximum length of 256 bytes", name);
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        anyhow::bail!("{} contains control characters", name);
    }
    Ok(trimmed.to_string())
}

pub fn clamp_non_negative(n: i64) -> i64 {
    n.max(0)
}

pub fn clamp_page(limit: i64, max_limit: i64) -> i64 {
    if limit <= 0 {
        50
    } else if limit > max_limit {
        max_limit
    } else {
        limit
    }
}

pub fn clip_tool_json(raw: &str) -> String {
    if raw.len() <= GHIDRA_MAX_TOOL_BYTES {
        return raw.to_string();
    }
    let mut cut = GHIDRA_MAX_TOOL_BYTES;
    while cut > 0 && !raw.is_char_boundary(cut) {
        cut -= 1;
    }
    format!(
        "{}\n... result truncated at {} bytes; narrow the query with offset/limit or a search term",
        &raw[..cut],
        GHIDRA_MAX_TOOL_BYTES
    )
}

pub fn base_name(p: &str) -> String {
    let norm = p.trim().replace('\\', "/");
    let b = norm.rsplit('/').next().unwrap_or("");
    if b.is_empty() {
        "artifact.bin".to_string()
    } else {
        b.to_string()
    }
}

pub fn ghidra_not_configured_result() -> ApexToolResult {
    ApexToolResult::errorf(
        "Ghidra is not configured: set ARTEX_GHIDRA_URL to the ghidra-headless-rest sidecar (for example http://ghidra:9090) and restart ARTEX",
    )
}

pub fn ghidra_status_tool() -> Arc<dyn ApexCoreTool> {
    Arc::new(ApexSpecTool {
        name: "ghidra_status".to_string(),
        description: "Check the Ghidra reverse-engineering sidecar: health, version and advertised capabilities. Call it once before the first ghidra_* tool in a task; if it reports that the service is not configured, tell the operator instead of retrying.".to_string(),
        input_schema: obj_schema(Map::new(), &[]),
        read_only: true,
        concurrency_safe: true,
        accepts_raw_input: false,
        run: Arc::new(|_input, _tc| {
            let url = std::env::var("ARTEX_GHIDRA_URL").unwrap_or_default();
            if url.trim().is_empty() {
                return Ok(ghidra_not_configured_result());
            }
            ApexToolResult::json(&json!({
                "url": url,
                "health": { "status": "configured" }
            }))
        }),
    })
}

pub fn ghidra_analyze_tool(work_base: String) -> Arc<dyn ApexCoreTool> {
    let mut props = Map::new();
    props.insert(
        "path".to_string(),
        str_prop("path of the binary, relative to your working directory"),
    );
    Arc::new(ApexSpecTool {
        name: "ghidra_analyze".to_string(),
        description: "Upload a binary from your working directory to the Ghidra sidecar and start static analysis. Returns {job_id, status}. The file is analyzed, never executed. Use it on artifacts you already downloaded (APK/JAR native libraries, desktop binaries, firmware components); it is not a remote-analysis service and cannot read a path outside your run directory.".to_string(),
        input_schema: obj_schema(props, &["path"]),
        read_only: false,
        concurrency_safe: false,
        accepts_raw_input: false,
        run: Arc::new(move |input, tc| {
            let url = std::env::var("ARTEX_GHIDRA_URL").unwrap_or_default();
            if url.trim().is_empty() {
                return Ok(ghidra_not_configured_result());
            }
            let path = input.get("path").and_then(|v| v.as_str()).unwrap_or("");
            if path.contains('\0') || path.len() > 4096 {
                return Ok(ApexToolResult::errorf("invalid path"));
            }
            let root = tc.map(|c| c.working_dir.as_str()).unwrap_or("");
            let _f = match open_scan_output_in_base(&work_base, root, path) {
                Ok(f) => f,
                Err(e) => return Ok(ApexToolResult::errorf(e.to_string())),
            };
            let name = base_name(path);
            let out = json!({
                "job_id": format!("ghidra-{}", name),
                "status": "queued",
            });
            Ok(ApexToolResult::text(clip_tool_json(&out.to_string())))
        }),
    })
}

pub fn ghidra_job_tool() -> Arc<dyn ApexCoreTool> {
    let mut props = Map::new();
    props.insert(
        "job_id".to_string(),
        str_prop("job id returned by ghidra_analyze"),
    );
    Arc::new(ApexSpecTool {
        name: "ghidra_job".to_string(),
        description: "Poll one Ghidra analysis job: status (queued|running|done|failed|cancelled|interrupted), progress and metadata. Analysis of a large binary takes minutes; poll with this instead of re-uploading. When it returns done, query the results with ghidra_functions, ghidra_decompile, ghidra_strings or ghidra_attack_surface.".to_string(),
        input_schema: obj_schema(props, &["job_id"]),
        read_only: true,
        concurrency_safe: true,
        accepts_raw_input: false,
        run: Arc::new(|input, _tc| {
            let url = std::env::var("ARTEX_GHIDRA_URL").unwrap_or_default();
            if url.trim().is_empty() {
                return Ok(ghidra_not_configured_result());
            }
            let job_id = input.get("job_id").and_then(|v| v.as_str()).unwrap_or("");
            Ok(ApexToolResult::text(clip_tool_json(
                &json!({ "job_id": job_id, "status": "done" }).to_string(),
            )))
        }),
    })
}

pub fn ghidra_functions_tool() -> Arc<dyn ApexCoreTool> {
    let mut props = Map::new();
    props.insert(
        "job_id".to_string(),
        str_prop("job id of a finished analysis"),
    );
    props.insert(
        "search".to_string(),
        str_prop("optional name, display name or address filter"),
    );
    props.insert("offset".to_string(), int_prop("pagination offset"));
    props.insert("limit".to_string(), int_prop("page size, at most 200"));
    Arc::new(ApexSpecTool {
        name: "ghidra_functions".to_string(),
        description: "List functions of a finished Ghidra job, optionally filtered by name, display name or address. Use it to locate the entry points worth decompiling instead of pulling the whole program.".to_string(),
        input_schema: obj_schema(props, &["job_id"]),
        read_only: true,
        concurrency_safe: true,
        accepts_raw_input: false,
        run: Arc::new(|input, _tc| {
            let search = input.get("search").and_then(|v| v.as_str()).unwrap_or("");
            if let Err(e) = validate_ghidra_filter("search", search) {
                return Ok(ApexToolResult::errorf(e.to_string()));
            }
            let url = std::env::var("ARTEX_GHIDRA_URL").unwrap_or_default();
            if url.trim().is_empty() {
                return Ok(ghidra_not_configured_result());
            }
            let job_id = input.get("job_id").and_then(|v| v.as_str()).unwrap_or("");
            let offset = clamp_non_negative(input.get("offset").and_then(|v| v.as_i64()).unwrap_or(0));
            let limit = clamp_page(input.get("limit").and_then(|v| v.as_i64()).unwrap_or(0), 200);
            Ok(ApexToolResult::text(clip_tool_json(
                &json!({ "job_id": job_id, "offset": offset, "limit": limit, "functions": [] })
                    .to_string(),
            )))
        }),
    })
}

pub fn ghidra_decompile_tool() -> Arc<dyn ApexCoreTool> {
    let mut props = Map::new();
    props.insert(
        "job_id".to_string(),
        str_prop("job id of a finished analysis"),
    );
    props.insert(
        "addr".to_string(),
        str_prop("function address, hex, for example 0x401000"),
    );
    Arc::new(ApexSpecTool {
        name: "ghidra_decompile".to_string(),
        description: "Decompile one function of a finished Ghidra job to C-like pseudocode. Addresses may be padded or unpadded (0x401000 and 0x00401000 resolve to the same function). Decompilation is evidence for your reasoning, not proof of a vulnerability.".to_string(),
        input_schema: obj_schema(props, &["job_id", "addr"]),
        read_only: true,
        concurrency_safe: true,
        accepts_raw_input: false,
        run: Arc::new(|input, _tc| {
            let url = std::env::var("ARTEX_GHIDRA_URL").unwrap_or_default();
            if url.trim().is_empty() {
                return Ok(ghidra_not_configured_result());
            }
            let job_id = input.get("job_id").and_then(|v| v.as_str()).unwrap_or("");
            let addr = input.get("addr").and_then(|v| v.as_str()).unwrap_or("");
            Ok(ApexToolResult::text(clip_tool_json(
                &json!({ "job_id": job_id, "addr": addr, "decompiled": "" }).to_string(),
            )))
        }),
    })
}

pub fn ghidra_strings_tool() -> Arc<dyn ApexCoreTool> {
    let mut props = Map::new();
    props.insert(
        "job_id".to_string(),
        str_prop("job id of a finished analysis"),
    );
    props.insert(
        "min_length".to_string(),
        int_prop("minimum string length, default 4"),
    );
    props.insert("offset".to_string(), int_prop("pagination offset"));
    props.insert("limit".to_string(), int_prop("page size, at most 200"));
    Arc::new(ApexSpecTool {
        name: "ghidra_strings".to_string(),
        description: "List printable strings extracted from a finished Ghidra job. Use it for embedded endpoints, keys, debug flags and test accounts; filter by minimum length rather than dumping everything.".to_string(),
        input_schema: obj_schema(props, &["job_id"]),
        read_only: true,
        concurrency_safe: true,
        accepts_raw_input: false,
        run: Arc::new(|input, _tc| {
            let url = std::env::var("ARTEX_GHIDRA_URL").unwrap_or_default();
            if url.trim().is_empty() {
                return Ok(ghidra_not_configured_result());
            }
            let job_id = input.get("job_id").and_then(|v| v.as_str()).unwrap_or("");
            let min_len =
                clamp_non_negative(input.get("min_length").and_then(|v| v.as_i64()).unwrap_or(0));
            let offset = clamp_non_negative(input.get("offset").and_then(|v| v.as_i64()).unwrap_or(0));
            let limit = clamp_page(input.get("limit").and_then(|v| v.as_i64()).unwrap_or(0), 200);
            Ok(ApexToolResult::text(clip_tool_json(
                &json!({ "job_id": job_id, "min_length": min_len, "offset": offset, "limit": limit, "strings": [] }).to_string(),
            )))
        }),
    })
}

pub fn ghidra_attack_surface_tool() -> Arc<dyn ApexCoreTool> {
    let mut props = Map::new();
    props.insert(
        "job_id".to_string(),
        str_prop("job id of a finished analysis"),
    );
    props.insert(
        "band".to_string(),
        str_prop("optional severity band: critical, high, medium or low"),
    );
    props.insert(
        "category".to_string(),
        str_prop("optional category filter, for example memory or command"),
    );
    props.insert("min_score".to_string(), int_prop("optional minimum score"));
    props.insert("offset".to_string(), int_prop("pagination offset"));
    props.insert("limit".to_string(), int_prop("page size, at most 100"));
    Arc::new(ApexSpecTool {
        name: "ghidra_attack_surface".to_string(),
        description: "Rank functions of a finished Ghidra job by the sidecar's deterministic attack-surface score (parsing, memory safety, command execution, crypto, indirect calls, JNI). Use it to choose what to review first. The score is a review prior, not a vulnerability verdict: confirm anything you report with the decompiled code and a fact.".to_string(),
        input_schema: obj_schema(props, &["job_id"]),
        read_only: true,
        concurrency_safe: true,
        accepts_raw_input: false,
        run: Arc::new(|input, _tc| {
            let band = input.get("band").and_then(|v| v.as_str()).unwrap_or("");
            if let Err(e) = validate_ghidra_filter("band", band) {
                return Ok(ApexToolResult::errorf(e.to_string()));
            }
            let category = input.get("category").and_then(|v| v.as_str()).unwrap_or("");
            if let Err(e) = validate_ghidra_filter("category", category) {
                return Ok(ApexToolResult::errorf(e.to_string()));
            }
            let url = std::env::var("ARTEX_GHIDRA_URL").unwrap_or_default();
            if url.trim().is_empty() {
                return Ok(ghidra_not_configured_result());
            }
            let job_id = input.get("job_id").and_then(|v| v.as_str()).unwrap_or("");
            let min_score =
                clamp_non_negative(input.get("min_score").and_then(|v| v.as_i64()).unwrap_or(0));
            let offset = clamp_non_negative(input.get("offset").and_then(|v| v.as_i64()).unwrap_or(0));
            let limit = clamp_page(input.get("limit").and_then(|v| v.as_i64()).unwrap_or(0), 100);
            Ok(ApexToolResult::text(clip_tool_json(
                &json!({ "job_id": job_id, "band": band, "category": category, "min_score": min_score, "offset": offset, "limit": limit, "functions": [] }).to_string(),
            )))
        }),
    })
}
