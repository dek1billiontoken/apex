pub fn untrusted_boundary_enabled() -> bool {
    let val = std::env::var("APEX_UNTRUSTED_BOUNDARY")
        .or_else(|_| std::env::var("ARTEX_UNTRUSTED_BOUNDARY"))
        .unwrap_or_default();
    !matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "off" | "no"
    )
}
