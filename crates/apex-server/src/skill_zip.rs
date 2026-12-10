//! Port of artex/server/skill_zip.go: archive method checks and entry filtering.
//! The zip crate is built with deflate only, so bzip2/zstd entries are rejected
//! here (Go decodes them); GBK name fallback is not ported (no encoding crate).

pub const ZIP_METHOD_STORE: u16 = 0;
pub const ZIP_METHOD_DEFLATE: u16 = 8;
pub const ZIP_METHOD_AES: u16 = 99;

pub fn zip_method_name(m: u16) -> &'static str {
    match m {
        0 => "Store",
        8 => "Deflate",
        9 => "Deflate64",
        12 => "bzip2",
        14 => "LZMA",
        20 | 93 => "Zstandard",
        95 => "XZ",
        96 => "JPEG",
        97 => "WavPack",
        98 => "PPMd",
        99 => "AES encrypted",
        _ => "unknown",
    }
}

#[derive(Debug, Clone)]
pub struct SkillZipEntry {
    pub name: String,
    pub method: u16,
    pub flags: u16,
}

/// Drops directory entries and macOS archiver leftovers.
pub fn is_skill_zip_junk(name: &str) -> bool {
    name.ends_with('/')
        || name.starts_with("__MACOSX/")
        || name.contains("/__MACOSX/")
        || name.rsplit('/').next() == Some(".DS_Store")
}

pub fn check_skill_zip_methods(entries: &[SkillZipEntry]) -> Result<(), String> {
    for e in entries {
        if e.flags & 0x1 != 0 || e.method == ZIP_METHOD_AES {
            return Err(format!("archive is encrypted ({}); please upload an unencrypted zip", e.name));
        }
        if e.method != ZIP_METHOD_STORE && e.method != ZIP_METHOD_DEFLATE {
            return Err(format!(
                "archive uses unsupported compression method {} (method {}): {}. Please repack with \"Store\" or \"Deflate\" (choose Deflate as the compression method in 7-Zip/WinRAR, use the built-in \"Compress/Send to compressed folder\", or the zip -r command)",
                zip_method_name(e.method), e.method, e.name
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn methods() {
        let ok = SkillZipEntry { name: "a".into(), method: 8, flags: 0 };
        assert!(check_skill_zip_methods(&[ok.clone()]).is_ok());
        let enc = SkillZipEntry { flags: 1, ..ok.clone() };
        assert!(check_skill_zip_methods(&[enc]).unwrap_err().contains("encrypted"));
        let lz = SkillZipEntry { method: 14, ..ok };
        assert!(check_skill_zip_methods(&[lz]).unwrap_err().contains("LZMA (method 14)"));
        assert!(is_skill_zip_junk("x/__MACOSX/y") && is_skill_zip_junk("a/.DS_Store") && !is_skill_zip_junk("SKILL.md"));
    }
}
