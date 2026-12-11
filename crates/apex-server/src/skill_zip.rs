//! Skill archive intake (port of artex server/skill_zip.go).
//!
//! Archivers at non-default settings write compression methods the stock zip
//! readers do not decode. The Go build registered bzip2 and zstd decoders; the
//! Rust port enables the same two codecs on the `zip` crate. Methods that cannot
//! be decoded (Deflate64, LZMA, XZ, PPMd, encrypted entries) are refused before
//! extraction with a message that names the entry and the method, instead of a
//! raw decoder error.
//!
//! The policy functions work on [`SkillZipEntryMeta`], so they are testable
//! without an archive. [`open_skill_zip`] is the adapter over `zip::ZipArchive`.

use std::io::Cursor;

use encoding_rs::GBK;
use zip::{CompressionMethod, ZipArchive};

pub const ZIP_METHOD_STORE: u16 = 0;
pub const ZIP_METHOD_DEFLATE: u16 = 8;
pub const ZIP_METHOD_DEFLATE64: u16 = 9;
pub const ZIP_METHOD_BZIP2: u16 = 12;
pub const ZIP_METHOD_LZMA: u16 = 14;
/// The number PKWARE originally assigned to zstd.
pub const ZIP_METHOD_ZSTD_PKW: u16 = 20;
pub const ZIP_METHOD_ZSTD: u16 = 93;
pub const ZIP_METHOD_XZ: u16 = 95;
pub const ZIP_METHOD_JPEG: u16 = 96;
pub const ZIP_METHOD_WAVPACK: u16 = 97;
pub const ZIP_METHOD_PPMD: u16 = 98;
pub const ZIP_METHOD_AES: u16 = 99;

/// Human-readable name of a zip compression method number.
pub fn zip_method_name(m: u16) -> &'static str {
    match m {
        ZIP_METHOD_STORE => "Store",
        ZIP_METHOD_DEFLATE => "Deflate",
        ZIP_METHOD_DEFLATE64 => "Deflate64",
        ZIP_METHOD_BZIP2 => "bzip2",
        ZIP_METHOD_LZMA => "LZMA",
        ZIP_METHOD_ZSTD_PKW | ZIP_METHOD_ZSTD => "Zstandard",
        ZIP_METHOD_XZ => "XZ",
        ZIP_METHOD_JPEG => "JPEG",
        ZIP_METHOD_WAVPACK => "WavPack",
        ZIP_METHOD_PPMD => "PPMd",
        ZIP_METHOD_AES => "AES encrypted",
        _ => "unknown",
    }
}

/// What the intake needs to know about one archive entry, read without
/// decompressing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillZipEntryMeta {
    /// Raw name bytes as stored (may be GBK when the UTF-8 flag is unset).
    pub name_raw: Vec<u8>,
    /// The general-purpose encryption bit (flags & 1).
    pub encrypted: bool,
    pub method: u16,
    pub is_dir: bool,
}

/// A real file of the archive, with its name decoded to UTF-8.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillZipEntry {
    /// Index in the archive's central directory.
    pub index: usize,
    pub name: String,
    pub encrypted: bool,
    pub method: u16,
}

/// Returns the entry path as UTF-8. Windows archivers write Chinese file names as
/// GBK bytes when the UTF-8 flag is not set. Valid UTF-8 is kept; otherwise GBK is
/// decoded when that succeeds, and the bytes that remain undecodable are replaced
/// (the Go code kept them raw, where path validation later rejects them).
pub fn zip_entry_name(raw: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(raw) {
        return s.to_string();
    }
    if let Some(dec) = GBK.decode_without_bom_handling_and_without_replacement(raw) {
        return dec.into_owned();
    }
    String::from_utf8_lossy(raw).into_owned()
}

fn is_macos_leftover(name: &str) -> bool {
    name.starts_with("__MACOSX/")
        || name.contains("/__MACOSX/")
        || name.rsplit('/').next() == Some(".DS_Store")
}

/// Lists the archive's real files: no directory entries and no macOS archiving
/// leftovers, with names decoded to UTF-8.
pub fn skill_zip_entries(metas: &[SkillZipEntryMeta]) -> Vec<SkillZipEntry> {
    metas
        .iter()
        .enumerate()
        .filter(|(_, m)| !m.is_dir)
        .filter_map(|(index, m)| {
            let name = zip_entry_name(&m.name_raw);
            if is_macos_leftover(&name) {
                return None;
            }
            Some(SkillZipEntry {
                index,
                name,
                encrypted: m.encrypted,
                method: m.method,
            })
        })
        .collect()
}

/// Rejects archives that cannot be extracted, naming the offending entry and its
/// method. Encrypted entries and the AES method are reported as encrypted.
pub fn check_skill_zip_methods(entries: &[SkillZipEntry]) -> Result<(), String> {
    for e in entries {
        if e.encrypted || e.method == ZIP_METHOD_AES {
            return Err(format!(
                "archive is encrypted ({}); please upload an unencrypted zip",
                e.name
            ));
        }
        match e.method {
            ZIP_METHOD_STORE | ZIP_METHOD_DEFLATE | ZIP_METHOD_BZIP2 | ZIP_METHOD_ZSTD
            | ZIP_METHOD_ZSTD_PKW => {}
            m => {
                return Err(format!(
                    "archive uses unsupported compression method {} (method {}): {}. \
                     Please repack with \"Store\" or \"Deflate\" (choose Deflate as the compression \
                     method in 7-Zip/WinRAR, use the built-in \"Compress/Send to compressed folder\", \
                     or the zip -r command)",
                    zip_method_name(m),
                    m,
                    e.name
                ));
            }
        }
    }
    Ok(())
}

/// Maps the zip crate's method to the number the archive stores. Variants the
/// crate only has under some feature sets are matched by name, so the number is
/// right whichever codecs the build enables.
#[allow(deprecated)]
fn method_code(m: CompressionMethod) -> u16 {
    match m {
        CompressionMethod::Stored => ZIP_METHOD_STORE,
        CompressionMethod::Deflated => ZIP_METHOD_DEFLATE,
        CompressionMethod::Bzip2 => ZIP_METHOD_BZIP2,
        CompressionMethod::Zstd => ZIP_METHOD_ZSTD,
        CompressionMethod::Unsupported(n) => n,
        #[allow(unreachable_patterns)]
        other => match format!("{other:?}").as_str() {
            "Deflate64" => ZIP_METHOD_DEFLATE64,
            "Lzma" => ZIP_METHOD_LZMA,
            "Xz" => ZIP_METHOD_XZ,
            "Aes" => ZIP_METHOD_AES,
            _ => u16::MAX,
        },
    }
}

/// An opened archive together with its usable entries.
pub type OpenedSkillZip<'a> = (ZipArchive<Cursor<&'a [u8]>>, Vec<SkillZipEntry>);

/// Parses an uploaded archive and returns its usable entries, after the method
/// check. The returned archive is what the caller reads entries from, by
/// `SkillZipEntry::index`.
pub fn open_skill_zip(buf: &[u8]) -> Result<OpenedSkillZip<'_>, String> {
    let mut zr = ZipArchive::new(Cursor::new(buf))
        .map_err(|e| format!("cannot parse archive (must be zip format): {e}"))?;
    let mut metas = Vec::with_capacity(zr.len());
    for i in 0..zr.len() {
        let f = zr
            .by_index_raw(i)
            .map_err(|e| format!("read archive entry {i}: {e}"))?;
        metas.push(SkillZipEntryMeta {
            name_raw: f.name_raw().to_vec(),
            encrypted: f.encrypted(),
            method: method_code(f.compression()),
            is_dir: f.is_dir(),
        });
    }
    let entries = skill_zip_entries(&metas);
    check_skill_zip_methods(&entries)?;
    Ok((zr, entries))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    fn meta(name: &str, method: u16) -> SkillZipEntryMeta {
        SkillZipEntryMeta {
            name_raw: name.as_bytes().to_vec(),
            encrypted: false,
            method,
            is_dir: false,
        }
    }

    #[test]
    fn method_names() {
        assert_eq!(zip_method_name(ZIP_METHOD_STORE), "Store");
        assert_eq!(zip_method_name(ZIP_METHOD_ZSTD_PKW), "Zstandard");
        assert_eq!(zip_method_name(ZIP_METHOD_ZSTD), "Zstandard");
        assert_eq!(zip_method_name(ZIP_METHOD_AES), "AES encrypted");
        assert_eq!(zip_method_name(4242), "unknown");
    }

    #[test]
    fn entry_names_decode_gbk_only_when_utf8_fails() {
        assert_eq!(zip_entry_name("plain/名字.md".as_bytes()), "plain/名字.md");
        let gbk = GBK.encode("技能/说明.md").0.into_owned();
        assert!(std::str::from_utf8(&gbk).is_err());
        assert_eq!(zip_entry_name(&gbk), "技能/说明.md");
    }

    #[test]
    fn directories_and_macos_leftovers_are_dropped() {
        let mut dir = meta("skill/", ZIP_METHOD_STORE);
        dir.is_dir = true;
        let metas = vec![
            dir,
            meta("skill/SKILL.md", ZIP_METHOD_DEFLATE),
            meta("__MACOSX/skill/._SKILL.md", ZIP_METHOD_STORE),
            meta("skill/__MACOSX/x", ZIP_METHOD_STORE),
            meta("skill/.DS_Store", ZIP_METHOD_STORE),
            meta("skill/run.sh", ZIP_METHOD_STORE),
        ];
        let names: Vec<(usize, String)> = skill_zip_entries(&metas)
            .into_iter()
            .map(|e| (e.index, e.name))
            .collect();
        assert_eq!(
            names,
            vec![(1, "skill/SKILL.md".into()), (5, "skill/run.sh".into())]
        );
    }

    #[test]
    fn supported_methods_pass() {
        let entries: Vec<SkillZipEntry> = [
            ZIP_METHOD_STORE,
            ZIP_METHOD_DEFLATE,
            ZIP_METHOD_BZIP2,
            ZIP_METHOD_ZSTD,
            ZIP_METHOD_ZSTD_PKW,
        ]
        .iter()
        .enumerate()
        .map(|(i, &m)| SkillZipEntry {
            index: i,
            name: format!("f{i}"),
            encrypted: false,
            method: m,
        })
        .collect();
        assert_eq!(check_skill_zip_methods(&entries), Ok(()));
    }

    #[test]
    fn unsupported_method_is_named() {
        let entries = vec![SkillZipEntry {
            index: 0,
            name: "a/b.bin".into(),
            encrypted: false,
            method: ZIP_METHOD_LZMA,
        }];
        let err = check_skill_zip_methods(&entries).unwrap_err();
        assert!(
            err.contains("unsupported compression method LZMA (method 14): a/b.bin"),
            "{err}"
        );
        assert!(
            err.contains("Please repack with \"Store\" or \"Deflate\""),
            "{err}"
        );
    }

    #[test]
    fn encrypted_entries_are_refused() {
        let by_flag = vec![SkillZipEntry {
            index: 0,
            name: "s.txt".into(),
            encrypted: true,
            method: ZIP_METHOD_STORE,
        }];
        let by_method = vec![SkillZipEntry {
            index: 0,
            name: "s.txt".into(),
            encrypted: false,
            method: ZIP_METHOD_AES,
        }];
        for entries in [by_flag, by_method] {
            let err = check_skill_zip_methods(&entries).unwrap_err();
            assert_eq!(
                err,
                "archive is encrypted (s.txt); please upload an unencrypted zip"
            );
        }
    }

    fn build_zip(method: zip::CompressionMethod) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let opts = SimpleFileOptions::default().compression_method(method);
        w.add_directory("skill/", SimpleFileOptions::default())
            .unwrap();
        w.start_file("skill/SKILL.md", opts).unwrap();
        w.write_all(b"# skill\n").unwrap();
        w.start_file("skill/data.txt", opts).unwrap();
        w.write_all(b"payload payload payload").unwrap();
        w.finish().unwrap().into_inner()
    }

    #[test]
    fn open_accepts_store_deflate_bzip2_and_zstd_archives() {
        for method in [
            zip::CompressionMethod::Stored,
            zip::CompressionMethod::Deflated,
            zip::CompressionMethod::Bzip2,
            zip::CompressionMethod::Zstd,
        ] {
            let buf = build_zip(method);
            let (_zr, entries) = open_skill_zip(&buf).unwrap_or_else(|e| panic!("{method:?}: {e}"));
            let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
            assert_eq!(
                names,
                vec!["skill/SKILL.md", "skill/data.txt"],
                "{method:?}"
            );
        }
    }

    #[test]
    fn open_rejects_non_zip_input() {
        let err = open_skill_zip(b"not a zip at all").unwrap_err();
        assert!(
            err.starts_with("cannot parse archive (must be zip format): "),
            "{err}"
        );
    }

    #[test]
    fn check_reports_the_method_from_metadata() {
        let metas = vec![
            meta("ok.txt", ZIP_METHOD_DEFLATE),
            meta("bad.txt", ZIP_METHOD_PPMD),
        ];
        let entries = skill_zip_entries(&metas);
        let err = check_skill_zip_methods(&entries).unwrap_err();
        assert!(err.contains("PPMd (method 98): bad.txt"), "{err}");
    }
}
