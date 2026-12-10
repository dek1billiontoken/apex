use std::fs;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const CA_KEY_NAME: &str = "mitmproxy-ca.pem";
pub const CA_CERT_NAME: &str = "mitmproxy-ca-cert.pem";
pub const CA_CER_NAME: &str = "mitmproxy-ca-cert.cer";

#[derive(Debug, Clone)]
pub struct ApexMitmCa {
    pub ca_dir: PathBuf,
    pub key_pem: Vec<u8>,
    pub cert_pem: Vec<u8>,
}

/// Checks that `dir` and `dir/_ca` are real directories (not symlinks) and CA files are regular single-link files.
pub fn check_ca_tree(dir: &Path) -> anyhow::Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        anyhow::bail!("{} is not a real directory", dir.display());
    }
    let ca_dir = dir.join("_ca");
    if !ca_dir.exists() {
        return Ok(());
    }
    let ca_meta = fs::symlink_metadata(&ca_dir)?;
    if ca_meta.file_type().is_symlink() || !ca_meta.is_dir() {
        anyhow::bail!("{} is not a real directory", ca_dir.display());
    }
    for name in [CA_KEY_NAME, CA_CERT_NAME, CA_CER_NAME] {
        let p = ca_dir.join(name);
        if !p.exists() {
            continue;
        }
        let fi = fs::symlink_metadata(&p)?;
        if fi.file_type().is_symlink() || !fi.is_file() {
            anyhow::bail!("{} is not a regular file", p.display());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if fi.nlink() != 1 {
                anyhow::bail!("{} has {} links", p.display(), fi.nlink());
            }
        }
    }
    Ok(())
}

/// Loads or creates the MITM CA under `dir/_ca` with strict 0600 permissions on the private key.
pub fn load_or_create_ca(dir: &Path) -> anyhow::Result<ApexMitmCa> {
    check_ca_tree(dir)?;
    let ca_dir = dir.join("_ca");
    fs::create_dir_all(&ca_dir)?;
    let key_path = ca_dir.join(CA_KEY_NAME);
    let cert_path = ca_dir.join(CA_CERT_NAME);
    let cer_path = ca_dir.join(CA_CER_NAME);

    if !key_path.exists() {
        if cert_path.exists() || cer_path.exists() {
            anyhow::bail!("CA certificate exists without {}", CA_KEY_NAME);
        }
        let (key_pem, cert_pem) = generate_ca_via_openssl(&ca_dir)?;
        let mut combined = key_pem.clone();
        combined.extend_from_slice(&cert_pem);
        write_excl(&key_path, &combined, 0o600)?;
        write_excl(&cert_path, &cert_pem, 0o644)?;
        write_excl(&cer_path, &cert_pem, 0o644)?;
        return Ok(ApexMitmCa {
            ca_dir,
            key_pem,
            cert_pem,
        });
    }

    let data = fs::read(&key_path)?;
    #[cfg(unix)]
    {
        let mode = fs::metadata(&key_path)?.permissions().mode() & 0o777;
        if mode != 0o600 {
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))?;
        }
    }
    let cert_pem = if cert_path.exists() {
        fs::read(&cert_path)?
    } else {
        extract_cert_pem(&data)
    };
    Ok(ApexMitmCa {
        ca_dir,
        key_pem: data,
        cert_pem,
    })
}

fn write_excl(path: &Path, data: &[u8], mode: u32) -> anyhow::Result<()> {
    use std::io::Write;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

fn generate_ca_via_openssl(work_dir: &Path) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    let tmp_key = work_dir.join(".tmp-ca-key.pem");
    let tmp_cert = work_dir.join(".tmp-ca-cert.pem");
    let status = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            tmp_key.to_str().unwrap(),
            "-out",
            tmp_cert.to_str().unwrap(),
            "-days",
            "1095",
            "-subj",
            "/CN=mitmproxy/O=mitmproxy",
        ])
        .output();
    match status {
        Ok(out) if out.status.success() => {
            let key = fs::read(&tmp_key)?;
            let cert = fs::read(&tmp_cert)?;
            let _ = fs::remove_file(&tmp_key);
            let _ = fs::remove_file(&tmp_cert);
            Ok((key, cert))
        }
        _ => {
            let _ = fs::remove_file(&tmp_key);
            let _ = fs::remove_file(&tmp_cert);
            anyhow::bail!("openssl failed to generate MITM CA")
        }
    }
}

fn extract_cert_pem(combined: &[u8]) -> Vec<u8> {
    let s = String::from_utf8_lossy(combined);
    if let Some(idx) = s.find("-----BEGIN CERTIFICATE-----") {
        s[idx..].as_bytes().to_vec()
    } else {
        Vec::new()
    }
}
