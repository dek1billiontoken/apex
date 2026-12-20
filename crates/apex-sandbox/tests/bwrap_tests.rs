use apex_sandbox::bwrap::{BwrapBackend, BwrapConfig};
use apex_sandbox::runner::Backend;
use apex_sandbox::types::ExecRequest;
use std::collections::HashMap;
use std::path::PathBuf;

#[test]
fn build_bwrap_args_sets_namespaces_clearenv_and_workspace() {
    let dir_path = std::env::temp_dir().join(format!("apex-bwrap-test-{}", std::process::id())); let _ = std::fs::create_dir_all(&dir_path);
    let cfg = BwrapConfig {
        bwrap_bin: PathBuf::from("bwrap"),
        workspace_root: dir_path.as_path().to_path_buf(),
        audit_root: dir_path.as_path().join("audit"),
        ro_binds: vec![PathBuf::from("/usr")],
    };
    let backend = BwrapBackend::new(cfg);
    let mut env = HashMap::new();
    env.insert("SAFE_VAR".to_string(), "1".to_string());
    let req = ExecRequest {
        argv: vec!["/bin/echo".to_string(), "hello".to_string()],
        workdir: "/workspace".to_string(),
        timeout_ms: 5000,
        env,
        ..Default::default()
    };

    let ws = dir_path.as_path().join("task-1");
    let args = backend.build_bwrap_args(&ws, &req);

    assert!(args.contains(&"--unshare-user".to_string()));
    assert!(args.contains(&"--unshare-pid".to_string()));
    assert!(args.contains(&"--unshare-net".to_string()));
    assert!(args.contains(&"--die-with-parent".to_string()));
    assert!(args.contains(&"--clearenv".to_string()));
    assert!(args.windows(2).any(|w| w[0] == "--setenv" && w[1] == "SAFE_VAR"));
    assert_eq!(&args[args.len() - 3..], &["--", "/bin/echo", "hello"]);
}

#[tokio::test]
async fn bwrap_backend_exec_when_available() {
    let dir_path = std::env::temp_dir().join(format!("apex-bwrap-test-{}", std::process::id())); let _ = std::fs::create_dir_all(&dir_path);
    let backend = BwrapBackend::new(BwrapConfig {
        workspace_root: dir_path.as_path().to_path_buf(),
        audit_root: dir_path.as_path().join("audit"),
        ..Default::default()
    });
    if backend.ping().await.is_err() {
        // Host kernel/container without bwrap or unprivileged user namespaces.
        return;
    }
    let res = backend
        .exec(
            "t1",
            ExecRequest {
                argv: vec!["/bin/echo".to_string(), "apex-lite".to_string()],
                workdir: "/workspace".to_string(),
                timeout_ms: 5000,
                ..Default::default()
            },
        )
        .await
        .expect("bwrap exec");
    assert_eq!(res.exit_code, 0);
    assert_eq!(res.stdout.trim(), "apex-lite");
    backend.delete("t1").await.expect("delete task");
    assert!(!dir_path.as_path().join("t1").exists());
}
