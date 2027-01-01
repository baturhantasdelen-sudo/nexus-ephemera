//! Integration tests verifying `nexus-daemon` fails closed on invalid or
//! partial remote WORM audit anchor CLI/configuration flags before `ready`.

use std::io::Write;
use std::process::{Command, Stdio};

fn run_daemon(args: &[String]) -> (bool, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_nexus-daemon"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn nexus-daemon");
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"synthetic-daemon-fixture-key");
    }
    let output = child.wait_with_output().expect("wait nexus-daemon");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn temp_listen(tag: &str) -> String {
    let short = &uuid::Uuid::new_v4().simple().to_string()[..8];
    #[cfg(windows)]
    {
        format!(r"\\.\pipe\nexus-worm-{tag}-{short}")
    }
    #[cfg(unix)]
    {
        std::env::temp_dir()
            .join(format!("nxw-{tag}-{short}.sock"))
            .to_string_lossy()
            .into_owned()
    }
}

#[test]
fn daemon_rejects_anchor_flags_without_enterprise_config() {
    let (ok, stdout, stderr) = run_daemon(&[
        "--listen".into(),
        temp_listen("ref"),
        "--allow".into(),
        "https://provider.example/charge".into(),
        "--reference-mode".into(),
        "--audit-anchor-endpoint".into(),
        "https://worm.example/anchors".into(),
    ]);
    assert!(!ok, "daemon must fail closed");
    assert!(!stdout.contains("ready"), "daemon must never report ready");
    assert!(stderr.contains("enterprise configuration is required"));
}

#[test]
fn daemon_rejects_partial_and_invalid_tls_anchor_in_enterprise_config() {
    let dir = std::env::temp_dir().join(format!("nx-dworm-{}", uuid::Uuid::new_v4().simple()));
    nexus_ephemera_ipc_os::create_private_directory(&dir).unwrap();
    let cfg_partial = dir.join("partial.json");
    let cfg_bad_ca = dir.join("badca.json");
    let token_path = dir.join("anchor.token");
    let bad_ca_path = dir.join("bad.der");
    let ckpt_path = dir.join("audit.ckpt");

    {
        let mut f = nexus_ephemera_ipc_os::create_private_file(&token_path).unwrap();
        f.write_all(b"worm-sandbox-token").unwrap();
        f.sync_all().unwrap();
        let mut f = nexus_ephemera_ipc_os::create_private_file(&bad_ca_path).unwrap();
        f.write_all(b"corrupt-der-bytes").unwrap();
        f.sync_all().unwrap();
    }

    let accounts = serde_json::json!([{
        "id": "support",
        "roles": ["support_agent"],
        "attributes": [],
        "allowlist": ["https://provider.example/charge"],
        "role_endpoints": {"support_agent": ["https://provider.example/charge"]},
        "role_params": {"support_agent": ["title", "body"]}
    }]);

    let partial_json = serde_json::json!({
        "accounts": accounts,
        "redis_url": "redis://127.0.0.1:1",
        "namespace": "worm-test-partial",
        "capacity": 8,
        "checkpoint_path": ckpt_path,
        "audit_anchor_endpoint": "https://worm.example/anchors"
    });
    {
        let mut f = nexus_ephemera_ipc_os::create_private_file(&cfg_partial).unwrap();
        f.write_all(partial_json.to_string().as_bytes()).unwrap();
        f.sync_all().unwrap();
    }
    let (ok, stdout, stderr) = run_daemon(&[
        "--listen".into(),
        temp_listen("part"),
        "--allow".into(),
        "https://provider.example/charge".into(),
        "--enterprise-config".into(),
        cfg_partial.to_string_lossy().into_owned(),
    ]);
    assert!(!ok, "partial anchor config must fail closed");
    assert!(!stdout.contains("ready"));
    assert!(
        stderr.contains("audit anchor requires both endpoint and token file"),
        "unexpected stderr: {stderr}"
    );

    let bad_ca_json = serde_json::json!({
        "accounts": accounts,
        "redis_url": "redis://127.0.0.1:1",
        "namespace": "worm-test-badca",
        "capacity": 8,
        "checkpoint_path": ckpt_path,
        "audit_anchor_endpoint": "https://worm.example/anchors",
        "audit_anchor_token_file": token_path,
        "audit_anchor_ca_der": bad_ca_path
    });
    {
        let mut f = nexus_ephemera_ipc_os::create_private_file(&cfg_bad_ca).unwrap();
        f.write_all(bad_ca_json.to_string().as_bytes()).unwrap();
        f.sync_all().unwrap();
    }
    let (ok, stdout, _) = run_daemon(&[
        "--listen".into(),
        temp_listen("badca"),
        "--allow".into(),
        "https://provider.example/charge".into(),
        "--enterprise-config".into(),
        cfg_bad_ca.to_string_lossy().into_owned(),
    ]);
    assert!(!ok, "corrupt CA DER must fail closed without fallback");
    assert!(!stdout.contains("ready"));

    let _ = std::fs::remove_dir_all(dir);
}
