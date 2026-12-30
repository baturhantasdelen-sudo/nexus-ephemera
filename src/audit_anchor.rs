//! Remote audit-anchor interface (WORM / transparency log) and composite sink.
//!
//! `FileCheckpointSink` alone is a local single-writer snapshot stream, not
//! WORM storage. This module defines the fail-closed integration boundary for
//! anchoring cryptographic checkpoint metadata (`head`, `merkle_root`,
//! `records`, `export_sha256_hex`) to an independently administered remote
//! WORM store or transparency log. No payload bodies or provider secrets are
//! transmitted.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

use std::io::Read;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::apoptosis::EphemeralBuffer;
use crate::enterprise::AuditCheckpoint;
use crate::enterprise_runtime::{CheckpointSink, FileCheckpointSink, HttpPayloadTransport};
use crate::ipc::{IpcError, strict_service_target};

/// Bounded opaque anchor credential limit (matches native provider tokens).
pub const ANCHOR_TOKEN_MAX_BYTES: usize = 4096;

/// Verifiable receipt returned by a remote WORM / transparency-log anchor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditAnchorReceipt {
    pub anchor_id: String,
    pub backend: String,
    pub head_hex: String,
    pub merkle_root_hex: String,
    pub records: u64,
    pub export_sha256_hex: String,
    pub anchored_unix_ms: u64,
}

/// Integration interface for externally administered WORM / transparency logs.
pub trait RemoteAuditAnchor: Send + Sync {
    fn anchor(
        &self,
        checkpoint: &AuditCheckpoint,
        export_sha256_hex: &str,
    ) -> Result<AuditAnchorReceipt, IpcError>;

    fn verify_receipt(
        &self,
        checkpoint: &AuditCheckpoint,
        export_sha256_hex: &str,
        receipt: &AuditAnchorReceipt,
    ) -> Result<(), IpcError> {
        let expected_head = hex32(&checkpoint.head);
        let expected_root = hex32(&checkpoint.merkle_root);
        if receipt.anchor_id.is_empty()
            || receipt.anchor_id.len() > 256
            || receipt.backend.is_empty()
            || receipt.backend.len() > 64
            || receipt.anchored_unix_ms == 0
            || !is_lower_hex_64(export_sha256_hex)
            || receipt.head_hex != expected_head
            || receipt.merkle_root_hex != expected_root
            || receipt.records != checkpoint.records
            || receipt.export_sha256_hex != export_sha256_hex
        {
            return Err(IpcError::Protocol("remote audit anchor receipt mismatch"));
        }
        Ok(())
    }
}

/// Writes to the local `FileCheckpointSink` AND anchors the checkpoint remotely.
///
/// Fails closed if either step fails or if the remote receipt does not match
/// the exact checkpoint and export digest. When wired into `EnterpriseAdmission`,
/// pre-dispatch failure blocks execution and post-dispatch failure marks the
/// completion `Partial` and closes admission.
pub struct CompositeCheckpointSink {
    local: FileCheckpointSink,
    remote: Arc<dyn RemoteAuditAnchor>,
}

impl CompositeCheckpointSink {
    pub fn new(local: FileCheckpointSink, remote: Arc<dyn RemoteAuditAnchor>) -> Self {
        Self { local, remote }
    }
}

impl CheckpointSink for CompositeCheckpointSink {
    fn store(&self, checkpoint: &AuditCheckpoint, exported: &str) -> Result<(), IpcError> {
        self.local.store(checkpoint, exported)?;
        let export_sha256 = hex32(&Sha256::digest(exported.as_bytes()).into());
        let receipt = self.remote.anchor(checkpoint, &export_sha256)?;
        self.remote
            .verify_receipt(checkpoint, &export_sha256, &receipt)
    }
}

/// HTTPS client for a dedicated WORM / transparency-log anchor endpoint.
///
/// Sends strictly cryptographic checkpoint metadata (never payload bodies or
/// credentials). Bearer credential is stored inside a locked `EphemeralBuffer`
/// and constructor inputs are wiped on both accepted and rejected paths.
pub struct HttpsWormAnchor {
    http: HttpPayloadTransport,
    endpoint: String,
    token: EphemeralBuffer,
    #[cfg(test)]
    test_endpoint: Option<String>,
}

impl HttpsWormAnchor {
    pub fn new(
        http: HttpPayloadTransport,
        endpoint: impl Into<String>,
        token: &mut [u8],
    ) -> Result<Self, IpcError> {
        let endpoint = endpoint.into();
        let result = (|| {
            nexus_ephemera_memlock::harden_process_memory().map_err(|_| IpcError::TargetDenied)?;
            strict_service_target(&endpoint)?;
            if token.is_empty()
                || token.len() > ANCHOR_TOKEN_MAX_BYTES
                || !token.iter().all(u8::is_ascii_graphic)
                || token.windows(7).any(|part| part == b"Bearer ")
            {
                return Err(IpcError::Malformed);
            }
            Ok(Self {
                http,
                endpoint,
                token: EphemeralBuffer::from_bytes(&*token).map_err(|_| IpcError::TargetDenied)?,
                #[cfg(test)]
                test_endpoint: None,
            })
        })();
        token.zeroize();
        result
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

impl RemoteAuditAnchor for HttpsWormAnchor {
    fn anchor(
        &self,
        checkpoint: &AuditCheckpoint,
        export_sha256_hex: &str,
    ) -> Result<AuditAnchorReceipt, IpcError> {
        let _lifecycle = crate::apoptosis::acquire_permit().map_err(|_| IpcError::TargetDenied)?;
        if !is_lower_hex_64(export_sha256_hex) {
            return Err(IpcError::Malformed);
        }
        #[derive(Serialize)]
        struct AnchorRequest<'a> {
            head_hex: String,
            merkle_root_hex: String,
            records: u64,
            export_sha256_hex: &'a str,
        }
        let body = serde_json::to_vec(&AnchorRequest {
            head_hex: hex32(&checkpoint.head),
            merkle_root_hex: hex32(&checkpoint.merkle_root),
            records: checkpoint.records,
            export_sha256_hex,
        })
        .map_err(|_| IpcError::Malformed)?;
        let client = self
            .http
            .client()
            .map_err(|_| IpcError::Protocol("remote audit anchor client unavailable"))?;
        #[cfg(test)]
        let destination = self.test_endpoint.as_deref().unwrap_or(&self.endpoint);
        #[cfg(not(test))]
        let destination = self.endpoint.as_str();
        let request = self
            .token
            .with_sensitive_bytes(|token| {
                let mut authorization = Zeroizing::new(String::from("Bearer "));
                authorization.push_str(
                    std::str::from_utf8(token).map_err(|_| "invalid anchor token".to_string())?,
                );
                client
                    .post(destination)
                    .header("Authorization", authorization.as_str())
                    .header("Content-Type", "application/json")
                    .header("User-Agent", "nexus-ephemera")
                    .body(body)
                    .build()
                    .map_err(|_| "anchor request build failed".to_string())
            })
            .map_err(|_| IpcError::Protocol("remote audit anchor credential unavailable"))?;
        let mut response = client
            .execute(request)
            .map_err(|_| IpcError::Protocol("remote audit anchor request failed"))?;
        let status = response.status().as_u16();
        if !matches!(status, 200 | 201) {
            return Err(IpcError::Protocol("remote audit anchor rejected request"));
        }
        let mut reply = Zeroizing::new(Vec::new());
        response
            .by_ref()
            .take(16385)
            .read_to_end(&mut reply)
            .map_err(|_| IpcError::Protocol("remote audit anchor reply failed"))?;
        if reply.len() > 16384 {
            return Err(IpcError::Protocol("remote audit anchor reply oversized"));
        }
        let receipt: AuditAnchorReceipt = serde_json::from_slice(&reply)
            .map_err(|_| IpcError::Protocol("invalid remote audit anchor receipt"))?;
        self.verify_receipt(checkpoint, export_sha256_hex, &receipt)?;
        Ok(receipt)
    }
}

/// Construct a checkpoint sink with optional fail-closed remote WORM anchoring.
///
/// If none of `anchor_endpoint`, `anchor_token_file`, or `anchor_ca_der` are
/// set, returns a local `FileCheckpointSink`. If any anchor setting is present,
/// both `anchor_endpoint` and `anchor_token_file` are mandatory and every
/// validation/TLS/credential error fails closed — there is never a silent
/// fallback to the local sink.
pub fn build_checkpoint_sink(
    checkpoint_path: &std::path::Path,
    anchor_endpoint: Option<&str>,
    anchor_token_file: Option<&std::path::Path>,
    anchor_ca_der: Option<&std::path::Path>,
    timeout: std::time::Duration,
) -> Result<Arc<dyn CheckpointSink>, IpcError> {
    match (anchor_endpoint, anchor_token_file, anchor_ca_der) {
        (None, None, None) => Ok(Arc::new(FileCheckpointSink::new(
            checkpoint_path.to_path_buf(),
        ))),
        (Some(endpoint), Some(token_path), ca_opt) => {
            let mut token = Zeroizing::new(nexus_ephemera_ipc_os::read_private_file(
                token_path,
                ANCHOR_TOKEN_MAX_BYTES,
            )?);
            let mut http = HttpPayloadTransport::new(timeout)?;
            if let Some(ca_path) = ca_opt {
                let der = nexus_ephemera_ipc_os::read_private_file(ca_path, 65536)?;
                http = http.with_ca_der(&der)?;
            }
            // Eagerly validate TLS client configuration before accepting startup.
            let _ = http
                .client()
                .map_err(|_| IpcError::Protocol("invalid audit anchor TLS configuration"))?;
            let anchor = HttpsWormAnchor::new(http, endpoint, &mut token)?;
            Ok(Arc::new(CompositeCheckpointSink::new(
                FileCheckpointSink::new(checkpoint_path.to_path_buf()),
                Arc::new(anchor),
            )))
        }
        _ => Err(IpcError::Protocol(
            "audit anchor requires both endpoint and token file",
        )),
    }
}

fn hex32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in bytes {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

fn is_lower_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enterprise::AuditLedger;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn start_tls_anchor(
        reply_status: &'static str,
        tamper_root: bool,
    ) -> (String, HttpPayloadTransport, std::thread::JoinHandle<()>) {
        let http = HttpPayloadTransport::new(Duration::from_secs(2)).unwrap();
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let http = http.with_ca_der(certificate.cert.der()).unwrap();
        let key = tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer::from(
            certificate.signing_key.serialize_der(),
        );
        let tls = tokio_rustls::rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.cert.der().clone()], key.into())
            .unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let handle = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
                    let (socket, _) =
                        tokio::time::timeout(Duration::from_secs(8), listener.accept())
                            .await
                            .unwrap()
                            .unwrap();
                    let mut stream = acceptor.accept(socket).await.unwrap();
                    let mut req = Vec::new();
                    let mut chunk = [0u8; 2048];
                    loop {
                        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
                            .await
                            .unwrap()
                            .unwrap();
                        if n == 0 {
                            break;
                        }
                        req.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                            let headers = std::str::from_utf8(&req[..pos]).unwrap();
                            let cl = headers
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse::<usize>().ok())?
                                })
                                .unwrap_or(0);
                            if req.len() >= pos + 4 + cl {
                                break;
                            }
                        }
                    }
                    if reply_status == "201" {
                        let pos = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
                        let body: serde_json::Value =
                            serde_json::from_slice(&req[pos + 4..]).unwrap();
                        let mut root = body["merkle_root_hex"].as_str().unwrap().to_string();
                        if tamper_root {
                            root = "0".repeat(64);
                        }
                        let resp = serde_json::json!({
                            "anchor_id": "worm-0001",
                            "backend": "test-worm",
                            "head_hex": body["head_hex"],
                            "merkle_root_hex": root,
                            "records": body["records"],
                            "export_sha256_hex": body["export_sha256_hex"],
                            "anchored_unix_ms": 1767000000000u64
                        });
                        let encoded = resp.to_string();
                        let header = format!(
                            "HTTP/1.1 201 Created\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            encoded.len()
                        );
                        stream.write_all(header.as_bytes()).await.unwrap();
                        stream.write_all(encoded.as_bytes()).await.unwrap();
                    } else {
                        stream
                            .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await
                            .unwrap();
                    }
                    let _ = stream.flush().await;
                });
        });
        (format!("https://localhost:{port}/anchors"), http, handle)
    }

    #[test]
    fn https_worm_anchor_verifies_receipt_wipes_token_and_fails_closed() {
        let _guard = crate::apoptosis::test_serial();
        crate::apoptosis::reset_coordinator_for_tests();

        let dir = std::env::temp_dir().join(format!("nx-anchor-{}", uuid::Uuid::new_v4().simple()));
        nexus_ephemera_ipc_os::create_private_directory(&dir).unwrap();
        let ledger = AuditLedger::try_new().unwrap();
        let checkpoint = ledger.checkpoint();
        let exported = ledger.export_json();

        // 1. Valid anchoring through CompositeCheckpointSink + token wipe.
        let (url, http, server) = start_tls_anchor("201", false);
        let mut token = b"worm-sandbox-token".to_vec();
        let mut anchor =
            HttpsWormAnchor::new(http, "https://worm.example/anchors", &mut token).unwrap();
        assert!(token.iter().all(|b| *b == 0));
        anchor.test_endpoint = Some(url);
        let composite = CompositeCheckpointSink::new(
            FileCheckpointSink::new(dir.join("ok.ckpt")),
            Arc::new(anchor),
        );
        composite.store(&checkpoint, &exported).unwrap();
        server.join().unwrap();

        // 2. Tampered merkle root in remote receipt must fail closed.
        let (url, http, server) = start_tls_anchor("201", true);
        let mut token = b"worm-sandbox-token".to_vec();
        let mut anchor =
            HttpsWormAnchor::new(http, "https://worm.example/anchors", &mut token).unwrap();
        anchor.test_endpoint = Some(url);
        let composite_tamper = CompositeCheckpointSink::new(
            FileCheckpointSink::new(dir.join("tamper.ckpt")),
            Arc::new(anchor),
        );
        assert!(matches!(
            composite_tamper.store(&checkpoint, &exported),
            Err(IpcError::Protocol("remote audit anchor receipt mismatch"))
        ));
        server.join().unwrap();

        // 3. Remote 503 must fail closed.
        let (url, http, server) = start_tls_anchor("503", false);
        let mut token = b"worm-sandbox-token".to_vec();
        let mut anchor =
            HttpsWormAnchor::new(http, "https://worm.example/anchors", &mut token).unwrap();
        anchor.test_endpoint = Some(url);
        let composite_503 = CompositeCheckpointSink::new(
            FileCheckpointSink::new(dir.join("err503.ckpt")),
            Arc::new(anchor),
        );
        assert!(matches!(
            composite_503.store(&checkpoint, &exported),
            Err(IpcError::Protocol("remote audit anchor rejected request"))
        ));
        server.join().unwrap();

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn build_checkpoint_sink_fails_closed_on_partial_config_and_bad_tls() {
        let _guard = crate::apoptosis::test_serial();
        crate::apoptosis::reset_coordinator_for_tests();

        let dir =
            std::env::temp_dir().join(format!("nx-anchor-cfg-{}", uuid::Uuid::new_v4().simple()));
        nexus_ephemera_ipc_os::create_private_directory(&dir).unwrap();
        let ckpt = dir.join("stream.ckpt");
        let token_path = dir.join("anchor.token");
        let bad_ca_path = dir.join("bad-ca.der");
        let good_ca_path = dir.join("good-ca.der");
        {
            use std::io::Write;
            let mut f = nexus_ephemera_ipc_os::create_private_file(&token_path).unwrap();
            f.write_all(b"worm-sandbox-token").unwrap();
            f.sync_all().unwrap();
            let mut f = nexus_ephemera_ipc_os::create_private_file(&bad_ca_path).unwrap();
            f.write_all(b"not-a-valid-der-cert").unwrap();
            f.sync_all().unwrap();
        }
        let timeout = Duration::from_secs(2);

        // Partial configurations must fail closed.
        assert!(matches!(
            build_checkpoint_sink(&ckpt, Some("https://worm.example/a"), None, None, timeout),
            Err(IpcError::Protocol(
                "audit anchor requires both endpoint and token file"
            ))
        ));
        assert!(matches!(
            build_checkpoint_sink(&ckpt, None, Some(&token_path), None, timeout),
            Err(IpcError::Protocol(
                "audit anchor requires both endpoint and token file"
            ))
        ));
        assert!(matches!(
            build_checkpoint_sink(&ckpt, None, None, Some(&bad_ca_path), timeout),
            Err(IpcError::Protocol(
                "audit anchor requires both endpoint and token file"
            ))
        ));

        // Corrupt CA DER must fail closed (no silent local fallback).
        assert!(
            build_checkpoint_sink(
                &ckpt,
                Some("https://worm.example/a"),
                Some(&token_path),
                Some(&bad_ca_path),
                timeout,
            )
            .is_err()
        );

        // Untrusted self-signed TLS server without matching CA must fail closed.
        let (url, _http_ignored, server) = start_tls_anchor("201", false);
        let untrusted_sink =
            build_checkpoint_sink(&ckpt, Some(&url), Some(&token_path), None, timeout).unwrap();
        let ledger = AuditLedger::try_new().unwrap();
        assert!(
            untrusted_sink
                .store(&ledger.checkpoint(), &ledger.export_json())
                .is_err()
        );
        let _ = server.join();

        // Matching CA DER succeeds over real loopback TLS 201.
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        {
            use std::io::Write;
            let mut f = nexus_ephemera_ipc_os::create_private_file(&good_ca_path).unwrap();
            f.write_all(certificate.cert.der()).unwrap();
            f.sync_all().unwrap();
        }
        let key = tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer::from(
            certificate.signing_key.serialize_der(),
        );
        let tls = tokio_rustls::rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.cert.der().clone()], key.into())
            .unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let server = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
                    let (socket, _) =
                        tokio::time::timeout(Duration::from_secs(8), listener.accept())
                            .await
                            .unwrap()
                            .unwrap();
                    let mut stream = acceptor.accept(socket).await.unwrap();
                    let mut req = Vec::new();
                    let mut chunk = [0u8; 2048];
                    loop {
                        let n =
                            tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
                                .await
                                .unwrap()
                                .unwrap();
                        if n == 0 {
                            break;
                        }
                        req.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                            let headers = std::str::from_utf8(&req[..pos]).unwrap();
                            let cl = headers
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse::<usize>().ok())?
                                })
                                .unwrap_or(0);
                            if req.len() >= pos + 4 + cl {
                                break;
                            }
                        }
                    }
                    let pos = req.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
                    let body: serde_json::Value = serde_json::from_slice(&req[pos + 4..]).unwrap();
                    let resp = serde_json::json!({
                        "anchor_id": "worm-cfg-0001",
                        "backend": "test-worm",
                        "head_hex": body["head_hex"],
                        "merkle_root_hex": body["merkle_root_hex"],
                        "records": body["records"],
                        "export_sha256_hex": body["export_sha256_hex"],
                        "anchored_unix_ms": 1767000000001u64
                    })
                    .to_string();
                    let header = format!(
                        "HTTP/1.1 201 Created\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp.len()
                    );
                    stream.write_all(header.as_bytes()).await.unwrap();
                    stream.write_all(resp.as_bytes()).await.unwrap();
                    let _ = stream.flush().await;
                });
        });
        let trusted_url = format!("https://localhost:{port}/anchors");
        let trusted_ckpt = dir.join("trusted.ckpt");
        let trusted_sink = build_checkpoint_sink(
            &trusted_ckpt,
            Some(&trusted_url),
            Some(&token_path),
            Some(&good_ca_path),
            timeout,
        )
        .unwrap();
        trusted_sink
            .store(&ledger.checkpoint(), &ledger.export_json())
            .unwrap();
        server.join().unwrap();
        assert!(trusted_ckpt.exists());
        assert!(trusted_ckpt.with_extension("audit.json").exists());

        let _ = std::fs::remove_dir_all(dir);
    }
}
