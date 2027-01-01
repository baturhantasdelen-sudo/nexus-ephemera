# Remote Audit Anchoring Runbook (WORM / Transparency Log) — `0.3.0-rc.2`

`FileCheckpointSink` provides a local single-writer snapshot stream (`*.ckpt`, `*.audit.json`, `*.writer.lock`) with fsync and rewrite detection, **not** immutable WORM storage. Production deployments must anchor cryptographic checkpoints in an **independently administered** failure domain.

## 1. Integration contract

`src/audit_anchor.rs` defines:

- `AuditAnchorReceipt`: `{ anchor_id, backend, head_hex, merkle_root_hex, records, export_sha256_hex, anchored_unix_ms }`
- `RemoteAuditAnchor`: trait with `anchor(checkpoint, export_sha256_hex)` and `verify_receipt(checkpoint, export_sha256_hex, receipt)`
- `CompositeCheckpointSink`: wraps `FileCheckpointSink` + `Arc<dyn RemoteAuditAnchor>`, failing closed if either local persistence or remote anchoring fails or if the returned receipt mismatches `head`, `merkle_root`, `records`, or `export_sha256_hex`.
- `HttpsWormAnchor`: reference HTTPS client that holds a bounded bearer credential (`<= 4096` bytes) in locked memory (`EphemeralBuffer`), enforces strict HTTPS endpoints (`strict_service_target`), acquires an apoptosis permit during I/O, and transmits **only** cryptographic checkpoint metadata (never payload bodies or secrets).

## 2. Supported backend patterns

| Backend | Mapping | Notes |
| --- | --- | --- |
| Dedicated WORM HTTP Anchor Service | Use `HttpsWormAnchor` directly | Preferred minimal integration; service writes to append-only ledger and returns `AuditAnchorReceipt` |
| AWS S3 Object Lock (Compliance mode) | Thin proxy implementing the HTTP anchor JSON contract (or custom `RemoteAuditAnchor`) | Retention period must exceed audit/dispute horizon; deny delete/bypass permissions to broker identity |
| GCS Bucket Lock | Same contract via proxy or custom `RemoteAuditAnchor` | Lock retention policy only after staging validation |
| Transparency Log (e.g., Sigstore Rekor / Merkle log) | Map `export_sha256_hex` + `merkle_root_hex` as entry digest; store inclusion/log index in `anchor_id` | Independently verifiable offline via inclusion proof |

**Credential separation:** Never reuse the provider API token or broker HMAC key for the audit anchor endpoint. Issue a dedicated append-only anchor token with no delete or read-overwrite privileges.

## 3. Failure-mode handling

| When failure occurs | System behavior | Operator action |
| --- | --- | --- |
| **Pre-dispatch anchor failure** (before Redis leader claim / provider POST) | `CompositeCheckpointSink` returns `Err`; `EnterpriseAdmission` marks `closed = true` and denies dispatch (`provider count = 0`) | Keep daemon stopped/drained. Investigate anchor endpoint/TLS/auth/quota. Start a fresh unique audit stream path on restart only after verifying prior stream integrity. |
| **Post-dispatch anchor failure** (after provider accepted POST) | `EnterpriseAdmission` marks `closed = true`, sets receipt `seal_report = Partial`, records `Partial` in Redis if reachable, and returns `CleanupIncomplete` | **Never** reissue a new business key to retry. Preserve local `*.ckpt` / `*.audit.json` / `*.writer.lock` files. Reconcile provider outcome and export evidence to WORM manually with documented chain of custody. |
| **Tampered / mismatched remote receipt** | `verify_receipt` returns `IpcError::Protocol("remote audit anchor receipt mismatch")` and fails closed | Treat as an integrity incident. Quarantine the daemon, rotate anchor credentials, compare local `head`/`merkle_root` against last known good independent anchor. |
| **Ledger capacity reached (`1024` records)** | `AuditLedger::can_append_records` becomes `false`; readiness reports unhealthy | Perform deliberate drain & rollover (Section 5). Never truncate an active stream. |

## 4. Offline verification checklist

1. Obtain the trusted `AuditAnchorReceipt` directly from the independent WORM / transparency-log backend (never solely from the daemon host).
2. Verify `sha256sum <stream>.audit.json` equals `receipt.export_sha256_hex`.
3. Confirm `head_hex`, `merkle_root_hex`, and `records` match `<stream>.ckpt` and pass `verify_export(export_json, &trusted_checkpoint)`.
4. Verify no unexpected gaps in `records` sequence (`0, 1, 2, ..., N`) across rollover boundaries by linking each new stream's creation timestamp and anchor ID to the final anchor ID of the previous stream.

## 5. Safe stream rollover

1. Stop ingress and wait for active calls to drain (`SIGTERM` -> `shutdown seal=complete`).
2. Record final `anchor_id`, `head_hex`, `merkle_root_hex`, `records`, and `export_sha256_hex` from the WORM backend.
3. Preserve the closed local stream directory as read-only archive evidence (never delete `*.writer.lock` to reuse a stream).
4. Configure a new unique `checkpoint_path` (e.g., `audit-2026-12-29-seq002.ckpt`) and restart the daemon using the **same** Redis namespace so durable idempotency claims remain intact.
5. Verify the initial `records = 0` checkpoint anchors cleanly before re-opening ingress.
