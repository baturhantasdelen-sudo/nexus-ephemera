# External Security Audit Scope & Threat Boundary — `0.3.0-rc.2`

This brief prepares Nexus Ephemera `0.3.0-rc.2` for an independent third-party code review. It documents exact trust boundaries, `unsafe` isolation, cryptographic assumptions, residual risks, and a module-by-module review checklist. It is **not** an audit report or certification.

## 1. System summary & claim boundaries

Nexus Ephemera provides **sensitive-memory lifecycle protection** (bounded retention and verified wiping of managed memory) and **brokered, idempotent agent execution** (tenant authorization, exact endpoint allowlisting, locked credential storage, durable Redis claims, and cryptographic audit chaining).

**Explicit non-goals (never claimed):**
- Not a zero-residue hardware guarantee against cold boot, DMA, physical DRAM reads, hibernation, CPU registers, or kernel/TLS/Python heap copies.
- Not resistant to a privileged local administrator, root, or attacker with `ptrace`/host-PID capability.
- Not universal "exactly-once" delivery across arbitrary external providers without provider-side idempotency and no-data-loss failover consensus.

## 2. `unsafe` isolation map

- `#![forbid(unsafe_code)]` is enforced on the main crate (`src/lib.rs`, `src/main.rs`, `src/daemon_main.rs`, `src/operator_main.rs`, and all submodules including `src/adapters/*` and `src/audit_anchor.rs`).
- `#![cfg_attr(not(test), deny(clippy::unwrap_used))]` is enforced across all production crate/binary roots (`src/` and `crates/`).
- `unsafe` is strictly isolated to two workspace crates:
  1. `crates/memlock/src/lib.rs`: `mlock`/`munlock`, `MADV_DONTDUMP`/`MADV_DONTFORK`, `PR_SET_DUMPABLE`, `RLIMIT_CORE`/`RLIMIT_MEMLOCK` (Unix), and `VirtualLock`/`VirtualUnlock`/`SetProcessWorkingSetSize`/`SetErrorMode` (Windows).
  2. `crates/ipc_os/src/lib.rs`: Peer UID/PID checks (`SO_PEERCRED` on Linux, `LOCAL_PEEREID` on macOS), private directory/file handle verification, `flock` listen locks, and Windows named-pipe owner-only DACL / mandatory integrity label / SID verification.

## 3. Cryptographic primitives & key lifecycle

| Component | Primitive / Crate | Key Storage & Boundary |
| --- | --- | --- |
| AEAD sealing (`src/crypto.rs`) | `chacha20poly1305` | Locked `EphemeralBuffer`; non-exportable vault |
| Request signing (`src/crypto.rs`) | `orion` `HmacSha256` (zeroize feature) | HKDF-style extract/expand (`t=<ms>,v1=<hex>`); 5 s skew |
| Audit chain & Merkle root (`src/enterprise.rs`) | `sha2` (zeroize feature) + HMAC domain separation | Random 32-byte key in locked `EphemeralBuffer`; max 1024 records/stream |
| Provider tokens (`github_production.rs`, `webhook_sandbox.rs`, `audit_anchor.rs`) | Opaque ASCII graphic `<= 4096` bytes | Locked `EphemeralBuffer`; input slice zeroized on `Ok` and `Err`; copied into HTTP/TLS buffer only at outbound edge |
| TLS transport (`enterprise_runtime.rs`) | `reqwest` + `rustls` (`ring`, TLS 1.2+) | Strict cert/hostname verification; redirects, env proxies, and auto-retries disabled |

## 4. Module-by-module audit checklist

| Priority | Files | Review focus |
| --- | --- | --- |
| P0 | `crates/memlock/src/lib.rs` | Fail-closed page lock, alignment/overflow checks, rollback quarantine, Linux fork probe (`probe/linux_fork_probe.rs`) |
| P0 | `crates/ipc_os/src/lib.rs` | TOCTOU/symlink/reparse-point safety, Windows DACL/AppContainer SID exactness, Unix `0600`/`0700`/nlink checks |
| P0 | `src/enterprise_runtime.rs` | Lua `CLAIM`/`FINISH` atomicity, fencing tokens, missing-namespace fail-closed behavior, Redis plaintext-loopback restriction, `FileCheckpointSink` single-writer marker & rewrite detection |
| P0 | `src/apoptosis.rs`, `src/context.rs`, `src/broker.rs` | Permit/drain ordering (no `Complete` while native I/O active), panic unwind wiping, `SingleUse` consumption, `CleanupIncomplete` propagation |
| P1 | `src/ipc.rs`, `src/daemon_main.rs` | Frame caps (64 KiB), secret stdin timeout/rendezvous/cancel, `serve_one` vs `WorkerGate`, `SIGTERM` drain, mutual exclusivity of `github_*` and `webhook_*` adapters |
| P1 | `src/adapters/github_production.rs`, `src/adapters/webhook_sandbox.rs` | Strict target allowlist, schema/cap/currency enforcement, `Inconclusive` on non-accepted/5xx/timeout (zero auto-retries), token wipe |
| P1 | `src/audit_anchor.rs`, `src/enterprise.rs` | Remote receipt verification against exact checkpoint/export digest, metadata-only anchor requests, fail-closed composite sink |
| P2 | `src/packaging.rs`, `scripts/install_prebuilt.py`, `scripts/pilot_gate.py` | Pre-seal private permissions, digest/parser same-byte validation, archive traversal/architecture rejection |
| P2 | `clients/python/src/nexus_ephemera/` | Zero broker secret exposure, strict framing/error typing, `mypy --strict` hygiene, MCP/adapter dispatch boundaries |

## 5. Known residual risks & open items for reviewers

1. **Same-UID IPC:** Container/sandbox deployment ([sandbox-reference-architecture.md](sandbox-reference-architecture.md)) must compensate for same-UID access; verify `hidepid`, AppArmor/SELinux, and `ptrace` denial in target environments.
2. **Serial daemon throughput & poll latency:** Measured in [benchmarks-rc2.md](../outputs/antigravity/benchmarks-rc2.md); `5 ms` `try_recv()` polling incurs ~16 ms quantized delay on default Windows timer resolution.
3. **In-daemon `FileCheckpointSink`:** Local files alone are not WORM; production requires attaching a remote `RemoteAuditAnchor` implementation ([audit_anchoring_runbook.md](audit_anchoring_runbook.md)).
4. **Redis HA consensus:** AOF `appendfsync always` + `noeviction` does not substitute for synchronous replication/failover consensus or provider-side idempotency.
5. **No autonomous idle key-expiry scheduler:** Retired rotation keys are wiped on subsequent expiry checks, drop, or global apoptosis.
6. **Non-Rust dependency & TLS/HTTP stack copies:** Request headers and TLS buffers leave locked memory at the outbound boundary.
