//! Same-user IPC between `NexusClient` and the broker daemon.
//!
//! The client sends an endpoint and a payload hash. It never sends or receives
//! the raw key. The daemon admits the key into `SecureTransactionAgent` and
//! returns a receipt or `CleanupIncomplete`.
//!
//! Unix sockets are mode `0600`. Linux and macOS peers must present a matching
//! UID and a non-zero PID (`SO_PEERCRED` / `LOCAL_PEEREID`). The client checks
//! that same peer identity, and the socket mode, before it writes. A socket
//! file is removed only when this process still owns that inode. A `<path>.lock`
//! file is held for the daemon's lifetime and is not unlinked on exit. A live
//! listener is left in place.
//! Windows pipes reject remote clients. Before the first accept, the
//! pipe DACL admits the current user, plus its exact package SID when the
//! daemon runs in an AppContainer. The user remains the owner; the mandatory
//! label matches the process integrity level. No broad package group is granted.
//! Later instances keep that descriptor and are created before the previous
//! handle is closed. The client checks the server process SID before it
//! writes. This boundary is not mTLS and it does not stop a privileged
//! local administrator.

#![forbid(unsafe_code)]

use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroize;

use crate::broker::{
    BrokerError, ExecuteWithPolicy, SealReport, SecureTransactionAgent, SecureTransport,
    TransactionReceipt, TransportReply,
};
use crate::exposure::ExposureTags;

pub const DEFAULT_UNIX_SOCK: &str = "/var/run/nexus-ephemera.sock";
pub const DEFAULT_WINDOWS_PIPE: &str = r"\\.\pipe\nexus-ephemera";
const HARD_PAYLOAD_CAP: usize = 64 * 1024;
const HARD_SECRET_CAP: usize = 4 * 1024;
/// Endpoint strings copied into the idempotency cache.
pub const ENDPOINT_MAX: usize = 2048;
/// Payload hash strings copied into the idempotency cache.
pub const PAYLOAD_HASH_MAX: usize = 128;
/// Accepts charged to a UID/SID principal, not to a PID.
const PRINCIPAL_ACCEPTS_PER_SEC: u32 = 64;

#[derive(Debug)]
pub enum IpcError {
    Io(std::io::Error),
    IdentityRejected,
    IdentityUnavailable,
    PayloadTooLarge {
        limit: usize,
    },
    TimedOut,
    TargetDenied,
    Malformed,
    CleanupIncomplete(TransactionReceipt),
    IdempotencyConflict,
    IdempotencyUnavailable,
    /// Provider outcome is unknown. A non-expiring process-local tombstone
    /// prevents redispatch of the same key until explicit reconciliation.
    Inconclusive,
    RateLimited,
    Broker(BrokerError),
    Protocol(&'static str),
}

impl std::fmt::Display for IpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(err) => write!(f, "ipc io: {err}"),
            Self::IdentityRejected => write!(f, "ipc: caller identity rejected"),
            Self::IdentityUnavailable => write!(f, "ipc: caller identity unavailable"),
            Self::PayloadTooLarge { limit } => write!(f, "ipc: payload exceeds {limit} bytes"),
            Self::TimedOut => write!(f, "ipc: request timed out"),
            Self::TargetDenied => write!(f, "ipc: endpoint is not on the allowlist"),
            Self::Malformed => write!(f, "ipc: malformed frame"),
            Self::CleanupIncomplete(receipt) => write!(
                f,
                "ipc: cleanup {:?} after transport {}",
                receipt.seal_report, receipt.transport_status
            ),
            Self::IdempotencyConflict => {
                write!(f, "ipc: idempotency key was reused for a different call")
            }
            Self::IdempotencyUnavailable => write!(f, "ipc: idempotency cache is full"),
            Self::Inconclusive => write!(f, "ipc: provider outcome is inconclusive"),
            Self::RateLimited => write!(f, "ipc: principal rate limit"),
            Self::Broker(BrokerError::Memlock(msg)) => write!(f, "ipc: {msg}"),
            Self::Broker(_) => write!(f, "ipc: broker rejected the call"),
            Self::Protocol(msg) => write!(f, "ipc: {msg}"),
        }
    }
}

impl From<std::io::Error> for IpcError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Authorization is the service-account UID (or the Windows user SID).
/// The PID only proves the peer process is still alive. It is not a tenant
/// name, and accept rate limits are charged to the UID, not the PID.
pub fn peer_is_authorized(
    peer_uid: u32,
    peer_pid: Option<u32>,
    daemon_uid: u32,
) -> Result<(), IpcError> {
    let Some(pid) = peer_pid else {
        return Err(IpcError::IdentityUnavailable);
    };
    if pid == 0 {
        return Err(IpcError::IdentityUnavailable);
    }
    if peer_uid != daemon_uid {
        return Err(IpcError::IdentityRejected);
    }
    Ok(())
}

pub fn client_outcome(
    result: Result<TransactionReceipt, BrokerError>,
) -> Result<TransactionReceipt, IpcError> {
    match result {
        Ok(receipt)
            if matches!(
                receipt.seal_report,
                SealReport::Partial | SealReport::Failed
            ) =>
        {
            Err(IpcError::CleanupIncomplete(receipt))
        }
        Ok(receipt) => Ok(receipt),
        Err(BrokerError::CleanupIncomplete(receipt)) => Err(IpcError::CleanupIncomplete(receipt)),
        Err(BrokerError::Inconclusive) => Err(IpcError::Inconclusive),
        Err(err) => Err(IpcError::Broker(err)),
    }
}

pub fn per_connection(err: &IpcError) -> bool {
    match err {
        IpcError::IdentityRejected
        | IpcError::IdentityUnavailable
        | IpcError::PayloadTooLarge { .. }
        | IpcError::TimedOut
        | IpcError::TargetDenied
        | IpcError::Malformed
        | IpcError::CleanupIncomplete(_)
        | IpcError::IdempotencyConflict
        | IpcError::IdempotencyUnavailable
        | IpcError::Inconclusive
        | IpcError::RateLimited
        | IpcError::Broker(_) => true,
        IpcError::Io(err) => matches!(
            err.kind(),
            std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::NotConnected
        ),
        IpcError::Protocol(_) => false,
    }
}

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub listen: String,
    pub allowlist: Vec<String>,
    pub max_payload_bytes: usize,
    pub timeout: Duration,
    pub idempotency_ttl: Duration,
    pub single_use: bool,
}

impl DaemonConfig {
    pub fn checked(mut self) -> Result<Self, IpcError> {
        if self.allowlist.is_empty()
            || self
                .allowlist
                .iter()
                .any(|item| strict_service_target(item).is_err())
        {
            return Err(IpcError::Protocol(
                "allowlist endpoint is not a strict https target",
            ));
        }
        if self.max_payload_bytes == 0 || self.max_payload_bytes > HARD_PAYLOAD_CAP {
            return Err(IpcError::Protocol("payload limit is outside 1..=65536"));
        }
        if self.timeout.is_zero() || self.timeout > Duration::from_secs(120) {
            return Err(IpcError::Protocol("timeout is outside 1ms..=120s"));
        }
        if self.idempotency_ttl < Duration::from_millis(1)
            || self.idempotency_ttl > Duration::from_secs(24 * 60 * 60)
        {
            return Err(IpcError::Protocol("idempotency ttl is outside 1ms..=24h"));
        }
        self.allowlist.sort();
        self.allowlist.dedup();
        Ok(self)
    }
}

/// Package and backend facts for one health answer. The broker secret is not a field.
pub trait HealthSource: Send + Sync {
    fn facts(&self) -> HealthFacts;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HealthFacts {
    pub policy_intact: bool,
    pub hmac_ready: bool,
    pub idempotency: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthReport {
    pub kind: String,
    pub status: String,
    pub ipc_listening: bool,
    pub worker_occupied: u16,
    pub worker_capacity: u16,
    pub policy_intact: bool,
    pub hmac_ready: bool,
    pub idempotency: String,
}

pub fn rollup_health(
    ipc_listening: bool,
    worker_occupied: usize,
    policy_intact: bool,
    hmac_ready: bool,
    idempotency: &str,
) -> HealthReport {
    let occupied = u16::try_from(worker_occupied).unwrap_or(u16::MAX);
    let known = matches!(idempotency, "local" | "ready" | "degraded" | "unhealthy");
    let status = if !ipc_listening
        || !policy_intact
        || !hmac_ready
        || !known
        || idempotency == "unhealthy"
        || worker_occupied > crate::enterprise::WORKER_CAP
    {
        "unhealthy"
    } else if idempotency == "degraded" || worker_occupied == crate::enterprise::WORKER_CAP {
        "degraded"
    } else {
        "healthy"
    };
    HealthReport {
        kind: "health".to_string(),
        status: status.to_string(),
        ipc_listening,
        worker_occupied: occupied,
        worker_capacity: u16::try_from(crate::enterprise::WORKER_CAP).unwrap_or(u16::MAX),
        policy_intact,
        hmac_ready,
        idempotency: idempotency.to_string(),
    }
}

pub struct LocalAcceptTransport;

impl SecureTransport for LocalAcceptTransport {
    fn dispatch(
        &mut self,
        call: &crate::broker::AuthorizedCall<'_>,
    ) -> Result<TransportReply, BrokerError> {
        if call.call_nonce == 0
            || call.binding_digest_hex.is_empty()
            || call.nexus_signature.is_empty()
            || call.payload_hash.is_empty()
            || call.idempotency_key.is_empty()
        {
            return Err(BrokerError::Transport("incomplete authorized call"));
        }
        Ok(TransportReply { status: 204 })
    }
}

#[derive(Debug)]
pub enum ServedCall {
    Call {
        peer_pid: u32,
        receipt: TransactionReceipt,
    },
    Metrics {
        peer_pid: u32,
    },
    Health {
        peer_pid: u32,
    },
}

pub struct BrokerDaemon<T> {
    enterprise: Option<std::sync::Arc<crate::enterprise_runtime::EnterpriseAdmission>>,
    agent: SecureTransactionAgent,
    transport: Option<T>,
    dispatch_inbox:
        Option<tokio::sync::oneshot::Receiver<(T, Result<TransportReply, BrokerError>)>>,
    principal_hits: std::collections::HashMap<u32, std::collections::VecDeque<std::time::Instant>>,
    allowlist: Vec<String>,
    max_payload_bytes: usize,
    timeout: Duration,
    #[cfg(unix)]
    listener: tokio::net::UnixListener,
    #[cfg(unix)]
    socket_path: std::path::PathBuf,
    #[cfg(unix)]
    socket_id: (u64, u64),
    #[cfg(unix)]
    listen_lock: nexus_ephemera_ipc_os::ListenLock,
    #[cfg(unix)]
    daemon_uid: u32,
    #[cfg(windows)]
    pipe_name: String,
    #[cfg(windows)]
    pending: Option<tokio::net::windows::named_pipe::NamedPipeServer>,
    #[cfg(windows)]
    first_instance: bool,
    idempotency: crate::idempotency::IdempotencyCache,
    health_source: Option<std::sync::Arc<dyn HealthSource>>,
    health_busy: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl<T: SecureTransport + Send + 'static> BrokerDaemon<T> {
    /// Bind the listen socket or create the first named-pipe instance.
    ///
    /// Poll this on a Tokio runtime with IO enabled. `UnixListener::bind` panics
    /// without that context, and the Windows pipe create fails closed outside it.
    pub async fn bind(
        config: DaemonConfig,
        secret: &mut [u8],
        transport: T,
    ) -> Result<Self, IpcError> {
        tokio::task::yield_now().await;
        let config = config.checked()?;
        if secret.is_empty() || secret.len() > HARD_SECRET_CAP {
            secret.zeroize();
            return Err(IpcError::Protocol(
                "daemon secret length is outside 1..=4096",
            ));
        }
        let tags = ExposureTags::allowlist(config.allowlist.clone(), config.single_use, None)
            .map_err(|_| IpcError::Protocol("allowlist rejected"))?;
        let admitted = SecureTransactionAgent::admit(secret, tags);
        secret.zeroize();
        let agent = admitted.map_err(IpcError::Broker)?;
        listen(config, agent, transport)
    }

    /// Enterprise mode has one mandatory server-side tenant/store gate. Legacy
    /// execute calls without proof/payload fail closed in this mode.
    pub async fn bind_enterprise(
        config: DaemonConfig,
        secret: &mut [u8],
        transport: T,
        directory: crate::enterprise::TenantDirectory,
        store: std::sync::Arc<crate::enterprise_runtime::RedisIdempotency>,
        sink: std::sync::Arc<dyn crate::enterprise_runtime::CheckpointSink>,
    ) -> Result<Self, IpcError> {
        struct SecretOnExit<'a>(&'a mut [u8]);
        impl Drop for SecretOnExit<'_> {
            fn drop(&mut self) {
                self.0.zeroize();
            }
        }
        let secret = SecretOnExit(secret);
        let authority = crate::enterprise_runtime::TenantAuthority::new(directory, secret.0);
        let result = match authority {
            Ok(authority) => {
                let allowlist = config.allowlist.clone();
                let admission = tokio::task::spawn_blocking(move || {
                    crate::enterprise_runtime::EnterpriseAdmission::new(authority, store, sink)
                        .map(|admission| admission.with_daemon_allowlist(allowlist))
                })
                .await
                .map_err(|_| IpcError::Protocol("enterprise startup failed"))?;
                match admission {
                    Ok(admission) => {
                        Self::bind(config, &mut *secret.0, transport)
                            .await
                            .map(|mut daemon| {
                                daemon.enterprise = Some(std::sync::Arc::new(admission));
                                daemon
                            })
                    }
                    Err(error) => Err(error),
                }
            }
            Err(error) => Err(error),
        };
        secret.0.zeroize();
        result
    }

    pub fn set_health_source(&mut self, source: std::sync::Arc<dyn HealthSource>) {
        self.health_source = Some(source);
    }

    async fn health_report(&self) -> Result<HealthReport, IpcError> {
        use std::sync::atomic::Ordering;
        if self
            .health_busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(IpcError::RateLimited);
        }
        struct HealthGuard(std::sync::Arc<std::sync::atomic::AtomicBool>);
        impl Drop for HealthGuard {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let guard = HealthGuard(self.health_busy.clone());
        let source = self.health_source.clone();
        let enterprise = self.enterprise.clone();
        let task = tokio::task::spawn_blocking(move || {
            let _guard = guard;
            let mut facts = source
                .as_ref()
                .map(|source| source.facts())
                .unwrap_or(HealthFacts {
                    policy_intact: false,
                    hmac_ready: false,
                    idempotency: "local",
                });
            let occupied = if let Some(enterprise) = enterprise {
                facts.idempotency = match enterprise.probe_store() {
                    Ok(()) => "ready",
                    Err(IpcError::IdempotencyUnavailable) => "degraded",
                    _ => "unhealthy",
                };
                enterprise.worker_occupied()
            } else {
                0
            };
            rollup_health(
                true,
                occupied,
                facts.policy_intact,
                facts.hmac_ready,
                facts.idempotency,
            )
        });
        tokio::time::timeout(self.timeout, task)
            .await
            .map_err(|_| IpcError::TimedOut)?
            .map_err(|_| IpcError::Protocol("health worker failed"))
    }

    /// Consume the listener and explicitly verify secret cleanup. An outstanding
    /// provider is uncertain, even if managed secret cleanup succeeds.
    pub fn shutdown(mut self) -> Result<crate::broker::SealReport, IpcError> {
        let seal = self.agent.close();
        let enterprise_cleanup = self
            .enterprise
            .as_ref()
            .map(|enterprise| enterprise.close())
            .transpose();
        enterprise_cleanup?;
        if seal != crate::broker::SealReport::Complete {
            return Err(IpcError::Protocol("daemon cleanup incomplete"));
        }
        if self.dispatch_inbox.is_some() || self.transport.is_none() {
            return Err(IpcError::Inconclusive);
        }
        Ok(seal)
    }

    pub async fn serve_one(&mut self) -> Result<ServedCall, IpcError> {
        let (mut stream, peer_pid) = self.accept().await?;
        let result = self.handle_stream(&mut stream).await;
        let _ = stream.shutdown().await;
        match result? {
            FrameBody::Call(receipt) => Ok(ServedCall::Call { peer_pid, receipt }),
            FrameBody::Metrics => Ok(ServedCall::Metrics { peer_pid }),
            FrameBody::Health => Ok(ServedCall::Health { peer_pid }),
        }
    }

    async fn handle_stream<S>(&mut self, stream: &mut S) -> Result<FrameBody, IpcError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut frame = read_frame(stream, self.max_payload_bytes, self.timeout).await?;
        let request = serde_json::from_slice::<WireRequest>(&frame);
        frame.zeroize();
        let request = match request {
            Ok(request) => request,
            Err(_) => {
                let outcome = Err(IpcError::Malformed);
                write_response(stream, &outcome, self.max_payload_bytes, self.timeout).await?;
                return outcome.map(FrameBody::Call);
            }
        };
        if request.op == WireOp::Metrics {
            if self.enterprise.is_some() {
                let outcome = Err(IpcError::TargetDenied);
                write_response(stream, &outcome, self.max_payload_bytes, self.timeout).await?;
                return Err(IpcError::TargetDenied);
            }
            let snapshot = crate::metrics::snapshot();
            let mut encoded = serde_json::to_vec(&MetricsFrame::from(snapshot))
                .map_err(|_| IpcError::Malformed)?;
            let written = write_frame(stream, &encoded, self.max_payload_bytes, self.timeout).await;
            encoded.zeroize();
            written?;
            return Ok(FrameBody::Metrics);
        }
        if request.op == WireOp::Health {
            if !bare_probe(&request) {
                let outcome = Err(IpcError::Malformed);
                write_response(stream, &outcome, self.max_payload_bytes, self.timeout).await?;
                return outcome.map(FrameBody::Call);
            }
            let report = self.health_report().await?;
            let mut encoded = serde_json::to_vec(&report).map_err(|_| IpcError::Malformed)?;
            let written = write_frame(stream, &encoded, self.max_payload_bytes, self.timeout).await;
            encoded.zeroize();
            written?;
            return Ok(FrameBody::Health);
        }
        let outcome = self.dispatch_bounded(&request).await;
        if let Err(err) =
            write_response(stream, &outcome, self.max_payload_bytes, self.timeout).await
        {
            return match outcome {
                Err(outcome) => Err(outcome),
                Ok(_) => Err(err),
            };
        }
        match outcome {
            Ok(receipt) => Ok(FrameBody::Call(receipt)),
            Err(err) => Err(err),
        }
    }

    #[cfg(unix)]
    async fn accept(&mut self) -> Result<(tokio::net::UnixStream, u32), IpcError> {
        let (stream, _) = self.listener.accept().await?;
        let cred = stream
            .peer_cred()
            .map_err(|_| note_auth_failure(IpcError::IdentityUnavailable))?;
        let peer_uid = u32::try_from(u64::from(cred.uid()))
            .map_err(|_| note_auth_failure(IpcError::IdentityUnavailable))?;
        let peer_pid = cred
            .pid()
            .and_then(|pid| u32::try_from(pid).ok())
            .filter(|pid| *pid > 0);
        peer_is_authorized(peer_uid, peer_pid, self.daemon_uid).map_err(note_auth_failure)?;
        self.charge_principal(peer_uid)?;
        let peer_pid = peer_pid.ok_or(IpcError::IdentityUnavailable)?;
        Ok((stream, peer_pid))
    }

    #[cfg(windows)]
    fn open_pipe(&mut self) -> Result<tokio::net::windows::named_pipe::NamedPipeServer, IpcError> {
        let server =
            nexus_ephemera_ipc_os::create_user_only_pipe(&self.pipe_name, self.first_instance)?;
        self.first_instance = false;
        Ok(server)
    }

    /// The pending listener remains owned by self across every await. Reserve
    /// its successor before exposing the connected handle to cancellable I/O.
    #[cfg(windows)]
    fn reserve_next_pipe(&mut self) -> Result<(), IpcError> {
        let next = self.open_pipe()?;
        self.pending = Some(next);
        Ok(())
    }

    #[cfg(windows)]
    async fn accept(
        &mut self,
    ) -> Result<(tokio::net::windows::named_pipe::NamedPipeServer, u32), IpcError> {
        use std::os::windows::io::AsRawHandle;
        if self.pending.is_none() {
            self.pending = Some(self.open_pipe()?);
        }
        let connected = self
            .pending
            .as_ref()
            .ok_or(IpcError::Protocol("missing pipe listener"))?
            .connect()
            .await;
        let server = self
            .pending
            .take()
            .ok_or(IpcError::Protocol("missing connected pipe"))?;
        if let Err(err) = self.reserve_next_pipe() {
            // No await occurred since take: even cancellation cannot lose the
            // last instance. Keep the old handle if creating a successor fails.
            self.pending = Some(server);
            return Err(err);
        }
        connected?;
        let peer = nexus_ephemera_ipc_os::pipe_peer(server.as_raw_handle() as isize)
            .map_err(|_| note_auth_failure(IpcError::IdentityUnavailable))?;
        if peer.pid == 0 || !peer.same_user {
            return Err(note_auth_failure(if peer.pid == 0 {
                IpcError::IdentityUnavailable
            } else {
                IpcError::IdentityRejected
            }));
        }
        // Only authenticated current-user peers reach this SID-principal bucket.
        // The successor is already retained for auth/rate-limit/error returns.
        self.charge_principal(0)?;
        Ok((server, peer.pid))
    }

    fn charge_principal(&mut self, principal: u32) -> Result<(), IpcError> {
        let now = std::time::Instant::now();
        let entry = self.principal_hits.entry(principal).or_default();
        while entry
            .front()
            .is_some_and(|instant| now.duration_since(*instant) >= Duration::from_secs(1))
        {
            entry.pop_front();
        }
        if entry.len() >= PRINCIPAL_ACCEPTS_PER_SEC as usize {
            return Err(IpcError::RateLimited);
        }
        entry.push_back(now);
        Ok(())
    }

    fn reap_provider(&mut self) {
        let Some(mut inbox) = self.dispatch_inbox.take() else {
            return;
        };
        match inbox.try_recv() {
            Ok((transport, _)) => self.transport = Some(transport),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {
                self.dispatch_inbox = Some(inbox);
            }
            Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {}
        }
    }
}

#[cfg(unix)]
fn listen<T: SecureTransport + Send + 'static>(
    config: DaemonConfig,
    agent: SecureTransactionAgent,
    transport: T,
) -> Result<BrokerDaemon<T>, IpcError> {
    use std::os::unix::fs::PermissionsExt;
    let path = std::path::PathBuf::from(&config.listen);
    require_owner_only_parent(&path)?;
    let mut listen_lock = match nexus_ephemera_ipc_os::ListenLock::acquire(&lock_path_for(&path)) {
        Ok(lock) => lock,
        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock
            || err.kind() == std::io::ErrorKind::ResourceBusy
            || err.kind() == std::io::ErrorKind::AddrInUse
            || err.raw_os_error() == Some(11) // EAGAIN / EWOULDBLOCK
            || err.raw_os_error() == Some(16) // EBUSY
            || err.raw_os_error() == Some(98) // EADDRINUSE
            =>
        {
            return Err(IpcError::Protocol("listen socket is already in use"));
        }
        Err(err) => return Err(err.into()),
    };
    reclaim_unlocked_socket(&path)?;
    let listener = match tokio::net::UnixListener::bind(&path) {
        Ok(listener) => listener,
        Err(err)
            if err.kind() == std::io::ErrorKind::AddrInUse || err.raw_os_error() == Some(98) =>
        {
            return Err(IpcError::Protocol("listen socket is already in use"));
        }
        Err(err) => return Err(err.into()),
    };
    let socket_id = unix_file_id(&path)?;
    if let Err(err) = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)) {
        remove_our_socket(&path, socket_id);
        return Err(err.into());
    }
    if unix_file_id(&path)? != socket_id {
        return Err(IpcError::Protocol("listen socket changed during bind"));
    }
    let mode = std::fs::metadata(&path)?.permissions().mode() & 0o777;
    if mode != 0o600 {
        remove_our_socket(&path, socket_id);
        return Err(IpcError::Protocol("socket mode is not 0600"));
    }
    listen_lock.record_pid()?;
    let daemon_uid = nexus_ephemera_ipc_os::current_uid()?;
    Ok(BrokerDaemon {
        enterprise: None,
        agent,
        transport: Some(transport),
        dispatch_inbox: None,
        principal_hits: std::collections::HashMap::new(),
        allowlist: config.allowlist,
        max_payload_bytes: config.max_payload_bytes,
        timeout: config.timeout,
        listener,
        socket_path: path,
        socket_id,
        listen_lock,
        daemon_uid,
        idempotency: crate::idempotency::IdempotencyCache::new(
            config.idempotency_ttl,
            crate::idempotency::CACHE_CAP,
        ),
        health_source: None,
        health_busy: Default::default(),
    })
}

#[cfg(unix)]
fn require_owner_only_parent(path: &std::path::Path) -> Result<(), IpcError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let meta = std::fs::metadata(parent)?;
    if !meta.is_dir() {
        return Err(IpcError::Protocol("listen parent is not a directory"));
    }
    let uid = nexus_ephemera_ipc_os::current_uid()?;
    if meta.uid() != uid || meta.permissions().mode() & 0o777 != 0o700 {
        return Err(IpcError::Protocol(
            "listen parent must be mode 0700 and owned by the service account",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn lock_path_for(path: &std::path::Path) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".lock");
    std::path::PathBuf::from(name)
}

#[cfg(unix)]
fn unix_file_id(path: &std::path::Path) -> Result<(u64, u64), IpcError> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path)?;
    Ok((meta.dev(), meta.ino()))
}

#[cfg(unix)]
fn remove_our_socket(path: &std::path::Path, id: (u64, u64)) {
    if unix_file_id(path).ok() == Some(id) {
        let _ = std::fs::remove_file(path);
    }
}

/// Unlink a socket only while this process holds the listen lock and nothing
/// is accepting on it. A live connect is left untouched.
#[cfg(unix)]
fn reclaim_unlocked_socket(path: &std::path::Path) -> Result<(), IpcError> {
    use std::os::unix::fs::FileTypeExt;
    match std::fs::metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
        Ok(meta) if !meta.file_type().is_socket() => {
            Err(IpcError::Protocol("listen path is not a stale socket"))
        }
        Ok(_) => match std::os::unix::net::UnixStream::connect(path) {
            Ok(stream) => {
                drop(stream);
                Err(IpcError::Protocol("listen socket is already in use"))
            }
            Err(err) if err.kind() == std::io::ErrorKind::ConnectionRefused => {
                match std::fs::metadata(path) {
                    Ok(meta) if meta.file_type().is_socket() => {
                        std::fs::remove_file(path)?;
                        Ok(())
                    }
                    Ok(_) => Err(IpcError::Protocol("listen path is not a stale socket")),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(err) => Err(err.into()),
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.into()),
        },
    }
}

#[cfg(windows)]
fn listen<T: SecureTransport + Send + 'static>(
    config: DaemonConfig,
    agent: SecureTransactionAgent,
    transport: T,
) -> Result<BrokerDaemon<T>, IpcError> {
    if !config.listen.starts_with(r"\\.\pipe\") {
        return Err(IpcError::Protocol(
            "windows listen path must be a named pipe",
        ));
    }
    let mut daemon = BrokerDaemon {
        enterprise: None,
        agent,
        transport: Some(transport),
        dispatch_inbox: None,
        principal_hits: std::collections::HashMap::new(),
        allowlist: config.allowlist,
        max_payload_bytes: config.max_payload_bytes,
        timeout: config.timeout,
        pipe_name: config.listen,
        pending: None,
        first_instance: true,
        idempotency: crate::idempotency::IdempotencyCache::new(
            config.idempotency_ttl,
            crate::idempotency::CACHE_CAP,
        ),
        health_source: None,
        health_busy: Default::default(),
    };
    let server = daemon.open_pipe()?;
    daemon.pending = Some(server);
    Ok(daemon)
}

impl<T> Drop for BrokerDaemon<T> {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            remove_our_socket(&self.socket_path, self.socket_id);
            // `listen_lock` drops after this and releases `flock` only; the
            // `<socket>.lock` path is never unlinked from Drop.
            let _lock = &self.listen_lock;
        }
    }
}

enum FrameBody {
    Call(TransactionReceipt),
    Metrics,
    Health,
}

fn note_auth_failure(err: IpcError) -> IpcError {
    if matches!(
        err,
        IpcError::IdentityRejected | IpcError::IdentityUnavailable
    ) {
        crate::metrics::record_ipc_auth_failure();
    }
    err
}

impl<T: SecureTransport + Send + 'static> BrokerDaemon<T> {
    async fn dispatch_bounded(
        &mut self,
        request: &WireRequest,
    ) -> Result<TransactionReceipt, IpcError> {
        use crate::idempotency::Lookup;
        self.reap_provider();
        if request.endpoint.is_empty()
            || request.payload_hash.is_empty()
            || request.endpoint.len() > ENDPOINT_MAX
            || request.payload_hash.len() > PAYLOAD_HASH_MAX
            || !crate::idempotency::valid_key(&request.idempotency_key)
        {
            return Err(if request.endpoint.len() > ENDPOINT_MAX {
                IpcError::PayloadTooLarge {
                    limit: ENDPOINT_MAX,
                }
            } else if request.payload_hash.len() > PAYLOAD_HASH_MAX {
                IpcError::PayloadTooLarge {
                    limit: PAYLOAD_HASH_MAX,
                }
            } else {
                IpcError::Malformed
            });
        }
        if let Some(admission) = &self.enterprise {
            use crate::enterprise_runtime::{Admission, TenantCredential};
            use base64::Engine;
            if self.transport.is_none() || self.dispatch_inbox.is_some() {
                return Err(IpcError::Inconclusive);
            }
            let proof = request
                .authorization
                .as_ref()
                .ok_or(IpcError::TargetDenied)?;
            let proof = TenantCredential {
                account: proof.account.clone(),
                token: proof.token.clone(),
            };
            let encoded = request.payload.as_ref().ok_or(IpcError::Malformed)?;
            let payload = zeroize::Zeroizing::new(
                base64::engine::general_purpose::STANDARD
                    .decode(encoded)
                    .map_err(|_| IpcError::Malformed)?,
            );
            let admission = std::sync::Arc::clone(admission);
            let endpoint = request.endpoint.clone();
            let hash = request.payload_hash.clone();
            let key = request.idempotency_key.clone();
            let action = tokio::task::spawn_blocking(move || {
                admission.begin(&proof, &endpoint, &payload, &hash, &key)
            })
            .await
            .map_err(|_| IpcError::Inconclusive)??;
            return match action {
                Admission::Cached(receipt) => Ok(receipt),
                Admission::Execute(operation) => {
                    let scoped = WireRequest {
                        op: WireOp::Call,
                        endpoint: request.endpoint.clone(),
                        payload_hash: request.payload_hash.clone(),
                        idempotency_key: operation.provider_key().to_string(),
                        authorization: None,
                        payload: None,
                    };
                    let body = zeroize::Zeroizing::new(operation.payload().to_vec());
                    let result = self.provider_call(&scoped, Some(body)).await;
                    tokio::task::spawn_blocking(move || operation.finish(result))
                        .await
                        .map_err(|_| IpcError::Inconclusive)?
                }
            };
        }
        resolve_allowlisted_endpoint(&self.allowlist, &request.endpoint)?;
        if request.authorization.is_some() || request.payload.is_some() {
            return Err(IpcError::Protocol(
                "tenant execution requires enterprise mode",
            ));
        }
        match self.idempotency.lookup(
            &request.idempotency_key,
            &request.endpoint,
            &request.payload_hash,
        ) {
            Lookup::Replay(outcome) => outcome,
            Lookup::Conflict => Err(IpcError::IdempotencyConflict),
            Lookup::Full => Err(IpcError::IdempotencyUnavailable),
            Lookup::Miss if self.dispatch_inbox.is_some() || self.transport.is_none() => {
                Err(IpcError::Inconclusive)
            }
            Lookup::Miss => self.provider_call(request, None).await,
        }
    }

    async fn provider_call(
        &mut self,
        request: &WireRequest,
        payload: Option<zeroize::Zeroizing<Vec<u8>>>,
    ) -> Result<TransactionReceipt, IpcError> {
        let started = std::time::Instant::now();
        let endpoint = resolve_allowlisted_endpoint(&self.allowlist, &request.endpoint)?;
        let command = ExecuteWithPolicy {
            context_id: self.agent.context_id(),
            target_endpoint: endpoint.to_string(),
            payload_hash: request.payload_hash.clone(),
            idempotency_key: request.idempotency_key.clone(),
        };
        let pending = self
            .agent
            .begin_dispatch(command)
            .map_err(client_outcome_err)?;
        // Reserve before any external side effect. Unknown outcomes are not
        // success receipts and must never silently age into a second dispatch.
        if self.enterprise.is_none() {
            self.idempotency.commit(
                &request.idempotency_key,
                &request.endpoint,
                &request.payload_hash,
                crate::idempotency::CachedBody::Pending,
            );
        }
        let mut transport = self.transport.take().ok_or(IpcError::Inconclusive)?;
        let call = OwnedProviderCall {
            payload,
            target_endpoint: pending.command.target_endpoint.clone(),
            payload_hash: pending.command.payload_hash.clone(),
            binding_digest_hex: pending.digest.clone(),
            call_nonce: pending.nonce,
            issued_at_unix_ms: pending.issued_at_unix_ms,
            idempotency_key: pending.command.idempotency_key.clone(),
            nexus_signature: pending.signature.clone(),
        };
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        let spawned = std::thread::Builder::new()
            .name("nexus-provider".into())
            .spawn(move || {
                let reply = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let authorized = crate::broker::AuthorizedCall {
                        target_endpoint: &call.target_endpoint,
                        payload_hash: &call.payload_hash,
                        binding_digest_hex: &call.binding_digest_hex,
                        call_nonce: call.call_nonce,
                        issued_at_unix_ms: call.issued_at_unix_ms,
                        idempotency_key: &call.idempotency_key,
                        nexus_signature: &call.nexus_signature,
                    };
                    match &call.payload {
                        Some(payload) => transport.dispatch_payload(&authorized, payload),
                        None => transport.dispatch(&authorized),
                    }
                }));
                let reply = match reply {
                    Ok(reply) => reply,
                    Err(_) => Err(BrokerError::Inconclusive),
                };
                let _ = tx.send((transport, reply));
            });
        if spawned.is_err() {
            let outcome = client_outcome(
                self.agent
                    .end_dispatch(pending, Err(BrokerError::Inconclusive)),
            );
            self.record_outcome(request, &outcome, started);
            return outcome;
        }
        match tokio::time::timeout(self.timeout, &mut rx).await {
            Ok(Ok((transport, reply))) => {
                self.transport = Some(transport);
                let outcome = client_outcome(self.agent.end_dispatch(pending, reply));
                self.record_outcome(request, &outcome, started);
                outcome
            }
            Ok(Err(_)) => {
                let outcome = client_outcome(
                    self.agent
                        .end_dispatch(pending, Err(BrokerError::Inconclusive)),
                );
                self.record_outcome(request, &outcome, started);
                outcome
            }
            Err(_) => {
                self.dispatch_inbox = Some(rx);
                let outcome = client_outcome(
                    self.agent
                        .end_dispatch(pending, Err(BrokerError::Inconclusive)),
                );
                self.record_outcome(request, &outcome, started);
                outcome
            }
        }
    }

    fn record_outcome(
        &mut self,
        request: &WireRequest,
        outcome: &Result<TransactionReceipt, IpcError>,
        started: std::time::Instant,
    ) {
        use crate::idempotency::CachedBody;
        if self.enterprise.is_some() {
            return;
        }
        if matches!(
            outcome,
            Err(IpcError::Inconclusive | IpcError::TimedOut)
                | Err(IpcError::Broker(
                    BrokerError::Transport(_) | BrokerError::Inconclusive
                ))
        ) {
            self.idempotency.commit(
                &request.idempotency_key,
                &request.endpoint,
                &request.payload_hash,
                CachedBody::Inconclusive,
            );
            crate::audit::note("inconclusive");
            return;
        }
        if let Some(body) = CachedBody::from_outcome(outcome) {
            let micros = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
            crate::metrics::record_dispatch_latency_us(micros);
            crate::metrics::record_terminal_outcome(matches!(
                outcome,
                Err(IpcError::CleanupIncomplete(_))
            ));
            self.idempotency.commit(
                &request.idempotency_key,
                &request.endpoint,
                &request.payload_hash,
                body,
            );
            crate::audit::note("dispatch");
        }
    }
}

/// The outbound target is the allowlist entry, never a client-supplied variant.
fn resolve_allowlisted_endpoint<'a>(
    allowlist: &'a [String],
    requested: &str,
) -> Result<&'a str, IpcError> {
    strict_service_target(requested)?;
    allowlist
        .iter()
        .find(|item| item.as_str() == requested)
        .map(String::as_str)
        .ok_or(IpcError::TargetDenied)
}

pub(crate) fn strict_service_target(value: &str) -> Result<(), IpcError> {
    let host_and_path = value
        .strip_prefix("https://")
        .filter(|rest| !rest.is_empty())
        .ok_or(IpcError::TargetDenied)?;
    let unsafe_byte = value
        .bytes()
        .any(|byte| !byte.is_ascii_graphic() || matches!(byte, b'@' | b'?' | b'#' | b'%' | b'\\'));
    let dotted = host_and_path
        .split('/')
        .any(|segment| segment == ".." || segment == ".");
    if unsafe_byte || dotted || host_and_path.contains("//") {
        return Err(IpcError::TargetDenied);
    }
    Ok(())
}

fn client_outcome_err(err: BrokerError) -> IpcError {
    match client_outcome(Err(err)) {
        Ok(_) => IpcError::Inconclusive,
        Err(err) => err,
    }
}

struct OwnedProviderCall {
    payload: Option<zeroize::Zeroizing<Vec<u8>>>,
    target_endpoint: String,
    payload_hash: String,
    binding_digest_hex: String,
    call_nonce: u64,
    issued_at_unix_ms: u64,
    idempotency_key: String,
    nexus_signature: String,
}

async fn write_response<S>(
    stream: &mut S,
    outcome: &Result<TransactionReceipt, IpcError>,
    max_payload: usize,
    timeout: Duration,
) -> Result<(), IpcError>
where
    S: AsyncWrite + Unpin,
{
    let response = wire_from_outcome(outcome);
    let mut encoded = serde_json::to_vec(&response).map_err(|_| IpcError::Malformed)?;
    let written = write_frame(stream, &encoded, max_payload, timeout).await;
    encoded.zeroize();
    written
}

pub struct NexusClient {
    listen: String,
    timeout: Duration,
    max_payload_bytes: usize,
}

impl NexusClient {
    pub fn new(
        listen: impl Into<String>,
        timeout: Duration,
        max_payload_bytes: usize,
    ) -> Result<Self, IpcError> {
        if max_payload_bytes == 0 || max_payload_bytes > HARD_PAYLOAD_CAP {
            return Err(IpcError::Protocol("payload limit is outside 1..=65536"));
        }
        if timeout.is_zero() {
            return Err(IpcError::Protocol("timeout is outside 1ms..=120s"));
        }
        Ok(Self {
            listen: listen.into(),
            timeout,
            max_payload_bytes,
        })
    }

    pub async fn execute(
        &self,
        endpoint: &str,
        payload_hash: &str,
        idempotency_key: &str,
    ) -> Result<TransactionReceipt, IpcError> {
        if !crate::idempotency::valid_key(idempotency_key)
            || endpoint.len() > ENDPOINT_MAX
            || payload_hash.len() > PAYLOAD_HASH_MAX
        {
            return Err(if endpoint.len() > ENDPOINT_MAX {
                IpcError::PayloadTooLarge {
                    limit: ENDPOINT_MAX,
                }
            } else if payload_hash.len() > PAYLOAD_HASH_MAX {
                IpcError::PayloadTooLarge {
                    limit: PAYLOAD_HASH_MAX,
                }
            } else {
                IpcError::Malformed
            });
        }
        let deadline = std::time::Instant::now() + self.timeout;
        let mut last = IpcError::TimedOut;
        while std::time::Instant::now() < deadline {
            match self.attempt(endpoint, payload_hash, idempotency_key).await {
                Ok(receipt) => return Ok(receipt),
                Err(err) if connection_retry(&err) => {
                    last = err;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(err) => return Err(err),
            }
        }
        Err(last)
    }

    pub async fn metrics(&self) -> Result<crate::metrics::MetricsSnapshot, IpcError> {
        let deadline = std::time::Instant::now() + self.timeout;
        let mut last = IpcError::TimedOut;
        while std::time::Instant::now() < deadline {
            match self.metrics_once().await {
                Ok(snapshot) => return Ok(snapshot),
                Err(err) if connection_retry(&err) => {
                    last = err;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(err) => return Err(err),
            }
        }
        Err(last)
    }

    pub async fn execute_payload(
        &self,
        endpoint: &str,
        payload: &[u8],
        idempotency_key: &str,
        account: &str,
        token: &str,
    ) -> Result<TransactionReceipt, IpcError> {
        use base64::Engine;
        use sha2::{Digest, Sha256};
        if account.is_empty() || account.len() > 64 || token.is_empty() || token.len() > 512 {
            return Err(IpcError::TargetDenied);
        }
        if payload.is_empty() || payload.len() > self.max_payload_bytes {
            return Err(IpcError::PayloadTooLarge {
                limit: self.max_payload_bytes,
            });
        }
        let hash: String = Sha256::digest(payload)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let request = WireRequest {
            op: WireOp::Call,
            endpoint: endpoint.to_string(),
            payload_hash: hash,
            idempotency_key: idempotency_key.to_string(),
            authorization: Some(crate::enterprise_runtime::TenantCredential {
                account: account.to_string(),
                token: token.to_string(),
            }),
            payload: Some(base64::engine::general_purpose::STANDARD.encode(payload)),
        };
        tokio::time::timeout(self.timeout, self.exchange_call(&request))
            .await
            .map_err(|_| IpcError::TimedOut)?
    }

    async fn metrics_once(&self) -> Result<crate::metrics::MetricsSnapshot, IpcError> {
        let request = WireRequest {
            op: WireOp::Metrics,
            authorization: None,
            payload: None,
            endpoint: String::new(),
            payload_hash: String::new(),
            idempotency_key: String::new(),
        };
        let mut body = serde_json::to_vec(&request).map_err(|_| IpcError::Malformed)?;
        let mut stream = connect_once(&self.listen).await?;
        let write = write_frame(&mut stream, &body, self.max_payload_bytes, self.timeout).await;
        body.zeroize();
        write?;
        let mut response = read_frame(&mut stream, self.max_payload_bytes, self.timeout).await?;
        let parsed: MetricsFrame =
            serde_json::from_slice(&response).map_err(|_| IpcError::Malformed)?;
        response.zeroize();
        let _ = stream.shutdown().await;
        parsed.into_snapshot()
    }

    pub async fn health(&self) -> Result<HealthReport, IpcError> {
        let deadline = std::time::Instant::now() + self.timeout;
        let mut last = IpcError::TimedOut;
        while std::time::Instant::now() < deadline {
            match self.health_once().await {
                Ok(report) => return Ok(report),
                Err(err) if connection_retry(&err) => {
                    last = err;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(err) => return Err(err),
            }
        }
        Err(last)
    }

    async fn health_once(&self) -> Result<HealthReport, IpcError> {
        let request = WireRequest {
            op: WireOp::Health,
            authorization: None,
            payload: None,
            endpoint: String::new(),
            payload_hash: String::new(),
            idempotency_key: String::new(),
        };
        let mut body = serde_json::to_vec(&request).map_err(|_| IpcError::Malformed)?;
        let mut stream = connect_once(&self.listen).await?;
        let write = write_frame(&mut stream, &body, self.max_payload_bytes, self.timeout).await;
        body.zeroize();
        write?;
        let mut response = read_frame(&mut stream, self.max_payload_bytes, self.timeout).await?;
        let parsed: HealthReport =
            serde_json::from_slice(&response).map_err(|_| IpcError::Malformed)?;
        response.zeroize();
        let _ = stream.shutdown().await;
        if parsed.kind != "health"
            || parsed.worker_capacity != u16::try_from(crate::enterprise::WORKER_CAP).unwrap_or(0)
            || !matches!(parsed.status.as_str(), "healthy" | "degraded" | "unhealthy")
            || !matches!(
                parsed.idempotency.as_str(),
                "local" | "ready" | "degraded" | "unhealthy"
            )
        {
            return Err(IpcError::Malformed);
        }
        Ok(parsed)
    }

    async fn attempt(
        &self,
        endpoint: &str,
        payload_hash: &str,
        idempotency_key: &str,
    ) -> Result<TransactionReceipt, IpcError> {
        let request = WireRequest {
            op: WireOp::Call,
            authorization: None,
            payload: None,
            endpoint: endpoint.to_string(),
            payload_hash: payload_hash.to_string(),
            idempotency_key: idempotency_key.to_string(),
        };
        self.exchange_call(&request).await
    }

    async fn exchange_call(&self, request: &WireRequest) -> Result<TransactionReceipt, IpcError> {
        let endpoint = request.endpoint.as_str();
        let payload_hash = request.payload_hash.as_str();
        let idempotency_key = request.idempotency_key.as_str();
        let mut body = serde_json::to_vec(request).map_err(|_| IpcError::Malformed)?;
        if body.len() > self.max_payload_bytes {
            body.zeroize();
            return Err(IpcError::PayloadTooLarge {
                limit: self.max_payload_bytes,
            });
        }
        let mut stream = connect_once(&self.listen).await?;
        let write = write_frame(&mut stream, &body, self.max_payload_bytes, self.timeout).await;
        body.zeroize();
        write?;
        let mut response = read_frame(&mut stream, self.max_payload_bytes, self.timeout).await?;
        let parsed: WireResponse =
            serde_json::from_slice(&response).map_err(|_| IpcError::Malformed)?;
        response.zeroize();
        let _ = stream.shutdown().await;
        if parsed.kind != WireKind::Rejected
            && (parsed.target_endpoint != endpoint
                || parsed.payload_hash != payload_hash
                || parsed.idempotency_key != idempotency_key)
        {
            return Err(IpcError::Malformed);
        }
        parsed.into_result()
    }
}

fn connection_retry(err: &IpcError) -> bool {
    match err {
        IpcError::Io(err) => !matches!(err.kind(), std::io::ErrorKind::PermissionDenied),
        IpcError::TimedOut => true,
        _ => false,
    }
}

#[cfg(unix)]
type ClientStream = tokio::net::UnixStream;

#[cfg(windows)]
type ClientStream = tokio::net::windows::named_pipe::NamedPipeClient;

async fn connect_once(listen: &str) -> Result<ClientStream, IpcError> {
    #[cfg(unix)]
    {
        let stream = tokio::net::UnixStream::connect(listen).await?;
        verify_unix_server(&stream, listen)?;
        Ok(stream)
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        let client = tokio::net::windows::named_pipe::ClientOptions::new().open(listen)?;
        let peer = nexus_ephemera_ipc_os::pipe_server_peer(client.as_raw_handle() as isize)
            .map_err(|_| IpcError::IdentityUnavailable)?;
        if peer.pid == 0 {
            return Err(IpcError::IdentityUnavailable);
        }
        if !peer.same_user {
            return Err(IpcError::IdentityRejected);
        }
        Ok(client)
    }
}

#[cfg(unix)]
fn verify_unix_server(stream: &tokio::net::UnixStream, path: &str) -> Result<(), IpcError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let cred = stream
        .peer_cred()
        .map_err(|_| IpcError::IdentityUnavailable)?;
    let peer_uid =
        u32::try_from(u64::from(cred.uid())).map_err(|_| IpcError::IdentityUnavailable)?;
    let peer_pid = cred
        .pid()
        .and_then(|pid| u32::try_from(pid).ok())
        .filter(|pid| *pid > 0);
    let me = nexus_ephemera_ipc_os::current_uid()?;
    peer_is_authorized(peer_uid, peer_pid, me)?;
    let meta = std::fs::metadata(path)?;
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o600 || meta.uid() != me {
        return Err(IpcError::IdentityRejected);
    }
    Ok(())
}

async fn read_frame<S>(
    stream: &mut S,
    max_payload: usize,
    timeout: Duration,
) -> Result<Vec<u8>, IpcError>
where
    S: AsyncRead + Unpin,
{
    let deadline = tokio::time::Instant::now() + timeout;
    let mut len_buf = [0u8; 4];
    tokio::time::timeout_at(deadline, stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| IpcError::TimedOut)??;
    let len = usize::try_from(u32::from_le_bytes(len_buf)).unwrap_or(usize::MAX);
    if len == 0 || len > max_payload {
        return Err(IpcError::PayloadTooLarge { limit: max_payload });
    }
    let mut body = vec![0u8; len];
    tokio::time::timeout_at(deadline, stream.read_exact(&mut body))
        .await
        .map_err(|_| IpcError::TimedOut)??;
    Ok(body)
}

async fn write_frame<S>(
    stream: &mut S,
    body: &[u8],
    max_payload: usize,
    timeout: Duration,
) -> Result<(), IpcError>
where
    S: AsyncWrite + Unpin,
{
    if body.is_empty() || body.len() > max_payload {
        return Err(IpcError::PayloadTooLarge { limit: max_payload });
    }
    let len =
        u32::try_from(body.len()).map_err(|_| IpcError::PayloadTooLarge { limit: max_payload })?;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut header = len.to_le_bytes();
    tokio::time::timeout_at(deadline, stream.write_all(&header))
        .await
        .map_err(|_| IpcError::TimedOut)??;
    header.zeroize();
    tokio::time::timeout_at(deadline, stream.write_all(body))
        .await
        .map_err(|_| IpcError::TimedOut)??;
    Ok(())
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
enum WireOp {
    #[default]
    Call,
    Metrics,
    Health,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRequest {
    #[serde(default)]
    op: WireOp,
    #[serde(default)]
    endpoint: String,
    #[serde(default)]
    payload_hash: String,
    #[serde(default)]
    idempotency_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authorization: Option<crate::enterprise_runtime::TenantCredential>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    payload: Option<String>,
}

impl std::fmt::Debug for WireRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WireRequest([REDACTED])")
    }
}

impl Drop for WireRequest {
    fn drop(&mut self) {
        if let Some(payload) = &mut self.payload {
            payload.zeroize();
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct MetricsFrame {
    kind: String,
    wipe_success_count: u64,
    quarantine_trigger_total: u64,
    cleanup_incomplete_rate: u64,
    ipc_auth_failure_total: u64,
    p95_dispatch_latency_us: u64,
}

impl From<crate::metrics::MetricsSnapshot> for MetricsFrame {
    fn from(snapshot: crate::metrics::MetricsSnapshot) -> Self {
        Self {
            kind: "metrics".to_string(),
            wipe_success_count: snapshot.wipe_success_count,
            quarantine_trigger_total: snapshot.quarantine_trigger_total,
            cleanup_incomplete_rate: snapshot.cleanup_incomplete_rate,
            ipc_auth_failure_total: snapshot.ipc_auth_failure_total,
            p95_dispatch_latency_us: snapshot.p95_dispatch_latency_us,
        }
    }
}

impl MetricsFrame {
    fn into_snapshot(self) -> Result<crate::metrics::MetricsSnapshot, IpcError> {
        if self.kind != "metrics" {
            return Err(IpcError::Malformed);
        }
        Ok(crate::metrics::MetricsSnapshot {
            wipe_success_count: self.wipe_success_count,
            quarantine_trigger_total: self.quarantine_trigger_total,
            cleanup_incomplete_rate: self.cleanup_incomplete_rate,
            ipc_auth_failure_total: self.ipc_auth_failure_total,
            p95_dispatch_latency_us: self.p95_dispatch_latency_us,
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct WireResponse {
    kind: WireKind,
    code: String,
    transport_status: u16,
    seal_report: String,
    binding_digest_hex: String,
    target_endpoint: String,
    payload_hash: String,
    #[serde(default)]
    idempotency_key: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum WireKind {
    Receipt,
    CleanupIncomplete,
    Rejected,
}

impl WireResponse {
    fn into_result(self) -> Result<TransactionReceipt, IpcError> {
        if self.kind == WireKind::Rejected {
            return Err(code_error(&self.code));
        }
        let Some(seal) = parse_seal(&self.seal_report) else {
            return Err(IpcError::Malformed);
        };
        let receipt = TransactionReceipt {
            target_endpoint: self.target_endpoint,
            payload_hash: self.payload_hash,
            binding_digest_hex: self.binding_digest_hex,
            transport_status: self.transport_status,
            seal_report: seal,
            idempotency_key: self.idempotency_key,
        };
        match (self.kind, seal) {
            // `Retained` is a successful multi-use call: the authority stayed
            // open, so there is no cleanup to complete. `Complete` is the only
            // successful seal. `Partial`, `Failed`, and an unknown name are not
            // receipts.
            (WireKind::Receipt, SealReport::Complete | SealReport::Retained) => Ok(receipt),
            (
                WireKind::Receipt | WireKind::CleanupIncomplete,
                SealReport::Partial | SealReport::Failed,
            ) => Err(IpcError::CleanupIncomplete(receipt)),
            (WireKind::CleanupIncomplete, SealReport::Complete | SealReport::Retained) => {
                Err(IpcError::Malformed)
            }
            (WireKind::Rejected, _) => Err(code_error("malformed")),
        }
    }
}

fn wire_from_outcome(outcome: &Result<TransactionReceipt, IpcError>) -> WireResponse {
    match outcome {
        Ok(receipt) => receipt_wire(WireKind::Receipt, "", receipt),
        Err(IpcError::CleanupIncomplete(receipt)) => {
            receipt_wire(WireKind::CleanupIncomplete, "cleanup_incomplete", receipt)
        }
        Err(err) => WireResponse {
            kind: WireKind::Rejected,
            code: code_name(err).to_string(),
            transport_status: if matches!(err, IpcError::RateLimited) {
                503
            } else {
                0
            },
            seal_report: String::new(),
            binding_digest_hex: String::new(),
            target_endpoint: String::new(),
            payload_hash: String::new(),
            idempotency_key: String::new(),
        },
    }
}

fn receipt_wire(kind: WireKind, code: &str, receipt: &TransactionReceipt) -> WireResponse {
    WireResponse {
        kind,
        code: code.to_string(),
        transport_status: receipt.transport_status,
        seal_report: seal_name(receipt.seal_report).to_string(),
        binding_digest_hex: receipt.binding_digest_hex.clone(),
        target_endpoint: receipt.target_endpoint.clone(),
        payload_hash: receipt.payload_hash.clone(),
        idempotency_key: receipt.idempotency_key.clone(),
    }
}

fn seal_name(report: SealReport) -> &'static str {
    match report {
        SealReport::Retained => "retained",
        SealReport::Complete => "complete",
        SealReport::Partial => "partial",
        SealReport::Failed => "failed",
    }
}

fn parse_seal(name: &str) -> Option<SealReport> {
    match name {
        "retained" => Some(SealReport::Retained),
        "complete" => Some(SealReport::Complete),
        "partial" => Some(SealReport::Partial),
        "failed" => Some(SealReport::Failed),
        _ => None,
    }
}

fn bare_probe(request: &WireRequest) -> bool {
    request.endpoint.is_empty()
        && request.payload_hash.is_empty()
        && request.idempotency_key.is_empty()
        && request.authorization.is_none()
        && request.payload.is_none()
}

fn code_name(err: &IpcError) -> &'static str {
    match err {
        IpcError::TargetDenied => "target_denied",
        IpcError::PayloadTooLarge { .. } => "payload_too_large",
        IpcError::TimedOut => "timed_out",
        IpcError::IdentityRejected => "identity_rejected",
        IpcError::IdentityUnavailable => "identity_unavailable",
        IpcError::Malformed => "malformed",
        IpcError::CleanupIncomplete(_) => "cleanup_incomplete",
        IpcError::IdempotencyConflict => "idempotency_conflict",
        IpcError::IdempotencyUnavailable => "idempotency_unavailable",
        IpcError::Inconclusive => "inconclusive",
        IpcError::RateLimited => "rate_limited",
        _ => "rejected",
    }
}

fn code_error(code: &str) -> IpcError {
    match code {
        "target_denied" => IpcError::TargetDenied,
        "payload_too_large" => IpcError::PayloadTooLarge { limit: 0 },
        "timed_out" => IpcError::TimedOut,
        "identity_rejected" => IpcError::IdentityRejected,
        "identity_unavailable" => IpcError::IdentityUnavailable,
        "malformed" => IpcError::Malformed,
        "cleanup_incomplete" => IpcError::Protocol("cleanup status missing receipt"),
        "idempotency_conflict" => IpcError::IdempotencyConflict,
        "idempotency_unavailable" => IpcError::IdempotencyUnavailable,
        "inconclusive" => IpcError::Inconclusive,
        "rate_limited" => IpcError::RateLimited,
        _ => IpcError::Protocol("request rejected"),
    }
}

#[cfg(feature = "fuzz")]
pub fn fuzz_wire_request(bytes: &[u8]) -> bool {
    if bytes.len() > HARD_PAYLOAD_CAP {
        return false;
    }
    serde_json::from_slice::<WireRequest>(bytes).is_ok_and(|r| match r.op {
        WireOp::Metrics | WireOp::Health => {
            r.endpoint.is_empty() && r.payload_hash.is_empty() && r.idempotency_key.is_empty()
        }
        WireOp::Call => {
            !r.endpoint.is_empty()
                && r.endpoint.len() <= ENDPOINT_MAX
                && !r.payload_hash.is_empty()
                && r.payload_hash.len() <= PAYLOAD_HASH_MAX
                && crate::idempotency::valid_key(&r.idempotency_key)
        }
    })
}

#[cfg(feature = "fuzz")]
pub fn fuzz_wire_response(bytes: &[u8]) {
    if bytes.len() <= HARD_PAYLOAD_CAP
        && let Ok(response) = serde_json::from_slice::<WireResponse>(bytes)
    {
        let _ = response.into_result();
    }
}

#[cfg(not(any(unix, windows)))]
compile_error!("nexus-ephemera ipc requires unix or windows");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn off_allowlist_targets_are_denied_before_dispatch() {
        let allow = vec!["https://provider.example/charge".to_string()];
        assert_eq!(
            resolve_allowlisted_endpoint(&allow, "https://provider.example/charge").unwrap(),
            "https://provider.example/charge"
        );
        for rejected in [
            "https://evil.example/charge",
            "https://provider.example/charge/extra",
            "https://user@provider.example/charge",
            "https://provider.example/charge#fragment",
            "https://provider.example/charge/../admin",
            "http://provider.example/charge",
        ] {
            assert!(
                matches!(
                    resolve_allowlisted_endpoint(&allow, rejected),
                    Err(IpcError::TargetDenied)
                ),
                "{rejected}"
            );
        }
    }

    #[test]
    fn unsafe_targets_cannot_be_enabled_by_configuration() {
        for target in [
            "https://provider.example/charge?x=1",
            "https://provider.example/charge#fragment",
            "https://provider.example/%63harge",
            "https://provider.example/charge/../admin",
            "https://provider.example/cha\u{7f}rge",
        ] {
            assert!(strict_service_target(target).is_err(), "{target}");
        }
    }

    #[test]
    fn peer_policy_rejects_missing_and_foreign_callers() {
        assert!(peer_is_authorized(7, Some(42), 7).is_ok());
        assert!(matches!(
            peer_is_authorized(7, Some(42), 8),
            Err(IpcError::IdentityRejected)
        ));
        assert!(matches!(
            peer_is_authorized(7, None, 7),
            Err(IpcError::IdentityUnavailable)
        ));
        assert!(matches!(
            peer_is_authorized(7, Some(0), 7),
            Err(IpcError::IdentityUnavailable)
        ));
    }

    #[test]
    fn cleanup_incomplete_is_not_a_receipt() {
        let receipt = sample(SealReport::Partial);
        let err = client_outcome(Err(BrokerError::CleanupIncomplete(receipt))).unwrap_err();
        assert!(matches!(
            err,
            IpcError::CleanupIncomplete(receipt) if receipt.seal_report == SealReport::Partial
        ));
        let err = client_outcome(Ok(sample(SealReport::Failed))).unwrap_err();
        assert!(matches!(
            err,
            IpcError::CleanupIncomplete(receipt) if receipt.seal_report == SealReport::Failed
        ));
    }

    #[test]
    fn unknown_or_failed_seal_is_not_a_receipt() {
        assert!(matches!(
            wire(WireKind::Receipt, "complete").into_result(),
            Ok(receipt) if receipt.seal_report == SealReport::Complete
        ));
        assert!(matches!(
            wire(WireKind::Receipt, "retained").into_result(),
            Ok(receipt) if receipt.seal_report == SealReport::Retained
        ));
        assert!(matches!(
            wire(WireKind::Receipt, "failed").into_result(),
            Err(IpcError::CleanupIncomplete(receipt))
                if receipt.seal_report == SealReport::Failed
        ));
        assert!(matches!(
            wire(WireKind::Receipt, "partial").into_result(),
            Err(IpcError::CleanupIncomplete(receipt))
                if receipt.seal_report == SealReport::Partial
        ));
        assert!(matches!(
            wire(WireKind::Receipt, "nope").into_result(),
            Err(IpcError::Malformed)
        ));
        assert!(matches!(
            wire(WireKind::CleanupIncomplete, "failed").into_result(),
            Err(IpcError::CleanupIncomplete(_))
        ));
        assert!(matches!(
            wire(WireKind::CleanupIncomplete, "complete").into_result(),
            Err(IpcError::Malformed)
        ));
    }

    fn wire(kind: WireKind, seal: &str) -> WireResponse {
        WireResponse {
            kind,
            code: String::new(),
            transport_status: 204,
            seal_report: seal.to_string(),
            binding_digest_hex: "ab".into(),
            target_endpoint: "https://provider.example/charge".into(),
            payload_hash: "hash".into(),
            idempotency_key: "sample-key".into(),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn live_socket_is_not_unlinked() {
        use std::os::unix::fs::PermissionsExt;
        #[cfg(target_os = "macos")]
        let dir =
            std::path::PathBuf::from("/tmp").join(format!("nexus-run-{}", std::process::id()));
        #[cfg(not(target_os = "macos"))]
        let dir = std::env::temp_dir().join(format!("nexus-ephemera-run-{}", std::process::id()));

        let _ = std::fs::create_dir(&dir);
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        let path = dir.join(format!(
            "nexus-live-{}.sock",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_millis()
        ));
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, b"not-a-socket").expect("regular file");
        let mut secret = b"socket-guard-secret".to_vec();
        let err = match BrokerDaemon::bind(socket_config(&path), &mut secret, LocalAcceptTransport)
            .await
        {
            Ok(_) => panic!("regular file was accepted"),
            Err(err) => err,
        };
        assert!(matches!(
            err,
            IpcError::Protocol("listen path is not a stale socket")
        ));
        assert!(path.is_file());
        std::fs::remove_file(&path).expect("remove regular file");

        let listener = std::os::unix::net::UnixListener::bind(&path).expect("live listener");
        let mut secret = b"socket-guard-secret".to_vec();
        let err = match BrokerDaemon::bind(socket_config(&path), &mut secret, LocalAcceptTransport)
            .await
        {
            Ok(_) => panic!("live socket was replaced"),
            Err(err) => err,
        };
        assert!(matches!(
            err,
            IpcError::Protocol("listen socket is already in use")
        ));
        assert!(std::os::unix::net::UnixStream::connect(&path).is_ok());
        drop(listener);

        let mut secret = b"socket-guard-secret".to_vec();
        let daemon = BrokerDaemon::bind(socket_config(&path), &mut secret, LocalAcceptTransport)
            .await
            .expect("stale socket reclaimed");
        let mut secret = b"socket-guard-secret".to_vec();
        let err = match BrokerDaemon::bind(socket_config(&path), &mut secret, LocalAcceptTransport)
            .await
        {
            Ok(_) => panic!("second daemon took a locked socket"),
            Err(err) => err,
        };
        assert!(matches!(
            err,
            IpcError::Protocol("listen socket is already in use")
        ));
        let held = std::path::PathBuf::from(format!("{}.held", path.display()));
        let _ = std::fs::rename(&path, &held);
        let foreign = std::os::unix::net::UnixListener::bind(&path).expect("foreign socket");
        drop(daemon);
        assert!(
            std::os::unix::net::UnixStream::connect(&path).is_ok(),
            "drop removed a socket this daemon does not own"
        );
        drop(foreign);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&held);
        let _ = std::fs::remove_file(lock_path_for(&path));
        let _ = std::fs::remove_dir(&dir);
    }

    #[cfg(unix)]
    fn socket_config(path: &std::path::Path) -> DaemonConfig {
        DaemonConfig {
            listen: path.to_string_lossy().into_owned(),
            allowlist: vec!["https://provider.example/charge".to_string()],
            max_payload_bytes: 1024,
            timeout: Duration::from_secs(1),
            idempotency_ttl: Duration::from_secs(60),
            single_use: false,
        }
    }

    fn sample(seal_report: SealReport) -> TransactionReceipt {
        TransactionReceipt {
            target_endpoint: "https://provider.example/charge".into(),
            payload_hash: "hash".into(),
            binding_digest_hex: "ab".into(),
            transport_status: 200,
            seal_report,
            idempotency_key: "sample-key".into(),
        }
    }
}

// Regression: an uncertain external side effect must not dispatch twice.
#[cfg(all(test, windows))]
mod nine_point_audit {
    use super::*;
    #[cfg(windows)]
    #[test]
    fn timeout_then_late_completion_does_not_repeat_the_same_key() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        struct SlowCount(Arc<AtomicUsize>);
        impl SecureTransport for SlowCount {
            fn dispatch(
                &mut self,
                _: &crate::broker::AuthorizedCall<'_>,
            ) -> Result<TransportReply, BrokerError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(100));
                Ok(TransportReply { status: 204 })
            }
        }
        let _serial = crate::apoptosis::test_serial();
        crate::apoptosis::reset_coordinator_for_tests();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let config = DaemonConfig {
                listen: format!(r"\\.\pipe\nexus-audit-late-{}", uuid::Uuid::new_v4()),
                allowlist: vec!["https://provider.example/charge".into()],
                max_payload_bytes: 1024,
                timeout: Duration::from_millis(5),
                idempotency_ttl: Duration::from_secs(60),
                single_use: false,
            };
            let mut secret = b"audit-only-key".to_vec();
            let mut daemon = BrokerDaemon::bind(config, &mut secret, SlowCount(Arc::clone(&calls)))
                .await
                .expect("bind");
            let request = WireRequest {
                op: WireOp::Call,
                authorization: None,
                payload: None,
                endpoint: "https://provider.example/charge".into(),
                payload_hash: "hash-a".into(),
                idempotency_key: "same-request".into(),
            };
            assert!(matches!(
                daemon.dispatch_bounded(&request).await,
                Err(IpcError::Inconclusive)
            ));
            tokio::time::sleep(Duration::from_millis(160)).await;
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            let _ = daemon.dispatch_bounded(&request).await;
            tokio::time::sleep(Duration::from_millis(160)).await;
            let observed = calls.load(Ordering::SeqCst);
            eprintln!("audit_provider_dispatches_for_same_key={observed}");
            assert_eq!(observed, 1, "uncertain side effect was dispatched twice");
        });
    }

    struct TempListen {
        listen: String,
        #[cfg(unix)]
        dir: std::path::PathBuf,
    }

    impl TempListen {
        fn new(prefix: &str) -> Self {
            let short = &uuid::Uuid::new_v4().simple().to_string()[..8];
            #[cfg(windows)]
            {
                Self {
                    listen: format!(r"\\.\pipe\nexus-{prefix}-{short}"),
                }
            }
            #[cfg(unix)]
            {
                let dir = std::env::temp_dir().join(format!("nx-{prefix}-{short}"));
                let _ = nexus_ephemera_ipc_os::create_private_directory(&dir);
                let listen = dir.join("b.sock").to_string_lossy().into_owned();
                Self { listen, dir }
            }
        }
    }

    impl Drop for TempListen {
        fn drop(&mut self) {
            #[cfg(unix)]
            {
                let _ = std::fs::remove_dir_all(&self.dir);
            }
        }
    }

    #[test]
    fn oneshot_timeout_and_cancellation_race_leave_no_lock_or_permit_leak() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        };
        struct GateTransport {
            calls: Arc<AtomicUsize>,
            block_next: Arc<AtomicBool>,
            entered: std::sync::mpsc::Sender<()>,
            release: std::sync::mpsc::Receiver<()>,
        }
        impl SecureTransport for GateTransport {
            fn dispatch(
                &mut self,
                _: &crate::broker::AuthorizedCall<'_>,
            ) -> Result<TransportReply, BrokerError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                if self.block_next.swap(false, Ordering::SeqCst) {
                    let _ = self.entered.send(());
                    let _ = self.release.recv_timeout(Duration::from_secs(5));
                }
                Ok(TransportReply { status: 204 })
            }
        }

        let _serial = crate::apoptosis::test_serial();
        crate::apoptosis::reset_coordinator_for_tests();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");

        // Part A: Timeout race reclaims transport cleanly, same key stays Inconclusive,
        // a new key succeeds, and daemon shutdown reports Complete.
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let block_next = Arc::new(AtomicBool::new(true));
            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let endpoint = TempListen::new("otime");
            let config = DaemonConfig {
                listen: endpoint.listen.clone(),
                allowlist: vec!["https://provider.example/charge".into()],
                max_payload_bytes: 1024,
                timeout: Duration::from_millis(25),
                idempotency_ttl: Duration::from_secs(60),
                single_use: false,
            };
            let mut secret = b"oneshot-timeout-fixture".to_vec();
            let mut daemon = BrokerDaemon::bind(
                config,
                &mut secret,
                GateTransport {
                    calls: Arc::clone(&calls),
                    block_next,
                    entered: entered_tx,
                    release: release_rx,
                },
            )
            .await
            .expect("bind");
            let req_slow = WireRequest {
                op: WireOp::Call,
                authorization: None,
                payload: None,
                endpoint: "https://provider.example/charge".into(),
                payload_hash: "hash-slow".into(),
                idempotency_key: "oneshot-timeout-key".into(),
            };
            assert!(matches!(
                daemon.dispatch_bounded(&req_slow).await,
                Err(IpcError::Inconclusive)
            ));
            entered_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("worker entered");
            release_tx.send(()).expect("release worker");
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert!(matches!(
                daemon.dispatch_bounded(&req_slow).await,
                Err(IpcError::Inconclusive)
            ));
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            let req_next = WireRequest {
                op: WireOp::Call,
                authorization: None,
                payload: None,
                endpoint: "https://provider.example/charge".into(),
                payload_hash: "hash-next".into(),
                idempotency_key: "oneshot-after-reap".into(),
            };
            let receipt = daemon
                .dispatch_bounded(&req_next)
                .await
                .expect("reaped transport serves next key");
            assert_eq!(receipt.transport_status, 204);
            assert_eq!(calls.load(Ordering::SeqCst), 2);
            assert_eq!(
                daemon.shutdown().expect("clean shutdown"),
                crate::broker::SealReport::Complete
            );
        });

        // Part B: Mid-flight future cancellation releases no phantom permit and keeps
        //apoptosis able to reach Complete cleanly after the worker finishes.
        crate::apoptosis::reset_coordinator_for_tests();
        rt.block_on(async {
            let calls = Arc::new(AtomicUsize::new(0));
            let block_next = Arc::new(AtomicBool::new(true));
            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let endpoint = TempListen::new("ocanc");
            let config = DaemonConfig {
                listen: endpoint.listen.clone(),
                allowlist: vec!["https://provider.example/charge".into()],
                max_payload_bytes: 1024,
                timeout: Duration::from_secs(5),
                idempotency_ttl: Duration::from_secs(60),
                single_use: false,
            };
            let mut secret = b"oneshot-cancel-fixture".to_vec();
            let mut daemon = BrokerDaemon::bind(
                config,
                &mut secret,
                GateTransport {
                    calls: Arc::clone(&calls),
                    block_next,
                    entered: entered_tx,
                    release: release_rx,
                },
            )
            .await
            .expect("bind");
            let req = WireRequest {
                op: WireOp::Call,
                authorization: None,
                payload: None,
                endpoint: "https://provider.example/charge".into(),
                payload_hash: "hash-cancel".into(),
                idempotency_key: "oneshot-cancel-key".into(),
            };
            let cancelled =
                tokio::time::timeout(Duration::from_millis(25), daemon.dispatch_bounded(&req))
                    .await;
            assert!(cancelled.is_err(), "outer cancellation should abort await");
            entered_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("worker entered");
            release_tx.send(()).expect("release worker");
            tokio::time::sleep(Duration::from_millis(30)).await;
            // Transport was moved into the dropped oneshot future, so follow-up fails closed.
            assert!(matches!(
                daemon.dispatch_bounded(&req).await,
                Err(IpcError::Inconclusive)
            ));
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(
                crate::apoptosis::trigger_apoptosis().expect("apoptosis completes"),
                crate::apoptosis::WipeStatus::Complete
            );
        });
    }

    #[test]
    fn worker_cap_32_overflow_returns_deterministic_rate_limited_503() {
        let gate = std::sync::Arc::new(crate::enterprise::WorkerGate::new());
        let mut permits = Vec::with_capacity(crate::enterprise::WORKER_CAP);
        for _ in 0..crate::enterprise::WORKER_CAP {
            permits.push(gate.try_acquire_owned().expect("permit within cap"));
        }
        assert_eq!(gate.occupied(), 32);
        assert!(matches!(
            gate.try_acquire_owned(),
            Err(IpcError::RateLimited)
        ));
        let wire = wire_from_outcome(&Err(IpcError::RateLimited));
        assert_eq!(wire.transport_status, crate::operations::SHED_STATUS);
        assert_eq!(wire.transport_status, 503);
        assert!(matches!(wire.into_result(), Err(IpcError::RateLimited)));
        drop(permits);
        assert_eq!(gate.occupied(), 0);
        assert!(gate.try_acquire_owned().is_ok());
    }

    #[test]
    fn provider_uncertainty_closes_inconclusive_without_redispatch() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        struct UncertainTransport {
            calls: Arc<AtomicUsize>,
            panic_mode: bool,
        }
        impl SecureTransport for UncertainTransport {
            fn dispatch(
                &mut self,
                _: &crate::broker::AuthorizedCall<'_>,
            ) -> Result<TransportReply, BrokerError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                if self.panic_mode {
                    panic!("simulated transport panic");
                }
                Err(BrokerError::Inconclusive)
            }
        }
        let _serial = crate::apoptosis::test_serial();
        crate::apoptosis::reset_coordinator_for_tests();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        for panic_mode in [false, true] {
            rt.block_on(async {
                let calls = Arc::new(AtomicUsize::new(0));
                let endpoint = TempListen::new(if panic_mode { "opanic" } else { "oinc" });
                let config = DaemonConfig {
                    listen: endpoint.listen.clone(),
                    allowlist: vec!["https://provider.example/charge".into()],
                    max_payload_bytes: 1024,
                    timeout: Duration::from_secs(2),
                    idempotency_ttl: Duration::from_secs(60),
                    single_use: false,
                };
                let mut secret = b"oneshot-uncertain-fixture".to_vec();
                let mut daemon = BrokerDaemon::bind(
                    config,
                    &mut secret,
                    UncertainTransport {
                        calls: Arc::clone(&calls),
                        panic_mode,
                    },
                )
                .await
                .expect("bind");
                let req = WireRequest {
                    op: WireOp::Call,
                    authorization: None,
                    payload: None,
                    endpoint: "https://provider.example/charge".into(),
                    payload_hash: "hash-u".into(),
                    idempotency_key: "oneshot-uncertain-key".into(),
                };
                assert!(matches!(
                    daemon.dispatch_bounded(&req).await,
                    Err(IpcError::Inconclusive)
                ));
                assert!(matches!(
                    daemon.dispatch_bounded(&req).await,
                    Err(IpcError::Inconclusive)
                ));
                assert_eq!(calls.load(Ordering::SeqCst), 1);
                let _ = daemon.shutdown();
            });
        }
    }
}
