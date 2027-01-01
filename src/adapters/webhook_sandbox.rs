//! Second sandbox provider edge: payment payout webhook sandbox.
//!
//! Exercises the same enterprise boundary as `GithubTransport` — strict
//! manifest policy, exact endpoint allowlist, locked credential storage,
//! durable idempotency claim, pre-dispatch audit-v2 anchoring, and
//! fail-closed `Inconclusive` semantics on uncertainty (no automatic retries).

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

use std::collections::BTreeSet;
use std::io::Read;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::apoptosis::EphemeralBuffer;
use crate::broker::{AuthorizedCall, BrokerError, SecureTransport, TransportReply};
use crate::enterprise_runtime::{BoundPayload, HttpPayloadTransport, Parameter};
use crate::ipc::{IpcError, strict_service_target};

/// Bounded opaque sandbox bearer token limit.
pub const WEBHOOK_TOKEN_MAX_BYTES: usize = 4096;
const MAX_POLICY_AMOUNT_CENTS: i64 = 1_000_000_000;
const EXPECTED_FIELDS: [&str; 4] = ["amount_cents", "currency", "recipient_id", "reference"];
const EXPECTED_DENIED: [&str; 4] = [
    "delete",
    "infrastructure",
    "refund_override",
    "wire_unbounded",
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WebhookPolicyFile {
    role: String,
    service_account_id: String,
    provider: String,
    method: String,
    endpoint: String,
    allowed_currencies: Vec<String>,
    max_amount_cents: i64,
    allowed_fields: Vec<String>,
    denied_capabilities: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookSandboxPolicy {
    service_account_id: String,
    endpoint: String,
    allowed_currencies: BTreeSet<String>,
    max_amount_cents: i64,
}

impl WebhookSandboxPolicy {
    pub fn load(bytes: &[u8]) -> Result<Self, IpcError> {
        let file: WebhookPolicyFile =
            serde_json::from_slice(bytes).map_err(|_| IpcError::Malformed)?;
        if file.role != "payout_agent"
            || file.service_account_id != "payout"
            || file.provider != "payment_sandbox_webhook"
            || file.method != "POST"
        {
            return Err(IpcError::Malformed);
        }
        strict_service_target(&file.endpoint)?;
        if file.max_amount_cents <= 0 || file.max_amount_cents > MAX_POLICY_AMOUNT_CENTS {
            return Err(IpcError::Malformed);
        }
        if file.allowed_currencies.is_empty() || file.allowed_currencies.len() > 16 {
            return Err(IpcError::Malformed);
        }
        let mut allowed_currencies = BTreeSet::new();
        for code in file.allowed_currencies {
            if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_uppercase()) {
                return Err(IpcError::Malformed);
            }
            if !allowed_currencies.insert(code) {
                return Err(IpcError::Malformed);
            }
        }
        let mut fields = file.allowed_fields;
        fields.sort();
        if fields != EXPECTED_FIELDS {
            return Err(IpcError::Malformed);
        }
        let mut denied = file.denied_capabilities;
        denied.sort();
        if denied != EXPECTED_DENIED {
            return Err(IpcError::Malformed);
        }
        Ok(Self {
            service_account_id: file.service_account_id,
            endpoint: file.endpoint,
            allowed_currencies,
            max_amount_cents: file.max_amount_cents,
        })
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn service_account_id(&self) -> &str {
        &self.service_account_id
    }

    pub fn max_amount_cents(&self) -> i64 {
        self.max_amount_cents
    }

    pub fn authorize_target(&self, endpoint: &str) -> Result<(), IpcError> {
        if endpoint == self.endpoint {
            return Ok(());
        }
        let _ = strict_service_target(endpoint);
        Err(IpcError::TargetDenied)
    }

    pub fn authorize_currency(&self, currency: &str) -> Result<(), IpcError> {
        if self.allowed_currencies.contains(currency) {
            Ok(())
        } else {
            Err(IpcError::TargetDenied)
        }
    }
}

pub struct WebhookSandboxTransport {
    http: HttpPayloadTransport,
    policy: WebhookSandboxPolicy,
    token: EphemeralBuffer,
    #[cfg(test)]
    test_endpoint: Option<String>,
}

impl WebhookSandboxTransport {
    pub fn new(
        http: HttpPayloadTransport,
        policy: WebhookSandboxPolicy,
        token: &mut [u8],
    ) -> Result<Self, IpcError> {
        let result = (|| {
            nexus_ephemera_memlock::harden_process_memory().map_err(|_| IpcError::TargetDenied)?;
            if token.is_empty()
                || token.len() > WEBHOOK_TOKEN_MAX_BYTES
                || !token.iter().all(u8::is_ascii_graphic)
                || token.windows(7).any(|part| part == b"Bearer ")
            {
                return Err(IpcError::Malformed);
            }
            Ok(Self {
                http,
                policy,
                token: EphemeralBuffer::from_bytes(&*token).map_err(|_| IpcError::TargetDenied)?,
                #[cfg(test)]
                test_endpoint: None,
            })
        })();
        token.zeroize();
        result
    }
}

fn valid_recipient_id(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

impl SecureTransport for WebhookSandboxTransport {
    fn dispatch(&mut self, _: &AuthorizedCall<'_>) -> Result<TransportReply, BrokerError> {
        Err(BrokerError::Transport(
            "webhook sandbox requires enterprise bound payload",
        ))
    }

    fn dispatch_payload(
        &mut self,
        call: &AuthorizedCall<'_>,
        payload: &[u8],
    ) -> Result<TransportReply, BrokerError> {
        let _lifecycle = crate::apoptosis::acquire_permit()
            .map_err(|_| BrokerError::Transport("provider lifecycle closed"))?;
        self.policy
            .authorize_target(call.target_endpoint)
            .map_err(|_| BrokerError::Transport("provider target denied"))?;
        let hash: String = Sha256::digest(payload)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        if call.payload_hash != hash {
            return Err(BrokerError::Transport("provider payload mismatch"));
        }
        let bound: BoundPayload = serde_json::from_slice(payload)
            .map_err(|_| BrokerError::Transport("provider schema denied"))?;
        if !matches!(&bound.tool, Parameter::Text(role) if role.as_str() == "payout_agent")
            || bound.params.0.len() != 4
        {
            return Err(BrokerError::Transport("provider schema denied"));
        }
        let amount_cents = match bound.params.0.get("amount_cents") {
            Some(Parameter::Integer(value))
                if *value >= 1 && *value <= self.policy.max_amount_cents =>
            {
                *value
            }
            _ => return Err(BrokerError::Transport("provider amount denied")),
        };
        let currency = match bound.params.0.get("currency") {
            Some(Parameter::Text(value))
                if self.policy.authorize_currency(value.as_str()).is_ok() =>
            {
                value.as_str()
            }
            _ => return Err(BrokerError::Transport("provider currency denied")),
        };
        let recipient_id = match bound.params.0.get("recipient_id") {
            Some(Parameter::Text(value)) if valid_recipient_id(value.as_str()) => value.as_str(),
            _ => return Err(BrokerError::Transport("provider recipient denied")),
        };
        let reference = match bound.params.0.get("reference") {
            Some(Parameter::Text(value)) if !value.is_empty() => value.as_str(),
            _ => return Err(BrokerError::Transport("provider reference denied")),
        };
        #[derive(Serialize)]
        struct PayoutBody<'a> {
            amount_cents: i64,
            currency: &'a str,
            recipient_id: &'a str,
            reference: &'a str,
        }
        let mut encoded = Zeroizing::new(Vec::new());
        serde_json::to_writer(
            &mut *encoded,
            &PayoutBody {
                amount_cents,
                currency,
                recipient_id,
                reference,
            },
        )
        .map_err(|_| BrokerError::Transport("provider encoding failed"))?;
        let client = self.http.client()?;
        #[cfg(test)]
        let destination = self
            .test_endpoint
            .as_deref()
            .unwrap_or(call.target_endpoint);
        #[cfg(not(test))]
        let destination = call.target_endpoint;
        let request = self
            .token
            .with_sensitive_bytes(|token| {
                let mut authorization = Zeroizing::new(String::from("Bearer "));
                authorization.push_str(
                    std::str::from_utf8(token).map_err(|_| "invalid credential".to_string())?,
                );
                client
                    .post(destination)
                    .header("Authorization", authorization.as_str())
                    .header("Idempotency-Key", call.idempotency_key)
                    .header("Content-Type", "application/json")
                    .header("User-Agent", "nexus-ephemera")
                    .body(encoded.to_vec())
                    .build()
                    .map_err(|_| "provider request unavailable".to_string())
            })
            .map_err(|_| BrokerError::Transport("provider credential unavailable"))?;
        let mut response = client
            .execute(request)
            .map_err(|_| BrokerError::Inconclusive)?;
        let status = response.status().as_u16();
        if !matches!(status, 200..=202) {
            return Err(BrokerError::Inconclusive);
        }
        let mut reply = Zeroizing::new(Vec::new());
        response
            .by_ref()
            .take(65537)
            .read_to_end(&mut reply)
            .map_err(|_| BrokerError::Inconclusive)?;
        if reply.len() > 65536 {
            return Err(BrokerError::Inconclusive);
        }
        #[derive(Deserialize)]
        struct PayoutAccepted {
            payout_id: String,
            status: String,
        }
        let accepted: PayoutAccepted =
            serde_json::from_slice(&reply).map_err(|_| BrokerError::Inconclusive)?;
        if accepted.payout_id.is_empty() || accepted.status != "accepted" {
            return Err(BrokerError::Inconclusive);
        }
        Ok(TransportReply { status })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn sha256_hex(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn policy() -> WebhookSandboxPolicy {
        WebhookSandboxPolicy::load(include_bytes!("../../policies/pilot_payment_sandbox.json"))
            .unwrap()
    }

    #[test]
    fn webhook_tokens_are_bounded_and_inputs_are_wiped() {
        let _guard = crate::apoptosis::test_serial();
        crate::apoptosis::reset_coordinator_for_tests();
        for length in [1, 256, 1024, WEBHOOK_TOKEN_MAX_BYTES] {
            let http = HttpPayloadTransport::new(Duration::from_secs(2)).unwrap();
            let mut input = vec![b's'; length];
            let transport = WebhookSandboxTransport::new(http, policy(), &mut input).unwrap();
            assert!(input.iter().all(|byte| *byte == 0));
            assert_eq!(
                transport
                    .token
                    .with_sensitive_bytes(|bytes| Ok(bytes.len()))
                    .unwrap(),
                length
            );
        }
        for mut input in [
            Vec::new(),
            vec![b's'; WEBHOOK_TOKEN_MAX_BYTES + 1],
            b"fixture\r\ninjected".to_vec(),
            vec![0xff],
            b"Bearer fixture".to_vec(),
        ] {
            let http = HttpPayloadTransport::new(Duration::from_secs(2)).unwrap();
            assert!(matches!(
                WebhookSandboxTransport::new(http, policy(), &mut input),
                Err(IpcError::Malformed)
            ));
            assert!(input.iter().all(|byte| *byte == 0));
        }
    }

    #[test]
    fn policy_rejects_tampered_fields_and_invalid_caps() {
        let invalid = [
            br#"{"role":"payout_agent","service_account_id":"payout","provider":"payment_sandbox_webhook","method":"POST","endpoint":"http://sandbox.payments.example/v1/payouts","allowed_currencies":["EUR"],"max_amount_cents":100,"allowed_fields":["amount_cents","currency","recipient_id","reference"],"denied_capabilities":["delete","infrastructure","refund_override","wire_unbounded"]}"#.as_slice(),
            br#"{"role":"payout_agent","service_account_id":"payout","provider":"payment_sandbox_webhook","method":"POST","endpoint":"https://sandbox.payments.example/v1/payouts","allowed_currencies":["EUR"],"max_amount_cents":0,"allowed_fields":["amount_cents","currency","recipient_id","reference"],"denied_capabilities":["delete","infrastructure","refund_override","wire_unbounded"]}"#.as_slice(),
            br#"{"role":"payout_agent","service_account_id":"payout","provider":"payment_sandbox_webhook","method":"POST","endpoint":"https://sandbox.payments.example/v1/payouts","allowed_currencies":["eur"],"max_amount_cents":100,"allowed_fields":["amount_cents","currency","recipient_id","reference"],"denied_capabilities":["delete","infrastructure","refund_override","wire_unbounded"]}"#.as_slice(),
            br#"{"role":"payout_agent","service_account_id":"payout","provider":"payment_sandbox_webhook","method":"POST","endpoint":"https://sandbox.payments.example/v1/payouts","allowed_currencies":["EUR"],"max_amount_cents":100,"allowed_fields":["amount_cents","currency","recipient_id","reference"],"denied_capabilities":["delete"]}"#.as_slice(),
        ];
        for bytes in invalid {
            assert!(matches!(
                WebhookSandboxPolicy::load(bytes),
                Err(IpcError::Malformed | IpcError::TargetDenied)
            ));
        }
    }

    #[test]
    fn webhook_denies_over_cap_disallowed_currency_and_wrong_target_before_io() {
        let _guard = crate::apoptosis::test_serial();
        crate::apoptosis::reset_coordinator_for_tests();
        let p = policy();
        let endpoint = p.endpoint().to_string();
        let http = HttpPayloadTransport::new(Duration::from_secs(2)).unwrap();
        let mut transport =
            WebhookSandboxTransport::new(http, p, &mut b"sandbox-fixture-token".to_vec()).unwrap();

        let over_cap = br#"{"tool":"payout_agent","params":{"amount_cents":100001,"currency":"EUR","recipient_id":"acct_1","reference":"inv-1"}}"#;
        let bad_curr = br#"{"tool":"payout_agent","params":{"amount_cents":500,"currency":"GBP","recipient_id":"acct_1","reference":"inv-1"}}"#;
        let bad_rec = br#"{"tool":"payout_agent","params":{"amount_cents":500,"currency":"EUR","recipient_id":"bad id!","reference":"inv-1"}}"#;
        for payload in [over_cap.as_slice(), bad_curr.as_slice(), bad_rec.as_slice()] {
            let hash = sha256_hex(payload);
            let call = AuthorizedCall {
                target_endpoint: &endpoint,
                payload_hash: &hash,
                binding_digest_hex: "fixture",
                call_nonce: 1,
                issued_at_unix_ms: 1,
                idempotency_key: "payout-deny",
                nexus_signature: "fixture",
            };
            assert!(matches!(
                transport.dispatch_payload(&call, payload),
                Err(BrokerError::Transport(_))
            ));
        }
        let valid = br#"{"tool":"payout_agent","params":{"amount_cents":500,"currency":"EUR","recipient_id":"acct_1","reference":"inv-1"}}"#;
        let hash = sha256_hex(valid);
        let wrong_target = AuthorizedCall {
            target_endpoint: "https://evil.example/v1/payouts",
            payload_hash: &hash,
            binding_digest_hex: "fixture",
            call_nonce: 2,
            issued_at_unix_ms: 1,
            idempotency_key: "payout-target",
            nexus_signature: "fixture",
        };
        assert!(matches!(
            transport.dispatch_payload(&wrong_target, valid),
            Err(BrokerError::Transport("provider target denied"))
        ));
    }

    #[test]
    fn verified_tls_webhook_accepts_201_returns_inconclusive_on_503_and_drains_apoptosis() {
        let _guard = crate::apoptosis::test_serial();
        crate::apoptosis::reset_coordinator_for_tests();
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
        let (accepted_tx, accepted_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let expected_body =
            br#"{"amount_cents":2500,"currency":"EUR","recipient_id":"acct_42","reference":"ref-1"}"#;
        let worker = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
                    let mut calls = 0usize;
                    for mode in ["ok", "err503", "drain"] {
                        let (socket, _) =
                            tokio::time::timeout(Duration::from_secs(8), listener.accept())
                                .await
                                .unwrap()
                                .unwrap();
                        let mut stream = acceptor.accept(socket).await.unwrap();
                        let mut bytes = Vec::new();
                        loop {
                            let mut part = [0; 1024];
                            let n =
                                tokio::time::timeout(Duration::from_secs(5), stream.read(&mut part))
                                    .await
                                    .unwrap()
                                    .unwrap();
                            assert!(n > 0);
                            bytes.extend_from_slice(&part[..n]);
                            assert!(bytes.len() < 8192);
                            if bytes.ends_with(expected_body) {
                                break;
                            }
                        }
                        let text = std::str::from_utf8(&bytes).unwrap().to_ascii_lowercase();
                        assert!(text.starts_with("post /v1/payouts http/1.1"));
                        assert!(text.contains("authorization: bearer sandbox-fixture"));
                        assert!(text.contains("idempotency-key: "));
                        calls += 1;
                        match mode {
                            "ok" => {
                                let body = br#"{"payout_id":"po_123","status":"accepted"}"#;
                                let header = format!(
                                    "HTTP/1.1 201 Created\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    body.len()
                                );
                                stream.write_all(header.as_bytes()).await.unwrap();
                                stream.write_all(body).await.unwrap();
                            }
                            "err503" => {
                                stream
                                    .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                    .await
                                    .unwrap();
                            }
                            _ => {
                                accepted_tx.send(()).unwrap();
                                release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                            }
                        }
                        let _ = stream.flush().await;
                    }
                    calls
                })
        });

        let p = policy();
        let endpoint = p.endpoint().to_string();
        let mut transport =
            WebhookSandboxTransport::new(http, p, &mut b"sandbox-fixture".to_vec()).unwrap();
        transport.test_endpoint = Some(format!("https://localhost:{port}/v1/payouts"));
        let payload = br#"{"tool":"payout_agent","params":{"amount_cents":2500,"currency":"EUR","recipient_id":"acct_42","reference":"ref-1"}}"#;
        let hash = sha256_hex(payload);

        let call_ok = AuthorizedCall {
            target_endpoint: &endpoint,
            payload_hash: &hash,
            binding_digest_hex: "fixture",
            call_nonce: 1,
            issued_at_unix_ms: 1,
            idempotency_key: "payout-ok",
            nexus_signature: "fixture",
        };
        assert_eq!(
            transport
                .dispatch_payload(&call_ok, payload)
                .unwrap()
                .status,
            201
        );

        let call_503 = AuthorizedCall {
            target_endpoint: &endpoint,
            payload_hash: &hash,
            binding_digest_hex: "fixture",
            call_nonce: 2,
            issued_at_unix_ms: 1,
            idempotency_key: "payout-503",
            nexus_signature: "fixture",
        };
        assert!(matches!(
            transport.dispatch_payload(&call_503, payload),
            Err(BrokerError::Inconclusive)
        ));

        let pending = std::thread::spawn(move || {
            let call_drain = AuthorizedCall {
                target_endpoint: &endpoint,
                payload_hash: &hash,
                binding_digest_hex: "fixture",
                call_nonce: 3,
                issued_at_unix_ms: 1,
                idempotency_key: "payout-drain",
                nexus_signature: "fixture",
            };
            transport.dispatch_payload(&call_drain, payload)
        });
        accepted_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        crate::apoptosis::request_apoptosis().unwrap();
        assert!(
            crate::apoptosis::wait_apoptosis_complete(Duration::from_millis(20)).is_err(),
            "wipe must not complete while native webhook I/O is outstanding"
        );
        release_tx.send(()).unwrap();
        assert!(matches!(
            pending.join().unwrap(),
            Err(BrokerError::Inconclusive)
        ));
        assert_eq!(
            crate::apoptosis::wait_apoptosis_complete(Duration::from_secs(5)).unwrap(),
            crate::apoptosis::WipeStatus::Complete
        );
        assert_eq!(worker.join().unwrap(), 3);
    }
}
