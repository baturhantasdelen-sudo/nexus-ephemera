# Design Partner Pilot Kit

Entry point: product_contract.md. Release candidate; not a production certificate.

## Scope and ownership

Start with one design partner, one tenant, one agent, one private sandbox GitHub
repository and issue creation only. No payments or production destructive writes.
Name the customer owner, operator, security reviewer and rollback decision maker.
Agree the provider token's least privileges, allowed repo, data classification,
retention and deletion process before provisioning. Never put real title/body,
tokens, Redis passwords or plaintext hashes into the evidence bundle.

## Architecture and installation

1. Verify source tag, commit, archive provenance and digest. Install versioned
   binaries using distribution.md; never pipe an unauthenticated download to a shell.
2. Provision a private service account/directory (0700 directory, 0600 secrets;
   native protected Windows DACL). Use the native --init-package/--seal/--check.
3. Deploy the agent in a sandbox: expose IPC only, no broker secret/config mounts,
   no ptrace capability, and controlled provider egress. Same-user IPC requires
   deliberate sandbox design; different UID is not accepted by the current protocol.
   Both sides must also have compatible PID/user namespaces: a peer outside a
   Linux PID namespace may appear as PID 0 and is deliberately rejected. Do not
   weaken peer checks to make a generic container deployment work. Options to
   validate are a host broker with a mount/LSM/seccomp-isolated agent in a compatible
   PID namespace, or two filesystem-isolated processes sharing one PRIVATE (not
   host) PID/user namespace. Deny process-memory and /proc/root escape paths.
   Use a separate private socket directory, not the package/secret directory, as
   the shared mount. Neither pattern is customer-certified by these templates.
4. Configure production enterprise admission and GitHubTransport per
   production_execution.md. Use a sandbox-only scoped provider token. Keep the
   current parameter length limits; do not silently enlarge production requests.
5. Explicitly provision a new durable Redis namespace ONCE; share it across
   replicas. Use a distinct audit stream per daemon. Never bootstrap after loss.
6. Issue short-lived tenant authorization to the agent, not the provider key.
   Execute through TenantClient.execute_payload, never hash-only reference mode.

## Acceptance evidence

Copy pilot/acceptance.template.json into a PRIVATE evidence directory. Set the
full source commit. Gates start pending. For each gate retain a sanitized review
artifact with exact source/binary identity, platform, topology, timestamp,
reviewer, workload, expected result and observed result. Set reviewed_pass only
after review and enter its SHA-256. Run:

Failed/pending gates may retain hashed failure evidence; they still block acceptance.


    python scripts/pilot_gate.py /private/evidence/acceptance.json --expected-commit FULL_SHA

Exit 0 means attachments and decisions are complete, NOT that the tool has
performed an audit or authenticated a reviewer. Exit 1 means pending/failed;
exit 2 means invalid/missing/modified evidence. Customer acceptance and independent
review may not be replaced with CI logs. No automatic production promotion exists.

## Required drills

* Negative route/method/repo/body/tenant/token tests: denied, provider count zero.
* Concurrent same-key requests, accepted-but-response-lost, daemon crash and restart:
  no automatic second dispatch. Preserve the same Redis generation and fences.
* Redis unavailability, AOF restart, chosen real failover topology, network partition
  and backup restore. Record data-loss assumptions; AOF alone is not HA consensus.
* Audit failure before and after dispatch, full ledger/disk, rewrite/truncation,
  independent checkpoint verification and safe stream rollover across restart.
* Actual credential revocation and rotation, token expiry, agent secret-file and
  process-read denial; collect sanitized evidence without dumping real secrets.
* SIGTERM shutdown, provider deadline, capacity shedding and operator reconciliation.
* Upgrade and rollback without changing claim namespace or erasing uncertainty.

## Measurements and business decision

Agree workload and acceptance thresholds before testing: p50/p95/p99 latency,
throughput, concurrency, CPU/RSS/locked bytes, capacity denials, uncertainty age,
reconciliation time, audit anchoring delay, installation and recovery time.
Compare with the same unbrokered baseline. Include integration/operations and
infrastructure cost. Do not infer ROI from test counts or modelled incidents.

Progression: scope/security agreement → clean install → controlled sandbox calls
→ failure/load drills → operator-led recovery → customer review → limited rollout.
Production promotion requires customer sign-off and completion of every acceptance gate.

## Two-week design partner pilot structure

Scope: **1 tenant, 1 agent, 1 private sandbox repository** (GitHub issue creation
only, or optional second sandbox payout webhook policy at
[pilot_payment_sandbox.json](../policies/pilot_payment_sandbox.json)). No
production customer funds or destructive writes.

| Window | Milestone | Required evidence |
| --- | --- | --- |
| Days 1–2 | Scope, threat-boundary review, owner naming (owner, operator, security reviewer, rollback authority), sandbox credentials & least-privilege policy | Signed scope note; reviewed [external_audit_scope.md](external_audit_scope.md) and [sandbox-reference-architecture.md](sandbox-reference-architecture.md) |
| Days 3–4 | Clean install from verified digest/provenance, private package `--init-package`/`--seal`/`--check`, dedicated Redis (`AOF always`, `noeviction`) provisioned once, remote anchor wired per [audit_anchoring_runbook.md](audit_anchoring_runbook.md) | `bootstrap` & `--check` logs, `source-sha256.json`, initial `records=0` remote anchor receipt |
| Days 5–7 | Controlled sandbox execution via `TenantClient.execute_payload` plus negative route/method/payload/token/tenant tests | Zero provider calls on denied inputs; positive receipts with valid `seal_report` |
| Days 8–10 | Failure & load drills: concurrent same-key race, lost ACK, daemon crash/restart, Redis AOF restart (`seed → restart → verify`), audit sink outage, credential revocation | Sanitized drill logs + latency/throughput compared against [benchmarks-rc2.md](../outputs/antigravity/benchmarks-rc2.md) |
| Days 11–12 | Operator-led reconciliation of `Inconclusive`/`Pending` records, safe audit stream rollover, upgrade & rollback without changing Redis claim namespace | Read-only `nexus-operator inspect` outputs, rollover anchor link, MTTR measurement |
| Days 13–14 | Customer security review, evidence bundle hash check (`scripts/pilot_gate.py`), go/no-go decision | Completed private `acceptance.json` with exit `0` and named reviewer sign-off |

## Measurable success criteria

| Metric | Target threshold (pilot exit) | Measurement source |
| --- | --- | --- |
| Policy / negative-case denial accuracy | `100%` denied; `0` unintended provider dispatches | Negative test drill log + provider counter |
| Duplicate dispatch under timeout / crash / Redis restart | `0` observed duplicate POSTs for same idempotency key | `enterprise_live` + `seed → restart → verify` + provider logs |
| `Inconclusive` re-dispatch safety | `0` automatic retries of `Pending`/`Inconclusive` keys | Operator reconciliation log |
| Overhead vs unbrokered baseline | Agreed pre-pilot p50/p95/p99 budget (baseline reference in [benchmarks-rc2.md](../outputs/antigravity/benchmarks-rc2.md)) | Target-host load drill |
| Audit chain & remote anchor integrity | `100%` checkpoints match independent remote anchor; tamper drill rejected | `verify_export` + WORM `AuditAnchorReceipt` |
| Secret isolation | `0` provider tokens in agent env, IPC frames, logs, or evidence bundle; `ptrace`/secret-mount denial verified | Agent container inspection + sanitized evidence review |
| Operator reconciliation & rollback MTTR | Completed within pre-agreed pilot SLA window without wiping claim namespace | Drill timestamps |

## Post-pilot commercialization path (GitHub Marketplace)

**GitHub Marketplace publication is explicitly a post-pilot stage**, not part of
`0.3.0-rc.2`. Before listing on GitHub Marketplace, all of the following gates
must be closed on a single release commit SHA:

1. Successful completion and customer sign-off of the 2-week design partner pilot
   (`scripts/pilot_gate.py` exit `0` on private evidence bundle).
2. Independent external security review closure based on [external_audit_scope.md](external_audit_scope.md).
3. Green same-SHA three-platform CI (`ubuntu-latest`, `macos-latest`, `windows-latest`)
   and real Redis job, plus signed provenance and platform code signing/notarization as required.
4. Production remote WORM/transparency-log anchor deployment and verified failover/backup runbook.
