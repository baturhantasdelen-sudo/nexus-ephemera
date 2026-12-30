# Sandbox Reference Architecture — `0.3.0-rc.2`

This document defines the reference isolation topology for running `nexus-daemon` alongside an untrusted or semi-trusted agent process. These manifests are **reference templates**, not a customer-certified deployment. Every target environment must verify AppArmor/SELinux profiles, kernel `hidepid`, egress rules, and live `ptrace`-denial drills independently.

## Reference manifests

| Manifest | Purpose |
| --- | --- |
| [k8s-broker-agent-pod.yaml](../deploy/sandbox/k8s-broker-agent-pod.yaml) | Kubernetes two-container Pod with private PID namespace (`hostPID: false`), non-root UID `10001`, read-only rootfs, dropped capabilities, and strict volume separation |
| [k8s-networkpolicy.yaml](../deploy/sandbox/k8s-networkpolicy.yaml) | Default-deny ingress/egress plus broker-only egress placeholders for DNS, Redis TLS (`6379`), and allowlisted HTTPS (`443`) |
| [docker-compose.sandbox.yml](../deploy/sandbox/docker-compose.sandbox.yml) | Local hardened Docker Compose equivalent with an `internal: true` IPC-only network for the agent and a separate egress network for the broker |

## Trust boundaries

```mermaid
flowchart LR
    subgraph Host["Host / Node (outside pod PID/IPC/net namespaces)"]
        subgraph Pod["Private Sandbox Pod (hostPID=false, UID/GID 10001)"]
            subgraph Agent["agent container"]
                A["Agent SDK (TenantClient.execute_payload)"]
            end
            subgraph SharedIPC["Shared emptyDir / volume (/run/nexus-ipc)"]
                S["nexus-ephemera.sock (mode 0600)"]
            end
            subgraph Broker["nexus-daemon container"]
                B["nexus-daemon (mlock, PR_SET_DUMPABLE=0)"]
                M["Secrets / Config / Package / Audit (broker-only)"]
            end
        end
    end
    A -->|"IPC only (no token)"| S
    S -->|"SO_PEERCRED UID=10001, PID>0"| B
    M --- B
    B -->|"TLS (6379)"| Redis["Durable Redis (AOF always, noeviction)"]
    B -->|"HTTPS (443, allowlist)"| Provider["Provider API / Sandbox Webhook"]
```

## Isolation matrix

| Control | `nexus-daemon` | `agent` | Notes |
| --- | --- | --- | --- |
| Host PID / Network / IPC | `false` / `false` / `false` | `false` / `false` / `false` | Never enable `hostPID` |
| Shared private PID namespace | Pod-private (`shareProcessNamespace: true`) | Pod-private | Required so Linux `SO_PEERCRED` sees non-zero peer PID |
| UID / GID | `10001:10001` (`runAsNonRoot: true`) | `10001:10001` (`runAsNonRoot: true`) | Current IPC protocol rejects differing UIDs |
| Linux capabilities | `drop: ["ALL"]` | `drop: ["ALL"]` | Never add `SYS_PTRACE` or `privileged: true` |
| `allowPrivilegeEscalation` | `false` | `false` | Enforced via `no-new-privileges` |
| `readOnlyRootFilesystem` | `true` | `true` | Runtime state limited to explicit mounts |
| Seccomp profile | `RuntimeDefault` | `RuntimeDefault` | Strengthen with custom profile in pilot |
| IPC socket mount | `/run/nexus-ipc` | `/run/nexus-ipc` | Dedicated directory, **never** the secret/package directory |
| Broker secret / config / package / audit mounts | Mounted (read-only for secrets/config/package) | **NOT mounted** | Agent never receives provider tokens or signing keys |
| Network egress | DNS + Redis TLS + allowlisted HTTPS | **Denied** in Compose (`internal: true`); note Kubernetes shares pod network namespace | On K8s, enforce separate egress firewalling or sidecar/node proxy if untrusted agent code runs in the same pod |

## Why `shareProcessNamespace: true` (and its caveat)

1. `nexus-daemon` enforces `SO_PEERCRED` (Linux) / `LOCAL_PEEREID` (macOS) requiring a matching UID **and** a non-zero peer PID.
2. Two containers with separate PID namespaces connecting over a shared Unix socket can cause the peer PID to appear as `0`, which `nexus-daemon` deliberately rejects (`IdentityUnavailable`). Do **not** weaken `peer_is_authorized`.
3. Sharing one **pod-private** PID namespace (`shareProcessNamespace: true`, `hostPID: false`) satisfies `SO_PEERCRED` without exposing host processes.
4. **Residual same-UID risk:** Within a shared PID namespace and matching UID `10001`, container isolation relies on `PR_SET_DUMPABLE=0` (inside `nexus-daemon`), dropped `SYS_PTRACE`, `RuntimeDefault` seccomp, separate mount namespaces, and mandatory access control (AppArmor/SELinux). Remember: same-UID isolation is **not** a substitute for kernel/hypervisor separation against arbitrary code execution if your threat model requires stronger boundaries (e.g., gVisor, Kata Containers, or separate microVMs).

## What is verified locally vs what requires target-cluster drills

- **Verified locally in repository tests:**
  - Structural manifest invariants via [test_sandbox_manifests.py](../scripts/tests/test_sandbox_manifests.py) (`hostPID: false`, `drop: ["ALL"]`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, zero secret/config/audit mounts in `agent`, `NetworkPolicy` default-deny present).
  - Docker Compose schema validity via `docker compose -f deploy/sandbox/docker-compose.sandbox.yml config`.
- **Requires live customer/staging verification before pilot sign-off:**
  - `RLIMIT_MEMLOCK` ceiling (`64 MiB` = `67108864` bytes) under the target container runtime and cgroup configuration.
  - Real `ptrace` / `/proc/<daemon-pid>/mem` denial drill from the `agent` container.
  - Real `NetworkPolicy` enforcement (confirming `agent` cannot reach Redis or external provider directly).
  - Notice on Kubernetes pod networking: a Kubernetes `Pod` shares one network namespace across containers, so `k8s-networkpolicy.yaml` restricts **pod-level** egress (blocking arbitrary internet targets) but does not by itself prevent `agent` from reaching the broker's Redis CIDR directly. Enforce Redis ACLs/mTLS/private broker-side credentials and validate whether microVM/node-level separation is required for your threat model.
  - AppArmor/SELinux enforcement and read-only secret rotation drill.

## Kubernetes Pod Network Sharing & High-Security Isolation Prerequisite

Application or library code inside `nexus-daemon` **cannot** close container-to-container network sharing within a Kubernetes `Pod` (both containers share one network namespace). For high-security or multi-tenant deployments, the following controls are mandatory before production promotion and are tracked by the explicit **`pod_network_microvm_isolation`** gate in [pilot_gate.py](../scripts/pilot_gate.py) and [acceptance.template.json](../pilot/acceptance.template.json):

1. **Separate network tier:** Isolate broker egress (Redis TLS and allowlisted HTTPS providers) on a dedicated network/subnet or egress proxy tier unreachable directly from untrusted agent workloads (e.g., separate VM/node or sidecar proxy with strict mTLS identity).
2. **Enforced CNI `NetworkPolicy`:** Verify in the live cluster (not YAML inspection alone) that default-deny ingress/egress blocks direct agent connections to Redis (`6379`) and non-allowlisted internet destinations.
3. **Stronger kernel/hypervisor boundary:** Run untrusted agent code behind a sandboxing runtime (`gVisor`, `Firecracker`, `Kata Containers`, or dedicated microVM/VM) rather than relying solely on shared-kernel containers with matching UID `10001`.
4. **Auditable gate closure:** Keep `pod_network_microvm_isolation` set to `pending` until live cluster verification artifacts are reviewed and SHA-256 anchored in the private evidence bundle; `pilot_gate.py` blocks approval (exit `1`) while it remains pending or failed.
