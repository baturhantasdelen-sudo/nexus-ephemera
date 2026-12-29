"""Structural checks for sandbox reference Kubernetes and Compose manifests.

Uses only the Python standard library (matching the rest of scripts/tests).
These tests verify manifest security invariants; they do NOT certify live
cluster enforcement (AppArmor/SELinux/CNI NetworkPolicy/ptrace denial).
"""

from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SANDBOX_DIR = ROOT / "deploy" / "sandbox"


def _split_k8s_containers(pod_text: str) -> tuple[str, str]:
    marker_daemon = "    - name: nexus-daemon"
    marker_agent = "    - name: agent"
    marker_volumes = "\n  volumes:"
    start_daemon = pod_text.index(marker_daemon)
    start_agent = pod_text.index(marker_agent)
    end_agent = pod_text.index(marker_volumes, start_agent)
    return pod_text[start_daemon:start_agent], pod_text[start_agent:end_agent]


def _split_compose_services(compose_text: str) -> tuple[str, str]:
    start_daemon = compose_text.index("  nexus-daemon:")
    start_agent = compose_text.index("  agent:")
    end_agent = compose_text.index("\nvolumes:", start_agent)
    return compose_text[start_daemon:start_agent], compose_text[start_agent:end_agent]


class SandboxManifestTests(unittest.TestCase):
    def test_k8s_pod_isolates_agent_from_broker_secrets_and_host_namespaces(self) -> None:
        text = (SANDBOX_DIR / "k8s-broker-agent-pod.yaml").read_text(encoding="utf-8")
        for required in (
            "automountServiceAccountToken: false",
            "shareProcessNamespace: true",
            "hostPID: false",
            "hostNetwork: false",
            "hostIPC: false",
            "runAsNonRoot: true",
            "type: RuntimeDefault",
        ):
            self.assertIn(required, text)
        self.assertNotIn("SYS_PTRACE", text.replace("# Do not grant SYS_PTRACE or privileged mode.", ""))
        self.assertNotIn("privileged: true", text)

        daemon_block, agent_block = _split_k8s_containers(text)
        for container in (daemon_block, agent_block):
            self.assertIn("allowPrivilegeEscalation: false", container)
            self.assertIn("readOnlyRootFilesystem: true", container)
            self.assertIn("- ALL", container)
            self.assertIn("/run/nexus-ipc", container)

        # Broker owns secrets, config, package, and audit mounts.
        for broker_only in ("broker-secrets", "broker-config", "broker-package", "broker-audit"):
            self.assertIn(broker_only, daemon_block)
            self.assertNotIn(broker_only, agent_block)

    def test_k8s_networkpolicy_defines_default_deny_and_broker_egress(self) -> None:
        text = (SANDBOX_DIR / "k8s-networkpolicy.yaml").read_text(encoding="utf-8")
        self.assertIn("kind: NetworkPolicy", text)
        self.assertIn("name: nexus-sandbox-default-deny", text)
        self.assertIn("podSelector: {}", text)
        self.assertIn("- Ingress", text)
        self.assertIn("- Egress", text)
        self.assertIn("port: 6379", text)
        self.assertIn("port: 443", text)

    def test_compose_sandbox_separates_agent_network_and_secret_mounts(self) -> None:
        text = (SANDBOX_DIR / "docker-compose.sandbox.yml").read_text(encoding="utf-8")
        self.assertIn("internal: true", text)
        self.assertNotIn("privileged: true", text)
        self.assertNotIn("SYS_PTRACE", text)

        daemon_block, agent_block = _split_compose_services(text)
        for service in (daemon_block, agent_block):
            self.assertIn("read_only: true", service)
            self.assertIn("no-new-privileges:true", service)
            self.assertIn("- ALL", service)
            self.assertIn("nexus_ipc:/run/nexus-ipc", service)

        self.assertIn("broker_egress", daemon_block)
        self.assertNotIn("broker_egress", agent_block)
        for broker_only in ("sample-config", "sample-secrets", "sample-package", "nexus_audit"):
            self.assertIn(broker_only, daemon_block)
            self.assertNotIn(broker_only, agent_block)
        self.assertIn('pid: "service:nexus-daemon"', agent_block)


if __name__ == "__main__":
    unittest.main()
