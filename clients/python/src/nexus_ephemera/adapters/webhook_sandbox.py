"""Payment payout webhook sandbox policy and payload helper.

The agent NEVER holds the provider bearer token. It validates and builds a
canonical bound payload for ``TenantClient.execute_payload``. Server-side
policy checks in ``nexus-daemon`` remain authoritative.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from ..errors import Malformed, TargetDenied
from ..framing import load_json_object

_POLICY_PATH = (
    Path(__file__).resolve().parents[5] / "policies" / "pilot_payment_sandbox.json"
)
_MAX_POLICY_AMOUNT_CENTS = 1_000_000_000
_EXPECTED_FIELDS = ("amount_cents", "currency", "recipient_id", "reference")
_EXPECTED_DENIED = (
    "delete",
    "infrastructure",
    "refund_override",
    "wire_unbounded",
)
_RECIPIENT_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_CURRENCY_RE = re.compile(r"^[A-Z]{3}$")


@dataclass(frozen=True)
class WebhookSandboxPolicy:
    service_account_id: str
    endpoint: str
    allowed_currencies: frozenset[str]
    max_amount_cents: int

    @classmethod
    def load(cls, raw: bytes | None = None) -> WebhookSandboxPolicy:
        data = raw if raw is not None else _POLICY_PATH.read_bytes()
        if not data or len(data) > 65536:
            raise Malformed()
        payload = load_json_object(bytearray(data))
        if not isinstance(payload, dict) or set(payload) != {
            "role",
            "service_account_id",
            "provider",
            "method",
            "endpoint",
            "allowed_currencies",
            "max_amount_cents",
            "allowed_fields",
            "denied_capabilities",
        }:
            raise Malformed()
        if (
            payload.get("role") != "payout_agent"
            or payload.get("service_account_id") != "payout"
            or payload.get("provider") != "payment_sandbox_webhook"
            or payload.get("method") != "POST"
        ):
            raise Malformed()
        endpoint = payload.get("endpoint")
        currencies = payload.get("allowed_currencies")
        max_amount = payload.get("max_amount_cents")
        fields = payload.get("allowed_fields")
        denied = payload.get("denied_capabilities")
        if not isinstance(endpoint, str) or not endpoint.startswith("https://"):
            raise Malformed()
        if any(ch in endpoint for ch in ("@", "?", "#", "%", "\\")) or "//" in endpoint[8:]:
            raise Malformed()
        if isinstance(max_amount, bool) or not isinstance(max_amount, int):
            raise Malformed()
        if max_amount <= 0 or max_amount > _MAX_POLICY_AMOUNT_CENTS:
            raise Malformed()
        if not isinstance(currencies, list) or not (1 <= len(currencies) <= 16):
            raise Malformed()
        seen: set[str] = set()
        for code in currencies:
            if not isinstance(code, str) or not _CURRENCY_RE.fullmatch(code) or code in seen:
                raise Malformed()
            seen.add(code)
        if not isinstance(fields, list) or not all(isinstance(v, str) for v in fields):
            raise Malformed()
        if tuple(sorted(fields)) != _EXPECTED_FIELDS:
            raise Malformed()
        if not isinstance(denied, list) or not all(isinstance(v, str) for v in denied):
            raise Malformed()
        if tuple(sorted(denied)) != _EXPECTED_DENIED:
            raise Malformed()
        return cls(
            service_account_id="payout",
            endpoint=endpoint,
            allowed_currencies=frozenset(seen),
            max_amount_cents=max_amount,
        )

    def authorize_target(self, endpoint: str) -> None:
        if endpoint != self.endpoint:
            raise TargetDenied()

    def build_payout_payload(
        self,
        *,
        amount_cents: int,
        currency: str,
        recipient_id: str,
        reference: str,
    ) -> bytes:
        """Build the canonical JSON payload for ``TenantClient.execute_payload``."""

        if isinstance(amount_cents, bool) or not isinstance(amount_cents, int):
            raise Malformed()
        if amount_cents <= 0 or amount_cents > self.max_amount_cents:
            raise Malformed()
        if currency not in self.allowed_currencies:
            raise TargetDenied()
        if not _RECIPIENT_RE.fullmatch(recipient_id):
            raise Malformed()
        if not reference or len(reference.encode("utf-8")) > 256:
            raise Malformed()
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in reference):
            raise Malformed()
        body = {
            "tool": "payout_agent",
            "params": {
                "amount_cents": amount_cents,
                "currency": currency,
                "recipient_id": recipient_id,
                "reference": reference,
            },
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
            "utf-8"
        )
