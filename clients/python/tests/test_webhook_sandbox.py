"""Unit tests for the payment payout webhook sandbox Python helper."""

from __future__ import annotations

import json

import pytest

from nexus_ephemera.adapters import WebhookSandboxPolicy
from nexus_ephemera.errors import Malformed, TargetDenied


def test_webhook_sandbox_policy_loads_manifest_and_builds_payload() -> None:
    policy = WebhookSandboxPolicy.load()
    assert policy.service_account_id == "payout"
    assert policy.endpoint == "https://sandbox.payments.example/v1/payouts"
    assert policy.max_amount_cents == 100000

    raw = policy.build_payout_payload(
        amount_cents=2500,
        currency="EUR",
        recipient_id="acct_42",
        reference="inv-2026-001",
    )
    decoded = json.loads(raw.decode("utf-8"))
    assert decoded == {
        "tool": "payout_agent",
        "params": {
            "amount_cents": 2500,
            "currency": "EUR",
            "recipient_id": "acct_42",
            "reference": "inv-2026-001",
        },
    }


def test_webhook_sandbox_rejects_over_cap_bad_currency_and_bad_target() -> None:
    policy = WebhookSandboxPolicy.load()
    with pytest.raises(Malformed):
        policy.build_payout_payload(
            amount_cents=100001,
            currency="EUR",
            recipient_id="acct_42",
            reference="inv-1",
        )
    with pytest.raises(Malformed):
        policy.build_payout_payload(
            amount_cents=0,
            currency="EUR",
            recipient_id="acct_42",
            reference="inv-1",
        )
    with pytest.raises(TargetDenied):
        policy.build_payout_payload(
            amount_cents=100,
            currency="GBP",
            recipient_id="acct_42",
            reference="inv-1",
        )
    with pytest.raises(Malformed):
        policy.build_payout_payload(
            amount_cents=100,
            currency="EUR",
            recipient_id="bad id!",
            reference="inv-1",
        )
    with pytest.raises(TargetDenied):
        policy.authorize_target("https://evil.example/v1/payouts")
