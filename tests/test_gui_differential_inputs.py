"""The Studio must forward the second principal reference.

A principal-differential capability is unsatisfiable without TWO distinct
principal references.  The Studio's prepare handler read the first credential
reference but silently dropped ``second_principal_reference``, so every
differential prepared through the GUI blocked at "the capability needs the
operator's input for: second_principal_reference" even when the operator
supplied it.

This test drives the real handler with a persisted program and a fake scope
source, and captures the ``target_inputs`` handed to the real preparation
service.  No network, no credential resolution, no target contact.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from agent import campaign_preparation as cp
from bugbounty.gui.api import GuiApi


def _program_record() -> dict:
    return {
        "program_id": "1078",
        "name": "Booking.com",
        "platform": "hackerone",
        "status": "active",
        "reward": {"currency": "USD", "has_bounty": True},
        "url": "https://hackerone.com/bookingcom",
        "last_reviewed": "2026-12-04T00:00:00+00:00",
        "notes": "fixture",
        "restrictions": [],
        "scope": {
            "program_id": "1078",
            "semantics_version": 2,
            "source": "fixture",
            "in_scope": [{"value": "account.booking.com",
                          "asset_type": "url",
                          "authoritative_value": "",
                          "description": ""}],
            "out_of_scope": [],
            "allowed_types": [],
            "restrictions": [],
            "testing_limitations": [],
            "last_validated": "2026-12-04T00:00:00+00:00",
            "notes": "fixture",
        },
    }


def _evidence() -> cp.ScopeEvidence:
    return cp.ScopeEvidence(
        program_id="1078", handle="bookingcom", team="Booking.com",
        offers_bounties=True, retrieved_utc="2026-12-04T00:00:00+00:00",
        source="fixture", assets=(cp.AssetEvidence(
            asset="account.booking.com", asset_type="URL",
            eligible_for_bounty=True, instruction=""),),
        complete=True)


def test_the_studio_forwards_the_second_principal_reference(tmp_path,
                                                            monkeypatch):
    programs = tmp_path / "programs"
    programs.mkdir()
    (programs / "1078.json").write_text(
        json.dumps(_program_record()), encoding="utf-8")

    api = object.__new__(GuiApi)
    api.b = SimpleNamespace(
        programs_dir=programs, data_dir=tmp_path,
        scope_source=SimpleNamespace(fetch=lambda handle: _evidence()))

    captured = {}

    def fake_prepare(**kwargs):
        captured.update(kwargs)
        raise RuntimeError("stop after capture")

    monkeypatch.setattr(cp, "prepare_campaign", fake_prepare)
    body = {
        "program_id": "1078",
        "capability_id": "controlled_principal_differential_observation",
        "hostname": "account.booking.com",
        "target_path": "/",
        "credential_reference": "credential-ref-booking-principal-a",
        "second_principal_reference": "credential-ref-booking-principal-b",
    }
    with pytest.raises(RuntimeError):
        api._prepare_campaign(body)

    assert captured["target_inputs"]["second_principal_reference"] == \
        "credential-ref-booking-principal-b"
    assert captured["credential_reference"] == \
        "credential-ref-booking-principal-a"
    assert captured["target_inputs"]["hostname"] == "account.booking.com"
