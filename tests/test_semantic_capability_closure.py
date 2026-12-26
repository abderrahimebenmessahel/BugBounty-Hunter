"""Semantic capability closure tests (master task sections 5, 6 and 9).

Covers the three production edges this pass wired:

* ``--derive-recorded-structure`` makes the ``request_representation`` producer
  production-reachable, while the historical replay contract stays
  byte-identical when the flag is absent.
* ``derive_evidence_inventory`` counts what is actually retained on disk, so
  the thirteen capability classes are rated against real evidence instead of an
  empty inventory.
* The retention/admission stores stay disjoint: an ObservedLinkSet never
  becomes a trusted semantic without the independent admission boundary.

Every refusal must fail closed.  No test touches the network.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from agent.research_intelligence_core import correlate_semantic
from agent.semantic_capability_decision import (
    EvidenceInventory, build_capability_decision, derive_evidence_inventory,
    _duplicate_keys_in_url,
)
from agent.trusted_semantic_producers import (
    ProducerRefusal, derive_recorded_structure,
)
from tests.test_master_activation import (
    admit_external, chain as chain_fixture, cli_args, run_boundary,
    run_boundary_process,
)
from tests.test_observed_link_research import PROGRAM

REPO_ROOT = Path(__file__).resolve().parent.parent

chain = chain_fixture


# ------------------------------------------------------- request_representation


def test_recorded_structure_flag_off_preserves_historical_replay(chain):
    """The default derivation is byte-identical, in-process and fresh-process."""
    # No evidence repository and no new flag: exactly the historical contract.
    args = cli_args(chain)
    in_process = run_boundary(args)
    assert in_process[0] == 0, in_process[2]
    assert "capability_decision" not in json.loads(in_process[1])
    assert in_process[1] == run_boundary(args)[1]
    fresh = run_boundary_process(args)
    assert fresh[0] == 0 and fresh[1] == in_process[1], fresh[2]

    # Supplying the repository without the new flag derives only the semantic
    # artifacts the historical contract already derived; the structural
    # producer still contributes nothing and no decision is computed.
    _decision, repo, _record = admit_external(chain, chain["tmp_path"] / "repo_off")
    off_args = cli_args(chain, evidence_repository=str(repo.directory))
    off = run_boundary(off_args)
    assert off[0] == 0, off[2]
    assert off[1] == run_boundary(off_args)[1]
    assert off[1] == run_boundary_process(off_args)[1]
    assert "capability_decision" not in json.loads(off[1])


def test_recorded_structure_flag_on_projects_request_representation(chain):
    """The opt-in flag makes the existing producer production-reachable."""
    _decision, repo, _record = admit_external(chain, chain["tmp_path"] / "repo_on")
    off = json.loads(run_boundary(
        cli_args(chain, evidence_repository=str(repo.directory)))[1])
    on = json.loads(run_boundary(
        cli_args(chain, evidence_repository=str(repo.directory),
                 derive_recorded_structure=True))[1])

    # The flag is the only difference between the two derivations, and it
    # changed the surface: the structural producer fired.
    assert on["boundary"]["surface_id"] != off["boundary"]["surface_id"]
    assert on["boundary"]["surface_id"].startswith("surf-")
    assert on["semantic_artifact_ids"] == off["semantic_artifact_ids"]


def test_recorded_structure_flag_replays_byte_identically(chain):
    """An opt-in derivation is as deterministic as the historical one."""
    _decision, repo, _record = admit_external(chain, chain["tmp_path"] / "repo_rep")
    args = cli_args(chain, evidence_repository=str(repo.directory),
                    derive_recorded_structure=True)
    one = run_boundary_process(args)
    two = run_boundary_process(args)
    assert one[0] == two[0] == 0, (one[2], two[2])
    assert one[1] == two[1]


def test_recorded_structure_flag_manufactures_no_correlation(chain):
    """A structural node is honest: it completes no pattern by existing."""
    from agent.offline_research_presentation import ActiveContext
    from agent.passive_observation_inventory import build_passive_summary
    from agent.semantic_evidence_binding import build_semantic_surface
    from tests.test_observed_link_research import context

    _decision, repo, _record = admit_external(chain, chain["tmp_path"] / "repo_corr")
    active = ActiveContext(chain["designation"], chain["snapshot"])
    summary = build_passive_summary(active_context=active,
                                    observed_link_store=chain["links"],
                                    sources=(context(),))
    plain = build_semantic_surface(active_context=active, summary=summary,
                                   semantic_artifacts=())
    recorded = derive_recorded_structure(
        repo.load_records(), active.snapshot.scope_fingerprint,
        active.snapshot.snapshot_id)
    with_flag = build_semantic_surface(active_context=active, summary=summary,
                                       semantic_artifacts=(),
                                       recorded_structure=recorded)

    assert len(recorded) == 1
    assert recorded[0].node_type == "request_representation"
    assert with_flag.surface_id != plain.surface_id
    # The structural projection adds a node but no trusted semantic, so no
    # pattern's requirement set is satisfied and correlation stays at zero.
    assert correlate_semantic(with_flag) == ()
    assert correlate_semantic(plain) == ()


def test_recorded_structure_refuses_foreign_scope(chain):
    """The producer fail-closes when a record is not pinned to the caller scope."""
    _decision, repo, _record = admit_external(chain, chain["tmp_path"] / "repo_scope")
    with pytest.raises(ValueError, match=ProducerRefusal.SCOPE_MISMATCH.value):
        derive_recorded_structure(repo.load_records(), "0" * 64, "snap-foreign")


def test_recorded_structure_refuses_a_foreign_program(chain):
    """A record belonging to another program is never projected."""
    _decision, repo, _record = admit_external(chain, chain["tmp_path"] / "repo_prog",
                                              program_id="foreign-program")
    with pytest.raises(ValueError):
        derive_recorded_structure(repo.load_records(),
                                  chain["snapshot"].scope_fingerprint,
                                  chain["snapshot"].snapshot_id)


# ------------------------------------------------------- capability decision


def test_derive_evidence_inventory_counts_real_retained_records(chain):
    """The decision layer now reads what is on disk instead of assuming empty."""
    _decision, repo, _record = admit_external(chain, chain["tmp_path"] / "repo_inv")
    inventory = derive_evidence_inventory(
        evidence_repository=str(repo.directory), program_id=PROGRAM,
        scope_fingerprint=chain["snapshot"].scope_fingerprint)
    assert inventory.admitted_external_records == 1
    assert inventory.baseline_behaviors_bound == 1
    assert inventory.declared_duplicate_bindings == 0
    assert inventory.live_authorized_operations_executed == 0


def test_capability_decision_flag_reports_inventory(chain):
    """The CLI rates the thirteen classes against the retained evidence."""
    _decision, repo, _record = admit_external(chain, chain["tmp_path"] / "repo_dec")
    code, out, err = run_boundary(cli_args(
        chain, evidence_repository=str(repo.directory), capability_decision=True))
    assert code == 0, err
    inventory = json.loads(out)["capability_decision"]
    assert inventory["admitted_external_records"] == 1
    assert inventory["baseline_behaviors_bound"] == 1
    # The structural projection is opt-in, so it counts zero without the flag.
    assert inventory["request_representations_derived"] == 0


def test_capability_decision_inventory_counts_the_structural_projection(chain):
    """The two flags together report the descriptors actually derived."""
    _decision, repo, _record = admit_external(chain, chain["tmp_path"] / "repo_both")
    code, out, err = run_boundary(cli_args(
        chain, evidence_repository=str(repo.directory),
        derive_recorded_structure=True, capability_decision=True))
    assert code == 0, err
    inventory = json.loads(out)["capability_decision"]
    assert inventory["admitted_external_records"] == 1
    assert inventory["request_representations_derived"] == 1


def test_derive_evidence_inventory_refuses_foreign_program(chain):
    """A repository pinned to another program is not counted for this one."""
    _decision, repo, _record = admit_external(chain, chain["tmp_path"] / "repo_foreign")
    inventory = derive_evidence_inventory(
        evidence_repository=str(repo.directory), program_id="foreign-program",
        scope_fingerprint=chain["snapshot"].scope_fingerprint)
    # replay_admitted_external_evidence refuses cross-program records; an empty
    # inventory is the honest result, never a promoted one.
    assert inventory.admitted_external_records == 0


@pytest.mark.parametrize("url,expected", [
    ("https://target.example/page?item=123", 0),
    ("https://target.example/latest?page=1&page=2", 1),
    ("https://target.example/?a=1&a=2&a=3", 1),
    ("https://target.example/", 0),
    ("https://target.example/?a=1&b=2", 0),
    ("https://target.example/?a=1&b=2&a=3", 1),
    ("not-a-url", 0),
    ("", 0),
])
def test_duplicate_keys_in_url_counts_only_true_repetition(url, expected):
    """A recurring key across different URLs is not a duplicate parameter."""
    assert _duplicate_keys_in_url(url) == expected


# ------------------------------------------------------- retention boundary


def test_empty_inventory_is_the_honest_default():
    """No retained evidence means zero everywhere; nothing is promoted."""
    counts = EvidenceInventory().to_dict()
    assert set(counts.values()) == {0}


def test_decision_record_is_deterministic_and_stops_without_authority():
    """Two identical inventories derive the same decision and request nothing."""
    one = build_capability_decision(EvidenceInventory())
    two = build_capability_decision(EvidenceInventory())
    assert one.decision_id == two.decision_id
    assert one.boundary == "STOP"
    assert one.authorization_implied is False
    assert one.requests_created == 0


def test_empty_recorded_structure_is_a_byte_identical_no_op(chain):
    """The historical replay contract: an empty projection changes nothing."""
    from agent.offline_research_presentation import ActiveContext
    from agent.passive_observation_inventory import build_passive_summary
    from agent.semantic_evidence_binding import (
        _bind_recorded_structure, build_semantic_surface,
    )
    from tests.test_observed_link_research import context

    active = ActiveContext(chain["designation"], chain["snapshot"])
    summary = build_passive_summary(active_context=active,
                                    observed_link_store=chain["links"],
                                    sources=(context(),))
    without = build_semantic_surface(active_context=active, summary=summary,
                                     semantic_artifacts=())
    with_empty = build_semantic_surface(active_context=active, summary=summary,
                                        semantic_artifacts=(),
                                        recorded_structure=())
    assert with_empty.surface_id == without.surface_id

    # The projection itself contributes nothing when given no descriptors, so
    # the request_representation_unavailable gap category is untouched.
    inventory = [{"observed_url": "https://alpha.test/first-observation"}]
    assert _bind_recorded_structure({"program_id": PROGRAM}, (), inventory) == ((), frozenset())


def test_real_pinned_surface_still_replays_under_both_flag_states():
    """Program 800's retained data derives deterministically either way.

    Reads only persisted local artifacts; no network.  The flag-off derivation
    must be byte-identical across processes (backward compatibility, section
    11) and the flag-on derivation must be byte-identical to itself.
    """
    source_id = ("res-req-spec4-recorded-evidence-passive-get-community-ui-com-"
                 "root-http_get_evidence_check-http_get_evidence_check")
    # The identity-rule migration of program 800's retained snapshot.  The
    # 2026-11-08 identity-digest rule (exclude ``last_validated``/``notes``
    # from a scope's fingerprint) reached the validators but not the records,
    # so EVERY retained snapshot in ``data/campaign/snapshots`` was refused:
    # this one had its ``scope_fingerprint`` migrated without its
    # ``snapshot_id`` (a content address) recomputed.  Repairing it in place
    # would re-key it and everything that pins it, so the record was
    # re-published append-only under a new id with a new operation binding
    # (``.migrate_snapshots.py``), and the original record was preserved.
    base = ["--snapshot-root", "data/campaign",
            "--observed-link-root", "data/spec4/observed_links",
            "--operation-id",
            "experiment-ui-community-passive-observation-c3-identity-v2",
            "--program-id", "800", "--platform", "hackerone",
            "--snapshot-id",
            "d6280ba4804b7f7a3b6874fe4db5c7f2a0dee21b95020893c81c48fdb69cd5bd",
            # The FULL fingerprint -- OperationBinding.designate validates a
            # complete lowercase SHA256 (agent/offline_snapshots._digest), so
            # the 16-char prefix this test used to carry was refused as an
            # invalid pin before any precondition ran.  It is the only
            # boundary CLI caller that ever passed a prefix.
            "--scope-fingerprint",
            "0fc1bf828cc0413083d9587e431f4115448101e9c726029e8702fdb6df4bf90f",
            "--source-result-id", source_id,
            "--source-result-digest", "ae6d8059e1d9b8e31f46699970267f9586e85c906d2d4c058d9acce75bb65fae",
            "--source-url", "https://community.ui.com/"]

    def derive(extra):
        proc = run_boundary_process(base + extra)
        assert proc[0] == 0, proc[2]
        return proc[1]

    off = derive([])
    on = derive(["--evidence-repository", "data/spec4/evidence_repository",
                 "--derive-recorded-structure"])
    assert derive([]) == off
    assert derive(["--evidence-repository", "data/spec4/evidence_repository",
                   "--derive-recorded-structure"]) == on
    assert json.loads(off)["boundary"]["surface_id"] != \
        json.loads(on)["boundary"]["surface_id"]


def test_cli_help_documents_both_flags():
    """The new opt-in flags are discoverable in the operator interface."""
    proc = subprocess.run([sys.executable, "-B", "-m", "agent.research_loop_boundary",
                           "--help"], cwd=str(REPO_ROOT),
                          capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    assert "--derive-recorded-structure" in proc.stdout
    assert "--capability-decision" in proc.stdout
