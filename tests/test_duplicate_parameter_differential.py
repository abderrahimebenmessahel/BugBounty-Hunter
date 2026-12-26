"""PHASE 10 focused tests for the controlled duplicate-parameter differential.

These pin the properties the operator task preserves explicitly:

* a single GET is never a vulnerability -- with any side of the pair missing the
  outcome is ``indeterminate``;
* the outcome vocabulary names the bound duplicate occurrence and nothing more;
* topic/document content is never compared, because temporal drift between two
  observations of the same URL is the measured confound (topic ids 249795 and
  249798 appear only in the later retained set, above the earlier set's
  maximum of 249732);
* a declaration contradicted by the differential is reported, never rewritten.
"""

import pytest

from agent.duplicate_parameter_differential import (
    DuplicateParameterDifferentialOutcome,
    PaginationSelfReference,
    assess_duplicate_parameter_differential,
    extract_pagination_self_reference,
)

SELF_PATH = "/latest"


def _ref(numbers, present=True):
    return PaginationSelfReference(page_numbers=tuple(numbers), present=present)


# ------------------------------------------- extraction is path-scoped

def test_01_only_hrefs_on_the_self_path_count():
    # The extractor is path-scoped: a paginated *different resource* linked from
    # the page cannot masquerade as the server's statement about this one.
    # Hostname isolation is not duplicated here -- it is enforced upstream by
    # the authorization scope gate that bounds which response is captured.
    hrefs = [
        "https://help.nextcloud.com/latest?page=2",
        "https://help.nextcloud.com/t/other/249798?page=9",   # different path
        "https://help.nextcloud.com/latest?page=4",
        "https://help.nextcloud.com/c/clients/desktop/30",    # no page number
    ]
    ref = extract_pagination_self_reference(hrefs, SELF_PATH)
    assert ref.present is True
    assert sorted(ref.page_numbers) == [2, 4]


def test_01b_bare_paths_are_accepted_too():
    ref = extract_pagination_self_reference(["/latest?page=3"], SELF_PATH)
    assert ref.present is True
    assert ref.page_numbers == (3,)


def test_02_bare_page_hrefs_carry_no_page_number():
    # The observation pipeline strips query values, so a bare ?page contributes
    # nothing -- this is exactly why retained evidence alone cannot decide.
    ref = extract_pagination_self_reference(
        ["https://help.nextcloud.com/latest?page", "https://help.nextcloud.com/latest"], SELF_PATH)
    assert ref.present is False
    assert ref.page_numbers == ()


def test_03_self_path_must_be_an_absolute_path():
    assert extract_pagination_self_reference(["/latest?page=1"], "latest").present is False
    assert extract_pagination_self_reference([], "").present is False


def test_04_effective_page_requires_one_distinct_self_referent():
    assert _ref([3]).effective_page() == 3
    assert _ref([3, 3]).effective_page() == 3
    assert _ref([1, 2]).effective_page() is None
    assert _ref([]).effective_page() is None


# ------------------------------------------- the preserved properties

def test_05_a_single_get_is_indeterminate():
    """The operator task: do not call a single GET a vulnerability.  With no
    baselines the comparator must refuse to guess."""
    res = assess_duplicate_parameter_differential(duplicate_self=_ref([2]))
    assert res.outcome is DuplicateParameterDifferentialOutcome.INDETERMINATE
    assert res.requires_human_review is True
    assert "incomplete" in res.reason
    # And a duplicate side with no self-referent at all is even weaker.
    bare = assess_duplicate_parameter_differential(
        duplicate_self=PaginationSelfReference())
    assert bare.outcome is DuplicateParameterDifferentialOutcome.INDETERMINATE
    assert "establishes nothing" in bare.reason


def test_06_one_baseline_missing_is_indeterminate():
    res = assess_duplicate_parameter_differential(
        duplicate_self=_ref([2]), baseline_first_self=_ref([1]))
    assert res.outcome is DuplicateParameterDifferentialOutcome.INDETERMINATE
    assert "incomplete" in res.reason


def test_07_a_duplicate_side_without_a_single_self_referent_is_indeterminate():
    res = assess_duplicate_parameter_differential(
        duplicate_self=_ref([1, 2]), baseline_first_self=_ref([1]),
        baseline_last_self=_ref([2]))
    assert res.outcome is DuplicateParameterDifferentialOutcome.INDETERMINATE


def test_08_identical_baselines_cannot_distinguish_occurrences():
    res = assess_duplicate_parameter_differential(
        duplicate_self=_ref([1]), baseline_first_self=_ref([1]),
        baseline_last_self=_ref([1]))
    assert res.outcome is DuplicateParameterDifferentialOutcome.INDETERMINATE
    assert "not distinguishable" in res.reason


def test_09_last_wins_is_measured_not_declared():
    res = assess_duplicate_parameter_differential(
        duplicate_self=_ref([2]), baseline_first_self=_ref([1]),
        baseline_last_self=_ref([2]))
    assert res.outcome is DuplicateParameterDifferentialOutcome.LAST_OCCURRENCE_EFFECTIVE
    assert res.duplicate_effective_page == 2
    assert res.baseline_first_page == 1
    assert res.baseline_last_page == 2


def test_10_first_wins_is_measured_not_declared():
    res = assess_duplicate_parameter_differential(
        duplicate_self=_ref([1]), baseline_first_self=_ref([1]),
        baseline_last_self=_ref([2]))
    assert res.outcome is DuplicateParameterDifferentialOutcome.FIRST_OCCURRENCE_EFFECTIVE


def test_11_neither_baseline_is_ambiguous_not_a_finding():
    res = assess_duplicate_parameter_differential(
        duplicate_self=_ref([7]), baseline_first_self=_ref([1]),
        baseline_last_self=_ref([2]))
    assert res.outcome is DuplicateParameterDifferentialOutcome.AMBIGUOUS_BINDING
    assert "neither baseline" in res.reason
    assert res.requires_human_review is True


def test_12_the_outcome_is_not_a_vulnerability_classification():
    res = assess_duplicate_parameter_differential(
        duplicate_self=_ref([2]), baseline_first_self=_ref([1]),
        baseline_last_self=_ref([2]))
    d = res.to_dict()
    assert "vulnerability" not in d["reason"]
    assert "vulnerability" in d["vocabulary_note"]  # the disclaimer itself


# ------------------------------------------- declaration handling

def test_13a_a_confirmed_declaration_is_marked_confirmed():
    res = assess_duplicate_parameter_differential(
        duplicate_self=_ref([2]), baseline_first_self=_ref([1]),
        baseline_last_self=_ref([2]), declared_bound_occurrence="last")
    assert res.declaration_agreement == "declaration_confirmed_by_differential"


def test_13b_a_contradicted_declaration_is_reported_not_rewritten():
    res = assess_duplicate_parameter_differential(
        duplicate_self=_ref([1]), baseline_first_self=_ref([1]),
        baseline_last_self=_ref([2]), declared_bound_occurrence="last")
    assert res.outcome is DuplicateParameterDifferentialOutcome.FIRST_OCCURRENCE_EFFECTIVE
    assert res.declaration_agreement == "declaration_contradicted_by_differential"
    # The comparator must expose no API that mutates a persisted declaration.
    import agent.duplicate_parameter_differential as mod
    assert not hasattr(mod, "update_declaration")
    assert not hasattr(mod, "rewrite_declaration")


def test_14_an_unrecognized_declaration_is_flagged_not_assumed():
    res = assess_duplicate_parameter_differential(
        duplicate_self=_ref([2]), baseline_first_self=_ref([1]),
        baseline_last_self=_ref([2]), declared_bound_occurrence="middle")
    assert res.declaration_agreement == "declared_occurrence_unrecognized"
    assert res.outcome is DuplicateParameterDifferentialOutcome.LAST_OCCURRENCE_EFFECTIVE


def test_15_no_declaration_still_measures_the_binding():
    res = assess_duplicate_parameter_differential(
        duplicate_self=_ref([2]), baseline_first_self=_ref([1]),
        baseline_last_self=_ref([2]))
    assert res.declared_bound_occurrence == ""
    assert res.declaration_agreement == ""


# ------------------------------------------- the temporal-drift confound

def test_16_content_is_never_an_input_to_the_comparator():
    """Two retained observations of the same duplicate URL differ in topic
    content purely because new topics were posted between the executions.
    The comparator's signature accepts no content, so that drift can never
    become a signal."""
    import inspect
    from agent import duplicate_parameter_differential as mod

    sig = inspect.signature(mod.assess_duplicate_parameter_differential)
    assert not any("content" in name for name in sig.parameters), (
        "the comparator must not accept document content as an input")
    # And it exposes no producer that turns an observation into a declaration.
    assert not hasattr(mod, "declare")
    assert not hasattr(mod, "derive_declaration")


# ------------------------------------------- real retained evidence

def test_17_the_retained_duplicate_observations_are_indeterminate_now():
    """Both retained observation sets of /latest?page=1&page=2 carry bare
    ?page hrefs (query values stripped by the pipeline), so neither can
    supply a self-referencing page number.  This is the mechanical reason the
    differential pair needs fresh authorized baseline requests rather than a
    comparison against the already-retained ones."""
    import json
    from agent.passive_observation_inventory import classify_observed_url

    paths = (
        "data/campaign_page004/observed_links/"
        "8ec5f08748ddc942acb661f2cf5ffb27ab6cd3dbf646f8cf37d296d888a56d88.json",
        "data/campaign_page004/v2_fresh_observation/observed_links/"
        "c7f961c46bbdd7f7ebdaf5ff7f99e3ea45e47ddf465a391de0df2d8f01351011.json",
    )
    for path in paths:
        with open(path, encoding="utf-8") as handle:
            payload = json.load(handle)
        hrefs = [o["observed_url"] for o in payload.get("observations") or ()
                 if classify_observed_url(o["observed_url"]) == "navigable"]
        ref = extract_pagination_self_reference(hrefs, SELF_PATH)
        assert ref.present is False, (
            "retained evidence unexpectedly carries a numbered pagination href")
        res = assess_duplicate_parameter_differential(duplicate_self=ref)
        assert res.outcome is DuplicateParameterDifferentialOutcome.INDETERMINATE
