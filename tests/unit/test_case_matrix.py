"""Matrix selection must preserve declared coverage while avoiding extra work."""

import pytest

from tests.helpers.case_matrix import MatrixCase, select_cases


def test_matrix_preserves_legal_interactions_and_prefers_cheaper_witnesses():
    cases = [
        MatrixCase("baseline", {"layout": "plain", "entry": "scan", "view": "plain"}),
        MatrixCase("slow", {"layout": "split", "entry": "watch", "view": "mapped"}, cost=9),
        MatrixCase("cheap", {"layout": "split", "entry": "watch", "view": "mapped"}, cost=2),
        MatrixCase("extra", {"layout": "split", "entry": "watch", "view": "plain"}, cost=2),
        MatrixCase("other-entry", {"layout": "split", "entry": "scan", "view": "mapped"}),
        MatrixCase("required", {"layout": "split", "entry": "scan", "view": "plain"}),
    ]
    options = {
        "groups": (("layout", "entry"), ("entry", "view", "layout")),
        "mandatory": ("baseline",),
    }
    expected = {"baseline", "cheap", "extra", "other-entry", "required"}
    selected = select_cases(cases, **options)
    assert {case.id for case in selected} == expected
    assert selected == select_cases(reversed(cases), **options)

    selected = select_cases(
        cases,
        groups=(("layout", "entry"),),
        mandatory=("baseline",),
        required=({"entry": "watch", "view": "mapped"},),
    )
    assert {case.id for case in selected} == {"baseline", "cheap", "other-entry"}


def test_matrix_weights_new_coverage_against_cost():
    cases = [
        MatrixCase("baseline", {"layout": "single", "entry": "scan"}),
        MatrixCase("combined", {"layout": "split", "entry": "watch"}, cost=5),
        MatrixCase("layout-only", {"layout": "split", "entry": "scan"}),
        MatrixCase("entry-only", {"layout": "single", "entry": "watch"}),
    ]
    selected = select_cases(cases, groups=(("layout",), ("entry",)), mandatory=("baseline",))
    assert [case.id for case in selected] == ["baseline", "entry-only", "layout-only"]


def test_matrix_rejects_an_interaction_removed_from_the_candidate_space():
    cases = [
        MatrixCase("encrypted-single", {"password": "required", "layout": "single"}),
        MatrixCase("plain-split", {"password": "none", "layout": "split"}),
    ]
    with pytest.raises(ValueError, match="Unattainable required matrix interaction"):
        select_cases(
            cases,
            groups=(("password", "layout"),),
            required=({"layout": "split", "password": "required"},),
        )
    with pytest.raises(ValueError, match="Unknown mandatory matrix cases"):
        select_cases(cases, groups=(("password", "layout"),), mandatory=("removed",))
