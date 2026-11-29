"""Choose deterministic witnesses for interactions among legal test cases."""

from collections.abc import Hashable, Iterable, Mapping
from dataclasses import dataclass
from fractions import Fraction


@dataclass(frozen=True)
class MatrixCase:
    id: str
    factors: Mapping[str, Hashable]
    cost: int = 1


def select_cases(
    cases: Iterable[MatrixCase],
    *,
    groups: Iterable[tuple[str, ...]],
    mandatory: Iterable[str] = (),
    required: Iterable[Mapping[str, Hashable]] = (),
) -> tuple[MatrixCase, ...]:
    """Cover every projection in groups attainable by the supplied legal rows.

    Explicit requirements also match at least one selected row and fail if no
    legal row matches. Mandatory IDs preserve witnesses whose purpose extends
    beyond the projected interactions. Costs are relative estimates.
    """
    candidates = {}
    for case in cases:
        if not case.id or case.id in candidates:
            raise ValueError(f"Empty or duplicate matrix case ID: {case.id!r}")
        if case.cost <= 0:
            raise ValueError(f"Matrix case {case.id!r} must have a positive cost")
        candidates[case.id] = case
    if not candidates:
        raise ValueError("Matrix requires at least one legal case")

    witnesses = set(mandatory)
    unknown = witnesses - candidates.keys()
    if unknown:
        raise ValueError(f"Unknown mandatory matrix cases: {sorted(unknown)!r}")

    projections = set()
    for group in groups:
        if not group or len(set(group)) != len(group):
            raise ValueError(f"Matrix interaction requires distinct factors: {group!r}")
        projections.add(frozenset(group))

    requirements = {}
    for interaction in required:
        if not interaction:
            raise ValueError("Required matrix interaction cannot be empty")
        requirements[frozenset(interaction.items())] = dict(sorted(interaction.items()))
    if not (projections or requirements or witnesses):
        raise ValueError("Matrix requires interactions or mandatory cases")
    dimensions = set().union(*projections, *requirements.values())

    coverage = {}
    uncovered = set()
    for case in candidates.values():
        missing = dimensions - case.factors.keys()
        if missing:
            raise ValueError(f"Matrix case {case.id!r} lacks factors: {sorted(missing)!r}")
        hits = {
            frozenset((name, case.factors[name]) for name in group)
            for group in projections
        }
        hits.update(
            interaction for interaction in requirements
            if all(case.factors[name] == value for name, value in interaction)
        )
        coverage[case.id] = hits
        uncovered.update(hits)

    for interaction, factors in requirements.items():
        if interaction not in uncovered:
            raise ValueError(f"Unattainable required matrix interaction: {factors!r}")

    selected = sorted(witnesses)
    remaining = candidates.keys() - witnesses
    for case_id in selected:
        uncovered.difference_update(coverage[case_id])

    while uncovered:
        case_id = min(
            remaining,
            key=lambda case_id: (
                -Fraction(len(coverage[case_id] & uncovered), candidates[case_id].cost),
                candidates[case_id].cost,
                case_id,
            ),
        )
        selected.append(case_id)
        remaining.remove(case_id)
        uncovered.difference_update(coverage[case_id])
    return tuple(candidates[case_id] for case_id in selected)
