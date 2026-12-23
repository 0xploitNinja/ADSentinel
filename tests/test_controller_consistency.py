import pytest

from adsentinel.collectors.controller_consistency import (
    ComparisonObservation,
    ConsistencyStatus,
    compare_observations,
)
from adsentinel.collectors.normalization_models import (
    ResolutionStatus,
)

FIELD = "synthetic.configuration.setting"
DC01 = "dc01.lab.example.com"
DC02 = "dc02.lab.example.com"
DC03 = "dc03.lab.example.com"


def observation(
    scope_id,
    value=None,
    status=ResolutionStatus.SINGLE_SOURCE,
):
    return ComparisonObservation(
        scope_id=scope_id,
        status=status,
        value=value,
    )


def test_consistent_integer_values():
    result = compare_observations(
        FIELD,
        (
            observation(DC01, 10),
            observation(DC02, 10),
        ),
    )

    assert result.status == ConsistencyStatus.CONSISTENT
    assert result.comparable_count == 2
    assert result.unavailable_count == 0


def test_consistent_boolean_values():
    result = compare_observations(
        FIELD,
        (
            observation(DC01, True),
            observation(DC02, True),
        ),
    )

    assert result.status == ConsistencyStatus.CONSISTENT


def test_consistent_false_values():
    result = compare_observations(
        FIELD,
        (
            observation(DC01, False),
            observation(DC02, False),
        ),
    )

    assert result.status == ConsistencyStatus.CONSISTENT
    assert result.comparable_count == 2


def test_consistent_zero_values():
    result = compare_observations(
        FIELD,
        (
            observation(DC01, 0),
            observation(DC02, 0),
        ),
    )

    assert result.status == ConsistencyStatus.CONSISTENT


def test_consistent_string_values():
    result = compare_observations(
        FIELD,
        (
            observation(DC01, "enabled"),
            observation(DC02, "enabled"),
        ),
    )

    assert result.status == ConsistencyStatus.CONSISTENT


@pytest.mark.parametrize(
    "first,second",
    (
        (10, 20),
        (True, False),
        ("enabled", "disabled"),
        (True, 1),
        (False, 0),
        ("10", 10),
    ),
)
def test_inconsistent_values(first, second):
    result = compare_observations(
        FIELD,
        (
            observation(DC01, first),
            observation(DC02, second),
        ),
    )

    assert result.status == ConsistencyStatus.INCONSISTENT
    assert result.comparable_count == 2


def test_three_consistent_observations():
    result = compare_observations(
        FIELD,
        (
            observation(DC01, 10),
            observation(DC02, 10),
            observation(DC03, 10),
        ),
    )

    assert result.status == ConsistencyStatus.CONSISTENT
    assert result.comparable_count == 3


def test_three_inconsistent_observations():
    result = compare_observations(
        FIELD,
        (
            observation(DC01, 10),
            observation(DC02, 10),
            observation(DC03, 20),
        ),
    )

    assert result.status == ConsistencyStatus.INCONSISTENT


def test_empty_observations():
    result = compare_observations(FIELD, ())

    assert (
        result.status
        == ConsistencyStatus.INSUFFICIENT_EVIDENCE
    )
    assert result.comparable_count == 0


def test_single_observation():
    result = compare_observations(
        FIELD,
        (observation(DC01, 10),),
    )

    assert (
        result.status
        == ConsistencyStatus.INSUFFICIENT_EVIDENCE
    )
    assert result.comparable_count == 1


def test_all_observations_unavailable():
    result = compare_observations(
        FIELD,
        (
            observation(
                DC01,
                status=ResolutionStatus.UNAVAILABLE,
            ),
            observation(
                DC02,
                status=ResolutionStatus.UNAVAILABLE,
            ),
        ),
    )

    assert (
        result.status
        == ConsistencyStatus.INSUFFICIENT_EVIDENCE
    )
    assert result.comparable_count == 0
    assert result.unavailable_count == 2


def test_partial_evidence():
    result = compare_observations(
        FIELD,
        (
            observation(DC01, 10),
            observation(
                DC02,
                status=ResolutionStatus.UNAVAILABLE,
            ),
        ),
    )

    assert (
        result.status
        == ConsistencyStatus.INSUFFICIENT_EVIDENCE
    )
    assert result.comparable_count == 1
    assert result.unavailable_count == 1


def test_matching_values_with_missing_evidence():
    result = compare_observations(
        FIELD,
        (
            observation(DC01, 10),
            observation(DC02, 10),
            observation(
                DC03,
                status=ResolutionStatus.UNAVAILABLE,
            ),
        ),
    )

    assert (
        result.status
        == ConsistencyStatus.INSUFFICIENT_EVIDENCE
    )


def test_inconsistent_values_with_missing_evidence():
    result = compare_observations(
        FIELD,
        (
            observation(DC01, 10),
            observation(DC02, 20),
            observation(
                DC03,
                status=ResolutionStatus.UNAVAILABLE,
            ),
        ),
    )

    assert result.status == ConsistencyStatus.INCONSISTENT


def test_unresolved_observation():
    result = compare_observations(
        FIELD,
        (
            observation(DC01, 10),
            observation(
                DC02,
                status=ResolutionStatus.CONFLICT,
            ),
        ),
    )

    assert result.status == ConsistencyStatus.UNRESOLVED


def test_conflict_takes_precedence():
    result = compare_observations(
        FIELD,
        (
            observation(DC01, 10),
            observation(DC02, 20),
            observation(
                DC03,
                status=ResolutionStatus.CONFLICT,
            ),
        ),
    )

    assert result.status == ConsistencyStatus.UNRESOLVED


def test_resolved_status_variations():
    result = compare_observations(
        FIELD,
        (
            observation(
                DC01,
                10,
                ResolutionStatus.CONSISTENT,
            ),
            observation(
                DC02,
                10,
                ResolutionStatus.SINGLE_SOURCE,
            ),
        ),
    )

    assert result.status == ConsistencyStatus.CONSISTENT
    assert result.comparable_count == 2


def test_duplicate_scope_rejected():
    with pytest.raises(ValueError):
        compare_observations(
            FIELD,
            (
                observation(DC01, 10),
                observation(DC01, 10),
            ),
        )


def test_case_insensitive_duplicate_scope_rejected():
    with pytest.raises(ValueError):
        compare_observations(
            FIELD,
            (
                observation(DC01, 10),
                observation(DC01.upper(), 10),
            ),
        )


@pytest.mark.parametrize(
    "field_path",
    ("", " ", "\t"),
)
def test_blank_field_path_rejected(field_path):
    with pytest.raises(ValueError):
        compare_observations(
            field_path,
            (observation(DC01, 10),),
        )


@pytest.mark.parametrize(
    "scope_id",
    ("", " ", "\t"),
)
def test_blank_scope_identity_rejected(scope_id):
    with pytest.raises(ValueError):
        compare_observations(
            FIELD,
            (observation(scope_id, 10),),
        )


@pytest.mark.parametrize(
    "status",
    (
        ResolutionStatus.SINGLE_SOURCE,
        ResolutionStatus.CONSISTENT,
    ),
)
def test_resolved_status_requires_value(status):
    with pytest.raises(ValueError):
        compare_observations(
            FIELD,
            (observation(DC01, None, status),),
        )


@pytest.mark.parametrize(
    "value",
    (1.5, [], {}, b"invalid"),
)
def test_unsupported_value_types_rejected(value):
    with pytest.raises(ValueError):
        compare_observations(
            FIELD,
            (observation(DC01, value),),
        )


@pytest.mark.parametrize(
    "status",
    (
        ResolutionStatus.CONFLICT,
        ResolutionStatus.UNAVAILABLE,
    ),
)
def test_unresolved_status_cannot_contain_value(status):
    with pytest.raises(ValueError):
        compare_observations(
            FIELD,
            (observation(DC01, 10, status),),
        )


def test_field_path_preserved():
    result = compare_observations(
        FIELD,
        (
            observation(DC01, 10),
            observation(DC02, 10),
        ),
    )

    assert result.field_path == FIELD


def test_original_observations_preserved():
    observations = (
        observation(DC01, 10),
        observation(DC02, 20),
    )

    result = compare_observations(
        FIELD,
        observations,
    )

    assert result.observations == observations


def test_comparison_order_independence():
    observations = (
        observation(DC01, 10),
        observation(DC02, 20),
        observation(DC03, 10),
    )

    first = compare_observations(
        FIELD,
        observations,
    )

    second = compare_observations(
        FIELD,
        tuple(reversed(observations)),
    )

    assert first.status == second.status
    assert first.comparable_count == second.comparable_count


def test_result_contains_reason():
    result = compare_observations(
        FIELD,
        (
            observation(DC01, 10),
            observation(DC02, 20),
        ),
    )

    assert isinstance(result.reason, str)
    assert result.reason.strip()
