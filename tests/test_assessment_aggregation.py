import pytest

from adsentinel.collectors.assessment_aggregation import (
    AggregatedAssessment,
    ScopedAssessment,
)
from adsentinel.collectors.evidence_scope import (
    EvidenceScope,
    ScopeType,
)
from adsentinel.core.models import (
    AssessmentResult,
    Finding,
    Severity,
    Status,
)

DOMAIN = "lab.example.com"
DC01 = "dc01.lab.example.com"
DC02 = "dc02.lab.example.com"


def make_assessment(
    statuses=(Status.PASS,),
    domain=DOMAIN,
):
    return AssessmentResult(
        assessment_id="synthetic-assessment",
        domain=domain,
        findings=[
            Finding(
                finding_id=f"ADS-TEST-{index:03d}",
                title="Synthetic configuration control",
                category="Synthetic validation",
                severity=Severity.MEDIUM,
                status=status,
                description="Synthetic assessment result.",
            )
            for index, status in enumerate(statuses, start=1)
        ],
    )


def make_scoped(
    statuses=(Status.PASS,),
    scope_type=ScopeType.DOMAIN,
    controller_id=None,
    domain=DOMAIN,
):
    return ScopedAssessment(
        scope=EvidenceScope(
            scope_type=scope_type,
            domain=domain,
            controller_id=controller_id,
        ),
        assessment=make_assessment(
            statuses,
            domain,
        ),
    )


def aggregate(*assessments, unknown_count=0):
    return AggregatedAssessment(
        domain=DOMAIN,
        assessments=assessments,
        unknown_collection_count=unknown_count,
    )


def test_domain_scoped_assessment():
    scoped = make_scoped()

    assert scoped.scope_key == (
        "domain",
        DOMAIN,
        None,
    )

    assert scoped.controller_id is None
    assert scoped.is_complete


def test_controller_scoped_assessment():
    scoped = make_scoped(
        scope_type=ScopeType.DOMAIN_CONTROLLER,
        controller_id=DC01,
    )

    assert scoped.controller_id == DC01

    assert scoped.scope_key == (
        "domain_controller",
        DOMAIN,
        DC01,
    )


def test_unknown_scope_rejected():
    with pytest.raises(ValueError):
        make_scoped(scope_type=ScopeType.UNKNOWN)


def test_assessment_domain_mismatch_rejected():
    with pytest.raises(ValueError):
        ScopedAssessment(
            scope=EvidenceScope(
                scope_type=ScopeType.DOMAIN,
                domain=DOMAIN,
            ),
            assessment=make_assessment(
                domain="other.example.com",
            ),
        )


def test_case_insensitive_domain_matching():
    scoped = ScopedAssessment(
        scope=EvidenceScope(
            scope_type=ScopeType.DOMAIN,
            domain=DOMAIN.upper(),
        ),
        assessment=make_assessment(),
    )

    assert scoped.scope_key[1] == DOMAIN


def test_single_domain_aggregation():
    result = aggregate(make_scoped())

    assert result.scope_count == 1
    assert result.controller_count == 0
    assert result.domain_assessment is not None
    assert result.controller_assessments == ()


def test_single_controller_aggregation():
    scoped = make_scoped(
        scope_type=ScopeType.DOMAIN_CONTROLLER,
        controller_id=DC01,
    )

    result = aggregate(scoped)

    assert result.scope_count == 1
    assert result.controller_count == 1
    assert result.domain_assessment is None
    assert result.controller_assessments == (scoped,)


def test_multiple_controller_aggregation():
    first = make_scoped(
        scope_type=ScopeType.DOMAIN_CONTROLLER,
        controller_id=DC01,
    )

    second = make_scoped(
        scope_type=ScopeType.DOMAIN_CONTROLLER,
        controller_id=DC02,
    )

    result = aggregate(
        make_scoped(),
        first,
        second,
    )

    assert result.scope_count == 3
    assert result.controller_count == 2
    assert result.controller_assessments == (
        first,
        second,
    )


def test_total_control_instances():
    result = aggregate(
        make_scoped((Status.PASS, Status.FAIL)),
        make_scoped(
            (Status.PASS, Status.NOT_ASSESSED),
            ScopeType.DOMAIN_CONTROLLER,
            DC01,
        ),
    )

    assert result.total_checks == 4


def test_status_distribution():
    result = aggregate(
        make_scoped(tuple(Status)),
    )

    assert result.status_counts == {
        status.value: 1
        for status in Status
    }


def test_missing_status_counts_are_zero():
    result = aggregate(make_scoped())

    assert result.status_counts[Status.PASS.value] == 1

    for status in Status:
        if status != Status.PASS:
            assert result.status_counts[status.value] == 0


def test_passed_and_failed_counts():
    result = aggregate(
        make_scoped(
            (
                Status.PASS,
                Status.PASS,
                Status.FAIL,
            ),
        ),
    )

    assert result.passed_checks == 2
    assert result.failed_checks == 1
    assert result.assessed_checks == 3


def test_applicable_control_count():
    result = aggregate(
        make_scoped(
            (
                Status.PASS,
                Status.FAIL,
                Status.NOT_APPLICABLE,
                Status.NOT_ASSESSED,
                Status.ERROR,
            ),
        ),
    )

    assert result.total_checks == 5
    assert result.applicable_checks == 4
    assert result.assessed_checks == 2


def test_control_pass_rate():
    result = aggregate(
        make_scoped(
            (
                Status.PASS,
                Status.PASS,
                Status.FAIL,
                Status.NOT_ASSESSED,
            ),
        ),
    )

    assert result.control_pass_rate == 66.67


def test_assessment_completeness():
    result = aggregate(
        make_scoped(
            (
                Status.PASS,
                Status.FAIL,
                Status.NOT_ASSESSED,
                Status.ERROR,
                Status.NOT_APPLICABLE,
            ),
        ),
    )

    assert result.assessment_completeness == 50.0


def test_weighted_aggregate_pass_rate():
    result = aggregate(
        make_scoped((Status.PASS,)),
        make_scoped(
            (
                Status.PASS,
                Status.FAIL,
                Status.FAIL,
            ),
            ScopeType.DOMAIN_CONTROLLER,
            DC01,
        ),
    )

    assert result.control_pass_rate == 50.0


def test_all_passed():
    result = aggregate(
        make_scoped(
            (Status.PASS, Status.PASS),
        ),
    )

    assert result.control_pass_rate == 100.0
    assert result.assessment_completeness == 100.0
    assert result.is_complete


def test_all_failed():
    result = aggregate(
        make_scoped(
            (Status.FAIL, Status.FAIL),
        ),
    )

    assert result.control_pass_rate == 0.0
    assert result.assessment_completeness == 100.0
    assert result.is_complete


def test_complete_assessment_can_contain_failures():
    result = aggregate(
        make_scoped(
            (Status.PASS, Status.FAIL),
        ),
    )

    assert result.is_complete
    assert result.failed_checks == 1


def test_unassessed_controls_prevent_completeness():
    result = aggregate(
        make_scoped(
            (Status.PASS, Status.NOT_ASSESSED),
        ),
    )

    assert result.control_pass_rate == 100.0
    assert result.assessment_completeness == 50.0
    assert not result.is_complete


def test_errors_prevent_completeness():
    result = aggregate(
        make_scoped(
            (Status.PASS, Status.ERROR),
        ),
    )

    assert result.assessment_completeness == 50.0
    assert not result.is_complete


def test_not_applicable_controls_excluded():
    result = aggregate(
        make_scoped(
            (Status.PASS, Status.NOT_APPLICABLE),
        ),
    )

    assert result.applicable_checks == 1
    assert result.assessment_completeness == 100.0
    assert result.is_complete


def test_all_not_applicable():
    result = aggregate(
        make_scoped(
            (Status.NOT_APPLICABLE,),
        ),
    )

    assert result.applicable_checks == 0
    assert result.control_pass_rate is None
    assert result.assessment_completeness is None
    assert not result.is_complete


def test_all_not_assessed():
    result = aggregate(
        make_scoped(
            (Status.NOT_ASSESSED,),
        ),
    )

    assert result.control_pass_rate is None
    assert result.assessment_completeness == 0.0
    assert not result.is_complete


def test_empty_assessment():
    result = aggregate(make_scoped(()))

    assert result.total_checks == 0
    assert result.control_pass_rate is None
    assert result.assessment_completeness is None
    assert not result.is_complete


def test_empty_aggregation():
    result = aggregate()

    assert result.scope_count == 0
    assert result.controller_count == 0
    assert result.total_checks == 0
    assert result.assessed_checks == 0
    assert result.applicable_checks == 0
    assert result.control_pass_rate is None
    assert result.assessment_completeness is None
    assert not result.is_complete


def test_unknown_collections_prevent_completeness():
    result = aggregate(
        make_scoped(),
        unknown_count=1,
    )

    assert result.unknown_collection_count == 1
    assert result.assessment_completeness == 100.0
    assert not result.is_complete


def test_unknown_only_aggregation():
    result = aggregate(unknown_count=2)

    assert result.scope_count == 0
    assert result.unknown_collection_count == 2
    assert not result.is_complete


def test_incomplete_controller_prevents_completeness():
    result = aggregate(
        make_scoped(),
        make_scoped(
            (Status.NOT_ASSESSED,),
            ScopeType.DOMAIN_CONTROLLER,
            DC01,
        ),
    )

    assert not result.is_complete
    assert result.assessment_completeness == 50.0


def test_duplicate_domain_scope_rejected():
    with pytest.raises(ValueError):
        aggregate(
            make_scoped(),
            make_scoped(),
        )


def test_duplicate_controller_scope_rejected():
    with pytest.raises(ValueError):
        aggregate(
            make_scoped(
                scope_type=ScopeType.DOMAIN_CONTROLLER,
                controller_id=DC01,
            ),
            make_scoped(
                scope_type=ScopeType.DOMAIN_CONTROLLER,
                controller_id=DC01,
            ),
        )


def test_case_insensitive_duplicate_scope_rejected():
    with pytest.raises(ValueError):
        aggregate(
            make_scoped(),
            make_scoped(domain=DOMAIN.upper()),
        )


def test_cross_domain_assessment_rejected():
    with pytest.raises(ValueError):
        aggregate(
            make_scoped(
                domain="other.example.com",
            ),
        )


@pytest.mark.parametrize(
    "domain",
    (
        "",
        " ",
        "\t",
        " lab.example.com",
        "lab.example.com ",
    ),
)
def test_invalid_aggregate_domain(domain):
    with pytest.raises(ValueError):
        AggregatedAssessment(
            domain=domain,
            assessments=(),
        )


@pytest.mark.parametrize(
    "count",
    (-1, -10, True, 1.5, "1", None),
)
def test_invalid_unknown_collection_count(count):
    with pytest.raises(ValueError):
        aggregate(unknown_count=count)


def test_original_assessment_preserved():
    scoped = make_scoped(
        (Status.PASS, Status.FAIL),
    )

    original = scoped.assessment.model_dump_json()

    result = aggregate(scoped)

    assert result.total_checks == 2
    assert scoped.assessment.model_dump_json() == original


def test_aggregate_status_accounting():
    result = aggregate(
        make_scoped(
            (
                Status.PASS,
                Status.FAIL,
                Status.NOT_ASSESSED,
            ),
        ),
        make_scoped(
            (
                Status.PASS,
                Status.NOT_APPLICABLE,
                Status.ERROR,
            ),
            ScopeType.DOMAIN_CONTROLLER,
            DC01,
        ),
    )

    assert sum(result.status_counts.values()) == (
        result.total_checks
    )

    assert result.assessed_checks == (
        result.passed_checks + result.failed_checks
    )

    assert result.applicable_checks == (
        result.total_checks
        - result.status_counts[Status.NOT_APPLICABLE.value]
    )


def test_independent_controller_results_preserved():
    first = make_scoped(
        (Status.PASS,),
        ScopeType.DOMAIN_CONTROLLER,
        DC01,
    )

    second = make_scoped(
        (Status.FAIL,),
        ScopeType.DOMAIN_CONTROLLER,
        DC02,
    )

    result = aggregate(first, second)

    assert result.controller_assessments[0] == first
    assert result.controller_assessments[1] == second
    assert result.passed_checks == 1
    assert result.failed_checks == 1
    assert result.control_pass_rate == 50.0
