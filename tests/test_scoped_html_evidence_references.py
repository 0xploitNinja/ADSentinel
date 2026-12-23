import json
from html.parser import HTMLParser
from pathlib import Path

import pytest

from adsentinel.collectors.assessment_orchestrator import (
    assess_scoped_collections,
)
from adsentinel.collectors.evidence_scope import (
    EvidenceScope,
    ScopeType,
)
from adsentinel.collectors.linux import LinuxCollector
from adsentinel.collectors.scoped_collection import (
    ScopedCollection,
)
from adsentinel.reporting.scoped_html_report import (
    build_scoped_report_context,
    generate_scoped_html_report,
)

DOMAIN = "lab.example.com"

FIXTURE = (
    Path(__file__).parent
    / "fixtures"
    / "expanded_assurance_configuration.json"
)

FIELD = "ca_inventory_documented"

FIELD_PATH = f"certificate_services.{FIELD}"

POSITIVE_REFERENCE = "LAB-CS-EVIDENCE-001"

NEGATIVE_REFERENCE = "LAB-CS-CONFLICT-EVIDENCE-001"


class ObservationParser(HTMLParser):
    """Extract individual observation metadata blocks."""

    def __init__(self):
        super().__init__()
        self.blocks = []
        self.current = None
        self.depth = 0
        self.scripts = 0
        self.references = 0
        self.framework_cards = 0

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        classes = attributes.get("class", "").split()

        if tag == "script":
            self.scripts += 1

        if "compliance-reference" in classes:
            self.references += 1

        if "framework-card" in classes:
            self.framework_cards += 1

        if tag == "div":
            if self.current is not None:
                self.depth += 1
            elif "finding-meta" in classes:
                self.current = []
                self.depth = 1

    def handle_data(self, data):
        if self.current is not None:
            self.current.append(data.strip())

    def handle_endtag(self, tag):
        if tag == "div" and self.current is not None:
            self.depth -= 1

            if self.depth == 0:
                block = " ".join(self.current)
                self.blocks.append(
                    " ".join(block.split())
                )
                self.current = None


def parse_html(content):
    parser = ObservationParser()
    parser.feed(content)
    parser.close()
    return parser


def collect_evidence(
    tmp_path,
    name,
    *,
    value=True,
    reference=POSITIVE_REFERENCE,
):
    """Create and collect independent synthetic evidence."""

    configuration = json.loads(
        FIXTURE.read_text(encoding="utf-8")
    )

    policy = configuration["certificate_services"]
    policy[FIELD] = value

    if reference is None:
        policy["evidence_references"].pop(
            FIELD, None
        )
    else:
        policy["evidence_references"][FIELD] = reference

    source = tmp_path / f"{name}.json"

    source.write_text(
        json.dumps(configuration),
        encoding="utf-8",
    )

    collection = LinuxCollector().collect(
        source,
        domain=DOMAIN,
    )

    return ScopedCollection(
        scope=EvidenceScope(
            scope_type=ScopeType.DOMAIN,
            domain=DOMAIN,
        ),
        collection=collection,
    )


def assess(*collections):
    return assess_scoped_collections(
        collections,
        domain=DOMAIN,
    )


def observation_blocks(parser, reference):
    return [
        block
        for block in parser.blocks
        if f"Evidence Reference {reference}" in block
        and "Collection ID" in block
        and "Collector" in block
    ]


@pytest.fixture
def conflicting_assessment(tmp_path):
    positive = collect_evidence(
        tmp_path,
        "positive",
    )

    negative = collect_evidence(
        tmp_path,
        "negative",
        value=False,
        reference=NEGATIVE_REFERENCE,
    )

    return assess(positive, negative)


@pytest.mark.parametrize(
    ("value", "reference"),
    [
        (True, POSITIVE_REFERENCE),
        (False, NEGATIVE_REFERENCE),
    ],
)
def test_observation_reference_rendering(
    tmp_path,
    value,
    reference,
):
    collection = collect_evidence(
        tmp_path,
        "evidence",
        value=value,
        reference=reference,
    )

    content = generate_scoped_html_report(
        assess(collection)
    )

    parser = parse_html(content)
    blocks = observation_blocks(parser, reference)

    assert blocks

    assert all(
        f"Value {str(value).lower()}" in block
        for block in blocks
    )


def test_conflicting_references_rendered(
    conflicting_assessment,
):
    content = generate_scoped_html_report(
        conflicting_assessment
    )

    assert POSITIVE_REFERENCE in content
    assert NEGATIVE_REFERENCE in content


def test_conflicting_reference_associations(
    conflicting_assessment,
):
    parser = parse_html(
        generate_scoped_html_report(
            conflicting_assessment
        )
    )

    positive = observation_blocks(
        parser,
        POSITIVE_REFERENCE,
    )

    negative = observation_blocks(
        parser,
        NEGATIVE_REFERENCE,
    )

    assert positive
    assert negative

    assert all(
        "Value true" in block
        for block in positive
    )

    assert all(
        "Value false" in block
        for block in negative
    )


def test_missing_reference_fallback(tmp_path):
    collection = collect_evidence(
        tmp_path,
        "missing",
        reference=None,
    )

    parser = parse_html(
        generate_scoped_html_report(
            assess(collection)
        )
    )

    blocks = observation_blocks(
        parser,
        "Not supplied",
    )

    assert blocks

    evidence_id = collection.collection.evidence[0].evidence_id

    assert any(
        evidence_id in block
        and "Value true" in block
        for block in blocks
    )

    assert POSITIVE_REFERENCE not in " ".join(
        parser.blocks
    )


@pytest.mark.parametrize(
    ("reference", "escaped"),
    [
        (
            "<b>REFERENCE-MARKER</b>",
            "&lt;b&gt;REFERENCE-MARKER&lt;/b&gt;",
        ),
        (
            "REFERENCE-A&B",
            "REFERENCE-A&amp;B",
        ),
        (
            "<em>REFERENCE-MARKER</em>",
            "&lt;em&gt;REFERENCE-MARKER&lt;/em&gt;",
        ),
    ],
)
def test_observation_reference_escaping(
    tmp_path,
    reference,
    escaped,
):
    collection = collect_evidence(
        tmp_path,
        "escaped",
        reference=reference,
    )

    content = generate_scoped_html_report(
        assess(collection)
    )

    assert reference not in content
    assert escaped in content

    parser = parse_html(content)

    assert observation_blocks(
        parser,
        reference,
    )


def test_conflict_context_preserves_references(
    conflicting_assessment,
):
    context = build_scoped_report_context(
        conflicting_assessment
    )

    conflicts = context["scopes"][0]["conflicts"]

    assert len(conflicts) == 1

    conflict = conflicts[0]

    assert conflict["field_path"] == FIELD_PATH
    assert conflict["resolved_value"] is None

    assert {
        (
            observation["value"],
            observation["evidence_reference"],
        )
        for observation in conflict["observations"]
    } == {
        (True, POSITIVE_REFERENCE),
        (False, NEGATIVE_REFERENCE),
    }


def test_conflict_metrics_preserved(
    conflicting_assessment,
):
    context = build_scoped_report_context(
        conflicting_assessment
    )

    summary = context["summary"]

    assert summary["total_control_instances"] == 150
    assert summary["applicable_control_instances"] == 136
    assert summary["assessed_control_instances"] == 135
    assert summary["passed"] == 135
    assert summary["failed"] == 0
    assert summary["evidence_conflicts"] == 1
    assert summary["assessment_completeness"] == 99.26
    assert not summary["is_complete"]


def test_compliance_rendering_preserved(
    conflicting_assessment,
):
    content = generate_scoped_html_report(
        conflicting_assessment
    )

    parser = parse_html(content)

    assert parser.references == 389
    assert parser.framework_cards == 4

    assert (
        "do not establish regulatory compliance"
        in content
    )


def test_security_policy_preserved(
    conflicting_assessment,
):
    content = generate_scoped_html_report(
        conflicting_assessment
    )

    parser = parse_html(content)

    assert parser.scripts == 0
    assert "Content-Security-Policy" in content
    assert "default-src 'none'" in content


def test_rendering_does_not_modify_assessment(
    conflicting_assessment,
):
    before = build_scoped_report_context(
        conflicting_assessment
    )

    generate_scoped_html_report(
        conflicting_assessment
    )

    after = build_scoped_report_context(
        conflicting_assessment
    )

    for key in ("report_id", "generated_at"):
        before.pop(key, None)
        after.pop(key, None)

    assert before == after
