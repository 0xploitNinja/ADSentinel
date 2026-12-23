import pytest

from adsentinel.core.base import AuditModule
from adsentinel.core.engine import AssessmentEngine
from adsentinel.core.models import Finding, Severity, Status


class MockAuditModule(AuditModule):
    module_id = "ADS-MOCK"
    name = "Mock Audit"
    category = "Testing"
    description = "Synthetic assessment module."

    def assess(self, configuration):
        return [
            Finding(
                finding_id="ADS-MOCK-001",
                title="Synthetic Control",
                category=self.category,
                severity=Severity.LOW,
                status=Status.PASS,
                description="Synthetic control passed.",
            )
        ]


class FailingAuditModule(MockAuditModule):
    module_id = "ADS-ERROR"

    def assess(self, configuration):
        raise RuntimeError("Synthetic module failure")


def test_module_registration():
    engine = AssessmentEngine()
    engine.register(MockAuditModule())

    assert len(engine.modules) == 1


def test_duplicate_registration():
    engine = AssessmentEngine()
    engine.register(MockAuditModule())

    with pytest.raises(ValueError):
        engine.register(MockAuditModule())


def test_assessment_execution():
    engine = AssessmentEngine()
    engine.register(MockAuditModule())

    result = engine.run("lab.example.com", {})

    assert result.total_checks == 1
    assert result.passed_checks == 1
    assert result.security_score == 100.0


def test_module_error_isolation():
    engine = AssessmentEngine()
    engine.register(FailingAuditModule())
    engine.register(MockAuditModule())

    result = engine.run("lab.example.com", {})

    assert result.total_checks == 2
    assert result.findings[0].status == Status.ERROR
    assert result.passed_checks == 1


def test_empty_engine():
    engine = AssessmentEngine()
    result = engine.run("lab.example.com", {})

    assert result.total_checks == 0
    assert result.security_score is None
