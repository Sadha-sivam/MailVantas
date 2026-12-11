from apps.agents.core.trust_score import TrustScoreCalculator


def test_no_data_metrics_are_null_and_no_grade_is_invented():
    result = TrustScoreCalculator.calculate(0, [], [], [], 0)
    assert result.overall_score is None
    assert result.grade is None
    assert all(component.score is None for component in result.components)
    assert all(component.weighted_score is None for component in result.components)


def test_available_metrics_renormalise_weights_without_default_values():
    result = TrustScoreCalculator.calculate(
        evidence_items_count=4,
        claims=[{"id": "c1", "evidence_ids": ["E-1"]}, {"id": "c2", "evidence_ids": ["E-2"]}],
        tools_executed=[{"status": "COMPLETED"}, {"status": "FAILED"}],
        decisions=[],
        provenance_adjustments_count=0,
        failed_tools_count=1,
    )
    assert result.overall_score == 85.7
    by_name = {component.name: component for component in result.components}
    assert by_name["Evidence Coverage"].score == 100.0
    assert by_name["Tool Execution Integrity"].score == 50.0
    assert by_name["Decision Trace Completeness"].score is None
    assert by_name["Risk Provenance Auditing"].score is None
    assert result.grade is None
