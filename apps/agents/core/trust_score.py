"""Evidence-backed engine quality metrics.

Metrics without a meaningful denominator are represented as null.  The overall
score is a weighted mean over available components only; unavailable metrics do
not receive invented defaults and their weights are re-normalised.
"""
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field


class TrustScoreComponent(BaseModel):
    name: str
    weight: float
    score: Optional[float] = None
    weighted_score: Optional[float] = None
    metric_value: str
    rationale: str


class AgentTrustScore(BaseModel):
    overall_score: Optional[float] = None
    grade: Optional[str] = None  # retained as a null compatibility field; no letter grade is assigned
    components: List[TrustScoreComponent] = Field(default_factory=list)
    unsupported_claim_count: int = 0
    total_claims_evaluated: int = 0
    total_tools_executed: int = 0
    failed_tools_count: int = 0


class TrustScoreCalculator:
    """Calculates inspectable diagnostics without scoring absent data."""

    @staticmethod
    def calculate(
        evidence_items_count: int,
        claims: List[Dict[str, Any]],
        tools_executed: List[Dict[str, Any]],
        decisions: List[Dict[str, Any]],
        provenance_adjustments_count: int,
        unsupported_claims_count: int = 0,
        failed_tools_count: int = 0,
    ) -> AgentTrustScore:
        specs = []

        if claims:
            claim_count = len(claims)
            covered_claims = sum(1 for claim in claims if claim.get("evidence_ids"))
            coverage = round(covered_claims / claim_count * 100.0, 1)
            unsupported = min(claim_count, max(0, unsupported_claims_count))
            integrity = round(max(0.0, 100.0 - (unsupported / claim_count * 100.0)), 1)
            specs.extend([
                ("Evidence Coverage", .25, coverage,
                 f"{covered_claims}/{claim_count} claims have evidence references ({max(0, evidence_items_count)} evidence items persisted)",
                 "Share of evaluated claims that reference at least one persisted evidence ID."),
                ("Claim-to-Evidence Integrity", .25, integrity,
                 f"{unsupported} unsupported claims of {claim_count}",
                 "Share of evaluated claims not marked unsupported."),
            ])
        else:
            specs.extend([
                ("Evidence Coverage", .25, None, "Not enough data (no evaluated claims)",
                 "Requires at least one evaluated claim."),
                ("Claim-to-Evidence Integrity", .25, None, "Not enough data (no evaluated claims)",
                 "Requires at least one evaluated claim."),
            ])

        if tools_executed:
            total_tools = len(tools_executed)
            failed = min(total_tools, max(0, failed_tools_count))
            tool_score = round((total_tools - failed) / total_tools * 100.0, 1)
            specs.append(("Tool Execution Integrity", .20, tool_score,
                          f"{total_tools - failed}/{total_tools} tool executions succeeded",
                          "Successful tool executions divided by recorded tool executions."))
        else:
            total_tools = 0
            specs.append(("Tool Execution Integrity", .20, None, "Not enough data (no tool executions)",
                          "Requires at least one recorded tool execution."))

        if decisions:
            valid = sum(1 for d in decisions if d.get("evidence_ids") or d.get("evidence_ids_used") or d.get("reason") or d.get("rationale"))
            decision_score = round(valid / len(decisions) * 100.0, 1)
            specs.append(("Decision Trace Completeness", .15, decision_score,
                          f"{valid}/{len(decisions)} decisions include rationale or evidence references",
                          "Share of decisions with a recorded rationale or evidence reference."))
        else:
            specs.append(("Decision Trace Completeness", .15, None, "Not enough data (no decisions)",
                          "Requires at least one recorded planner decision."))

        # A count of adjustments alone has no denominator and cannot establish a rate.
        specs.append(("Risk Provenance Auditing", .15, None,
                      f"{max(0, provenance_adjustments_count)} adjustments recorded; rate not available",
                      "A meaningful provenance rate requires both scored factors and audited adjustments."))

        available_weight = sum(weight for _, weight, score, _, _ in specs if score is not None)
        components = []
        weighted_sum = 0.0
        for name, weight, score, metric, rationale in specs:
            weighted = round(score * weight / available_weight, 2) if score is not None and available_weight else None
            if weighted is not None:
                weighted_sum += weighted
            components.append(TrustScoreComponent(name=name, weight=weight, score=score,
                                                  weighted_score=weighted, metric_value=metric,
                                                  rationale=rationale))
        overall = round(weighted_sum, 1) if available_weight else None
        return AgentTrustScore(
            overall_score=overall,
            grade=None,
            components=components,
            unsupported_claim_count=max(0, unsupported_claims_count),
            total_claims_evaluated=len(claims),
            total_tools_executed=len(tools_executed),
            failed_tools_count=max(0, failed_tools_count),
        )
