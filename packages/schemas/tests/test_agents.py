"""LangGraph 입출력 계약 테스트 (Issue #49).

핵심: 입력은 domain으로 분기하는 typed snapshot, 출력은 Terminal 상태별
요약 3줄·후보 개수 불변식 + AI 추천 가능 본편 7종만 허용(롤백 3종 차단).
"""

import pytest
from pydantic import ValidationError

from schemas.agents import (
    AGENT_GRAPH_INPUT_ADAPTER,
    AgentAssetContext,
    AgentGraphOutput,
    FinOpsGraphInput,
    RunbookCandidateDraft,
    RunbookCapability,
    SecOpsGraphInput,
)
from schemas.api.assets import AssetItem
from schemas.runbooks import AI_RECOMMENDABLE_RUNBOOK_IDS, ROLLBACK_RUNBOOK_IDS

EC2_ARN = "arn:aws:ec2:ap-northeast-2:123456789012:instance/i-0123"

ASSET_CONTEXT = {
    "arn": EC2_ARN,
    "resource_id": "i-0123",
    "asset_type": "EC2",
    "resource_role": "PRIMARY",
    "account_id": "123456789012",
    "region": "ap-northeast-2",
    "state": "running",
    "spec": {"instance_type": "t3.large"},
    "relationships": [],
    "evaluation_status": "COMPLETED",
    "health_score": 3,
    "verdict": "COST_CANDIDATE",
    "collected_at": "2026-08-14T09:00:00Z",
}

RULE_RESULT = {
    "asset_arn": EC2_ARN,
    "collection_run_id": "run-20260814-001",
    "evaluation_status": "COMPLETED",
    "verdict": "COST_CANDIDATE",
    "health_score": 3,
    "skip_reason_code": None,
    "reason": "3일 평균 CPU 3%",
    "evaluated_at": "2026-08-14T09:00:00Z",
}

CAPABILITY = {
    "runbook_id": "RUNBOOK_EC2_RIGHTSIZING",
    "purpose": "과대 스펙 EC2 다운사이징",
    "allowed_target_asset_types": ["EC2"],
}


def make_finops_input(**over):
    base = {
        "domain": "FINOPS",
        "incident_id": "inc-20260814-001",
        "asset_context": ASSET_CONTEXT,
        "rule_evaluation": RULE_RESULT,
        "evidences": [],
        "capabilities": [CAPABILITY],
    }
    base.update(over)
    return base


def make_secops_input(**over):
    base = {
        "domain": "SECOPS",
        "incident_id": "inc-20260814-002",
        "asset_context": ASSET_CONTEXT,
        "initial_risk": {
            "threat_event_id": "thr-20260814-001",
            "initial_risk_level": "HIGH",
            "response_mode": "PRE_MITIGATION_0_5S",
            "reason_codes": ["RISK_SSH_BRUTEFORCE"],
        },
        "evidences": [],
        "isolation_execution": {
            "execution_id": "exec-isolate-001",
            "runbook_id": "RUNBOOK_EC2_ISOLATE",
            "status": "SUCCESS",
            "affected_arns": [EC2_ARN],
        },
        "capabilities": [{
            "runbook_id": "RUNBOOK_NACL_ADD_DENY",
            "purpose": "공격 IP의 NACL 차단",
            "allowed_target_asset_types": ["NACL"],
        }],
    }
    base.update(over)
    return base


def test_asset_context_is_public_asset_item():
    # 발명 금지 원칙: 자산 문맥은 공개 AssetItem 재사용(동일 객체)
    assert AgentAssetContext is AssetItem


def test_input_union_discriminates_by_domain():
    fin = AGENT_GRAPH_INPUT_ADAPTER.validate_python(make_finops_input())
    sec = AGENT_GRAPH_INPUT_ADAPTER.validate_python(make_secops_input())
    assert isinstance(fin, FinOpsGraphInput)
    assert isinstance(sec, SecOpsGraphInput)
    assert sec.isolation_execution is not None


def test_secops_isolation_context_nullable():
    sec = SecOpsGraphInput.model_validate(make_secops_input(isolation_execution=None))
    assert sec.isolation_execution is None


@pytest.mark.parametrize("runbook_id", sorted(ROLLBACK_RUNBOOK_IDS))
def test_capability_and_draft_reject_rollback(runbook_id):
    # ADR-0004: 롤백 3종은 AI 추천 경로(입력 capability·출력 Draft)에 못 온다
    with pytest.raises(ValidationError):
        RunbookCapability.model_validate({
            "runbook_id": runbook_id, "purpose": "x",
            "allowed_target_asset_types": ["EC2"],
        })
    with pytest.raises(ValidationError):
        RunbookCandidateDraft.model_validate({
            "runbook_id": runbook_id, "target_arn": EC2_ARN,
        })


RULE_EVIDENCE = {
    "evidence_id": "ev-rule-001",
    "evidence_type": "RULE",
    "content": {"evaluation": RULE_RESULT},
}


def test_rule_evidence_matching_top_level_valid():
    graph_input = FinOpsGraphInput.model_validate(
        make_finops_input(evidences=[RULE_EVIDENCE])
    )
    assert graph_input.evidences[0].content.evaluation == graph_input.rule_evaluation


def test_rule_evidence_mismatch_rejected():
    """어긋나면 ai/agent.py의 중복 제거가 빗나가 같은 판정이 두 번 실린다 — 조용히."""
    with pytest.raises(ValidationError):
        FinOpsGraphInput.model_validate(make_finops_input(evidences=[
            dict(RULE_EVIDENCE, content={"evaluation": dict(RULE_RESULT, health_score=4)}),
        ]))


def test_two_rule_evidences_rejected():
    """최상위가 어느 쪽을 비추는지 정할 근거가 없다."""
    with pytest.raises(ValidationError):
        FinOpsGraphInput.model_validate(make_finops_input(evidences=[
            RULE_EVIDENCE,
            dict(RULE_EVIDENCE, evidence_id="ev-rule-002"),
        ]))


def test_no_rule_evidence_valid():
    # 근거가 없으면 대조할 것이 없다 — 최상위만 실린다
    assert FinOpsGraphInput.model_validate(make_finops_input(evidences=[])).evidences == []


def test_asset_evidence_rejected_in_graph_input():
    """자산은 asset_context로 들어간다 — 근거로도 실으면 같은 값이 두 번 간다."""
    with pytest.raises(ValidationError):
        FinOpsGraphInput.model_validate(make_finops_input(evidences=[{
            "evidence_id": "ev-asset-001",
            "evidence_type": "ASSET",
            "content": {"collection_run_id": "run-20260814-001", "asset": ASSET_CONTEXT},
        }]))


def test_capabilities_reject_duplicates():
    with pytest.raises(ValidationError):
        FinOpsGraphInput.model_validate(
            make_finops_input(capabilities=[CAPABILITY, CAPABILITY])
        )


SUMMARY3 = ["저활성 EC2입니다.", "현재 부하 대비 과대 스펙입니다.", "다운사이징을 제안합니다."]
DRAFT = {
    "runbook_id": "RUNBOOK_EC2_RIGHTSIZING",
    "target_arn": EC2_ARN,
    "parameters": {"target_instance_type": "t3.small"},
    "evidence_ids": ["ev-001"],
}


def test_output_succeeded_valid():
    out = AgentGraphOutput.model_validate({
        "invocation_status": "SUCCEEDED",
        "summary_lines": SUMMARY3,
        "reviewed_risk_level": "HIGH",
        "candidates": [DRAFT],
    })
    assert out.candidates[0].runbook_id.value in AI_RECOMMENDABLE_RUNBOOK_IDS


def test_output_no_proposal_valid():
    out = AgentGraphOutput.model_validate({
        "invocation_status": "NO_PROPOSAL",
        "summary_lines": SUMMARY3,
        "reviewed_risk_level": "LOW",
        "candidates": [],
    })
    assert out.candidates == []


def test_output_failed_valid():
    out = AgentGraphOutput.model_validate({"invocation_status": "FAILED"})
    assert out.summary_lines == [] and out.candidates == []
    assert out.reviewed_risk_level is None
    assert out.failure_reason is None  # 사유를 싣기 전의 생산자


def test_output_failed_carries_failure_reason():
    out = AgentGraphOutput.model_validate(
        {"invocation_status": "FAILED", "failure_reason": "SOURCE_ADDRESS_UNSUPPORTED"}
    )
    assert out.failure_reason.value == "SOURCE_ADDRESS_UNSUPPORTED"


@pytest.mark.parametrize("payload", [
    {"invocation_status": "SUCCEEDED", "summary_lines": SUMMARY3, "reviewed_risk_level": "HIGH",
     "candidates": [DRAFT], "failure_reason": "MODEL_UNAVAILABLE"},
    {"invocation_status": "NO_PROPOSAL", "summary_lines": SUMMARY3, "candidates": [],
     "failure_reason": "NO_ACTION_AVAILABLE"},
    {"invocation_status": "FAILED", "failure_reason": "UNKNOWN_REASON"},
])
def test_output_failure_reason_only_on_failed(payload):
    with pytest.raises(ValidationError):
        AgentGraphOutput.model_validate(payload)


@pytest.mark.parametrize("payload", [
    {"invocation_status": "NO_PROPOSAL", "summary_lines": SUMMARY3,
     "no_action_reason": "NACL_TARGET_UNAVAILABLE"},
    # 진단 호출이 실패해도 서버가 확정한 조치 없음 이유는 실패 사유와 함께 남는다
    {"invocation_status": "FAILED", "failure_reason": "MODEL_REFUSAL",
     "no_action_reason": "SOURCE_ADDRESS_UNSUPPORTED"},
])
def test_output_carries_the_server_no_action_reason_on_no_proposal_and_failed(payload):
    out = AgentGraphOutput.model_validate(payload)
    assert out.model_dump(mode="json")["no_action_reason"] == payload["no_action_reason"]


@pytest.mark.parametrize("payload", [
    {"invocation_status": "SUCCEEDED", "summary_lines": SUMMARY3, "candidates": [DRAFT],
     "no_action_reason": "NO_ACTION_AVAILABLE"},
    {"invocation_status": "NO_PROPOSAL", "summary_lines": SUMMARY3, "no_action_reason": "UNKNOWN"},
])
def test_output_rejects_no_action_reason_beside_candidates_or_outside_the_vocabulary(payload):
    with pytest.raises(ValidationError):
        AgentGraphOutput.model_validate(payload)


GUARDDUTY_FINDING_ARN = "arn:aws:guardduty:ap-northeast-2:123456789012:detector/d-1/finding/f-1"


def make_threat(target_arn=EC2_ARN, *, context="uncaptured"):
    """GuardDuty THREAT 근거. context는 접수 사본의 모양 — uncaptured · captured · None(사본 없음)."""
    content = {"event": {
        "threat_event_id": "thr-20260814-001", "source_event_id": "f-1",
        "event_type": "GUARDDUTY_FINDING", "target_arn": target_arn,
        "occurred_at": "2026-08-14T09:00:00Z", "collected_at": "2026-08-14T09:00:01Z",
        "deduplication_key": "guardduty:f-1",
        "payload": {
            "finding_id": "f-1", "finding_type": "Recon:IAMUser/MaliciousIPCaller", "severity": 5.0,
            "resource_type": "AccessKey", "region": "ap-northeast-2",
            "finding_region": "ap-northeast-2",
            "first_seen_at": "2026-08-14T08:00:00Z", "last_seen_at": "2026-08-14T09:00:00Z",
        },
    }}
    if context == "uncaptured":
        content["context"] = {"captured_at": "2026-08-14T09:00:02Z", "target_status": "not_collected"}
    elif context == "captured":
        content["context"] = {
            "captured_at": "2026-08-14T09:00:02Z", "target_status": "available",
            "target": {"collection_run_id": "run-20260814-001", "asset": ASSET_CONTEXT},
        }
    return {"evidence_id": "ev-threat-001", "evidence_type": "THREAT", "content": content}


def make_diagnosis_input(**over):
    """서버가 빈 메뉴를 확정한 진단 전용 입력 — 접수 사본이 대상을 확보하지 못한 탐지."""
    return make_secops_input(**{
        "asset_context": None, "evidences": [make_threat(GUARDDUTY_FINDING_ARN)],
        "isolation_execution": None, "capabilities": [], "no_action_reason": "NO_ACTION_AVAILABLE",
        **over,
    })


def test_secops_diagnosis_input_keeps_an_uncaptured_target_without_an_asset():
    sec = SecOpsGraphInput.model_validate(make_diagnosis_input())
    assert sec.asset_context is None and sec.capabilities == []
    assert sec.no_action_reason.value == "NO_ACTION_AVAILABLE"
    captured = SecOpsGraphInput.model_validate(make_diagnosis_input(
        asset_context=ASSET_CONTEXT, evidences=[make_threat(context="captured")],
        no_action_reason="NACL_TARGET_UNAVAILABLE",
    ))
    assert captured.asset_context.arn == EC2_ARN


@pytest.mark.parametrize("over", [
    {"no_action_reason": None},                             # 빈 메뉴인데 서버가 확정한 이유가 없다
    {"capabilities": make_secops_input()["capabilities"]},  # 메뉴가 있는데 조치 없음 이유가 붙었다
    # 사본이 없는 기존 근거로는 대상 미확보를 확정할 수 없다 — 자산을 비울 근거가 없다
    {"evidences": [make_threat(GUARDDUTY_FINDING_ARN, context=None)]},
    {"evidences": []},
    # 사본이 대상을 확보했는데 자산을 비우거나, 사본과 다른 자산을 싣는다
    {"evidences": [make_threat(context="captured")]},
    {"asset_context": dict(ASSET_CONTEXT, state="stopped"), "evidences": [make_threat(context="captured")]},
    {"no_action_reason": "UNKNOWN"},
])
def test_secops_diagnosis_input_rejects_unconfirmed_or_fabricated_context(over):
    with pytest.raises(ValidationError):
        SecOpsGraphInput.model_validate(make_diagnosis_input(**over))


def test_actionable_contracts_serialize_as_before_without_the_no_action_field():
    """조치 경로의 입력·출력 직렬화(계측 입력·요청 지문의 원천)에 새 칸이 끼지 않는다."""
    assert "no_action_reason" not in SecOpsGraphInput.model_validate(
        make_secops_input()).model_dump(mode="json")
    assert "no_action_reason" not in AgentGraphOutput.model_validate({
        "invocation_status": "NO_PROPOSAL", "summary_lines": SUMMARY3,
    }).model_dump(mode="json")


@pytest.mark.parametrize("payload", [
    {"invocation_status": "PENDING"},        # Terminal 아님 — Workflow 저장용 상태
    {"invocation_status": "IN_PROGRESS"},
    {"invocation_status": "SUCCEEDED", "summary_lines": SUMMARY3, "candidates": []},
    {"invocation_status": "SUCCEEDED", "summary_lines": ["한 줄"], "candidates": [DRAFT]},
    {"invocation_status": "NO_PROPOSAL", "summary_lines": SUMMARY3, "candidates": [DRAFT]},
    {"invocation_status": "FAILED", "summary_lines": SUMMARY3},
    {"invocation_status": "FAILED", "reviewed_risk_level": "LOW"},
    {"invocation_status": "SUCCEEDED", "summary_lines": SUMMARY3, "candidates": [DRAFT, DRAFT]},
])
def test_output_violations(payload):
    with pytest.raises(ValidationError):
        AgentGraphOutput.model_validate(payload)
