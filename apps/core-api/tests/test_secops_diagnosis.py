"""SecOps 진단 전용 입력과 조회 판정 — DB·모델·AWS 없이 저장된 THREAT·접수 사본만으로 본다.

서버가 빈 메뉴를 확정하는 자리는 입력 조립(agent_dispatcher.assemble_secops_input)이고, 그 이유를 공개
응답으로 옮기는 자리는 incident_analysis.analysis_result_from이다. 저장·조회 왕복과 플랫폼 활동 로그는
DB 통합 테스트(test_agent_dispatcher · test_workflow_platform_events)가 본다.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

import agent_dispatcher
from agent_dispatcher import GraphInputUnavailable, assemble_secops_input
from db.repositories import executions as executions_repo
from db.repositories import incidents as incidents_repo
from incident_analysis import analysis_result_from
from schemas.api.analysis import AnalysisFailureReason, AnalysisNoActionReason
from schemas.api.assets import AssetItem
from schemas.api.incidents import IncidentCategory, RiskLevel
from schemas.evidence import EvidenceItem
from schemas.incidents import AgentInvocationStatus
from schemas.runbooks import RunbookId

ACCOUNT, REGION = "123456789012", "ap-northeast-2"
PREFIX = f"arn:aws:ec2:{REGION}:{ACCOUNT}:"
EC2 = PREFIX + "instance/i-0a1b2c3d4e5f00001"
SG = PREFIX + "security-group/sg-00000000000000001"
FINDING = f"arn:aws:guardduty:{REGION}:{ACCOUNT}:detector/d-1/finding/f-1"
THREAT_ID = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c70"


def _nacl(index: int) -> str:
    return PREFIX + f"network-acl/acl-0000000000000000{index}"


def _asset(arn, asset_type, spec, nacls=()):
    return {
        "arn": arn, "resource_id": arn.split("/")[-1], "asset_type": asset_type,
        "resource_role": "RUNBOOK_SUPPORT" if asset_type == "NACL" else "PRIMARY",
        "account_id": ACCOUNT, "region": REGION,
        "state": "running" if asset_type == "EC2" else None, "spec": spec,
        "relationships": [{"relation_type": "PROTECTED_BY", "target_arn": arn_} for arn_ in nacls],
        "evaluation_status": "NOT_APPLICABLE" if asset_type == "NACL" else "PENDING",
        "collected_at": "2026-09-17T00:00:00Z",
    }


def _ec2(nacl_count=1):
    nacls = [_nacl(index) for index in range(nacl_count)]
    return _asset(EC2, "EC2", {}, nacls), [_asset(arn, "NACL", {"is_default": False}) for arn in nacls]


def _captured(target, related=()):
    return {
        "captured_at": "2026-09-17T00:00:02Z", "target_status": "available",
        "target": {"collection_run_id": "run-1", "asset": target},
        "related_assets": [{"collection_run_id": "run-1", "asset": item} for item in related],
    }


UNCAPTURED = {"captured_at": "2026-09-17T00:00:02Z", "target_status": "not_collected"}


def _event(event_type, target_arn, payload):
    return {
        "threat_event_id": THREAT_ID, "source_event_id": "src-1", "event_type": event_type,
        "target_arn": target_arn, "occurred_at": "2026-09-17T00:00:00Z", "payload": payload,
        "deduplication_key": f"{event_type}:1", "collected_at": "2026-09-17T00:00:01Z",
    }


def _ssh(source_ip="203.0.113.10"):
    return _event("SSH_BRUTE_FORCE", EC2, {
        "source_ip": source_ip, "failed_attempt_count": 120, "window_seconds": 300,
    })


def _guardduty(target_arn, resource_type):
    return _event("GUARDDUTY_FINDING", target_arn, {
        "finding_id": "f-1", "finding_type": "UnauthorizedAccess:EC2/SSHBruteForce", "severity": 5.0,
        "resource_type": resource_type, "region": REGION, "finding_region": REGION,
        "first_seen_at": "2026-09-16T23:00:00Z", "last_seen_at": "2026-09-17T00:00:00Z",
    })


OPEN_IP = _event("OPEN_IP", SG, {
    "protocol": "tcp", "from_port": 22, "to_port": 22, "source_cidr": "0.0.0.0/0",
})


def _threat(event, context) -> EvidenceItem:
    content = {"event": event} if context is None else {"event": event, "context": context}
    return EvidenceItem.model_validate({
        "evidence_id": "ev-threat", "incident_id": "inc-1", "evidence_type": "THREAT",
        "source_type": "threat_event", "source_id": THREAT_ID, "content": content,
        "occurred_at": "2026-09-17T00:00:00Z", "collected_at": "2026-09-17T00:00:01Z",
    })


def _incident(subject_arn, reason_code="RISK_SSH_BRUTEFORCE"):
    return SimpleNamespace(
        incident_id="inc-1", subject_arn=subject_arn, threat_event_id=THREAT_ID,
        category=IncidentCategory.SECOPS, initial_risk_level=RiskLevel.MEDIUM,
        initial_risk_reason_codes=[reason_code],
    )


def _assemble(event, context, **over):
    return assemble_secops_input(
        incident=_incident(event["target_arn"], **over), threat=_threat(event, context), executions=[],
    )


DIAGNOSIS_CASES = {
    # 탐지 ARN이 대상인 GuardDuty — 사본이 대상을 확보하지 못했다고 기록했다
    "guardduty_finding_arn_uncaptured": (_guardduty(FINDING, "AccessKey"), UNCAPTURED, "NO_ACTION_AVAILABLE"),
    "guardduty_instance_collected": (
        _guardduty(EC2, "Instance"), _captured(*_ec2()), "NO_ACTION_AVAILABLE"),
    "open_ip": (OPEN_IP, _captured(_asset(SG, "SG", {"attached": True, "open_to_world": []})),
                "NO_ACTION_AVAILABLE"),
    "ssh_ipv6": (_ssh("2001:db8::10"), _captured(*_ec2()), "SOURCE_ADDRESS_UNSUPPORTED"),
    "ssh_no_nacl": (_ssh(), _captured(*_ec2(0)), "NACL_TARGET_UNAVAILABLE"),
    "ssh_two_nacls": (_ssh(), _captured(*_ec2(2)), "NACL_TARGET_UNAVAILABLE"),
    "ssh_uncaptured": (_ssh(), UNCAPTURED, "NACL_TARGET_UNAVAILABLE"),
}


@pytest.mark.parametrize("case", sorted(DIAGNOSIS_CASES))
def test_server_confirms_the_empty_menu_from_the_sole_threat_and_its_intake_snapshot(case):
    event, context, reason = DIAGNOSIS_CASES[case]
    reason_code = "RISK_SSH_BRUTEFORCE" if event["event_type"] == "SSH_BRUTE_FORCE" else (
        "RISK_GUARDDUTY_FINDING" if event["event_type"] == "GUARDDUTY_FINDING" else "RISK_OPEN_INGRESS_WORLD")
    data = _assemble(event, context, reason_code=reason_code)
    assert data.capabilities == []
    assert data.no_action_reason is AnalysisNoActionReason(reason)
    # 자산은 저장된 접수 사본에서만 온다 — 미확보면 비우고 지어내지 않는다
    target = context.get("target")
    assert data.asset_context == (None if target is None else AssetItem.model_validate(target["asset"]))
    assert [item.evidence_id for item in data.evidences] == ["ev-threat"]
    assert data.evidences[0].content.event.target_arn == event["target_arn"]


def test_single_nacl_ipv4_ssh_keeps_its_menu_and_serialization():
    data = _assemble(_ssh(), _captured(*_ec2()))
    assert [item.runbook_id for item in data.capabilities] == [RunbookId.RUNBOOK_NACL_ADD_DENY]
    assert data.no_action_reason is None
    assert "no_action_reason" not in data.model_dump(mode="json")


@pytest.mark.parametrize("event", [
    _guardduty(FINDING, "AccessKey"), _ssh("2001:db8::10"), _ssh(),
], ids=["guardduty", "ssh_ipv6", "ssh_ipv4"])
def test_threat_without_an_intake_snapshot_is_insufficient_evidence_without_a_menu_verdict(event):
    """사본이 없는 기존 근거는 무엇을 확보했는지 기록이 없다 — 명시적 미확보(not_collected)와 다르다."""
    with pytest.raises(GraphInputUnavailable) as raised:
        _assemble(event, None)
    assert raised.value.reason is AnalysisFailureReason.INSUFFICIENT_EVIDENCE


@pytest.mark.parametrize("threat, incident", [
    # 위협 근거와 Incident 대상이 다르다
    (_threat(_ssh(), _captured(*_ec2())), _incident(EC2.replace("00001", "00002"))),
    # 저장된 출발지가 주소가 아니다 — 조치 없음 이유로 둔갑시키지 않는다
    (_threat(_ssh("not-an-address"), _captured(*_ec2())), _incident(EC2)),
], ids=["mismatched_target", "corrupted_source"])
def test_mismatched_or_corrupted_threat_is_an_input_failure(threat, incident):
    with pytest.raises(GraphInputUnavailable) as raised:
        assemble_secops_input(incident=incident, threat=threat, executions=[])
    assert raised.value.reason is AnalysisFailureReason.GRAPH_INPUT_UNAVAILABLE


@pytest.mark.parametrize("count, reason", [
    (0, AnalysisFailureReason.INSUFFICIENT_EVIDENCE),    # 진단할 근거가 없다
    (2, AnalysisFailureReason.GRAPH_INPUT_UNAVAILABLE),  # 어느 근거인지 정할 수 없는 손상 입력
])
def test_threat_count_separates_missing_evidence_from_ambiguous_input(monkeypatch, count, reason):
    threat = _threat(_guardduty(FINDING, "AccessKey"), UNCAPTURED)
    row = SimpleNamespace(**{**threat.model_dump(exclude={"content"}),
                             "content": threat.content.model_dump(mode="json")})
    monkeypatch.setattr(incidents_repo, "get_incident", lambda db, incident_id: _incident(FINDING))
    monkeypatch.setattr(incidents_repo, "list_evidence", lambda db, incident_id: [row] * count)
    monkeypatch.setattr(executions_repo, "list_by_incident", lambda db, incident_id: [])
    with pytest.raises(GraphInputUnavailable) as raised:
        agent_dispatcher.build_graph_input(None, "inc-1")
    assert raised.value.reason is reason


# ------------------------------------------------------------------------------
# 조회 판정 — 관제자가 가를 수 있는 분석 결과
# ------------------------------------------------------------------------------


@pytest.mark.parametrize("invocation, failure, no_action, expected", [
    # 메뉴가 있었고 모델이 조치를 제시하지 않았다
    ("NO_PROPOSAL", None, None, ("NO_PROPOSAL", None, None)),
    # 서버가 확정한 빈 메뉴의 진단 — 이유마다 갈린다
    ("NO_PROPOSAL", None, "NO_ACTION_AVAILABLE", ("NO_PROPOSAL", None, "NO_ACTION_AVAILABLE")),
    ("NO_PROPOSAL", None, "SOURCE_ADDRESS_UNSUPPORTED",
     ("NO_PROPOSAL", None, "SOURCE_ADDRESS_UNSUPPORTED")),
    ("NO_PROPOSAL", None, "NACL_TARGET_UNAVAILABLE", ("NO_PROPOSAL", None, "NACL_TARGET_UNAVAILABLE")),
    # 진단 실패 — 실제 실패 사유와 서버 이유가 함께 남는다
    ("FAILED", "MODEL_REFUSAL", "NACL_TARGET_UNAVAILABLE",
     ("FAILED", "MODEL_REFUSAL", "NACL_TARGET_UNAVAILABLE")),
    ("FAILED", "INSUFFICIENT_EVIDENCE", None, ("FAILED", "INSUFFICIENT_EVIDENCE", None)),
    # 진단 도입 전 기록 — 실패 사유로 저장된 조치 없음은 그대로 읽힌다
    ("FAILED", "SOURCE_ADDRESS_UNSUPPORTED", None,
     ("NO_ACTION_AVAILABLE", "SOURCE_ADDRESS_UNSUPPORTED", None)),
])
def test_read_result_separates_each_no_action_outcome(invocation, failure, no_action, expected):
    result = analysis_result_from(
        AgentInvocationStatus(invocation), [],
        failure_reason=None if failure is None else AnalysisFailureReason(failure),
        no_action_reason=None if no_action is None else AnalysisNoActionReason(no_action),
    )
    dumped = result.model_dump(mode="json")
    assert (dumped["status"], dumped["failure_reason"], dumped["no_action_reason"]) == expected
