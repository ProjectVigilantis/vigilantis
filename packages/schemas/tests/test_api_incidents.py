"""GET /api/v1/incidents/{id} 외부 DTO 계약 테스트 (확정 설계 4.3).

핵심 불변식: FINOPS↔위험 대응 축 null, summary_lines 0|3, 추천은 본편 7종만,
복구 조치는 롤백 3종만, 상태↔목록 정합, 같은 runbook_id 제안 중복 금지.
"""

import pytest
from pydantic import ValidationError

from schemas.api.analysis import AnalysisResult, AnalysisResultStatus
from schemas.api.incidents import (
    AutoIsolationBlock,
    ExecutionSummaryItem,
    IncidentCategory,
    IncidentListItem,
    IncidentResponse,
    IncidentsResponse,
    IncidentStatus,
    RecommendationItem,
    ResponseMode,
    RiskLevel,
)
from schemas.runbooks import AI_RECOMMENDABLE_RUNBOOK_IDS, ROLLBACK_RUNBOOK_IDS


def make_secops_incident(**over):
    """설계 4.3 예시 JSON 기반의 유효 SECOPS Incident."""
    base = {
        "incident_id": "inc-20260812-001",
        "title": "SSH 브루트포스 — i-0123",
        "subject_arn": "arn:aws:ec2:ap-northeast-2:123456789012:instance/i-0123",
        "category": "SECOPS",
        "status": "AWAITING_APPROVAL",
        "initial_risk_level": "HIGH",
        "reviewed_risk_level": "HIGH",
        "response_mode": "PRE_MITIGATION_0_5S",
        "summary_lines": [
            "SSH 브루트포스 Mock 이벤트가 감지되었습니다.",
            "대상 EC2는 사전 승인 Runbook으로 격리되었습니다.",
            "공격 IP의 NACL 차단 제안을 검토할 수 있습니다.",
        ],
        "evidence_ids": ["ev-001", "ev-002"],
        "recommendations": [
            {
                "runbook_id": "RUNBOOK_NACL_ADD_DENY",
                "target_arn": "arn:aws:ec2:ap-northeast-2:123456789012:network-acl/acl-0123",
                "display_parameters": {"source_cidr": "203.0.113.10/32"},
            }
        ],
        "executions": [
            {
                "execution_id": "exec-20260812-isolate-001",
                "runbook_id": "RUNBOOK_EC2_ISOLATE",
                "status": "SUCCESS",
                "available_recovery_runbook_ids": ["RUNBOOK_EC2_UNISOLATE"],
                "created_at": "2026-08-12T09:01:00Z",
                "updated_at": "2026-08-12T09:01:01Z",
            }
        ],
        "created_at": "2026-08-12T09:01:00Z",
        "updated_at": "2026-08-12T09:01:02Z",
    }
    base.update(over)
    return base


def make_finops_incident(**over):
    base = make_secops_incident(
        incident_id="inc-20260812-002",
        title=None,
        category="FINOPS",
        status="AWAITING_APPROVAL",
        initial_risk_level=None,
        reviewed_risk_level=None,
        response_mode=None,
        summary_lines=[
            "3일간 CPU 이용률이 5% 미만입니다.",
            "t3.large는 현재 부하 대비 과대 스펙입니다.",
            "t3.small로의 다운사이징을 제안합니다.",
        ],
        evidence_ids=["ev-010"],
        recommendations=[{
            "runbook_id": "RUNBOOK_EC2_RIGHTSIZING",
            "target_arn": "arn:aws:ec2:ap-northeast-2:123456789012:instance/i-0456",
            "display_parameters": {"target_instance_type": "t3.small"},
        }],
        executions=[],
    )
    base.update(over)
    return base


def test_enums_match_contract_exactly():
    assert {s.value for s in IncidentStatus} == {
        "ANALYZING", "AWAITING_APPROVAL", "ACTION_IN_PROGRESS",
        "AWAITING_CLOSURE", "RESOLVED", "FAILED",
    }
    assert {c.value for c in IncidentCategory} == {"FINOPS", "SECOPS"}
    assert {r.value for r in RiskLevel} == {"HIGH", "MEDIUM", "LOW"}
    assert {m.value for m in ResponseMode} == {
        "PRE_MITIGATION_0_5S", "AGENT_WAIT", "TIMEOUT_ISOLATION_1M",
    }


def test_secops_roundtrip_and_z_serialization():
    inc = IncidentResponse.model_validate(make_secops_incident())
    assert inc.status == IncidentStatus.AWAITING_APPROVAL
    dumped = inc.model_dump_json()
    assert '"2026-08-12T09:01:01Z"' in dumped
    assert IncidentResponse.model_validate_json(dumped) == inc


def test_finops_valid_without_risk_axis():
    inc = IncidentResponse.model_validate(make_finops_incident())
    assert inc.initial_risk_level is None and inc.response_mode is None


def test_auto_isolation_block_defaults_to_null_and_round_trips():
    # 상세 전용 칸 — 막혀 있지 않으면 null, 막혀 있으면 이유를 싣는다(#521)
    assert IncidentResponse.model_validate(make_secops_incident()).auto_isolation_block is None
    blocked = IncidentResponse.model_validate(
        make_secops_incident(auto_isolation_block="AUTO_ACTION_DISABLED"))
    assert blocked.auto_isolation_block is AutoIsolationBlock.AUTO_ACTION_DISABLED
    assert IncidentResponse.model_validate_json(blocked.model_dump_json()) == blocked
    with pytest.raises(ValidationError):
        IncidentResponse.model_validate(make_secops_incident(auto_isolation_block="SUSPENDED"))


def test_finops_rejects_auto_isolation_block():
    # FINOPS 에는 위험 대응 축이 없어 자동 발동도 없다
    with pytest.raises(ValidationError, match="auto_isolation_block"):
        IncidentResponse.model_validate(make_finops_incident(auto_isolation_block="AUTO_ACTION_DISABLED"))


def test_list_item_has_no_auto_isolation_block():
    # 목록은 기한 안내를 그리지 않아 싣지 않는다(#521 Q2) — 목록에 넣으면 extra 금지로 거절된다
    with pytest.raises(ValidationError):
        IncidentListItem.model_validate(make_list_item(auto_isolation_block=None))


def test_analyzing_with_empty_lists_valid():
    inc = IncidentResponse.model_validate(make_secops_incident(
        status="ANALYZING", summary_lines=[], recommendations=[], executions=[],
        reviewed_risk_level=None,
    ))
    assert inc.summary_lines == [] and inc.recommendations == []


def test_action_in_progress_valid():
    inc = IncidentResponse.model_validate(make_secops_incident(
        status="ACTION_IN_PROGRESS",
        recommendations=[],
        executions=[{
            "execution_id": "exec-1", "runbook_id": "RUNBOOK_NACL_ADD_DENY",
            "status": "IN_PROGRESS", "available_recovery_runbook_ids": [],
            "created_at": "2026-08-12T09:01:00Z",
            "updated_at": "2026-08-12T09:02:00Z",
        }],
    ))
    assert inc.status == IncidentStatus.ACTION_IN_PROGRESS


# ---------------------------------------------------- 판정 불가 보류 (Issue #249)

HOLD = {
    "reason_code": "PRECHECK_AWS_ERROR",
    "attempts": 5,
    "first_failed_at": "2026-09-14T09:00:00Z",
    "last_failed_at": "2026-09-14T09:04:00Z",
}


def make_execution_item(status, **over):
    base = {
        "execution_id": "exec-1",
        "runbook_id": "RUNBOOK_EC2_RIGHTSIZING",
        "status": status,
        "available_recovery_runbook_ids": [],
        "created_at": "2026-09-14T09:00:00Z",
        "updated_at": "2026-09-14T09:04:00Z",
    }
    base.update(over)
    return base


def test_unverified_execution_requires_its_hold():
    """무엇을 확인하지 못했는지가 관제자 판단의 근거다 — 기록 없는 UNVERIFIED는 오지 않는다."""
    with pytest.raises(ValidationError):
        ExecutionSummaryItem.model_validate(make_execution_item("UNVERIFIED"))

    item = ExecutionSummaryItem.model_validate(
        make_execution_item("UNVERIFIED", verification_hold=HOLD)
    )

    assert item.verification_hold.reason_code == "PRECHECK_AWS_ERROR"
    assert '"2026-09-14T09:04:00Z"' in item.model_dump_json()


@pytest.mark.parametrize("status", ["SUCCESS", "ROLLBACK_INITIATED"])
def test_judged_execution_carries_no_hold(status):
    """판정이 내려진 상태에 보류가 붙어 있으면 성공한 실행에 경고가 그려진다."""
    with pytest.raises(ValidationError):
        ExecutionSummaryItem.model_validate(
            make_execution_item(status, verification_hold=HOLD)
        )


@pytest.mark.parametrize(
    "status", ["IN_PROGRESS", "FAILED", "ROLLED_BACK", "ROLLBACK_FAILED"]
)
def test_hold_rides_on_retrying_or_handed_over_executions(status):
    """재시도 중(IN_PROGRESS)·대조 전 멈춤(FAILED)·관제자 복구가 이어받은 원본은 기록을 싣는다."""
    item = ExecutionSummaryItem.model_validate(
        make_execution_item(status, verification_hold=HOLD)
    )
    assert item.verification_hold.attempts == 5


@pytest.mark.parametrize("over", [
    {"reason_code": "ARN_TARGET_NOT_MANAGED"},   # 다른 단계의 사유 코드
    {"reason_code": "THROTTLED"},                # 등록되지 않은 코드
    {"attempts": 0},
    {"last_failed_at": "2026-09-14T08:59:59Z"},  # 처음보다 앞선 마지막 실패
    {"detail": "조회 실패"},                      # extra 거부
])
def test_hold_contract_violations(over):
    with pytest.raises(ValidationError):
        ExecutionSummaryItem.model_validate(
            make_execution_item("UNVERIFIED", verification_hold={**HOLD, **over})
        )


def test_unverified_execution_leaves_the_incident_failed_and_recoverable():
    """UNVERIFIED는 종료 상태라 인시던트는 FAILED(흐름 진행 불가)로 서고 관제자 원복이 열린다."""
    inc = IncidentResponse.model_validate(make_finops_incident(
        status="FAILED",
        recommendations=[],
        executions=[make_execution_item(
            "UNVERIFIED",
            verification_hold=HOLD,
            available_recovery_runbook_ids=["RUNBOOK_EC2_REVERT_SIZE"],
        )],
    ))
    assert inc.executions[0].status.value == "UNVERIFIED"


@pytest.mark.parametrize("runbook_id", sorted(AI_RECOMMENDABLE_RUNBOOK_IDS))
def test_recommendations_accept_all_main_runbooks(runbook_id):
    item = RecommendationItem.model_validate({
        "runbook_id": runbook_id, "target_arn": "arn:aws:ec2:r:a:x/y",
    })
    assert item.runbook_id.value == runbook_id


@pytest.mark.parametrize("runbook_id", sorted(ROLLBACK_RUNBOOK_IDS))
def test_recommendations_reject_rollback_runbooks(runbook_id):
    # ADR-0004 정책 ②: 롤백 3종은 AI 추천 경로에 못 온다
    with pytest.raises(ValidationError):
        RecommendationItem.model_validate({
            "runbook_id": runbook_id, "target_arn": "arn:aws:ec2:r:a:x/y",
        })


@pytest.mark.parametrize("over", [
    # FINOPS인데 위험 대응 축 잔존
    {"category": "FINOPS", "initial_risk_level": "HIGH"},
    {"category": "FINOPS", "response_mode": "AGENT_WAIT"},
    # summary_lines 개수 위반 (0 또는 3만 허용)
    {"summary_lines": ["한 줄", "두 줄"]},
    # 같은 runbook_id 제안 중복
    {"recommendations": [
        {"runbook_id": "RUNBOOK_NACL_ADD_DENY", "target_arn": "arn:a"},
        {"runbook_id": "RUNBOOK_NACL_ADD_DENY", "target_arn": "arn:b"},
    ]},
    # 상태 ↔ 목록 정합 위반 (케이스마다 위반 1개씩)
    {"status": "AWAITING_APPROVAL", "recommendations": []},   # 제안 0개
    {"status": "ANALYZING", "recommendations": []},           # summary_lines 잔존
    {"status": "ANALYZING", "summary_lines": []},             # recommendations 잔존
    {"status": "ACTION_IN_PROGRESS", "recommendations": []},  # 진행 중 실행 없음
    {"status": "RESOLVED"},                                   # 제안 잔존
    # extra 거부
    {"unknown_field": 1},
])
def test_incident_contract_violations(over):
    with pytest.raises(ValidationError):
        IncidentResponse.model_validate(make_secops_incident(**over))


def test_awaiting_closure_valid_after_a_settled_execution():
    """조치가 끝나고 종료 판단만 남은 자리 — 제안 없음 + 진행 중 실행 없음 + 실행 1건."""
    inc = IncidentResponse.model_validate(
        make_secops_incident(status="AWAITING_CLOSURE", recommendations=[])
    )
    assert inc.status == IncidentStatus.AWAITING_CLOSURE


@pytest.mark.parametrize(
    "over",
    [
        # 제안이 남았으면 아직 승인 대기다 (v1.6 ⑤ — 남은 제안이 있으면 종료 불가)
        {"status": "AWAITING_CLOSURE"},
        # 수행된 조치가 없으면 판단할 것이 없다
        {"status": "AWAITING_CLOSURE", "recommendations": [], "executions": []},
        # 진행 중 실행이 있으면 조치가 끝나지 않았다
        {
            "status": "AWAITING_CLOSURE",
            "recommendations": [],
            "executions": [
                {
                    "execution_id": "exec-1",
                    "runbook_id": "RUNBOOK_EC2_RIGHTSIZING",
                    "status": "IN_PROGRESS",
                    "available_recovery_runbook_ids": [],
                    "created_at": "2026-08-12T09:01:00Z",
                    "updated_at": "2026-08-12T09:01:01Z",
                }
            ],
        },
    ],
)
def test_awaiting_closure_contract_violations(over):
    with pytest.raises(ValidationError):
        IncidentResponse.model_validate(make_secops_incident(**over))


def test_awaiting_approval_rejects_in_progress_execution():
    with pytest.raises(ValidationError):
        IncidentResponse.model_validate(make_secops_incident(executions=[{
            "execution_id": "exec-2", "runbook_id": "RUNBOOK_EC2_ISOLATE",
            "status": "IN_PROGRESS", "available_recovery_runbook_ids": [],
            "created_at": "2026-08-12T09:01:00Z",
            "updated_at": "2026-08-12T09:03:00Z",
        }]))


def test_recovery_ids_reject_main_runbooks():
    # 설계 4.3 명시 사례: NACL_RESTORE는 주 조치라 recommendations 경로 — 복구 목록에 못 온다
    with pytest.raises(ValidationError):
        IncidentResponse.model_validate(make_secops_incident(executions=[{
            "execution_id": "exec-3", "runbook_id": "RUNBOOK_NACL_ADD_DENY",
            "status": "SUCCESS",
            "available_recovery_runbook_ids": ["RUNBOOK_NACL_RESTORE"],
            "created_at": "2026-08-12T09:01:00Z",
            "updated_at": "2026-08-12T09:04:00Z",
        }]))


# --- title (Issue #200: SECOPS 필수 · FINOPS nullable) ---

def test_secops_title_required():
    # 카드 제목 = 위협 이름 — null이면 FE fallback이 자원 ID를 제목으로 쓴다
    with pytest.raises(ValidationError):
        IncidentResponse.model_validate(make_secops_incident(title=None))


def test_finops_title_nullable_and_roundtrip():
    # FINOPS는 진단명이라 분석 전 null이 정상이고, fallback(category+ARN)이 자연스럽다
    without = IncidentResponse.model_validate(make_finops_incident())
    assert without.title is None
    with_title = IncidentResponse.model_validate(
        make_finops_incident(title="t3.large 과대 스펙")
    )
    assert with_title.title == "t3.large 과대 스펙"
    assert IncidentResponse.model_validate_json(with_title.model_dump_json()) == with_title


def test_title_rejects_empty_string():
    # 빈 문자열은 어느 category에서도 계약 위반 — FINOPS fallback 규칙이 null 기준이고,
    # SECOPS는 애초에 위협 이름이 있어야 한다
    with pytest.raises(ValidationError):
        IncidentResponse.model_validate(make_finops_incident(title=""))
    with pytest.raises(ValidationError):
        IncidentResponse.model_validate(make_secops_incident(title=""))


# --- 목록 (GET /api/v1/incidents — Issue #45 코멘트 확정) ---

LIST_ITEM_FIELDS = {
    "incident_id", "title", "subject_arn", "category", "status",
    "initial_risk_level", "reviewed_risk_level", "response_mode", "threat_context",
    "analysis_result", "created_at", "updated_at",
}


def make_list_item(**over):
    base = {
        "incident_id": "inc-20260812-001",
        "title": "SSH 브루트포스 — i-0123",
        "subject_arn": "arn:aws:ec2:ap-northeast-2:123456789012:instance/i-0123",
        "category": "SECOPS",
        "status": "AWAITING_APPROVAL",
        "initial_risk_level": "HIGH",
        "reviewed_risk_level": "HIGH",
        "response_mode": "PRE_MITIGATION_0_5S",
        "created_at": "2026-08-12T09:01:00Z",
        "updated_at": "2026-08-12T09:01:02Z",
    }
    base.update(over)
    return base


def test_list_item_is_exact_subset_of_detail():
    # 부분집합 계약: 목록은 LIST_ITEM_FIELDS와 같고, 전부 상세 모델에도 존재한다
    assert set(IncidentListItem.model_fields) == LIST_ITEM_FIELDS
    assert LIST_ITEM_FIELDS <= set(IncidentResponse.model_fields)


def test_list_envelope_roundtrip():
    resp = IncidentsResponse.model_validate({"items": [
        make_list_item(),
        make_list_item(
            incident_id="inc-20260812-002", title=None, category="FINOPS",
            status="ANALYZING", initial_risk_level=None,
            reviewed_risk_level=None, response_mode=None,
        ),
    ]})
    assert len(resp.items) == 2 and resp.items[1].title is None
    dumped = resp.model_dump_json()
    assert '"items"' in dumped
    assert IncidentsResponse.model_validate_json(dumped) == resp


def test_list_envelope_empty_items_valid():
    assert IncidentsResponse.model_validate({"items": []}).items == []


@pytest.mark.parametrize("over", [
    {"category": "FINOPS", "initial_risk_level": "HIGH",
     "reviewed_risk_level": None, "response_mode": None},  # FINOPS인데 위험도 잔존
    {"title": None},                                        # SECOPS인데 제목 없음 (#200)
    {"title": ""},                                          # 빈 제목 — 계약 위반
    {"unknown_field": 1},                                   # extra 거부
])
def test_list_item_contract_violations(over):
    with pytest.raises(ValidationError):
        IncidentListItem.model_validate(make_list_item(**over))


def test_list_envelope_rejects_bare_array_shape():
    # 계약은 봉투다 — bare 배열이나 봉투 층 추가 필드는 거부
    with pytest.raises(ValidationError):
        IncidentsResponse.model_validate([make_list_item()])
    with pytest.raises(ValidationError):
        IncidentsResponse.model_validate({"items": [], "total": 0})


# --- 위협 문맥 (Issue #362): 관측한 IP와 노출 CIDR은 다른 사실이다 ---

@pytest.mark.parametrize("model,make", [
    (IncidentResponse, make_secops_incident), (IncidentListItem, make_list_item),
])
@pytest.mark.parametrize("context", [
    {"event_type": "SSH_BRUTE_FORCE", "source_ip": "203.0.113.10"},
    {"event_type": "SSH_BRUTE_FORCE", "source_ip": "2001:db8::10"},
    {"event_type": "OPEN_IP", "exposed_cidr": "0.0.0.0/0"},
    {"event_type": "OPEN_IP", "exposed_cidr": "::/0"},
])
def test_threat_context_roundtrip(model, make, context):
    dto = model.model_validate(make(threat_context=context))
    assert dto.model_dump(mode="json")["threat_context"] == context
    assert model.model_validate_json(dto.model_dump_json()) == dto


@pytest.mark.parametrize("model,make", [
    (IncidentResponse, make_secops_incident), (IncidentListItem, make_list_item),
])
@pytest.mark.parametrize("context", [
    {},
    {"event_type": "UNKNOWN", "source_ip": "203.0.113.10"},
    {"event_type": "SSH_BRUTE_FORCE", "exposed_cidr": "0.0.0.0/0"},
    {"event_type": "OPEN_IP", "source_ip": "203.0.113.10"},
    {"event_type": "OPEN_IP", "source_cidr": "0.0.0.0/0"},
    {"event_type": "SSH_BRUTE_FORCE", "source_ip": "not-an-ip"},
    {"event_type": "SSH_BRUTE_FORCE", "source_ip": "203.0.113.10/32"},
    {"event_type": "SSH_BRUTE_FORCE", "source_ip": 12345},
    {"event_type": "OPEN_IP", "exposed_cidr": "0.0.0.0"},
    {"event_type": "OPEN_IP", "exposed_cidr": "192.0.2.1/24"},
    {"event_type": "OPEN_IP", "exposed_cidr": "::/129"},
    {"event_type": "OPEN_IP", "exposed_cidr": "0.0.0.0/0", "source_ip": "203.0.113.10"},
    [{"event_type": "SSH_BRUTE_FORCE", "source_ip": "203.0.113.10"}],
])
def test_threat_context_rejects_invalid_or_mixed_meanings(model, make, context):
    with pytest.raises(ValidationError):
        model.model_validate(make(threat_context=context))


@pytest.mark.parametrize("model,make", [
    (IncidentResponse, make_secops_incident), (IncidentListItem, make_list_item),
])
def test_missing_threat_context_is_explicit_null(model, make):
    assert model.model_validate(make()).model_dump(mode="json")["threat_context"] is None


@pytest.mark.parametrize("model", [IncidentResponse, IncidentListItem])
@pytest.mark.parametrize("context", [
    {"event_type": "SSH_BRUTE_FORCE", "source_ip": "203.0.113.10"},
    {"event_type": "OPEN_IP", "exposed_cidr": "0.0.0.0/0"},
])
def test_finops_rejects_threat_context(model, context):
    data = make_finops_incident(threat_context=context)
    if model is IncidentListItem:
        data = {key: value for key, value in data.items() if key in LIST_ITEM_FIELDS}
    with pytest.raises(ValidationError, match="FINOPS는 threat_context가 null"):
        model.model_validate(data)


#: threat_context 변형이 없는 위협 유형 — 출발지 IP · 노출 대역 같은 외부 경로 칸이 없어 threat_context 가 null 이다.
#: GuardDuty 탐지(#588 C · routers/incidents._to_threat_context). 새 유형은 변형을 두거나 여기에 이유와 함께 적는다.
CONTEXTLESS_EVENT_TYPES = {"GUARDDUTY_FINDING"}


def test_public_threat_discriminator_covers_internal_event_types():
    from schemas.events import ThreatEventType

    schema = IncidentResponse.model_json_schema()
    variants = schema["properties"]["threat_context"]["anyOf"][0]["discriminator"]["mapping"]
    assert set(variants) == {item.value for item in ThreatEventType} - CONTEXTLESS_EVENT_TYPES


@pytest.mark.parametrize("status", ["NO_PROPOSAL", "GUARDRAIL_REJECTED", "UNAVAILABLE"])
def test_awaiting_closure_accepts_no_proposal_or_unavailable_analysis_without_execution(status):
    data = make_secops_incident(
        status="AWAITING_CLOSURE", recommendations=[], executions=[],
        analysis_result={"status": status},
    )
    dto = IncidentResponse.model_validate(data)
    assert dto.analysis_result.status.value == status
    assert IncidentResponse.model_validate_json(dto.model_dump_json()) == dto


@pytest.mark.parametrize("status", [
    None, "PENDING", "IN_PROGRESS", "PROPOSALS_GENERATED", "FAILED",
])
def test_awaiting_closure_rejects_other_analysis_without_execution(status):
    data = make_secops_incident(
        status="AWAITING_CLOSURE", recommendations=[], executions=[],
        analysis_result={"status": status} if status else None,
    )
    with pytest.raises(ValidationError, match="실행 이력 또는 SecOps 무제안·평가 기록 없음"):
        IncidentResponse.model_validate(data)


@pytest.mark.parametrize("model", [IncidentResponse, IncidentListItem])
def test_finops_rejects_analysis_result(model):
    data = make_finops_incident(analysis_result={"status": "NO_PROPOSAL"})
    if model is IncidentListItem:
        data = {key: value for key, value in data.items() if key in LIST_ITEM_FIELDS}
    with pytest.raises(ValidationError, match="SECOPS 전용|FINOPS는 analysis_result"):
        model.model_validate(data)


def test_finops_accepts_no_further_action_resolution():
    data = make_finops_incident(
        status="RESOLVED", recommendations=[], resolution="NO_FURTHER_ACTION",
        resolved_at="2026-08-12T09:01:03Z",
    )
    dto = IncidentResponse.model_validate(data)
    assert dto.resolution.value == "NO_FURTHER_ACTION"
    assert dto.analysis_result is None


def test_resolution_note_requires_resolution():
    with pytest.raises(ValidationError, match="종료 사유는 종료 판단과 함께"):
        IncidentResponse.model_validate(make_secops_incident(resolution_note="별도 조치"))


@pytest.mark.parametrize("status", list(AnalysisResultStatus))
def test_analysis_result_roundtrip_and_default_rejections(status):
    # 조치 없음은 사유 없이 오지 않는다 — 그 밖은 사유 기본값이 null이다
    reason = "NO_ACTION_AVAILABLE" if status is AnalysisResultStatus.NO_ACTION_AVAILABLE else None
    dto = AnalysisResult(status=status, failure_reason=reason)
    assert dto.model_dump(mode="json") == {
        "status": status.value, "guardrail_rejections": [], "failure_reason": reason,
        "no_action_reason": None,
    }
    assert AnalysisResult.model_validate_json(dto.model_dump_json()) == dto


@pytest.mark.parametrize("status, reason", [
    ("NO_ACTION_AVAILABLE", "NO_ACTION_AVAILABLE"),
    ("NO_ACTION_AVAILABLE", "SOURCE_ADDRESS_UNSUPPORTED"),
    ("FAILED", "MODEL_UNAVAILABLE"),
    ("FAILED", "GRAPH_INPUT_UNAVAILABLE"),
    ("FAILED", "INSUFFICIENT_EVIDENCE"),
    ("FAILED", "MODEL_REFUSAL"),
    ("FAILED", None),  # 사유 기록 이전에 닫힌 분석
])
def test_analysis_result_carries_failure_reason_for_failed_and_no_action(status, reason):
    data = {"status": status, "guardrail_rejections": [], "failure_reason": reason,
            "no_action_reason": None}
    assert AnalysisResult.model_validate(data).model_dump(mode="json") == data


@pytest.mark.parametrize("status, failure_reason, no_action_reason", [
    # 진단이 끝난 빈 메뉴 — 상태는 NO_PROPOSAL 그대로이고 이유가 갈래를 가른다
    ("NO_PROPOSAL", None, "NO_ACTION_AVAILABLE"),
    ("NO_PROPOSAL", None, "SOURCE_ADDRESS_UNSUPPORTED"),
    ("NO_PROPOSAL", None, "NACL_TARGET_UNAVAILABLE"),
    # 진단 실패 — 실제 실패 사유와 서버가 확정한 조치 없음 이유가 함께 간다
    ("FAILED", "MODEL_REFUSAL", "NACL_TARGET_UNAVAILABLE"),
    ("FAILED", "MODEL_UNAVAILABLE", "NO_ACTION_AVAILABLE"),
])
def test_analysis_result_carries_the_server_no_action_reason_beside_the_status(
    status, failure_reason, no_action_reason,
):
    data = {"status": status, "guardrail_rejections": [], "failure_reason": failure_reason,
            "no_action_reason": no_action_reason}
    assert AnalysisResult.model_validate(data).model_dump(mode="json") == data


@pytest.mark.parametrize("status", [
    "PROPOSALS_GENERATED", "GUARDRAIL_REJECTED", "PENDING", "IN_PROGRESS", "UNAVAILABLE",
])
def test_analysis_result_keeps_no_action_reason_off_other_statuses(status):
    with pytest.raises(ValidationError):
        AnalysisResult.model_validate({"status": status, "no_action_reason": "NO_ACTION_AVAILABLE"})


def test_analysis_result_rejects_unknown_no_action_reason():
    with pytest.raises(ValidationError):
        AnalysisResult.model_validate({"status": "NO_PROPOSAL", "no_action_reason": "UNKNOWN"})


@pytest.mark.parametrize("status, reason", [
    ("NO_ACTION_AVAILABLE", None),                 # 조치 없음은 사유가 가른다
    ("NO_ACTION_AVAILABLE", "MODEL_UNAVAILABLE"),  # 분석 고장을 조치 없음으로 보이지 않는다
    ("FAILED", "NO_ACTION_AVAILABLE"),             # 조치 없음을 분석 실패로 보이지 않는다
    ("FAILED", "SOURCE_ADDRESS_UNSUPPORTED"),
    ("NO_PROPOSAL", "MODEL_UNAVAILABLE"),          # 실패하지 않은 분석에는 사유가 없다
    ("PROPOSALS_GENERATED", "NO_ACTION_AVAILABLE"),
    ("FAILED", "UNKNOWN_REASON"),
])
def test_analysis_result_rejects_reason_that_contradicts_status(status, reason):
    with pytest.raises(ValidationError):
        AnalysisResult.model_validate({"status": status, "failure_reason": reason})


@pytest.mark.parametrize("reason_code", [None, "PRECHECK_AWS_ERROR"])
def test_analysis_result_serializes_public_rejection(reason_code):
    data = {"status": "GUARDRAIL_REJECTED", "guardrail_rejections": [{
        "runbook_id": "RUNBOOK_NACL_ADD_DENY", "failed_step": "AWS_DRY_RUN",
        "reason_code": reason_code,
    }], "failure_reason": None, "no_action_reason": None}
    assert AnalysisResult.model_validate(data).model_dump(mode="json") == data


@pytest.mark.parametrize("over", [
    {"runbook_id": "UNKNOWN"}, {"failed_step": "UNKNOWN"}, {"reason_code": "UNKNOWN"},
    {"verification_summary": "internal AWS response"},
])
def test_analysis_result_rejects_invalid_or_internal_rejection_fields(over):
    rejection = {"runbook_id": "RUNBOOK_NACL_ADD_DENY", "failed_step": "AWS_DRY_RUN"}
    rejection.update(over)
    with pytest.raises(ValidationError):
        AnalysisResult.model_validate({"status": "GUARDRAIL_REJECTED", "guardrail_rejections": [rejection]})


@pytest.mark.parametrize("data", [{"status": "UNKNOWN"}, {"status": "FAILED", "raw_response": "model output"}])
def test_analysis_result_rejects_invalid_status_or_internal_fields(data):
    with pytest.raises(ValidationError):
        AnalysisResult.model_validate(data)


def test_recommendation_expires_at_defaults_to_null_and_serializes_utc():
    base = {"runbook_id": "RUNBOOK_NACL_RESTORE", "target_arn": "arn:aws:ec2:r:a:x/y"}
    assert RecommendationItem.model_validate(base).expires_at is None

    item = RecommendationItem.model_validate(
        {**base, "expires_at": "2026-11-08T10:30:00+09:00"}
    )
    assert item.model_dump(mode="json")["expires_at"] == "2026-11-08T01:30:00Z"
    assert RecommendationItem.model_validate(item.model_dump(mode="json")) == item
