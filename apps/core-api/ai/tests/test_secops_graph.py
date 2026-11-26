"""SecOps 그래프 계약·노드 단락. 실제 모델·DB·AWS 호출은 하지 않는다.

기본 그래프는 근거 3줄 + decision 1회 호출 뒤 코드가 실행 계획을 조립한다(#583 2단계).
"""

import json
import logging

import pytest

from ai.agent import (
    SECOPS_MODEL_CALLS, SecOpsDiagnosisOutput, SecOpsEvidenceDecisionOutput, run_secops_graph,
)
from ai.capabilities import build_secops_capabilities
from ai.claude_client import _schema_for
from ai.model_client import (
    AIModelRejectedError,
    AIModelUnavailableError,
    FailureKind,
    FakeAIModelClient,
)
from logging_config import JsonLineFormatter
from schemas.agents import SecOpsGraphInput
from schemas.incidents import AgentInvocationStatus
from schemas.runbooks import RunbookId

EC2 = "arn:aws:ec2:ap-northeast-2:123456789012:instance/i-0abc"
NACL = "arn:aws:ec2:ap-northeast-2:123456789012:network-acl/acl-0abc"
NACL_MENU = {"runbook_id": "RUNBOOK_NACL_ADD_DENY", "purpose": "출발지 차단",
             "allowed_target_asset_types": ["NACL"]}


def graph_input(*, nacls=(NACL,), source_ip="203.0.113.10", capability=NACL_MENU):
    return SecOpsGraphInput.model_validate({
        "incident_id": "inc-1",
        "asset_context": {
            "arn": EC2, "resource_id": "i-0abc", "asset_type": "EC2",
            "resource_role": "PRIMARY", "account_id": "123456789012",
            "region": "ap-northeast-2", "state": "running", "spec": {},
            "relationships": [{"relation_type": "PROTECTED_BY", "target_arn": arn} for arn in nacls],
            "evaluation_status": "PENDING", "collected_at": "2026-09-11T00:00:00Z",
        },
        "initial_risk": {
            "threat_event_id": "threat-1", "initial_risk_level": "HIGH",
            "response_mode": "PRE_MITIGATION_0_5S", "reason_codes": ["RISK_SSH_BRUTEFORCE"],
        },
        "evidences": [{"evidence_id": "ev-1", "evidence_type": "THREAT", "content": {
            "event": {
                "threat_event_id": "threat-1", "source_event_id": "source-1",
                "event_type": "SSH_BRUTE_FORCE", "target_arn": EC2,
                "occurred_at": "2026-09-10T23:00:00Z", "collected_at": "2026-09-10T23:00:01Z",
                "deduplication_key": "ssh:1", "payload": {"source_ip": source_ip,
                "failed_attempt_count": 120, "window_seconds": 300},
            },
        }}],
        "capabilities": [capability],
    })


def decided(decision):
    return SecOpsEvidenceDecisionOutput(
        observation="300초 동안 SSH 실패 120회", diagnosis="SSH 반복 공격으로 추정",
        rationale="출발지 차단을 제시하되 정상 통신 영향을 먼저 확인", decision=decision,
    )


def _failure_log(caplog):
    """FAILED 1건당 실패 로그 1줄(#424) — 그 레코드를 돌려준다."""
    records = [r for r in caplog.records if r.getMessage() == "agent_analysis_failed"]
    assert len(records) == 1
    fields = records[0].__dict__
    assert fields["incident_id"] == "inc-1" and fields["domain"] == "SECOPS"
    return records[0]


# ------------------------------------------------------------------------------
# 근거 선행 그래프 — 기본
# ------------------------------------------------------------------------------


def test_evidence_first_is_one_call_and_the_code_assembles_the_nacl_candidate():
    """모델은 decision만 내고 대상·CIDR·protocol·rule number·근거는 입력에서 조립된다."""
    data = graph_input()
    before = data.model_dump(mode="json")
    client = FakeAIModelClient([decided([1])])
    output = run_secops_graph(data, client=client, nacl_rule_numbers={NACL: 7})
    assert output.invocation_status is AgentInvocationStatus.SUCCEEDED
    assert output.reviewed_risk_level is None
    assert output.summary_lines == [
        "300초 동안 SSH 실패 120회", "SSH 반복 공격으로 추정",
        "출발지 차단을 제시하되 정상 통신 영향을 먼저 확인",
    ]
    [candidate] = output.candidates
    assert candidate.runbook_id is RunbookId.RUNBOOK_NACL_ADD_DENY
    assert candidate.target_arn == NACL
    assert candidate.parameters.model_dump() == {
        "rule_number": 7, "cidr_block": "203.0.113.10/32", "protocol": "tcp",
    }
    assert candidate.evidence_ids == ["ev-1"]
    assert len(client.sent) == SECOPS_MODEL_CALLS == 1
    assert data.model_dump(mode="json") == before

    payload = client.sent[0]["user_payload"]
    # 메뉴는 목적 문구만 — Runbook ID·파라미터 명세·조치 대상 목록은 근거 호출에 없다(#243)
    assert payload["available_actions"] == [{"action_id": 1, "purpose": "출발지 차단"}]
    assert "capabilities" not in payload and "action_targets" not in payload
    assert "RUNBOOK_" not in json.dumps(payload, ensure_ascii=False)
    assert payload["initial_risk"]["initial_risk_level"] == "HIGH"
    assert payload["initial_risk_label"] == "높음"
    assert "reviewed_risk_level" not in payload
    assert payload["isolation_execution"] is None
    assert payload["asset"] == data.asset_context.model_dump(mode="json")


@pytest.mark.parametrize("basis, label", [
    ("SINGLE_ATTEMPT", "현재 규칙 기준 단발 시도"),
    ("COUNT_AND_RATE_MET", "현재 규칙 기준 반복 횟수와 빈도 조건을 모두 충족"),
    ("COUNT_ONLY_MET", "현재 규칙 기준 반복 횟수 조건만 충족하며 빈도 조건은 미충족"),
    ("RATE_ONLY_MET", "현재 규칙 기준 짧은 관측 창에 집중된 실패로 빈도 조건만 충족"),
    ("NEITHER_MET", "현재 규칙 기준 반복 횟수와 빈도 조건 모두 미충족"),
])
def test_current_rule_basis_is_sent_as_korean_text(basis, label):
    data = SecOpsGraphInput.model_validate({
        **graph_input().model_dump(), "current_rule_risk_basis": basis,
    })
    client = FakeAIModelClient([decided([])])
    output = run_secops_graph(data, client=client, nacl_rule_numbers={NACL: 1})
    assert output.invocation_status is AgentInvocationStatus.NO_PROPOSAL
    payload = client.sent[0]["user_payload"]
    assert payload["current_rule_risk_basis"] == label
    assert basis not in json.dumps(payload, ensure_ascii=False)
    assert payload["initial_risk"] == data.initial_risk.model_dump(mode="json")


def test_empty_decision_is_no_proposal_with_three_lines():
    client = FakeAIModelClient([decided([])])
    output = run_secops_graph(graph_input(), client=client, nacl_rule_numbers={NACL: 1})
    assert output.invocation_status is AgentInvocationStatus.NO_PROPOSAL
    assert len(output.summary_lines) == 3
    assert output.candidates == [] and output.reviewed_risk_level is None
    assert len(client.sent) == 1


def test_evidence_lines_precede_decision_in_the_requested_schema():
    """보장 ① — 결정을 싣는 호출의 스키마에서 근거 3줄이 decision보다 먼저 온다(#583)."""
    order = ["observation", "diagnosis", "rationale", "decision"]
    assert list(SecOpsEvidenceDecisionOutput.model_json_schema()["properties"]) == order
    # 실제로 나가는 스키마(Claude 어댑터 변환본)도 같은 순서다
    assert list(_schema_for(SecOpsEvidenceDecisionOutput)["properties"]) == order


@pytest.mark.parametrize("decision", [[2], [0], [1, 1]])
def test_decision_that_does_not_match_the_menu_fails_without_another_call(decision, caplog):
    """메뉴 밖·중복 decision은 출력 전체를 FAILED로 낸다. 모델을 다시 부르지 않는다."""
    client = FakeAIModelClient([decided(decision), decided([1])])
    with caplog.at_level(logging.WARNING, logger="vigilantis.ai.agent"):
        output = run_secops_graph(graph_input(), client=client, nacl_rule_numbers={NACL: 1})
    assert output.invocation_status is AgentInvocationStatus.FAILED
    assert output.summary_lines == [] and output.candidates == []
    assert output.reviewed_risk_level is None
    assert len(client.sent) == 1
    record = _failure_log(caplog)
    assert (record.failed_step, record.reason_code) == ("assemble_plan", "DECISION_MISMATCH")
    assert (record.decision_count, record.menu_size) == (len(decision), 1)
    # 모델이 낸 action_id 값은 로그에 남지 않는다 — 건수뿐이다
    logged = json.loads(JsonLineFormatter().format(record))
    assert "decision" not in logged and decision not in list(logged.values())


@pytest.mark.parametrize("data,numbers,reason,details", [
    # 메뉴 빌더는 이 입력에 메뉴를 내지 않지만(ai/capabilities.py) 조립은 대상을 다시 센다
    (graph_input(nacls=(NACL, NACL.replace("acl-0abc", "acl-0def"))), {NACL: 1},
     "SERVER_PARAMETER_UNAVAILABLE", {"target_count": 2}),
    (graph_input(), {}, "SERVER_PARAMETER_UNAVAILABLE", {}),
    (graph_input(source_ip="2001:db8::10"), {NACL: 1}, "SOURCE_ADDRESS_UNSUPPORTED", {}),
    (graph_input(capability={"runbook_id": "RUNBOOK_EC2_ISOLATE", "purpose": "격리",
                             "allowed_target_asset_types": ["EC2"]}), {NACL: 1},
     "SERVER_PARAMETER_UNAVAILABLE", {"runbook_id": "RUNBOOK_EC2_ISOLATE"}),
], ids=["two_nacls", "no_rule_number", "ipv6_source", "no_assembly_rule"])
def test_unassemblable_decision_fails_the_whole_output_without_another_call(
    data, numbers, reason, details, caplog,
):
    client = FakeAIModelClient([decided([1]), decided([1])])
    with caplog.at_level(logging.WARNING, logger="vigilantis.ai.agent"):
        output = run_secops_graph(data, client=client, nacl_rule_numbers=numbers)
    assert output.invocation_status is AgentInvocationStatus.FAILED
    assert output.failure_reason.value == reason
    assert output.summary_lines == [] and output.candidates == []
    assert len(client.sent) == 1
    record = _failure_log(caplog)
    assert (record.failed_step, record.reason_code) == ("assemble_plan", reason)
    for key, value in details.items():
        assert getattr(record, key) == value


def test_model_failure_skips_plan_assembly(caplog):
    client = FakeAIModelClient([])
    with caplog.at_level(logging.WARNING, logger="vigilantis.ai.agent"):
        output = run_secops_graph(graph_input(), client=client, nacl_rule_numbers={NACL: 1})
    assert output.invocation_status is AgentInvocationStatus.FAILED
    assert output.summary_lines == [] and output.candidates == []
    assert len(client.sent) == 1
    record = _failure_log(caplog)
    assert (record.failed_step, record.reason_code) == ("summarize_evidence", "MODEL_UNAVAILABLE")


@pytest.mark.parametrize("entries,expected", [
    ([{"RuleNumber": 100, "RuleAction": "allow"}], 1),
    ([{"RuleNumber": 1, "RuleAction": "deny"}, {"RuleNumber": 100, "RuleAction": "allow"}], 2),
    ([{"RuleNumber": 1, "Egress": True, "RuleAction": "allow"},
      {"RuleNumber": 100, "RuleAction": "allow"}], 1),
    ([{"RuleNumber": 1, "RuleAction": "deny"}, {"RuleNumber": 32767, "RuleAction": "deny"}], 2),
    ([{"RuleNumber": 1, "RuleAction": "allow"}], None),
    ([{"RuleNumber": 1, "RuleAction": "deny"}, {"RuleNumber": 2, "RuleAction": "allow"}], None),
])
def test_nacl_candidate_uses_server_number_before_an_existing_allow(monkeypatch, caplog, entries, expected):
    """서버 조회·조립된 후보·Workflow 검증·precheck가 같은 빈 번호를 쓰고, 없으면 후보를 만들지 않는다."""
    from agent_dispatcher import (
        GraphInputUnavailable,
        resolve_secops_rule_numbers,
        verify_graph_output,
    )
    from schemas.runbook_parameters import build_precheck_parameters
    from services.aws import executor as ex

    acl_id = "acl-0abc123456789def0"
    target = NACL.replace("acl-0abc", acl_id)
    data = graph_input()
    data.asset_context.relationships[0].target_arn = target
    calls = []
    class Ec2:
        def describe_network_acls(self, **kwargs):
            calls.append(kwargs)
            return {"NetworkAcls": [{"Entries": entries}]}
    monkeypatch.setattr(ex, "aws_client", lambda *args: Ec2())
    caplog.set_level(logging.INFO, logger="vigilantis.aws")
    if expected is None:
        with pytest.raises(GraphInputUnavailable, match="PRECHECK_INVALID_STATE"):
            resolve_secops_rule_numbers(data, open_rule_numbers={})
        assert calls == [{"NetworkAclIds": [acl_id]}]
        assert caplog.records[-1].precheck_evidence["detail"] == "no_eligible_inbound_rule_number"
        return
    numbers = resolve_secops_rule_numbers(data, open_rule_numbers={})
    assert numbers == {target: expected}
    selection = caplog.records[-1].precheck_evidence
    assert selection["source"] == "candidate_describe_network_acls"
    assert selection["rule_number"] == expected
    client = FakeAIModelClient([decided([1])])
    output = run_secops_graph(data, client=client, nacl_rule_numbers=numbers)
    # 코드가 조립한 후보는 Workflow 검증(_contract_violation)을 그대로 통과한다
    assert verify_graph_output(data, output, data.incident_id, nacl_rule_numbers=numbers) == output
    candidate = output.candidates[0]
    assert candidate.target_arn == target
    assert candidate.parameters.rule_number == expected
    params = build_precheck_parameters(
        candidate.runbook_id, candidate.parameters, resource_id=acl_id, evidence_ids=candidate.evidence_ids,
    )
    assert ex.precheck(candidate.runbook_id, candidate.target_arn, params).passed
    assert calls == [{"NetworkAclIds": [acl_id]}] * 2


def test_secops_output_rejects_a_rule_number_not_selected_by_the_server(caplog):
    from agent_dispatcher import verify_graph_output

    data = graph_input()
    client = FakeAIModelClient([decided([1])])
    output = run_secops_graph(data, client=client, nacl_rule_numbers={NACL: 1})
    output.candidates[0].parameters.rule_number = 2
    with caplog.at_level(logging.WARNING, logger="vigilantis.agent_dispatcher"):
        checked = verify_graph_output(data, output, data.incident_id, nacl_rule_numbers={NACL: 1})
    assert checked.invocation_status is AgentInvocationStatus.FAILED
    assert checked.candidates == []
    assert [r.reason_code for r in caplog.records
            if r.getMessage() == "agent_output_contract_violation"] == ["SERVER_VALUE_MISMATCH"]


# ------------------------------------------------------------------------------
# 진단 전용 — 서버가 접수 사실로 빈 메뉴를 확정한 입력
# ------------------------------------------------------------------------------

GUARDDUTY_FINDING = "arn:aws:guardduty:ap-northeast-2:123456789012:detector/d-1/finding/f-1"


def guardduty_diagnosis_input():
    """대상을 확보하지 못한 GuardDuty 탐지 — 대상은 탐지 ARN이고 자산 사본은 없다."""
    data = graph_input().model_dump(mode="json")
    data.update(asset_context=None, capabilities=[], no_action_reason="NO_ACTION_AVAILABLE")
    data["evidences"] = [{"evidence_id": "ev-1", "evidence_type": "THREAT", "content": {
        "event": {
            "threat_event_id": "threat-1", "source_event_id": "f-1",
            "event_type": "GUARDDUTY_FINDING", "target_arn": GUARDDUTY_FINDING,
            "occurred_at": "2026-09-10T23:00:00Z", "collected_at": "2026-09-10T23:00:01Z",
            "deduplication_key": "guardduty:f-1", "payload": {
                "finding_id": "f-1", "finding_type": "Recon:IAMUser/MaliciousIPCaller",
                "severity": 5.0, "resource_type": "AccessKey", "region": "ap-northeast-2",
                "finding_region": "ap-northeast-2", "first_seen_at": "2026-09-10T22:00:00Z",
                "last_seen_at": "2026-09-10T23:00:00Z",
            },
        },
        "context": {"captured_at": "2026-09-10T23:00:02Z", "target_status": "not_collected"},
    }}]
    data["initial_risk"].update(response_mode="AGENT_WAIT", initial_risk_level="MEDIUM",
                                reason_codes=["RISK_GUARDDUTY_FINDING"])
    return SecOpsGraphInput.model_validate(data)


def ssh_diagnosis_input(reason, **over):
    """조치 메뉴를 만들 수 없는 SSH 입력 — 서버가 확정한 이유와 빈 메뉴를 싣는다."""
    data = graph_input(**over).model_dump(mode="json")
    data.update(capabilities=[], no_action_reason=reason)
    return SecOpsGraphInput.model_validate(data)


def diagnosed():
    return SecOpsDiagnosisOutput(
        observation="2026-09-10 23:00 UTC에 위협이 관측됐다",
        diagnosis="서버 초기 판정은 중간이며 관측만으로 침해를 확정할 수 없다",
        rationale="자동 조치가 제공되지 않으므로 관제자가 출발지와 대상 기록을 확인한다",
    )


DIAGNOSIS_INPUTS = {
    "guardduty_uncaptured": (guardduty_diagnosis_input, "NO_ACTION_AVAILABLE"),
    "ssh_ipv6": (lambda: ssh_diagnosis_input("SOURCE_ADDRESS_UNSUPPORTED", source_ip="2001:db8::10"),
                 "SOURCE_ADDRESS_UNSUPPORTED"),
    "ssh_no_nacl": (lambda: ssh_diagnosis_input("NACL_TARGET_UNAVAILABLE", nacls=()),
                    "NACL_TARGET_UNAVAILABLE"),
    "ssh_two_nacls": (lambda: ssh_diagnosis_input(
        "NACL_TARGET_UNAVAILABLE", nacls=(NACL, NACL.replace("acl-0abc", "acl-0def"))),
        "NACL_TARGET_UNAVAILABLE"),
}


@pytest.mark.parametrize("case", sorted(DIAGNOSIS_INPUTS))
def test_empty_menu_is_one_diagnosis_call_without_an_action_choice(case):
    """빈 메뉴는 결정 칸 없는 진단 호출 1회 → NO_PROPOSAL + 서버 이유. 실행 계획·NACL 값은 열리지 않는다."""
    build, reason = DIAGNOSIS_INPUTS[case]
    data = build()
    client = FakeAIModelClient([diagnosed()])
    output = run_secops_graph(data, client=client, nacl_rule_numbers={})
    assert output.invocation_status is AgentInvocationStatus.NO_PROPOSAL
    assert output.no_action_reason.value == reason
    assert output.summary_lines == [line for line in diagnosed().model_dump().values()]
    assert output.candidates == [] and output.reviewed_risk_level is None
    assert len(client.sent) == SECOPS_MODEL_CALLS == 1

    request = client.sent[0]
    actionable = FakeAIModelClient([decided([])])
    run_secops_graph(graph_input(), client=actionable, nacl_rule_numbers={NACL: 1})
    assert request["system_prompt"] != actionable.sent[0]["system_prompt"]
    payload = request["user_payload"]
    # 고를 메뉴가 없고, 서버 이유는 코드 식별자가 아니라 뜻으로 간다
    assert "available_actions" not in payload and "decision" not in json.dumps(payload)
    assert reason not in json.dumps(payload, ensure_ascii=False)
    assert payload["no_action_basis"]
    assert "RUNBOOK_" not in json.dumps(payload, ensure_ascii=False)
    assert payload["asset"] == (None if data.asset_context is None
                                else data.asset_context.model_dump(mode="json"))
    assert payload["evidences"][0]["content"]["event"] == (
        data.evidences[0].content.event.model_dump(mode="json"))


def test_diagnosis_response_schema_is_the_three_evidence_lines_only():
    order = ["observation", "diagnosis", "rationale"]
    assert list(SecOpsDiagnosisOutput.model_json_schema()["properties"]) == order
    assert list(_schema_for(SecOpsDiagnosisOutput)["properties"]) == order


def test_uncaptured_target_is_sent_as_missing_not_as_an_invented_asset():
    data = guardduty_diagnosis_input()
    client = FakeAIModelClient([diagnosed()])
    run_secops_graph(data, client=client, nacl_rule_numbers={})
    payload = client.sent[0]["user_payload"]
    assert payload["asset"] is None
    context = payload["evidences"][0]["content"]["context"]
    assert context["target_status"] == "not_collected"
    assert context["target_collection_run_id"] is None
    assert payload["evidences"][0]["content"]["event"]["target_arn"] == GUARDDUTY_FINDING


class _RaisingClient:
    def __init__(self, exc):
        self.exc = exc
        self.calls = 0

    def complete(self, request, response_model):
        self.calls += 1
        raise self.exc


@pytest.mark.parametrize("exc, reason", [
    (AIModelRejectedError("거절", kind=FailureKind.REFUSAL), "MODEL_REFUSAL"),
    # 같은 예외 클래스라도 인증·요청 거절은 실제 모델 거절이 아니다
    (AIModelRejectedError("인증 실패", kind=FailureKind.REQUEST_REJECTED), "MODEL_REJECTED"),
    (AIModelRejectedError("분류 없음"), "MODEL_REJECTED"),
    (AIModelUnavailableError("일시 오류", kind=FailureKind.SERVER_ERROR), "MODEL_UNAVAILABLE"),
])
def test_diagnosis_failure_keeps_its_real_reason_and_the_server_no_action_reason(exc, reason, caplog):
    client = _RaisingClient(exc)
    with caplog.at_level(logging.WARNING, logger="vigilantis.ai.agent"):
        output = run_secops_graph(guardduty_diagnosis_input(), client=client, nacl_rule_numbers={})
    assert output.invocation_status is AgentInvocationStatus.FAILED
    assert output.failure_reason.value == reason
    assert output.no_action_reason.value == "NO_ACTION_AVAILABLE"
    assert output.summary_lines == [] and output.candidates == []
    assert client.calls == 1
    record = _failure_log(caplog)
    assert (record.failed_step, record.reason_code) == ("summarize_evidence", reason)


def test_actionable_path_refusal_keeps_the_compatible_reason():
    client = _RaisingClient(AIModelRejectedError("거절", kind=FailureKind.REFUSAL))
    output = run_secops_graph(graph_input(), client=client, nacl_rule_numbers={NACL: 1})
    assert output.failure_reason.value == "MODEL_REJECTED"
    assert output.no_action_reason is None


def test_diagnosis_lines_that_break_the_output_contract_fail_with_the_server_reason():
    data = ssh_diagnosis_input("SOURCE_ADDRESS_UNSUPPORTED", source_ip="2001:db8::10")
    client = FakeAIModelClient([SecOpsDiagnosisOutput(observation="", diagnosis="d", rationale="r")])
    output = run_secops_graph(data, client=client, nacl_rule_numbers={})
    assert output.invocation_status is AgentInvocationStatus.FAILED
    assert output.failure_reason.value == "OUTPUT_CONTRACT_VIOLATION"
    assert output.no_action_reason.value == "SOURCE_ADDRESS_UNSUPPORTED"


def test_workflow_check_holds_the_output_to_the_server_no_action_reason(caplog):
    from agent_dispatcher import verify_graph_output

    data = guardduty_diagnosis_input()
    output = run_secops_graph(data, client=FakeAIModelClient([diagnosed()]), nacl_rule_numbers={})
    assert verify_graph_output(data, output, data.incident_id) == output
    forged = output.model_copy(update={"no_action_reason": None})
    with caplog.at_level(logging.WARNING, logger="vigilantis.agent_dispatcher"):
        checked = verify_graph_output(data, forged, data.incident_id)
    assert checked.invocation_status is AgentInvocationStatus.FAILED
    assert checked.failure_reason.value == "SERVER_VALUE_MISMATCH"
    assert checked.no_action_reason.value == "NO_ACTION_AVAILABLE"
    # 조치 경로 출력에 조치 없음 이유가 붙어 와도 서버 입력과 달라 거절된다
    actionable = graph_input()
    stray = run_secops_graph(actionable, client=FakeAIModelClient([decided([])]),
                             nacl_rule_numbers={NACL: 1}).model_copy(
        update={"no_action_reason": data.no_action_reason})
    assert verify_graph_output(actionable, stray, actionable.incident_id).failure_reason.value == (
        "SERVER_VALUE_MISMATCH")


def test_capability_menu_requires_ssh_and_direct_nacl_relation():
    from schemas.events import ThreatEventType

    asset = graph_input().asset_context
    assert len(build_secops_capabilities(asset=asset, event_type=ThreatEventType.SSH_BRUTE_FORCE)) == 1
    assert build_secops_capabilities(asset=asset, event_type=ThreatEventType.OPEN_IP) == []
    asset.relationships[0].relation_type = "SECURED_BY"
    assert build_secops_capabilities(asset=asset, event_type=ThreatEventType.SSH_BRUTE_FORCE) == []
