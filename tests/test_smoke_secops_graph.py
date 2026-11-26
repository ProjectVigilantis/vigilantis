"""scripts/smoke_secops_graph.py — 운영 분석 경로와 같은 두 입력 모양(조치·진단 전용)을 받는가.

스모크는 실제 모델을 부르는 도구라, 여기서는 DB 세션·NACL 조회(DB·AWS)·모델을 전부 대역으로 바꾸고
진입점(main) 그대로 돌린다. 과금 호출 0회. 그래프·출력 검증은 실제 코드다.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "scripts" / "smoke_secops_graph.py"
for path in (REPO_ROOT / "apps/core-api", REPO_ROOT / "packages"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

import agent_dispatcher  # noqa: E402
from ai.agent import SecOpsDiagnosisOutput, SecOpsEvidenceDecisionOutput  # noqa: E402
from ai.model_client import FakeAIModelClient  # noqa: E402
from db.repositories import incidents as incidents_repo  # noqa: E402
from schemas.agents import SecOpsGraphInput  # noqa: E402
from schemas.api.tenants import TenantStatus  # noqa: E402

EC2 = "arn:aws:ec2:ap-northeast-2:123456789012:instance/i-0abc"
NACL = "arn:aws:ec2:ap-northeast-2:123456789012:network-acl/acl-0abc"
FINDING = "arn:aws:guardduty:ap-northeast-2:123456789012:detector/d-1/finding/f-1"
RISK = {"threat_event_id": "threat-1", "initial_risk_level": "MEDIUM",
        "response_mode": "AGENT_WAIT", "reason_codes": ["RISK_SSH_BRUTEFORCE"]}


def _actionable() -> SecOpsGraphInput:
    """SSH IPv4 · 직접 NACL 하나 — 조치 메뉴가 있는 입력."""
    return SecOpsGraphInput.model_validate({
        "incident_id": "inc-1",
        "asset_context": {
            "arn": EC2, "resource_id": "i-0abc", "asset_type": "EC2",
            "resource_role": "PRIMARY", "account_id": "123456789012",
            "region": "ap-northeast-2", "state": "running", "spec": {},
            "relationships": [{"relation_type": "PROTECTED_BY", "target_arn": NACL}],
            "evaluation_status": "PENDING", "collected_at": "2026-09-11T00:00:00Z",
        },
        "initial_risk": RISK,
        "evidences": [{"evidence_id": "ev-1", "evidence_type": "THREAT", "content": {"event": {
            "threat_event_id": "threat-1", "source_event_id": "source-1",
            "event_type": "SSH_BRUTE_FORCE", "target_arn": EC2,
            "occurred_at": "2026-09-10T23:00:00Z", "collected_at": "2026-09-10T23:00:01Z",
            "deduplication_key": "ssh:1",
            "payload": {"source_ip": "203.0.113.10", "failed_attempt_count": 120, "window_seconds": 300},
        }}}],
        "capabilities": [{"runbook_id": "RUNBOOK_NACL_ADD_DENY", "purpose": "출발지 차단",
                          "allowed_target_asset_types": ["NACL"]}],
    })


def _diagnosis() -> SecOpsGraphInput:
    """대상을 확보하지 못한 GuardDuty 탐지 — 자산 사본 없음 · 빈 메뉴 · 서버가 확정한 이유."""
    return SecOpsGraphInput.model_validate({
        "incident_id": "inc-1",
        "asset_context": None,
        "initial_risk": {**RISK, "reason_codes": ["RISK_GUARDDUTY_FINDING"]},
        "evidences": [{"evidence_id": "ev-1", "evidence_type": "THREAT", "content": {
            "event": {
                "threat_event_id": "threat-1", "source_event_id": "f-1",
                "event_type": "GUARDDUTY_FINDING", "target_arn": FINDING,
                "occurred_at": "2026-09-10T23:00:00Z", "collected_at": "2026-09-10T23:00:01Z",
                "deduplication_key": "guardduty:f-1", "payload": {
                    "finding_id": "f-1", "finding_type": "Recon:IAMUser/MaliciousIPCaller",
                    "severity": 5.0, "resource_type": "AccessKey", "region": "ap-northeast-2",
                    "finding_region": "ap-northeast-2", "first_seen_at": "2026-09-10T22:00:00Z",
                    "last_seen_at": "2026-09-10T23:00:00Z",
                },
            },
            "context": {"captured_at": "2026-09-10T23:00:02Z", "target_status": "not_collected"},
        }}],
        "capabilities": [],
        "no_action_reason": "NO_ACTION_AVAILABLE",
    })


class _Recorder:
    def __init__(self, result):
        self.result, self.calls = result, []

    def __call__(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        return self.result


@pytest.fixture()
def smoke(monkeypatch):
    """스모크 진입점과 대역들. 입력의 Incident는 ACTIVE 테넌트 소속으로 시작한다."""
    spec = importlib.util.spec_from_file_location("smoke_secops_graph_under_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    stubs = SimpleNamespace(
        module=module, client=None, tenant_status=TenantStatus.ACTIVE,
        open_numbers=_Recorder({NACL: {101}}), current_number=_Recorder((102, None)),
    )
    monkeypatch.setattr(module, "get_session_factory", lambda: lambda: nullcontext(object()))
    monkeypatch.setattr(incidents_repo, "get_incident",
                        lambda db, incident_id: SimpleNamespace(tenant_id="tenant-1"))
    monkeypatch.setattr(agent_dispatcher.tenants_repo, "get_tenant_status",
                        lambda db, tenant_id: stubs.tenant_status)
    monkeypatch.setattr(incidents_repo, "list_open_nacl_rule_numbers", stubs.open_numbers)
    monkeypatch.setattr(agent_dispatcher, "resolve_nacl_add_deny_rule_number", stubs.current_number)

    def client():
        assert stubs.client is not None, "이 입력은 모델 클라이언트를 만들지 않아야 한다"
        return stubs.client

    monkeypatch.setattr(module, "build_openai_model_client", client)

    def run(graph_input, *args):
        monkeypatch.setattr(module, "build_graph_input", lambda db, incident_id: graph_input)
        monkeypatch.setattr(sys, "argv", ["smoke_secops_graph.py", "--incident-id", "inc-1", *args])
        module.main()

    stubs.run = run
    return stubs


def test_check_input_accepts_a_diagnosis_input_without_an_asset_or_nacl_lookup(smoke, capsys):
    smoke.run(_diagnosis(), "--check-input")

    assert json.loads(capsys.readouterr().out) == {"input_valid": True, "model_calls": 0, "capabilities": []}
    assert (smoke.open_numbers.calls, smoke.current_number.calls) == ([], [])


def test_diagnosis_run_is_one_model_call_without_any_rule_lookup(smoke, capsys):
    smoke.client = FakeAIModelClient([SecOpsDiagnosisOutput(
        observation="2026-09-10 23:00 UTC에 GuardDuty 탐지가 관측됐다",
        diagnosis="서버 초기 판정은 중간이며 관측만으로 침해를 확정할 수 없다",
        rationale="자동 조치가 제공되지 않으므로 관제자가 탐지 대상을 직접 확인한다",
    )])

    smoke.run(_diagnosis())

    output = json.loads(capsys.readouterr().out)
    assert (output["invocation_status"], output["no_action_reason"], output["candidates"]) == (
        "NO_PROPOSAL", "NO_ACTION_AVAILABLE", [],
    )
    assert len(smoke.client.sent) == 1
    assert (smoke.open_numbers.calls, smoke.current_number.calls) == ([], [])


def test_actionable_input_keeps_its_rule_lookups_and_check_output(smoke, capsys):
    smoke.run(_actionable(), "--check-input")

    assert json.loads(capsys.readouterr().out) == {
        "input_valid": True, "model_calls": 0, "capabilities": ["RUNBOOK_NACL_ADD_DENY"],
    }
    assert smoke.current_number.calls == []  # 입력 확인은 AWS 조회 전에 끝난다

    smoke.client = FakeAIModelClient([SecOpsEvidenceDecisionOutput(
        observation="300초 동안 SSH 실패 120회", diagnosis="SSH 반복 공격으로 추정",
        rationale="출발지 차단을 제시한다", decision=[1],
    )])
    smoke.run(_actionable())

    [candidate] = json.loads(capsys.readouterr().out)["candidates"]
    assert (candidate["target_arn"], candidate["parameters"]["rule_number"]) == (NACL, 102)
    assert [kwargs["target_arns"] for _, kwargs in smoke.open_numbers.calls] == [[NACL], [NACL]]
    assert [(args, kwargs["excluded_rule_numbers"]) for args, kwargs in smoke.current_number.calls] == [
        ((NACL,), {101}),
    ]


@pytest.mark.parametrize("make_input", [_actionable, _diagnosis], ids=["actionable", "diagnosis"])
def test_suspended_tenant_is_refused_before_any_lookup_or_model_call(smoke, make_input):
    smoke.tenant_status = TenantStatus.SUSPENDED

    with pytest.raises(SystemExit) as refused:
        smoke.run(make_input())

    assert refused.value.code == 2
    assert (smoke.open_numbers.calls, smoke.current_number.calls) == ([], [])
