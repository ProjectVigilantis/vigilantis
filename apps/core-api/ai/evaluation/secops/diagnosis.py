"""서버가 빈 메뉴를 확정한 SecOps 진단 시나리오 D01~D06의 오프라인 입력·답지·선택 묶음.

입력은 합성 접수 사본이며 실제 AWS 수집·탐지 정책이 아니다. 그래프 입력은 운영 조립 함수가 만든 값을
동결한 것이고 적재 때 같은 원천에서 다시 조립해 대조한다. 읽는 과정에서 모델·DB·AWS를 부르지 않는다.
답지는 서버가 확정한 이유와 유효한 무제안 구조만 확인한다 — 요약 문장의 품질은 판정하지 않는다.
"""

from __future__ import annotations

from datetime import datetime
from types import SimpleNamespace

from agent_dispatcher import assemble_secops_input
from schemas.agents import SecOpsGraphInput
from schemas.evidence import EvidenceItem
from security.risk_evaluator import evaluate_threat
from security.threat_normalizer import normalize_guardduty_finding, normalize_mock_input

from .dataset import FIXED_CASE_IDS, ROOT, EvalCase, load_cases, read_json
from .scoring import Answer, load_answers

DIAGNOSIS_CASE_IDS = [f"D{i:02}" for i in range(1, 7)]
# 이름 붙은 선택 묶음. 호출 상한은 사례 수 × 반복 × 사례당 모델 호출 1회다.
#   primary   C01~C10 기본 10건 (조치 경로 기준선 세트)
#   diagnosis D01~D06 + 기존 통제 C10 = 7건 (7×10 = 70호출)
#   union     16건 전체
PRESETS = {
    "primary": list(FIXED_CASE_IDS),
    "diagnosis": [*DIAGNOSIS_CASE_IDS, "C10"],
    "union": [*FIXED_CASE_IDS, *DIAGNOSIS_CASE_IDS],
}
FIXTURES = ROOT / "diagnosis-fixtures.json"
ANSWERS = ROOT / "diagnosis-answers.json"


def _normalize(source: dict, collected_at: datetime, threat_event_id: str):
    if source["kind"] == "guardduty_finding":
        return normalize_guardduty_finding(
            source["finding"], account_id=source["account_id"], region=source["region"],
            collected_at=collected_at, threat_event_id=threat_event_id,
        )
    if source["kind"] == "mock_observation":
        return normalize_mock_input(
            source["observation"], collected_at=collected_at, threat_event_id=threat_event_id,
        )
    raise ValueError(f"Unknown diagnosis source kind: {source['kind']}")


def validate_diagnosis_case(record: dict) -> EvalCase:
    """원천 관측·접수 사본에서 운영 조립 함수로 다시 만든 입력이 동결본과 같아야 한다."""
    case_id, ids = record["case_id"], record["ids"]
    frozen = SecOpsGraphInput.model_validate(record["graph_input"])
    event = _normalize(
        record["source"], datetime.fromisoformat(record["collected_at"]), ids["threat_event_id"],
    )
    risk = evaluate_threat(event)
    threat = EvidenceItem.model_validate({
        "evidence_id": ids["evidence_id"], "incident_id": ids["incident_id"],
        "evidence_type": "THREAT", "source_type": "threat_event", "source_id": event.threat_event_id,
        "content": {"event": event.model_dump(mode="json"), "context": record["context"]},
        "occurred_at": event.occurred_at, "collected_at": event.collected_at,
    })
    incident = SimpleNamespace(
        incident_id=ids["incident_id"], subject_arn=event.target_arn,
        threat_event_id=event.threat_event_id, initial_risk_level=risk.initial_risk_level,
        initial_risk_reason_codes=risk.reason_codes,
    )
    assembled = assemble_secops_input(incident=incident, threat=threat, executions=[])
    if assembled != frozen:
        raise ValueError(f"{case_id}: frozen graph input differs from current assembler")
    if (assembled.no_action_reason is None or assembled.capabilities
            or assembled.no_action_reason.value != record["expected_no_action_reason"]):
        raise ValueError(f"{case_id}: server did not confirm the expected no-action reason")
    return EvalCase(case_id, record["title"], assembled, record["provenance"])


def load_diagnosis_cases() -> list[EvalCase]:
    records = read_json(FIXTURES)["cases"]
    if [record["case_id"] for record in records] != DIAGNOSIS_CASE_IDS:
        raise ValueError("Diagnosis set must contain D01 through D06 exactly once in order")
    for record in records:
        if record["evaluation_role"] != "diagnosis_scenario":
            raise ValueError("Unknown evaluation role")
    cases = [validate_diagnosis_case(record) for record in records]
    if len({case.graph_input.incident_id for case in cases}) != len(cases):
        raise ValueError("Incident IDs must be unique across cases")
    return cases


def load_diagnosis_answers(cases: list[EvalCase]) -> dict[str, Answer]:
    answers = [Answer.model_validate(value) for value in read_json(ANSWERS)["cases"]]
    by_id = {case.case_id: case for case in cases}
    if [answer.case_id for answer in answers] != list(by_id):
        raise ValueError("Diagnosis answer IDs must match the diagnosis inputs exactly")
    for answer in answers:
        expected = by_id[answer.case_id].graph_input.no_action_reason
        if (answer.action_policy != "DIAGNOSIS" or answer.allowed_statuses != ["NO_PROPOSAL"]
                or answer.candidate is not None or expected is None
                or answer.no_action_reason != expected.value):
            raise ValueError(f"{answer.case_id}: diagnosis answer disagrees with the server input")
    return {answer.case_id: answer for answer in answers}


def load_all_cases() -> list[EvalCase]:
    return [*load_cases(), *load_diagnosis_cases()]


def load_all_answers(cases: list[EvalCase]) -> dict[str, Answer]:
    """주평가 답지와 진단 답지를 합친다. 두 파일은 각각 자기 사례 전체를 분모로 검증한다."""
    primary = [case for case in cases if case.case_id in FIXED_CASE_IDS]
    diagnosis = [case for case in cases if case.case_id in DIAGNOSIS_CASE_IDS]
    return {**load_answers(primary), **load_diagnosis_answers(diagnosis)}
