"""SecOps 조치 없음 진단 평가 자산(D01~D06) — 모델 호출 없이 입력·선택·배선만 확인한다.

여기의 통과는 합성 입력 조립, 서버 이유, 요청 지문, 호출 상한이 맞는다는 뜻이다. 실제 모델이 근거 3줄을
잘 쓰는지·거절하지 않는지는 확인하지 않으며, 그것은 유료 실행 전에는 미검증이다.
"""

import json
from copy import deepcopy

import pytest
from ai import agent
from ai.agent import SecOpsDiagnosisOutput
from ai.evaluation.secops import cli, diagnosis, runner
from ai.evaluation.secops.dataset import ROOT, digest, fixture_nacl_rule_numbers, load_cases, read_json
from ai.evaluation.secops.diagnosis import (
    DIAGNOSIS_CASE_IDS,
    PRESETS,
    load_all_answers,
    load_all_cases,
    load_diagnosis_answers,
    load_diagnosis_cases,
    validate_diagnosis_case,
)
from ai.evaluation.secops.request_fingerprints import request_manifest
from ai.evaluation.secops.scoring import score_structured
from ai.model_client import FakeAIModelClient
from config import Settings
from schemas.agents import AgentGraphOutput

REASONS = {
    "D01": "NO_ACTION_AVAILABLE", "D02": "NO_ACTION_AVAILABLE", "D03": "NO_ACTION_AVAILABLE",
    "D04": "NO_ACTION_AVAILABLE", "D05": "SOURCE_ADDRESS_UNSUPPORTED", "D06": "NACL_TARGET_UNAVAILABLE",
}
ASSET_ABSENT = {"D02", "D03"}  # 접수 사본이 대상 미확보를 기록한 시나리오


def _client(case):
    return FakeAIModelClient([SecOpsDiagnosisOutput(
        observation="관측 대역이다.", diagnosis="해석 대역이다.", rationale="이유 대역이다.",
    )])


def _stdout(capsys, *argv):
    assert cli.main(list(argv)) == 0
    return json.loads(capsys.readouterr().out)


@pytest.fixture
def offline_cli(monkeypatch):
    """원본 드리프트 검사는 외부 원천 파일을 읽는다. 이 테스트의 대상이 아니므로 끄고, 모델 클라이언트는 막는다."""
    monkeypatch.setattr(cli, "check_sources", lambda cases: None)
    monkeypatch.setattr(cli, "check_derived_sources", lambda cases: None)

    def forbidden(settings):
        raise AssertionError("offline evaluation must not build a model client")

    monkeypatch.setattr(cli, "build_openai_model_client", forbidden)


def test_six_scenarios_load_with_the_server_confirmed_reason_and_an_empty_menu():
    cases = load_diagnosis_cases()
    assert [case.case_id for case in cases] == DIAGNOSIS_CASE_IDS
    for case in cases:
        data = case.graph_input
        assert data.capabilities == []
        assert data.no_action_reason.value == REASONS[case.case_id]
        assert (data.asset_context is None) == (case.case_id in ASSET_ABSENT)
        assert len(data.evidences) == 1


def test_scenario_kinds_cover_the_requested_menu_and_reuse_existing_fixtures():
    by_id = {case.case_id: case.graph_input for case in load_diagnosis_cases()}
    types = {case_id: data.evidences[0].content.event.event_type.value for case_id, data in by_id.items()}
    assert types == {"D01": "GUARDDUTY_FINDING", "D02": "GUARDDUTY_FINDING", "D03": "GUARDDUTY_FINDING",
                     "D04": "OPEN_IP", "D05": "SSH_BRUTE_FORCE", "D06": "SSH_BRUTE_FORCE"}
    # D01은 C01 인벤토리의 EC2 사본을 그대로 쓴다. 자산을 새로 지어내지 않는다.
    c01_target = read_json(ROOT / "inventory.json")["cases"]["C01"]["target"]["asset"]
    assert by_id["D01"].asset_context.model_dump(mode="json") == c01_target
    assert by_id["D01"].evidences[0].content.event.target_arn == c01_target["arn"]
    # D02는 인벤토리 밖 EC2에 대한 GuardDuty Instance 탐지다. SSH 이벤트가 아니며 대상 ARN은 EC2다.
    d02 = by_id["D02"].evidences[0].content.event
    inventory_arns = {item["target"]["asset"]["arn"] for item in read_json(ROOT / "inventory.json")["cases"].values()}
    assert d02.payload.resource_type == "Instance" and ":instance/" in d02.target_arn
    assert d02.target_arn not in inventory_arns and by_id["D02"].asset_context is None
    assert by_id["D02"].no_action_reason.value == "NO_ACTION_AVAILABLE"
    # D03의 대상은 자산이 아닌 GuardDuty 탐지 ARN이고, D05는 IPv6 출발지만 C01과 다르다.
    assert ":guardduty:" in by_id["D03"].evidences[0].content.event.target_arn
    assert by_id["D05"].evidences[0].content.event.payload.source_ip == "2001:db8::10"
    # D06은 직접 연결 NACL이 둘이라 하나로 정할 수 없다.
    targets = [r for r in by_id["D06"].asset_context.relationships if r.relation_type.value == "PROTECTED_BY"]
    assert len(targets) == 2


@pytest.mark.parametrize("case_id", sorted(ASSET_ABSENT))
def test_missing_target_is_an_explicit_intake_snapshot_not_a_fabricated_asset(case_id):
    case = next(item for item in load_diagnosis_cases() if item.case_id == case_id)
    context = case.graph_input.evidences[0].content.context
    assert context.target_status == "not_collected" and context.target is None
    assert context.related_assets == [] and case.graph_input.asset_context is None
    payload = agent._secops_diagnosis_payload(case.graph_input)
    assert payload["asset"] is None
    assert fixture_nacl_rule_numbers(case.graph_input) == {}


def test_frozen_input_that_no_longer_matches_the_production_assembler_is_rejected():
    record = deepcopy(read_json(diagnosis.FIXTURES)["cases"][0])
    record["graph_input"]["initial_risk"]["initial_risk_level"] = "LOW"
    with pytest.raises(ValueError, match="differs from current assembler"):
        validate_diagnosis_case(record)
    record = deepcopy(read_json(diagnosis.FIXTURES)["cases"][0])
    record["expected_no_action_reason"] = "SOURCE_ADDRESS_UNSUPPORTED"
    with pytest.raises(ValueError, match="expected no-action reason"):
        validate_diagnosis_case(record)


def test_answers_must_match_the_server_reason_and_never_expect_a_candidate(monkeypatch):
    cases = load_diagnosis_cases()
    answers = load_diagnosis_answers(cases)
    assert {key: value.no_action_reason for key, value in answers.items()} == REASONS
    assert all(value.allowed_statuses == ["NO_PROPOSAL"] and value.candidate is None
               for value in answers.values())
    changed = deepcopy(read_json(diagnosis.ANSWERS))
    changed["cases"][0]["no_action_reason"] = "SOURCE_ADDRESS_UNSUPPORTED"
    monkeypatch.setattr(diagnosis, "read_json", lambda path: changed)
    with pytest.raises(ValueError, match="disagrees with the server input"):
        load_diagnosis_answers(cases)


def test_request_replay_makes_one_diagnosis_request_per_case_without_a_model():
    cases = load_diagnosis_cases()
    manifest = request_manifest(cases, load_all_answers(load_all_cases()))
    assert [(item["case_id"], item["status"]) for item in manifest] == [(c, "NO_PROPOSAL") for c in DIAGNOSIS_CASE_IDS]
    for item in manifest:
        assert [request["response_model"] for request in item["requests"]] == ["SecOpsDiagnosisOutput"]
    # 같은 입력이면 같은 지문이다. 서로 다른 시나리오는 서로 다른 요청이다.
    assert manifest == request_manifest(cases, load_all_answers(load_all_cases()))
    assert len({item["requests"][0]["sha256"] for item in manifest}) == len(manifest)


@pytest.mark.parametrize("case_id", DIAGNOSIS_CASE_IDS)
def test_runner_exercises_each_scenario_with_a_test_double_and_keeps_the_server_reason(case_id):
    case = next(item for item in load_diagnosis_cases() if item.case_id == case_id)
    record = runner.run_one(case, 1, _client(case))
    assert record["data_source"] == "test_double" and record["model_calls"] == 1
    assert record["output"]["invocation_status"] == "NO_PROPOSAL"
    assert record["output"]["no_action_reason"] == REASONS[case_id]
    assert record["output"]["candidates"] == [] and len(record["output"]["summary_lines"]) == 3
    assert not record["dispatcher_rejected"] and record["failure_kind"] is None
    answer = load_all_answers(load_all_cases())[case_id]
    assert score_structured(AgentGraphOutput.model_validate(record["output"]), answer).verdict == "PASS"


def test_scoring_fails_a_missing_wrong_or_candidate_bearing_diagnosis():
    case = load_diagnosis_cases()[0]
    answer = load_all_answers(load_all_cases())["D01"]
    output = runner.run_one(case, 1, _client(case))["output"]
    for update, reason in (({"no_action_reason": None}, "no_action_reason"),
                           ({"no_action_reason": "SOURCE_ADDRESS_UNSUPPORTED"}, "no_action_reason")):
        score = score_structured(AgentGraphOutput.model_validate({**output, **update}), answer)
        assert score.verdict == "FAIL" and reason in score.reasons
    failed = AgentGraphOutput(invocation_status="FAILED", failure_reason="MODEL_REFUSAL",
                              no_action_reason=case.graph_input.no_action_reason)
    assert score_structured(failed, answer).verdict == "FAIL"


def test_dispatcher_rejects_a_diagnosis_output_that_drops_the_server_reason():
    case = load_diagnosis_cases()[5]  # D06
    record = runner.run_one(case, 1, _client(case))
    dropped = AgentGraphOutput.model_validate({**record["graph_output"], "no_action_reason": None})
    checked = runner.verify_graph_output(case.graph_input, dropped, case.graph_input.incident_id,
                                         nacl_rule_numbers={})
    assert checked.invocation_status.value == "FAILED"
    assert checked.failure_reason.value == "SERVER_VALUE_MISMATCH"
    assert checked.no_action_reason.value == "NACL_TARGET_UNAVAILABLE"


def test_named_sets_keep_the_default_ten_distinct_from_the_seven_case_and_sixteen_case_runs():
    assert PRESETS["primary"] == [case.case_id for case in load_cases()] and len(PRESETS["primary"]) == 10
    assert PRESETS["diagnosis"] == [*DIAGNOSIS_CASE_IDS, "C10"]
    assert len(PRESETS["union"]) == 16 and set(PRESETS["union"]) == set(PRESETS["primary"]) | set(DIAGNOSIS_CASE_IDS)


def test_estimate_sizes_each_selection_without_a_model_or_key(offline_cli, capsys):
    default = _stdout(capsys, "--estimate", "--repeats", "10")
    named = _stdout(capsys, "--estimate", "--preset", "diagnosis", "--repeats", "10")
    union = _stdout(capsys, "--estimate", "--preset", "union", "--repeats", "10")
    explicit = _stdout(capsys, "--estimate", "--cases", "D01", "C10", "--repeats", "10")
    assert (default["preset"], default["graph_runs"], default["model_calls_upper_bound"]) == (None, 100, 100)
    assert named["case_ids"] == [*DIAGNOSIS_CASE_IDS, "C10"] and named["preset"] == "diagnosis"
    assert (named["graph_runs"], named["model_calls_upper_bound"]) == (70, 70)
    # 합의한 진단 실행은 호출당 물리 시도 1회(재시도 없음)다. 다른 선택의 기본 시도 수는 그대로다.
    assert named["settings"]["OPENAI_MAX_ATTEMPTS"] == 1 and named["http_attempts_upper_bound"] == 70
    assert default["settings"]["OPENAI_MAX_ATTEMPTS"] > 1
    assert default["http_attempts_upper_bound"] == 100 * default["settings"]["OPENAI_MAX_ATTEMPTS"]
    assert union["model_calls_upper_bound"] == 160 and len(union["case_ids"]) == 16
    assert explicit["model_calls_upper_bound"] == 20
    # 주평가 10건의 승인 지문은 진단 자산을 더해도 바뀌지 않는다. 진단 선택은 답지 지문이 따로 묶인다.
    approved = read_json(ROOT / "prompt_snapshot.json")["approved"]
    assert default["answers_sha256"] == digest(read_json(ROOT / "answers.json")) == approved["answers_sha256"]
    assert default["inputs_sha256"] == approved["inputs_sha256"]
    assert default["request_sha256"] == approved["request_sha256"]
    assert named["answers_sha256"] != default["answers_sha256"]


def test_default_check_inputs_lists_only_the_primary_set_and_keeps_the_no_call_controls(offline_cli, capsys):
    result = _stdout(capsys)
    assert [item["case_id"] for item in result["cases"]] == PRESETS["primary"]
    assert result["controls_without_model_calls"] == ["N01", "N02"]
    listed = _stdout(capsys, "--preset", "diagnosis")
    assert [item["case_id"] for item in listed["cases"]] == PRESETS["diagnosis"]


def test_selection_errors_and_run_requires_explicit_output(offline_cli):
    for argv in (["--preset", "diagnosis", "--cases", "D01"], ["--cases", "D07"], ["--cases", "N01"],
                 ["--cases", "D01", "D01"], ["--run", "--preset", "diagnosis"]):
        with pytest.raises(SystemExit):
            cli.main(argv)


def test_new_run_for_the_named_set_is_a_seventy_call_plan_and_never_a_baseline_candidate():
    cases = {case.case_id: case for case in load_all_cases()}
    selected = [cases[case_id] for case_id in PRESETS["diagnosis"]]
    settings = Settings(_env_file=None, DATABASE_URL="unused", **{
        name: Settings.model_fields[name].default for name in runner.SETTING_NAMES
    })
    run = runner.new_run(selected, 10, settings, "plan-only")
    assert run["model_calls_upper_bound"] == 70 and run["case_ids"] == PRESETS["diagnosis"]
    assert "no-action diagnosis" in run["scope"] and run["state"] == "RUNNING" and run["records"] == []
    # 진단 선택은 주평가 전체 세트가 아니므로 평가 기준 후보가 될 수 없다.
    result = runner.report(run, selected, load_all_answers(load_all_cases()))
    assert result["full_primary_set"] is False and result["baseline_candidate"] is False
    assert result["real_model_measurement"] is False and result["diagnosis_case_ids"] == DIAGNOSIS_CASE_IDS
