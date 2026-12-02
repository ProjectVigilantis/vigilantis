"""저장된 SecOps Incident 입력으로 실제 모델 그래프 1회. DB 결과 저장·AWS 변경 없음.

조치 메뉴가 있는 입력은 후보 번호를 정하기 위한 현재 NACL 조회를 수행한다. 서버가 빈 메뉴를
확정한 진단 전용 입력(자산 사본이 없을 수 있다)은 운영 분석과 같이 NACL 조회 없이 진단 호출 1회다.
정지된 테넌트의 Incident는 운영 분석처럼 새로 분석하지 않는다(ADR-0012 §3).

실행 전에 모델 1열·그래프 1회(모델 호출 1회, SDK 재시도 별도)의 비용과
예상 시간을 확인하고 승인을 받는다. 입력 ID는 --incident-id로 명시한다.
"""

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for path in (ROOT / "apps/core-api", ROOT / "packages"):
    sys.path.insert(0, str(path))

from agent_dispatcher import (  # noqa: E402
    build_graph_input,
    list_open_secops_rule_numbers,
    resolve_secops_rule_numbers,
    tenant_suspended,
    verify_graph_output,
)
from ai.agent import run_secops_graph  # noqa: E402
from ai.openai_client import build_openai_model_client  # noqa: E402
from db.repositories import incidents as incidents_repo
from db.session import get_session_factory  # noqa: E402
from schemas.agents import SecOpsGraphInput  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--incident-id", required=True)
    parser.add_argument("--check-input", action="store_true", help="모델 호출 없이 입력 조립만 확인")
    args = parser.parse_args()
    with get_session_factory()() as db:
        graph_input = build_graph_input(db, args.incident_id)
        if not isinstance(graph_input, SecOpsGraphInput):
            parser.error("SECOPS Incident가 필요합니다")
        if tenant_suspended(db, incidents_repo.get_incident(db, args.incident_id).tenant_id):
            parser.error("정지된 테넌트의 Incident는 새로 분석하지 않습니다")
        open_rule_numbers = list_open_secops_rule_numbers(db, graph_input)
    if args.check_input:
        print(json.dumps({"input_valid": True, "model_calls": 0,
                          "capabilities": [item.runbook_id.value for item in graph_input.capabilities]}))
        return
    numbers = resolve_secops_rule_numbers(graph_input, open_rule_numbers=open_rule_numbers)
    output = verify_graph_output(
        graph_input,
        run_secops_graph(graph_input, client=build_openai_model_client(), nacl_rule_numbers=numbers),
        args.incident_id,
        nacl_rule_numbers=numbers,
    )
    # 원본 모델 응답·프롬프트 대신 공개 계약으로 검증한 분석 결과만 출력한다.
    print(output.model_dump_json(indent=2))
    if output.invocation_status.value == "FAILED":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
