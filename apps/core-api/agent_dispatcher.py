# ==============================================================================
# [파일 설명]
# AI 분석을 기다리는 Incident를 LangGraph 호출로 넘기는 모듈입니다. (Issue #254·#285)
# incident_intake.py가 만든 Incident와 ai/agent.py의 그래프 사이에 서며, 실행 쪽의
# dispatcher.py와 짝입니다 — 그쪽은 접수된 조치를 AWS 실행으로, 이쪽은 만들어진
# Incident를 AI 호출로 넘깁니다.
#
# 계층 경계 — AI 호출 대상 스캔은 이 모듈 하나가 소유합니다. 스캔이 둘이면 같은
# Incident를 두 주체가 선점합니다. 실제 일은 아래로 내려보냅니다.
#   agent_dispatcher → db/repositories/incidents.py  스캔·선점·회수
#                    → ai/capabilities.py            조치 메뉴 조립
#                    → ai/agent.py                   그래프 호출
#                    → workflows.py                  후보 저장·가드레일·상태 전이
# 마지막 줄이 dispatcher.py와 같은 경계입니다 — 상태 전이와 트랜잭션은 그 계층이
# 소유하고, 이 모듈은 무엇을 언제 넘길지만 정합니다.
#
# 한 건이 가는 순서는 아래 하나입니다.
#   1. 스캔      status=ANALYZING · agent_invocation_status=PENDING. 정지(SUSPENDED) 테넌트의
#                건은 집지 않는다 — 새 AI 분석을 시작하지 않는다(ADR-0012 §3 ①). 선점 뒤에
#                걸린 정지는 고객 계정(NACL 조회)·모델에 들어가기 직전에 다시 읽어, 선점을
#                회수 횟수 없이 놓는다(release_agent_invocation). 대기는 재개 뒤 다시 집힌다.
#   2. 선점      claim_agent_invocation — PENDING→IN_PROGRESS 조건부 UPDATE 1건.
#                성공한 호출자만 그래프를 부릅니다(ADR-0005 결정 2). 실패는 다른
#                주체가 이미 가져간 것이라 건너뜁니다. **선점에 성공하면 곧바로
#                commit해 행 잠금을 놓습니다** — Repository는 commit하지 않으므로
#                (db/repositories/incidents.py) 여기서 끊지 않으면 선점한 행이 잠긴
#                채 4번의 모델 호출 시간을 통과합니다. 4번이 트랜잭션 밖에서 도는
#                전제가 이 commit입니다.
#   3. 입력 빌드 DB에서 읽어 typed snapshot을 만듭니다. Graph Node는 DB를 직접
#                조회하지 않습니다(schemas/agents.py 계약 원칙). **자산 문맥은 최신
#                자산 행이 아니라 Detection 당시 스냅샷입니다** — 아래 별도 항.
#                **조립을 마치면 읽기 트랜잭션도 닫습니다.** 2번에서 commit했더라도
#                여기서 조회를 하면 같은 Session이 트랜잭션을 다시 엽니다(SQLAlchemy
#                autobegin). 조립 후 rollback으로 닫습니다.
#   4. 그래프 호출 **트랜잭션이 닫힌 상태에서만 부릅니다.** 모델 호출은 초 단위라,
#                걸친 채로 부르면 커넥션 1개가 그 시간만큼 트랜잭션에 묶인 채
#                남습니다(선점 행 잠금 자체는 2번의 commit이 이미 놓았습니다).
#   5. 검증      출력 모델 단독으로 볼 수 없어 계약이 Workflow 몫으로 못 박은 둘과,
#                저장 앞단에서만 볼 수 있는 하나를 여기서 봅니다(schemas/agents.py 계약
#                원칙) —
#                ⓐ 후보 evidence_ids ⊆ 입력 Evidence  ⓑ reviewed_risk_level=null(두 도메인)
#                ⓒ PostgreSQL text·jsonb가 담을 수 있는 값인가(NUL 거절)
#                ⓓ 출력의 조치 없음 이유 = 입력에서 서버가 확정한 이유
#                어기면 후보 하나가 아니라 **출력 전체를 FAILED로** 바꿉니다. 어긋난
#                출력에서 성한 후보만 골라 남기면, 서버가 하지 않은 판단이 관제 화면에
#                남습니다(ai/agent.py _validate_output_contract와 같은 처분).
#   6. 저장      workflows.record_agent_analysis 한 번. 후보 적재·가드레일 4단계 1회·
#                Terminal 기록·ANALYZING 이탈이 그 안에서 한 트랜잭션으로 끝납니다.
#                IN_PROGRESS로 남은 채 프로세스가 죽으면 reset_agent_invocation으로
#                회수하며, 회수 대상 판단은 이 계층 몫입니다(Repository docstring).
#                회수는 건당 STALE_CLAIM_RECLAIM_LIMIT회까지이고 그 뒤는 FAILED로 닫습니다 —
#                회수마다 과금되는 재분석이 한 번 더 나가기 때문입니다(#434 §4-2).
#
# **FinOps 입력 빌드의 불변식 둘. 최신 값을 다시 읽는 것으로 대신할 수 없다.**
# ⓐ 최상위 rule_evaluation은 RULE 근거 행에서 읽는다(#243). 근거와 다른 원천이면
#    _incident_payload의 완전 일치 중복 제거를 빗나가 같은 판정이 모델에 두 번 실린다.
# ⓑ 자산 문맥은 ASSET 근거 행의 Detection 스냅샷에서 읽는다(#265). 자산 테이블은
#    수집마다 덮어쓰므로 최신 행을 쓰면 예전 판정과 최신 자산이 한 시점처럼 조립된다.
#    예를 들어 t3.xlarge의 저활성 판정이 이미 t3.medium인 자산에 붙을 수 있다.
#    현재 AWS 상태를 보는 곳은 제안 직후 가드레일 ④ precheck다(ADR-0007).
#    실행 직전 재확인 여부는 workflows.py의 실행 계약을 따른다.
#    ASSET은 asset_context로 전달하며 evidences에 중복해서 싣지 않는다. 후보가 ASSET
#    근거를 인용하지 않는 보장은 그래프 이후 5번 ⓐ의 evidence_ids 대조에서 성립한다.
# 조치 메뉴는 ai/capabilities.py의 빌더를 서비스와 계측이 함께 써 입력 차이를 막는다.
#
# FinOps는 그래프 오류·출력 검증 위반·NO_PROPOSAL·가드레일 전부 거절을 FAILED로 닫는다.
# 뒤 둘은 관제자에게 보여 줄 실행 가능한 조치가 없어 요약을 로그로만 남긴다(#285).
# 입력 불가도 같은 처분이다. 근거 누락·빈 메뉴를 PENDING으로 남기면 다음 스캔에서도
# 같은 입력으로 실패를 반복하기 때문이다(GraphInputUnavailable). FinOps 빈 메뉴는 분석
# 고장이 아니라 제공할 자동 조치가 없는 것이라 사유 코드로 갈라 둔다(#434).
#
# SecOps는 고정 THREAT 근거·초기 판정과 Incident 접수 시 보존한 자산을 조립한다.
# 근거 선행 1회 호출 뒤 코드가 실행 계획을 조립한다(#583).
# 서버가 접수 사실로 빈 메뉴를 확정하면(ai/capabilities.secops_no_action_reason — 위협 유형·
# IPv6 출발지·NACL 대상 0개/여러 개/사본 미확보) 그 이유를 실은 진단 전용 입력을 만든다. 같은
# 그래프가 결정 칸 없는 진단 호출 1회로 근거 3줄만 받고, NACL 조회·규칙 번호 선택·실행 계획·
# 가드레일은 열리지 않는다. 사본이 없는 기존 근거와 THREAT 근거 없음은 INSUFFICIENT_EVIDENCE,
# 손상·불일치는 GRAPH_INPUT_UNAVAILABLE로 모델 전에 닫는다 — 조치 없음 이유를 지어내지 않는다.
# 후보는 입력 근거·조치 대상·저장 가능성을 검증한 뒤 Workflow에 넘긴다.
# FinOps 절감 예상만 잘못된 경우에는 INVALID로 남기고 실행 후보를 유지한다(#347).
# SecOps 그래프는 위험도를 재평가하지 않으며 초기 위험도·사유·대응 모드를 덮어쓰지 않는다.
#
# SecOps는 분석 자체가 실패했을 때만 요약을 비운다. 선행 실행 상태를 우선하며,
# 실행 이력 없이 정상 분석된 무제안·전체 거절은 AWAITING_CLOSURE에서 사용자 종료를
# 기다린다. 분석 결과와 실행 결과는 따로 보존한다(workflows.record_agent_analysis).
# 승인 대기 시각·60초 기한을 기록하되 자동 격리 발동 엔진은 이 모듈 범위 밖이다.
#
# FAILED로 닫히는 자리마다 사유 코드(schemas AnalysisFailureReason)를 로그에 싣는다(#424).
# 이 모듈은 입력 불가와 5번 검증 위반을, 그래프 안의 실패는 ai/agent.py가 남긴다. 한 건의
# 로그 전부에는 incident_id와 선점 시각(agent_invocation_started_at)이 문맥으로 붙는다.
# 같은 코드를 FAILED 출력의 failure_reason에도 실어 6번 저장이 인시던트에 남긴다(#434).
#
# 기동 worker 개수는 dispatcher.py와 같은 전제입니다 — worker 1개. 선점의 잠금 수명이
# 2번의 commit에서 끝나므로, "그래프 진입은 한 주체뿐"이라는 보장은 그 전제 + 스캔
# 비중첩(max_instances=1)에서 성립합니다. ADR-0005가 다중 worker 토폴로지를 별도 결정
# 대상으로 남겼고, 그때는 commit을 넘어 사는 선점(lease 컬럼 등)이 함께 와야 합니다.
# ==============================================================================

from __future__ import annotations

import logging
import ipaddress
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import partial
from typing import Callable, Mapping, NamedTuple, Optional

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.interval import IntervalTrigger
from sqlalchemy.orm import Session, sessionmaker
from pydantic import ValidationError

from schemas.agents import (
    AgentEvidenceInput,
    AgentGraphInput,
    AgentGraphOutput,
    AnalysisFailureReason,
    FinOpsGraphInput,
    SecOpsGraphInput,
    AgentExecutionContext,
)
from schemas.api.actions import ExecutionStatus
from schemas.api.incidents import IncidentCategory, ResponseMode, RiskLevel
from schemas.api.tenants import TenantStatus
from schemas.events import InitialRiskEvaluationResult, ThreatEventType, expected_mode_for
from schemas.runbooks import RunbookId, TriggerSource
from schemas.api.ws import WsEvent, WsEventType
from schemas.evidence import EvidenceItem, EvidenceType
from schemas.incidents import AgentInvocationStatus

import workflows
from ai.agent import (
    FINOPS_MODEL_CALLS,
    REJECTED_TARGET_ARN_LOG_CHARS,
    SECOPS_MODEL_CALLS,
    run_finops_graph,
    run_secops_graph,
)
from ai.capabilities import (
    build_finops_capabilities,
    build_secops_capabilities,
    secops_action_targets,
    secops_no_action_reason,
)
from ai.model_client import AIModelClient
from ai.model_retry import RetryPolicy
from ai.rate_estimator import SAVINGS_MODEL_CALLS, estimate_candidate_savings, savings_context
from ai.openai_client import build_openai_model_client
from config import Settings, get_settings
from db import mappers
from db.repositories import incidents as incidents_repo
from db.repositories import executions as executions_repo
from db.repositories import tenants as tenants_repo
from db.session import get_session_factory
from logging_config import log_context
from realtime import incident_event
from security import soar
from security.risk_evaluator import classify_ssh_risk_basis, evaluate_threat
from services.aws.client import tenant_scope
from services.aws.executor import resolve_nacl_add_deny_rule_number

logger = logging.getLogger("vigilantis.agent_dispatcher")

Publish = Callable[[WsEvent], None]

JOB_ID = "agent_dispatch"

class _UnsupportedIncident(Exception):
    """그래프가 아직 없는 분류 — 선점하지 않고 남긴다."""


class GraphInputUnavailable(Exception):
    """그래프 입력을 만들 수 없다 — 자동 반복 없이 분석 실패로 닫는다.

    reason은 인시던트에 남는 사유 코드다. 메시지(detail)는 로그에만 남긴다.
    """

    def __init__(
        self, message: str,
        reason: AnalysisFailureReason = AnalysisFailureReason.GRAPH_INPUT_UNAVAILABLE,
    ) -> None:
        super().__init__(message)
        self.reason = reason


def tenant_suspended(db: Session, tenant_id: str | None) -> bool:
    """새 AI 분석을 시작하지 않는 테넌트인가(ADR-0012 §3 ①). 소속 없는 기록(NULL)은 정지될 테넌트가 없다.

    잠그지 않는다 — 이 읽기 뒤 트랜잭션을 닫고 NACL 조회·모델 호출로 가므로 FOR SHARE는 그 전에 풀린다.
    """
    return tenant_id is not None and tenants_repo.get_tenant_status(db, tenant_id) is TenantStatus.SUSPENDED


def _rule_lookup_targets(graph_input: SecOpsGraphInput) -> list[str]:
    # 진단 전용 입력(서버가 확정한 빈 메뉴)은 규칙 번호를 정할 NACL이 없다 — 자산 사본이 없을 수도 있다
    if not graph_input.capabilities:
        return []
    return secops_action_targets(graph_input.asset_context)[RunbookId.RUNBOOK_NACL_ADD_DENY.value]


def list_open_secops_rule_numbers(db: Session, graph_input: SecOpsGraphInput) -> dict[str, set[int]]:
    """같은 NACL의 열린 후보가 쓰는 번호(DB). 진단 전용 입력은 조회하지 않는다."""
    targets = _rule_lookup_targets(graph_input)
    return incidents_repo.list_open_nacl_rule_numbers(db, target_arns=targets) if targets else {}


def resolve_secops_rule_numbers(
    graph_input: SecOpsGraphInput, *, open_rule_numbers: Mapping[str, set[int]],
) -> dict[str, int]:
    """입력 스냅샷의 허용 대상만 조회한다. 호출 전에 DB 트랜잭션을 닫아야 한다.

    진단 전용 입력은 대상이 없어 AWS를 부르지 않고 빈 값이다.
    """
    numbers = {}
    for target in _rule_lookup_targets(graph_input):
        number, code = resolve_nacl_add_deny_rule_number(
            target, excluded_rule_numbers=open_rule_numbers.get(target, frozenset()),
        )
        if code is not None or number is None:
            # 입력 자체는 갖춰졌고 서버 몫 값(규칙 번호)만 못 정한 것이라 입력 불가와 가른다.
            raise GraphInputUnavailable(
                f"NACL 규칙 번호 선택 불가: {code.value if code is not None else 'SERVER_PARAMETER_UNAVAILABLE'}",
                reason=AnalysisFailureReason.SERVER_PARAMETER_UNAVAILABLE,
            )
        numbers[target] = number
    return numbers


@dataclass
class AgentDispatchReport:
    """스캔 1회 요약 — 로그와 테스트가 읽는 값이다."""

    scanned: int = 0
    claimed: int = 0       # 선점에 성공한 Incident(정지로 그래프 전에 놓은 suspended 포함)
    succeeded: int = 0     # SUCCEEDED — 요약 3줄 + 후보 1개 이상
    no_proposal: int = 0   # NO_PROPOSAL — 요약 3줄 + 후보 0개
    failed: int = 0        # FAILED — 그래프 오류이거나 Workflow 검증에서 걸린 출력
    skipped: int = 0       # 선점 실패(다른 주체가 이미 가져감)
    suspended: int = 0     # 선점 뒤 테넌트 정지를 보고 모델 호출 전에 놓은 Claim
    unsupported: int = 0   # 지원하지 않는 분류
    reclaimed: int = 0     # 상한을 넘겨 PENDING으로 되돌린 IN_PROGRESS Claim
    exhausted: int = 0     # 회수 횟수가 상한에 닿아 FAILED로 닫은 IN_PROGRESS Claim
    errored: int = 0


# ------------------------------------------------------------------------------
# 회수 — IN_PROGRESS로 남은 Claim
# ------------------------------------------------------------------------------

# 한 Incident를 상한 초과로 되돌리는 최대 횟수. 되돌릴 때마다 과금되는 그래프 호출이
# 한 번 더 나가므로(요약·후보·단가 최대 3회) 분석 시도는 원래 1회 + 회수 2회 = 3회에서
# 끝난다. 첫 회수는 배포 재기동 같은 일회성 중단을, 둘째는 그 재시도의 중단까지 받아 주되
# 셋째부터는 같은 입력으로 같은 자리에서 멈추는 구조적 원인으로 본다(#434 §4-2).
STALE_CLAIM_RECLAIM_LIMIT = 2


def stale_claim_ceiling_seconds(settings: Optional[Settings] = None) -> float:
    """IN_PROGRESS Claim을 고아로 볼 시간 상한. 새 설정 키를 만들지 않고 파생한다.

    **모델 호출 1회의 최악값 × 분석 전체의 최대 호출 수**다. 그래프 뒤 단가 호출도 센다.
    호출 1회의 최악값은 재시도 엔진의 정책(ai/model_retry.py RetryPolicy.worst_case_seconds)
    에서 읽는다 — 매 시도가 제한시간을 다 쓰고 시도 사이마다 서버가 지시한 최대 대기를
    따르는 경우로, 운영 설정 기본값(30초 × 3시도 + 60초 × 2대기)으로 210초 × 3 = 630초다.
    엔진이 출력 재시도 예산을 갖게 되면 그 호출 수까지 이 값에 함께 들어온다.

    **짧게 잡으면 안 된다.** 상한이 실제 최악값보다 짧으면 아직 살아 있는 호출이
    PENDING으로 되돌아가 같은 Incident에 과금되는 그래프 호출이 한 번 더 나가고,
    원래 호출의 finish_agent_invocation은 조건 불일치로 실패한다. 회수 상한에 닿아
    FAILED로 닫힌 뒤에 늦게 도착한 원래 결과도 같은 조건 불일치로 거절되어 errored로
    남는다 — 닫힌 건을 되살리지 않는 것이 상한의 뜻이다. 반대로 길게 잡을 때의
    대가는 죽은 건의 재시도가 그만큼 늦어지는 것뿐이라 비대칭이다.
    """
    settings = settings or get_settings()
    per_call = RetryPolicy.from_settings(settings).worst_case_seconds()
    # 그래프 종료 뒤의 단가 대기도 Claim 수명에 포함한다.
    model_calls = max(
        FINOPS_MODEL_CALLS + SAVINGS_MODEL_CALLS, SECOPS_MODEL_CALLS,
    )
    return per_call * model_calls


def _reclaim_stale_claims(
    db: Session, report: AgentDispatchReport, publish: Optional[Publish]
) -> None:
    """상한을 넘긴 IN_PROGRESS를 PENDING으로 되돌린다. 다음 주기가 다시 집어 간다.

    이미 STALE_CLAIM_RECLAIM_LIMIT만큼 되돌린 건은 되돌리지 않고 FAILED로 닫는다 — 되돌릴
    때마다 같은 Incident에 과금되는 그래프 호출이 또 나가고, 매번 상한까지 멈추는 건은
    다시 불러도 같은 자리에서 멈춘다. 닫는 길은 입력 불가와 같다(_dispatch_one의
    GraphInputUnavailable): 빈 FAILED 출력을 Workflow에 넘겨 Terminal 전이·상태 이탈·
    발행을 한 자리에서 처리한다. 모델 호출은 없다.
    """
    cutoff = datetime.now(timezone.utc) - timedelta(
        seconds=stale_claim_ceiling_seconds()
    )
    for incident_id, reclaim_count in incidents_repo.list_stale_agent_claims(
        db, started_before=cutoff
    ):
        if reclaim_count < STALE_CLAIM_RECLAIM_LIMIT:
            if incidents_repo.reset_agent_invocation(db, incident_id):
                report.reclaimed += 1
                logger.warning(
                    "agent_claim_reclaimed",
                    extra={"incident_id": incident_id, "reclaim_count": reclaim_count + 1},
                )
            # 건마다 commit — 뒤에 올 닫기(record_agent_analysis)가 진입하며 rollback하므로
            # 여기서 끊지 않으면 이 되돌림이 그 rollback에 함께 사라진다
            db.commit()
            continue
        try:
            logger.warning(
                "agent_claim_exhausted",
                extra={
                    "incident_id": incident_id,
                    "reason_code": AnalysisFailureReason.ANALYSIS_RETRY_EXHAUSTED.value,
                    "reclaim_count": reclaim_count,
                    "reclaim_limit": STALE_CLAIM_RECLAIM_LIMIT,
                },
            )
            outcome = workflows.record_agent_analysis(
                db, incident_id, AgentGraphOutput(
                    invocation_status=AgentInvocationStatus.FAILED,
                    failure_reason=AnalysisFailureReason.ANALYSIS_RETRY_EXHAUSTED,
                ),
            )
            report.exhausted += 1
            if publish is not None:
                publish(
                    incident_event(
                        WsEventType.INCIDENT_UPDATED,
                        incident_id=incident_id,
                        occurred_at=outcome.occurred_at,
                    )
                )
        except Exception:  # noqa: BLE001 — 한 건이 닫히지 않아도 나머지 회수는 계속한다
            logger.exception("agent_claim_close_failed", extra={"incident_id": incident_id})
            db.rollback()
            report.errored += 1
    db.commit()


# ------------------------------------------------------------------------------
# 입력 빌드
# ------------------------------------------------------------------------------


def _sole_evidence(
    evidences: list[EvidenceItem], evidence_type: EvidenceType
) -> EvidenceItem:
    """그 유형의 근거 1건. 0건이거나 2건 이상이면 입력을 만들 수 없다.

    2건 이상을 거절하는 것은 최상위 rule_evaluation·asset_context가 어느 쪽을 비추는지
    정할 근거가 없기 때문이다. Incident 1건은 판정 1건에서 나오므로
    (incident_intake.py 저장 순서) 지금 그 조합이 생길 경로는 없다.
    """
    found = [item for item in evidences if item.evidence_type is evidence_type]
    if len(found) != 1:
        raise GraphInputUnavailable(
            f"{evidence_type.value} 근거가 {len(found)}건입니다 (1건이어야 합니다)"
        )
    return found[0]


def build_graph_input(db: Session, incident_id: str) -> AgentGraphInput:
    """Incident 1건 → 그래프 입력 1건. 최상위 rule_evaluation은 RULE 근거 행에서 읽는다."""
    incident = incidents_repo.get_incident(db, incident_id)
    if incident is None:
        raise GraphInputUnavailable(f"Incident를 찾을 수 없습니다: {incident_id}")
    if incident.category is IncidentCategory.SECOPS:
        return _build_secops_input(db, incident)
    if incident.category is not IncidentCategory.FINOPS:
        raise _UnsupportedIncident(incident.category.value)

    evidences = [
        mappers.to_evidence_item(row)
        for row in incidents_repo.list_evidence(db, incident_id)
    ]
    rule_evaluation = _sole_evidence(evidences, EvidenceType.RULE).content.evaluation
    asset = _sole_evidence(evidences, EvidenceType.ASSET).content.asset

    if rule_evaluation.verdict is None:
        raise GraphInputUnavailable("RULE 근거에 판정이 없습니다")
    capabilities = build_finops_capabilities(
        asset_type=asset.asset_type,
        verdict=rule_evaluation.verdict,
        instance_type=getattr(asset.spec, "instance_type", None),
    )
    if not capabilities:
        # 조치 공간의 공백 — 판정이 조치 가능하다고 본 자산에 걸 조치가 메뉴에 없다.
        # 앞단(rule 제외·whitelist)이 고칠 문제이고 이 계층은 실패로 닫는다(Issue #285 범위 밖)
        raise GraphInputUnavailable(
            f"조치 메뉴가 비었습니다: {asset.asset_type.value}/{rule_evaluation.verdict.value}",
            AnalysisFailureReason.NO_ACTION_AVAILABLE,
        )

    return FinOpsGraphInput(
        incident_id=incident_id,
        asset_context=asset,
        rule_evaluation=rule_evaluation,
        # ASSET은 asset_context로 이미 들어갔다 — 근거로도 실으면 같은 값이 두 번 간다
        evidences=[
            AgentEvidenceInput(
                evidence_id=item.evidence_id,
                evidence_type=item.evidence_type,
                content=item.content,
            )
            for item in evidences
            if item.evidence_type is not EvidenceType.ASSET
        ],
        capabilities=capabilities,
    )


def _build_secops_input(db: Session, incident) -> SecOpsGraphInput:
    """접수 시 저장한 사본을 읽으며, 이후 실행 결과는 별도 근거로 유지한다.

    기존 근거에 사본이 없거나 누락됐어도 최신 Inventory로 재구성하지 않는다.
    수집을 기다리며 재조회하지 않고 기존 분석 실패 처리 경로를 따른다.
    진단할 THREAT 근거가 없으면 근거 부족, 둘 이상이면 어느 쪽인지 정할 수 없는 손상 입력이다.
    """
    try:
        evidences = [mappers.to_evidence_item(row)
                     for row in incidents_repo.list_evidence(db, incident.incident_id)]
        threats = [item for item in evidences if item.evidence_type is EvidenceType.THREAT]
        if not threats:
            raise GraphInputUnavailable(
                "THREAT 근거가 없습니다", AnalysisFailureReason.INSUFFICIENT_EVIDENCE,
            )
        if len(threats) != 1:
            raise GraphInputUnavailable(f"THREAT 근거가 {len(threats)}건입니다 (1건이어야 합니다)")
        return assemble_secops_input(
            incident=incident, threat=threats[0],
            executions=executions_repo.list_by_incident(db, incident.incident_id),
        )
    except ValidationError as exc:
        raise GraphInputUnavailable("저장된 SecOps 입력이 계약과 다릅니다") from exc


def assemble_secops_input(*, incident, threat: EvidenceItem, executions) -> SecOpsGraphInput:
    """저장된 THREAT와 이후 실행 기록을 조립한다. 서비스·평가가 같은 경계를 쓴다.

    자산·관계·로그는 THREAT의 접수 시 사본에서만 읽는다. 이 함수는 DB·모델·AWS를
    호출하지 않으며 별도 asset 인자로 저장 사본을 덮어쓸 수 없다.

    사본이 없는 기존 근거는 무엇을 확보했는지 기록이 없어 근거 부족으로 닫는다. 사본이 대상
    미확보(target_status)를 기록했으면 자산 없이 진단한다 — 둘을 같은 처분으로 묶지 않는다.
    """
    try:
        event = threat.content.event
        if (event.target_arn != incident.subject_arn
                or event.threat_event_id != incident.threat_event_id):
            raise GraphInputUnavailable("위협 근거와 Incident 대상이 다릅니다")
        context = threat.content.context
        if context is None:
            raise GraphInputUnavailable(
                "기존 Incident에 생성 시점 근거가 없습니다", AnalysisFailureReason.INSUFFICIENT_EVIDENCE,
            )
        asset = context.target.asset if context.target is not None else None
        # response_mode는 이후 타이머가 바꿀 수 있다. 초기 입력에는 초기 위험도에
        # 대응하는 원래 모드를 복원하고 현재 Incident 대응 모드는 수정하지 않는다.
        initial = InitialRiskEvaluationResult(
            threat_event_id=event.threat_event_id,
            initial_risk_level=incident.initial_risk_level,
            response_mode=expected_mode_for(incident.initial_risk_level),
            reason_codes=incident.initial_risk_reason_codes,
        )
        prior = [execution for execution in executions
                 if execution.trigger_source is TriggerSource.PRE_MITIGATION_0_5S
                 and execution.runbook_id in (RunbookId.RUNBOOK_EC2_ISOLATE,
                                              RunbookId.RUNBOOK_NACL_ADD_DENY)]
        isolation = None
        if prior:
            execution = prior[-1]
            isolation = AgentExecutionContext(
                execution_id=execution.execution_id, runbook_id=execution.runbook_id,
                status=execution.status,
                # 실패·부분 적용은 대상과 영향을 동일시하지 않는다. 성공만 확정한다.
                affected_arns=([execution.target_arn]
                               if execution.status is ExecutionStatus.SUCCESS else []),
                result_summary=execution.error_summary or None,
            )
        # 서버가 접수 사실로 빈 메뉴를 확정하면 진단 전용 입력이다. 이유는 분석 시점에 정해 저장된다
        no_action = secops_no_action_reason(event=event, asset=asset)
        capabilities = [] if no_action is not None else build_secops_capabilities(
            asset=asset, event_type=event.event_type, prior_isolation=isolation,
        )
        basis = None
        if event.event_type is ThreatEventType.SSH_BRUTE_FORCE and evaluate_threat(event) == initial:
            # 저장된 초기 판정을 다시 쓰지 않는다. 같은 등급이어도 과거 분기를 재현한 값은 아니다.
            basis = classify_ssh_risk_basis(event.payload)
        return SecOpsGraphInput(
            incident_id=incident.incident_id, asset_context=asset, initial_risk=initial,
            current_rule_risk_basis=basis,
            evidences=[AgentEvidenceInput(evidence_id=threat.evidence_id,
                                         evidence_type=threat.evidence_type,
                                         content=threat.content)],
            isolation_execution=isolation, capabilities=capabilities, no_action_reason=no_action,
        )
    except ValueError as exc:  # ValidationError와 주소가 아닌 저장 출발지(secops_no_action_reason)
        raise GraphInputUnavailable("저장된 SecOps 입력이 계약과 다릅니다") from exc


# ------------------------------------------------------------------------------
# 검증 — 계약이 Workflow 몫으로 못 박은 둘
# ------------------------------------------------------------------------------


def _unstorable_field(output: AgentGraphOutput) -> Optional[str]:
    """PostgreSQL text·jsonb가 담지 못하는 값이 실린 자리. 없으면 None.

    NUL(0x00)은 text·jsonb 어느 쪽에도 담기지 않아 저장이 **거절이 아니라 예외**로 끝난다.
    가드레일 ① Schema Check가 같은 제약을 갖고 있지만(ai/guardrails.py _reject_nul) 그쪽은
    명령이 AWS로 나가기 전 관문이고, 요약 3줄은 아예 보지 않는다. 저장이 먼저 일어나므로
    저장 앞단에도 관문이 필요하다 — 두 관문은 지키는 자산이 다르다.

    막지 않으면 출력이 DB에 닿는 순간 DataError로 터지고, 그 건은 ANALYZING·IN_PROGRESS에
    남아 고아 회수를 거쳐 **같은 출력을 다시 받는다**(모델 호출만 되풀이된다).
    """
    for index, line in enumerate(output.summary_lines):
        if "\x00" in line:
            return f"요약 {index + 1}번째 줄"
    for candidate in output.candidates:
        if "\x00" in candidate.target_arn:
            return f"{candidate.runbook_id.value} 후보의 target_arn"
        if any("\x00" in value for value in candidate.evidence_ids):
            return f"{candidate.runbook_id.value} 후보의 evidence_ids"
        if any(
            isinstance(value, str) and "\x00" in value
            for value in candidate.parameters.model_dump().values()
        ):
            return f"{candidate.runbook_id.value} 후보의 parameters"
    return None


class _Violation(NamedTuple):
    """ⓐ·ⓑ·ⓒ 위반 1건. target_arn은 대상 밖으로 거절했을 때만 잘라서 싣는다."""

    reason: AnalysisFailureReason
    message: str
    target_arn: Optional[str] = None


def _contract_violation(
    graph_input: AgentGraphInput, output: AgentGraphOutput,
    nacl_rule_numbers: Mapping[str, int] | None = None,
) -> Optional[_Violation]:
    """ⓐ·ⓑ·ⓒ 위반의 사유 코드와 한 줄 설명. 위반이 없으면 None."""
    # 두 도메인 모두 null이어야 한다 — SecOps의 AI 재평가 노드는 ADR-0005 1차 개정으로
    # 없어졌고(#583), 서버 초기 판정을 복사해 싣는 것도 거절 대상이다.
    if output.reviewed_risk_level is not None:
        return _Violation(AnalysisFailureReason.REVIEWED_RISK_MISMATCH,
                          f"{graph_input.domain.value} 출력에 reviewed_risk_level이 실렸습니다")
    # 조치 없음 이유는 서버 입력의 것이다 — 출력이 빼거나 바꾸거나 메뉴가 있던 분석에 붙이면 거절한다
    if output.no_action_reason != _input_no_action_reason(graph_input):
        return _Violation(AnalysisFailureReason.SERVER_VALUE_MISMATCH,
                          "출력의 조치 없음 이유가 서버 입력과 다릅니다")

    offered = {item.evidence_id for item in graph_input.evidences}
    for candidate in output.candidates:
        if (isinstance(graph_input, FinOpsGraphInput)
                and candidate.runbook_id is RunbookId.RUNBOOK_EC2_RIGHTSIZING):
            context = savings_context(graph_input.asset_context)
            if (context is None or candidate.target_arn != context["target_arn"]
                    or candidate.parameters.target_instance_type != context["target_instance_type"]):
                return _Violation(AnalysisFailureReason.SERVER_VALUE_MISMATCH,
                                  "다운사이징 대상·목표 타입이 입력 스냅샷의 서버 계산과 다릅니다")
        unknown = sorted(set(candidate.evidence_ids) - offered)
        if unknown:
            # 인용한 ID 문자열은 모델이 쓴 값이라 싣지 않고 건수만 남긴다 — 가리키는 실물이
            # 없어 조사에 쓸 것이 없고, 사유를 가르는 데는 건수로 충분하다(#424)
            return _Violation(
                AnalysisFailureReason.EVIDENCE_NOT_IN_INPUT,
                f"{candidate.runbook_id.value} 후보가 입력 밖 evidence_id {len(unknown)}건을 "
                "인용했습니다",
            )

    if isinstance(graph_input, SecOpsGraphInput):
        # 자산이 없는 진단 입력은 메뉴도 비어 있어 아래 첫 검사에서 거절된다
        targets = (secops_action_targets(graph_input.asset_context)
                   if graph_input.asset_context is not None else {})
        menu = {item.runbook_id for item in graph_input.capabilities}
        for candidate in output.candidates:
            if candidate.runbook_id not in menu:
                return _Violation(AnalysisFailureReason.RUNBOOK_NOT_OFFERED,
                                  "SECOPS 후보의 조치가 입력 메뉴 밖입니다")
            if candidate.target_arn not in targets.get(candidate.runbook_id.value, []):
                return _Violation(AnalysisFailureReason.TARGET_NOT_ALLOWED,
                                  "SECOPS 후보의 대상이 입력 메뉴 밖입니다",
                                  candidate.target_arn[:REJECTED_TARGET_ARN_LOG_CHARS])
            if candidate.runbook_id is RunbookId.RUNBOOK_NACL_ADD_DENY:
                threats = [item.content.event for item in graph_input.evidences
                           if item.evidence_type is EvidenceType.THREAT
                           and item.evidence_id in candidate.evidence_ids]
                try:
                    source = ipaddress.ip_address(threats[0].payload.source_ip)
                    network = ipaddress.ip_network(candidate.parameters.cidr_block)
                    if (len(threats) != 1 or network.num_addresses != 1
                            or network.network_address != source
                            or candidate.parameters.protocol != "tcp"):
                        return _Violation(AnalysisFailureReason.SSH_DENY_PARAMETER_MISMATCH,
                                          "SSH 차단 파라미터가 인용한 위협 근거와 다릅니다")
                except (ValueError, AttributeError, IndexError):
                    return _Violation(AnalysisFailureReason.SSH_DENY_PARAMETER_MISMATCH,
                                      "SSH 차단의 출발지 근거를 확인할 수 없습니다")
                if (nacl_rule_numbers is None
                        or candidate.parameters.rule_number != nacl_rule_numbers.get(candidate.target_arn)):
                    return _Violation(AnalysisFailureReason.SERVER_VALUE_MISMATCH,
                                      "NACL 규칙 번호가 서버 선택값과 다릅니다")

    unstorable = _unstorable_field(output)
    if unstorable is not None:
        return _Violation(AnalysisFailureReason.UNSTORABLE_VALUE,
                          f"저장할 수 없는 문자(NUL)가 있습니다: {unstorable}")
    return None


def _input_no_action_reason(graph_input: AgentGraphInput):
    return graph_input.no_action_reason if isinstance(graph_input, SecOpsGraphInput) else None


def verify_graph_output(
    graph_input: AgentGraphInput, output: AgentGraphOutput, incident_id: str, *,
    nacl_rule_numbers: Mapping[str, int] | None = None,
) -> AgentGraphOutput:
    """그래프 출력을 서비스 수용 계약에 대조하고 위반 시 분석 실패로 반환한다.

    실패로 바꿀 때도 서버 입력의 조치 없음 이유는 남긴다(진단 실패).
    """
    found = _contract_violation(graph_input, output, nacl_rule_numbers)
    if found is None:
        return output
    extra = {
        "incident_id": incident_id, "reason_code": found.reason.value, "violation": found.message,
    }
    if found.target_arn is not None:
        extra["target_arn"] = found.target_arn
    logger.warning("agent_output_contract_violation", extra=extra)
    return AgentGraphOutput(
        invocation_status=AgentInvocationStatus.FAILED, failure_reason=found.reason,
        no_action_reason=_input_no_action_reason(graph_input),
    )


# ------------------------------------------------------------------------------
# 스캔
# ------------------------------------------------------------------------------


_TERMINAL_COUNTER = {
    AgentInvocationStatus.SUCCEEDED: "succeeded",
    AgentInvocationStatus.NO_PROPOSAL: "no_proposal",
    AgentInvocationStatus.FAILED: "failed",
}


def _dispatch_one(
    db: Session,
    incident_id: str,
    client: AIModelClient,
    publish: Optional[Publish],
    report: AgentDispatchReport,
) -> None:
    started_at = datetime.now(timezone.utc)
    # 이 건의 로그 전부(그래프·단가 호출·Workflow 포함)를 한 분석 회차로 묶는다(#424). 선점
    # 시각은 DB의 agent_invocation_started_at과 같은 값이라, 회수 뒤 다시 분석한 회차와 갈린다
    with log_context(
        incident_id=incident_id, agent_invocation_started_at=started_at.isoformat()
    ):
        try:
            if not incidents_repo.claim_agent_invocation(
                db, incident_id, started_at=started_at
            ):
                # 다른 주체가 이미 가져갔다 — 조건부 UPDATE가 걸러 낸 정상 경로다
                db.rollback()
                report.skipped += 1
                return
            # 선점 직후 commit — 여기서 끊지 않으면 모델 호출 시간 내내 행이 잠긴다
            db.commit()
            report.claimed += 1

            # 접수와 분석 스캔이 겹쳐도 High 분석 입력은 선차단의 최신 결과를 본다.
            # 실행은 동일 예약/dispatcher 관문으로 가며 중간 commit 이후도 직렬화한다.
            incident = incidents_repo.get_incident(db, incident_id)
            tenant_id = incident.tenant_id
            high = (
                incident.category is IncidentCategory.SECOPS
                and incident.initial_risk_level is RiskLevel.HIGH
                and incident.response_mode is ResponseMode.PRE_MITIGATION_0_5S
            )
            db.rollback()
            if high:
                soar.trigger_isolation(
                    db, incident_id, trigger_source=TriggerSource.PRE_MITIGATION_0_5S,
                    publish=publish,
                )

            # 스캔 목록을 읽은 뒤에 걸린 정지 — 고객 계정(NACL 조회)·모델에 들어가기 전에 다시 읽는다.
            # 아직 아무것도 부르지 않았으므로 분석 기록 없이 선점만 놓는다. 재개 뒤 스캔이 다시 집는다
            if tenant_suspended(db, tenant_id):
                incidents_repo.release_agent_invocation(db, incident_id, started_at=started_at)
                db.commit()
                report.suspended += 1
                logger.info(
                    "agent_dispatch_tenant_suspended",
                    extra={"incident_id": incident_id, "tenant_id": tenant_id},
                )
                return

            try:
                graph_input = build_graph_input(db, incident_id)
                # 진단 전용 입력(서버가 확정한 빈 메뉴)은 NACL 조회·규칙 번호 선택을 열지 않는다
                open_rule_numbers = (
                    list_open_secops_rule_numbers(db, graph_input)
                    if isinstance(graph_input, SecOpsGraphInput) else {}
                )
                owner = workflows.tenant_access_for(db, incident.tenant_id)
                # 현재 NACL 조회·모델 호출 동안 읽기 트랜잭션을 열어 두지 않는다.
                db.rollback()
                # 후보용 AWS 조회도 인시던트 소유자의 자격으로 한다. NULL 은 호출자 문맥을 가린다(#533 E).
                with tenant_scope(owner):
                    nacl_rule_numbers = (
                        resolve_secops_rule_numbers(graph_input, open_rule_numbers=open_rule_numbers)
                        if isinstance(graph_input, SecOpsGraphInput) else {}
                    )
            except GraphInputUnavailable as exc:
                logger.warning(
                    "agent_graph_input_unavailable",
                    extra={
                        "incident_id": incident_id,
                        "reason_code": exc.reason.value,
                        "detail": str(exc),
                    },
                )
                db.rollback()
                graph_input = None
                input_failure = exc.reason

            if graph_input is None:
                output = AgentGraphOutput(
                    invocation_status=AgentInvocationStatus.FAILED, failure_reason=input_failure,
                )
            else:
                # 읽기 트랜잭션을 닫는다 — autobegin으로 다시 열린 것을 여기서 끊어야
                # 그래프 호출이 트랜잭션 밖에서 돈다
                db.rollback()
                output = verify_graph_output(
                    graph_input,
                    (run_secops_graph(
                        graph_input, client=client, nacl_rule_numbers=nacl_rule_numbers,
                    )
                     if isinstance(graph_input, SecOpsGraphInput)
                     else run_finops_graph(graph_input, client=client)),
                    incident_id,
                    nacl_rule_numbers=nacl_rule_numbers,
                )

            savings_estimator = None
            if isinstance(graph_input, FinOpsGraphInput):
                # 입력 스냅샷·클라이언트 공급만 담당한다. 실행 시점·대상 선택은 Workflow 몫이다.
                savings_estimator = partial(
                    estimate_candidate_savings, asset=graph_input.asset_context, client=client,
                )

            outcome = workflows.record_agent_analysis(
                db, incident_id, output, savings_estimator=savings_estimator,
            )
            counter = _TERMINAL_COUNTER[output.invocation_status]
            setattr(report, counter, getattr(report, counter) + 1)
            if publish is not None:
                publish(
                    incident_event(
                        WsEventType.INCIDENT_UPDATED,
                        incident_id=incident_id,
                        occurred_at=outcome.occurred_at,
                    )
                )
        except Exception:  # noqa: BLE001 — 한 건의 실패가 스캔 전체를 멈추지 않는다
            # 선점 이후에 터졌다면 IN_PROGRESS가 남는다. 여기서 되돌리지 않는 것은, 그래프를
            # 이미 불렀는지 알 수 없어 되돌리면 과금되는 호출이 다음 주기에 한 번 더 나갈 수
            # 있기 때문이다. 상한을 넘긴 뒤 회수가 집어 간다(_reclaim_stale_claims)
            logger.exception("agent_dispatch_failed", extra={"incident_id": incident_id})
            db.rollback()
            report.errored += 1


def dispatch_pending_analysis(
    db: Session, publish: Optional[Publish] = None, *, client: Optional[AIModelClient] = None
) -> AgentDispatchReport:
    """AI 분석 대기 Incident 스캔 1회. **세션 수명은 호출부가 소유한다.**

    목록을 행이 아니라 식별자로만 받아 둔다 — 처리 중에 커밋이 일어나므로 들고 있던
    행 상태는 곧 낡고, 그 값을 믿으면 선점 재확인이 무의미해진다(dispatcher.py와 같다).

    모델 클라이언트는 대상이 있을 때만 만든다. 키 없이도 앱이 뜨는 것이 현 설정 계약이라
    (config.py OPENAI_API_KEY), 대상이 0건인 주기까지 키를 요구하면 키 없는 환경에서
    스캔이 매번 예외로 끝난다.
    """
    report = AgentDispatchReport()
    _reclaim_stale_claims(db, report, publish)

    scanned = incidents_repo.list_pending_agent_analysis(db)
    report.scanned = len(scanned)
    # 지원하는 도메인은 공통 선점·회수 경로를 사용한다.
    dispatchable = [
        incident_id
        for incident_id, category in scanned
        if category in (IncidentCategory.FINOPS, IncidentCategory.SECOPS)
    ]
    report.unsupported = len(scanned) - len(dispatchable)
    if not dispatchable:
        logger.info("agent_dispatch_cycle_done", extra=vars(report))
        return report

    if client is None:
        try:
            client = build_openai_model_client()
        except Exception:  # noqa: BLE001 — 키 누락·설정 오류
            logger.exception("agent_model_client_unavailable")
            report.errored = len(dispatchable)
            return report

    for incident_id in dispatchable:
        _dispatch_one(db, incident_id, client, publish, report)
    logger.info("agent_dispatch_cycle_done", extra=vars(report))
    return report


def run_agent_dispatch_cycle(
    session_factory: sessionmaker[Session], publish: Optional[Publish] = None
) -> AgentDispatchReport:
    """주기 잡의 본체이자 수동 호출 진입점 — 스캔 1회에 세션 1개를 쓰고 닫는다."""
    db = session_factory()
    try:
        return dispatch_pending_analysis(db, publish)
    finally:
        db.close()


def start_agent_dispatcher(publish: Optional[Publish] = None) -> Optional[AsyncIOScheduler]:
    """main의 lifespan에서 기동한다 — 스캔 잡 1개를 등록·기동해 반환한다.

    잡을 겹쳐 돌리지 않는다(max_instances=1). 스캔이 둘이면 같은 Incident를 두 주체가
    선점하고, 그것이 이 모듈이 스캔을 독점하는 이유다(파일 헤더).

    스위치는 실행 디스패치와 DISPATCH_ENABLED를 공유한다 — 테스트가 앱을 띄울 때마다
    스캔이 돌지 않게 하는 목적이 같고, 이쪽은 거기에 더해 스캔 1회가 과금되는 모델
    호출을 낸다(PR #236 리뷰).
    """
    settings = get_settings()
    if not settings.DISPATCH_ENABLED:
        logger.info("agent dispatcher disabled: DISPATCH_ENABLED=false")
        return None
    interval = settings.AGENT_DISPATCH_INTERVAL_SECONDS
    scheduler = AsyncIOScheduler(timezone="UTC")
    scheduler.add_job(
        lambda: run_agent_dispatch_cycle(get_session_factory(), publish),
        trigger=IntervalTrigger(seconds=interval),
        id=JOB_ID,
        name="AI 분석 대기 Incident 스캔·회수",
        max_instances=1,
        coalesce=True,  # 밀린 실행은 1회로 합친다
        replace_existing=True,
    )
    scheduler.start()
    logger.info("agent dispatcher started: job=%s interval=%ss", JOB_ID, interval)
    return scheduler
